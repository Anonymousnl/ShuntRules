import io
import json
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

from Sources.Core.fetch import FetchResult, HttpCache, _atomic_write, read_v2ray_tree
from Sources.Core.parse import parse_v2ray


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_skips_unchanged_and_cleans_failed_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "body.bin"
            _atomic_write(path, b"old\n")
            self.assertEqual(path.read_bytes(), b"old\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            with mock.patch.object(
                Path, "write_bytes", side_effect=AssertionError("unchanged file written")
            ):
                _atomic_write(path, b"old\n")

            with mock.patch(
                "Sources.Core.fetch.os.replace", side_effect=OSError("locked")
            ):
                with self.assertRaisesRegex(OSError, "locked"):
                    _atomic_write(path, b"new\n")
            self.assertEqual(path.read_bytes(), b"old\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            _atomic_write(path, b"new\n")
            self.assertEqual(path.read_bytes(), b"new\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])


class MirrorUrlTests(unittest.TestCase):
    def test_raw_mirrors_normalize_refs_heads_and_tags(self):
        raw = "https://raw.githubusercontent.com/xingjiu29/Taobao"
        self.assertEqual(
            HttpCache._mirrors(f"{raw}/main/Taobao.js"),
            [
                "https://cdn.jsdelivr.net/gh/xingjiu29/Taobao@main/Taobao.js",
                f"https://ghproxy.net/{raw}/main/Taobao.js",
            ],
        )
        self.assertEqual(
            HttpCache._mirrors(f"{raw}/refs/heads/main/Taobao.js"),
            [
                "https://cdn.jsdelivr.net/gh/xingjiu29/Taobao@main/Taobao.js",
                f"https://ghproxy.net/{raw}/refs/heads/main/Taobao.js",
            ],
        )
        self.assertEqual(
            HttpCache._mirrors(f"{raw}/refs/tags/v1/Taobao.js")[0],
            "https://cdn.jsdelivr.net/gh/xingjiu29/Taobao@v1/Taobao.js",
        )
        self.assertEqual(HttpCache._mirrors(f"{raw}/main"), [])
        self.assertEqual(HttpCache._mirrors("https://example.com/a"), [])


class FetchMemoTests(unittest.TestCase):
    def test_offline_missing_cache_does_not_create_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "missing-cache"

            cache = HttpCache(cache_dir, offline=True)

            self.assertFalse(cache_dir.exists())
            with self.assertRaisesRegex(RuntimeError, "offline cache miss"):
                cache.fetch("https://example.com/a")
            self.assertFalse(cache_dir.exists())

    def test_fetch_reuses_result_for_same_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            calls: list[str] = []

            def fake_fetch(url: str) -> FetchResult:
                calls.append(url)
                return FetchResult(b"payload")

            cache._fetch = fake_fetch  # type: ignore[method-assign]
            self.assertEqual(cache.fetch("https://example.com/a").data, b"payload")
            self.assertEqual(cache.fetch("https://example.com/a").data, b"payload")
            self.assertEqual(calls, ["https://example.com/a"])

    def test_fetch_reuses_failure_for_same_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            calls: list[str] = []

            def fake_fetch(url: str) -> FetchResult:
                calls.append(url)
                raise RuntimeError("upstream down")

            cache._fetch = fake_fetch  # type: ignore[method-assign]
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "upstream down"):
                    cache.fetch("https://example.com/a")
            self.assertEqual(calls, ["https://example.com/a"])
            result = cache.fetch_many(["https://example.com/a"])["https://example.com/a"]
            self.assertIsInstance(result, RuntimeError)
            self.assertEqual(calls, ["https://example.com/a"])


class CacheRevalidationTests(unittest.TestCase):
    def test_not_modified_refreshes_fetched_at(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), max_age=3600)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": '"v1"', "Last-Modified": None})
            meta_path, _ = cache._paths(url)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["fetched_at"] = 1
            meta_path.write_text(json.dumps(meta), encoding="utf-8")

            def not_modified(request_url: str, headers: dict[str, str]):
                raise urllib.error.HTTPError(request_url, 304, "Not Modified", {}, None)

            cache._download = not_modified  # type: ignore[method-assign]

            result = cache._fetch(url)

            self.assertEqual(result.data, b"cached body")
            self.assertFalse(result.stale)
            refreshed = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertGreater(refreshed["fetched_at"], 1)
            self.assertEqual(refreshed["etag"], '"v1"')
            # A fresh entry is served from cache without another round trip.
            self.assertEqual(cache._fetch(url).data, b"cached body")

    def test_malformed_fetched_at_triggers_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), max_age=3600)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            meta_path, _ = cache._paths(url)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["fetched_at"] = "not-a-number"
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            calls: list[str] = []

            def fresh_download(request_url: str, headers: dict[str, str]):
                calls.append(request_url)
                return b"fresh body", {}

            cache._download = fresh_download  # type: ignore[method-assign]

            result = cache._fetch(url)

            self.assertEqual(result.data, b"fresh body")
            self.assertEqual(calls, [url])

    def test_future_fetched_at_triggers_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), max_age=3600)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            meta_path, _ = cache._paths(url)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["fetched_at"] = 9_999_999_999
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            calls: list[str] = []

            def fresh_download(request_url: str, headers: dict[str, str]):
                calls.append(request_url)
                return b"fresh body", {}

            cache._download = fresh_download  # type: ignore[method-assign]

            result = cache._fetch(url)

            self.assertEqual(result.data, b"fresh body")
            self.assertEqual(calls, [url])

    def test_cache_write_failure_is_not_treated_as_network_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), retries=3)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            calls: list[str] = []

            def fresh_download(request_url: str, headers: dict[str, str]):
                calls.append(request_url)
                return b"fresh body", {}

            cache._download = fresh_download  # type: ignore[method-assign]
            with mock.patch.object(cache, "_write_cache", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    cache._fetch(url)

            self.assertEqual(calls, [url])

    def test_truncated_gzip_falls_back_to_stale_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), retries=1)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            cache._download = mock.Mock(side_effect=EOFError("truncated gzip"))  # type: ignore[method-assign]

            result = cache._fetch(url)

            self.assertEqual(result.data, b"cached body")
            self.assertTrue(result.stale)

    def test_touch_cache_failure_keeps_cached_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp), max_age=3600)
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": '"v1"', "Last-Modified": None})

            def not_modified(request_url: str, headers: dict[str, str]):
                raise urllib.error.HTTPError(request_url, 304, "Not Modified", {}, None)

            cache._download = not_modified  # type: ignore[method-assign]
            with mock.patch.object(
                cache, "_touch_cache", side_effect=OSError("read-only")
            ):
                result = cache._fetch(url)

            self.assertEqual(result.data, b"cached body")
            self.assertFalse(result.stale)


class CacheIntegrityTests(unittest.TestCase):
    def test_corrupted_body_is_treated_as_cache_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": '"v1"', "Last-Modified": None})
            _, body_path = cache._paths(url)
            body_path.write_bytes(b"truncated")

            self.assertIsNone(cache._read_cache(url))

    def test_non_object_metadata_is_treated_as_cache_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            meta_path, _ = cache._paths(url)
            meta_path.write_text("[]", encoding="utf-8")

            self.assertIsNone(cache._read_cache(url))

    def test_corrupted_metadata_is_treated_as_cache_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            meta_path, _ = cache._paths(url)
            meta_path.write_text("{broken", encoding="utf-8")

            self.assertIsNone(cache._read_cache(url))

    def test_missing_body_is_treated_as_cache_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp))
            url = "https://example.com/list.txt"
            cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
            _, body_path = cache._paths(url)
            body_path.unlink()

            self.assertIsNone(cache._read_cache(url))

    def test_missing_or_empty_sha256_is_treated_as_cache_miss(self):
        for remove_or_empty in ("missing", "empty"):
            with self.subTest(case=remove_or_empty), tempfile.TemporaryDirectory() as tmp:
                cache = HttpCache(Path(tmp))
                url = "https://example.com/list.txt"
                cache._write_cache(url, b"cached body", {"ETag": None, "Last-Modified": None})
                meta_path, _ = cache._paths(url)
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if remove_or_empty == "missing":
                    meta.pop("sha256")
                else:
                    meta["sha256"] = ""
                meta_path.write_text(json.dumps(meta), encoding="utf-8")

                self.assertIsNone(cache._read_cache(url))


class V2rayTreeTests(unittest.TestCase):
    @staticmethod
    def _zip(files: dict[str, str]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, text in files.items():
                archive.writestr(f"domain-list-community-master/data/{name}", text)
        return buffer.getvalue()

    def test_include_is_expanded_in_place(self):
        payload = self._zip({
            "cn": "domain:example.cn\ninclude:extra\n",
            "extra": "full:one.example.org\n",
        })
        rules = parse_v2ray(read_v2ray_tree(payload, "cn"))
        self.assertEqual([rule.value for rule in rules], ["example.cn", "one.example.org"])

    def test_missing_entry_names_the_file(self):
        payload = self._zip({"cn": "include:nowhere\n"})
        with self.assertRaisesRegex(RuntimeError, "nowhere"):
            read_v2ray_tree(payload, "cn")

    def test_blank_include_is_ignored(self):
        payload = self._zip({"cn": "domain:example.cn\ninclude:\n"})
        rules = parse_v2ray(read_v2ray_tree(payload, "cn"))
        self.assertEqual([rule.value for rule in rules], ["example.cn"])

    def test_include_allows_attached_comment(self):
        payload = self._zip({
            "cn": "domain:example.cn\ninclude:extra#comment\n",
            "extra": "domain:one.example.org\n",
        })
        rules = parse_v2ray(read_v2ray_tree(payload, "cn"))
        self.assertEqual(
            [rule.value for rule in rules], ["example.cn", "one.example.org"]
        )

    def test_utf8_bom_in_included_file_is_ignored(self):
        payload = self._zip({
            "cn": "domain:example.cn\ninclude:extra\n",
            "extra": "\ufeffinclude:more\nfull:one.example.org\n",
            "more": "domain:two.example.org\n",
        })
        rules = parse_v2ray(read_v2ray_tree(payload, "cn"))
        self.assertEqual(
            [rule.value for rule in rules],
            ["example.cn", "one.example.org", "two.example.org"],
        )


if __name__ == "__main__":
    unittest.main()
