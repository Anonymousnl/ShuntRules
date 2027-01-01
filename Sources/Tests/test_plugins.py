import hashlib
import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from Sources.Core import plugins as plugins_module
from Sources.Core.jdpure import PLUGIN_URL as JDPURE_PLUGIN_URL
from Sources.Tests.test_jdpure import JS as JDPURE_JS, PLUGIN as JDPURE_PLUGIN
from Sources.Core.plugin_utils import (
    AUTHOR_FALLBACK_LINK,
    normalize_author_header,
    normalize_author_value,
    normalize_homepage_header,
)
from Sources.Core.plugins import (
    DEFAULT_BASE_URL,
    HUB_URL,
    LOCAL_OVERRIDES,
    LOCAL_PLUGINS,
    build_jdpure_mirror,
    local_plugin_rows,
    main as plugins_main,
    mirror_hub,
    plugin_url,
    refresh_hub_overrides,
    sync_local_plugin_scripts,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH_RE = re.compile(r"script-path\s*=\s*([^,\s]+)")
_ACTIVE_PLUGIN_FILENAMES = plugins_module.ACTIVE_PLUGIN_FILENAMES


def setUpModule():
    # Low-level mirror tests use synthetic filenames (test.lpx etc.) that are
    # intentionally outside the production Loon.lcf allowlist. Re-enable the
    # filter in the dedicated allowlist test below.
    plugins_module.ACTIVE_PLUGIN_FILENAMES = None


def tearDownModule():
    plugins_module.ACTIVE_PLUGIN_FILENAMES = _ACTIVE_PLUGIN_FILENAMES


def _lf_bytes(path: Path) -> bytes:
    """File bytes with CRLF folded to LF, matching how manifests hash them."""
    return path.read_bytes().replace(b"\r\n", b"\n")


class _Result:
    def __init__(self, data: bytes, stale: bool = False):
        self.data = data
        self.stale = stale


class _Cache:
    workers = 1

    def __init__(self, hub: bytes | None = None, files: dict[str, bytes] | None = None):
        self.hub = hub
        self.files = files or {}

    def fetch(self, url: str) -> _Result:
        if url == HUB_URL:
            if self.hub is not None:
                return _Result(self.hub)
            return _Result(json.dumps({
                "lists": [{"name": "Test", "url": "https://example.com/test.lpx"}],
                "notice": [],
                "banners": [],
            }).encode())
        return _Result(self.files.get(url, b"#!name=Test\n"))


class _FailingCache(_Cache):
    def fetch(self, url: str) -> _Result:
        if url == HUB_URL:
            return super().fetch(url)
        raise RuntimeError("transient failure")


class _BrokenHubCache(_Cache):
    """Hub list unreachable, individual plugin files still downloadable."""

    def fetch(self, url: str) -> _Result:
        if url == HUB_URL:
            raise RuntimeError("hub list unreachable")
        return _Result(self.files.get(url, b"#!name=Test\n"))


class _BrokenAllCache(_BrokenHubCache):
    """Both the hub list and individual plugin downloads fail."""

    def fetch(self, url: str) -> _Result:
        raise RuntimeError(f"download failed: {url}")


class _StaleCache(_Cache):
    """Cached responses are returned, but flagged stale for chosen URLs."""

    def __init__(self, stale_urls: set[str], **kwargs):
        super().__init__(**kwargs)
        self.stale_urls = stale_urls

    def fetch(self, url: str) -> _Result:
        result = super().fetch(url)
        return _Result(result.data, url in self.stale_urls)


class _PartialFailureCache(_Cache):
    """Hub list and one plugin work, another plugin download fails."""

    def __init__(self, failing: set[str], **kwargs):
        super().__init__(**kwargs)
        self.failing = failing

    def fetch(self, url: str) -> _Result:
        if url in self.failing:
            raise RuntimeError("transient failure")
        return super().fetch(url)


class AuthorFormatTests(unittest.TestCase):
    def test_normalize_formats_entries_and_preserves_existing_links(self):
        self.assertEqual(
            normalize_author_value(
                "A[https://a.example],B[ http://b.example/path ], A[https://a.example]"
            ),
            "A[https://a.example], B[http://b.example/path]",
        )

    def test_normalize_adds_links_for_bare_authors(self):
        self.assertEqual(
            normalize_author_value("小白脸, C.Hiang"),
            f"小白脸[{AUTHOR_FALLBACK_LINK}], C.Hiang[{AUTHOR_FALLBACK_LINK}]",
        )
        self.assertEqual(
            normalize_author_value("Hey-sayiwanna"),
            "Hey-sayiwanna[https://github.com/Hey-sayiwanna/Surge-Modules]",
        )

    def test_blank_fallback_link_uses_default_link(self):
        self.assertEqual(
            normalize_author_value("A", fallback_link="   "),
            f"A[{AUTHOR_FALLBACK_LINK}]",
        )

    def test_normalize_maps_xingjiu_links_to_repository(self):
        expected = "杏九[https://github.com/xingjiu29/XinG9]"
        self.assertEqual(normalize_author_value("杏九"), expected)
        self.assertEqual(
            normalize_author_value("杏九[https://t.me/XinG9102]"),
            expected,
        )
        self.assertEqual(
            normalize_author_value("杏九[https://t.me/XinG9102/]"),
            expected,
        )

    def test_normalize_homepage_header_keeps_bom_crlf_and_body(self):
        legacy = (
            "\ufeff#!name=Test\r\n#!homepage = https://t.me/XinG9102/\r\n\r\n"
            "[Rule]\r\n#!homepage=https://t.me/XinG9102\r\n"
        )
        self.assertEqual(
            normalize_homepage_header(legacy),
            "\ufeff#!name=Test\r\n"
            "#!homepage=https://github.com/xingjiu29/XinG9\r\n\r\n"
            "[Rule]\r\n#!homepage=https://t.me/XinG9102\r\n",
        )
        other = "#!name=Test\n#!homepage=https://example.com/home\n"
        self.assertEqual(normalize_homepage_header(other), other)

    def test_normalize_author_header_keeps_bom_crlf_and_body(self):
        text = (
            "\ufeff#!name=Test\r\n#!author = A,B[https://b.example]\r\n\r\n"
            "[Rule]\r\n#!author=body-only\r\n"
        )
        self.assertEqual(
            normalize_author_header(text),
            "\ufeff#!name=Test\r\n"
            f"#!author=A[{AUTHOR_FALLBACK_LINK}], B[https://b.example]\r\n\r\n"
            "[Rule]\r\n#!author=body-only\r\n",
        )

    def test_mirror_hub_normalizes_author_and_hashes_written_bytes(self):
        url = "https://example.com/test.lpx"
        hub = json.dumps({"lists": [{"name": "Test", "url": url}]}).encode()
        files = {url: b"#!name=Test\n#!author=A,B[https://b.example]\n\nbody\n"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = mirror_hub(root, _Cache(hub=hub, files=files))
            payload = (root / "Plugins" / "test.lpx").read_bytes()
            self.assertEqual(
                payload,
                f"#!name=Test\n#!author=A[{AUTHOR_FALLBACK_LINK}], B[https://b.example]\n\nbody\n".encode(),
            )
            self.assertEqual(
                manifest["plugins"][0]["sha256"],
                hashlib.sha256(payload).hexdigest(),
            )
            self.assertEqual(manifest["plugins"][0]["size"], len(payload))

    def test_mirror_hub_normalizes_crlf_and_bom(self):
        url = "https://example.com/test.lpx"
        hub = json.dumps({"lists": [{"name": "Test", "url": url}]}).encode()
        files = {
            url: (
                b"\xef\xbb\xbf#!name=Test\r\n"
                b"#!author=A[https://a.example]\r\n\r\nbody\r\n"
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = mirror_hub(root, _Cache(hub=hub, files=files))
            payload = (root / "Plugins" / "test.lpx").read_bytes()
            self.assertEqual(
                payload,
                b"#!name=Test\n#!author=A[https://a.example]\n\nbody\n",
            )
            self.assertNotIn(b"\r", payload)
            self.assertFalse(payload.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(
                manifest["plugins"][0]["sha256"],
                hashlib.sha256(payload).hexdigest(),
            )
            self.assertEqual(manifest["plugins"][0]["size"], len(payload))

    def test_mirror_hub_normalizes_legacy_homepage(self):
        url = "https://example.com/test.lpx"
        hub = json.dumps({"lists": [{"name": "Test", "url": url}]}).encode()
        files = {
            url: b"#!name=Test\n#!homepage=https://t.me/XinG9102\n\nbody\n"
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mirror_hub(root, _Cache(hub=hub, files=files))
            payload = (root / "Plugins" / "test.lpx").read_bytes()
            self.assertIn(
                b"#!homepage=https://github.com/xingjiu29/XinG9\n", payload
            )
            self.assertNotIn(b"t.me/XinG9102", payload)


class PluginMirrorTests(unittest.TestCase):
    def test_hub_list_utf8_bom_is_accepted(self):
        hub = b"\xef\xbb\xbf" + json.dumps({
            "lists": [{"name": "Test", "url": "https://example.com/test.lpx"}],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            manifest = mirror_hub(Path(tmp), _Cache(hub=hub))
            self.assertEqual(manifest["count"], 1)
            self.assertTrue((Path(tmp) / "Plugins" / "test.lpx").is_file())

    def test_json_reader_accepts_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_bytes(b'\xef\xbb\xbf{"jdpure": {"date": "x"}}\n')
            self.assertEqual(
                plugins_module._read_json(path), {"jdpure": {"date": "x"}}
            )

    def test_hub_prune_keeps_local_plugins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            for name in LOCAL_PLUGINS:
                (out / name).write_text("#!name=Local\n", encoding="utf-8")
            (out / "stale.lpx").write_text("#!name=Stale\n", encoding="utf-8")

            mirror_hub(root, _Cache())

            for name in LOCAL_PLUGINS:
                self.assertTrue((out / name).exists(), name)
            self.assertFalse((out / "stale.lpx").exists())
            self.assertTrue((out / "test.lpx").exists())

    def test_mirror_hub_keeps_only_active_plugins_and_prunes_others(self):
        active_url = "https://example.com/Active_remove_ads.lpx"
        inactive_url = "https://example.com/Inactive_remove_ads.lpx"
        hub = json.dumps({
            "lists": [
                {"name": "Active", "url": active_url},
                {"name": "Inactive", "url": inactive_url},
            ],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            (out / "Inactive_remove_ads.lpx").write_text("#!name=Old\n", encoding="utf-8")
            (out / "stale.lpx").write_text("#!name=Stale\n", encoding="utf-8")
            with mock.patch.object(
                plugins_module,
                "ACTIVE_PLUGIN_FILENAMES",
                ("Active_remove_ads.lpx",),
            ):
                manifest = mirror_hub(
                    root,
                    _Cache(hub=hub, files={active_url: b"#!name=Active\n"}),
                )

            self.assertEqual(manifest["count"], 1)
            self.assertEqual(manifest["expected"], 1)
            self.assertEqual(
                manifest["plugins"][0]["file"], "Plugins/Active_remove_ads.lpx"
            )
            self.assertTrue((out / "Active_remove_ads.lpx").is_file())
            self.assertFalse((out / "Inactive_remove_ads.lpx").exists())
            self.assertFalse((out / "stale.lpx").exists())

    def test_filename_collision_avoids_existing_derived_name(self):
        url_b = "https://example.com/b/plugin.lpx"
        derived = f"plugin-{hashlib.sha256(url_b.encode()).hexdigest()[:8]}.lpx"
        url_0 = f"https://example.com/0/{derived}"
        url_a = "https://example.com/a/plugin.lpx"
        files = {
            url_0: b"#!name=Zero\n",
            url_a: b"#!name=A\n",
            url_b: b"#!name=B\n",
        }
        hub = json.dumps({
            "lists": [{"name": f"P{i}", "url": url} for i, url in enumerate((url_0, url_a, url_b))],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = mirror_hub(root, _Cache(hub=hub, files=files))

            paths = [row["file"] for row in manifest["plugins"]]
            self.assertEqual(len(paths), 3)
            self.assertEqual(len(set(paths)), 3)
            for row in manifest["plugins"]:
                payload = (root / row["file"]).read_bytes()
                self.assertEqual(hashlib.sha256(payload).hexdigest(), row["sha256"])
                self.assertEqual(len(payload), row["size"])

    def test_filename_collision_is_case_insensitive(self):
        urls = ["https://example.com/Test.lpx", "https://example.com/test.lpx"]
        files = {
            urls[0]: b"#!name=Upper\n",
            urls[1]: b"#!name=Lower\n",
        }
        hub = json.dumps({
            "lists": [{"name": f"P{i}", "url": url} for i, url in enumerate(urls)],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = mirror_hub(root, _Cache(hub=hub, files=files))

            paths = [row["file"] for row in manifest["plugins"]]
            self.assertEqual(len(paths), 2)
            self.assertEqual(len({path.casefold() for path in paths}), 2)
            for row in manifest["plugins"]:
                payload = (root / row["file"]).read_bytes()
                self.assertEqual(hashlib.sha256(payload).hexdigest(), row["sha256"])
                self.assertEqual(len(payload), row["size"])

    def test_transient_download_error_does_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")

            manifest = mirror_hub(root, _FailingCache())

            self.assertTrue(stale.exists())
            self.assertTrue(manifest["errors"])

    def test_empty_hub_list_does_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "no plugins"):
                mirror_hub(root, _Cache(hub=b'{"lists": []}'))

            self.assertTrue(stale.exists())

    def test_hub_items_without_urls_do_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "no plugin URLs"):
                mirror_hub(root, _Cache(hub=b'{"lists": [{"name": "No URL"}]}'))

            self.assertTrue(stale.exists())

    def test_malformed_hub_entry_does_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")
            hub = json.dumps({
                "lists": [
                    {"name": "Valid", "url": "https://example.com/test.lpx"},
                    "junk",
                ],
            }).encode()

            with self.assertRaisesRegex(RuntimeError, "invalid plugin entries"):
                mirror_hub(root, _Cache(hub=hub))

            self.assertTrue(stale.exists())
            self.assertFalse((out / "test.lpx").exists())

    def test_malformed_hub_snapshot_entry_does_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")
            snapshot = out / "hub-manifest.json"
            snapshot.write_text(json.dumps({
                "plugins": [
                    {"name": "Test", "file": "Plugins/test.lpx", "source": "https://example.com/test.lpx"},
                    {"name": "Broken"},
                ],
                "notice": [],
                "banners": [],
            }), encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "invalid plugin entries"):
                mirror_hub(root, _BrokenHubCache(), snapshot)

            self.assertTrue(stale.exists())

    def test_partial_hub_does_not_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")
            hub = json.dumps({
                "lists": [
                    {"name": "Valid", "url": "https://example.com/test.lpx"},
                    {"name": "No URL"},
                ],
            }).encode()

            manifest = mirror_hub(root, _Cache(hub=hub))

            self.assertTrue(stale.exists())
            self.assertEqual(manifest["count"], 1)
            self.assertEqual(manifest["expected"], 2)

    def test_plugin_url_rejects_non_http_loon_import(self):
        self.assertIsNone(plugin_url({"url": "loon://import?plugin=file:///etc/passwd"}))
        self.assertEqual(
            plugin_url({"url": "loon://import?plugin=https%3A%2F%2Fexample.com%2Fa.lpx"}),
            "https://example.com/a.lpx",
        )
        self.assertEqual(
            plugin_url({"url": "  https://example.com/a.lpx \n"}),
            "https://example.com/a.lpx",
        )

    def test_write_bytes_skips_unchanged_and_cleans_failed_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.lpx"
            plugins_module._write_bytes(path, b"#!name=old\n")
            self.assertEqual(path.read_bytes(), b"#!name=old\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            with mock.patch.object(
                Path, "write_bytes", side_effect=AssertionError("unchanged file rewritten")
            ):
                plugins_module._write_bytes(path, b"#!name=old\n")

            with mock.patch.object(Path, "replace", side_effect=OSError("locked")):
                with self.assertRaisesRegex(OSError, "locked"):
                    plugins_module._write_bytes(path, b"#!name=new\n")
            self.assertEqual(path.read_bytes(), b"#!name=old\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            plugins_module._write_bytes(path, b"#!name=new\n")
            self.assertEqual(path.read_bytes(), b"#!name=new\n")
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_stale_plugin_cache_does_not_prune_or_overwrite_snapshot(self):
        url = "https://example.com/test.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")
            snapshot = out / "hub-manifest.json"
            original = '{"sentinel": true}\n'
            snapshot.write_text(original, encoding="utf-8")

            manifest = mirror_hub(root, _StaleCache({url}))

            self.assertEqual(manifest["stale"], [url])
            self.assertFalse(manifest["errors"])
            self.assertTrue(stale.exists())
            self.assertEqual(snapshot.read_text(encoding="utf-8"), original)

    def test_stale_hub_cache_does_not_prune_and_cli_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            stale = out / "stale.lpx"
            stale.write_text("#!name=Stale\n", encoding="utf-8")

            cache = _StaleCache({HUB_URL}, files={})
            manifest = mirror_hub(root, cache)
            self.assertEqual(manifest["stale"], [HUB_URL])
            self.assertTrue(stale.exists())

            with mock.patch("Sources.Core.plugins.HttpCache", return_value=cache):
                code = plugins_main([
                    "--root", tmp, "--skip-jdpure", "--skip-appleflow",
                ])

            self.assertEqual(code, 1)
            saved = json.loads((out / "hub-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["stale"], [HUB_URL])

    def test_partial_sync_preserves_existing_plugin_files_and_snapshot(self):
        url = "https://example.com/test.lpx"
        bad = "https://example.com/bad.lpx"
        hub = json.dumps({
            "lists": [
                {"name": "Test", "url": url},
                {"name": "Bad", "url": bad},
            ],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            existing = out / "test.lpx"
            existing.write_text("#!name=Old\n", encoding="utf-8")
            snapshot = out / "hub-manifest.json"
            original = '{"sentinel": true}\n'
            snapshot.write_text(original, encoding="utf-8")

            manifest = mirror_hub(
                root,
                _PartialFailureCache({bad}, hub=hub, files={url: b"#!name=New\n"}),
            )

            self.assertEqual(existing.read_text(encoding="utf-8"), "#!name=Old\n")
            self.assertEqual(snapshot.read_text(encoding="utf-8"), original)
            self.assertIn(bad, manifest["errors"])
            self.assertFalse((out / "bad.lpx").exists())

    def test_partial_sync_preserves_previous_hub_snapshot(self):
        url = "https://example.com/test.lpx"
        fallback_data = {
            "count": 1,
            "expected": 1,
            "plugins": [{"name": "Test", "file": "Plugins/test.lpx", "source": url}],
            "notice": [],
            "banners": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            fallback = out / "hub-manifest.json"
            original = json.dumps(fallback_data, ensure_ascii=False, indent=2) + "\n"
            fallback.write_text(original, encoding="utf-8")

            failed = mirror_hub(root, _BrokenAllCache(), fallback)

            self.assertTrue(failed["errors"])
            self.assertEqual(fallback.read_text(encoding="utf-8"), original)

            recovered = mirror_hub(
                root, _BrokenHubCache(files={url: b"#!name=Test\n"}), fallback
            )
            self.assertEqual(recovered["count"], 1)
            self.assertTrue((out / "test.lpx").is_file())

    def test_hub_falls_back_to_previous_manifest(self):
        # 仓库只存一份快照：拉不到 hub list 时用上一次的 hub-manifest.json 兜底，
        # 不能再写出第二个 hub.json。
        url = "https://example.com/test.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            fallback = out / "hub-manifest.json"
            fallback.write_text(json.dumps({
                "plugins": [{"name": "Test", "file": "Plugins/test.lpx", "source": url}],
                "notice": [],
                "banners": [],
            }), encoding="utf-8")

            manifest = mirror_hub(root, _BrokenHubCache(files={url: b"#!name=Test\n"}), fallback)

            self.assertEqual(manifest["count"], 1)
            self.assertEqual(manifest["plugins"][0]["name"], "Test")
            self.assertTrue((out / "test.lpx").is_file())
            self.assertFalse((out / "hub.json").exists())

    def test_cli_hub_failure_returns_nonzero_without_touching_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            manifest = out / "manifest.json"
            previous = '{"sentinel": true}\n'
            manifest.write_text(previous, encoding="utf-8")
            stderr = io.StringIO()

            with mock.patch(
                "Sources.Core.plugins.HttpCache", return_value=_BrokenAllCache()
            ), redirect_stderr(stderr):
                code = plugins_main([
                    "--root", tmp, "--skip-jdpure", "--skip-appleflow",
                ])

            self.assertEqual(code, 1)
            self.assertIn("hub: sync failed", stderr.getvalue())
            self.assertEqual(manifest.read_text(encoding="utf-8"), previous)
            self.assertFalse((out / "hub-manifest.json").exists())

    def test_cli_hub_json_falls_back_when_hub_list_unreachable(self):
        url = "https://example.com/test.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            fallback = out / "hub-manifest.json"
            fallback.write_text(json.dumps({
                "plugins": [{"name": "Test", "file": "Plugins/test.lpx", "source": url}],
                "notice": [],
                "banners": [],
            }), encoding="utf-8")

            with mock.patch(
                "Sources.Core.plugins.HttpCache",
                return_value=_BrokenHubCache(files={url: b"#!name=Test\n"}),
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-jdpure", "--skip-appleflow",
                    "--hub-json", str(fallback),
                ])

            self.assertEqual(code, 0)
            self.assertTrue((out / "test.lpx").is_file())
            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["hub_manifest"], "Plugins/hub-manifest.json")

    def test_hub_falls_back_when_fetched_list_is_invalid_or_empty(self):
        url = "https://example.com/test.lpx"
        for raw in (
            b"not json",
            b'{"lists": []}',
            b'{"lists": [{"name": "No URL"}]}',
            b'{"lists": [{"name": "Valid", "url": "https://example.com/test.lpx"}, {"name": "Missing"}]}',
            b'{"lists": [{"name": "Valid", "url": "https://example.com/test.lpx"}, "junk"]}',
        ):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                out = root / "Plugins"
                out.mkdir()
                fallback = out / "hub-manifest.json"
                fallback.write_text(json.dumps({
                    "plugins": [{"name": "Test", "file": "Plugins/test.lpx", "source": url}],
                    "notice": [],
                    "banners": [],
                }), encoding="utf-8")

                manifest = mirror_hub(root, _Cache(hub=raw, files={url: b"#!name=Test\n"}), fallback)

                self.assertEqual(manifest["count"], 1)
                self.assertTrue((out / "test.lpx").is_file())

    def test_hub_override_keeps_local_plugin(self):
        url = "https://example.com/DragonRead_remove_ads.lpx"
        hub = json.dumps({
            "lists": [{"name": "番茄小说去广告", "url": url, "date": "2026-10-02 13:57:49"}],
            "notice": [],
            "banners": [],
        }).encode()
        local = (
            "#!name=番茄小说去广告\n"
            "#!desc=local build\n"
            "#!tag=去广告\n"
            "#!date=2026-12-13 14:45:00\n\n"
            "[Script]\n"
            "http-request ^https://example\\.com script-path=https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main/Plugins/Scripts/DragonRead__sweliar__empty_ad.js\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            scripts = out / "Scripts"
            scripts.mkdir(parents=True)
            plugin = out / "DragonRead_remove_ads.lpx"
            plugin.write_text(local, encoding="utf-8")
            (scripts / "DragonRead__sweliar__empty_ad.js").write_text("console.log('v2');\n", encoding="utf-8")
            cache = _Cache(hub=hub, files={url: b"#!name=Upstream\n"})

            manifest = mirror_hub(root, cache)

            self.assertEqual(plugin.read_text(encoding="utf-8"), local)
            row = next(
                item for item in manifest["plugins"]
                if item["file"] == "Plugins/DragonRead_remove_ads.lpx"
            )
            self.assertEqual(row["name"], "番茄小说去广告")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(plugin)).hexdigest())
            self.assertEqual(row["scripts"][0]["file"], "Plugins/Scripts/DragonRead__sweliar__empty_ad.js")

    def test_hub_does_not_overwrite_local_plugin(self):
        url = "https://example.com/CamScanner_unlock.lpx"
        hub = json.dumps({
            "lists": [{"name": "Upstream CamScanner", "url": url, "date": "2020-01-01"}],
            "notice": [],
            "banners": [],
        }).encode()
        local = (
            "#!name=本地扫描全能王\n"
            "#!desc=local build\n"
            "#!tag=功能增强\n"
            "#!date=2026-12-13 15:50:00\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            plugin = out / "CamScanner_unlock.lpx"
            plugin.write_text(local, encoding="utf-8")
            cache = _Cache(hub=hub, files={url: b"#!name=Upstream\n"})

            manifest = mirror_hub(root, cache)

            self.assertEqual(plugin.read_text(encoding="utf-8"), local)
            row = next(
                item for item in manifest["plugins"]
                if item["file"] == "Plugins/CamScanner_unlock.lpx"
            )
            self.assertEqual(row["name"], "本地扫描全能王")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(plugin)).hexdigest())

    def test_hub_case_variant_does_not_overwrite_local_plugin(self):
        url = "https://example.com/jdpure.lpx"
        hub = json.dumps({
            "lists": [{"name": "Upstream JD", "url": url, "date": "2020-01-01"}],
        }).encode()
        local = (
            "#!name=本地京东\n"
            "#!desc=local build\n"
            "#!tag=去广告\n"
            "#!date=2026-12-13 20:00:00\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            plugin = out / "JDPure.lpx"
            plugin.write_text(local, encoding="utf-8")
            cache = _Cache(hub=hub, files={url: b"#!name=Upstream\n"})

            manifest = mirror_hub(root, cache)

            self.assertEqual(plugin.read_text(encoding="utf-8"), local)
            self.assertEqual([path.name for path in out.glob("*.lpx")], ["JDPure.lpx"])
            row = manifest["plugins"][0]
            self.assertEqual(row["file"], "Plugins/JDPure.lpx")
            self.assertEqual(row["name"], "本地京东")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(plugin)).hexdigest())

    def test_refresh_hub_overrides_uses_canonical_local_file_name(self):
        local = "#!name=本地京东\n#!desc=local\n#!date=2026-12-13 20:00:00\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir()
            plugin = plugin_dir / "JDPure.lpx"
            plugin.write_text(local, encoding="utf-8")
            hub = {
                "plugins": [{
                    "name": "上游标题",
                    "file": "Plugins/jdpure.lpx",
                    "source": "https://example.com/jdpure.lpx",
                }],
            }

            refreshed = refresh_hub_overrides(root, hub)

            row = refreshed["plugins"][0]
            self.assertEqual(row["file"], "Plugins/JDPure.lpx")
            self.assertEqual(row["name"], "本地京东")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(plugin)).hexdigest())

    def test_skip_hub_refreshes_local_override_metadata(self):
        local = (
            "#!name=本地番茄\n"
            "#!desc=local desc\n"
            "#!tag=去广告\n"
            "#!date=2026-12-13 20:00:00\n\n"
            "[Script]\n"
            "http-request ^https://example\\.com script-path=Plugins/Scripts/DragonRead__sweliar__empty_ad.js\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            scripts = plugin_dir / "Scripts"
            scripts.mkdir(parents=True)
            plugin = plugin_dir / "DragonRead_remove_ads.lpx"
            plugin.write_text(local, encoding="utf-8")
            script = scripts / "DragonRead__sweliar__empty_ad.js"
            script.write_text("console.log('v2');\n", encoding="utf-8")
            hub = {
                "count": 1,
                "expected": 1,
                "plugins": [{
                    "name": "旧标题",
                    "file": "Plugins/DragonRead_remove_ads.lpx",
                    "sha256": "old",
                    "size": 1,
                }],
            }

            refreshed = refresh_hub_overrides(root, hub)

            self.assertEqual(hub["plugins"][0]["name"], "旧标题")
            row = refreshed["plugins"][0]
            self.assertEqual(row["name"], "本地番茄")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(plugin)).hexdigest())
            self.assertEqual(row["size"], len(_lf_bytes(plugin)))
            self.assertEqual(row["scripts"][0]["file"], "Plugins/Scripts/DragonRead__sweliar__empty_ad.js")

    def test_refresh_hub_overrides_syncs_author_list(self):
        local = (
            "#!name=本地番茄\n"
            "#!author=杏九[https://t.me/XinG9102], Anonymous[https://github.com/Anonymousnl]\n"
            "#!date=2026-12-27 10:00:00\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir()
            (plugin_dir / "DragonRead_remove_ads.lpx").write_text(local, encoding="utf-8")
            hub = {
                "plugins": [{
                    "name": "旧标题",
                    "file": "Plugins/DragonRead_remove_ads.lpx",
                    "author": [{"name": "可莉🅥", "homepage": "https://hub.kelee.one"}],
                }],
            }

            refreshed = refresh_hub_overrides(root, hub)

            row = refreshed["plugins"][0]
            self.assertEqual(
                row["author"],
                [
                    {"name": "杏九", "homepage": "https://github.com/xingjiu29/XinG9"},
                    {"name": "Anonymous", "homepage": "https://github.com/Anonymousnl"},
                ],
            )
            self.assertIs(refresh_hub_overrides(root, refreshed), refreshed)

    def test_refresh_hub_overrides_returns_same_object_when_unchanged(self):
        plugin_text = "#!name=本地番茄\n#!date=2026-12-13 20:00:00\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "DragonRead_remove_ads.lpx"
            plugin.write_text(plugin_text, encoding="utf-8")
            hub = {"plugins": [{"name": "旧标题", "file": "Plugins/DragonRead_remove_ads.lpx"}]}

            refreshed = refresh_hub_overrides(root, hub)
            self.assertIsNot(refreshed, hub)
            self.assertEqual(refreshed["plugins"][0]["name"], "本地番茄")
            self.assertIs(refresh_hub_overrides(root, refreshed), refreshed)

    def test_refresh_hub_overrides_clears_stale_optional_metadata(self):
        local = "#!name=本地番茄\n#!date=2026-12-27 10:00:00\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir()
            (plugin_dir / "DragonRead_remove_ads.lpx").write_text(local, encoding="utf-8")
            hub = {
                "plugins": [{
                    "name": "旧标题",
                    "desc": "旧描述",
                    "tag": ["去广告"],
                    "icon": "https://hub.kelee.one/icons/app/old.png",
                    "date": "2020-01-01",
                    "author": [{"name": "可莉🅥", "homepage": "https://hub.kelee.one"}],
                    "file": "Plugins/DragonRead_remove_ads.lpx",
                }],
            }

            refreshed = refresh_hub_overrides(root, hub)

            row = refreshed["plugins"][0]
            self.assertEqual(row["name"], "本地番茄")
            self.assertEqual(row["desc"], "")
            self.assertEqual(row["tag"], [])
            self.assertEqual(row["icon"], "")
            self.assertEqual(row["date"], "2026-12-27 10:00:00")
            self.assertEqual(row["author"], [])

    def test_refresh_hub_overrides_handles_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "DragonRead_remove_ads.lpx"
            plugin.write_bytes(b"#!name=Bad\xff\r\n#!desc=Local\r\n")
            hub = {"plugins": [{"name": "Old", "file": "Plugins/DragonRead_remove_ads.lpx"}]}

            refreshed = refresh_hub_overrides(root, hub)

            row = refreshed["plugins"][0]
            payload = _lf_bytes(plugin)
            self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(row["size"], len(payload))
            self.assertIn("\ufffd", row["name"])

    def test_refresh_hub_overrides_keeps_non_list_plugins(self):
        hub = {"plugins": {"bad": 1}}
        self.assertIs(refresh_hub_overrides(REPO_ROOT, hub), hub)

    def test_refresh_hub_overrides_keeps_non_dict_hub(self):
        hub = ["not", "a", "dict"]
        self.assertIs(refresh_hub_overrides(REPO_ROOT, hub), hub)

    def test_refresh_hub_overrides_rejects_outside_root_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            root = parent / "repo"
            (root / "Plugins").mkdir(parents=True)
            outside = parent / "DragonRead_remove_ads.lpx"
            outside.write_text("#!name=Outside\n", encoding="utf-8")
            hub = {"plugins": [{
                "name": "Stored",
                "file": "../DragonRead_remove_ads.lpx",
            }]}

            refreshed = refresh_hub_overrides(root, hub)

            self.assertIs(refreshed, hub)
            self.assertEqual(refreshed["plugins"][0]["name"], "Stored")

    def test_refresh_hub_overrides_rejects_nested_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            local = plugins / "DragonRead_remove_ads.lpx"
            local.write_text("#!name=Local\n#!date=2026-12-18 10:00:00\n", encoding="utf-8")
            hub = {"plugins": [{
                "name": "Stored",
                "file": "Plugins/nested/DragonRead_remove_ads.lpx",
            }]}

            refreshed = refresh_hub_overrides(root, hub)

            self.assertIs(refreshed, hub)
            self.assertEqual(refreshed["plugins"][0]["name"], "Stored")
            self.assertEqual(
                refreshed["plugins"][0]["file"],
                "Plugins/nested/DragonRead_remove_ads.lpx",
            )

    def test_local_plugin_rows_describe_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            script_body = "console.log('test');\n"
            (scripts / "CamScanner__local__CamScanner.js").write_text(
                f'VERSION = "v1";\n{script_body}', encoding="utf-8"
            )
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!desc=test\n"
                "#!tag=功能增强\n"
                "#!icon=https://example.com/CamScanner.png\n"
                "#!date=2026-12-12 11:11:28\n\n"
                "[Script]\n"
                "http-response ^https://example\\.com script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )

            rows = local_plugin_rows(root)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["name"], "扫描全能王会员")
            self.assertEqual(rows[0]["file"], "Plugins/CamScanner_unlock.lpx")
            script_row = rows[0]["scripts"][0]
            self.assertEqual(script_row["file"], "Plugins/Scripts/CamScanner__local__CamScanner.js")
            self.assertEqual(script_row["version"], "v1")
            self.assertEqual(
                script_row["body_sha256"],
                hashlib.sha256(script_body.encode()).hexdigest(),
            )
            self.assertEqual(rows[0]["source"], "local")

    def test_local_plugin_script_scans_skip_argument_and_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (scripts / "CamScanner__local__CamScanner.js").write_text(
                'VERSION = "v1";\nconsole.log("ok");\n', encoding="utf-8"
            )
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n"
                "[Argument]\n"
                "note = Plugins/Scripts/CamScanner__local__MissingArgument.js\n"
                "[Rule]\n"
                "COMMENT,Plugins/Scripts/CamScanner__local__MissingRule.js\n"
                "[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )

            rows = local_plugin_rows(root)
            self.assertEqual(
                [row["file"] for row in rows[0]["scripts"]],
                ["Plugins/Scripts/CamScanner__local__CamScanner.js"],
            )
            updates = sync_local_plugin_scripts(root)
            self.assertEqual(
                [update["file"] for update in updates],
                ["Plugins/Scripts/CamScanner__local__CamScanner.js"],
            )
            self.assertNotIn("error", updates[0])

    def test_local_script_reference_requires_js_suffix_boundary(self):
        text = (
            "Plugins/Scripts/foo.js\n"
            "Plugins/Scripts/foo.json\n"
            "Plugins/Scripts/foo.js.map\n"
            "Plugins/Scripts/foo.js?v=1\n"
        )
        self.assertEqual(plugins_module.LOCAL_SCRIPT_RE.findall(text), ["foo.js", "foo.js"])

    def test_sync_local_plugin_scripts_bumps_version_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )
            plugin_path = plugins / "CamScanner_unlock.lpx"
            script_path = scripts / "CamScanner__local__CamScanner.js"
            old_body = b"console.log('old');\n"
            old_script = b'VERSION = "v1";\n' + old_body
            script_path.write_bytes(old_script)
            previous = {
                "local": [{
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "scripts": [{
                        "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                        "version": "v1",
                        "body_sha256": hashlib.sha256(old_body).hexdigest(),
                        "sha256": hashlib.sha256(old_script).hexdigest(),
                        "size": len(old_script),
                    }],
                }]
            }

            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-18 12:00:00"
            ):
                unchanged = sync_local_plugin_scripts(root, previous)
            self.assertEqual(
                unchanged,
                [{"file": "Plugins/Scripts/CamScanner__local__CamScanner.js", "version": "v1", "changed": False}],
            )
            self.assertIn("#!date=2026-12-12 11:11:28", plugin_path.read_text(encoding="utf-8"))

            new_body = b"console.log('new');\n"
            script_path.write_bytes(b'VERSION = "v1";\n' + new_body)
            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-18 12:00:00"
            ):
                bumped = sync_local_plugin_scripts(root, previous)
            expected = b'VERSION = "v2";\n' + new_body
            self.assertEqual(
                bumped,
                [{"file": "Plugins/Scripts/CamScanner__local__CamScanner.js", "version": "v2", "changed": True}],
            )
            self.assertEqual(script_path.read_bytes(), expected)
            self.assertIn("#!date=2026-12-18 12:00:00", plugin_path.read_text(encoding="utf-8"))

            next_previous = {
                "local": [{
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "scripts": [{
                        "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                        "version": "v2",
                        "body_sha256": hashlib.sha256(new_body).hexdigest(),
                        "sha256": hashlib.sha256(expected).hexdigest(),
                        "size": len(expected),
                    }],
                }]
            }
            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-19 12:00:00"
            ):
                again = sync_local_plugin_scripts(root, next_previous)
            self.assertEqual(
                again,
                [{"file": "Plugins/Scripts/CamScanner__local__CamScanner.js", "version": "v2", "changed": False}],
            )
            self.assertEqual(script_path.read_bytes(), expected)
            self.assertIn("#!date=2026-12-18 12:00:00", plugin_path.read_text(encoding="utf-8"))

    def test_sync_local_plugin_scripts_updates_date_for_manual_version_bump(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = plugins / "CamScanner_unlock.lpx"
            plugin_path.write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )
            script_path = scripts / "CamScanner__local__CamScanner.js"
            old_body = b"console.log('old');\n"
            old_script = b'VERSION = "v1";\n' + old_body
            script_path.write_bytes(old_script)
            previous = {
                "local": [{
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "scripts": [{
                        "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                        "version": "v1",
                        "body_sha256": hashlib.sha256(old_body).hexdigest(),
                        "sha256": hashlib.sha256(old_script).hexdigest(),
                        "size": len(old_script),
                    }],
                }]
            }
            new_body = b"console.log('new');\n"
            bumped_script = b'VERSION = "v2";\n' + new_body
            script_path.write_bytes(bumped_script)

            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-18 13:00:00"
            ):
                updates = sync_local_plugin_scripts(root, previous)

            self.assertEqual(
                updates,
                [{
                    "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                    "version": "v2",
                    "changed": False,
                }],
            )
            self.assertEqual(script_path.read_bytes(), bumped_script)
            self.assertIn(
                "#!date=2026-12-18 13:00:00",
                plugin_path.read_text(encoding="utf-8"),
            )

    def test_sync_local_plugin_scripts_strips_utf8_bom_before_bumping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = plugins / "CamScanner_unlock.lpx"
            plugin_path.write_bytes(
                b"\xef\xbb\xbf" + (
                    "#!name=扫描全能王会员\n"
                    "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                    "http-response ^https://example\\.com "
                    "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n"
                ).encode()
            )
            script_path = scripts / "CamScanner__local__CamScanner.js"
            script_path.write_bytes(
                b'\xef\xbb\xbfVERSION = "v1";\nconsole.log("new");\n'
            )
            previous = {
                "local": [{
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "scripts": [{
                        "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                        "version": "v1",
                        "body_sha256": hashlib.sha256(b"console.log('old');\n").hexdigest(),
                    }],
                }]
            }

            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-18 12:00:00"
            ):
                updates = sync_local_plugin_scripts(root, previous)

            self.assertEqual(
                updates,
                [{"file": "Plugins/Scripts/CamScanner__local__CamScanner.js", "version": "v2", "changed": True}],
            )
            self.assertEqual(
                script_path.read_bytes(),
                b'VERSION = "v2";\nconsole.log("new");\n',
            )
            self.assertIn(
                "#!date=2026-12-18 12:00:00",
                plugin_path.read_text(encoding="utf-8"),
            )
            self.assertFalse(plugin_path.read_bytes().startswith(b"\xef\xbb\xbf"))

    def test_unchanged_bom_local_script_keeps_stable_manifest_hash_and_date(self):
        from Sources.Core import plugin_scripts as ps

        script_bytes = b'\xef\xbb\xbfVERSION = "v1";\nbody();\n'
        normalized = b'VERSION = "v1";\nbody();\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = plugins / "CamScanner_unlock.lpx"
            plugin_path.write_bytes(
                b"#!name=\xe6\x89\xab\xe6\x8f\x8f\xe5\x85\xa8\xe8\x83\xbd\xe7\x8e\x8b\xe4\xbc\x9a\xe5\x91\x98\n"
                b"#!date=2026-01-01 00:00:00\n\n[Script]\n"
                b"http-response ^https://example\\.com "
                b"script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n"
            )
            script_path = scripts / "CamScanner__local__CamScanner.js"
            script_path.write_bytes(script_bytes)
            rows = local_plugin_rows(root)
            manifest = {"local": rows}
            expected_sha = hashlib.sha256(normalized).hexdigest()
            self.assertEqual(rows[0]["scripts"][0]["sha256"], expected_sha)
            self.assertEqual(rows[0]["scripts"][0]["size"], len(normalized))
            manifest_path = plugins / "manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            ps.refresh_plugin_manifests(root)
            refreshed = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(
                refreshed["local"][0]["scripts"][0]["sha256"], expected_sha
            )

            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-27 12:00:00"
            ):
                updates = sync_local_plugin_scripts(root, refreshed)

            self.assertEqual(
                updates,
                [{
                    "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                    "version": "v1",
                    "changed": False,
                }],
            )
            self.assertIn(
                "#!date=2026-01-01 00:00:00",
                plugin_path.read_text(encoding="utf-8"),
            )

    def test_sync_local_plugin_scripts_isolates_bad_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )
            (plugins / "Watermark_remove_ads.lpx").write_text(
                "#!name=今日水印相机去广告\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/WatermarkAux.js\n",
                encoding="utf-8",
            )
            (scripts / "CamScanner__local__CamScanner.js").write_text(
                "console.log('no version');\n", encoding="utf-8"
            )
            (scripts / "WatermarkAux.js").write_text(
                'VERSION = "v1";\nconsole.log("ok");\n', encoding="utf-8"
            )

            updates = sync_local_plugin_scripts(root, None)

            self.assertEqual(updates[0]["file"], "Plugins/Scripts/CamScanner__local__CamScanner.js")
            self.assertIn("error", updates[0])
            self.assertEqual(
                updates[1],
                {
                    "file": "Plugins/Scripts/WatermarkAux.js",
                    "version": "v1",
                    "changed": False,
                },
            )
            self.assertIn(
                "#!date=2026-12-12 11:11:28",
                (plugins / "Watermark_remove_ads.lpx").read_text(encoding="utf-8"),
            )

    def test_local_plugin_rows_rejects_missing_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir(parents=True)
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/Missing.js\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "referenced script missing"):
                local_plugin_rows(root)

    def test_cli_bumps_local_script_version_and_updates_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!desc=test\n"
                "#!tag=功能增强\n"
                "#!icon=https://example.com/CamScanner.png\n"
                "#!date=2026-12-12 11:11:28\n\n"
                "[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )
            old_body = b"console.log('old');\n"
            old_script = b'VERSION = "v1";\n' + old_body
            script_path = scripts / "CamScanner__local__CamScanner.js"
            script_path.write_bytes(old_script)
            (plugins / "manifest.json").write_text(json.dumps({
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": None,
                "local": [{
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "scripts": [{
                        "file": "Plugins/Scripts/CamScanner__local__CamScanner.js",
                        "version": "v1",
                        "body_sha256": hashlib.sha256(old_body).hexdigest(),
                        "sha256": hashlib.sha256(old_script).hexdigest(),
                        "size": len(old_script),
                    }],
                }],
            }, ensure_ascii=False), encoding="utf-8")

            new_body = b"console.log('new');\n"
            script_path.write_bytes(b'VERSION = "v1";\n' + new_body)
            (plugins / "hub-manifest.json").write_text(json.dumps({
                "plugins": [{
                    "name": "扫描全能王会员",
                    "file": "Plugins/CamScanner_unlock.lpx",
                    "date": "2026-12-12 11:11:28",
                    "source": "https://example.com/CamScanner_unlock.lpx",
                    "scripts": [],
                }],
            }, ensure_ascii=False), encoding="utf-8")
            with mock.patch.object(
                plugins_module, "now_beijing", return_value="2026-12-18 12:00:00"
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-appleflow",
                ])

            self.assertEqual(code, 0)
            expected = b'VERSION = "v2";\n' + new_body
            self.assertEqual(script_path.read_bytes(), expected)
            self.assertIn(
                "#!date=2026-12-18 12:00:00",
                (plugins / "CamScanner_unlock.lpx").read_text(encoding="utf-8"),
            )
            hub_snapshot = json.loads(
                (plugins / "hub-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                hub_snapshot["plugins"][0]["date"], "2026-12-18 12:00:00"
            )
            self.assertEqual(
                hub_snapshot["plugins"][0]["scripts"][0]["version"], "v2"
            )
            manifest = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["local"][0]["date"], "2026-12-18 12:00:00")
            script_row = manifest["local"][0]["scripts"][0]
            self.assertEqual(script_row["version"], "v2")
            self.assertEqual(
                script_row["body_sha256"], hashlib.sha256(new_body).hexdigest()
            )
            self.assertEqual(script_row["sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual(script_row["size"], len(expected))

    def test_local_plugin_rows_rejects_non_utf8_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!date=2026-12-12 11:11:28\n\n[Script]\n"
                "http-response ^https://example\\.com "
                "script-path=Plugins/Scripts/CamScanner__local__CamScanner.js\n",
                encoding="utf-8",
            )
            (scripts / "CamScanner__local__CamScanner.js").write_bytes(b"VERSION = \"v1\";\n\xff\n")
            with self.assertRaisesRegex(RuntimeError, "script is not UTF-8"):
                local_plugin_rows(root)

    def test_local_plugin_rows_handles_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "CamScanner_unlock.lpx"
            plugin.write_bytes(b"#!name=Scan\xff\r\n#!desc=bad\r\n")

            rows = local_plugin_rows(root)

            self.assertEqual(len(rows), 1)
            self.assertIn("\ufffd", rows[0]["name"])
            self.assertEqual(rows[0]["file"], "Plugins/CamScanner_unlock.lpx")
            payload = _lf_bytes(plugin)
            self.assertEqual(rows[0]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_skip_hub_tolerates_manifest_without_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            (plugins / "hub-manifest.json").write_text(
                json.dumps({"plugins": []}), encoding="utf-8"
            )

            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-appleflow",
            ])

            self.assertEqual(code, 0)
            manifest = json.loads((plugins / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["hub_manifest"], "Plugins/hub-manifest.json")
            self.assertEqual(manifest["local"], [])
            self.assertNotIn("jdpure_error", manifest)

    def test_skip_all_does_not_create_cache_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-appleflow",
            ])

            self.assertEqual(code, 0)
            self.assertFalse((root / ".cache").exists())
            manifest = json.loads(
                (root / "Plugins" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["local"], [])
            self.assertNotIn("jdpure_error", manifest)

    def test_skip_all_preserves_foreign_manifest_sections_and_clears_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "merged": [{"name": "Keep", "file": "Plugins/Keep_remove_ads.lpx"}],
                "merged_errors": {"Keep_remove_ads.lpx": "previous error"},
                "jdpure_error": "old error",
                "dragonread": {"name": "Old DragonRead"},
                "dragonread_error": "old dragonread error",
                "custom": {"flag": True},
                "local": [{"stale": True}],
            }
            (plugins / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-appleflow",
            ])

            self.assertEqual(code, 0)
            saved = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(saved["merged"], previous["merged"])
            self.assertEqual(saved["merged_errors"], previous["merged_errors"])
            self.assertEqual(saved["custom"], previous["custom"])
            self.assertEqual(saved["local"], [])
            self.assertNotIn("jdpure_error", saved)
            self.assertNotIn("dragonread", saved)
            self.assertNotIn("dragonread_error", saved)

    def test_skip_hub_ignores_historical_stale_and_error_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            (plugins / "hub-manifest.json").write_text(
                json.dumps({
                    "count": 1,
                    "expected": 2,
                    "stale": [HUB_URL],
                    "errors": {"https://example.com/missing.lpx": "timeout"},
                    "plugins": [],
                }),
                encoding="utf-8",
            )

            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-appleflow",
            ])

            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["hub_manifest"], "Plugins/hub-manifest.json")

    def test_jdpure_success_refreshes_hub_snapshot_even_when_appleflow_skipped(self):
        url = "https://example.com/JDPure.lpx"
        hub = json.dumps({
            "lists": [{"name": "上游京东", "url": url, "date": "2026-12-01 00:00:00"}],
            "notice": [],
            "banners": [],
        }).encode()
        new_plugin = (
            "#!name=京东去广告\n"
            "#!desc=new\n"
            "#!tag=去广告\n"
            "#!date=2026-12-18 10:00:00\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "JDPure.lpx"
            plugin.write_text("#!name=Old\n", encoding="utf-8")

            def fake_build(root_arg, cache_arg, base_url):
                plugin.write_text(new_plugin, encoding="utf-8")
                return {
                    "name": "京东去广告",
                    "plugin": "Plugins/JDPure.lpx",
                    "date": "2026-12-18 10:00:00",
                    "scripts": [],
                }

            cache = _Cache(hub=hub, files={url: b"#!name=Upstream\n"})
            with mock.patch(
                "Sources.Core.plugins.HttpCache", return_value=cache
            ), mock.patch(
                "Sources.Core.plugins.build_jdpure_mirror", side_effect=fake_build
            ):
                code = plugins_main([
                    "--root", tmp,
                    "--skip-appleflow",
                    "--base-url", "https://example.com/repo",
                ])

            self.assertEqual(code, 0)
            saved = json.loads(
                (plugins / "hub-manifest.json").read_text(encoding="utf-8")
            )
            row = saved["plugins"][0]
            self.assertEqual(row["name"], "京东去广告")
            self.assertEqual(
                row["sha256"], hashlib.sha256(new_plugin.encode()).hexdigest()
            )

    def test_jdpure_failure_keeps_previous_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            plugin = plugins / "JDPure.lpx"
            script = scripts / "JDPure__hey__JDPure.js"
            plugin.write_text("#!name=京东去广告\n", encoding="utf-8")
            script.write_text("console.log('v20');\n", encoding="utf-8")
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": {"name": "JDPure", "date": "2026-12-14 11:24:39"},
                "local": [],
            }
            (plugins / "manifest.json").write_text(json.dumps(previous), encoding="utf-8")

            with mock.patch(
                "Sources.Core.plugins.build_jdpure_mirror",
                side_effect=ValueError("JDPure: args anchor missing"),
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-appleflow",
                ])

            self.assertEqual(code, 0)
            manifest = json.loads((plugins / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["jdpure"], previous["jdpure"])
            self.assertIn("args anchor missing", manifest["jdpure_error"])
            self.assertEqual(plugin.read_text(encoding="utf-8"), "#!name=京东去广告\n")
            self.assertEqual(script.read_text(encoding="utf-8"), "console.log('v20');\n")

    def test_jdpure_stale_cache_keeps_previous_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "JDPure.lpx"
            plugin.write_text("#!name=京东去广告\n", encoding="utf-8")
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": {"name": "JDPure", "date": "2026-12-14 11:24:39"},
                "local": [],
            }
            (plugins / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False), encoding="utf-8"
            )

            cache = _StaleCache({JDPURE_PLUGIN_URL})
            with mock.patch("Sources.Core.plugins.HttpCache", return_value=cache):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-appleflow",
                ])

            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["jdpure"], previous["jdpure"])
            self.assertIn("stale", manifest["jdpure_error"])
            self.assertEqual(plugin.read_text(encoding="utf-8"), "#!name=京东去广告\n")

    def test_jdpure_mirror_rejects_stale_script_cache(self):
        script_url = (
            "https://raw.githubusercontent.com/Hey-sayiwanna/"
            "Surge-Modules/main/JD/JDPure.v23.js"
        )
        plugin = (
            "#!name=JDPure\n\n[Script]\n"
            f"http-request ^https://x script-path={script_url}\n"
        )
        cache = _StaleCache(
            {script_url},
            files={JDPURE_PLUGIN_URL: plugin.encode(), script_url: b"x\n"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "stale"):
                build_jdpure_mirror(Path(tmp), cache, "https://example.com/repo")

    def test_jdpure_mirror_rejects_non_utf8_upstream_and_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = _Cache(files={JDPURE_PLUGIN_URL: b"#!name=\xff\n"})
            with self.assertRaisesRegex(RuntimeError, "upstream is not UTF-8"):
                build_jdpure_mirror(root, bad, "https://example.com/repo")

            script_url = (
                "https://raw.githubusercontent.com/Hey-sayiwanna/"
                "Surge-Modules/main/JD/JDPure.v23.js"
            )
            plugin = (
                "#!name=JDPure\n\n[Script]\n"
                f"http-request ^https://x script-path={script_url}\n"
            )
            bad_script = _Cache(files={
                JDPURE_PLUGIN_URL: plugin.encode(),
                script_url: b"\xff\n",
            })
            with self.assertRaisesRegex(RuntimeError, "upstream script is not UTF-8"):
                build_jdpure_mirror(root, bad_script, "https://example.com/repo")

    def test_jdpure_mirror_strips_utf8_bom_from_upstream(self):
        script_url = (
            "https://raw.githubusercontent.com/Hey-sayiwanna/"
            "Surge-Modules/main/JD/JDPure.v18.js"
        )
        cache = _Cache(files={
            JDPURE_PLUGIN_URL: b"\xef\xbb\xbf" + JDPURE_PLUGIN.encode(),
            script_url: b"\xef\xbb\xbf" + JDPURE_JS.encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_jdpure_mirror(root, cache, "https://example.com/repo")

            plugin = (root / "Plugins/JDPure.lpx").read_text(encoding="utf-8")
            script = (root / "Plugins/Scripts/JDPure__hey__JDPure.js").read_text(encoding="utf-8")
        self.assertTrue(plugin.startswith("#!name=京东去广告"))
        self.assertNotIn("\ufeff", plugin)
        self.assertTrue(script.startswith('VERSION = "v18";'))
        self.assertNotIn("\ufeff", script)

    def test_jdpure_mirror_normalizes_lone_cr_in_upstream_script(self):
        script_url = (
            "https://raw.githubusercontent.com/Hey-sayiwanna/"
            "Surge-Modules/main/JD/JDPure.v18.js"
        )
        cache = _Cache(files={
            JDPURE_PLUGIN_URL: JDPURE_PLUGIN.encode(),
            script_url: JDPURE_JS.replace("\n", "\r").encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_jdpure_mirror(root, cache, "https://example.com/repo")

            raw = (root / "Plugins/Scripts/JDPure__hey__JDPure.js").read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.startswith(b'VERSION = "v18";\n'))

    def test_jdpure_non_utf8_cli_keeps_previous_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            plugin = plugins / "JDPure.lpx"
            plugin.write_text("#!name=京东去广告\n", encoding="utf-8")
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": {"name": "JDPure", "date": "2026-12-14 11:24:39"},
                "local": [],
            }
            (plugins / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False), encoding="utf-8"
            )

            cache = _Cache(files={JDPURE_PLUGIN_URL: b"#!name=\xff\n"})
            with mock.patch("Sources.Core.plugins.HttpCache", return_value=cache):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-appleflow",
                ])

            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["jdpure"], previous["jdpure"])
            self.assertIn("not UTF-8", manifest["jdpure_error"])
            self.assertEqual(plugin.read_text(encoding="utf-8"), "#!name=京东去广告\n")

    def test_refresh_saved_hub_writes_only_when_changed(self):
        plugin_text = (
            "#!name=番茄小说去广告\n"
            "#!desc=整合版\n"
            "#!tag=去广告\n"
            "#!icon=https://example.com/icon.png\n"
            "#!date=2026-12-18 10:00:00\n\n"
            "[Script]\n"
            "http-request ^https://example\\.com "
            "script-path=https://example.com/repo/Plugins/Scripts/DragonRead__sweliar__empty_ad.js\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (plugins / "DragonRead_remove_ads.lpx").write_text(
                plugin_text, encoding="utf-8"
            )
            (scripts / "DragonRead__sweliar__empty_ad.js").write_text(
                "console.log('v2');\n", encoding="utf-8"
            )
            snapshot = plugins / "hub-manifest.json"
            snapshot.write_text(
                json.dumps({
                    "plugins": [{
                        "name": "旧版",
                        "file": "Plugins/DragonRead_remove_ads.lpx",
                        "sha256": "0" * 64,
                        "date": "old",
                    }],
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            with mock.patch.object(
                plugins_module, "_write_json", wraps=plugins_module._write_json
            ) as write_json:
                plugins_module._refresh_saved_hub(root)
                self.assertEqual(write_json.call_count, 1)

            saved = json.loads(snapshot.read_text(encoding="utf-8"))
            row = saved["plugins"][0]
            self.assertEqual(row["name"], "番茄小说去广告")
            self.assertEqual(
                row["sha256"], hashlib.sha256(plugin_text.encode()).hexdigest()
            )
            self.assertEqual(
                row["scripts"][0]["file"], "Plugins/Scripts/DragonRead__sweliar__empty_ad.js"
            )

            with mock.patch.object(
                plugins_module, "_write_json", wraps=plugins_module._write_json
            ) as write_json:
                plugins_module._refresh_saved_hub(root)
                self.assertEqual(write_json.call_count, 0)

    def test_crlf_local_file_is_hashed_as_lf(self):
        # A Windows checkout converts line endings; the manifest must still
        # record the same hash a Linux CI run would produce.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            (plugins / "CamScanner_unlock.lpx").write_bytes(
                b"#!name=CRLF\r\n#!date=2026-12-13 15:50:00\r\n"
            )

            rows = local_plugin_rows(root)

            payload = b"#!name=CRLF\n#!date=2026-12-13 15:50:00\n"
            self.assertEqual(rows[0]["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(rows[0]["size"], len(payload))


class RepoPluginTests(unittest.TestCase):
    """Guard the plugin files that the daily mirror keeps locally."""

    def test_only_active_plugins_are_present(self):
        plugins = REPO_ROOT / "Plugins"
        active = set(_ACTIVE_PLUGIN_FILENAMES)
        disk = {path.name for path in plugins.glob("*.lpx")}
        self.assertEqual(disk, active)
        snapshot = json.loads(
            (plugins / "hub-manifest.json").read_text(encoding="utf-8")
        )
        hub_files = {Path(row["file"]).name for row in snapshot["plugins"]}
        self.assertEqual(len(hub_files), 26)
        self.assertTrue(hub_files < active)
        self.assertEqual(hub_files | set(plugins_module.LOCAL_FILES), active)

    def test_local_plugin_scripts_exist(self):
        plugins = REPO_ROOT / "Plugins"
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = plugins / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for value in SCRIPT_PATH_RE.findall(text):
                if "/ShuntRules/" in value:
                    script = plugins / "Scripts" / value.rsplit("/", 1)[-1]
                elif value.startswith("Plugins/"):
                    script = REPO_ROOT / value
                else:
                    continue
                self.assertTrue(script.is_file(), f"{name} references missing {value}")

    def test_hub_snapshot_is_stored_once(self):
        # 原始 hub list 不再单独存档，仓库里只有 hub-manifest.json 一份快照。
        plugins = REPO_ROOT / "Plugins"
        self.assertFalse((plugins / "hub.json").exists())

    def test_all_plugin_author_headers_are_normalized(self):
        paths = sorted((REPO_ROOT / "Plugins").glob("*.lpx"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(plugin=path.name):
                text = path.read_text(encoding="utf-8-sig")
                lines = [
                    line for line in text.splitlines()
                    if line.startswith("#!author")
                ]
                self.assertEqual(len(lines), 1, path.name)
                expected = normalize_author_header(lines[0] + "\n").splitlines()[0]
                self.assertEqual(lines[0], expected, path.name)
                self.assertRegex(
                    lines[0],
                    r"^#!author=[^\[\],]+\[[^\[\]]+\]"
                    r"(?:, [^\[\],]+\[[^\[\]]+\])*$",
                )

    def test_manifest_paths_match_exact_disk_case(self):
        def exact(rel: str) -> bool:
            current = REPO_ROOT
            for part in Path(rel).parts:
                if not current.is_dir() or part not in {entry.name for entry in current.iterdir()}:
                    return False
                current = current / part
            return current.is_file()

        manifest = json.loads((REPO_ROOT / "Plugins" / "manifest.json").read_text(encoding="utf-8"))
        snapshot = json.loads((REPO_ROOT / "Plugins" / "hub-manifest.json").read_text(encoding="utf-8"))
        paths = [manifest["hub_manifest"]]
        icon_prefix = DEFAULT_BASE_URL.rstrip("/") + "/"
        for row in manifest.get("local", []):
            paths.append(row["file"])
            paths.extend(script["file"] for script in row.get("scripts", []))
            icon = row.get("icon")
            if icon:
                self.assertTrue(icon.startswith(icon_prefix), icon)
                paths.append(icon[len(icon_prefix):])
        jdpure = manifest.get("jdpure") or {}
        if jdpure.get("plugin"):
            paths.append(jdpure["plugin"])
        paths.extend(script["file"] for script in jdpure.get("scripts", []))
        for key in ("appleflow",):
            generated = manifest.get(key) or {}
            if generated.get("plugin"):
                paths.append(generated["plugin"])
            paths.extend(script["file"] for script in generated.get("scripts", []))
        for row in snapshot.get("plugins", []):
            paths.append(row["file"])
            paths.extend(script["file"] for script in row.get("scripts", []))
        for relative in paths:
            with self.subTest(file=relative):
                self.assertTrue(exact(relative), relative)

    def test_manifest_matches_local_files(self):
        manifest = json.loads((REPO_ROOT / "Plugins" / "manifest.json").read_text(encoding="utf-8"))
        snapshot = json.loads((REPO_ROOT / "Plugins" / "hub-manifest.json").read_text(encoding="utf-8"))
        # The hub list lives only in hub-manifest.json; manifest.json points at it.
        self.assertEqual(manifest["hub_manifest"], "Plugins/hub-manifest.json")
        self.assertNotIn("hub", manifest)
        local = {row["file"]: row for row in manifest.get("local", [])}
        for name in sorted(LOCAL_PLUGINS - {"JDPure.lpx"}):
            path = REPO_ROOT / "Plugins" / name
            if not path.is_file():
                continue
            row = local.get(path.relative_to(REPO_ROOT).as_posix())
            self.assertIsNotNone(row, f"manifest missing local row for {name}")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(path)).hexdigest())
            self.assertEqual(row["size"], len(_lf_bytes(path)))
            for script in row.get("scripts", []):
                script_path = REPO_ROOT / script["file"]
                self.assertTrue(script_path.is_file(), f"manifest references missing {script['file']}")
                payload = _lf_bytes(script_path)
                self.assertEqual(script["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(script["size"], len(payload))

        for key in ("appleflow",):
            generated = manifest.get(key) or {}
            if generated.get("plugin"):
                path = REPO_ROOT / generated["plugin"]
                self.assertTrue(path.is_file(), generated["plugin"])
                payload = _lf_bytes(path)
                self.assertEqual(generated["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(generated["size"], len(payload))
                for script in generated.get("scripts", []):
                    script_path = REPO_ROOT / script["file"]
                    self.assertTrue(script_path.is_file(), script["file"])
                    script_payload = _lf_bytes(script_path)
                    self.assertEqual(
                        script["sha256"], hashlib.sha256(script_payload).hexdigest()
                    )
                    self.assertEqual(script["size"], len(script_payload))

        snapshot_hub = {row["file"]: row for row in (snapshot.get("plugins") or [])}
        for name in sorted(LOCAL_OVERRIDES):
            path = REPO_ROOT / "Plugins" / name
            if not path.is_file():
                continue
            row = snapshot_hub.get(path.relative_to(REPO_ROOT).as_posix())
            self.assertIsNotNone(row, f"hub snapshot missing {name}")
            self.assertEqual(row["sha256"], hashlib.sha256(_lf_bytes(path)).hexdigest())
            self.assertEqual(row["size"], len(_lf_bytes(path)))
            for script in row.get("scripts", []):
                script_path = REPO_ROOT / script["file"]
                self.assertTrue(script_path.is_file(), f"manifest references missing {script['file']}")
                self.assertEqual(script["sha256"], hashlib.sha256(_lf_bytes(script_path)).hexdigest())

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_scripts_parse_with_node(self):
        script_dir = REPO_ROOT / "Plugins" / "Scripts"
        if not script_dir.is_dir():
            self.skipTest("no local scripts")
        for path in sorted(script_dir.glob("*.js")):
            with self.subTest(script=path.name):
                result = subprocess.run(
                    ["node", "--check", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
