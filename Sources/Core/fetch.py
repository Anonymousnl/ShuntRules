"""HTTP fetching with on-disk caching, retries and stale fallback."""
from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

USER_AGENT = "clash.meta"
RAW_RE = re.compile(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(.+)$")
SKK_LIST = "https://gitlab.com/SukkaW/ruleset.skk.moe/-/raw/master/List/"
SKK_MIRROR = "https://ruleset.skk.moe/List/"
# Transport failures worth a retry: DNS, TLS, timeouts, truncated responses and
# broken gzip bodies. Local cache write errors are deliberately excluded.
NETWORK_ERRORS = (
    urllib.error.URLError,
    TimeoutError,
    OSError,
    EOFError,
    zlib.error,
    http.client.HTTPException,
)


def _atomic_write(path: Path, data: bytes) -> None:
    try:
        unchanged = path.read_bytes() == data
    except OSError:
        unchanged = False
    if unchanged:
        return
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


@dataclass
class FetchResult:
    data: bytes
    stale: bool = False


def _fetched_at(meta: dict) -> int:
    try:
        return int(meta.get("fetched_at") or 0)
    except (TypeError, ValueError):
        return 0


class HttpCache:
    def __init__(
        self,
        cache_dir: Path,
        *,
        timeout: int = 30,
        retries: int = 3,
        workers: int = 12,
        user_agent: str = USER_AGENT,
        offline: bool = False,
        max_age: int = 0,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        if not offline:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.retries = retries
        self.workers = workers
        self.user_agent = user_agent
        self.offline = offline
        self.max_age = max_age
        # A build reuses one cache across categories; memoize both results and
        # failures so the same source is not downloaded or retried repeatedly.
        self._memo: dict[str, FetchResult] = {}
        self._errors: dict[str, Exception] = {}

    def _paths(self, url: str) -> tuple[Path, Path]:
        key = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / f"{key}.json", self.cache_dir / f"{key}.body"

    def _read_cache(self, url: str) -> tuple[dict, bytes] | None:
        meta_path, body_path = self._paths(url)
        if not meta_path.exists() or not body_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            body = body_path.read_bytes()
        except (OSError, ValueError):
            return None
        if not isinstance(meta, dict):
            return None
        # A write interrupted between the metadata and body files would leave a
        # body that no longer matches the recorded hash; treat it as a miss
        # instead of silently building rules from a truncated download. A
        # metadata file without a hash also cannot prove body integrity, so it
        # is a miss rather than a free pass.
        expected = meta.get("sha256")
        if not isinstance(expected, str) or not expected:
            return None
        if hashlib.sha256(body).hexdigest() != expected:
            return None
        return meta, body

    def _write_cache(self, url: str, data: bytes, headers, mirror: str | None = None) -> None:
        meta_path, body_path = self._paths(url)
        meta = json.dumps(
            {
                "url": url,
                "mirror": mirror,
                "etag": headers.get("ETag"),
                "last_modified": headers.get("Last-Modified"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "fetched_at": int(time.time()),
            },
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        # Write body first, metadata last. If interrupted in between, the hash
        # check in _read_cache rejects the mismatched pair instead of trusting
        # new metadata over an old/truncated body.
        _atomic_write(body_path, data)
        _atomic_write(meta_path, meta)

    def _touch_cache(self, url: str, meta: dict) -> None:
        """Refresh ``fetched_at`` after a 304 so ``max_age`` covers revalidation."""
        meta_path, _ = self._paths(url)
        refreshed = dict(meta)
        refreshed["fetched_at"] = int(time.time())
        _atomic_write(
            meta_path,
            json.dumps(refreshed, ensure_ascii=False, indent=2).encode("utf-8"),
        )

    def _download(self, url: str, headers: dict[str, str]) -> tuple[bytes, object]:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            data = response.read()
            if response.headers.get("Content-Encoding", "").lower() == "gzip":
                data = gzip.decompress(data)
            return data, response.headers

    @staticmethod
    def _mirrors(url: str) -> list[str]:
        match = RAW_RE.match(url)
        if match:
            owner, repo, tail = match.groups()
            for prefix in ("refs/heads/", "refs/tags/"):
                if tail.startswith(prefix):
                    tail = tail[len(prefix):]
                    break
            ref, separator, path = tail.partition("/")
            if separator and ref and path:
                return [
                    f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{path}",
                    f"https://ghproxy.net/{url}",
                ]
        if url.startswith(SKK_LIST):
            return [SKK_MIRROR + url[len(SKK_LIST):]]
        return []

    def fetch(self, url: str) -> FetchResult:
        if url in self._memo:
            return self._memo[url]
        error = self._errors.get(url)
        if error is not None:
            raise error
        try:
            result = self._fetch(url)
        except Exception as error:
            self._errors[url] = error
            raise
        self._memo[url] = result
        return result

    def _fetch(self, url: str) -> FetchResult:
        cached = self._read_cache(url)
        if self.offline:
            if cached:
                return FetchResult(cached[1])
            raise RuntimeError(f"offline cache miss: {url}")
        if cached and self.max_age:
            fetched_at = _fetched_at(cached[0])
            age = time.time() - fetched_at
            if 0 <= age <= self.max_age:
                return FetchResult(cached[1])
        headers = {"User-Agent": self.user_agent, "Accept-Encoding": "gzip"}
        if cached:
            meta, _ = cached
            if meta.get("etag"):
                headers["If-None-Match"] = str(meta["etag"])
            if meta.get("last_modified"):
                headers["If-Modified-Since"] = str(meta["last_modified"])

        last_error: Exception | None = None
        for attempt in range(self.retries):
            try:
                data, response_headers = self._download(url, headers)
            except urllib.error.HTTPError as error:
                if error.code == 304 and cached:
                    # Upstream confirmed the cached body; treat the entry as
                    # freshly validated so max_age skips the next revalidation.
                    try:
                        self._touch_cache(url, cached[0])
                    except OSError:
                        pass
                    return FetchResult(cached[1])
                last_error = error
                if error.code in {400, 401, 403, 404, 410}:
                    break
            except NETWORK_ERRORS as error:
                last_error = error
            else:
                # Cache write failures are local disk errors, not transport
                # failures; let them surface instead of retrying/mirroring or
                # silently downgrading to stale cache.
                self._write_cache(url, data, response_headers)
                return FetchResult(data)
            if attempt + 1 < self.retries:
                time.sleep(0.8 * (attempt + 1))

        for mirror in self._mirrors(url):
            try:
                data, response_headers = self._download(
                    mirror, {"User-Agent": self.user_agent, "Accept-Encoding": "gzip"}
                )
            except NETWORK_ERRORS as error:
                last_error = error
                continue
            self._write_cache(url, data, response_headers, mirror=mirror)
            return FetchResult(data)

        if cached:
            return FetchResult(cached[1], stale=True)
        raise RuntimeError(f"GET {url} failed: {last_error}")

    def fetch_many(self, urls: list[str]) -> dict[str, FetchResult | Exception]:
        results: dict[str, FetchResult | Exception] = {}
        unique = list(dict.fromkeys(urls))
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(self.fetch, url): url for url in unique}
            for future in as_completed(futures):
                url = futures[future]
                try:
                    results[url] = future.result()
                except Exception as error:  # noqa: BLE001
                    results[url] = error
        return results


def read_v2ray_tree(zip_bytes: bytes, entry: str) -> str:
    """Expand a v2fly domain-list entry from a repository zip."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        names = archive.namelist()
        data_prefix = next(
            (name[: name.index("data/") + len("data/")] for name in names if "/data/" in name),
            None,
        )
        if data_prefix is None:
            raise RuntimeError("v2fly zip has no data/ directory")

        cache: dict[str, str] = {}

        def load(name: str, depth: int = 0) -> str:
            if depth > 8:
                raise RuntimeError(f"v2fly include depth exceeded at {name}")
            if name in cache:
                return cache[name]
            path = f"{data_prefix}{name}"
            try:
                text = archive.read(path).decode("utf-8").removeprefix("\ufeff")
            except KeyError as error:
                raise RuntimeError(f"v2fly include missing: {name}") from error
            chunks = [text]
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("include:"):
                    parts = stripped.split(":", 1)[1].split("#", 1)[0].split()
                    if parts:
                        chunks.append(load(parts[0], depth + 1))
            cache[name] = "\n".join(chunks)
            return cache[name]

        return load(entry)
