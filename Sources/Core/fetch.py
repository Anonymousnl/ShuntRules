"""HTTP fetching with on-disk caching, retries and stale fallback."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

USER_AGENT = "clash.meta"
RAW_RE = re.compile(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$")


@dataclass
class FetchResult:
    data: bytes
    stale: bool = False
    status: int = 200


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
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.retries = retries
        self.workers = workers
        self.user_agent = user_agent
        self.offline = offline
        self.max_age = max_age

    def _paths(self, url: str) -> tuple[Path, Path]:
        key = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / f"{key}.json", self.cache_dir / f"{key}.body"

    def _read_cache(self, url: str) -> tuple[dict, bytes] | None:
        meta_path, body_path = self._paths(url)
        if not meta_path.exists() or not body_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return meta, body_path.read_bytes()

    def _write_cache(self, url: str, data: bytes, headers, mirror: str | None = None) -> None:
        meta_path, body_path = self._paths(url)
        meta_path.write_text(
            json.dumps(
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
            ),
            encoding="utf-8",
        )
        body_path.write_bytes(data)

    def _download(self, url: str, headers: dict[str, str]) -> tuple[bytes, object, int]:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            data = response.read()
            if response.headers.get("Content-Encoding", "").lower() == "gzip":
                data = gzip.decompress(data)
            return data, response.headers, getattr(response, "status", 200)

    @staticmethod
    def _mirrors(url: str) -> list[str]:
        match = RAW_RE.match(url)
        if match:
            owner, repo, ref, path = match.groups()
            return [
                f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{path}",
                f"https://ghproxy.net/{url}",
            ]
        if url.startswith("https://gitlab.com/SukkaW/ruleset.skk.moe/-/raw/master/List/"):
            return [url.replace("https://gitlab.com/SukkaW/ruleset.skk.moe/-/raw/master/List/", "https://ruleset.skk.moe/List/")]
        return []

    def fetch(self, url: str) -> FetchResult:
        cached = self._read_cache(url)
        if self.offline:
            if cached:
                return FetchResult(cached[1], stale=False, status=0)
            raise RuntimeError(f"offline cache miss: {url}")
        if cached and self.max_age:
            fetched_at = int(cached[0].get("fetched_at") or 0)
            if time.time() - fetched_at <= self.max_age:
                return FetchResult(cached[1], status=200)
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
                data, response_headers, status = self._download(url, headers)
                self._write_cache(url, data, response_headers)
                return FetchResult(data, status=status)
            except urllib.error.HTTPError as error:
                if error.code == 304 and cached:
                    return FetchResult(cached[1], status=304)
                last_error = error
                if error.code in {400, 401, 403, 404, 410}:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                last_error = error
            if attempt + 1 < self.retries:
                time.sleep(0.8 * (attempt + 1))

        for mirror in self._mirrors(url):
            try:
                data, response_headers, status = self._download(
                    mirror, {"User-Agent": self.user_agent, "Accept-Encoding": "gzip"}
                )
                self._write_cache(url, data, response_headers, mirror=mirror)
                return FetchResult(data, status=status)
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as error:
                last_error = error

        if cached:
            return FetchResult(cached[1], stale=True, status=0)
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
                text = archive.read(path).decode("utf-8")
            except KeyError as error:
                raise RuntimeError(f"v2fly include missing: {name}") from error
            chunks = [text]
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("include:"):
                    child = stripped.split(":", 1)[1].strip().split()[0]
                    if child:
                        chunks.append(load(child, depth + 1))
            cache[name] = "\n".join(chunks)
            return cache[name]

        return load(entry)
