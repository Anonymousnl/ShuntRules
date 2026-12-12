"""Mirror the kelee plugin hub and build the JDPure mirror."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .fetch import HttpCache
from .jdpure import PLUGIN_URL, build_jdpure, parse_header, script_urls, write_jdpure

HUB_URL = "https://hub.kelee.one/list.json"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
# Hand-maintained plugins that must survive the hub prune.
LOCAL_PLUGINS = {"JDPure.lpx", "CamScanner_unlock.lpx", "Watermark_remove_ads.lpx"}
LOCAL_SCRIPT_RE = re.compile(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)")


def _filename(url: str) -> str:
    path = urlparse(url).path
    name = unquote(path.rsplit("/", 1)[-1]) or "plugin.lpx"
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    if not name.lower().endswith(".lpx"):
        name += ".lpx"
    return name


def plugin_url(item: dict) -> str | None:
    raw = str(item.get("url") or "")
    if raw.startswith("loon://import"):
        query = parse_qs(urlparse(raw).query)
        values = query.get("plugin") or []
        return values[0] if values else None
    if raw.startswith(("http://", "https://")):
        return raw
    return None


def local_plugin_rows(root: Path) -> list[dict]:
    """Describe hand-maintained plugins that are not part of the hub."""
    rows = []
    plugin_dir = root / "Plugins"
    script_dir = plugin_dir / "Scripts"
    for name in sorted(LOCAL_PLUGINS - {"JDPure.lpx"}):
        path = plugin_dir / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        header, _ = parse_header(text)
        scripts = []
        for script_name in sorted(set(LOCAL_SCRIPT_RE.findall(text))):
            script_path = script_dir / script_name
            if not script_path.is_file():
                continue
            data = script_path.read_bytes()
            scripts.append({
                "file": script_path.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            })
        payload = path.read_bytes()
        rows.append({
            "name": header.get("name", path.stem),
            "desc": header.get("desc", ""),
            "tag": [header["tag"]] if header.get("tag") else [],
            "icon": header.get("icon", ""),
            "date": header.get("date", ""),
            "source": "local",
            "file": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
            "scripts": scripts,
        })
    return rows


def mirror_hub(root: Path, cache: HttpCache, hub_json: Path | None = None) -> dict:
    try:
        result = cache.fetch(HUB_URL)
        raw = result.data
    except Exception:
        if hub_json is None:
            raise
        raw = Path(hub_json).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    items = data.get("lists") or []
    out_dir = root / "Plugins"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "hub.json").write_bytes(raw)

    jobs: dict[str, list[dict]] = {}
    for item in items:
        url = plugin_url(item)
        if not url:
            continue
        jobs.setdefault(url, []).append(item)

    def download(url: str) -> tuple[str, bytes | Exception]:
        try:
            return url, cache.fetch(url).data
        except Exception as error:  # noqa: BLE001
            return url, error

    downloaded: dict[str, bytes] = {}
    errors: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=cache.workers) as pool:
        futures = [pool.submit(download, url) for url in jobs]
        for future in as_completed(futures):
            url, payload = future.result()
            if isinstance(payload, Exception):
                errors[url] = str(payload)
            else:
                downloaded[url] = payload

    used: dict[str, str] = {}
    rows = []
    for url, payload in downloaded.items():
        name = _filename(url)
        if name in used and used[name] != url:
            digest = hashlib.sha256(url.encode()).hexdigest()[:8]
            name = f"{Path(name).stem}-{digest}{Path(name).suffix}"
        used[name] = url
        (out_dir / name).write_bytes(payload)
        for item in jobs[url]:
            rows.append({
                "name": item.get("name", ""),
                "desc": item.get("desc", ""),
                "tag": item.get("tag", []),
                "icon": item.get("icon", ""),
                "date": item.get("date", ""),
                "author": item.get("author", []),
                "source": url,
                "file": f"Plugins/{name}",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
            })

    # Remove previously mirrored files that are no longer referenced. Keep
    # hand-maintained plugins such as JDPure and the two custom plugins.
    referenced = {f"Plugins/{name}" for name in used}
    for path in out_dir.iterdir():
        if not path.is_file() or path.suffix.lower() != ".lpx":
            continue
        if f"Plugins/{path.name}" in referenced or path.name in LOCAL_PLUGINS:
            continue
        path.unlink()

    manifest = {
        "hub": HUB_URL,
        "notice": data.get("notice", ""),
        "banners": data.get("banners", []),
        "count": len(rows),
        "expected": len(items),
        "unique_plugins": len(downloaded),
        "errors": errors,
        "plugins": sorted(rows, key=lambda row: str(row["name"])),
    }
    (out_dir / "hub-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def build_jdpure_mirror(root: Path, cache: HttpCache, base_url: str) -> dict:
    upstream = cache.fetch(PLUGIN_URL).data.decode("utf-8")
    urls = script_urls(upstream)
    if not urls:
        raise RuntimeError("JDPure: no script-path found upstream")
    scripts: dict[str, str] = {}
    upstream_urls: dict[str, str] = {}
    for url in urls:
        name = url.rsplit("/", 1)[-1]
        scripts[name] = cache.fetch(url).data.decode("utf-8")
        upstream_urls[name] = url
    local_path = root / "Plugins" / "JDPure.lpx"
    local = local_path.read_text(encoding="utf-8") if local_path.exists() else None
    script_dir = root / "Plugins" / "Scripts"
    local_scripts = {
        path.name: path.read_text(encoding="utf-8")
        for path in script_dir.glob("JDPure*.js")
    } if script_dir.exists() else {}
    result = build_jdpure(
        upstream,
        scripts,
        base_url=base_url,
        local_plugin=local,
        local_scripts=local_scripts,
    )
    manifest = write_jdpure(root, result, scripts, upstream_urls)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--skip-hub", action="store_true")
    parser.add_argument("--skip-jdpure", action="store_true")
    parser.add_argument("--hub-json", type=Path, help="local fallback copy of hub list.json")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    cache = HttpCache(root / ".cache" / "http", timeout=30, retries=3, workers=12, user_agent="clash.meta", max_age=3600)
    manifest_path = root / "Plugins" / "manifest.json"
    manifest = {"hub": None, "jdpure": None, "local": []}
    if manifest_path.exists():
        try:
            previous = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["hub"] = previous.get("hub")
            manifest["jdpure"] = previous.get("jdpure")
        except (OSError, ValueError):
            pass
    if not args.skip_hub:
        manifest["hub"] = mirror_hub(root, cache, args.hub_json)
        print(f"hub: {manifest['hub']['count']} entries, {manifest['hub']['unique_plugins']} files, {len(manifest['hub']['errors'])} errors")
    if not args.skip_jdpure:
        manifest["jdpure"] = build_jdpure_mirror(root, cache, args.base_url)
        print(f"JDPure: {manifest['jdpure']['plugin']} date={manifest['jdpure']['date']} scripts={len(manifest['jdpure']['scripts'])}")
    manifest["local"] = local_plugin_rows(root)
    print(f"local: {len(manifest['local'])} plugin(s)")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    if manifest["hub"] and (manifest["hub"]["errors"] or manifest["hub"]["count"] != manifest["hub"].get("expected", manifest["hub"]["count"])):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
