"""Mirror the Loon.lcf referenced hub plugins and build JDPure / AppleFlow."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .build import now_beijing
from .appleflow import PLUGIN_FILENAME as APPLEFLOW_PLUGIN_FILENAME
from .appleflow import build_appleflow_mirror
from .fetch import USER_AGENT, HttpCache
from .plugin_utils import (
    ACTIVE_PLUGIN_FILENAMES,
    AUTHOR_FALLBACK_LINK,
    fresh_payload as _fresh_payload,
    normalize_author_header as _normalize_author_header,
    normalize_homepage_header as _normalize_homepage_header,
    normalize_author_value,
    normalize_newlines,
    parse_author_entries,
    read_json as _read_json,
    read_lf_bytes as _local_bytes,
    sha256 as _sha256,
    write_bytes_if_changed,
    write_json_if_changed,
)
from .script_version import sync_version, version_fields
from .jdpure import (
    PLUGIN_URL,
    build_jdpure,
    local_script_name,
    parse_header,
    script_urls,
    script_version,
    write_jdpure,
)
from .plugin_merge import (
    MERGED_HUB_OVERRIDES,
    RETIRED_PLUGIN_FILENAMES,
)
from .plugin_scripts import LOCAL_SCRIPT_RE, _active_asset_text

HUB_URL = "https://hub.kelee.one/list.json"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
# Local and generated plugins that must survive the hub prune.
LOCAL_PLUGINS = {
    "JDPure.lpx",
    "CamScanner_unlock.lpx",
    "Watermark_remove_ads.lpx",
}
# Hub plugins that are customized locally (merged plugins, including
# DragonRead from sweliar/loon-fanqie-adblock and QQMusic from msdogo, are rebuilt by plugin_merge.py).
# The mirror keeps the local file (and reports its hash) instead of overwriting
# it with the upstream copy.
LOCAL_OVERRIDES = set(MERGED_HUB_OVERRIDES)
# Standalone upstream plugins converted by a local builder (not present in the
# kelee hub list, so they are neither hub rows nor local plugin table rows).
GENERATED_PLUGINS = {APPLEFLOW_PLUGIN_FILENAME}
# Every plugin whose local copy outranks the hub.
LOCAL_FILES = LOCAL_PLUGINS | LOCAL_OVERRIDES | GENERATED_PLUGINS
LOCAL_FILE_CASEFOLD = {name.casefold(): name for name in LOCAL_FILES}
# The hub list is written to its own file; manifest.json only points at it so
# the two never drift apart and the 200 KB snapshot is not stored twice.
HUB_MANIFEST = "hub-manifest.json"


def _hub_count(hub: dict) -> int:
    count = hub.get("count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count
    plugins = hub.get("plugins")
    return len(plugins) if isinstance(plugins, list) else 0


def _write_bytes(path: Path, data: bytes) -> None:
    write_bytes_if_changed(path, data)


def _write_json(path: Path, data: dict) -> None:
    write_json_if_changed(path, data)


def _normalize_author_payload(payload: bytes) -> bytes:
    """Canonicalize author/homepage headers and store UTF-8 LF without BOM."""
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        return payload
    normalized = _normalize_homepage_header(_normalize_author_header(text))
    normalized = normalize_newlines(normalized)
    encoded = normalized.encode("utf-8")
    return payload if payload == encoded else encoded


def _refresh_saved_hub(root: Path) -> None:
    """Refresh local override rows in the stored hub snapshot without fetching."""
    snapshot_path = root / "Plugins" / HUB_MANIFEST
    snapshot = _read_json(snapshot_path)
    if not snapshot:
        return
    refreshed = refresh_hub_overrides(root, snapshot)
    if refreshed is not snapshot and refreshed != snapshot:
        _write_json(snapshot_path, refreshed)


def _local_file_name(name: str) -> str | None:
    return LOCAL_FILE_CASEFOLD.get(name.casefold())


def _file_meta(data: bytes) -> dict:
    """Hash and size of a file as every plugin manifest records them."""
    return {"sha256": _sha256(data), "size": len(data)}


def _scripts_for(root: Path, text: str) -> list[dict]:
    """Describe local script files referenced by a plugin."""
    script_dir = root / "Plugins" / "Scripts"
    scripts = []
    for script_name in sorted(set(LOCAL_SCRIPT_RE.findall(_active_asset_text(text)))):
        script_path = script_dir / script_name
        if not script_path.is_file():
            raise RuntimeError(
                f"referenced script missing: Plugins/Scripts/{script_name}"
            )
        payload = _local_bytes(script_path)
        try:
            script_text = payload.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise RuntimeError(
                f"script is not UTF-8: Plugins/Scripts/{script_name}: {error}"
            ) from error
        fields = version_fields(script_text)
        normalized_payload = script_text.encode("utf-8")
        scripts.append({
            "file": script_path.relative_to(root).as_posix(),
            **fields,
            **_file_meta(normalized_payload),
        })
    return scripts


def _with_local_metadata(row: dict, root: Path, path: Path, text: str, header: dict) -> dict:
    """Refresh a manifest row from the local plugin file."""
    updated = dict(row)
    updated["file"] = path.relative_to(root).as_posix()
    updated["name"] = header.get("name") or path.stem
    updated["desc"] = header.get("desc", "")
    updated["icon"] = header.get("icon", "")
    updated["date"] = header.get("date", "")
    updated["tag"] = [header["tag"]] if header.get("tag") else []
    if header.get("author"):
        author_value = normalize_author_value(header["author"])
        updated["author"] = [
            {"name": name, "homepage": link or AUTHOR_FALLBACK_LINK}
            for name, link in parse_author_entries(author_value)
        ]
    else:
        updated["author"] = []
    updated.update(_file_meta(_local_bytes(path)))
    updated["scripts"] = _scripts_for(root, text)
    return updated


def _filename(url: str) -> str:
    path = urlparse(url).path
    name = unquote(path.rsplit("/", 1)[-1]) or "plugin.lpx"
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    if not name.lower().endswith(".lpx"):
        name += ".lpx"
    return name


def _unique_filename(url: str, used: dict[str, str]) -> str:
    base = _filename(url)

    def collides(candidate: str) -> bool:
        folded = candidate.casefold()
        return any(
            existing.casefold() == folded and existing_url != url
            for existing, existing_url in used.items()
        )

    name = base
    if collides(name):
        stem, suffix = Path(base).stem, Path(base).suffix
        digest = _sha256(url.encode())[:8]
        name = f"{stem}-{digest}{suffix}"
        counter = 2
        while collides(name):
            name = f"{stem}-{digest}-{counter}{suffix}"
            counter += 1
    return name


def plugin_url(item: dict) -> str | None:
    raw = str(item.get("url") or "").strip()
    if raw.startswith("loon://import"):
        query = parse_qs(urlparse(raw).query)
        values = query.get("plugin") or []
        candidate = values[0].strip() if values else ""
        # The hub list is untrusted input: never hand a file:// or other
        # non-HTTP scheme to urllib just because it was wrapped in loon://.
        return candidate if candidate.startswith(("http://", "https://")) else None
    if raw.startswith(("http://", "https://")):
        return raw
    return None


def local_plugin_rows(root: Path) -> list[dict]:
    """Describe local plugins that are not part of the hub."""
    rows = []
    plugin_dir = root / "Plugins"
    for name in sorted(LOCAL_PLUGINS - {"JDPure.lpx"}):
        path = plugin_dir / name
        if not path.is_file():
            continue
        payload = _local_bytes(path)
        text = payload.decode("utf-8", "replace")
        header, _ = parse_header(text)
        rows.append({
            "name": header.get("name") or path.stem,
            "desc": header.get("desc", ""),
            "tag": [header["tag"]] if header.get("tag") else [],
            "icon": header.get("icon", ""),
            "date": header.get("date", ""),
            "source": "local",
            "file": path.relative_to(root).as_posix(),
            **_file_meta(payload),
            "scripts": _scripts_for(root, text),
        })
    return rows


def _script_changed_since(synced, previous: dict | None) -> bool:
    """Whether a script differs from its manifest row even if VERSION was bumped by hand."""
    if not isinstance(previous, dict):
        return False
    previous_body = previous.get("body_sha256")
    if isinstance(previous_body, str) and previous_body:
        if previous_body != synced.body_sha256:
            return True
    previous_sha = previous.get("sha256")
    if isinstance(previous_sha, str) and previous_sha:
        full_hash = _sha256(synced.text.encode("utf-8"))
        return full_hash != previous_sha
    return False


def sync_local_plugin_scripts(root: Path, previous: dict | None = None) -> list[dict]:
    """Bump VERSION for scripts owned by hand-maintained local plugins."""
    previous_rows: dict[str, dict] = {}
    if isinstance(previous, dict):
        local_rows = previous.get("local")
        if isinstance(local_rows, list):
            for row in local_rows:
                if not isinstance(row, dict) or not isinstance(row.get("scripts"), list):
                    continue
                for script_row in row["scripts"]:
                    if isinstance(script_row, dict) and isinstance(script_row.get("file"), str):
                        previous_rows[script_row["file"]] = script_row

    updates = []
    for name in sorted(LOCAL_PLUGINS - {"JDPure.lpx"}):
        plugin_path = root / "Plugins" / name
        if not plugin_path.is_file():
            continue
        try:
            plugin_text = _local_bytes(plugin_path).decode("utf-8-sig", "replace")
        except OSError as error:
            updates.append({"file": f"Plugins/{name}", "error": str(error)})
            continue
        plugin_changed = False
        for script_name in sorted(
            set(LOCAL_SCRIPT_RE.findall(_active_asset_text(plugin_text)))
        ):
            relative = f"Plugins/Scripts/{script_name}"
            script_path = root / relative
            if not script_path.is_file():
                updates.append({"file": relative, "error": "script file missing"})
                continue
            previous_row = previous_rows.get(relative)
            try:
                text = _local_bytes(script_path).decode("utf-8-sig")
                synced = sync_version(text, previous_row)
            except (OSError, UnicodeDecodeError, ValueError) as error:
                updates.append({"file": relative, "error": str(error)})
                continue
            if synced.changed:
                _write_bytes(script_path, synced.text.encode("utf-8"))
            if synced.changed or _script_changed_since(synced, previous_row):
                plugin_changed = True
            updates.append({
                "file": relative,
                "version": synced.version,
                "changed": synced.changed,
            })
        if plugin_changed:
            stamp = now_beijing()
            refreshed, count = re.subn(
                r"(?m)^#!date=.*$", f"#!date={stamp}", plugin_text, count=1
            )
            if count and refreshed != plugin_text:
                _write_bytes(plugin_path, refreshed.encode("utf-8"))
    return updates


def refresh_hub_overrides(root: Path, hub: dict | None) -> dict | None:
    """Refresh hub rows backed by local files without fetching the hub list."""
    if not isinstance(hub, dict) or not hub:
        return hub
    plugins = hub.get("plugins")
    if not isinstance(plugins, list):
        return hub
    root_resolved = root.resolve()
    plugin_dir = (root / "Plugins").resolve()
    rows = []
    changed = False
    for row in plugins:
        if not isinstance(row, dict):
            rows.append(row)
            continue
        rel = str(row.get("file") or "")
        name = Path(rel).name
        if name in RETIRED_PLUGIN_FILENAMES:
            # Retired hub files are merged into JDPure and must not remain in
            # the snapshot pointing at missing files.
            changed = True
            continue
        candidate = root / rel
        try:
            candidate.resolve().relative_to(root_resolved)
            in_plugin_dir = candidate.parent.resolve() == plugin_dir
        except (OSError, ValueError):
            rows.append(row)
            continue
        if not in_plugin_dir:
            rows.append(row)
            continue
        canonical = _local_file_name(name)
        if canonical is None:
            rows.append(row)
            continue
        path = root / "Plugins" / canonical
        if not path.is_file():
            rows.append(row)
            continue
        text = _local_bytes(path).decode("utf-8", "replace")
        header, _ = parse_header(text)
        if not header:
            rows.append(row)
            continue
        updated = _with_local_metadata(row, root, path, text, header)
        if updated != row:
            rows.append(updated)
            changed = True
        else:
            rows.append(row)
    if changed:
        hub = dict(hub)
        hub["plugins"] = rows
        if "count" in hub:
            hub["count"] = len(rows)
        if "expected" in hub:
            hub["expected"] = len(rows)
    return hub


def _hub_items(data: dict) -> list[dict]:
    """Plugin entries from either the hub list or a previous hub-manifest.

    The raw hub list is no longer mirrored separately: ``hub-manifest.json``
    already carries one row per plugin, so a failed fetch can fall back to it
    and the repository stores the 200 KB snapshot only once.
    """
    lists = data.get("lists")
    if isinstance(lists, list):
        if not all(isinstance(item, dict) for item in lists):
            raise RuntimeError("hub list contains invalid plugin entries")
        return list(lists)
    rows = data.get("plugins")
    if not isinstance(rows, list):
        return []
    items = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("source"), str)
            or not row["source"].strip()
        ):
            raise RuntimeError("hub snapshot contains invalid plugin entries")
        items.append({
            "name": row.get("name", ""),
            "desc": row.get("desc", ""),
            "tag": row.get("tag", []),
            "icon": row.get("icon", ""),
            "date": row.get("date", ""),
            "author": row.get("author", []),
            "url": row["source"],
        })
    return items


def _parse_hub_items(raw: bytes) -> tuple[list[dict], dict]:
    try:
        data = json.loads(raw.decode("utf-8").removeprefix("\ufeff"))
    except (UnicodeDecodeError, ValueError) as error:
        raise RuntimeError(f"invalid hub list: {error}") from error
    if not isinstance(data, dict):
        raise RuntimeError("hub list is not a JSON object")
    items = _hub_items(data)
    if not items:
        # A syntactically valid but empty list is not a successful sync: the
        # prune below would otherwise delete every mirrored plugin.
        raise RuntimeError("hub list contains no plugins")
    return items, data


def _hub_jobs(items: list[dict], *, require_all: bool = False) -> dict[str, list[dict]]:
    jobs: dict[str, list[dict]] = {}
    missing = 0
    for item in items:
        url = plugin_url(item)
        if not url:
            missing += 1
            continue
        jobs.setdefault(url, []).append(item)
    if not jobs:
        raise RuntimeError("hub list contains no plugin URLs")
    if require_all and missing:
        raise RuntimeError(f"hub list has {missing} item(s) without plugin URLs")
    return jobs


def _hub_item_filename(item: dict) -> str:
    url = plugin_url(item) or ""
    return Path(unquote(urlparse(url).path)).name


def _filter_retired_items(items: list[dict]) -> list[dict]:
    return [
        item
        for item in items
        if _hub_item_filename(item) not in RETIRED_PLUGIN_FILENAMES
    ]


def _filter_active_items(items: list[dict]) -> list[dict]:
    """Keep only plugins referenced by the desktop Loon.lcf."""
    active = ACTIVE_PLUGIN_FILENAMES
    if active is None:
        return items
    names = {name.casefold() for name in active}
    return [
        item
        for item in items
        if _hub_item_filename(item).casefold() in names
    ]


def mirror_hub(root: Path, cache: HttpCache, hub_json: Path | None = None) -> dict:
    stale: set[str] = set()
    if hub_json is not None:
        try:
            hub_result = cache.fetch(HUB_URL)
            items, data = _parse_hub_items(hub_result.data)
            items = _filter_active_items(_filter_retired_items(items))
            jobs = _hub_jobs(items, require_all=True)
        except Exception:
            items, data = _parse_hub_items(Path(hub_json).read_bytes())
            items = _filter_active_items(_filter_retired_items(items))
            jobs = _hub_jobs(items)
        else:
            if getattr(hub_result, "stale", False):
                stale.add(HUB_URL)
    else:
        hub_result = cache.fetch(HUB_URL)
        items, data = _parse_hub_items(hub_result.data)
        items = _filter_active_items(_filter_retired_items(items))
        jobs = _hub_jobs(items)
        if getattr(hub_result, "stale", False):
            stale.add(HUB_URL)
    if not items:
        raise RuntimeError("hub list contains no active plugins")
    out_dir = root / "Plugins"
    out_dir.mkdir(parents=True, exist_ok=True)
    snapshot_path = out_dir / HUB_MANIFEST

    def download(url: str) -> tuple[str, bytes | Exception, bool]:
        try:
            result = cache.fetch(url)
            return url, result.data, bool(getattr(result, "stale", False))
        except Exception as error:  # noqa: BLE001
            return url, error, False

    downloaded: dict[str, bytes] = {}
    errors: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=cache.workers) as pool:
        futures = [pool.submit(download, url) for url in jobs]
        for future in as_completed(futures):
            url, payload, is_stale = future.result()
            if isinstance(payload, Exception):
                errors[url] = str(payload)
            else:
                downloaded[url] = payload
                if is_stale:
                    stale.add(url)

    # A complete, error-free, freshly validated pass is required before any
    # existing snapshot/files are replaced or pruned. On a first run with no
    # snapshot, write what was downloaded so the saved partial snapshot still
    # describes the files on disk.
    complete = (
        not errors
        and not stale
        and sum(len(jobs[url]) for url in downloaded) == len(items)
    )
    apply_changes = complete or not snapshot_path.exists()
    used: dict[str, str] = {}
    rows = []
    # Completion order is nondeterministic; sort so two URLs sharing a basename
    # always resolve the same way and the mirrored tree stays stable.
    for url, payload in sorted(downloaded.items()):
        name = _unique_filename(url, used)
        canonical = _local_file_name(name)
        if canonical and (out_dir / canonical).is_file():
            name = canonical
        used[name] = url
        path = out_dir / name
        header = {}
        text = ""
        if name in LOCAL_FILES and path.is_file():
            # Local customisation, generated override or hand-maintained plugin
            # wins: keep the file on disk and report its hash.
            payload = _local_bytes(path)
            text = payload.decode("utf-8", "replace")
            header, _ = parse_header(text)
        elif apply_changes:
            payload = _normalize_author_payload(payload)
            _write_bytes(path, payload)
        for item in jobs[url]:
            row = {
                "name": item.get("name", ""),
                "desc": item.get("desc", ""),
                "tag": item.get("tag", []),
                "icon": item.get("icon", ""),
                "date": item.get("date", ""),
                "author": item.get("author", []),
                "source": url,
                "file": f"Plugins/{name}",
                **_file_meta(payload),
            }
            if header:
                row = _with_local_metadata(row, root, path, text, header)
            rows.append(row)

    # Remove previously mirrored files that are no longer referenced. Keep
    # local and generated plugins such as JDPure, DragonRead and the custom
    # plugins.
    # A transient download failure, a stale cache fallback or a hub entry
    # without a usable URL must not prune files: only a complete, error-free,
    # freshly validated pass knows the full set.
    if complete:
        referenced = {f"Plugins/{name}" for name in used}
        for path in out_dir.iterdir():
            if not path.is_file() or path.suffix.lower() != ".lpx":
                continue
            if f"Plugins/{path.name}" in referenced or path.name.casefold() in LOCAL_FILE_CASEFOLD:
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
        "stale": sorted(stale),
        "plugins": sorted(rows, key=lambda row: str(row["name"])),
    }
    # Keep the last complete fallback snapshot intact when a sync is partial:
    # overwriting it with zero/partial rows would destroy the next run's only
    # offline fallback list.
    if apply_changes:
        _write_json(snapshot_path, manifest)
    return manifest


def build_jdpure_mirror(root: Path, cache: HttpCache, base_url: str) -> dict:
    raw = _fresh_payload(cache, PLUGIN_URL, "JDPure")
    try:
        upstream = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"JDPure: upstream is not UTF-8: {error}") from error
    urls = script_urls(upstream)
    if not urls:
        raise RuntimeError("JDPure: no script-path found upstream")
    scripts: dict[str, str] = {}
    upstream_urls: dict[str, str] = {}
    version = ""
    for url in urls:
        name = url.rsplit("/", 1)[-1]
        payload = _fresh_payload(cache, url, "JDPure")
        try:
            text = normalize_newlines(payload.decode("utf-8-sig"))
        except UnicodeDecodeError as error:
            raise RuntimeError(
                f"JDPure: upstream script is not UTF-8: {url}: {error}"
            ) from error
        local_name = local_script_name(name)
        scripts[local_name] = text
        upstream_urls[local_name] = url
        version = version or (script_version(name) or "")
    local_path = root / "Plugins" / "JDPure.lpx"
    try:
        local = local_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        local = None
    script_dir = root / "Plugins" / "Scripts"
    local_scripts: dict[str, str] = {}
    if script_dir.exists():
        for path in script_dir.glob("JDPure__*.js"):
            try:
                local_scripts[path.name] = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError):
                continue
    result = build_jdpure(
        upstream,
        scripts,
        base_url=base_url,
        local_plugin=local,
        local_scripts=local_scripts,
        version=version or None,
    )
    manifest = write_jdpure(root, result, upstream_urls)
    return manifest


def _run_builder(
    manifest: dict, key: str, label: str, builder: Callable[[], dict]
) -> dict | None:
    """Run one generated-plugin builder without aborting the rules sync."""
    try:
        row = builder()
    except Exception as error:  # noqa: BLE001 - keep rules sync alive on plugin drift
        reason = f"{type(error).__name__}: {error}"
        manifest[f"{key}_error"] = reason
        print(f"::warning title={label} sync skipped::{reason}")
        print(f"{label}: sync skipped, keeping previous mirror ({reason})")
        return None
    manifest[key] = row
    manifest.pop(f"{key}_error", None)
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--skip-hub", action="store_true")
    parser.add_argument("--skip-jdpure", action="store_true")
    parser.add_argument("--skip-appleflow", action="store_true")
    parser.add_argument("--hub-json", type=Path, help="local fallback copy of hub list.json")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    cache: HttpCache | None = None

    def get_cache() -> HttpCache:
        nonlocal cache
        if cache is None:
            # Keep clash.meta as the UA for plugin/upstream fetches so the
            # kelee hosts continue to accept builds if Cloudflare checks tighten.
            cache = HttpCache(
                root / ".cache" / "http",
                timeout=30,
                retries=3,
                workers=12,
                user_agent=USER_AGENT,
                max_age=3600,
            )
        return cache

    plugin_dir = root / "Plugins"
    manifest_path = plugin_dir / "manifest.json"
    hub_manifest_path = plugin_dir / HUB_MANIFEST
    previous_manifest = _read_json(manifest_path)
    # Keep keys owned by other plugin generators (notably ``merged`` and
    # ``merged_errors``) when plugins.py runs before plugin_merge.py.
    manifest = dict(previous_manifest)
    manifest["hub_manifest"] = f"Plugins/{HUB_MANIFEST}"
    for key in ("jdpure", "appleflow"):
        manifest.setdefault(key, None)
        manifest.pop(f"{key}_error", None)
    manifest.pop("dragonread", None)
    manifest.pop("dragonread_error", None)
    manifest["local"] = []
    hub = None
    if not args.skip_hub:
        try:
            hub = mirror_hub(root, get_cache(), args.hub_json)
        except Exception as error:  # noqa: BLE001 - report a concise CLI failure
            print(f"hub: sync failed, keeping existing files: {error}", file=sys.stderr)
            return 1
        print(
            f"hub: {hub['count']} entries, {hub['unique_plugins']} files, "
            f"{len(hub['errors'])} errors, {len(hub.get('stale', []))} stale"
        )
    else:
        hub = _read_json(hub_manifest_path) or None
        if hub:
            hub = refresh_hub_overrides(root, hub)
            print(f"hub: kept previous list, refreshed local overrides ({_hub_count(hub)} entries)")
    if not args.skip_jdpure:
        jdpure = _run_builder(
            manifest,
            "jdpure",
            "JDPure",
            lambda: build_jdpure_mirror(root, get_cache(), args.base_url),
        )
        if jdpure is not None:
            print(
                f"JDPure: {jdpure['plugin']} date={jdpure['date']} "
                f"scripts={len(jdpure['scripts'])}"
            )
    if not args.skip_appleflow:
        appleflow = _run_builder(
            manifest,
            "appleflow",
            "AppleFlow",
            lambda: build_appleflow_mirror(root, get_cache(), args.base_url),
        )
        if appleflow is not None:
            print(
                f"AppleFlow: {appleflow['plugin']} date={appleflow['date']} "
                f"changed={appleflow['changed']}"
            )
    try:
        script_updates = sync_local_plugin_scripts(root, previous_manifest)
    except Exception as error:  # noqa: BLE001 - keep rules sync alive on local script drift
        reason = f"{type(error).__name__}: {error}"
        print(f"::warning title=Local script version sync skipped::{reason}")
        print(f"local scripts: version sync skipped ({reason})")
    else:
        for update in script_updates:
            if update.get("error"):
                print(
                    f"::warning title=Local script version sync skipped::"
                    f"{update['file']}: {update['error']}"
                )
                print(f"local script: {update['file']} skipped ({update['error']})")
            elif update["changed"]:
                print(f"local script: {update['file']} -> {update['version']}")
    # Local overrides can change even when both generated builders were skipped;
    # keep the saved hub snapshot aligned with the current local files.
    _refresh_saved_hub(root)
    manifest["local"] = local_plugin_rows(root)
    print(f"local: {len(manifest['local'])} plugin(s)")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(manifest_path, manifest)
    # --skip-hub only refreshes local plugins/generators from the saved snapshot;
    # historical stale/error markers in that snapshot must not fail the local run.
    if (
        not args.skip_hub
        and hub
        and (
            hub.get("errors")
            or hub.get("stale")
            or _hub_count(hub) != hub.get("expected", _hub_count(hub))
        )
    ):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
