"""Host every plugin resource under ``Plugins/Scripts`` or ``Plugins/Resources``.

All scripts share one flat, version-free naming format::

    <Prefix>__<source>__<UpstreamStem>.js

``jq_file`` / ``mock_file`` resources use the same prefix/source/stem rule in
``Plugins/Resources/``. ``source`` is one of ``keli`` / ``xingjiu`` / ``hey`` /
``devchristian`` / ``sweliar`` / ``msdogo`` / ``local``; trailing ``.vN`` / ``.vN.M`` version suffixes in the upstream
filename are removed. Every ``Plugins/*.lpx`` is rewritten to reference this
repository's raw URLs so deleting an upstream repository cannot break plugins.
Existing local copies are kept whenever upstream fetching fails or returns
HTML; a no-op placeholder is written only for scripts when no valid copy has
ever existed. Resources with no local copy and a failed fetch keep their
upstream URL and emit a warning instead of writing an invalid placeholder.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from .fetch import USER_AGENT, HttpCache
from .plugin_utils import (
    normalize_newlines,
    read_lf_bytes,
    replace_files,
    replace_url_tokens,
    write_json_if_changed as _write_json_if_changed,
)
from .script_version import version_fields

SCRIPT_DIR = "Plugins/Scripts"
RESOURCE_DIR = "Plugins/Resources"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"

JDPURE_SCRIPT_NAME = "JDPure__hey__JDPure.js"
CAMSCANNER_SCRIPT_NAME = "CamScanner__local__CamScanner.js"
NATIVE_SCRIPT_NAMES = frozenset({
    JDPURE_SCRIPT_NAME,
    CAMSCANNER_SCRIPT_NAME,
})

VERSION_SUFFIX_RE = re.compile(r"\.v\d+(?:\.\d+)*$", re.IGNORECASE)
JS_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.js$")
UNIFIED_SCRIPT_NAME_RE = re.compile(
    r"^[A-Za-z0-9._-]+__(?:keli|xingjiu|hey|devchristian|sweliar|msdogo|local)__[A-Za-z0-9._-]+\.js$"
)
JS_URL_RE = re.compile(
    r"https?://[^\s\"'<>)]+?\.js(?=$|[?#\s\"'<>),])(?:[?#][^\s\"'<>),]*)?",
    re.IGNORECASE,
)
RESOURCE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.[a-z0-9]{1,8}$")
UNIFIED_RESOURCE_NAME_RE = re.compile(
    r"^[A-Za-z0-9._-]+__(?:keli|xingjiu|hey|devchristian|sweliar|msdogo|local)__[A-Za-z0-9._-]+\.[a-z0-9]{1,8}$"
)
_FILE_CALL_START_RE = re.compile(r"\b(jq_file|mock_file)\s*\(", re.IGNORECASE)
_ASSIGN_START_RE = re.compile(
    r"(?<![A-Za-z0-9_.$])(?:jq_file|mock_file)\s*=\s*", re.IGNORECASE
)
_ASSIGN_BARE_RE = re.compile(r"https?://[^\s\"',)]+", re.IGNORECASE)
_RELATIVE_SCRIPT_RE = re.compile(
    r"(?P<prefix>script-path\s*=\s*)"
    r"""["']?<?(?P<path>[^\s,<>"'()]+?\.js)(?![A-Za-z0-9._-])>?(?:[?#][^\s,<>"'()]*)?>?["']?""",
    re.IGNORECASE,
)
_SECTION_HEADING_RE = re.compile(r"(?m)^\s*\[([^\]]+)\]\s*$")
_NON_ASSET_SECTIONS = {"argument", "rule"}
LOCAL_SCRIPT_RE = re.compile(
    r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)(?![A-Za-z0-9._-])"
)


def _asset_segments(text: str) -> list[tuple[str, str]]:
    """Split plugin text by section, preserving offsets and original text."""
    segments: list[tuple[str, str]] = []
    current = ""
    position = 0
    for match in _SECTION_HEADING_RE.finditer(text):
        if match.start() > position:
            segments.append((current, text[position:match.start()]))
        current = match.group(1).strip().casefold()
        segments.append((current, match.group(0)))
        position = match.end()
    if position < len(text) or not segments:
        segments.append((current, text[position:]))
    return segments


def _active_asset_text(text: str) -> str:
    return "".join(
        segment
        for name, segment in _asset_segments(text)
        if name not in _NON_ASSET_SECTIONS
    )
PLACEHOLDER_BYTES = (
    "// Upstream script unavailable when synced; pass through unchanged.\n"
    "$done({});\n"
).encode("utf-8")


def strip_version_suffix(stem: str) -> str:
    """Remove a trailing upstream version marker such as ``.v8`` or ``.v1.35``."""
    stripped = VERSION_SUFFIX_RE.sub("", stem)
    return stripped or stem


def safe_script_stem(name_or_url: str) -> str:
    parsed = urlsplit(name_or_url)
    leaf = unquote(parsed.path.rsplit("/", 1)[-1]) if parsed.path else ""
    if not leaf:
        leaf = "script.js"
    stem = strip_version_suffix(Path(leaf).stem)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "script"
    return stem[:64]


def script_prefix(plugin_name: str) -> str:
    """Derive the script prefix from a plugin filename."""
    stem = Path(plugin_name).stem
    stem = re.sub(r"(?i)[_-]?remove[_-]?ads$", "", stem)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "Plugin"
    return stem[:64]


def local_script_name(
    prefix: str,
    source: str,
    url: str,
    used: set[str] | None = None,
) -> str:
    """Return the unified script filename for an upstream JS URL/name."""
    stem = safe_script_stem(url)
    base = f"{prefix}__{source}__{stem}"
    candidate = f"{base}.js"
    if used is not None and candidate.casefold() in used:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]
        candidate = f"{base}_{digest}.js"
        counter = 2
        while candidate.casefold() in used:
            candidate = f"{base}_{digest}_{counter}.js"
            counter += 1
    if used is not None:
        used.add(candidate.casefold())
    return candidate


def local_resource_name(
    prefix: str,
    source: str,
    url: str,
    used: set[str] | None = None,
) -> str:
    """Return the unified resource filename for a jq_file/mock_file URL."""
    suffix = Path(urlsplit(url).path).suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,8}", suffix):
        suffix = ".txt"
    stem = safe_script_stem(url)
    base = f"{prefix}__{source}__{stem}"
    candidate = f"{base}{suffix}"
    if used is not None and candidate.casefold() in used:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]
        candidate = f"{base}_{digest}{suffix}"
        counter = 2
        while candidate.casefold() in used:
            candidate = f"{base}_{digest}_{counter}{suffix}"
            counter += 1
    if used is not None:
        used.add(candidate.casefold())
    return candidate


def _decode_text_asset(
    data: bytes, label: str, kind: str, html_kind: str, *, min_length: int
) -> bytes:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{label}: {kind} is not UTF-8: {error}") from error
    text = normalize_newlines(text)
    stripped = text.lstrip()
    if len(stripped) < min_length:
        raise RuntimeError(f"{label}: {kind} is empty")
    head = stripped[:2048].lower()
    # Only reject documents that actually start as HTML/XML error pages; a
    # valid JS file may legitimately embed an HTML template string further in
    # (e.g. BaiduSearchHomePage_remove_ads.js).
    if head.startswith(("<!doctype", "<html", "<?xml")) or (
        head.startswith("<") and "<body" in head
    ):
        raise RuntimeError(f"{label}: upstream returned HTML instead of {html_kind}")
    return text.encode("utf-8")


def decode_js_bytes(data: bytes, label: str) -> bytes:
    """Validate UTF-8 JavaScript and normalize CRLF/BOM like plugin_merge."""
    return _decode_text_asset(
        data, label, "script", "JavaScript", min_length=2
    )


def decode_resource(payload: bytes, label: str) -> bytes:
    """Validate UTF-8 jq/mock resources and normalize line endings."""
    return _decode_text_asset(
        payload, label, "resource", "resource", min_length=1
    )


def _mask_non_code(text: str) -> str:
    """Blank quoted/template strings and comments while preserving offsets."""
    chars = list(text)
    quote: str | None = None
    escaped = False
    line_start = True
    block_comment = False
    index = 0
    while index < len(text):
        char = text[index]
        if block_comment:
            if char == "*" and text.startswith("*/", index):
                chars[index] = " "
                chars[index + 1] = " "
                index += 2
                block_comment = False
                continue
            if char == "\n":
                line_start = True
            elif char != "\r":
                chars[index] = " "
            index += 1
            continue
        if quote is not None:
            if char not in "\r\n":
                chars[index] = "\x00"
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if line_start and char == "#":
            while index < len(text) and text[index] != "\n":
                if text[index] != "\r":
                    chars[index] = " "
                index += 1
            continue
        if char == "/" and text.startswith("//", index):
            while index < len(text) and text[index] != "\n":
                if text[index] != "\r":
                    chars[index] = " "
                index += 1
            continue
        if char == "/" and text.startswith("/*", index):
            chars[index] = " "
            chars[index + 1] = " "
            line_start = False
            block_comment = True
            index += 2
            continue
        if char == "\n":
            line_start = True
            index += 1
            continue
        if char in "\"'`":
            quote = char
            chars[index] = "\x00"
            line_start = False
            index += 1
            continue
        if not char.isspace():
            line_start = False
        index += 1
    return "".join(chars)


def _iter_resource_assignments(text: str):
    """Yield (url, start, end) for jq_file/mock_file assignments outside quotes."""
    masked = _mask_non_code(text)
    for match in _ASSIGN_START_RE.finditer(masked):
        cursor = match.end()
        if cursor < len(text) and text[cursor] in "\"'":
            quote = text[cursor]
            index = cursor + 1
            escaped = False
            while index < len(text):
                char = text[index]
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    yield (
                        re.sub(r"\\([\\/\"'])", r"\1", text[cursor + 1 : index]),
                        cursor + 1,
                        index,
                    )
                    break
                index += 1
            continue
        bare = _ASSIGN_BARE_RE.match(text, cursor)
        if bare:
            yield bare.group(0), bare.start(), bare.end()


def _iter_file_action_calls(text: str):
    """Yield (function, arguments) for balanced jq_file/mock_file calls.

    Each argument is ``(raw_text, absolute_start, absolute_end)``.
    """
    for match in _FILE_CALL_START_RE.finditer(_mask_non_code(text)):
        function = match.group(1).lower()
        index = match.end()
        depth = 1
        quote: str | None = None
        escaped = False
        arg_start = index
        args: list[tuple[str, int, int]] = []
        while index < len(text):
            char = text[index]
            if quote is not None:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    args.append((text[arg_start:index], arg_start, index))
                    yield function, args
                    break
            elif char == "," and depth == 1:
                args.append((text[arg_start:index], arg_start, index))
                arg_start = index + 1
            index += 1


def _quoted_arg(arg: tuple[str, int, int]) -> tuple[str, int, int] | None:
    raw, start, end = arg
    trimmed = raw.strip()
    if len(trimmed) < 2 or trimmed[0] not in "\"'" or trimmed[-1] != trimmed[0]:
        return None
    left = len(raw) - len(raw.lstrip())
    right = len(raw) - len(raw.rstrip())
    value = re.sub(r"\\([\\/\"'])", r"\1", trimmed[1:-1])
    return value, start + left + 1, end - right - 1


def _resource_target_arg(function: str) -> int:
    # jq_file("url") / mock_file("text", "url", 200)
    return 0 if function == "jq_file" else 1


def _looks_like_resource_path(value: str) -> bool:
    return bool(value) and not any(
        char in value for char in " \t\r\n{}[]\"'\\"
    )


def find_resource_urls(text: str, plugin_url: str = "") -> list[str]:
    """Return jq_file/mock_file URLs; resolve relative paths when plugin_url is known."""
    urls: list[str] = []

    def add(url: str) -> None:
        url = url.strip()
        if not url:
            return
        if not url.lower().startswith(("http://", "https://")):
            if not plugin_url:
                return
            url = re.split(r"[?#]", url, maxsplit=1)[0]
            if not _looks_like_resource_path(url):
                return
            url = urljoin(plugin_url, url)
        path = urlsplit(url).path.lower()
        if path.endswith(".js") or url in urls:
            return
        urls.append(url)

    for function, args in _iter_file_action_calls(text):
        target = _resource_target_arg(function)
        if target >= len(args):
            continue
        quoted = _quoted_arg(args[target])
        if quoted is not None:
            add(quoted[0])
    for value, _, _ in _iter_resource_assignments(text):
        add(value)
    return urls


def rewrite_relative_script_paths(
    text: str, url_map: dict[str, str], plugin_url: str
) -> str:
    """Rewrite relative script-path references resolved against plugin_url."""
    if not plugin_url:
        return text

    def replace(match: re.Match[str]) -> str:
        raw = match.group("path")
        if raw.lower().startswith(("http://", "https://")):
            return match.group(0)
        replacement = url_map.get(urljoin(plugin_url, raw))
        if not replacement:
            return match.group(0)
        return f"{match.group('prefix')}{replacement}"

    return _RELATIVE_SCRIPT_RE.sub(replace, text)


def rewrite_relative_resource_urls(
    text: str, url_map: dict[str, str], plugin_url: str
) -> str:
    """Rewrite resource URLs via exact map entries or plugin-relative resolution."""
    if not plugin_url:
        return text

    def replacement_for(raw: str) -> str | None:
        if raw.lower().startswith(("http://", "https://")):
            key = raw
        else:
            key = re.split(r"[?#]", raw, maxsplit=1)[0]
            if not _looks_like_resource_path(key):
                return None
            key = urljoin(plugin_url, key)
        return url_map.get(key)

    edits: dict[tuple[int, int], str] = {}
    for function, args in _iter_file_action_calls(text):
        target = _resource_target_arg(function)
        if target >= len(args):
            continue
        quoted = _quoted_arg(args[target])
        if quoted is None:
            continue
        raw, start, end = quoted
        replacement = replacement_for(raw)
        if replacement:
            edits[(start, end)] = replacement
    for value, start, end in _iter_resource_assignments(text):
        replacement = replacement_for(value)
        if replacement:
            edits[(start, end)] = replacement
    for (start, end), replacement in sorted(edits.items(), reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def local_script_reference(url: str, base_url: str) -> str | None:
    """Return the local script filename referenced by ``url`` (query/fragment ignored)."""
    local_prefix = f"{base_url.rstrip('/')}/{SCRIPT_DIR}/"
    if not url.startswith(local_prefix):
        return None
    name = re.split(r"[?#]", url[len(local_prefix):], maxsplit=1)[0]
    if "/" not in name and JS_FILENAME_RE.fullmatch(name):
        return name
    return None


def local_resource_reference(url: str, base_url: str) -> str | None:
    """Return the local resource filename referenced by ``url`` (query/fragment ignored)."""
    local_prefix = f"{base_url.rstrip('/')}/{RESOURCE_DIR}/"
    if not url.startswith(local_prefix):
        return None
    name = re.split(r"[?#]", url[len(local_prefix):], maxsplit=1)[0]
    if "/" not in name and RESOURCE_FILENAME_RE.fullmatch(name):
        return name
    return None


def _refresh_manifest_row(root: Path, row: dict, file_key: str = "file") -> bool:
    rel = row.get(file_key)
    if not isinstance(rel, str) or not rel:
        return False
    path = root / rel
    try:
        path.resolve().relative_to((root / "Plugins").resolve())
    except (OSError, ValueError):
        return False
    if not path.is_file():
        return False
    payload = read_lf_bytes(path)
    changed = False
    is_script = False
    script_fields: dict[str, str] = {}
    try:
        path.resolve().relative_to((root / SCRIPT_DIR).resolve())
    except (OSError, ValueError):
        pass
    else:
        is_script = True
        try:
            script_text = payload.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass
        else:
            # Script manifests hash UTF-8 LF text without a BOM so files kept
            # with a BOM do not look changed on every local script sync.
            payload = script_text.encode("utf-8")
            script_fields = version_fields(script_text)
    meta = {
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
    }
    if is_script:
        if script_fields:
            meta.update(script_fields)
        else:
            for key in ("version", "body_sha256"):
                if key in row:
                    row.pop(key)
                    changed = True
    for key, value in meta.items():
        if row.get(key) != value:
            row[key] = value
            changed = True
    for child_key in ("scripts", "resources"):
        children = row.get(child_key)
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    changed = _refresh_manifest_row(root, child) or changed
    return changed


def _refresh_merge_report(root: Path) -> bool:
    report_path = root / "Plugins" / "merge-report.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    if not isinstance(report, dict) or not isinstance(report.get("apps"), dict):
        return False
    plugin_dir = (root / "Plugins").resolve()
    changed = False
    for output, row in report["apps"].items():
        if not isinstance(output, str) or not isinstance(row, dict):
            continue
        path = root / "Plugins" / output
        try:
            path.resolve().relative_to(plugin_dir)
        except (OSError, ValueError):
            continue
        if not path.is_file():
            continue
        payload = read_lf_bytes(path)
        meta = {
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }
        for key, value in meta.items():
            if row.get(key) != value:
                row[key] = value
                changed = True
        for child_key in ("scripts", "resources"):
            children = row.get(child_key)
            if isinstance(children, list):
                for child in children:
                    if isinstance(child, dict):
                        changed = _refresh_manifest_row(root, child) or changed
    if changed:
        return _write_json_if_changed(report_path, report)
    return False


def refresh_plugin_manifests(root: Path) -> bool:
    """Align manifest hashes/sizes with the final localized files on disk."""
    root = Path(root)
    changed_any = False
    manifest_path = root / "Plugins" / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        manifest = None
    if isinstance(manifest, dict):
        changed = False
        for key in ("jdpure", "appleflow"):
            entry = manifest.get(key)
            if isinstance(entry, dict):
                changed = _refresh_manifest_row(root, entry, file_key="plugin") or changed
        for key in ("local", "merged"):
            rows = manifest.get(key)
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict):
                        changed = _refresh_manifest_row(root, row) or changed
        if changed:
            changed_any = _write_json_if_changed(manifest_path, manifest) or changed_any

    snapshot_path = root / "Plugins" / "hub-manifest.json"
    try:
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        snapshot = None
    if isinstance(snapshot, dict) and isinstance(snapshot.get("plugins"), list):
        changed = False
        for row in snapshot["plugins"]:
            if isinstance(row, dict):
                changed = _refresh_manifest_row(root, row) or changed
        if changed:
            changed_any = _write_json_if_changed(snapshot_path, snapshot) or changed_any
    changed_any = _refresh_merge_report(root) or changed_any
    return changed_any


def _hub_plugin_sources(plugin_dir: Path) -> dict[str, str]:
    """Map mirrored plugin filenames to their upstream URLs when recorded."""
    try:
        snapshot = json.loads(
            (plugin_dir / "hub-manifest.json").read_text(encoding="utf-8-sig")
        )
    except (OSError, ValueError):
        return {}
    rows = snapshot.get("plugins") if isinstance(snapshot, dict) else None
    if not isinstance(rows, list):
        return {}
    sources: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        file_name = row.get("file")
        source = row.get("source")
        if (
            isinstance(file_name, str)
            and isinstance(source, str)
            and source.startswith(("http://", "https://"))
        ):
            sources[Path(file_name).name] = source
    return sources


def sync_plugin_scripts(
    root: Path,
    cache: HttpCache,
    *,
    base_url: str = DEFAULT_BASE_URL,
) -> dict:
    """Mirror remote plugin JS/resources locally and rewrite all plugin URLs."""
    root = Path(root)
    plugin_dir = root / "Plugins"
    script_dir = plugin_dir / "Scripts"
    resource_dir = plugin_dir / "Resources"
    if not plugin_dir.is_dir():
        raise RuntimeError(f"Plugins directory is missing: {plugin_dir}")
    script_dir.mkdir(parents=True, exist_ok=True)
    base = base_url.rstrip("/")
    local_script_prefix = f"{base}/{SCRIPT_DIR}/"
    local_resource_prefix = f"{base}/{RESOURCE_DIR}/"

    plugin_paths = sorted(path for path in plugin_dir.glob("*.lpx") if path.is_file())
    if not plugin_paths:
        raise RuntimeError(f"no plugins found in {plugin_dir}")
    plugin_sources = _hub_plugin_sources(plugin_dir)

    loaded: list[tuple[Path, bool, str]] = []
    plugin_urls: list[tuple[Path, list[str], list[str]]] = []
    local_script_names: set[str] = set()
    local_resource_names: set[str] = set()
    for path in plugin_paths:
        raw = path.read_bytes()
        bom = raw.startswith(b"\xef\xbb\xbf")
        try:
            text = normalize_newlines(raw.decode("utf-8-sig"))
        except UnicodeDecodeError as error:
            raise RuntimeError(f"{path.name}: plugin is not UTF-8: {error}") from error
        loaded.append((path, bom, text))
        asset_text = _active_asset_text(text)
        script_urls: list[str] = []
        seen_scripts: set[str] = set()
        source_url = plugin_sources.get(path.name, "")
        for match in JS_URL_RE.finditer(asset_text):
            url = match.group(0)
            if url in seen_scripts:
                continue
            seen_scripts.add(url)
            script_urls.append(url)
            ref = local_script_reference(url, base)
            if ref is not None:
                local_script_names.add(ref)
        if source_url:
            for match in _RELATIVE_SCRIPT_RE.finditer(asset_text):
                value = match.group("path")
                if value.lower().startswith(("http://", "https://")):
                    continue
                url = urljoin(source_url, value)
                if url in seen_scripts:
                    continue
                seen_scripts.add(url)
                script_urls.append(url)
        resource_urls: list[str] = []
        seen_resources: set[str] = set()
        for url in find_resource_urls(asset_text, source_url):
            if url in seen_resources:
                continue
            seen_resources.add(url)
            resource_urls.append(url)
            ref = local_resource_reference(url, base)
            if ref is not None:
                local_resource_names.add(ref)
        plugin_urls.append((path, script_urls, resource_urls))

    missing_local_scripts = sorted(
        name for name in local_script_names if not (script_dir / name).is_file()
    )
    if missing_local_scripts:
        raise RuntimeError(
            "referenced local script missing: "
            + ", ".join(f"{SCRIPT_DIR}/{name}" for name in missing_local_scripts)
        )
    missing_local_resources = sorted(
        name for name in local_resource_names if not (resource_dir / name).is_file()
    )
    if missing_local_resources:
        raise RuntimeError(
            "referenced local resource missing: "
            + ", ".join(f"{RESOURCE_DIR}/{name}" for name in missing_local_resources)
        )

    used_script_names = {name.casefold() for name in local_script_names}
    used_script_names.update(name.casefold() for name in NATIVE_SCRIPT_NAMES)
    url_to_script_name: dict[str, str] = {}
    for path, script_urls, _ in plugin_urls:
        for url in script_urls:
            if local_script_reference(url, base) is not None:
                continue
            if url not in url_to_script_name:
                url_to_script_name[url] = local_script_name(
                    script_prefix(path.name), "keli", url, used_script_names
                )

    used_resource_names = {name.casefold() for name in local_resource_names}
    url_to_resource_name: dict[str, str] = {}
    for path, _, resource_urls in plugin_urls:
        for url in resource_urls:
            if local_resource_reference(url, base) is not None:
                continue
            if url not in url_to_resource_name:
                url_to_resource_name[url] = local_resource_name(
                    script_prefix(path.name), "keli", url, used_resource_names
                )

    remote_urls = sorted(set(url_to_script_name) | set(url_to_resource_name))
    results = cache.fetch_many(remote_urls) if remote_urls else {}
    warnings: list[str] = []

    script_payloads: dict[str, bytes] = {}
    kept = 0
    placeholders = 0
    stale_used = 0
    for url, name in sorted(url_to_script_name.items(), key=lambda item: item[1].casefold()):
        target = script_dir / name
        existing: bytes | None = None
        try:
            existing = decode_js_bytes(target.read_bytes(), f"{SCRIPT_DIR}/{name}")
        except (OSError, RuntimeError):
            existing = None

        fetched: bytes | None = None
        reason = ""
        result = results.get(url)
        if isinstance(result, Exception) or result is None:
            reason = (
                str(result).strip() or type(result).__name__
                if isinstance(result, Exception)
                else "未获取到下载结果"
            )
        else:
            try:
                fetched = decode_js_bytes(
                    getattr(result, "data", b""), f"upstream script {url}"
                )
            except RuntimeError as error:
                reason = str(error)

        if fetched is not None:
            script_payloads[name] = fetched
            if bool(getattr(result, "stale", False)):
                stale_used += 1
                warnings.append(f"{name}: 上游暂不可用，使用缓存副本（{url}）")
        elif existing is not None:
            script_payloads[name] = existing
            kept += 1
            warnings.append(f"{name}: {reason}，保留本地副本（{url}）")
        else:
            script_payloads[name] = PLACEHOLDER_BYTES
            placeholders += 1
            warnings.append(f"{name}: {reason}，写入占位脚本（{url}）")

    resource_payloads: dict[str, bytes] = {}
    skipped_resource_urls: set[str] = set()
    resource_kept = 0
    resource_stale_used = 0
    for url, name in sorted(url_to_resource_name.items(), key=lambda item: item[1].casefold()):
        target = resource_dir / name
        existing: bytes | None = None
        try:
            existing = decode_resource(target.read_bytes(), f"{RESOURCE_DIR}/{name}")
        except (OSError, RuntimeError):
            existing = None

        fetched: bytes | None = None
        reason = ""
        result = results.get(url)
        if isinstance(result, Exception) or result is None:
            reason = (
                str(result).strip() or type(result).__name__
                if isinstance(result, Exception)
                else "未获取到下载结果"
            )
        else:
            try:
                fetched = decode_resource(
                    getattr(result, "data", b""), f"upstream resource {url}"
                )
            except RuntimeError as error:
                reason = str(error)

        if fetched is not None:
            resource_payloads[name] = fetched
            if bool(getattr(result, "stale", False)):
                resource_stale_used += 1
                warnings.append(f"{name}: 上游暂不可用，使用缓存副本（{url}）")
        elif existing is not None:
            resource_payloads[name] = existing
            resource_kept += 1
            warnings.append(f"{name}: {reason}，保留本地副本（{url}）")
        else:
            skipped_resource_urls.add(url)
            warnings.append(f"{name}: {reason}，无本地副本，保留上游地址（{url}）")

    changes: list[tuple[Path, bytes]] = []
    created = 0
    updated = 0
    unchanged = 0
    for name, payload in sorted(script_payloads.items()):
        path = script_dir / name
        try:
            old = path.read_bytes()
        except OSError:
            old = None
        if old == payload:
            unchanged += 1
            continue
        changes.append((path, payload))
        if old is None:
            created += 1
        else:
            updated += 1

    resource_created = 0
    resource_updated = 0
    resource_unchanged = 0
    for name, payload in sorted(resource_payloads.items()):
        path = resource_dir / name
        try:
            old = path.read_bytes()
        except OSError:
            old = None
        if old == payload:
            resource_unchanged += 1
            continue
        changes.append((path, payload))
        if old is None:
            resource_created += 1
        else:
            resource_updated += 1

    final_script_refs: set[str] = set()
    final_resource_refs: set[str] = set()
    rewritten_plugins = 0
    for (path, bom, text), (_, script_urls, resource_urls) in zip(loaded, plugin_urls):
        script_replacements = {
            url: f"{local_script_prefix}{url_to_script_name[url]}"
            for url in script_urls
            if url in url_to_script_name
        }
        for url in script_urls:
            ref = local_script_reference(url, base)
            if ref is not None:
                canonical = f"{local_script_prefix}{ref}"
                if url != canonical:
                    script_replacements[url] = canonical
        resource_replacements = {
            url: f"{local_resource_prefix}{url_to_resource_name[url]}"
            for url in resource_urls
            if url in url_to_resource_name and url not in skipped_resource_urls
        }
        for url in resource_urls:
            ref = local_resource_reference(url, base)
            if ref is not None:
                canonical = f"{local_resource_prefix}{ref}"
                if url != canonical:
                    resource_replacements[url] = canonical
        source_url = plugin_sources.get(path.name, "")
        new_parts: list[str] = []
        active_parts: list[str] = []
        for section, segment in _asset_segments(text):
            if section in _NON_ASSET_SECTIONS:
                new_parts.append(segment)
                continue
            rewritten = (
                JS_URL_RE.sub(
                    lambda match: script_replacements.get(match.group(0), match.group(0)),
                    segment,
                )
                if script_replacements
                else segment
            )
            rewritten = replace_url_tokens(rewritten, resource_replacements)
            rewritten = rewrite_relative_script_paths(
                rewritten, script_replacements, source_url
            )
            rewritten = rewrite_relative_resource_urls(
                rewritten, resource_replacements, source_url
            )
            active_parts.append(rewritten)
            new_parts.append(rewritten)
        new_text = "".join(new_parts)
        active_new_text = "".join(active_parts)
        for match in JS_URL_RE.finditer(active_new_text):
            ref = local_script_reference(match.group(0), base)
            if ref is not None:
                final_script_refs.add(ref)
        for url in find_resource_urls(active_new_text, source_url):
            ref = local_resource_reference(url, base)
            if ref is not None:
                final_resource_refs.add(ref)
        for match in JS_URL_RE.finditer(active_new_text):
            if local_script_reference(match.group(0), base) is None:
                raise RuntimeError(f"{path.name}: unrewritten script URL: {match.group(0)}")
        for url in find_resource_urls(active_new_text, source_url):
            if local_resource_reference(url, base) is not None:
                continue
            if url in skipped_resource_urls:
                continue
            raise RuntimeError(f"{path.name}: unrewritten resource URL: {url}")
        if new_text != text:
            rewritten_plugins += 1
            payload = (b"\xef\xbb\xbf" if bom else b"") + new_text.encode("utf-8")
            changes.append((path, payload))

    if changes:
        replace_files(changes)

    removed = 0
    for path in sorted(script_dir.glob("*.js")):
        if path.is_file() and path.name not in final_script_refs:
            path.unlink()
            removed += 1

    resource_removed = 0
    if resource_dir.is_dir():
        for path in sorted(resource_dir.iterdir()):
            if path.is_file() and path.name not in final_resource_refs:
                path.unlink()
                resource_removed += 1

    manifests_changed = refresh_plugin_manifests(root)
    return {
        "referenced": len(final_script_refs),
        "scripts": len(script_payloads),
        "resources": len(resource_payloads),
        "resource_refs": len(final_resource_refs),
        "created": created,
        "updated": updated,
        "unchanged": unchanged,
        "removed": removed,
        "resource_created": resource_created,
        "resource_updated": resource_updated,
        "resource_unchanged": resource_unchanged,
        "resource_removed": resource_removed,
        "kept": kept,
        "placeholders": placeholders,
        "stale": stale_used,
        "resource_kept": resource_kept,
        "resource_skipped": len(skipped_resource_urls),
        "resource_stale": resource_stale_used,
        "rewritten_plugins": rewritten_plugins,
        "manifests_changed": manifests_changed,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--cache-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.root
    cache = HttpCache(
        args.cache_dir or root / ".cache" / "http",
        timeout=30,
        retries=3,
        workers=12,
        user_agent=USER_AGENT,
        max_age=3600,
    )
    try:
        summary = sync_plugin_scripts(root, cache, base_url=args.base_url)
    except Exception as error:  # noqa: BLE001 - concise CLI failure
        print(f"scripts: failed: {error}", file=sys.stderr)
        return 1
    for warning in summary["warnings"]:
        print(f"::warning title=Plugin script fallback::{warning}")
    print(
        f"scripts: {summary['scripts']} mirrored, {summary['referenced']} referenced, "
        f"{summary['created']} created, {summary['updated']} updated, "
        f"{summary['removed']} removed, {summary['kept']} kept, "
        f"{summary['placeholders']} placeholder; "
        f"resources: {summary['resources']} mirrored, {summary['resource_refs']} referenced, "
        f"{summary['resource_created']} created, {summary['resource_updated']} updated, "
        f"{summary['resource_removed']} removed, {summary['resource_kept']} kept, "
        f"{summary['resource_skipped']} skipped; "
        f"{summary['rewritten_plugins']} plugin(s) rewritten"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
