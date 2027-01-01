"""Rebuild the Loon.lcf referenced same-name plugins from upstream sources.

The hub mirror (``Sources.Core.plugins``) only keeps the plugin files listed by
the desktop ``Loon.lcf`` in ``Plugins/``.  This module adds the second stage
for the retained plugins:

* when Xingjiu, Hey, sweliar, msdogo, or another upstream provides an
  app that also exists on the kelee hub, keep the kelee plugin header as the
  template shell (name, icon, openUrl, etc.) and paste the primary body verbatim,
  rewriting only asset URLs; ``#!author`` and ``#!homepage`` always come from
  the primary upstream;
* mirror every referenced JS file into ``Plugins/Scripts/`` and remote
  ``jq_file`` / ``mock_file`` resources into ``Plugins/Resources/`` and rewrite
  all plugin URLs to this repository's raw base URL;
* retire duplicate hub files that are now covered by a replacement plugin
  (``JD_remove_ads.lpx``, ``JDWaimai_remove_ads.lpx`` → ``JDPure.lpx``).
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import quote, urljoin

from .build import now_beijing
from .fetch import USER_AGENT, HttpCache
from .plugin_utils import (
    fresh_payload as _fetch_payload,
    normalize_author_value,
    normalize_newlines,
    normalize_xingjiu_link,
    read_json,
    read_lf_bytes,
    replace_files,
    replace_url_tokens,
    sha256,
    strip_date as _strip_date,
    write_json_if_changed as _write_json,
)
from .plugin_scripts import (
    JS_URL_RE,
    LOCAL_SCRIPT_RE,
    RESOURCE_DIR,
    SCRIPT_DIR,
    _RELATIVE_SCRIPT_RE,
    decode_js_bytes as _decode_js,
    decode_resource as _decode_resource,
    find_resource_urls as _find_resource_urls,
    local_resource_name as _local_resource_name,
    local_resource_reference as _local_resource_reference,
    local_script_name as _local_script_name,
    local_script_reference as _local_script_reference,
    rewrite_relative_resource_urls as _rewrite_relative_resource_urls,
    rewrite_relative_script_paths as _rewrite_relative_script_paths,
)
from .script_version import version_fields

DEFAULT_BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
HUB_PLUGIN_BASE = "https://hub.kelee.one/plugins/"
XINGJIU_BASE = "https://raw.githubusercontent.com/xingjiu29"
HEY_BASE = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main"
DEVCHRISTIAN_BASE = (
    "https://raw.githubusercontent.com/devchristian1337/loon-plugins/main"
)
SWELIAR_BASE = "https://raw.githubusercontent.com/sweliar/loon-fanqie-adblock/main"
MSDOGO_BASE = "https://raw.githubusercontent.com/msdogo/loon-plugins/main"
UPSTREAM_URLS = {
    "kelee": "https://hub.kelee.one/",
    "xingjiu": "https://github.com/xingjiu29/XinG9",
    "hey": "https://github.com/Hey-sayiwanna/Surge-Modules",
    "devchristian": "https://github.com/devchristian1337/loon-plugins",
    "sweliar": "https://github.com/sweliar/loon-fanqie-adblock",
    "msdogo": "https://github.com/msdogo/loon-plugins",
}
REPORT_FILE = "Plugins/merge-report.json"
HEADER_ORDER = [
    "name",
    "desc",
    "openUrl",
    "author",
    "tag",
    "system",
    "system_version",
    "loon_version",
    "homepage",
    "icon",
    "date",
]
HEADER_DEFAULTS = {"openUrl": "", "system": "", "system_version": "", "icon": ""}
SECTION_NAMES = {
    "argument": "Argument",
    "rule": "Rule",
    "rewrite": "Rewrite",
    "script": "Script",
    "host": "Host",
    "mitm": "Mitm",
}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}:\d{2})?$")
FULL_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
BEIJING_TZ = timezone(timedelta(hours=8))
UTC_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
GITHUB_RAW_RE = re.compile(
    r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$"
)
ATOM_UPDATED_RE = re.compile(
    r"<entry\b[^>]*>.*?<updated>\s*([^<]+?)\s*</updated>", re.IGNORECASE | re.DOTALL
)

# Old hub filenames that are now covered by one integrated plugin.
RETIRED_PLUGIN_MAP = {
    "JD_remove_ads.lpx": "JDPure.lpx",
    "JDWaimai_remove_ads.lpx": "JDPure.lpx",
}
RETIRED_PLUGIN_FILENAMES = frozenset(RETIRED_PLUGIN_MAP)

@dataclass(frozen=True)
class AppSpec:
    output: str
    slug: str
    kind: str  # "merged" | "standalone" | "jdpure"
    primary: tuple[str, str]
    templates: tuple[tuple[str, str], ...] = ()
    template_shell: bool = True
    script_prefix: str = ""
    notes: str = ""

    @property
    def prefix(self) -> str:
        return self.script_prefix or self.slug


@dataclass
class PluginDoc:
    header: dict[str, str]
    sections: dict[str, list[str]] = field(default_factory=dict)
    section_order: list[str] = field(default_factory=list)
    body: str = ""


@dataclass
class AppResult:
    spec: AppSpec
    plugin: bytes
    scripts: dict[str, bytes]
    header: dict[str, str]
    date: str
    changed: bool
    kept: dict[str, int]
    dropped: dict[str, list[str]]
    warnings: list[str]
    report: dict
    script_rows: list[dict] = field(default_factory=list)
    resource_rows: list[dict] = field(default_factory=list)
    primary_url: str = ""
    template_urls: list[str] = field(default_factory=list)


@dataclass
class MergeSource:
    tag: str
    url: str
    doc: PluginDoc
    updated_at: str = ""


def _hub(name: str) -> str:
    return HUB_PLUGIN_BASE + name


def _xingjiu(repo: str, filename: str | None = None) -> str:
    filename = filename or f"{repo}.plugin"
    return f"{XINGJIU_BASE}/{repo}/main/{quote(filename)}"


def _hey(path: str) -> str:
    return f"{HEY_BASE}/{path}"


def _devchristian(path: str) -> str:
    return f"{DEVCHRISTIAN_BASE}/{path}"


def _sweliar(path: str) -> str:
    return f"{SWELIAR_BASE}/{path}"


def _msdogo(path: str) -> str:
    return f"{MSDOGO_BASE}/{path}"


JDPURE_UPSTREAM = _hey("JDPure.plugin")

MERGED_XINGJIU_SPECS = [
    AppSpec("Cainiao_remove_ads.lpx", "Cainiao", "merged", ("xingjiu", _xingjiu("Cainiao")), (("keli", _hub("Cainiao_remove_ads.lpx")),)),
    AppSpec("Taobao_remove_ads.lpx", "Taobao", "merged", ("xingjiu", _xingjiu("Taobao")), (("keli", _hub("Taobao_remove_ads.lpx")),)),
    AppSpec("LuckinCoffee_remove_ads.lpx", "LuckinCoffee", "merged", ("xingjiu", _xingjiu("LuckinCoffee")), (("keli", _hub("LuckinCoffee_remove_ads.lpx")),)),
]

MERGED_HEY_SPECS = [
    AppSpec(
        "Amap_remove_ads.lpx",
        "Amap",
        "merged",
        ("hey", _hey("Amap/AmapPure.plugin")),
        (("keli", _hub("Amap_remove_ads.lpx")),),
    ),
    AppSpec(
        "FleaMarket_remove_ads.lpx",
        "FleaMarket",
        "merged",
        ("hey", _hey("Xianyu/XianyuPure.plugin")),
        (("keli", _hub("FleaMarket_remove_ads.lpx")),),
    ),
]

MERGED_DEVCHRISTIAN_SPECS = [
    AppSpec(
        "YouTube_remove_ads.lpx",
        "YouTube",
        "merged",
        ("devchristian", _devchristian("Plugins/YouTube.lpx")),
        (("keli", _hub("YouTube_remove_ads.lpx")),),
    ),
]

MERGED_SWELIAR_SPECS = [
    AppSpec(
        "DragonRead_remove_ads.lpx",
        "DragonRead",
        "merged",
        ("sweliar", _sweliar("FanqieNovel_AdBlock_Pro.lpx")),
        (("keli", _hub("DragonRead_remove_ads.lpx")),),
        notes=(
            "主上游为 sweliar/loon-fanqie-adblock 的 Pro 版；沿用可莉外壳字段；"
            "正文规则、重写、参数与脚本保持上游原文，不再添加本地放行补丁。"
        ),
    ),
]

MERGED_MSDOGO_SPECS = [
    AppSpec(
        "QQMusic_remove_ads.lpx",
        "QQMusic",
        "merged",
        ("msdogo", _msdogo("QQMusic_Remove_Ads.lpx")),
        (("keli", _hub("QQMusic_remove_ads.lpx")),),
    ),
]

APP_SPECS = [
    AppSpec(
        "JDPure.lpx",
        "JD",
        "jdpure",
        ("hey", JDPURE_UPSTREAM),
        (
            ("keli", _hub("JD_remove_ads.lpx")),
            ("keli", _hub("JDWaimai_remove_ads.lpx")),
        ),
        script_prefix="JD",
        notes=(
            "主上游为 Hey JDPure；沿用可莉旧京东外壳字段（名称、图标、openUrl、system 等）；"
            "作者 / 主页、loon_version、date 优先取主上游；正文与 [Mitm] / 规则保持上游原文，"
            "仅补充「我的」页保留我的工具。"
        ),
    ),
    *MERGED_XINGJIU_SPECS,
    *MERGED_HEY_SPECS,
    *MERGED_DEVCHRISTIAN_SPECS,
    *MERGED_SWELIAR_SPECS,
    *MERGED_MSDOGO_SPECS,
]

# Hub plugins replaced by this module (still present in the hub, so the hub
# mirror must keep the local replacement file instead of overwriting it).
MERGED_HUB_OVERRIDES = frozenset(
    spec.output for spec in APP_SPECS if spec.kind == "merged"
)
ALL_MERGE_OUTPUTS = frozenset(spec.output for spec in APP_SPECS)


# ---------------------------------------------------------------------------
# Plugin parsing and Loon syntax helpers
# ---------------------------------------------------------------------------

def _normalize_text(text: str) -> str:
    return normalize_newlines(text).removeprefix("\ufeff")


def parse_plugin(text: str) -> PluginDoc:
    normalized = _normalize_text(text)
    lines = normalized.splitlines()
    raw_lines = normalized.splitlines(keepends=True)
    header: dict[str, str] = {}
    index = 0
    while index < len(lines) and lines[index].startswith("#!"):
        raw = lines[index][2:]
        if "=" in raw:
            key, value = raw.split("=", 1)
            header[key.strip()] = value.strip()
        index += 1
    body = "".join(raw_lines[index:]).lstrip("\n")
    if body and not body.endswith("\n"):
        body += "\n"
    sections: dict[str, list[str]] = {}
    order: list[str] = []
    current: str | None = None
    for line in lines[index:]:
        match = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if match:
            raw_name = match.group(1).strip()
            current = SECTION_NAMES.get(raw_name.casefold(), raw_name)
            if current not in sections:
                sections[current] = []
                order.append(current)
            continue
        if current is not None:
            sections[current].append(line)
    return PluginDoc(
        header=header,
        sections=sections,
        section_order=order,
        body=body,
    )


def _clean_lines(lines: Iterable[str]) -> list[str]:
    cleaned = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        cleaned.append(stripped)
    return cleaned


def _parse_date(value: str) -> str:
    value = (value or "").strip()
    if not DATE_RE.match(value):
        return ""
    if len(value) == 10:
        return f"{value} 00:00:00"
    return value


def _normalize_iso_utc(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime(UTC_TIME_FORMAT)


def _normalize_header_date(value: str) -> str:
    raw = (value or "").strip()
    if not DATE_RE.match(raw):
        return ""
    fmt = "%Y-%m-%d %H:%M:%S" if len(raw) > 10 else "%Y-%m-%d"
    try:
        parsed = datetime.strptime(raw, fmt).replace(tzinfo=BEIJING_TZ)
    except ValueError:
        return ""
    return parsed.astimezone(timezone.utc).strftime(UTC_TIME_FORMAT)


def _github_commits_atom_url(url: str) -> str:
    match = GITHUB_RAW_RE.match(url)
    if not match:
        return ""
    owner, repo, ref, path = match.groups()
    return f"https://github.com/{owner}/{repo}/commits/{ref}/{path}.atom"


def _atom_latest_updated(payload: bytes) -> str:
    text = payload.decode("utf-8-sig", errors="replace")
    match = ATOM_UPDATED_RE.search(text)
    return _normalize_iso_utc(match.group(1)) if match else ""


def _source_updated_at(cache: HttpCache, url: str, doc: PluginDoc) -> str:
    """Return the source's latest update time normalized to UTC ISO text."""
    atom_url = _github_commits_atom_url(url)
    if atom_url:
        try:
            payload = _fetch_payload(cache, atom_url, "upstream commits")
            updated = _atom_latest_updated(payload)
            if updated:
                return updated
        except Exception:  # noqa: BLE001 - fall back to header date below
            pass
    return _normalize_header_date(doc.header.get("date", ""))


def _annotate_source_updates(
    sources: list[MergeSource],
    cache: HttpCache,
) -> list[MergeSource]:
    """Record each source's update time without changing the configured roles."""
    for source in sources:
        source.updated_at = _source_updated_at(cache, source.url, source.doc)
    return sources


def _render_header(header: dict[str, str]) -> list[str]:
    lines: list[str] = []
    used: set[str] = set()
    for key in HEADER_ORDER:
        if key in header:
            lines.append(f"#!{key}={header[key]}")
            used.add(key)
        elif key in HEADER_DEFAULTS:
            lines.append(f"#!{key}={HEADER_DEFAULTS[key]}")
            used.add(key)
    for key, value in header.items():
        if key not in used:
            lines.append(f"#!{key}={value}")
    return lines


def _merge_header(
    primary_doc: PluginDoc,
    *,
    shell_doc: PluginDoc | None,
    use_template_shell: bool,
    date: str,
) -> dict[str, str]:
    primary_header = primary_doc.header
    shell_header = shell_doc.header if shell_doc is not None else {}
    if use_template_shell:
        # Only adopt the standard shell fields; unknown template headers must
        # never leak into the generated plugin.
        merged = {
            key: shell_header.get(key) or primary_header.get(key, "")
            for key in ("name", "openUrl", "tag", "icon")
        }
        merged["desc"] = primary_header.get("desc") or shell_header.get("desc", "")
        merged["system"] = (
            shell_header.get("system") or primary_header.get("system", "")
        )
        merged["system_version"] = (
            shell_header.get("system_version")
            or primary_header.get("system_version", "")
        )
        loon_version = primary_header.get("loon_version") or shell_header.get(
            "loon_version", ""
        )
        if loon_version:
            merged["loon_version"] = loon_version
    else:
        merged = dict(primary_header)
    # Author/homepage must not inherit the kelee template shell (or other
    # templates): only the primary Xingjiu / Hey upstream provides attribution.
    homepage = normalize_xingjiu_link(primary_header.get("homepage", ""))
    if homepage:
        merged["homepage"] = homepage
    else:
        merged.pop("homepage", None)
    merged["author"] = normalize_author_value(primary_header.get("author", ""))
    merged["date"] = date
    return merged


def _find_script_urls(line: str, plugin_url: str) -> list[str]:
    urls = [match.group(0) for match in JS_URL_RE.finditer(line)]
    # Relative script-path references (rare, resolve against plugin URL).
    for match in _RELATIVE_SCRIPT_RE.finditer(line):
        value = match.group("path")
        if not value.lower().startswith(("http://", "https://")):
            urls.append(urljoin(plugin_url, value))
    seen: list[str] = []
    for url in urls:
        if url not in seen:
            seen.append(url)
    return seen


def _rewrite_scripts(line: str, url_map: dict[str, str], plugin_url: str = "") -> str:
    result = replace_url_tokens(line, url_map)
    if not plugin_url:
        return result
    result = _rewrite_relative_script_paths(result, url_map, plugin_url)
    return _rewrite_relative_resource_urls(result, url_map, plugin_url)


def _decode_plugin(payload: bytes, label: str) -> str:
    try:
        return _normalize_text(payload.decode("utf-8-sig"))
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{label}: upstream plugin is not UTF-8: {error}") from error


def _section_name(line: str) -> str | None:
    match = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
    if not match:
        return None
    raw = match.group(1).strip()
    return SECTION_NAMES.get(raw.casefold(), raw)


def _body_active_lines(body: str) -> Iterable[str]:
    """Yield non-comment lines from sections that may hold script/resource URLs."""
    section: str | None = None
    for line in body.splitlines():
        heading = _section_name(line)
        if heading is not None:
            section = heading
            continue
        if section is None or section in {"Argument", "Rule"}:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        yield line


def _map_active_body_lines(body: str, transform) -> str:
    """Rewrite eligible body lines while keeping all other text untouched."""
    if not body:
        return body
    output: list[str] = []
    section: str | None = None
    for line in body.splitlines():
        heading = _section_name(line)
        if heading is not None:
            section = heading
            output.append(line)
            continue
        stripped = line.strip()
        if (
            section is not None
            and section not in {"Argument", "Rule"}
            and stripped
            and not stripped.startswith(("#", "//"))
        ):
            line = transform(line)
        output.append(line)
    trailing = "\n" if body.endswith("\n") else ""
    return "\n".join(output) + trailing


def _build_primary_sections(
    primary_doc: PluginDoc,
) -> tuple[dict[str, list[str]], dict[str, int], dict[str, list[str]], list[str]]:
    """Return the primary plugin's sections unchanged (no merge, dedupe or sorting)."""
    sections = {
        name: list(primary_doc.sections.get(name, []))
        for name in primary_doc.section_order
    }
    kept_primary = sum(len(_clean_lines(lines)) for lines in sections.values())
    return sections, {"primary": kept_primary, "template": 0}, {}, []


def _collect_asset_urls(
    body: str,
    plugin_url: str,
    tag: str,
    local_prefix: str,
    finder,
) -> list[tuple[str, str]]:
    """Collect remote asset URLs from the primary body in order."""
    urls: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in _body_active_lines(body):
        for url in finder(line, plugin_url):
            if url in seen or url.startswith(local_prefix):
                continue
            seen.add(url)
            urls.append((url, tag))
    return urls


def _header_date(text: str) -> str:
    match = re.search(r"(?m)^#!date\s*=\s*(.*)$", text.removeprefix("\ufeff"))
    return match.group(1).strip() if match else ""


def _build_app_result(
    spec: AppSpec,
    root: Path,
    cache: HttpCache,
    base_url: str,
    *,
    now: str | None = None,
) -> AppResult:
    now = now or now_beijing()
    label = spec.output
    warnings: list[str] = []

    if spec.kind == "jdpure":
        local_plugin_path = root / "Plugins" / spec.output
        if not local_plugin_path.is_file():
            raise RuntimeError(f"{label}: local JDPure plugin missing")
        primary_text = _decode_plugin(local_plugin_path.read_bytes(), label)
        source_list = [
            MergeSource(spec.primary[0], spec.primary[1], parse_plugin(primary_text))
        ]
        for tag, url in spec.templates:
            payload = _fetch_payload(cache, url, f"{label} template")
            source_list.append(
                MergeSource(tag, url, parse_plugin(_decode_plugin(payload, label)))
            )
        for source in source_list:
            source.updated_at = _normalize_header_date(
                source.doc.header.get("date", "")
            )
    else:
        source_list = [
            MergeSource(
                spec.primary[0],
                spec.primary[1],
                parse_plugin(
                    _decode_plugin(
                        _fetch_payload(cache, spec.primary[1], f"{label} primary"),
                        label,
                    )
                ),
            )
        ]
        for tag, url in spec.templates:
            payload = _fetch_payload(cache, url, f"{label} template")
            source_list.append(
                MergeSource(tag, url, parse_plugin(_decode_plugin(payload, label)))
            )
        if spec.kind == "merged" and len(source_list) > 1:
            source_list = _annotate_source_updates(source_list, cache)

    primary_source = source_list[0]
    primary_doc = primary_source.doc
    primary_url = primary_source.url
    sources = [
        {
            "tag": source.tag,
            "url": source.url,
            "kind": "primary" if index == 0 else "template",
            "updated_at": source.updated_at,
        }
        for index, source in enumerate(source_list)
    ]

    _, kept, dropped, merge_warnings = _build_primary_sections(primary_doc)
    warnings.extend(merge_warnings)

    local_base = base_url.rstrip("/")
    local_script_prefix = f"{local_base}/{SCRIPT_DIR}/"
    local_resource_prefix = f"{local_base}/{RESOURCE_DIR}/"
    body_text = primary_doc.body
    primary_urls = _collect_asset_urls(
        body_text,
        primary_url,
        primary_source.tag,
        local_script_prefix,
        _find_script_urls,
    )
    primary_resources = _collect_asset_urls(
        body_text,
        primary_url,
        primary_source.tag,
        local_resource_prefix,
        _find_resource_urls,
    )
    used_names: set[str] = set()
    url_map: dict[str, str] = {}
    script_payloads: dict[str, bytes] = {}
    script_sources: dict[str, str] = {}
    resource_payloads: dict[str, bytes] = {}
    resource_sources: dict[str, str] = {}

    for url, tag in primary_urls:
        payload = _fetch_payload(cache, url, f"{label} script")
        local_name = _local_script_name(spec.prefix, tag, url, used_names)
        script_payloads[local_name] = _decode_js(payload, f"{label} script {url}")
        script_sources[local_name] = url
        url_map[url] = f"{local_script_prefix}{local_name}"
    for url, tag in primary_resources:
        payload = _fetch_payload(cache, url, f"{label} resource")
        local_name = _local_resource_name(spec.prefix, tag, url, used_names)
        resource_payloads[local_name] = _decode_resource(payload, f"{label} resource {url}")
        resource_sources[local_name] = url
        url_map[url] = f"{local_resource_prefix}{local_name}"

    # Local ShuntRules asset URLs are not refetched, but version query strings
    # and fragments still need to be canonicalized before rewrite/validation.
    for line in _body_active_lines(body_text):
        for url in _find_script_urls(line, primary_url):
            name = _local_script_reference(url, local_base)
            if name is not None:
                canonical = f"{local_script_prefix}{name}"
                if url != canonical:
                    url_map[url] = canonical
        for url in _find_resource_urls(line, primary_url):
            name = _local_resource_reference(url, local_base)
            if name is not None:
                canonical = f"{local_resource_prefix}{name}"
                if url != canonical:
                    url_map[url] = canonical

    body_text = _map_active_body_lines(
        body_text,
        lambda line: _rewrite_scripts(line, url_map, primary_url),
    )
    for line in _body_active_lines(body_text):
        for url in _find_script_urls(line, primary_url):
            if _local_script_reference(url, local_base) is None:
                raise RuntimeError(f"{label}: unrewritten script URL: {url}")
        for url in _find_resource_urls(line, primary_url):
            if _local_resource_reference(url, local_base) is None:
                raise RuntimeError(f"{label}: unrewritten resource URL: {url}")

    primary_date = _parse_date(primary_doc.header.get("date", ""))
    previous_path = root / "Plugins" / spec.output
    try:
        previous_text = _decode_plugin(previous_path.read_bytes(), label)
    except (OSError, RuntimeError):
        previous_text = ""
    previous_date = _header_date(previous_text) if previous_text else ""
    previous_date_full = bool(FULL_DATE_RE.match(previous_date))

    shell_source = next(
        (source for source in source_list if source.tag == "keli"),
        None,
    )
    shell_doc = shell_source.doc if shell_source is not None else None
    use_template_shell = spec.template_shell and shell_doc is not None
    provisional_date = "1970-01-01 00:00:00"
    provisional_header = _merge_header(
        primary_doc,
        shell_doc=shell_doc,
        use_template_shell=use_template_shell,
        date=provisional_date,
    )
    provisional = "\n".join(_render_header(provisional_header)) + "\n\n" + body_text
    if (
        previous_text
        and previous_date_full
        and _strip_date(previous_text) == _strip_date(provisional)
        and (not primary_date or previous_date == primary_date)
    ):
        final_date = previous_date
        final_text = previous_text
        changed = False
    else:
        # Follow a valid primary upstream date exactly; only fall back to the
        # merge generation time when the upstream has no usable date. Unchanged
        # output keeps its previous generation timestamp to stay idempotent.
        final_date = primary_date or now
        final_header = _merge_header(
            primary_doc,
            shell_doc=shell_doc,
            use_template_shell=use_template_shell,
            date=final_date,
        )
        final_text = "\n".join(_render_header(final_header)) + "\n\n" + body_text
        changed = True
    final_header = parse_plugin(final_text).header
    plugin_bytes = final_text.encode("utf-8")

    # Write scripts/resources and plugin atomically; keep previous files on failure.
    script_dir = root / SCRIPT_DIR
    resource_dir = root / RESOURCE_DIR
    if resource_payloads:
        resource_dir.mkdir(parents=True, exist_ok=True)
    changes: list[tuple[Path, bytes]] = []
    for name, data in sorted(script_payloads.items()):
        path = script_dir / name
        try:
            old = path.read_bytes()
        except OSError:
            old = b""
        if old != data:
            changes.append((path, data))
    for name, data in sorted(resource_payloads.items()):
        path = resource_dir / name
        try:
            old = path.read_bytes()
        except OSError:
            old = b""
        if old != data:
            changes.append((path, data))
    try:
        old_plugin = previous_path.read_bytes()
    except OSError:
        old_plugin = None
    if old_plugin != plugin_bytes:
        # Even when only line endings/BOM differ (changed=False), rewrite the
        # normalized bytes so the manifest hash matches the file on disk.
        changes.append((previous_path, plugin_bytes))
    if changes:
        replace_files(changes)
    # Remove scripts/resources owned by this output that are no longer referenced.
    # Keep already-local references whose files are not managed by this merge run.
    local_script_refs: set[str] = set()
    local_resource_refs: set[str] = set()
    for line in _body_active_lines(body_text):
        for url in _find_script_urls(line, primary_url):
            name = _local_script_reference(url, local_base)
            if name is not None:
                local_script_refs.add(name)
        for url in _find_resource_urls(line, primary_url):
            name = _local_resource_reference(url, local_base)
            if name is not None:
                local_resource_refs.add(name)
    if script_dir.is_dir():
        for path in script_dir.glob(f"{spec.prefix}__*.js"):
            if (
                path.is_file()
                and path.name not in script_payloads
                and path.name not in local_script_refs
            ):
                path.unlink()
    if resource_dir.is_dir():
        for path in resource_dir.glob(f"{spec.prefix}__*"):
            if (
                path.is_file()
                and path.name not in resource_payloads
                and path.name not in local_resource_refs
            ):
                path.unlink()

    script_rows = []
    for name in sorted(script_payloads):
        payload = script_payloads[name]
        try:
            fields = version_fields(payload.decode("utf-8"))
        except Exception:  # noqa: BLE001 - metadata is best effort
            fields = {}
        script_rows.append({
            "file": f"{SCRIPT_DIR}/{name}",
            "source": script_sources.get(name, ""),
            **fields,
            "sha256": sha256(payload),
            "size": len(payload),
        })
    resource_rows = [
        {
            "file": f"{RESOURCE_DIR}/{name}",
            "source": resource_sources.get(name, ""),
            "sha256": sha256(resource_payloads[name]),
            "size": len(resource_payloads[name]),
        }
        for name in sorted(resource_payloads)
    ]

    template_urls_report = [source.url for source in source_list[1:]]
    report = {
        "name": final_header.get("name", spec.slug),
        "kind": spec.kind,
        "primary": primary_url,
        "templates": template_urls_report,
        "sources": sources,
        "kept": kept,
        "dropped": {key: len(value) if isinstance(value, list) else value for key, value in dropped.items()},
        "dropped_examples": {key: value[:8] for key, value in dropped.items() if value},
        "warnings": warnings,
        "scripts": [row["file"] for row in script_rows],
        "date": final_header.get("date", final_date),
        "changed": changed,
    }
    if resource_rows:
        report["resources"] = [row["file"] for row in resource_rows]
    if spec.notes:
        report["notes"] = spec.notes

    result = AppResult(
        spec=spec,
        plugin=plugin_bytes,
        scripts=script_payloads,
        header=final_header,
        date=final_header.get("date", final_date),
        changed=changed,
        kept=kept,
        dropped=dropped,
        warnings=warnings,
        report=report,
        resource_rows=resource_rows,
        primary_url=primary_url,
        template_urls=template_urls_report,
    )
    result.report["sha256"] = sha256(plugin_bytes)
    result.report["size"] = len(plugin_bytes)
    result.script_rows = script_rows
    return result


def _row_for_result(result: AppResult) -> dict:
    spec = result.spec
    header = result.header
    row = {
        "name": header.get("name") or spec.slug,
        "file": f"Plugins/{spec.output}",
        "kind": spec.kind,
        "primary": result.primary_url or spec.primary[1],
        "templates": result.template_urls or [url for _, url in spec.templates],
        "date": header.get("date", ""),
        "changed": result.changed,
        "sha256": sha256(result.plugin),
        "size": len(result.plugin),
        "scripts": result.script_rows,
    }
    if result.resource_rows:
        row["resources"] = result.resource_rows
    return row


def _load_previous_merged(manifest: dict) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    previous = manifest.get("merged")
    if isinstance(previous, list):
        for row in previous:
            if isinstance(row, dict) and isinstance(row.get("file"), str):
                rows[Path(row["file"]).name] = row
    return rows


def _merge_jdpure_manifest_row(
    previous: dict | None,
    result: AppResult,
    root: Path,
) -> dict:
    previous = previous if isinstance(previous, dict) else {}
    row = dict(previous)
    header = result.header
    row.update({
        "name": "JDPure",
        "plugin": f"Plugins/{result.spec.output}",
        "plugin_source": result.primary_url or result.spec.primary[1],
        "date": header.get("date", result.date),
        "sha256": sha256(result.plugin),
        "size": len(result.plugin),
    })
    old_scripts = {
        Path(item["file"]).name: item
        for item in previous.get("scripts", [])
        if isinstance(item, dict) and isinstance(item.get("file"), str)
    }
    new_scripts = {Path(item["file"]).name: item for item in result.script_rows}
    final_text = result.plugin.decode("utf-8")
    scripts: list[dict] = []
    script_dir = root / SCRIPT_DIR
    for script_name in sorted(set(LOCAL_SCRIPT_RE.findall(
        "\n".join(_body_active_lines(final_text)),
    ))):
        script_path = script_dir / script_name
        if not script_path.is_file():
            continue
        payload = read_lf_bytes(script_path)
        try:
            script_text = payload.decode("utf-8-sig")
        except UnicodeDecodeError:
            fields = {}
        else:
            # Keep script manifest hashes on UTF-8 LF text without a BOM.
            payload = script_text.encode("utf-8")
            fields = version_fields(script_text)
        if script_name in new_scripts:
            merged_row = dict(old_scripts.get(script_name, {}))
            merged_row.update(new_scripts[script_name])
        elif script_name in old_scripts and old_scripts[script_name].get("sha256") == sha256(payload):
            merged_row = dict(old_scripts[script_name])
            merged_row["size"] = len(payload)
        else:
            merged_row = dict(old_scripts.get(script_name, {}))
            merged_row.update({
                "file": f"{SCRIPT_DIR}/{script_name}",
                "sha256": sha256(payload),
                "size": len(payload),
            })
        for key in ("version", "body_sha256"):
            merged_row.pop(key, None)
        merged_row.update(fields)
        scripts.append(merged_row)
    script_rows_by_name = {
        Path(row["file"]).name: row for row in scripts if isinstance(row.get("file"), str)
    }
    scripts_changed = set(old_scripts) != set(script_rows_by_name) or any(
        old_scripts[name] != row for name, row in script_rows_by_name.items()
    )
    changed = bool(result.changed or scripts_changed)
    result.changed = changed
    result.report["changed"] = changed
    row["changed"] = changed
    row["scripts"] = scripts
    return row


def build_plugin_merges_mirror(
    root: Path,
    cache: HttpCache,
    base_url: str = DEFAULT_BASE_URL,
    *,
    only: set[str] | None = None,
    now: str | None = None,
) -> dict:
    root = Path(root)
    plugin_dir = root / "Plugins"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    (root / SCRIPT_DIR).mkdir(parents=True, exist_ok=True)

    manifest_path = plugin_dir / "manifest.json"
    previous_manifest = read_json(manifest_path)
    report_path = root / REPORT_FILE
    previous_report = read_json(report_path)
    previous_apps = (
        previous_report.get("apps", {})
        if isinstance(previous_report.get("apps"), dict)
        else {}
    )

    specs = [spec for spec in APP_SPECS if only is None or spec.output in only]
    successful: dict[str, AppResult] = {}
    errors: dict[str, str] = {}
    for spec in specs:
        try:
            result = _build_app_result(
                spec, root, cache, base_url, now=now
            )
        except Exception as error:  # noqa: BLE001 - keep other apps updating
            reason = f"{type(error).__name__}: {error}"
            errors[spec.output] = reason
            print(f"::warning title=Plugin merge skipped::{spec.output}: {reason}")
            print(f"merge: {spec.output} skipped ({reason})")
            continue
        successful[spec.output] = result
        print(
            f"merge: {spec.output} date={result.date} "
            f"kept={result.kept['primary']}+{result.kept['template']} "
            f"scripts={len(result.scripts)} changed={result.changed}"
        )

    # Manifest: merge new rows with previous rows for apps that failed or were
    # not selected in this run. A full run also drops rows for outputs that are
    # no longer part of APP_SPECS.
    merged_rows = _load_previous_merged(previous_manifest)
    if only is None:
        active_outputs = {spec.output for spec in specs if spec.kind != "jdpure"}
        merged_rows = {
            name: row for name, row in merged_rows.items() if name in active_outputs
        }
    for output, result in successful.items():
        if result.spec.kind == "jdpure":
            continue
        merged_rows[output] = _row_for_result(result)
    manifest = dict(previous_manifest)
    # Taobao and DragonRead are now merged with all other upstream plugins;
    # drop the legacy dedicated-builder entries once the unified pipeline takes over.
    manifest.pop("taobao", None)
    manifest.pop("taobao_error", None)
    manifest.pop("dragonread", None)
    manifest.pop("dragonread_error", None)
    manifest["merged"] = [
        merged_rows[name] for name in sorted(merged_rows, key=str.casefold)
    ]
    jdpure_result = successful.get("JDPure.lpx")
    if jdpure_result is not None:
        manifest["jdpure"] = _merge_jdpure_manifest_row(
            previous_manifest.get("jdpure"), jdpure_result, root
        )
    manifest_errors = (
        dict(previous_manifest.get("merged_errors") or {})
        if only is not None
        else {}
    )
    for spec in specs:
        manifest_errors.pop(spec.output, None)
    manifest_errors.update(errors)
    if manifest_errors:
        manifest["merged_errors"] = dict(sorted(manifest_errors.items()))
    else:
        manifest.pop("merged_errors", None)
    _write_json(manifest_path, manifest)

    # Report: preserve previous entries for apps not rebuilt in this run.
    apps = dict(previous_apps) if only is not None else {}
    for output, result in successful.items():
        apps[output] = result.report
    for output, reason in errors.items():
        previous_entry = previous_apps.get(output) if isinstance(previous_apps, dict) else None
        entry = dict(previous_entry) if isinstance(previous_entry, dict) else {}
        entry["error"] = reason
        apps[output] = entry
    previous_errors = (
        previous_report.get("errors")
        if only is not None and isinstance(previous_report.get("errors"), dict)
        else {}
    )
    report_errors = dict(previous_errors)
    for spec in specs:
        report_errors.pop(spec.output, None)
    report_errors.update(errors)
    report = {
        "version": 1,
        "upstreams": dict(UPSTREAM_URLS),
        "retired": dict(sorted(RETIRED_PLUGIN_MAP.items())),
        "errors": dict(sorted(report_errors.items())),
        "apps": {key: apps[key] for key in sorted(apps, key=str.casefold)},
    }
    _write_json(report_path, report)

    # Refresh hub rows for every local override so hashes and metadata match the
    # final merged files written above.
    try:
        from .plugins import _refresh_saved_hub

        _refresh_saved_hub(root)
    except Exception as error:  # noqa: BLE001 - snapshot refresh is best effort
        print(f"merge: hub snapshot refresh skipped ({error})")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        help="build only the given output filename (repeatable)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    cache = HttpCache(
        root / ".cache" / "http",
        timeout=30,
        retries=3,
        workers=12,
        user_agent=USER_AGENT,
        max_age=3600,
    )
    only = set(args.only) if args.only else None
    unknown = only - ALL_MERGE_OUTPUTS if only else set()
    if unknown:
        print(f"merge: unknown output(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    report = build_plugin_merges_mirror(
        root, cache, args.base_url, only=only
    )
    apps = report.get("apps", {})
    built = sum(1 for item in apps.values() if isinstance(item, dict) and not item.get("error"))
    errored = len(report.get("errors") or {})
    print(f"merge: {built} plugin(s) ready, {errored} error(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
