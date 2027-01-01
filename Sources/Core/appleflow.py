"""Convert the upstream AppleFlow SiriAI-CHA Surge module to a Loon .lpx plugin."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .build import now_beijing
from .fetch import HttpCache
from .jdpure import parse_header, reorder_header
from .plugin_utils import (
    fresh_payload as _fresh_payload,
    normalize_author_value,
    normalize_newlines,
    normalize_xingjiu_link,
    parse_sections as _parse_sections,
    replace_files as _replace_files,
    sha256,
    strip_date as _strip_date,
)

PLUGIN_URL = (
    "https://raw.githubusercontent.com/Kianuni/AppleFlow/main/modules/"
    "AppleFlow-SiriAI-CHA.sgmodule"
)
PLUGIN_FILENAME = "AppleFlow-SiriAI-CHA.lpx"
PLUGIN_FILE = f"Plugins/{PLUGIN_FILENAME}"
PLUGIN_NAME = "AppleFlow"
PLUGIN_HOMEPAGE = "https://kianuni.github.io/AppleFlow/"
PLUGIN_OPEN_URL = PLUGIN_HOMEPAGE
PLUGIN_TAG = "功能增强"
PLUGIN_SYSTEM = "iOS, iPadOS, macOS"
PLUGIN_LOON_VERSION = "3.5.1(998)"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
ICON_PATH = "Icons/App/AppleFlow.png"
POLICY_RE = re.compile(r"\{\{\{\s*Policy\s*\}\}\}")
PLACEHOLDER_RE = re.compile(r"\{\{\{.*?\}\}\}")


@dataclass
class AppleFlowResult:
    plugin: bytes
    date: str
    changed: bool


def _loon_header(
    header: dict[str, str], *, date: str, base_url: str
) -> dict[str, str]:
    default_author = "Kianuni[https://github.com/Kianuni/AppleFlow]"
    author = header.get("author") or default_author
    return {
        "name": header.get("name") or "AppleFlow · Siri AI (Beta)",
        "desc": header.get("desc") or "",
        "openUrl": PLUGIN_OPEN_URL,
        "author": normalize_author_value(author),
        "tag": PLUGIN_TAG,
        "system": PLUGIN_SYSTEM,
        "system_version": "",
        "loon_version": PLUGIN_LOON_VERSION,
        "homepage": normalize_xingjiu_link(
            header.get("homepage") or PLUGIN_HOMEPAGE
        ),
        "icon": f"{base_url.rstrip('/')}/{ICON_PATH}",
        "date": date,
    }


def convert_sgmodule(
    text: str, *, date: str, base_url: str = DEFAULT_BASE_URL
) -> str:
    """Convert the Surge sgmodule header and [Rule] section to Loon .lpx format."""
    header, body = parse_header(text)
    if not header.get("name"):
        raise ValueError("AppleFlow: upstream header missing name")
    if not header.get("desc"):
        raise ValueError("AppleFlow: upstream header missing desc")
    _, sections = _parse_sections(body)
    sections = [(name, lines) for name, lines in sections if any(
        line.strip() and not line.lstrip().startswith("#") for line in lines
    ) or name == "Rule"]
    rule_sections = [lines for name, lines in sections if name == "Rule"]
    if not rule_sections:
        raise ValueError("AppleFlow: [Rule] section missing")
    if any(name != "Rule" for name, _ in sections):
        unknown = next(name for name, _ in sections if name != "Rule")
        raise ValueError(f"AppleFlow: unsupported section [{unknown}]")
    rules = [line for lines in rule_sections for line in lines]
    converted: list[str] = []
    for raw_line in rules:
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            converted.append(line)
            continue
        if PLACEHOLDER_RE.search(line):
            line = POLICY_RE.sub("PROXY", line)
            if PLACEHOLDER_RE.search(line):
                raise ValueError(f"AppleFlow: unsupported placeholder in rule: {raw_line}")
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 3 or not all(parts[:3]):
            raise ValueError(f"AppleFlow: invalid rule: {raw_line}")
        converted.append(",".join(parts))
    if not any(not line.startswith("#") for line in converted):
        raise ValueError("AppleFlow: [Rule] section has no rules")
    body = "[Rule]\n" + "\n".join(converted)
    return reorder_header(
        _loon_header(header, date=date, base_url=base_url), body
    )


def build_appleflow(
    upstream: str,
    *,
    local_plugin: str | None = None,
    base_url: str = DEFAULT_BASE_URL,
    date: str | None = None,
) -> AppleFlowResult:
    local_plugin = (
        normalize_newlines(local_plugin) if local_plugin else local_plugin
    )
    provisional = convert_sgmodule(
        upstream, date="1970-01-01 00:00:00", base_url=base_url
    )
    if local_plugin and _strip_date(local_plugin) == _strip_date(provisional):
        local_date = parse_header(local_plugin)[0].get("date", "")
        return AppleFlowResult(local_plugin.encode(), local_date, False)
    stamp = date or now_beijing()
    plugin = convert_sgmodule(upstream, date=stamp, base_url=base_url)
    return AppleFlowResult(plugin.encode(), stamp, True)


def build_appleflow_mirror(
    root: Path, cache: HttpCache, base_url: str | None = None
) -> dict:
    base_url = base_url or DEFAULT_BASE_URL
    raw = _fresh_payload(cache, PLUGIN_URL, "AppleFlow")
    try:
        upstream = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"AppleFlow: upstream is not UTF-8: {error}") from error
    plugin_path = root / PLUGIN_FILE
    try:
        local = plugin_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        local = None
    result = build_appleflow(upstream, local_plugin=local, base_url=base_url)
    try:
        unchanged = plugin_path.read_bytes() == result.plugin
    except OSError:
        unchanged = False
    if not unchanged:
        _replace_files([(plugin_path, result.plugin)])
    return {
        "name": PLUGIN_NAME,
        "plugin": PLUGIN_FILE,
        "plugin_source": PLUGIN_URL,
        "date": result.date,
        "changed": result.changed,
        "sha256": sha256(result.plugin),
        "size": len(result.plugin),
        "scripts": [],
    }
