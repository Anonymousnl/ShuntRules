"""Shared helpers for Loon plugin generators and manifests."""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path

from .fetch import HttpCache

SECTION_RE = re.compile(r"^\[([^\]]+)\]$")
AUTHOR_FALLBACK_LINK = "https://hub.kelee.one"
XINGJIU_REPOSITORY = "https://github.com/xingjiu29/XinG9"
XINGJIU_LEGACY_LINK = "https://t.me/XinG9102"
KNOWN_AUTHOR_LINKS = {
    "杏九": XINGJIU_REPOSITORY,
    "Hey-sayiwanna": "https://github.com/Hey-sayiwanna/Surge-Modules",
    "devchristian1337": "https://github.com/devchristian1337/loon-plugins",
    "sweliar": "https://github.com/sweliar/loon-fanqie-adblock",
    "msdogo": "https://github.com/msdogo/loon-plugins",
}
# Plugins referenced by the desktop Loon.lcf. The plugin sync only mirrors,
# generates and keeps this subset instead of the whole kelee hub catalogue.
ACTIVE_PLUGIN_FILENAMES = (
    "BlockAdvertisers.lpx",
    "Block_HTTPDNS.lpx",
    "Prevent_DNS_Leaks.lpx",
    "Remove_ads_by_keli.lpx",
    "12306_remove_ads.lpx",
    "Amap_remove_ads.lpx",
    "BaiduSearchWebpage_remove_ads.lpx",
    "Bilibili_remove_ads.lpx",
    "Cainiao_remove_ads.lpx",
    "DiDi_remove_ads.lpx",
    "Douyu_remove_ads.lpx",
    "DragonRead_remove_ads.lpx",
    "FleaMarket_remove_ads.lpx",
    "HKDouYin_remove_ads.lpx",
    "JDPure.lpx",
    "LuckinCoffee_remove_ads.lpx",
    "QQMusic_remove_ads.lpx",
    "RedPaper_remove_ads.lpx",
    "SF-Express_remove_ads.lpx",
    "Taobao_remove_ads.lpx",
    "TXDocs_remove_ads.lpx",
    "Watermark_remove_ads.lpx",
    "Weixin_Official_Accounts_remove_ads.lpx",
    "WexinMiniPrograms_Remove_ads.lpx",
    "WPS_Documents_remove_ads.lpx",
    "YouTube_remove_ads.lpx",
    "AppleFlow-SiriAI-CHA.lpx",
    "CamScanner_unlock.lpx",
    "QQ_Redirect.lpx",
    "Weixin_external_links_unlock.lpx",
)
_URL_PREFIX_BOUNDARY = r"[A-Za-z0-9._~:/?#@%+-]"
_URL_SUFFIX_BOUNDARY = r"[A-Za-z0-9._~:/?#@&=%+-]"


def replace_url_tokens(text: str, replacements: dict[str, str]) -> str:
    """Replace exact URL tokens without touching longer URLs sharing a prefix."""
    for old in sorted(replacements, key=len, reverse=True):
        if not old or old not in text:
            continue
        pattern = re.compile(
            rf"(?<!{_URL_PREFIX_BOUNDARY}){re.escape(old)}"
            rf"(?!{_URL_SUFFIX_BOUNDARY})"
        )
        text = pattern.sub(lambda _match, value=replacements[old]: value, text)
    return text


def _split_author_parts(value: str) -> list[str]:
    """Split an author list on commas that are outside ``[link]`` brackets."""
    parts: list[str] = []
    buffer: list[str] = []
    depth = 0
    for char in value:
        if char == "[":
            depth += 1
        elif char == "]" and depth:
            depth -= 1
        if char in ",，" and depth == 0:
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return parts


def parse_author_entries(value: str) -> list[tuple[str, str | None]]:
    entries: list[tuple[str, str | None]] = []
    for raw in _split_author_parts(value):
        part = raw.strip()
        if not part:
            continue
        start = part.find("[")
        if start > 0 and part.endswith("]"):
            name = part[:start].strip()
            link = part[start + 1 : -1].strip() or None
        else:
            name = part
            link = None
        if name:
            entries.append((name, link))
    return entries


def normalize_xingjiu_link(value: str) -> str:
    """Map the retired Xingjiu Telegram URL to the repository address."""
    if (value or "").strip().rstrip("/") == XINGJIU_LEGACY_LINK:
        return XINGJIU_REPOSITORY
    return value


def normalize_author_value(
    value: str, *, fallback_link: str = AUTHOR_FALLBACK_LINK
) -> str:
    """Canonical author format: ``Name[link], Name2[link2]``."""
    fallback = (fallback_link or "").strip() or AUTHOR_FALLBACK_LINK
    entries: list[str] = []
    seen: set[str] = set()
    for name, link in parse_author_entries(value):
        resolved = link or KNOWN_AUTHOR_LINKS.get(name) or fallback
        resolved = normalize_xingjiu_link(resolved)
        entry = f"{name}[{resolved}]"
        if entry not in seen:
            entries.append(entry)
            seen.add(entry)
    return ", ".join(entries)


def _normalize_header_line(
    text: str,
    key: str,
    normalize_value: Callable[[str], str | None],
) -> str:
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    lines = text.removeprefix("\ufeff").splitlines(keepends=True)
    pattern = re.compile(rf"^#!{re.escape(key)}\s*=\s*(.*)$")
    for index, line in enumerate(lines):
        content = line.rstrip("\r\n")
        ending = line[len(content) :]
        if not content.startswith("#!"):
            if content.strip():
                break
            continue
        match = pattern.match(content)
        if not match:
            continue
        value = normalize_value(match.group(1))
        if value is None:
            return text
        replacement = f"#!{key}={value}{ending}"
        if replacement == line:
            return text
        lines[index] = replacement
        return bom + "".join(lines)
    return text


def normalize_author_header(
    text: str, *, fallback_link: str = AUTHOR_FALLBACK_LINK
) -> str:
    """Rewrite the plugin's ``#!author`` header line without touching its body."""
    return _normalize_header_line(
        text,
        "author",
        lambda value: normalize_author_value(
            value, fallback_link=fallback_link
        )
        or None,
    )


def normalize_homepage_header(text: str) -> str:
    """Replace the retired Xingjiu homepage URL without touching other headers."""

    def normalize(value: str) -> str | None:
        stripped = value.strip()
        normalized = normalize_xingjiu_link(stripped)
        return normalized if normalized != stripped else None

    return _normalize_header_line(text, "homepage", normalize)


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_lf_bytes(path: Path) -> bytes:
    """Read a file with CRLF/CR normalized to LF for stable manifest hashes."""
    return (
        path.read_bytes()
        .replace(b"\r\n", b"\n")
        .replace(b"\r", b"\n")
    )


def trim_blank(lines: list[str]) -> list[str]:
    start = 0
    end = len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return lines[start:end]


def parse_sections(body: str) -> tuple[list[str], list[tuple[str, list[str]]]]:
    preamble: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    for line in body.splitlines():
        match = SECTION_RE.match(line.strip())
        if match:
            current = []
            sections.append((match.group(1), current))
        elif current is None:
            preamble.append(line)
        else:
            current.append(line)
    return preamble, sections


def read_json(path: Path) -> dict:
    """Load a JSON object, returning {} when the file is missing or unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def fresh_payload(cache: HttpCache, url: str, label: str) -> bytes:
    """Fetch an upstream payload, rejecting a stale-cache fallback."""
    result = cache.fetch(url)
    if getattr(result, "stale", False):
        raise RuntimeError(f"{label}: upstream cache is stale: {url}")
    return result.data


def strip_date(text: str) -> str:
    return re.sub(r"^#!date=.*$", "#!date=", text, flags=re.MULTILINE)


def _write_bytes(path: Path, data: bytes) -> None:
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temp.write_bytes(data)
        temp.replace(path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def write_bytes_if_changed(path: Path, data: bytes) -> bool:
    """Atomically replace ``path`` with ``data`` only when the bytes differ."""
    try:
        if path.read_bytes() == data:
            return False
    except OSError:
        pass
    _write_bytes(path, data)
    return True


def write_json_if_changed(path: Path, data: dict) -> bool:
    """Write deterministic UTF-8 LF JSON, skipping identical content."""
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    return write_bytes_if_changed(path, payload)


def replace_files(changes: list[tuple[Path, bytes]]) -> None:
    """Stage all changed files first and roll back if a later replace fails."""
    staged: list[tuple[Path, Path, bytes | None]] = []
    try:
        for path, data in changes:
            path.parent.mkdir(parents=True, exist_ok=True)
            temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            try:
                temp.write_bytes(data)
                try:
                    old = path.read_bytes()
                except OSError:
                    old = None
                staged.append((temp, path, old))
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
    except BaseException:
        for temp, _, _ in staged:
            temp.unlink(missing_ok=True)
        raise
    replaced: list[tuple[Path, bytes | None]] = []
    try:
        for temp, path, old in staged:
            temp.replace(path)
            replaced.append((path, old))
    except BaseException:
        for path, old in reversed(replaced):
            try:
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    _write_bytes(path, old)
            except OSError:
                pass
        for temp, _, _ in staged:
            temp.unlink(missing_ok=True)
        raise
