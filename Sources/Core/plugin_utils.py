"""Shared helpers for Loon plugin generators and manifests."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from .fetch import HttpCache

SECTION_RE = re.compile(r"^\[([^\]]+)\]$")
AUTHOR_FALLBACK_LINK = "https://hub.kelee.one"
KNOWN_AUTHOR_LINKS = {
    "Hey-sayiwanna": "https://github.com/Hey-sayiwanna/Surge-Modules",
}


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


def normalize_author_value(
    value: str, *, fallback_link: str = AUTHOR_FALLBACK_LINK
) -> str:
    """Canonical author format: ``Name[link], Name2[link2]``."""
    fallback = (fallback_link or AUTHOR_FALLBACK_LINK).strip()
    entries: list[str] = []
    seen: set[str] = set()
    for name, link in parse_author_entries(value):
        resolved = link or KNOWN_AUTHOR_LINKS.get(name) or fallback
        entry = f"{name}[{resolved}]"
        if entry not in seen:
            entries.append(entry)
            seen.add(entry)
    return ", ".join(entries)


def normalize_author_header(
    text: str, *, fallback_link: str = AUTHOR_FALLBACK_LINK
) -> str:
    """Rewrite the plugin's ``#!author`` header line without touching its body."""
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    lines = text.removeprefix("\ufeff").splitlines(keepends=True)
    for index, line in enumerate(lines):
        content = line.rstrip("\r\n")
        ending = line[len(content) :]
        if not content.startswith("#!"):
            if content.strip():
                break
            continue
        match = re.match(r"^#!author\s*=\s*(.*)$", content)
        if not match:
            continue
        author = normalize_author_value(match.group(1), fallback_link=fallback_link)
        if not author:
            return text
        replacement = f"#!author={author}{ending}"
        if replacement == line:
            return text
        lines[index] = replacement
        return bom + "".join(lines)
    return text


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
