"""Shared helpers for Loon plugin generators and manifests."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from .fetch import HttpCache

SECTION_RE = re.compile(r"^\[([^\]]+)\]$")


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
