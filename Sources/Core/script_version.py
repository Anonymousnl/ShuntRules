"""Keep the VERSION line of local plugin scripts in step with content changes."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

VERSION_LINE_RE = re.compile(r'VERSION = "v(\d+)";')


@dataclass
class VersionSync:
    text: str
    version: str
    body_sha256: str
    changed: bool


def _normalize(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _split(text: str) -> tuple[int, str, bool]:
    normalized = _normalize(text)
    first, separator, body = normalized.partition("\n")
    match = VERSION_LINE_RE.fullmatch(first)
    if match is None:
        raise ValueError('script must start with VERSION = "vNN";')
    return int(match.group(1)), body, bool(separator)


def _body_sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def parse_version(text: str) -> int | None:
    normalized = _normalize(text)
    first = normalized.partition("\n")[0]
    match = VERSION_LINE_RE.fullmatch(first)
    return int(match.group(1)) if match else None


def version_fields(text: str) -> dict[str, str]:
    """Manifest metadata for a script that declares VERSION on its first line."""
    version = parse_version(text)
    if version is None:
        return {}
    _, body, _ = _split(text)
    return {"version": f"v{version}", "body_sha256": _body_sha256(body)}


def sync_version(text: str, previous: dict | None = None) -> VersionSync:
    """Bump VERSION when the script body differs from the previous manifest.

    The version line itself is not part of the hashed body, so a manual VERSION
    bump is preserved and never double-incremented. Without a previous record
    the current version is kept; a manifest that only has the old full-file
    ``sha256`` is migrated by comparing that hash once.
    """
    normalized = _normalize(text)
    current, body, has_newline = _split(normalized)
    body_hash = _body_sha256(body)
    full_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    previous = previous if isinstance(previous, dict) else {}
    previous_version = previous.get("version")
    prev_version = None
    if isinstance(previous_version, str) and previous_version.startswith("v"):
        digits = previous_version[1:]
        if digits.isdigit():
            prev_version = int(digits)

    previous_body = previous.get("body_sha256")
    previous_sha = previous.get("sha256")
    final = current
    if prev_version is not None:
        if isinstance(previous_body, str) and previous_body:
            content_changed = body_hash != previous_body
        elif isinstance(previous_sha, str) and previous_sha:
            content_changed = full_hash != previous_sha
        else:
            content_changed = False
        if content_changed:
            final = current if current > prev_version else prev_version + 1
        else:
            final = max(current, prev_version)
    elif isinstance(previous_sha, str) and previous_sha and full_hash != previous_sha:
        # First run after upgrading from a manifest without version/body hash:
        # the file already differs from that snapshot, so advance it once.
        final = current + 1

    version = f"v{final}"
    new_text = normalized
    if final != current:
        new_text = f'VERSION = "{version}";' + (f"\n{body}" if has_newline else "")
    return VersionSync(
        text=new_text,
        version=version,
        body_sha256=body_hash,
        changed=new_text != normalized,
    )