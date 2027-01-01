"""Refresh the rule totals shown in README.md from Dist/manifest.json."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_README = ROOT / "README.md"
DEFAULT_DIST = ROOT / "Dist"


def _count_files(dist: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for platform, pattern in (("Loon", "*.lsr"), ("Mihomo", "*.yaml")):
        folder = dist / platform
        if not folder.is_dir():
            raise ValueError(f"Dist directory missing: {folder}")
        count = sum(1 for path in folder.glob(pattern) if path.is_file())
        if count == 0:
            raise ValueError(f"no {pattern} files in {folder}")
        counts[platform] = count
    return counts


def sync_readme_counts(
    text: str,
    manifest: dict,
    file_counts: dict[str, int],
) -> str:
    """Return README text with the Loon/Mihomo row totals refreshed."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not a JSON object")
    if not isinstance(file_counts, dict):
        raise ValueError("file_counts must be a mapping")
    totals = manifest.get("grand_totals")
    if not isinstance(totals, dict):
        raise ValueError("manifest has no grand_totals mapping")

    updated = text
    for platform in ("Loon", "Mihomo"):
        total = totals.get(platform)
        files = file_counts.get(platform)
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise ValueError(f"invalid {platform} total in manifest: {total!r}")
        if isinstance(files, bool) or not isinstance(files, int) or files < 0:
            raise ValueError(f"invalid {platform} file count: {files!r}")

        pattern = re.compile(
            rf"(?m)^(\|\s*{platform}\s*\|[^\n]*\|\s*)"
            r"[\d,]+\s*条\s*/\s*\d+\s*个文件(\s*\|)(?=\r?$)"
        )
        updated, count = pattern.subn(
            lambda match: (
                f"{match.group(1)}{total:,} 条 / {files} 个文件{match.group(2)}"
            ),
            updated,
        )
        if count != 1:
            raise ValueError(
                f"README {platform} row not found exactly once "
                f"(expected {total:,} 条 / {files} 个文件)"
            )

    return updated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readme", type=Path, default=DEFAULT_README)
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST)
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if README counts are out of date instead of writing",
    )
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(
            (args.dist / "manifest.json").read_text(encoding="utf-8")
        )
        if not isinstance(manifest, dict):
            raise ValueError("manifest is not a JSON object")
        text = args.readme.read_bytes().decode("utf-8")
        updated = sync_readme_counts(text, manifest, _count_files(args.dist))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"readme-counts: {error}", file=sys.stderr)
        return 1

    if updated == text:
        print("readme-counts: unchanged")
        return 0
    if args.check:
        print("readme-counts: README.md is out of date", file=sys.stderr)
        return 1

    try:
        args.readme.write_bytes(updated.encode("utf-8"))
    except OSError as error:
        print(f"readme-counts: {error}", file=sys.stderr)
        return 1
    print(
        f"readme-counts: Loon {manifest['grand_totals']['Loon']:,} / "
        f"Mihomo {manifest['grand_totals']['Mihomo']:,}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
