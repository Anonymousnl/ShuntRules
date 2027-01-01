"""Print a readable summary of staged rule/plugin changes for sync logs."""
from __future__ import annotations

import argparse
import difflib
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WATCH_PATHS = ("Dist", "Plugins", "Sources/Config/auto-exclude.yaml", "README.md")
MAX_EXAMPLES = 6
MAX_LINE_WIDTH = 180


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(message or f"git {' '.join(args)} failed")
    return completed.stdout.decode("utf-8", "replace")


def _git_show(root: Path, spec: str) -> str | None:
    completed = subprocess.run(
        ["git", "show", spec],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout.decode("utf-8", "replace")


def collect_staged_changes(root: Path) -> dict[str, tuple[str, str | None, str | None]]:
    output = _git(
        root,
        "diff",
        "--cached",
        "--name-status",
        "--no-renames",
        "--",
        *WATCH_PATHS,
    )
    changes: dict[str, tuple[str, str | None, str | None]] = {}
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0][0]
        path = parts[-1]
        old = None if status == "A" else _git_show(root, f"HEAD:{path}")
        new = None if status == "D" else _git_show(root, f":{path}")
        changes[path] = (status, old, new)
    return changes


def collect_staged_stats(root: Path) -> dict[str, tuple[int | None, int | None]]:
    output = _git(
        root,
        "diff",
        "--cached",
        "--numstat",
        "--",
        *WATCH_PATHS,
    )
    stats: dict[str, tuple[int | None, int | None]] = {}
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        added, removed, path = parts[0], parts[1], "\t".join(parts[2:])
        if added == "-" or removed == "-":
            stats[path] = (None, None)
        else:
            stats[path] = (int(added), int(removed))
    return stats


def _line_delta(old: str | None, new: str | None) -> tuple[int, int]:
    old_lines = [] if old is None else old.splitlines()
    new_lines = [] if new is None else new.splitlines()
    if old is None:
        return len(new_lines), 0
    if new is None:
        return 0, len(old_lines)
    added = removed = 0
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in {"replace", "delete"}:
            removed += i2 - i1
        if tag in {"replace", "insert"}:
            added += j2 - j1
    return added, removed


def _short(value: str) -> str:
    text = value.strip()
    if len(text) > MAX_LINE_WIDTH:
        return text[: MAX_LINE_WIDTH - 1] + "…"
    return text


def _delta_text(delta: tuple[int | None, int | None]) -> str:
    added, removed = delta
    if added is None or removed is None:
        return "二进制"
    return f"+{added} / -{removed} 行"


def _file_delta(
    stats: dict[str, tuple[int | None, int | None]],
    path: str,
    old: str | None,
    new: str | None,
) -> tuple[int | None, int | None]:
    if path in stats:
        return stats[path]
    return _line_delta(old, new)


def _parse_rules(path: str, text: str | None) -> list[str]:
    if text is None:
        return []
    if path.endswith(".lsr"):
        return [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    if path.endswith(".yaml"):
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            return []
        payload = data.get("payload") if isinstance(data, dict) else None
        if not isinstance(payload, list):
            return []
        return [str(item) for item in payload]
    return []


def _rule_diff(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    old_set = set(old)
    new_set = set(new)
    added = list(dict.fromkeys(item for item in new if item not in old_set))
    removed = list(dict.fromkeys(item for item in old if item not in new_set))
    return added, removed


def _manifest_rows(text: str | None) -> tuple[dict[str, dict], dict, int | None]:
    if text is None:
        return {}, {}, None
    try:
        data = json.loads(text)
    except ValueError:
        return {}, {}, None
    if not isinstance(data, dict):
        return {}, {}, None
    rows: dict[str, dict] = {}
    for section in ("categories", "extras"):
        values = data.get(section)
        if not isinstance(values, list):
            continue
        for row in values:
            if isinstance(row, dict) and isinstance(row.get("name"), str):
                rows[row["name"]] = row
    totals = data.get("grand_totals")
    if not isinstance(totals, dict):
        totals = {}
    source_count = data.get("source_count")
    return rows, totals, source_count if isinstance(source_count, int) else None


def _plugin_headers(text: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in (text or "").splitlines():
        if line.startswith("#!"):
            key, sep, value = line[2:].partition("=")
            if sep:
                headers.setdefault(key.strip(), value.strip())
        elif headers and line.strip():
            break
    return headers


def _body_diff_examples(
    old: str | None, new: str | None, limit: int = 4
) -> list[str]:
    old_lines = [
        line for line in (old or "").splitlines() if not line.startswith("#!date=")
    ]
    new_lines = [
        line for line in (new or "").splitlines() if not line.startswith("#!date=")
    ]
    examples: list[str] = []
    for line in difflib.unified_diff(
        old_lines, new_lines, lineterm="", n=0
    ):
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")) and line[1:].strip():
            examples.append(line[0] + " " + _short(line[1:]))
            if len(examples) >= limit:
                break
    return examples


def _script_versions(text: str | None) -> dict[str, str]:
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}

    def add_item(item: object) -> None:
        if not isinstance(item, dict):
            return
        scripts = item.get("scripts")
        if not isinstance(scripts, list):
            return
        for script in scripts:
            if not isinstance(script, dict):
                continue
            file_name = script.get("file")
            version = script.get("version")
            if isinstance(file_name, str) and version is not None:
                versions[file_name] = str(version)

    versions: dict[str, str] = {}
    for key in ("jdpure", "appleflow"):
        add_item(data.get(key))
    for key in ("local", "merged"):
        items = data.get(key)
        if isinstance(items, list):
            for item in items:
                add_item(item)
    return versions


def _exclude_sets(text: str | None) -> dict[str, set[str]]:
    if text is None:
        return {}
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return {}
    if not isinstance(data, dict):
        return {}
    exclude = data.get("exclude")
    if not isinstance(exclude, dict):
        return {}
    result: dict[str, set[str]] = {}
    for category, rules in exclude.items():
        if isinstance(rules, list):
            result[str(category)] = {str(rule) for rule in rules}
    return result


def _append_rule_details(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
    max_examples: int,
) -> None:
    by_category: dict[str, dict[str, tuple[list[str], list[str]]]] = defaultdict(dict)
    for path, (_status, old, new) in changes.items():
        if path.startswith("Dist/Loon/") and path.endswith(".lsr"):
            platform = "Loon"
        elif path.startswith("Dist/Mihomo/") and path.endswith(".yaml"):
            platform = "Mihomo"
        else:
            continue
        category = Path(path).stem
        old_rules = _parse_rules(path, old)
        new_rules = _parse_rules(path, new)
        by_category[category][platform] = _rule_diff(old_rules, new_rules)

    if not by_category:
        return
    lines.append("")
    lines.append("规则明细变化:")
    for category in sorted(by_category):
        lines.append(f"  {category}:")
        for platform in ("Loon", "Mihomo"):
            diff = by_category[category].get(platform)
            if diff is None:
                continue
            added, removed = diff
            if not added and not removed:
                lines.append(f"    {platform}: 规则集合无增减（仅顺序或格式变化）")
                continue
            lines.append(f"    {platform}: +{len(added)} / -{len(removed)}")
            for rule in added[:max_examples]:
                lines.append(f"      + {_short(rule)}")
            if len(added) > max_examples:
                lines.append(f"      … 其余新增 {len(added) - max_examples} 条")
            for rule in removed[:max_examples]:
                lines.append(f"      - {_short(rule)}")
            if len(removed) > max_examples:
                lines.append(f"      … 其余删除 {len(removed) - max_examples} 条")


def _append_manifest_summary(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
) -> None:
    entry = changes.get("Dist/manifest.json")
    if entry is None:
        return
    _status, old_text, new_text = entry
    old_rows, old_totals, old_sources = _manifest_rows(old_text)
    new_rows, new_totals, new_sources = _manifest_rows(new_text)
    lines.append("")
    lines.append("规则总量变化:")
    totals_changed = False
    for platform in ("Loon", "Mihomo"):
        old_value = old_totals.get(platform)
        new_value = new_totals.get(platform)
        if old_value == new_value:
            continue
        totals_changed = True
        if isinstance(old_value, int) and isinstance(new_value, int):
            lines.append(
                f"  {platform}: {old_value:,} → {new_value:,} ({new_value - old_value:+,})"
            )
        elif old_value is None and isinstance(new_value, int):
            lines.append(f"  {platform}: 新增 {new_value:,}")
        elif isinstance(old_value, int) and new_value is None:
            lines.append(f"  {platform}: 删除（原 {old_value:,}）")
        else:
            lines.append(f"  {platform}: {old_value} → {new_value}")
    if old_sources != new_sources:
        totals_changed = True
        old_source_text = "无" if old_sources is None else old_sources
        new_source_text = "无" if new_sources is None else new_sources
        lines.append(f"  上游源数量: {old_source_text} → {new_source_text}")
    if not totals_changed:
        lines.append("  （无总量变化）")

    changed_categories = []
    category_order = list(new_rows) + [
        name for name in old_rows if name not in new_rows
    ]
    for name in category_order:
        old_row = old_rows.get(name, {})
        new_row = new_rows.get(name, {})
        parts = []
        for platform in ("Loon", "Mihomo"):
            before = old_row.get(platform)
            after = new_row.get(platform)
            if before == after:
                continue
            if isinstance(before, int) and isinstance(after, int):
                parts.append(f"{platform} {before:,} → {after:,} ({after - before:+,})")
            elif before is None and isinstance(after, int):
                parts.append(f"{platform} 新增 {after:,}")
            elif isinstance(before, int) and after is None:
                parts.append(f"{platform} 删除")
            else:
                parts.append(f"{platform} {before} → {after}")
        if parts:
            changed_categories.append((name, parts))
    if changed_categories:
        lines.append("规则分类计数变化:")
        for name, parts in changed_categories:
            lines.append(f"  {name}: " + "；".join(parts))


def _append_plugin_summary(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
    stats: dict[str, tuple[int | None, int | None]],
) -> None:
    plugin_paths = sorted(
        path
        for path in changes
        if path.startswith("Plugins/")
        and path.count("/") == 1
        and path.endswith(".lpx")
    )
    if not plugin_paths:
        return
    lines.append("")
    lines.append("插件变化:")
    for path in plugin_paths:
        status, old, new = changes[path]
        old_headers = _plugin_headers(old)
        new_headers = _plugin_headers(new)
        name = new_headers.get("name") or old_headers.get("name") or Path(path).stem
        delta = _file_delta(stats, path, old, new)
        if status == "A":
            lines.append(
                f"  A {path}（{name}）：新增，{_delta_text(delta)}"
            )
            continue
        if status == "D":
            lines.append(
                f"  D {path}（{name}）：删除，{_delta_text(delta)}"
            )
            continue
        parts = [f"{status} {path}（{name}）"]
        old_date = old_headers.get("date", "")
        new_date = new_headers.get("date", "")
        if old_date != new_date:
            parts.append(f"日期 {old_date or '无'} → {new_date or '无'}")
        if old_headers.get("name") != new_headers.get("name"):
            parts.append(
                f"名称 {old_headers.get('name') or '无'} → {new_headers.get('name') or '无'}"
            )
        parts.append(_delta_text(delta))
        lines.append("  " + "；".join(parts))
        for example in _body_diff_examples(old, new):
            lines.append(f"      {example}")


def _append_asset_summary(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
    stats: dict[str, tuple[int | None, int | None]],
) -> None:
    asset_paths = sorted(
        path
        for path in changes
        if path.startswith(("Plugins/Scripts/", "Plugins/Resources/"))
    )
    if not asset_paths:
        return
    manifest_entry = changes.get("Plugins/manifest.json")
    if manifest_entry is None:
        old_versions: dict[str, str] = {}
        new_versions: dict[str, str] = {}
    else:
        old_versions = _script_versions(manifest_entry[1])
        new_versions = _script_versions(manifest_entry[2])
    lines.append("")
    lines.append("脚本/资源变化:")
    for path in asset_paths:
        status, old, new = changes[path]
        delta = _file_delta(stats, path, old, new)
        parts = [f"{status} {path}"]
        old_version = old_versions.get(path)
        new_version = new_versions.get(path)
        if old_version != new_version:
            parts.append(f"版本 {old_version or '无'} → {new_version or '无'}")
        parts.append(_delta_text(delta))
        lines.append("  " + "；".join(parts))


def _append_exclude_summary(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
) -> None:
    entry = changes.get("Sources/Config/auto-exclude.yaml")
    if entry is None:
        return
    _status, old, new = entry
    old_sets = _exclude_sets(old)
    new_sets = _exclude_sets(new)
    lines.append("")
    lines.append("自动排除变化:")
    changed = False
    for category in sorted(set(old_sets) | set(new_sets)):
        for rule in sorted(new_sets.get(category, set()) - old_sets.get(category, set())):
            lines.append(f"  + {category}: {rule}")
            changed = True
        for rule in sorted(old_sets.get(category, set()) - new_sets.get(category, set())):
            lines.append(f"  - {category}: {rule}")
            changed = True
    if not changed:
        lines.append("  （无规则增删）")


def _append_readme_summary(
    lines: list[str],
    changes: dict[str, tuple[str, str | None, str | None]],
) -> None:
    entry = changes.get("README.md")
    if entry is None:
        return
    _status, old, new = entry
    diff_lines = difflib.unified_diff(
        (old or "").splitlines(),
        (new or "").splitlines(),
        lineterm="",
        n=0,
    )
    examples = []
    for line in diff_lines:
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")) and line[1:].strip():
            examples.append(line[0] + " " + _short(line[1:]))
    if not examples:
        return
    lines.append("")
    lines.append("README 变化:")
    for example in examples[:4]:
        lines.append(f"  {example}")
    if len(examples) > 4:
        lines.append(f"  … 其余 {len(examples) - 4} 行")


def build_summary(
    changes: dict[str, tuple[str, str | None, str | None]],
    stats: dict[str, tuple[int | None, int | None]] | None = None,
    *,
    max_examples: int = MAX_EXAMPLES,
) -> list[str]:
    if not changes:
        return ["本次同步没有需要提交的变更。"]
    stats = stats or {}
    lines = [f"本次同步修改内容（{len(changes)} 个文件）:", ""]
    for path in sorted(changes):
        status, old, new = changes[path]
        delta = _file_delta(stats, path, old, new)
        lines.append(f"  {status} {path}（{_delta_text(delta)}）")
    _append_manifest_summary(lines, changes)
    _append_rule_details(lines, changes, max_examples)
    _append_plugin_summary(lines, changes, stats)
    _append_asset_summary(lines, changes, stats)
    _append_exclude_summary(lines, changes)
    _append_readme_summary(lines, changes)
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        changes = collect_staged_changes(args.root)
        stats = collect_staged_stats(args.root)
        lines = build_summary(changes, stats)
        print("\n".join(lines))
        if changes:
            print("\nGit 变更统计:")
            print(
                _git(
                    args.root,
                    "diff",
                    "--cached",
                    "--stat",
                    "--",
                    *WATCH_PATHS,
                ).rstrip()
            )
    except (OSError, RuntimeError) as error:
        print(f"sync-summary: {error}", file=sys.stderr)
        return 1

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write("\n## 本次同步修改内容\n\n```text\n")
                handle.write("\n".join(lines))
                handle.write("\n```\n")
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
