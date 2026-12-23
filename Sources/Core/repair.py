"""Reconcile exact exclusions for fatal audit findings from a raw rule baseline.

The caller audits a build made without ``auto-exclude.yaml`` and passes the
previous committed Dist.  Every rule in a reported conflict component keeps a
single old owner: either one category inside the component, or, when none of the
component categories owned it before, one or more categories outside the
component that still carry it (all component categories are then newcomers and
become desired exclusions).  Fatal ``banned``, ``region-tld``, ``global-drop``
and malformed ``invalid`` rule findings are recomputed from the raw Dist and
their exact offending rules are excluded from the owning category; unparsed
lines cannot be fixed this way and stay unresolved.  Ambiguous or locally
curated cases stay unresolved.  The overlay is rewritten as the complete
desired set, so stale or moved exclusions are removed instead of accumulating.
Anything unresolved leaves the overlay untouched.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import yaml

from .audit import (
    FATAL_CHECKS,
    UNPARSED_INVALID_SUFFIX,
    banned_rule_hits,
    global_drop_rule_hits,
    invalid_rule_hits,
    load_rules,
    region_tld_rule_hits,
)
from .config import AUTO_EXCLUDE_FILE, _exclude_rule, load_auto_excludes, load_config
from .model import Rule

DEFAULT_CONFIG = Path("Sources/Config/sources.yaml")
RuleKey = tuple[str, str, tuple[str, ...]]
RULE_HIT_CHECKS = {
    "banned": banned_rule_hits,
    "global-drop": global_drop_rule_hits,
    "invalid": invalid_rule_hits,
    "region-tld": region_tld_rule_hits,
}
OVERLAY_HEADER = (
    "# ShuntRules 自动排除表：由 Sources.Core.repair 维护，仅保存精确规则，重建后必须通过严格审计。\n"
)


def _excludable(line: str) -> bool:
    """Whether a rendered rule can be written back as an overlay entry.

    ``auto-exclude.yaml`` is parsed with the same rule loader as the config, so
    an entry that loader rejects (an uncompilable regex, for example) would make
    the next build fail instead of excluding anything. Such rules stay
    unresolved so the overlay is left untouched.
    """
    try:
        _exclude_rule(line)
    except ValueError:
        return False
    return True


def _read_report(path: Path) -> list[dict]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ValueError(f"{path}: cannot read audit report: {error}") from error
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ValueError(f"{path}: audit report must be a JSON array of objects")
    return data


def _dist_rules(dist: Path) -> dict[str, list[Rule]]:
    manifest_path = Path(dist) / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ValueError(f"{manifest_path}: cannot read manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise ValueError(f"{manifest_path}: manifest must be a JSON object")
    try:
        rules_by_category, _, _ = load_rules(Path(dist), manifest)
    except (KeyError, OSError, TypeError, ValueError, yaml.YAMLError) as error:
        raise ValueError(f"{Path(dist)}: cannot load raw rules: {error}") from error
    return rules_by_category


def _rule_maps(dist: Path) -> dict[str, dict[RuleKey, Rule]]:
    return {
        name: {rule.key: rule for rule in rules}
        for name, rules in _dist_rules(dist).items()
    }


def _local_rule_keys(path: Path) -> dict[str, set[RuleKey]]:
    """Return the rule keys that come from curated ``rules`` in each category."""
    try:
        config = load_config(path, use_auto_exclude=False)
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise ValueError(f"{path}: cannot read config for curated rules: {error}") from error
    return {
        category.name: {rule.key for rule in category.rules}
        for category in config.categories + config.extras
    }


def _conflict_components(pairs: set[tuple[str, str]]) -> list[list[str]]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for left, right in pairs:
        adjacency[left].add(right)
        adjacency[right].add(left)
    components: list[list[str]] = []
    seen: set[str] = set()
    for start in sorted(adjacency):
        if start in seen:
            continue
        stack = [start]
        seen.add(start)
        component: list[str] = []
        while stack:
            node = stack.pop()
            component.append(node)
            for neighbor in sorted(adjacency[node]):
                if neighbor not in seen:
                    seen.add(neighbor)
                    stack.append(neighbor)
        components.append(sorted(component))
    return components


def _write_overlay(path: Path, entries: dict[str, list[str]]) -> None:
    payload = yaml.safe_dump(
        {
            "version": 1,
            "exclude": {
                name: sorted(set(values))
                for name, values in sorted(entries.items())
                if values
            },
        },
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (OVERLAY_HEADER + payload).encode("utf-8")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temp_name, path)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def _issue_key(item: dict) -> tuple[str, str, str]:
    return (
        str(item.get("check") or ""),
        str(item.get("category") or ""),
        str(item.get("message") or ""),
    )


def repair_duplicates(
    report_path: Path,
    dist: Path,
    previous_dist: Path | None,
    overlay_path: Path,
    *,
    local_rules: dict[str, set[RuleKey]] | None = None,
    config_path: Path | None = None,
) -> tuple[dict[str, list[str]], dict[str, list[str]], list[str]]:
    """Return (added, removed, unresolved) after reconciling the overlay.

    Besides exact cross-category duplicates, fatal ``banned``, ``region-tld``,
    ``global-drop`` and malformed ``invalid`` rule findings are located directly
    in the raw Dist and excluded from their category; ``invalid`` findings whose
    message reports unparsed lines stay unresolved.  ``local_rules`` /
    ``config_path`` identify curated rules, which excludes do not touch; a
    conflict whose loser is curated must stay unresolved.
    """
    issues = _read_report(report_path)
    fatal = sorted(
        (item for item in issues if str(item.get("check") or "") in FATAL_CHECKS),
        key=_issue_key,
    )
    existing_raw = load_auto_excludes(overlay_path)
    existing = {
        category: [rule.render("Loon") for rule in rules]
        for category, rules in existing_raw.items()
    }
    existing_sets = {category: set(values) for category, values in existing.items()}
    duplicate_issues: list[dict] = []
    rule_issues: list[dict] = []
    unresolved: list[str] = []

    for issue in fatal:
        check = str(issue.get("check") or "")
        category = str(issue.get("category") or "")
        message = str(issue.get("message") or "")
        if check == "duplicate" and category.count("/") == 1:
            duplicate_issues.append(issue)
        elif check == "invalid" and message.endswith(UNPARSED_INVALID_SUFFIX):
            unresolved.append(f"[{check}] {category or 'all'}: {message}")
        elif check in RULE_HIT_CHECKS:
            rule_issues.append(issue)
        else:
            unresolved.append(f"[{check}] {category or 'all'}: {message or 'unhandled fatal issue'}")

    desired: dict[str, set[str]] = defaultdict(set)
    if duplicate_issues or rule_issues:
        current_rules = _dist_rules(dist)
        current = {
            name: {rule.key: rule for rule in rules}
            for name, rules in current_rules.items()
        }
        curated = local_rules

        def curated_for(category: str, key: RuleKey) -> bool:
            nonlocal curated
            if curated is None:
                curated = _local_rule_keys(config_path) if config_path is not None else {}
            return key in curated.get(category, set())

        if duplicate_issues:
            previous = _rule_maps(previous_dist) if previous_dist else None
            conflicts: dict[RuleKey, set[tuple[str, str]]] = defaultdict(set)

            for issue in duplicate_issues:
                category = str(issue.get("category") or "")
                pair = sorted(category.split("/", 1))
                left, right = pair
                if left == right:
                    unresolved.append(f"invalid duplicate category pair in report: {category}")
                    continue
                if left not in current or right not in current:
                    unresolved.append(f"unknown category pair in report: {category}")
                    continue
                common = sorted(set(current[left]) & set(current[right]))
                if not common:
                    unresolved.append(f"report lists {category} duplicate but fresh Dist has none")
                    continue
                for key in common:
                    conflicts[key].add((left, right))

            for key in sorted(conflicts):
                for component in _conflict_components(conflicts[key]):
                    line = current[component[0]][key].render("Loon")
                    label = "/".join(component)
                    if previous is None:
                        unresolved.append(
                            f"cannot attribute {line} between {label}: previous Dist not provided"
                        )
                        continue
                    owners = [name for name in component if key in previous.get(name, {})]
                    if len(owners) > 1:
                        unresolved.append(
                            f"cannot attribute {line} between {label}: "
                            f"present in multiple categories before: {', '.join(owners)}"
                        )
                        continue
                    if owners:
                        losers = [name for name in component if name != owners[0]]
                    else:
                        external_owners = sorted(
                            name
                            for name, rules in current.items()
                            if name not in component
                            and key in rules
                            and key in previous.get(name, {})
                        )
                        if not external_owners:
                            reason = (
                                "new in both categories"
                                if len(component) == 2
                                else "new in every reported category"
                            )
                            unresolved.append(f"cannot attribute {line} between {label}: {reason}")
                            continue
                        # Every category in the component is new; outside old owners
                        # are left alone, whether one or several already shared it.
                        losers = component
                    blocked = [name for name in losers if curated_for(name, key)]
                    if blocked:
                        unresolved.append(
                            f"cannot exclude locally curated rule {line} from {', '.join(blocked)}"
                        )
                        continue
                    if not _excludable(line):
                        unresolved.append(
                            f"cannot exclude {line} from {label}: not a valid exclude rule"
                        )
                        continue
                    for loser in losers:
                        desired[loser].add(line)

        rule_issue_keys = sorted(
            {
                (str(issue.get("check") or ""), str(issue.get("category") or ""))
                for issue in rule_issues
            }
        )
        hits_by_check = {
            check: RULE_HIT_CHECKS[check](current_rules)
            for check in sorted({check for check, _ in rule_issue_keys})
        }
        for check, category in rule_issue_keys:
            hits = hits_by_check[check]
            if check == "global-drop":
                if category not in {"all", ""}:
                    unresolved.append(f"[{check}] {category or 'all'}: unexpected report category")
                    continue
                selected = hits
            else:
                selected = {category: hits[category]} if category in hits else {}
            if not selected:
                unresolved.append(
                    f"[{check}] {category or 'all'}: "
                    "report lists offending rules but fresh Dist has none"
                )
                continue
            for name in sorted(selected):
                for key in sorted(selected[name]):
                    line = selected[name][key].render("Loon")
                    if curated_for(name, key):
                        unresolved.append(f"cannot exclude locally curated rule {line} from {name}")
                    elif not _excludable(line):
                        unresolved.append(
                            f"cannot exclude {line} from {name}: not a valid exclude rule"
                        )
                    else:
                        desired[name].add(line)

    if unresolved:
        return {}, {}, sorted(set(unresolved))

    desired_out = {
        category: sorted(lines)
        for category, lines in sorted(desired.items())
        if lines
    }
    desired_sets = {category: set(lines) for category, lines in desired_out.items()}
    added: dict[str, list[str]] = {}
    for category in sorted(desired_out):
        changes = sorted(desired_sets[category] - existing_sets.get(category, set()))
        if changes:
            added[category] = changes
    removed: dict[str, list[str]] = {}
    for category in sorted(existing_sets):
        changes = sorted(existing_sets[category] - desired_sets.get(category, set()))
        if changes:
            removed[category] = changes
    if not added and not removed:
        return {}, {}, []
    _write_overlay(overlay_path, desired_out)
    return added, removed, []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="JSON output from audit --json")
    parser.add_argument("--dist", type=Path, default=Path("Dist"), help="raw freshly built Dist directory")
    parser.add_argument("--previous-dist", type=Path, help="Dist directory before this build")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)

    overlay_path = args.config.parent / AUTO_EXCLUDE_FILE
    try:
        added, removed, unresolved = repair_duplicates(
            args.report,
            args.dist,
            args.previous_dist,
            overlay_path,
            config_path=args.config,
        )
    except (OSError, ValueError) as error:
        print(f"repair: {error}", file=sys.stderr)
        return 1
    if unresolved:
        print("repair: cannot auto-fix all fatal issues:", file=sys.stderr)
        for item in unresolved:
            print(f"  - {item}", file=sys.stderr)
        return 1
    if not added and not removed:
        print("repair: nothing to do")
        return 0
    for category, lines in added.items():
        for line in lines:
            print(f"auto-exclude: {category} += {line}")
    for category, lines in removed.items():
        for line in lines:
            print(f"auto-exclude: {category} -= {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
