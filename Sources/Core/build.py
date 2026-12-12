"""Build Loon/Mihomo rule sets from the configured upstreams."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from .config import Category, Config, Source, load_config
from .fetch import HttpCache, read_v2ray_tree
from .model import DOMAIN_KINDS, Rule, sort_rules
from .parse import parse_text

BEIJING = timezone(timedelta(hours=8))


@dataclass
class BuildResult:
    files: dict[str, bytes]
    manifest: dict


def _stamp() -> str:
    return datetime.now(BEIJING).strftime("%Y-%m-%d %H:%M:%S")


def dedupe_rules(rules: list[Rule]) -> list[Rule]:
    seen = set()
    unique = []
    for rule in rules:
        if rule.key in seen:
            continue
        seen.add(rule.key)
        unique.append(rule)
    return unique


def _excluded_by(rule: Rule, pattern: Rule) -> bool:
    """Return True when a rule is covered by an exclude pattern.

    Domain excludes are intentionally ownership-aware: a DOMAIN-SUFFIX
    exclude also removes a DOMAIN or DOMAIN-KEYWORD for the same suffix, and
    a DOMAIN-KEYWORD exclude removes every domain rule containing it.
    """
    if pattern.kind in DOMAIN_KINDS:
        if rule.kind not in DOMAIN_KINDS:
            return False
        value = rule.value.casefold()
        target = pattern.value.casefold()
        if pattern.kind == "DOMAIN-KEYWORD":
            return target in value
        if pattern.kind == "DOMAIN-SUFFIX":
            return value == target or value.endswith("." + target)
        if pattern.kind == "DOMAIN-REGEX":
            try:
                return re.fullmatch(pattern.value, rule.value, re.IGNORECASE) is not None
            except re.error:
                return False
        if "*" in target or "?" in target:
            return fnmatchcase(value, target)
        return value == target
    if rule.kind != pattern.kind:
        return False
    value = rule.value.casefold()
    target = pattern.value.casefold()
    if "*" in target or "?" in target:
        return fnmatchcase(value, target)
    return value == target


def filter_excluded(rules: list[Rule], exclude: tuple[Rule, ...]) -> list[Rule]:
    if not exclude:
        return rules
    return [rule for rule in rules if not any(_excluded_by(rule, pattern) for pattern in exclude)]


def _apply_filters(rules: list[Rule], category: Category, config: Config) -> list[Rule]:
    return filter_excluded(
        filter_excluded(rules, category.exclude),
        config.drop,
    )


def _merge_category_rules(
    source_rules: list[Rule], category: Category, config: Config
) -> list[Rule]:
    """Apply excludes to upstream rules, then add curated local rules.

    Local rules are deliberate overrides, so a broad upstream exclude must not
    remove them. The global drop list still applies to both.
    """
    filtered_sources = _apply_filters(source_rules, category, config)
    local_rules = filter_excluded(list(category.rules), config.drop)
    return filtered_sources + local_rules


def _job_key(source: Source, platform: str) -> tuple[str, str, str]:
    if source.kind == "v2ray_zip":
        return (source.loon, "v2ray", source.entry or source.name)
    return (source.url(platform), source.fmt(platform), "")


def _load_rules(
    config: Config,
    sources: list[Source],
    cache: HttpCache,
    *,
    verbose: bool = False,
) -> tuple[dict[str, dict[str, list[Rule]]], dict[str, dict[str, int]], list[str]]:
    jobs: dict[tuple[str, str, str], set[str]] = {}
    for source in sources:
        for platform in ("Loon", "Mihomo"):
            jobs.setdefault(_job_key(source, platform), set()).add(platform)

    urls = [key[0] for key in jobs]
    fetched = cache.fetch_many(urls)
    warnings: list[str] = []
    parsed: dict[tuple[str, str, str], list[Rule]] = {}
    expanded_v2ray: dict[tuple[str, str], str] = {}

    for key, platforms in jobs.items():
        url, fmt, entry = key
        result = fetched.get(url)
        if isinstance(result, Exception):
            warnings.append(f"skipped {url}: {result}")
            parsed[key] = []
            continue
        if result.stale:
            warnings.append(f"stale cache: {url}")
        if fmt == "v2ray":
            tree_key = (url, entry)
            try:
                if tree_key not in expanded_v2ray:
                    expanded_v2ray[tree_key] = read_v2ray_tree(result.data, entry)
                text = expanded_v2ray[tree_key]
            except Exception as error:  # noqa: BLE001
                warnings.append(f"skipped {url} [{entry}]: {error}")
                parsed[key] = []
                continue
        else:
            text = result.data.decode("utf-8", "replace")
        parsed[key] = parse_text(text, fmt)
        if verbose:
            print(f"  {url} [{fmt}] -> {len(parsed[key])} rules", flush=True)

    per_source: dict[str, dict[str, list[Rule]]] = {}
    counts: dict[str, dict[str, int]] = {}
    for source in sources:
        per_source[source.label] = {}
        counts[source.label] = {}
        for platform in ("Loon", "Mihomo"):
            key = _job_key(source, platform)
            rules = [rule for rule in parsed[key] if rule.supported_by(platform)]
            per_source[source.label][platform] = rules
            counts[source.label][platform] = len(rules)
    return per_source, counts, warnings


def _render_category(
    category: Category,
    platform: str,
    rules: list[Rule],
    stamp: str,
) -> bytes:
    header = [
        f"# ShuntRules - {category.name}",
        f"# Policy: {category.policy}",
        f"# Rules: {len(rules)}",
        f"# Generated: {stamp} (Asia/Shanghai)",
        "# Sources:",
    ]
    header.extend(f"#   - {source.label}" for source in category.sources)
    if category.rules:
        header.append(f"#   - local:curated ({len(category.rules)} rules)")
    if platform == "Mihomo":
        body = yaml.safe_dump(
            {"payload": [rule.render(platform) for rule in rules]},
            allow_unicode=True,
            sort_keys=False,
            width=10000,
        )
        return ("\n".join(header) + "\n" + body).encode("utf-8")
    lines = [rule.render(platform) for rule in rules]
    return ("\n".join(header) + "\n" + "\n".join(lines) + "\n").encode("utf-8")


def _extra_rules(category: Category, platform: str, rules: list[Rule]) -> list[Rule]:
    if category.name != "GeoCN":
        return rules
    result = []
    for rule in rules:
        if rule.kind == "GEOIP" and platform == "Mihomo" and "no-resolve" not in rule.options:
            result.append(Rule(rule.kind, rule.value, (*rule.options, "no-resolve")))
        else:
            result.append(rule)
    return result


def build(config: Config, *, out_root: Path | None = None, verbose: bool = False, stamp: str | None = None, offline: bool = False) -> BuildResult:
    cache = HttpCache(
        config.cache_dir,
        timeout=config.timeout,
        retries=config.retries,
        workers=config.workers,
        user_agent=config.user_agent,
        offline=offline,
        max_age=config.max_age,
    )
    loon_dir = (out_root / "Loon") if out_root else config.loon_dir
    mihomo_dir = (out_root / "Mihomo") if out_root else config.mihomo_dir
    stamp = stamp or _stamp()
    files: dict[str, bytes] = {}
    manifest_categories = []
    warnings: list[str] = []
    source_counts: dict[str, dict[str, int]] = {}

    for category in config.categories:
        per_source, counts, source_warnings = _load_rules(config, category.sources, cache, verbose=verbose)
        warnings.extend(source_warnings)
        source_counts.update(counts)
        row = {"name": category.name, "policy": category.policy}
        for platform, directory in (("Loon", loon_dir), ("Mihomo", mihomo_dir)):
            source_rules: list[Rule] = []
            for source in category.sources:
                source_rules.extend(per_source[source.label][platform])
            unique = sort_rules(
                dedupe_rules(_merge_category_rules(source_rules, category, config))
            )
            row[platform] = len(unique)
            row["local_rules"] = len(category.rules)
            suffix = ".lsr" if platform == "Loon" else ".yaml"
            files[str(directory / f"{category.name}{suffix}")] = _render_category(
                category, platform, unique, stamp
            )
        manifest_categories.append(row)

    manifest_extras = []
    for extra in config.extras:
        per_source, counts, source_warnings = _load_rules(config, extra.sources, cache, verbose=verbose)
        warnings.extend(source_warnings)
        row = {"name": extra.name, "policy": extra.policy}
        for platform, directory in (("Loon", loon_dir), ("Mihomo", mihomo_dir)):
            source_rules: list[Rule] = []
            for source in extra.sources:
                source_rules.extend(per_source[source.label][platform])
            merged = _merge_category_rules(source_rules, extra, config)
            merged = _extra_rules(extra, platform, merged)
            unique = dedupe_rules(merged)
            row[platform] = len(unique)
            row["local_rules"] = len(extra.rules)
            suffix = ".lsr" if platform == "Loon" else ".yaml"
            files[str(directory / f"{extra.name}{suffix}")] = _render_category(
                extra, platform, unique, stamp
            )
        manifest_extras.append(row)

    totals = {
        "Loon": sum(row["Loon"] for row in manifest_categories),
        "Mihomo": sum(row["Mihomo"] for row in manifest_categories),
    }
    grand_totals = {
        "Loon": totals["Loon"] + sum(row["Loon"] for row in manifest_extras),
        "Mihomo": totals["Mihomo"] + sum(row["Mihomo"] for row in manifest_extras),
    }
    manifest = {
        "schema": 2,
        "generated_at": datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=BEIJING).isoformat(timespec="seconds"),
        "categories": manifest_categories,
        "extras": manifest_extras,
        "order": config.order,
        "totals": totals,
        "grand_totals": grand_totals,
        "source_count": len(source_counts),
        "source_counts": source_counts,
        "sources": [
            {
                "label": source.label,
                "provider": source.provider,
                "name": source.name,
                "loon": source.loon,
                "mihomo": source.mihomo,
                "loon_format": source.loon_format,
                "mihomo_format": source.mihomo_format,
            }
            for category in config.categories + config.extras
            for source in category.sources
        ],
        "warnings": warnings,
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    files[str(loon_dir.parent / "manifest.json")] = manifest_bytes
    return BuildResult(files, manifest)


def _normalized(name: str, data: bytes) -> bytes:
    if name.endswith((".lsr", ".yaml")):
        return re.sub(rb"^# Generated:.*$", b"# Generated: <ignored>", data, flags=re.MULTILINE)
    if name.endswith("manifest.json"):
        try:
            payload = json.loads(data.decode("utf-8"))
            payload["generated_at"] = "<ignored>"
            return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        except (ValueError, KeyError):
            return data
    return data


def _diff_files(files: dict[str, bytes]) -> list[str]:
    problems = []
    for name, data in files.items():
        path = Path(name)
        if not path.exists():
            problems.append(f"missing: {name}")
        elif _normalized(name, path.read_bytes()) != _normalized(name, data):
            problems.append(f"differs: {name}")
    return problems


def write_files(files: dict[str, bytes], root: Path) -> None:
    expected = {Path(name) for name in files}
    for name, data in files.items():
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(path.suffix + ".tmp")
        temp.write_bytes(data)
        temp.replace(path)
    for directory in (root / "Loon", root / "Mihomo"):
        if not directory.exists():
            continue
        for path in directory.iterdir():
            if path.is_file() and path not in expected:
                path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path(__file__).resolve().parents[1] / "Config" / "sources.yaml")
    parser.add_argument("--out", type=Path, help="override output root (creates Loon/ and Mihomo/)")
    parser.add_argument("--check", action="store_true", help="exit 1 if dist differs from build")
    parser.add_argument("--strict", action="store_true", help="exit 2 if any source was skipped")
    parser.add_argument("--offline", action="store_true", help="read only the local HTTP cache")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    stamp = None
    if args.check:
        root = args.out or config.loon_dir.parent
        manifest_path = root / "manifest.json"
        if manifest_path.exists():
            try:
                previous = json.loads(manifest_path.read_text(encoding="utf-8"))["generated_at"]
                stamp = datetime.fromisoformat(previous).strftime("%Y-%m-%d %H:%M:%S")
            except (ValueError, KeyError, TypeError):
                stamp = None
    result = build(config, out_root=args.out, verbose=args.verbose, stamp=stamp, offline=args.offline)
    if args.check:
        problems = _diff_files(result.files)
        if problems:
            for problem in problems:
                print(f"ERROR: {problem}")
            return 1
        print(
            "build: OK "
            f"{len(result.manifest['categories'])} categories, "
            f"Loon {result.manifest['grand_totals']['Loon']:,} / Mihomo {result.manifest['grand_totals']['Mihomo']:,}"
        )
        return 2 if args.strict and result.manifest["warnings"] else 0

    root = args.out or config.loon_dir.parent
    write_files(result.files, root)
    print(
        f"built {len(result.manifest['categories'])} categories + "
        f"{len(result.manifest['extras'])} extras: "
        f"Loon {result.manifest['grand_totals']['Loon']:,} / Mihomo {result.manifest['grand_totals']['Mihomo']:,}"
    )
    for row in result.manifest["categories"]:
        print(f"  {row['name']:18s} Loon {row['Loon']:6d}  Mihomo {row['Mihomo']:6d}")
    if result.manifest["warnings"]:
        print(f"warnings: {len(result.manifest['warnings'])}")
        for warning in result.manifest["warnings"][:10]:
            print("  ", warning)
    return 2 if args.strict and result.manifest["warnings"] else 0


if __name__ == "__main__":
    sys.exit(main())
