"""Build Loon/Mihomo rule sets from the configured upstreams."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from .config import Category, Config, Source, load_config
from .fetch import HttpCache, read_v2ray_tree
from .model import CASE_SENSITIVE_KINDS, DOMAIN_KINDS, Rule, domain_covers, prune_covered, sort_rules
from .parse import parse_text

BEIJING = timezone(timedelta(hours=8))


@dataclass
class BuildResult:
    files: dict[str, bytes]
    manifest: dict


def now_beijing() -> str:
    """Beijing wall-clock stamp shared by rule files and plugin mirrors."""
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
    if rule.key == pattern.key:
        return True
    if pattern.kind in DOMAIN_KINDS:
        if rule.kind not in DOMAIN_KINDS:
            return False
        value = rule.value.casefold()
        target = pattern.value.casefold()
        if pattern.kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
            return domain_covers(pattern.kind, target, value)
        if pattern.kind == "DOMAIN-REGEX":
            try:
                return re.fullmatch(pattern.value, rule.value) is not None
            except re.error:
                return False
        if "*" in target or "?" in target:
            return fnmatchcase(value, target)
        return value == target
    if rule.kind != pattern.kind:
        return False
    if pattern.kind == "URL-REGEX":
        try:
            return re.fullmatch(pattern.value, rule.value) is not None
        except re.error:
            return False
    value = rule.value if rule.kind in CASE_SENSITIVE_KINDS else rule.value.casefold()
    target = pattern.value if pattern.kind in CASE_SENSITIVE_KINDS else pattern.value.casefold()
    if "*" in target or "?" in target:
        return fnmatchcase(value, target)
    return value == target


def filter_excluded(rules: list[Rule], exclude: tuple[Rule, ...]) -> list[Rule]:
    if not exclude:
        return rules
    return [rule for rule in rules if not any(_excluded_by(rule, pattern) for pattern in exclude)]


def _merge_category_rules(
    source_rules: list[Rule], category: Category, config: Config
) -> list[Rule]:
    """Apply excludes to upstream rules, then add curated local rules.

    Local rules are deliberate overrides, so a broad upstream exclude must not
    remove them. The global drop list still applies to both.
    """
    filtered_sources = filter_excluded(
        filter_excluded(source_rules, category.exclude), config.drop
    )
    local_rules = filter_excluded(list(category.rules), config.drop)
    return filtered_sources + local_rules


def _job_key(source: Source, platform: str) -> tuple[str, str, str]:
    if source.kind == "v2ray_zip":
        return (source.loon, "v2ray", source.entry or source.name)
    return (source.url(platform), source.fmt(platform), "")


def _load_rules(
    sources: list[Source],
    cache: HttpCache,
    *,
    verbose: bool = False,
    parse_cache: dict[tuple[str, str, str], list[Rule]] | None = None,
    prefetched: dict[str, object] | None = None,
) -> tuple[dict[str, dict[str, list[Rule]]], dict[str, dict[str, int]], list[str]]:
    jobs: dict[tuple[str, str, str], set[str]] = {}
    for source in sources:
        for platform in ("Loon", "Mihomo"):
            jobs.setdefault(_job_key(source, platform), set()).add(platform)

    urls = [key[0] for key in jobs]
    if prefetched is None:
        fetched = cache.fetch_many(urls)
    else:
        missing = [url for url in urls if url not in prefetched]
        fetched = dict(prefetched)
        if missing:
            fetched.update(cache.fetch_many(missing))
    warnings: list[str] = []
    parsed: dict[tuple[str, str, str], list[Rule]] = {}
    if parse_cache is None:
        parse_cache = {}

    for key in jobs:
        url, fmt, entry = key
        result = fetched.get(url)
        if isinstance(result, Exception):
            warnings.append(f"skipped {url}: {result}")
            parsed[key] = []
            continue
        if result.stale:
            warnings.append(f"stale cache: {url}")
        cached_rules = parse_cache.get(key)
        if cached_rules is not None:
            parsed[key] = cached_rules
            if verbose:
                print(f"  {url} [{fmt}] -> {len(cached_rules)} rules (cached)", flush=True)
            continue
        if fmt == "v2ray":
            try:
                text = read_v2ray_tree(result.data, entry)
            except Exception as error:  # noqa: BLE001
                warnings.append(f"skipped {url} [{entry}]: {error}")
                parsed[key] = []
                continue
        else:
            text = result.data.decode("utf-8", "replace")
        rules = parse_text(text, fmt)
        if not rules:
            warnings.append(
                f"no rules parsed: {url} [{fmt}]" if text.strip() else f"empty response: {url}"
            )
        parsed[key] = rules
        parse_cache[key] = rules
        if verbose:
            print(f"  {url} [{fmt}] -> {len(rules)} rules", flush=True)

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
    *,
    local_rule_count: int | None = None,
) -> bytes:
    local_count = len(category.rules) if local_rule_count is None else local_rule_count
    header = [
        f"# ShuntRules - {category.name}",
        f"# Policy: {category.policy}",
        f"# Rules: {len(rules)}",
        f"# Generated: {stamp} (Asia/Shanghai)",
        "# Sources:",
    ]
    header.extend(f"#   - {source.label}" for source in category.sources)
    if local_count:
        header.append(
            f"#   - local:curated ({local_count} rule{'s' if local_count != 1 else ''})"
        )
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


def _extra_rules(name: str, platform: str, rules: list[Rule]) -> list[Rule]:
    """GeoCN is the only extra file; Mihomo wants its GEOIP marked no-resolve."""
    if name != "GeoCN":
        return rules
    result = []
    for rule in rules:
        if (
            rule.kind == "GEOIP"
            and platform == "Mihomo"
            and not any(option.casefold() == "no-resolve" for option in rule.options)
        ):
            result.append(Rule(rule.kind, rule.value, (*rule.options, "no-resolve")))
        else:
            result.append(rule)
    return result


PLATFORMS = (("Loon", ".lsr"), ("Mihomo", ".yaml"))

# A category that loses more than half of a large rule set is almost always an
# upstream error page or a removed source block, not an intentional cleanup.
SHRINK_RATIO = 0.5
SHRINK_MIN_RULES = 500


def _previous_rows(path: Path) -> dict[str, dict]:
    """Read the previous manifest so a build can detect implausible shrinkage."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("schema") != 2:
        return {}
    categories = data.get("categories")
    extras = data.get("extras")
    categories = [] if categories is None else categories
    extras = [] if extras is None else extras
    if not isinstance(categories, list) or not isinstance(extras, list):
        return {}
    rows: dict[str, dict] = {}
    for row in categories + extras:
        if isinstance(row, dict) and row.get("name"):
            rows[str(row["name"])] = row
    return rows


def _shrink_warnings(previous: dict[str, dict], rows: list[dict]) -> list[str]:
    warnings = []
    for row in rows:
        before_row = previous.get(row["name"])
        if not before_row:
            continue
        for platform in ("Loon", "Mihomo"):
            try:
                before = int(before_row.get(platform) or 0)
                after = int(row.get(platform) or 0)
            except (TypeError, ValueError):
                continue
            if before >= SHRINK_MIN_RULES and after < before * SHRINK_RATIO:
                warnings.append(
                    f"shrank {row['name']} [{platform}]: {before} -> {after} "
                    f"(-{100 - after * 100 // before}%)"
                )
    return warnings


def _render_category_files(
    category: Category,
    config: Config,
    cache: HttpCache,
    *,
    loon_dir: Path,
    mihomo_dir: Path,
    stamp: str,
    verbose: bool,
    parse_cache: dict[tuple[str, str, str], list[Rule]],
    prefetched: dict[str, object] | None = None,
    extra: bool = False,
) -> tuple[dict, dict[str, bytes], list[str], dict[str, dict[str, int]]]:
    """Load, merge, prune and render both platform files for one category."""
    per_source, counts, warnings = _load_rules(
        category.sources,
        cache,
        verbose=verbose,
        parse_cache=parse_cache,
        prefetched=prefetched,
    )
    local_rules = filter_excluded(list(category.rules), config.drop)
    row: dict = {
        "name": category.name,
        "policy": category.policy,
        "local_rules": len(local_rules),
    }
    files: dict[str, bytes] = {}
    for platform, suffix in PLATFORMS:
        directory = loon_dir if platform == "Loon" else mihomo_dir
        source_rules = [
            rule for source in category.sources for rule in per_source[source.label][platform]
        ]
        rules = dedupe_rules(_merge_category_rules(source_rules, category, config))
        if extra:
            rules = dedupe_rules(_extra_rules(category.name, platform, rules))
        before_prune = len(rules)
        rules = prune_covered(sort_rules(rules))
        row[platform] = len(rules)
        row.setdefault("pruned", {})[platform] = before_prune - len(rules)
        files[str(directory / f"{category.name}{suffix}")] = _render_category(
            category,
            platform,
            rules,
            stamp,
            local_rule_count=len(local_rules),
        )
    return row, files, warnings, counts


def _source_rows(config: Config) -> list[dict]:
    """Describe every distinct source once, in configuration order."""
    rows: list[dict] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for category in config.categories + config.extras:
        for source in category.sources:
            key = (
                source.label,
                source.loon,
                source.mihomo,
                source.loon_format,
                source.mihomo_format,
            )
            if key in seen:
                continue
            seen.add(key)
            row = {
                "label": source.label,
                "provider": source.provider,
                "name": source.name,
                "loon": source.loon,
                "mihomo": source.mihomo,
                "loon_format": source.loon_format,
                "mihomo_format": source.mihomo_format,
            }
            if source.kind == "v2ray_zip":
                row["entry"] = source.entry or source.name
            rows.append(row)
    return rows


def _prefetch_sources(cache: HttpCache, config: Config) -> dict[str, object]:
    """Fetch every configured source in one concurrent batch.

    Categories are rendered one at a time, so fetching per category would let a
    single slow upstream block every later category. Prefetching also lets the
    cache memo keep each failure once instead of retrying it for every category
    that references the failed source.
    """
    urls: list[str] = []
    seen: set[str] = set()
    for category in config.categories + config.extras:
        for source in category.sources:
            for platform, _ in PLATFORMS:
                url = _job_key(source, platform)[0]
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
    return cache.fetch_many(urls) if urls else {}


def build(
    config: Config,
    *,
    out_root: Path | None = None,
    verbose: bool = False,
    stamp: str | None = None,
    offline: bool = False,
) -> BuildResult:
    cache = HttpCache(
        config.cache_dir,
        timeout=config.timeout,
        retries=config.retries,
        workers=config.workers,
        user_agent=config.user_agent,
        offline=offline,
        max_age=config.max_age,
    )
    _prefetched = _prefetch_sources(cache, config)
    loon_dir = (out_root / "Loon") if out_root else config.loon_dir
    mihomo_dir = (out_root / "Mihomo") if out_root else config.mihomo_dir
    stamp = stamp or now_beijing()
    files: dict[str, bytes] = {}
    manifest_categories = []
    warnings: list[str] = []
    source_counts: dict[str, dict[str, int]] = {}
    parse_cache: dict[tuple[str, str, str], list[Rule]] = {}

    def collect(categories: list[Category], rows: list[dict], *, extra: bool = False) -> None:
        """Build every category in ``categories`` and append its manifest row."""
        for category in categories:
            row, category_files, source_warnings, counts = _render_category_files(
                category,
                config,
                cache,
                loon_dir=loon_dir,
                mihomo_dir=mihomo_dir,
                stamp=stamp,
                verbose=verbose,
                parse_cache=parse_cache,
                prefetched=_prefetched,
                extra=extra,
            )
            files.update(category_files)
            warnings.extend(source_warnings)
            source_counts.update(counts)
            rows.append(row)

    manifest_extras: list[dict] = []
    collect(config.categories, manifest_categories)
    collect(config.extras, manifest_extras, extra=True)

    totals = {
        "Loon": sum(row["Loon"] for row in manifest_categories),
        "Mihomo": sum(row["Mihomo"] for row in manifest_categories),
    }
    grand_totals = {
        "Loon": totals["Loon"] + sum(row["Loon"] for row in manifest_extras),
        "Mihomo": totals["Mihomo"] + sum(row["Mihomo"] for row in manifest_extras),
    }
    warnings.extend(
        _shrink_warnings(
            _previous_rows(loon_dir.parent / "manifest.json"),
            manifest_categories + manifest_extras,
        )
    )
    warnings = list(dict.fromkeys(warnings))
    source_rows = _source_rows(config)
    generated_at = (
        datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=BEIJING).isoformat(timespec="seconds")
    )
    manifest = {
        "schema": 2,
        "generated_at": generated_at,
        "categories": manifest_categories,
        "extras": manifest_extras,
        "order": config.order,
        "totals": totals,
        "grand_totals": grand_totals,
        "source_count": len(source_rows),
        "source_counts": source_counts,
        "sources": source_rows,
        "warnings": warnings,
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    files[str(loon_dir.parent / "manifest.json")] = manifest_bytes
    return BuildResult(files, manifest)


def _normalized(name: str, data: bytes) -> bytes:
    # Git for Windows may check text files out with CRLF. Normalize before
    # comparing so --check works on both Windows and Linux working copies.
    if name.endswith((".lsr", ".yaml", ".json")):
        data = data.replace(b"\r\n", b"\n")
    if name.endswith((".lsr", ".yaml")):
        return re.sub(rb"^# Generated:.*$", b"# Generated: <ignored>", data, flags=re.MULTILINE)
    if name.endswith("manifest.json"):
        try:
            payload = json.loads(data.decode("utf-8-sig"))
            payload["generated_at"] = "<ignored>"
            return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        except (ValueError, KeyError, TypeError):
            return data
    return data


def _diff_files(files: dict[str, bytes]) -> list[str]:
    problems = []
    for name, data in files.items():
        path = Path(name)
        if not path.exists():
            problems.append(f"missing: {name}")
            continue
        try:
            existing = path.read_bytes()
        except OSError as error:
            problems.append(f"unreadable: {name}: {error}")
            continue
        if _normalized(name, existing) != _normalized(name, data):
            problems.append(f"differs: {name}")
    return problems


GENERATED_SUFFIXES = {".lsr", ".yaml"}


def _generated_directories(files: dict[str, bytes], root: Path) -> list[Path]:
    """Directories that may contain generated rule files for this build."""
    directories = {
        Path(name).resolve().parent
        for name in files
        if Path(name).suffix.lower() in GENERATED_SUFFIXES
    }
    if not directories:
        directories = {(root / "Loon").resolve(), (root / "Mihomo").resolve()}
    return sorted(directories, key=str)


def _stale_files(files: dict[str, bytes], root: Path) -> list[Path]:
    """Generated rule files on disk that this build would no longer write."""
    expected = {Path(name).resolve() for name in files}
    stale: list[Path] = []
    for directory in _generated_directories(files, root):
        if not directory.is_dir():
            continue
        stale.extend(
            path
            for path in sorted(directory.iterdir())
            if path.is_file()
            and path.suffix.lower() in GENERATED_SUFFIXES
            and path.resolve() not in expected
        )
    return stale


def _unexpected_files(files: dict[str, bytes], root: Path) -> list[str]:
    return [f"unexpected: {path}" for path in _stale_files(files, root)]


def write_files(files: dict[str, bytes], root: Path) -> None:
    """Write generated files, keeping untouched files byte-identical.

    A rebuild stamps every file with the current time, so an unconditional
    write would touch all 91 files every day and create a commit even when no
    rule changed. ``_normalized`` ignores the timestamp line and the manifest
    ``generated_at``, so a file whose content is otherwise identical is left
    alone; its header then records the last time the content actually changed.
    """
    for name, data in files.items():
        path = Path(name)
        if path.exists() and _normalized(name, path.read_bytes()) == _normalized(name, data):
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            temp.write_bytes(data)
            temp.replace(path)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    for path in _stale_files(files, root):
        path.unlink()


# A warning with one of these prefixes means a source produced no usable rules;
# writing Dist/ from that state would silently hollow out a category.
OFFLINE_BLOCKING_PREFIXES = ("skipped ", "empty response:", "no rules parsed:")


def _offline_blocked(warnings: list[str]) -> bool:
    return any(str(warning).startswith(OFFLINE_BLOCKING_PREFIXES) for warning in warnings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path(__file__).resolve().parents[1] / "Config" / "sources.yaml")
    parser.add_argument("--out", type=Path, help="override output root (creates Loon/ and Mihomo/)")
    parser.add_argument("--check", action="store_true", help="exit 1 if Dist/ is out of date; does not write Dist/")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 2 if any warning (skipped/empty source, stale cache, implausible shrink)",
    )
    parser.add_argument("--offline", action="store_true", help="read only the local HTTP cache")
    parser.add_argument(
        "--ignore-auto-exclude",
        action="store_true",
        help="build without Sources/Config/auto-exclude.yaml (raw baseline for repair)",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config, use_auto_exclude=not args.ignore_auto_exclude)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"build: {error}", file=sys.stderr)
        return 1
    root = args.out or config.loon_dir.parent
    stamp = None
    if args.check:
        manifest_path = root / "manifest.json"
        if manifest_path.exists():
            try:
                previous = json.loads(manifest_path.read_text(encoding="utf-8-sig"))["generated_at"]
                stamp = datetime.fromisoformat(previous).strftime("%Y-%m-%d %H:%M:%S")
            except (OSError, ValueError, KeyError, TypeError):
                stamp = None
    try:
        result = build(config, out_root=args.out, verbose=args.verbose, stamp=stamp, offline=args.offline)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"build: {error}", file=sys.stderr)
        return 1
    if args.check:
        try:
            problems = _diff_files(result.files) + _unexpected_files(result.files, root)
        except OSError as error:
            print(f"ERROR: cannot inspect output directory: {error}")
            return 1
        if problems:
            for problem in problems:
                print(f"ERROR: {problem}")
            return 1
        print(
            "build: OK "
            f"{len(result.manifest['categories'])} categories, "
            f"Loon {result.manifest['grand_totals']['Loon']:,} / Mihomo {result.manifest['grand_totals']['Mihomo']:,}"
        )
        if result.manifest["warnings"]:
            print(f"warnings: {len(result.manifest['warnings'])}")
            for warning in result.manifest["warnings"][:10]:
                print("  ", warning)
        return 2 if args.strict and result.manifest["warnings"] else 0

    if args.offline and _offline_blocked(result.manifest["warnings"]):
        print(
            "ERROR: offline cache is incomplete; refusing to overwrite Dist/. "
            "Run without --offline, or use --offline --check to inspect the diff.",
            file=sys.stderr,
        )
        for warning in result.manifest["warnings"]:
            print(f"  {warning}", file=sys.stderr)
        return 2

    try:
        write_files(result.files, root)
    except OSError as error:
        print(f"build: cannot write output: {error}", file=sys.stderr)
        return 1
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
