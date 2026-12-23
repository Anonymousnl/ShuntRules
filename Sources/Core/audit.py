"""Audit generated rule sets for ownership leaks and output integrity.

The builder is responsible for per-category deduplication and excludes. This
audit is intentionally independent of the build path: it reads the generated
Loon files for ownership checks and validates both Loon and Mihomo output
(counts, rule kinds, duplicate lines, file headers, manifest counters, and raw
lines the parser silently drops).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from .build import _excluded_by
from .config import _exclude_rule
from .model import (
    DOMAIN_KINDS,
    IP_KINDS,
    LOON_SUPPORTED,
    MIHOMO_SUPPORTED,
    Rule,
    domain_covers,
)
from .parse import parse_text

FALLBACK_CATEGORIES = {
    "Global", "CDN", "StreamOther", "China", "Direct", "Lan", "GeoCN", "DownloadCDN",
}
GLOBAL_DROP = {
    "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe",
    "7h15.ru1353t.1s.m4d3.by.5ukk4w.skk.moe",
    "7h15_ru1353t_1s_m4d3_by_5ukk4w.skk.moe",
    "7h1s_rul35et_i5_mad3_by_5ukk4w-ruleset.skk.moe",
    "th1s_rule5et_1s_m4d3_by_5ukk4w_ruleset.skk.moe",
    "this_ruleset_is_made_by_sukkaw.ruleset.skk.moe",
    "prisoner-state-secret-journal-premier",
}
# Mirrors the DOMAIN-SUFFIX entry in sources.yaml; the other drop values are
# exact DOMAIN rules and must not widen to subdomains.
GLOBAL_DROP_SUFFIXES = {
    "prisoner-state-secret-journal-premier",
}

# These overlaps are intentional. Each category must remain useful when it is
# subscribed alone (self-contained), so a later category keeps its own copy even
# when an earlier category wins in the full client chain. The client order
# resolves the full-chain winner; the allowlist records the expected duplicates.
ALLOWED_PAIRS = {
    ("AppleCDN", "AppleIntelligence"),
    ("AppleCN", "AppleIntelligence"),
    ("AppleMedia", "AppleService"),
    ("AppleIntelligence", "Download"),
    ("AI", "GitHub"),
    ("AI", "Twitter"),
    ("Facebook", "Telegram"),
    ("Game", "Microsoft"),
    ("Google", "YouTube"),
    ("Netflix", "Speedtest"),
}

REGION_BAD_TLDS = {
    "StreamUS": {".jp", ".kr", ".sg", ".hk", ".tw"},
    "StreamJP": {".kr", ".sg", ".hk", ".tw"},
    "StreamKR": {".jp", ".sg", ".hk", ".tw"},
    "StreamHK": {".jp", ".kr", ".sg", ".tw"},
    "StreamTW": {".jp", ".kr", ".sg", ".hk"},
    "StreamEU": {".jp", ".kr", ".sg", ".hk", ".tw", ".nz", ".cn", ".in"},
    "AppleMedia": {".cn"},
    "CDN": {".cn"},
    "Global": {".cn"},
}

# Brand-owned exceptions: DMM has a Hong Kong storefront and Yahoo Japan
# assets are used by some EU services. They are not category leaks.
REGION_TLD_EXCEPTIONS = {
    ("StreamJP", "dmm.hk"),
    ("StreamEU", "s.yimg.jp"),
    ("StreamEU", "bbc.in"),
}

FATAL_CHECKS = {
    "banned",
    "region-tld",
    "duplicate",
    "global-drop",
    "empty",
    "header",
    "invalid",
    "manifest",
    "mihomo",
}

MIHOMO_RENDER_KINDS = MIHOMO_SUPPORTED | {"DST-PORT"}
UNPARSED_INVALID_SUFFIX = "unparsed line(s)"

BANNED = {
    "StreamUS": [
        "DOMAIN-KEYWORD,hbo",
        "DOMAIN-KEYWORD,encoretvb",
        "DOMAIN-SUFFIX,now.com",
        "DOMAIN-SUFFIX,now.com.hk",
        "DOMAIN-SUFFIX,now-tv.com",
        "DOMAIN-SUFFIX,now-ashare.com",
        "DOMAIN-SUFFIX,nowe.com",
        "DOMAIN-SUFFIX,nowe.hk",
        "DOMAIN-SUFFIX,hulu.jp",
        "DOMAIN-SUFFIX,happyon.jp",
        "DOMAIN-SUFFIX,hjholdings.jp",
        "DOMAIN-SUFFIX,hjholdings.tv",
        "DOMAIN-SUFFIX,streaks.jp",
        "DOMAIN-SUFFIX,yb.uncn.jp",
        "DOMAIN-SUFFIX,dashasiafox.akamaized.net",
        "DOMAIN-SUFFIX,staticasiafox.akamaized.net",
        "USER-AGENT,TVer-Release*",
        "USER-AGENT,encoreTVB*",
        "USER-AGENT,HBO*",
    ],
    "HBOMax": [
        "DOMAIN-KEYWORD,hboasia",
        "DOMAIN-KEYWORD,hbogo",
        "DOMAIN-SUFFIX,now.com",
        "DOMAIN-SUFFIX,now-tv.com",
        "DOMAIN-SUFFIX,nowe.com",
        "DOMAIN-SUFFIX,hbolb.onwardsmg.com",
        "DOMAIN-SUFFIX,hbounify-prod.evergent.com",
        "USER-AGENT,HBO%20GO*",
        "USER-AGENT,HBO%20NOW*",
    ],
    "StreamHK": ["DOMAIN-KEYWORD,hbo"],
    "StreamTW": [
        "DOMAIN-KEYWORD,hbo",
        "DOMAIN-SUFFIX,fanfox.net",
        "DOMAIN-SUFFIX,mangafox.me",
        "DOMAIN-SUFFIX,kfs.io",
    ],
    "AI": ["DOMAIN-SUFFIX,vimeo.com", "DOMAIN-SUFFIX,vimeocdn.com"],
    "TikTok": [
        "DOMAIN-SUFFIX,bytedance.com",
        "DOMAIN-SUFFIX,bytedance.net",
        "DOMAIN-SUFFIX,bytedapm.com",
        "DOMAIN-SUFFIX,byteglb.com",
        "DOMAIN-SUFFIX,byteintl.com",
        "DOMAIN-SUFFIX,byteintl.net",
        "DOMAIN-SUFFIX,byteoversea.com",
        "DOMAIN-SUFFIX,byteoversea.net",
        "DOMAIN-SUFFIX,ibytedtos.com",
        "DOMAIN-SUFFIX,ibyteimg.com",
        "DOMAIN-SUFFIX,musical.ly",
        "DOMAIN-SUFFIX,pstatp.com",
        "DOMAIN-SUFFIX,sgpstatp.com",
        "DOMAIN-SUFFIX,ipstatp.com",
        "DOMAIN-SUFFIX,capcut.com",
        "DOMAIN-SUFFIX,musically.app.link",
        "DOMAIN-SUFFIX,musically-alternate.app.link",
        "DOMAIN-SUFFIX,lf16-pkgcdn.pitaya-clientai.com",
        "DOMAIN-SUFFIX,lf19-pkgcdn.pitaya-clientai.com",
        "DOMAIN-KEYWORD,bytedance.map",
        "DOMAIN-KEYWORD,bytefcdn",
        "DOMAIN-KEYWORD,byteicdn",
        "DOMAIN-KEYWORD,byteigtm",
        "DOMAIN-KEYWORD,bytetcdn",
        "DOMAIN-KEYWORD,bytegecko",
        "DOMAIN-KEYWORD,musical.ly",
        "DOMAIN,api.snapkit.com",
        "DOMAIN,courses.snapsolve.com",
        "DOMAIN,cocacola.co.jp",
        "DOMAIN,engagements.appsflyer.com",
        "DOMAIN,roovza-launches.appsflyersdk.com",
    ],
    # The broad ``.cn`` suffix covers every nintendoswitch.cn / blizzard.cn style
    # entry that used to be listed one by one; the remaining hosts are not .cn.
    "Game": [
        "DOMAIN-SUFFIX,cn",
        "DOMAIN-SUFFIX,steamchina.com",
        "DOMAIN-SUFFIX,steamserver.net",
        "DOMAIN-SUFFIX,wmsjsteam.com",
        "DOMAIN-SUFFIX,juequling.com",
    ],
    "Crypto": ["DOMAIN-SUFFIX,qcloud.com", "DOMAIN-SUFFIX,myqcloud.com"],
}

# Keyword bans are exact: unlike BANNED patterns, a keyword ban must not match
# longer suffix rules such as "skygo.sky.it" that intentionally remain.
BANNED_KEYWORDS = {
    "StreamEU": {"skygo"},
    "Game": {"epicgames"},
}


@dataclass(frozen=True)
class Issue:
    check: str
    category: str
    message: str
    samples: tuple[str, ...] = ()


def load_rules(dist: Path, manifest: dict) -> tuple[dict[str, list[Rule]], dict[str, str], list[str]]:
    categories = manifest.get("categories", []) + manifest.get("extras", [])
    policies = {row["name"]: str(row["policy"]) for row in categories}
    order = [str(name) for name in manifest.get("order") or []]
    if not order:
        order = [row["name"] for row in categories]
    rules_by_category: dict[str, list[Rule]] = {}
    for row in categories:
        name = row["name"]
        path = dist / "Loon" / f"{name}.lsr"
        if not path.exists():
            rules_by_category[name] = []
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            rules_by_category[name] = []
            continue
        rules_by_category[name] = parse_text(text, "lines")
    return rules_by_category, policies, order


def check_empty(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    """An empty category silently falls through to the fallback policy."""
    return [
        Issue("empty", name, "generated file has no rules", ())
        for name, rules in rules_by_category.items()
        if not rules
    ]


def _is_manifest_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _manifest_count(value: object) -> int:
    return value if _is_manifest_count(value) else 0


def check_manifest(manifest: dict, rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    """Keep manifest counters honest: they are the public summary of Dist/."""
    issues: list[Issue] = []
    categories = manifest.get("categories") or []
    extras = manifest.get("extras") or []
    seen_names: set[str] = set()
    duplicate_names: list[str] = []
    for row in categories + extras:
        name = str(row.get("name", ""))
        if name in seen_names and name not in duplicate_names:
            duplicate_names.append(name)
        seen_names.add(name)
    if duplicate_names:
        issues.append(
            Issue(
                "manifest",
                "categories",
                f"duplicate category name(s): {', '.join(duplicate_names)}",
            )
        )
    for row in categories + extras:
        name = str(row.get("name", ""))
        actual = len(rules_by_category.get(name, []))
        loon = row.get("Loon")
        if not _is_manifest_count(loon) or loon != actual:
            issues.append(Issue("manifest", name, f"manifest Loon={loon} but file has {actual}"))
        if "local_rules" in row and not _is_manifest_count(row.get("local_rules")):
            issues.append(
                Issue(
                    "manifest",
                    name,
                    f"manifest local_rules={row.get('local_rules')!r} is invalid",
                )
            )
    totals = manifest.get("totals")
    if totals is None:
        totals = {}
    elif not isinstance(totals, dict):
        issues.append(Issue("manifest", "totals", "totals must be a mapping"))
        totals = {}
    grand_totals = manifest.get("grand_totals")
    if grand_totals is None:
        grand_totals = {}
    elif not isinstance(grand_totals, dict):
        issues.append(Issue("manifest", "grand_totals", "grand_totals must be a mapping"))
        grand_totals = {}
    for platform in ("Loon", "Mihomo"):
        category_total = sum(_manifest_count(row.get(platform)) for row in categories)
        total = totals.get(platform)
        if not _is_manifest_count(total) or total != category_total:
            issues.append(
                Issue(
                    "manifest",
                    "totals",
                    f"{platform} total {total} != {category_total}",
                )
            )
        grand_total = category_total + sum(_manifest_count(row.get(platform)) for row in extras)
        grand = grand_totals.get(platform)
        if not _is_manifest_count(grand) or grand != grand_total:
            issues.append(
                Issue(
                    "manifest",
                    "grand_totals",
                    f"{platform} grand total {grand} != {grand_total}",
                )
            )
    source_count = manifest.get("source_count")
    sources = manifest.get("sources")
    if sources is None:
        sources = []
    if not isinstance(sources, list):
        issues.append(Issue("manifest", "source_count", "sources must be a list"))
        sources = []
    if source_count is not None and (
        not _is_manifest_count(source_count) or source_count != len(sources)
    ):
        issues.append(
            Issue(
                "manifest",
                "source_count",
                f"source_count {source_count} != {len(sources)}",
            )
        )
    order = [str(name) for name in manifest.get("order") or []]
    names = {str(row.get("name", "")) for row in categories + extras}
    if order:
        if len(order) != len(set(order)):
            issues.append(Issue("manifest", "order", "order contains duplicate names"))
        if set(order) != names:
            issues.append(Issue("manifest", "order", "order does not match category/extras names"))
    return issues


def _header_fields(path: Path) -> dict[str, str]:
    """Read the human-readable header a generated file carries.

    The curated line sits after one line per source, so the comment block can
    be dozens of lines long; stop at the first rule or ``payload:`` line.
    """
    fields: dict[str, str] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line.startswith("#"):
                break
            if line.startswith("# Policy: "):
                fields["policy"] = line[len("# Policy: "):]
            elif line.startswith("# Rules: "):
                fields["rules"] = line[len("# Rules: "):]
            elif line.startswith("#   - local:curated ("):
                fields["local"] = line.split("(", 1)[1].split(" ", 1)[0]
    return fields


def check_headers(dist: Path, manifest: dict) -> list[Issue]:
    """A file header must agree with the manifest row beside it.

    ``# Policy``, ``# Rules`` and the curated count are copied from the config
    at render time, so a stale header means the file was not rebuilt after a
    config change and every reader is looking at the wrong summary.
    """
    issues: list[Issue] = []
    for row in (manifest.get("categories") or []) + (manifest.get("extras") or []):
        name = str(row.get("name") or "")
        raw_local = row.get("local_rules")
        local = raw_local if _is_manifest_count(raw_local) else 0
        expected = {"policy": str(row.get("policy") or "")}
        if raw_local is None or _is_manifest_count(raw_local):
            expected["local"] = str(local) if local else ""
        for platform, suffix in (("Loon", ".lsr"), ("Mihomo", ".yaml")):
            path = dist / platform / f"{name}{suffix}"
            if not path.is_file():
                continue
            try:
                fields = _header_fields(path)
            except (OSError, UnicodeDecodeError):
                issues.append(
                    Issue("header", name, f"{platform} header cannot be read")
                )
                continue
            expected["rules"] = str(row.get(platform))
            for field, value in expected.items():
                actual = fields.get(field, "")
                if actual != value:
                    issues.append(
                        Issue(
                            "header",
                            name,
                            f"{platform} header {field}={actual or '<missing>'} but expected {value}",
                        )
                    )
    return issues


def check_mihomo(dist: Path, manifest: dict) -> list[Issue]:
    """Validate the Mihomo files that the Loon-only checks never touch.

    Loon and Mihomo files are built from each upstream's platform-specific
    list, so their contents legitimately differ; counters, rule kinds,
    duplicate lines and per-line normalization/value validity are checked
    without assuming a shared source list.
    """
    issues: list[Issue] = []
    for row in (manifest.get("categories") or []) + (manifest.get("extras") or []):
        name = str(row.get("name") or "")
        path = dist / "Mihomo" / f"{name}.yaml"
        if not path.is_file():
            issues.append(Issue("mihomo", name, "generated file is missing", ()))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            issues.append(Issue("mihomo", name, "cannot read generated file", ()))
            continue
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            issues.append(Issue("mihomo", name, "invalid YAML", ()))
            continue
        payload = data.get("payload") if isinstance(data, dict) else None
        if not isinstance(payload, list):
            issues.append(Issue("mihomo", name, "payload is not a list", ()))
            continue
        expected = row.get("Mihomo")
        if expected is None:
            issues.append(Issue("mihomo", name, "manifest Mihomo count is missing"))
        elif not _is_manifest_count(expected) or len(payload) != expected:
            issues.append(Issue("mihomo", name, f"manifest Mihomo={expected} but file has {len(payload)}"))
        bad = [
            str(line)
            for line in payload
            if not isinstance(line, str) or line.split(",", 1)[0] not in MIHOMO_RENDER_KINDS
        ]
        if bad:
            issues.append(Issue("mihomo", name, f"{len(bad)} unsupported rule line(s)", tuple(bad[:10])))
        malformed = []
        invalid = []
        for line in payload:
            if not isinstance(line, str):
                continue
            if line.split(",", 1)[0] not in MIHOMO_RENDER_KINDS:
                continue
            parsed = parse_text(line, "lines")
            if len(parsed) != 1:
                malformed.append(line)
                continue
            rule = parsed[0]
            if not rule.supported_by("Mihomo") or rule.render("Mihomo") != line:
                malformed.append(line)
                continue
            reason = _invalid_reason(rule, MIHOMO_SUPPORTED)
            if reason:
                invalid.append(f"{line} ({reason})")
        if malformed:
            issues.append(
                Issue(
                    "mihomo",
                    name,
                    f"{len(malformed)} malformed rule line(s)",
                    tuple(malformed[:10]),
                )
            )
        if invalid:
            issues.append(
                Issue(
                    "mihomo",
                    name,
                    f"{len(invalid)} invalid rule line(s)",
                    tuple(invalid[:10]),
                )
            )
        string_payload = [line for line in payload if isinstance(line, str)]
        duplicates = len(string_payload) - len(set(string_payload))
        if duplicates:
            issues.append(Issue("mihomo", name, f"{duplicates} duplicate line(s)"))
    return issues


def _invalid_reason(rule: Rule, supported: set[str] | None = None) -> str | None:
    """Flag shapes that survive normalization but that clients would ignore.

    Values that normalization already rejects (empty, comma, ``*``/``?`` in a
    literal domain, uppercase, bad CIDR) never reach here; those lines are
    caught by ``check_unparsed`` on the raw text instead.
    """
    if supported is None:
        supported = LOON_SUPPORTED
    if rule.kind not in supported:
        # A kind the client does not know is silently ignored at match time, so
        # a single bad line can drop a whole rule without any visible symptom.
        return f"unsupported kind: {rule.kind}"
    if rule.kind in {"DOMAIN-REGEX", "URL-REGEX"}:
        # Both clients compile the pattern themselves, so one Python cannot
        # parse is rejected everywhere and the rule could never match.
        try:
            re.compile(rule.value)
        except re.error:
            return "invalid regex"
    value = rule.value
    if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "DOMAIN-KEYWORD"}:
        if any(ord(char) > 127 for char in value):
            # Normalization converts literal IDNs to punycode; anything left here
            # would never match a request.
            return "non-ascii domain"
        if any(char.isspace() for char in value):
            return "whitespace in domain"
        if any(char in value for char in "/:@#"):
            return "not a domain value"
        if rule.kind == "DOMAIN-KEYWORD" and any(char in value for char in "*?"):
            # A keyword is a literal substring; clients never expand wildcards
            # here, so the rule could not match any hostname.
            return "wildcard in keyword"
        if ".." in value:
            return "misplaced dot"
    elif rule.kind == "GEOIP":
        if not re.fullmatch(r"[A-Z]{2}", value):
            return "invalid GEOIP code"
    elif rule.kind == "DEST-PORT":
        if not re.fullmatch(r"[0-9<>=,-]+", value):
            return "invalid port expression"
    for option in rule.options:
        if option.lower() != "no-resolve":
            return f"unknown option: {option}"
        if rule.kind not in IP_KINDS:
            return f"no-resolve on {rule.kind}"
    return None


def check_unparsed(dist: Path, manifest: dict) -> list[Issue]:
    """Catch body lines that normalize_rule silently drops.

    Parsing is lossy by design (upstream junk must not break the build), so a
    malformed line disappears without any trace.  Compare raw body lines with
    what the parser returns instead.
    """
    categories = manifest.get("categories", []) + manifest.get("extras", [])
    issues: list[Issue] = []
    for row in categories:
        name = row["name"]
        path = dist / "Loon" / f"{name}.lsr"
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            issues.append(
                Issue("invalid", name, "cannot read generated file", ())
            )
            continue
        dropped = [
            f"{number}: {line.strip()}"
            for number, line in enumerate(text.splitlines(), 1)
            if line.strip() and not line.lstrip().startswith("#") and not parse_text(line, "lines")
        ]
        if dropped:
            issues.append(
                Issue(
                    "invalid",
                    name,
                    f"{len(dropped)} {UNPARSED_INVALID_SUFFIX}",
                    tuple(dropped[:10]),
                )
            )
    return issues


RuleKey = tuple[str, str, tuple[str, ...]]


def _to_rule_hits(matches: dict[str, list[Rule]]) -> dict[str, dict[RuleKey, Rule]]:
    return {
        category: {rule.key: rule for rule in rules}
        for category, rules in matches.items()
        if rules
    }


def _invalid_entries(
    rules_by_category: dict[str, list[Rule]],
) -> dict[str, list[tuple[Rule, str]]]:
    matches: dict[str, list[tuple[Rule, str]]] = {}
    for category, rules in rules_by_category.items():
        hits = [(rule, reason) for rule in rules if (reason := _invalid_reason(rule))]
        if hits:
            matches[category] = hits
    return matches


def invalid_rule_hits(
    rules_by_category: dict[str, list[Rule]],
) -> dict[str, dict[RuleKey, Rule]]:
    """Return the exact malformed rules per category for deterministic repair."""
    entries = _invalid_entries(rules_by_category)
    return _to_rule_hits(
        {
            category: [rule for rule, _ in hits]
            for category, hits in entries.items()
        }
    )


def check_invalid(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    """Catch junk values that clients would silently ignore."""
    issues: list[Issue] = []
    for category, entries in _invalid_entries(rules_by_category).items():
        hits = tuple(
            f"{rule.render('Loon')} ({reason})"
            for rule, reason in entries[:10]
        )
        issues.append(Issue("invalid", category, f"{len(entries)} invalid rule(s)", hits))
    return issues


def _banned_matches(
    rules_by_category: dict[str, list[Rule]],
) -> tuple[dict[str, list[Rule]], dict[str, list[Rule]]]:
    ownership: dict[str, list[Rule]] = {}
    for category, entries in BANNED.items():
        patterns = tuple(_exclude_rule(entry) for entry in entries)
        hits = [
            rule
            for rule in rules_by_category.get(category, [])
            if any(_excluded_by(rule, pattern) for pattern in patterns)
        ]
        if hits:
            ownership[category] = hits
    keywords: dict[str, list[Rule]] = {}
    for category, values in BANNED_KEYWORDS.items():
        wanted = {value.casefold() for value in values}
        hits = [
            rule
            for rule in rules_by_category.get(category, [])
            if rule.kind == "DOMAIN-KEYWORD" and rule.value.casefold() in wanted
        ]
        if hits:
            keywords[category] = hits
    return ownership, keywords


def banned_rule_hits(
    rules_by_category: dict[str, list[Rule]],
) -> dict[str, dict[RuleKey, Rule]]:
    """Return the exact banned rules per category for deterministic repair."""
    ownership, keywords = _banned_matches(rules_by_category)
    merged: dict[str, dict[RuleKey, Rule]] = {}
    for matches in (ownership, keywords):
        for category, rules in matches.items():
            target = merged.setdefault(category, {})
            for rule in rules:
                target[rule.key] = rule
    return merged


def check_banned(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    ownership, keywords = _banned_matches(rules_by_category)
    issues: list[Issue] = []
    for category, rules in ownership.items():
        hits = tuple(rule.render('Loon') for rule in rules[:10])
        issues.append(
            Issue("banned", category, f"{len(rules)} ownership rule(s) still present", hits)
        )
    for category, rules in keywords.items():
        hits = tuple(rule.render('Loon') for rule in rules[:10])
        issues.append(
            Issue("banned", category, f"{len(rules)} banned keyword(s) still present", hits)
        )
    return issues


def _is_global_drop(rule: Rule) -> bool:
    value = rule.value.casefold()
    if value in GLOBAL_DROP:
        return True
    if rule.kind not in DOMAIN_KINDS:
        return False
    return any(
        domain_covers("DOMAIN-SUFFIX", suffix, value)
        for suffix in GLOBAL_DROP_SUFFIXES
    )


def _global_drop_matches(rules_by_category: dict[str, list[Rule]]) -> dict[str, list[Rule]]:
    matches: dict[str, list[Rule]] = {}
    for category, rules in rules_by_category.items():
        hits = [rule for rule in rules if _is_global_drop(rule)]
        if hits:
            matches[category] = hits
    return matches


def global_drop_rule_hits(
    rules_by_category: dict[str, list[Rule]],
) -> dict[str, dict[RuleKey, Rule]]:
    """Return globally dropped rules grouped by category for deterministic repair."""
    return _to_rule_hits(_global_drop_matches(rules_by_category))


def check_global_drop(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    matches = _global_drop_matches(rules_by_category)
    if not matches:
        return []
    hits = [
        f"{category}: {rule.render('Loon')}"
        for category, rules in matches.items()
        for rule in rules
    ]
    return [Issue("global-drop", "all", f"{len(hits)} globally dropped rule(s) still present", tuple(hits[:10]))]


def _region_tld_matches(rules_by_category: dict[str, list[Rule]]) -> dict[str, list[Rule]]:
    matches: dict[str, list[Rule]] = {}
    for category, bad_tlds in REGION_BAD_TLDS.items():
        hits = []
        for rule in rules_by_category.get(category, []):
            if rule.kind not in DOMAIN_KINDS:
                continue
            value = rule.value.casefold()
            if (category, value) in REGION_TLD_EXCEPTIONS:
                continue
            if any(value.endswith(tld) for tld in bad_tlds):
                hits.append(rule)
        if hits:
            matches[category] = hits
    return matches


def region_tld_rule_hits(
    rules_by_category: dict[str, list[Rule]],
) -> dict[str, dict[RuleKey, Rule]]:
    """Return cross-region TLD rules grouped by category for deterministic repair."""
    return _to_rule_hits(_region_tld_matches(rules_by_category))


def check_region_tlds(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    issues: list[Issue] = []
    for category, rules in _region_tld_matches(rules_by_category).items():
        hits = tuple(rule.render('Loon') for rule in rules[:10])
        issues.append(
            Issue("region-tld", category, f"{len(rules)} rule(s) use another region TLD", hits)
        )
    return issues


def _pair_key(a: str, b: str) -> tuple[str, str]:
    return tuple(sorted((a, b)))  # type: ignore[return-value]


def _conflicting(
    left: str,
    right: str,
    policies: dict[str, str],
    *,
    include_fallback: bool,
    include_same_policy: bool,
) -> bool:
    """Whether a pair of categories can be reported as a cross-category clash.

    Same-policy pairs and allow-listed pairs can never conflict, and fallback
    categories are skipped unless the caller asked for a deep audit.
    """
    if not include_same_policy and policies.get(left) == policies.get(right):
        return False
    if not include_fallback and (left in FALLBACK_CATEGORIES or right in FALLBACK_CATEGORIES):
        return False
    return _pair_key(left, right) not in ALLOWED_PAIRS


def _category_pairs(
    rules_by_category: dict[str, list[Rule]],
    policies: dict[str, str],
    order: list[str] | None,
    *,
    include_fallback: bool,
):
    """Yield (earlier, later) category pairs in client order that can shadow."""
    sequence = [name for name in (order or list(rules_by_category)) if name in rules_by_category]
    sequence.extend(name for name in rules_by_category if name not in sequence)
    for index, left in enumerate(sequence):
        for right in sequence[index + 1:]:
            if _conflicting(
                left,
                right,
                policies,
                include_fallback=include_fallback,
                include_same_policy=False,
            ):
                yield left, right


def check_duplicates(
    rules_by_category: dict[str, list[Rule]],
    policies: dict[str, str],
    *,
    include_fallback: bool = False,
    include_same_policy: bool = False,
) -> list[Issue]:
    by_identity: dict[tuple[str, str, tuple[str, ...]], dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    for category, rules in rules_by_category.items():
        for rule in rules:
            if _is_global_drop(rule):
                continue
            # ``Rule.key`` keeps options (and case-sensitive values) in the
            # identity: a no-resolve copy is not an exact duplicate of the
            # plain network rule even though both render the same value.
            by_identity[rule.key][category].add(rule.render('Loon'))

    pair_hits: dict[tuple[str, str], set[str]] = defaultdict(set)
    for categories in by_identity.values():
        names = sorted(categories)
        for index, left in enumerate(names):
            for right in names[index + 1:]:
                if not _conflicting(
                    left,
                    right,
                    policies,
                    include_fallback=include_fallback,
                    include_same_policy=include_same_policy,
                ):
                    continue
                pair = _pair_key(left, right)
                pair_hits[pair].update(categories[left])
                pair_hits[pair].update(categories[right])

    issues: list[Issue] = []
    for (left, right), values in sorted(pair_hits.items(), key=lambda item: (-len(item[1]), item[0])):
        same_policy = policies.get(left) == policies.get(right)
        issues.append(
            Issue(
                "duplicate-info" if same_policy else "duplicate",
                f"{left}/{right}",
                (
                    f"{len(values)} same-policy exact rule(s) in two categories"
                    if same_policy
                    else f"{len(values)} exact rule(s) in two policies"
                ),
                tuple(sorted(values)[:10]),
            )
        )
    return issues


def check_duplicates_within(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    """A generated file must never repeat a line: dedupe happens before render."""
    issues: list[Issue] = []
    for category, rules in rules_by_category.items():
        seen: set[str] = set()
        repeated: list[str] = []
        for rule in rules:
            text = rule.render("Loon")
            if text in seen:
                repeated.append(text)
            seen.add(text)
        if repeated:
            issues.append(
                Issue("duplicate", category, f"{len(repeated)} duplicate line(s) in one file", tuple(repeated[:10]))
            )
    return issues


def check_shadowing(
    rules_by_category: dict[str, list[Rule]],
    policies: dict[str, str],
    order: list[str] | None = None,
    *,
    include_fallback: bool = False,
) -> list[Issue]:
    """Report broad domain rules that cover a later category's domain rule."""
    issues: list[Issue] = []
    for left, right in _category_pairs(
        rules_by_category, policies, order, include_fallback=include_fallback
    ):
        parents = [rule for rule in rules_by_category[left] if rule.kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}]
        children = [rule for rule in rules_by_category[right] if rule.kind in DOMAIN_KINDS]
        hits = [
            f"{parent.render('Loon')} -> {child.render('Loon')}"
            for parent in parents
            for child in children
            if domain_covers(parent.kind, parent.value.casefold(), child.value.casefold())
        ]
        if hits:
            issues.append(
                Issue(
                    "shadowing",
                    f"{left}/{right}",
                    f"{len(hits)} broad rule(s) cover another category",
                    tuple(hits[:5]),
                )
            )
    return issues


def check_exact_shadowing(
    rules_by_category: dict[str, list[Rule]],
    policies: dict[str, str],
    order: list[str] | None = None,
    *,
    include_fallback: bool = False,
) -> list[Issue]:
    """Report earlier narrow rules that cut a later broad rule.

    This is the reverse of ``check_shadowing``: it catches cases like an exact
    download host in an earlier category taking traffic away from a later
    service's parent suffix.
    """
    issues: list[Issue] = []
    for left, right in _category_pairs(
        rules_by_category, policies, order, include_fallback=include_fallback
    ):
        narrow = [rule for rule in rules_by_category[left] if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
        broad = [rule for rule in rules_by_category[right] if rule.kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}]
        hits = []
        for child in narrow:
            value = child.value.casefold()
            for parent in broad:
                target = parent.value.casefold()
                # Equal values are the exact-duplicate case; this check is about
                # a narrower rule pre-empting a broader one.
                if parent.kind == "DOMAIN-SUFFIX" and value == target:
                    continue
                if domain_covers(parent.kind, target, value):
                    hits.append(f"{child.render('Loon')} -> {parent.render('Loon')}")
        if hits:
            issues.append(
                Issue(
                    "exact-shadowing",
                    f"{left}/{right}",
                    f"{len(hits)} narrow rule(s) cut a later broad rule",
                    tuple(hits[:5]),
                )
            )
    return issues


def audit(dist: Path, *, deep: bool = False, deep_all: bool = False) -> list[Issue]:
    manifest_path = dist / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ValueError(f"{manifest_path}: cannot read manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise ValueError(f"{manifest_path}: manifest must be a JSON object")
    rules_by_category, policies, order = load_rules(dist, manifest)
    include_fallback = deep_all
    include_same_policy = deep or deep_all
    issues = []
    issues.extend(check_empty(rules_by_category))
    issues.extend(check_invalid(rules_by_category))
    issues.extend(check_unparsed(dist, manifest))
    issues.extend(check_manifest(manifest, rules_by_category))
    issues.extend(check_headers(dist, manifest))
    issues.extend(check_mihomo(dist, manifest))
    issues.extend(check_duplicates_within(rules_by_category))
    issues.extend(check_banned(rules_by_category))
    issues.extend(check_global_drop(rules_by_category))
    issues.extend(check_region_tlds(rules_by_category))
    issues.extend(
        check_duplicates(
            rules_by_category,
            policies,
            include_fallback=include_fallback,
            include_same_policy=include_same_policy,
        )
    )
    issues.extend(
        check_shadowing(
            rules_by_category,
            policies,
            order,
            include_fallback=include_fallback,
        )
    )
    if include_same_policy:
        issues.extend(
            check_exact_shadowing(
                rules_by_category,
                policies,
                order,
                include_fallback=include_fallback,
            )
        )
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=Path("Dist"))
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument(
        "--deep",
        action="store_true",
        help="also report same-policy duplicates and narrow-before-broad overlaps",
    )
    parser.add_argument(
        "--deep-all",
        action="store_true",
        help="like --deep, but include fallback categories (very noisy)",
    )
    parser.add_argument("--strict", action="store_true", help="exit 1 when any fatal issue remains")
    args = parser.parse_args(argv)

    deep = args.deep or args.deep_all
    try:
        issues = audit(args.dist, deep=deep, deep_all=args.deep_all)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        message = f"cannot audit Dist: {error}"
        if args.json:
            print(
                json.dumps(
                    [
                        {
                            "check": "invalid",
                            "category": "dist",
                            "message": message,
                            "samples": [],
                        }
                    ],
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"[invalid] dist: {message}")
        return 1
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "check": issue.check,
                        "category": issue.category,
                        "message": issue.message,
                        "samples": list(issue.samples),
                    }
                    for issue in issues
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
    elif issues:
        for issue in issues:
            print(f"[{issue.check}] {issue.category}: {issue.message}")
            for sample in issue.samples:
                print(f"  - {sample}")
        if deep:
            counts: dict[str, int] = defaultdict(int)
            for issue in issues:
                counts[issue.check] += 1
            print("deep summary: " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))
    else:
        print("audit: OK (deep)" if deep else "audit: OK")
    fatal = [issue for issue in issues if issue.check in FATAL_CHECKS]
    if args.strict and issues and not fatal and not args.json:
        print(f"audit: OK ({len(issues)} non-blocking warning(s))")
    return 1 if args.strict and fatal else 0


if __name__ == "__main__":
    sys.exit(main())
