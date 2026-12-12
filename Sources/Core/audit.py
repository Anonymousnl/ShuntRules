"""Audit generated rule sets for cross-category ownership leaks.

The builder is responsible for per-category deduplication and excludes. This
audit is intentionally independent of the build path: it reads the generated
Loon files and checks that the ownership rules still hold after upstream
changes.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .build import _excluded_by
from .config import _exclude_rule
from .model import DOMAIN_KINDS, Rule
from .parse import parse_text

FALLBACK_CATEGORIES = {"Global", "CDN", "StreamOther", "China", "Direct", "Lan", "GeoCN", "DownloadCDN"}
IGNORED_VALUES = {"7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"}
GLOBAL_DROP = {"7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"}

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

FATAL_CHECKS = {"banned", "region-tld", "duplicate", "global-drop"}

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
    "Game": [
        "DOMAIN-SUFFIX,cn",
        "DOMAIN-SUFFIX,nintendoswitch.cn",
        "DOMAIN-SUFFIX,nintendoswitch.com.cn",
        "DOMAIN-SUFFIX,nintendolabo.cn",
        "DOMAIN-SUFFIX,mariokart.cn",
        "DOMAIN-SUFFIX,mariokart.com.cn",
        "DOMAIN-SUFFIX,legendofzelda.cn",
        "DOMAIN-SUFFIX,legendofzelda.com.cn",
        "DOMAIN-SUFFIX,steamchina.com",
        "DOMAIN-SUFFIX,steamserver.net",
        "DOMAIN-SUFFIX,wmsjsteam.com",
        "DOMAIN-SUFFIX,wmsj.cn",
        "DOMAIN-SUFFIX,blizzard.cn",
        "DOMAIN-SUFFIX,blizzardgames.cn",
        "DOMAIN-SUFFIX,blzstatic.cn",
        "DOMAIN-SUFFIX,battlenet.com.cn",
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
        rules_by_category[name] = parse_text(path.read_text(encoding="utf-8"), "lines")
    return rules_by_category, policies, order


def _rule_text(rule: Rule) -> str:
    suffix = "".join("," + option for option in rule.options)
    return f"{rule.kind},{rule.value}{suffix}"


def _patterns(entries: list[str]) -> tuple[Rule, ...]:
    return tuple(_exclude_rule(entry) for entry in entries)


def check_banned(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    issues: list[Issue] = []
    for category, entries in BANNED.items():
        patterns = _patterns(entries)
        hits = [
            _rule_text(rule)
            for rule in rules_by_category.get(category, [])
            if any(_excluded_by(rule, pattern) for pattern in patterns)
        ]
        if hits:
            issues.append(Issue("banned", category, f"{len(hits)} ownership rule(s) still present", tuple(hits[:10])))
    for category, values in BANNED_KEYWORDS.items():
        wanted = {value.casefold() for value in values}
        hits = [
            _rule_text(rule)
            for rule in rules_by_category.get(category, [])
            if rule.kind == "DOMAIN-KEYWORD" and rule.value.casefold() in wanted
        ]
        if hits:
            issues.append(Issue("banned", category, f"{len(hits)} banned keyword(s) still present", tuple(hits[:10])))
    return issues


def check_global_drop(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    hits = []
    for category, rules in rules_by_category.items():
        for rule in rules:
            if rule.value.casefold() in GLOBAL_DROP:
                hits.append(f"{category}: {_rule_text(rule)}")
    if not hits:
        return []
    return [Issue("global-drop", "all", f"{len(hits)} dropped test rule(s) still present", tuple(hits[:10]))]


def check_region_tlds(rules_by_category: dict[str, list[Rule]]) -> list[Issue]:
    issues: list[Issue] = []
    for category, bad_tlds in REGION_BAD_TLDS.items():
        hits = []
        for rule in rules_by_category.get(category, []):
            if rule.kind not in DOMAIN_KINDS:
                continue
            value = rule.value.casefold()
            if (category, value) in REGION_TLD_EXCEPTIONS:
                continue
            if any(value.endswith(tld) for tld in bad_tlds):
                hits.append(_rule_text(rule))
        if hits:
            issues.append(Issue("region-tld", category, f"{len(hits)} rule(s) use another region TLD", tuple(hits[:10])))
    return issues


def _pair_key(a: str, b: str) -> tuple[str, str]:
    return tuple(sorted((a, b)))  # type: ignore[return-value]


def check_duplicates(
    rules_by_category: dict[str, list[Rule]],
    policies: dict[str, str],
    *,
    include_fallback: bool = False,
    include_same_policy: bool = False,
) -> list[Issue]:
    by_value: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for category, rules in rules_by_category.items():
        for rule in rules:
            if rule.value.casefold() in IGNORED_VALUES:
                continue
            by_value[(rule.kind, rule.value.casefold())][category].add(_rule_text(rule))

    pair_hits: dict[tuple[str, str], list[str]] = defaultdict(list)
    for (_, _), categories in by_value.items():
        names = sorted(categories)
        for index, left in enumerate(names):
            for right in names[index + 1:]:
                if not include_same_policy and policies.get(left) == policies.get(right):
                    continue
                if not include_fallback and (
                    left in FALLBACK_CATEGORIES or right in FALLBACK_CATEGORIES
                ):
                    continue
                pair = _pair_key(left, right)
                if pair in ALLOWED_PAIRS:
                    continue
                pair_hits[pair].extend(sorted(categories[left]))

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
                tuple(sorted(set(values))[:10]),
            )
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
    sequence = [name for name in (order or list(rules_by_category)) if name in rules_by_category]
    if len(sequence) != len(rules_by_category):
        sequence.extend(name for name in rules_by_category if name not in sequence)
    for index, left in enumerate(sequence):
        if not include_fallback and left in FALLBACK_CATEGORIES:
            continue
        for right in sequence[index + 1:]:
            if not include_fallback and right in FALLBACK_CATEGORIES:
                continue
            if policies.get(left) == policies.get(right):
                continue
            if _pair_key(left, right) in ALLOWED_PAIRS:
                continue
            parents = [rule for rule in rules_by_category[left] if rule.kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}]
            children = [rule for rule in rules_by_category[right] if rule.kind in DOMAIN_KINDS]
            hits = []
            for parent in parents:
                for child in children:
                    value = child.value.casefold()
                    target = parent.value.casefold()
                    if parent.kind == "DOMAIN-SUFFIX" and (value == target or value.endswith("." + target)):
                        hits.append(f"{_rule_text(parent)} -> {_rule_text(child)}")
                    elif parent.kind == "DOMAIN-KEYWORD" and target in value:
                        hits.append(f"{_rule_text(parent)} -> {_rule_text(child)}")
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
    sequence = [name for name in (order or list(rules_by_category)) if name in rules_by_category]
    if len(sequence) != len(rules_by_category):
        sequence.extend(name for name in rules_by_category if name not in sequence)
    for index, left in enumerate(sequence):
        if not include_fallback and left in FALLBACK_CATEGORIES:
            continue
        for right in sequence[index + 1:]:
            if not include_fallback and right in FALLBACK_CATEGORIES:
                continue
            if policies.get(left) == policies.get(right):
                continue
            if _pair_key(left, right) in ALLOWED_PAIRS:
                continue
            narrow = [
                rule
                for rule in rules_by_category[left]
                if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}
            ]
            broad = [
                rule
                for rule in rules_by_category[right]
                if rule.kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
            ]
            hits = []
            for child in narrow:
                value = child.value.casefold()
                for parent in broad:
                    target = parent.value.casefold()
                    if parent.kind == "DOMAIN-SUFFIX":
                        if value == target:
                            continue
                        if value.endswith("." + target):
                            hits.append(f"{_rule_text(child)} -> {_rule_text(parent)}")
                    elif parent.kind == "DOMAIN-KEYWORD" and target in value:
                        hits.append(f"{_rule_text(child)} -> {_rule_text(parent)}")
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
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rules_by_category, policies, order = load_rules(dist, manifest)
    include_fallback = deep_all
    include_same_policy = deep or deep_all
    issues = []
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
    issues = audit(args.dist, deep=deep, deep_all=args.deep_all)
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
    if args.strict and issues and not fatal:
        print(f"audit: OK ({len(issues)} non-blocking warning(s))")
    return 1 if args.strict and fatal else 0


if __name__ == "__main__":
    sys.exit(main())
