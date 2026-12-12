"""Parsers for every upstream rule format used by ShuntRules."""
from __future__ import annotations

import re

import yaml

from .model import Rule, normalize_rule

COMMENT_PREFIXES = ("#", "//", ";")
POLICY_SUFFIX = re.compile(r",\s*(?:REJECT|DIRECT|PROXY|MATCH)\s*$", re.IGNORECASE)


def _split_rule(line: str) -> tuple[str, str, tuple[str, ...]] | None:
    line = line.strip()
    if not line or line.startswith(COMMENT_PREFIXES):
        return None
    if line.startswith("- "):
        line = line[2:].strip()
    if line.startswith(("payload:", "rules:")):
        return None
    if line.upper().startswith(("AND,", "OR,", "NOT,")):
        return None
    if "," not in line:
        return None
    kind, rest = line.split(",", 1)
    kind = kind.strip().upper()
    rest = POLICY_SUFFIX.sub("", rest.strip()).strip()
    rest = re.split(r"\s+(?://|#)", rest, maxsplit=1)[0].strip()
    if not rest:
        return None
    if kind in {"URL-REGEX", "USER-AGENT", "DOMAIN-REGEX"}:
        value = rest.strip().strip('"').strip("'").strip()
        return kind, value, ()
    parts = [part.strip() for part in rest.split(",")]
    if not parts or not parts[0]:
        return None
    return kind, parts[0].strip('"').strip("'"), tuple(part for part in parts[1:] if part)


def parse_lines(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.splitlines():
        parsed = _split_rule(raw)
        if parsed is None:
            continue
        rule = normalize_rule(*parsed)
        if rule is not None:
            rules.append(rule)
    return rules


def parse_yaml_payload(text: str) -> list[Rule]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return parse_lines(text)
    payload = data.get("payload") if isinstance(data, dict) else data
    if not isinstance(payload, list):
        return parse_lines(text)
    rules: list[Rule] = []
    for item in payload:
        if not isinstance(item, str):
            continue
        parsed = _split_rule(item)
        if parsed is None:
            continue
        rule = normalize_rule(*parsed)
        if rule is not None:
            rules.append(rule)
    return rules


def parse_domainset(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        if line.startswith("domain:"):
            kind, value = "DOMAIN", line.split(":", 1)[1]
        elif line.startswith("suffix:"):
            kind, value = "DOMAIN-SUFFIX", line.split(":", 1)[1]
        elif line.startswith("."):
            kind, value = "DOMAIN-SUFFIX", line[1:]
        elif line.startswith("*."):
            kind, value = "DOMAIN-SUFFIX", line[2:]
        else:
            kind, value = "DOMAIN", line
        rule = normalize_rule(kind, value, ())
        if rule is not None:
            rules.append(rule)
    return rules


V2RAY_PREFIX = {
    "domain:": "DOMAIN",
    "full:": "DOMAIN",
    "suffix:": "DOMAIN-SUFFIX",
    "keyword:": "DOMAIN-KEYWORD",
    "regexp:": "DOMAIN-REGEX",
}


def parse_v2ray(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        if line.startswith("include:"):
            continue
        matched = next((prefix for prefix in V2RAY_PREFIX if line.startswith(prefix)), None)
        if matched is None:
            # v2fly allows a bare domain as shorthand for "domain:".
            if line.startswith("include:"):
                continue
            kind = "DOMAIN"
            value = line
        else:
            kind = V2RAY_PREFIX[matched]
            value = line[len(matched):].strip()
        # v2fly tags follow the value, e.g. "domain:google.com @cn"
        value = value.split()[0] if value.split() else ""
        rule = normalize_rule(kind, value, ())
        if rule is not None:
            rules.append(rule)
    return rules


def looks_like_domainset(text: str) -> bool:
    sample = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith(COMMENT_PREFIXES)
    ][:200]
    if not sample:
        return False
    dotted = sum(1 for line in sample if line.startswith((".", "*.")))
    return dotted >= max(2, len(sample) * 0.6)


def parse_text(text: str, fmt: str) -> list[Rule]:
    if fmt == "yaml":
        return parse_yaml_payload(text)
    if fmt == "domainset":
        return parse_domainset(text)
    if fmt == "v2ray":
        return parse_v2ray(text)
    if fmt == "lines":
        if looks_like_domainset(text):
            return parse_domainset(text)
        return parse_lines(text)
    raise ValueError(f"unknown rule format: {fmt}")
