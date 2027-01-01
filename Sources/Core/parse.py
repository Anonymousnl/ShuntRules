"""Parsers for every upstream rule format used by ShuntRules."""
from __future__ import annotations

import re

import yaml

from .model import POLICY_TOKENS, Rule, normalize_rule

COMMENT_PREFIXES = ("#", "//", ";")
POLICY_SUFFIX = re.compile(
    r",\s*(?:" + "|".join(sorted(POLICY_TOKENS)) + r")\s*$", re.IGNORECASE
)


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
    rest = rest.strip()
    rest = re.split(r"\s+(?://|#)", rest, maxsplit=1)[0].strip()
    rest = POLICY_SUFFIX.sub("", rest).strip()
    if not rest:
        return None
    if kind in {"URL-REGEX", "USER-AGENT", "DOMAIN-REGEX"}:
        value = rest.strip().strip('"').strip("'").strip()
        return kind, value, ()
    parts = [part.strip() for part in rest.split(",")]
    if not parts or not parts[0]:
        return None
    return kind, parts[0].strip('"').strip("'"), tuple(part for part in parts[1:] if part)


def _rules_from_lines(lines) -> list[Rule]:
    """Normalize every parseable line; skip comments and unsupported kinds."""
    rules: list[Rule] = []
    for raw in lines:
        parsed = _split_rule(raw)
        if parsed is not None:
            rule = normalize_rule(*parsed)
            if rule is not None:
                rules.append(rule)
    return rules


def parse_lines(text: str) -> list[Rule]:
    return _rules_from_lines(text.removeprefix("\ufeff").splitlines())


def parse_yaml_payload(text: str) -> list[Rule]:
    text = text.removeprefix("\ufeff")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return parse_lines(text)
    payload = data.get("payload") if isinstance(data, dict) else data
    if not isinstance(payload, list):
        return parse_lines(text)
    return _rules_from_lines(item for item in payload if isinstance(item, str))


DOMAINSET_PREFIXES = {
    "domain:": "DOMAIN",
    "full:": "DOMAIN",
    "suffix:": "DOMAIN-SUFFIX",
    "keyword:": "DOMAIN-KEYWORD",
    "regexp:": "DOMAIN-REGEX",
}


def _strip_inline_comment(text: str) -> str:
    # A domainset value is always a domain pattern, never a URL, so an
    # attached ``#`` comment can be truncated safely as well.
    return re.split(r"\s+(?://|#)|#", text, maxsplit=1)[0].strip()


def parse_domainset(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.removeprefix("\ufeff").splitlines():
        line = _strip_inline_comment(raw.strip())
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        prefix = next((item for item in DOMAINSET_PREFIXES if line.startswith(item)), None)
        if prefix:
            kind, value = DOMAINSET_PREFIXES[prefix], line[len(prefix):]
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


def parse_v2ray(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.removeprefix("\ufeff").splitlines():
        line = raw.strip()
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        if line.startswith("include:"):
            continue
        matched = next((prefix for prefix in DOMAINSET_PREFIXES if line.startswith(prefix)), None)
        if matched is None:
            # v2fly allows a bare domain as shorthand for "domain:".
            kind = "DOMAIN"
            value = line
        else:
            kind = DOMAINSET_PREFIXES[matched]
            value = line[len(matched):].strip()
        # v2fly tags follow the value, e.g. "domain:google.com @cn"
        value = _strip_inline_comment(value)
        value = value.split()[0] if value.split() else ""
        rule = normalize_rule(kind, value, ())
        if rule is not None:
            rules.append(rule)
    return rules


def looks_like_domainset(text: str) -> bool:
    text = text.removeprefix("\ufeff")
    sample = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith(COMMENT_PREFIXES)
    ][:200]
    if not sample:
        return False
    markers = (".", "*.", *DOMAINSET_PREFIXES)

    def domain_like(line: str) -> bool:
        if line.startswith(markers):
            return True
        candidate = _strip_inline_comment(line)
        return (
            "." in candidate
            and any(char.isalpha() for char in candidate)
            and not any(char.isspace() or char == "," for char in candidate)
            and all(char.isalnum() or char in ".-*?_" for char in candidate)
        )

    dotted = sum(1 for line in sample if domain_like(line))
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
