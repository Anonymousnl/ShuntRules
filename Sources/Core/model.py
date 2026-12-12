"""Rule model and platform rendering for ShuntRules."""
from __future__ import annotations

from dataclasses import dataclass

DOMAIN_KINDS = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
}
IP_KINDS = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "SRC-IP-CIDR"}
OTHER_KINDS = {"DEST-PORT", "PROCESS-NAME", "USER-AGENT", "URL-REGEX"}

KIND_ALIASES = {
    "HOST": "DOMAIN",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
    "IP6-CIDR": "IP-CIDR6",
}

LOON_SUPPORTED = DOMAIN_KINDS - {"DOMAIN-REGEX"} | IP_KINDS | OTHER_KINDS
MIHOMO_SUPPORTED = DOMAIN_KINDS | IP_KINDS | {"DEST-PORT", "PROCESS-NAME", "SRC-IP-CIDR"}

# Domain rules first so a domain hit never triggers DNS resolution for an IP rule.
KIND_RANK = {
    "DOMAIN": 0,
    "DOMAIN-SUFFIX": 1,
    "DOMAIN-WILDCARD": 2,
    "DOMAIN-KEYWORD": 3,
    "DOMAIN-REGEX": 4,
    "IP-CIDR": 5,
    "IP-CIDR6": 5,
    "IP-ASN": 6,
    "SRC-IP-CIDR": 7,
    "GEOIP": 8,
    "DEST-PORT": 9,
    "PROCESS-NAME": 10,
    "USER-AGENT": 11,
    "URL-REGEX": 12,
}


@dataclass(frozen=True)
class Rule:
    kind: str
    value: str
    options: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, tuple[str, ...]]:
        return (self.kind, self.value.lower(), self.options)

    def render(self, platform: str) -> str:
        suffix = "".join("," + option for option in self.options)
        if platform == "Mihomo":
            return f"{self.kind},{self.value}{suffix}"
        return f"{self.kind},{self.value}{suffix}"

    def supported_by(self, platform: str) -> bool:
        if platform == "Loon":
            return self.kind in LOON_SUPPORTED
        if platform == "Mihomo":
            return self.kind in MIHOMO_SUPPORTED
        raise ValueError(f"unknown platform: {platform}")


def normalize_rule(kind: str, value: str, options: tuple[str, ...]) -> Rule | None:
    kind = kind.strip().upper()
    kind = KIND_ALIASES.get(kind, kind)
    value = value.strip().strip('"').strip("'").strip()
    if not kind or not value:
        return None
    if kind in {"MATCH", "FINAL", "RULE-SET", "GEOSITE", "SUB-RULE", "AND", "OR", "NOT"}:
        return None
    if kind not in LOON_SUPPORTED | MIHOMO_SUPPORTED:
        return None

    if kind in DOMAIN_KINDS:
        value = value.lower().strip(".")
        if kind == "DOMAIN-SUFFIX":
            value = value.removeprefix("*.")
        if kind == "DOMAIN-KEYWORD":
            value = value.strip(".")
        if not value:
            return None
    elif kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        value = value.lower()
    elif kind == "IP-ASN":
        value = value.upper().removeprefix("AS")
        if not value.isdigit():
            return None
    elif kind in {"DEST-PORT", "PROCESS-NAME", "USER-AGENT", "URL-REGEX"}:
        pass

    clean_options: list[str] = []
    for option in options:
        option = option.strip()
        if not option:
            continue
        if option.upper() in {"REJECT", "DIRECT", "PROXY", "MATCH"}:
            continue
        if option.lower() not in {item.lower() for item in clean_options}:
            clean_options.append(option)

    return Rule(kind, value, tuple(clean_options))


def sort_rules(rules: list[Rule]) -> list[Rule]:
    return sorted(rules, key=lambda rule: KIND_RANK.get(rule.kind, 99))
