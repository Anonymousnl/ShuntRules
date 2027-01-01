"""Rule model and platform rendering for ShuntRules."""
from __future__ import annotations

import ipaddress
import re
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
    "DST-PORT": "DEST-PORT",
}

LOON_SUPPORTED = DOMAIN_KINDS - {"DOMAIN-REGEX"} | IP_KINDS | OTHER_KINDS
MIHOMO_SUPPORTED = DOMAIN_KINDS | IP_KINDS | {"DEST-PORT", "PROCESS-NAME"}

# Some upstream lists append a policy name to a rule line, either as a trailing
# field (``DOMAIN,a.com,REJECT``) or as a stray option. It is not part of the
# rule, so both the parser and the normalizer drop it.
POLICY_TOKENS = {"REJECT", "DIRECT", "PROXY", "MATCH"}

# Values of these kinds are matched case-sensitively by the clients, so rule
# identity must not fold case either: two regexes that differ only in case are
# different rules, and deduplication would silently drop one of them.
CASE_SENSITIVE_KINDS = {"DOMAIN-REGEX", "URL-REGEX", "USER-AGENT", "PROCESS-NAME"}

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

# Internal rule kinds follow Loon's spelling; Mihomo renamed a few of them.
PLATFORM_KINDS = {"Mihomo": {"DEST-PORT": "DST-PORT"}}


@dataclass(frozen=True)
class Rule:
    kind: str
    value: str
    options: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, tuple[str, ...]]:
        value = self.value if self.kind in CASE_SENSITIVE_KINDS else self.value.casefold()
        options = tuple(option.casefold() for option in self.options)
        return (self.kind, value, options)

    def render(self, platform: str = "Loon") -> str:
        kind = PLATFORM_KINDS.get(platform, {}).get(self.kind, self.kind)
        suffix = "".join("," + option for option in self.options)
        return f"{kind},{self.value}{suffix}"

    def supported_by(self, platform: str) -> bool:
        if platform == "Loon":
            return self.kind in LOON_SUPPORTED
        if platform == "Mihomo":
            return self.kind in MIHOMO_SUPPORTED
        raise ValueError(f"unknown platform: {platform}")


def _to_idna(value: str) -> str | None:
    """Encode a literal domain into the wire form clients actually match.

    ``*`` labels are kept: a wildcard rule is a domain pattern, not a hostname.
    """
    try:
        return ".".join(
            label if label == "*" else label.encode("idna").decode("ascii")
            for label in value.split(".")
        )
    except UnicodeError:
        return None


def normalize_rule(kind: str, value: str, options: tuple[str, ...]) -> Rule | None:
    kind = kind.strip().upper()
    kind = KIND_ALIASES.get(kind, kind)
    value = value.strip().strip('"').strip("'").strip()
    if not value:
        return None
    # Anything outside the supported kinds (MATCH, RULE-SET, logical rules ...)
    # is dropped here.
    if kind not in LOON_SUPPORTED | MIHOMO_SUPPORTED:
        return None
    # Both output formats are comma separated (kind,value[,option]), so a comma
    # inside the value would be read as another field and break the whole line.
    # Regexes are the usual source; they cannot survive this format either way.
    if "," in value:
        return None

    if kind in DOMAIN_KINDS:
        # A regex is not a hostname: lower()-ing it or stripping dots would cut
        # ".+\\." down to "+\\." and the client would reject the whole rule.
        if kind != "DOMAIN-REGEX":
            value = value.lower().strip(".")
            if kind == "DOMAIN-SUFFIX":
                value = value.removeprefix("*.")
            if kind == "DOMAIN-KEYWORD":
                value = value.strip(".")
            if not value:
                return None
            # Clients match the wire form, which is punycode: an IDN rule kept in
            # Unicode can never hit a request for the same name.  A keyword is a
            # substring rather than a hostname, so it stays verbatim.
            if kind != "DOMAIN-KEYWORD" and any(ord(char) > 127 for char in value):
                encoded = _to_idna(value)
                if encoded is None:
                    return None
                value = encoded
            # DOMAIN / DOMAIN-SUFFIX are literal matches on both clients; a
            # stray ``*`` / ``?`` only comes from a mis-typed upstream line and
            # would never match, so drop it instead of shipping a dead rule.
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"} and any(char in value for char in "*?"):
                return None
    elif kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        value = value.lower()
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if kind == "IP-CIDR" and network.version != 4:
            return None
        if kind == "IP-CIDR6" and network.version != 6:
            return None
        value = str(network)
    elif kind == "IP-ASN":
        value = value.upper().removeprefix("AS")
        if not re.fullmatch(r"[0-9]+", value):
            return None
    elif kind == "GEOIP":
        # Country codes are case-insensitive in clients but conventionally
        # uppercase; normalize so GEOIP,cn and GEOIP,CN are one rule.
        value = value.upper()

    clean_options: list[str] = []
    seen_options: set[str] = set()
    for option in options:
        option = option.strip()
        if not option:
            continue
        if option.upper() in POLICY_TOKENS:
            continue
        lowered = option.lower()
        if lowered not in seen_options:
            seen_options.add(lowered)
            clean_options.append(option)

    return Rule(kind, value, tuple(clean_options))


def sort_rules(rules: list[Rule]) -> list[Rule]:
    return sorted(rules, key=lambda rule: KIND_RANK.get(rule.kind, 99))


def domain_covers(kind: str, target: str, value: str) -> bool:
    """True when a ``DOMAIN-SUFFIX`` or ``DOMAIN-KEYWORD`` rule covers ``value``.

    Both arguments must already be case-folded. Every place that asks "does
    this broader domain rule own that domain" (excludes, pruning, audits)
    should go through here so the semantics cannot drift apart.
    """
    if kind == "DOMAIN-SUFFIX":
        return value == target or value.endswith("." + target)
    if kind == "DOMAIN-KEYWORD":
        return target in value
    return False


def _domain_parents(value: str) -> list[str]:
    """Return every proper suffix of a domain value, longest first."""
    parents: list[str] = []
    index = value.find(".")
    while index != -1:
        parent = value[index + 1:]
        if parent:
            parents.append(parent)
        index = value.find(".", index + 1)
    return parents


def wildcard_covers(pattern: str, value: str) -> bool:
    """True when a ``DOMAIN-WILDCARD`` pattern matches a literal domain.

    Loon and Mihomo both define ``*`` as zero or more characters (dots
    included) and ``?`` as exactly one character. Both arguments are expected
    to be case-folded already by ``normalize_rule``.
    """
    regex = "".join(
        ".*" if char == "*" else "." if char == "?" else re.escape(char)
        for char in pattern
    )
    return re.fullmatch(regex, value, re.IGNORECASE) is not None


def _wildcard_covers_suffix(pattern: str, value: str) -> bool:
    """Whether a wildcard matches both a suffix itself and every subdomain.

    ``a?.com`` matches ``ab.com`` but not ``www.ab.com``, so a plain
    ``wildcard_covers`` check must not prune ``DOMAIN-SUFFIX,ab.com``. The
    pattern can cover arbitrary prefixes only when the part before its first
    ``*`` consists solely of ``?`` wildcards; then any subdomain prefix is
    absorbed by ``*`` once the suffix matches.
    """
    prefix, star, _ = pattern.partition("*")
    return (
        bool(star)
        and set(prefix) <= {"?"}
        and wildcard_covers(pattern, value)
    )


def prune_covered(rules: list[Rule]) -> list[Rule]:
    """Drop rules that are fully covered by a broader rule in the same set.

    Generated files are consumed under a single policy, so removing a rule that
    only repeats an outcome already reachable through a broader rule cannot
    change the decision: exact hosts and child suffixes fall back to their
    parent suffix, a literal matched by a ``DOMAIN-WILDCARD`` falls back to the
    wildcard, domain rules containing a ``DOMAIN-KEYWORD`` fall back to the
    keyword, and CIDRs fall back to an enclosing network. Rules with different
    options are never merged, because an option such as ``no-resolve`` changes
    how a client treats the rule even when the policy is the same. The one
    exception is a plain IP rule next to the same network marked ``no-resolve``:
    an IP request matches both, and a domain request is matched by the plain
    rule (which resolves) where the ``no-resolve`` rule is skipped, so that copy
    never decides anything. Categories stay self-contained because the
    comparison never crosses a file boundary.
    """
    suffixes: dict[tuple[str, ...], set[str]] = {}
    keyword_sets: dict[tuple[str, ...], set[str]] = {}
    wildcards: dict[tuple[str, ...], set[str]] = {}
    # Networks and ASNs, keyed by (kind, options); ASN values never nest, so
    # only the exact twin check applies to them. Option names are validated
    # case-insensitively elsewhere (Rule.key and audit), so group them the same
    # way here; otherwise ``NO-RESOLVE`` and ``no-resolve`` would form separate
    # groups and miss valid coverage pruning.
    networks: dict[tuple[str, tuple[str, ...]], set[str]] = {}

    def option_key(rule: Rule) -> tuple[str, ...]:
        return tuple(option.casefold() for option in rule.options)

    for rule in rules:
        if rule.kind == "DOMAIN-SUFFIX":
            # A suffix carrying ``*`` / ``?`` is not a literal and can never
            # cover a wildcard rule; normalize_rule drops these, but never let
            # one slip into the set if a caller builds Rule objects directly.
            if not any(char in rule.value for char in "*?"):
                suffixes.setdefault(option_key(rule), set()).add(rule.value)
        elif rule.kind == "DOMAIN-KEYWORD":
            keyword_sets.setdefault(option_key(rule), set()).add(rule.value)
        elif rule.kind == "DOMAIN-WILDCARD":
            wildcards.setdefault(option_key(rule), set()).add(rule.value)
        elif rule.kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-ASN"}:
            networks.setdefault((rule.kind, option_key(rule)), set()).add(rule.value)
    # With ``a`` and ``ab`` present, ``ab`` is redundant; try short keys first.
    keywords = {
        options: tuple(sorted(values, key=len)) for options, values in keyword_sets.items()
    }

    kept: list[Rule] = []
    for rule in rules:
        options = option_key(rule)
        if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}:
            values = suffixes.get(options, ())
            if rule.kind == "DOMAIN-WILDCARD":
                # ``*.a.b`` is covered when ``a.b`` (or any parent) is a suffix.
                core = rule.value.rsplit("*.", 1)[-1] if "*." in rule.value else ""
                if core and (core in values or any(p in values for p in _domain_parents(core))):
                    continue
                runs = [run for run in re.split(r"[*?]", rule.value) if run]
                if any(
                    keyword and keyword in run
                    for keyword in keywords.get(options, ())
                    for run in runs
                ):
                    continue
                kept.append(rule)
                continue
            if rule.kind == "DOMAIN":
                if any(
                    wildcard_covers(pattern, rule.value)
                    for pattern in wildcards.get(options, ())
                ):
                    continue
            elif rule.kind == "DOMAIN-SUFFIX":
                if any(
                    _wildcard_covers_suffix(pattern, rule.value)
                    for pattern in wildcards.get(options, ())
                ):
                    continue
            if rule.kind == "DOMAIN" and rule.value in values:
                continue
            if any(parent in values for parent in _domain_parents(rule.value)):
                continue
            if any(keyword in rule.value for keyword in keywords.get(options, ())):
                continue
        elif rule.kind == "DOMAIN-KEYWORD":
            values = keywords.get(options, ())
            if any(value != rule.value and value in rule.value for value in values):
                continue
        elif rule.kind == "IP-ASN":
            if rule.options and rule.value in networks.get((rule.kind, ()), set()):
                continue
        elif rule.kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
            values = networks.get((rule.kind, options))
            if rule.options:
                # A plain IP rule covers the same network marked no-resolve,
                # and a larger plain network covers a smaller no-resolve one.
                plain = networks.get((rule.kind, ()), set())
                if rule.value in plain:
                    continue
                values = (values or set()) | plain
            if values and len(values) > 1:
                try:
                    network = ipaddress.ip_network(rule.value, strict=False)
                except ValueError:
                    kept.append(rule)
                    continue
                parents = []
                current = network
                while current.prefixlen > 0:
                    current = current.supernet()
                    parents.append(str(current))
                if any(parent in values for parent in parents):
                    continue
        kept.append(rule)
    return kept
