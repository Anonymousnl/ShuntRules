"""Configuration model for ShuntRules."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .model import Rule, normalize_rule

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

TOP_LEVEL_KEYS = {"version", "fetch", "output", "providers", "categories", "extras", "order", "drop"}
FETCH_KEYS = {"user_agent", "timeout", "retries", "workers", "max_age", "cache_dir"}
OUTPUT_KEYS = {"loon", "mihomo"}
HTTP_PROVIDER_KEYS = {"name", "type", "loon", "mihomo", "format", "loon_format", "mihomo_format"}
V2RAY_PROVIDER_KEYS = {"name", "type", "zip", "entry"}
CATEGORY_KEYS = {"name", "policy", "sources", "exclude", "rules"}
INLINE_SOURCE_KEYS = {"name", "loon", "mihomo", "format", "loon_format", "mihomo_format"}
AUTO_EXCLUDE_FILE = "auto-exclude.yaml"
AUTO_EXCLUDE_KEYS = {"version", "exclude"}
HTTP_FORMATS = {"lines", "yaml", "domainset"}


def _http_format(primary: object, fallback: object, *, where: str) -> str:
    value = primary if primary not in (None, "") else fallback
    if value in (None, ""):
        return "lines"
    if not isinstance(value, str) or value not in HTTP_FORMATS:
        raise ValueError(f"{where} has unknown format: {value!r}")
    return value


def _http_url(value: str, *, where: str, field: str) -> str:
    """Validate a configured HTTP(S) URL before it reaches urllib."""
    url = value.strip()
    parsed = urlparse(url)
    if (
        not url.startswith(("http://", "https://"))
        or not parsed.netloc
        or any(char.isspace() for char in url)
    ):
        raise ValueError(f"{where} {field} URL must be an http(s) URL: {value!r}")
    return url


def _strict_name(value: object, *, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid {label} name: {value!r}")
    name = value.strip()
    if not NAME_RE.fullmatch(name):
        raise ValueError(f"invalid {label} name: {name!r}")
    return name


def _provider_template(value: str, *, where: str, field: str) -> str:
    """Validate a provider URL template before any source name is expanded."""
    try:
        rendered = value.format(name="probe")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{where} {field} has invalid template: {error}") from error
    _http_url(rendered, where=where, field=field)
    return value


def _reject_unknown(mapping: dict, allowed: set[str], where: str) -> None:
    """Fail on keys the loader would otherwise ignore (``excludes`` vs ``exclude``).

    A silently ignored key is worse than a crash: a misspelled ``exclude`` drops
    that category's cross-region defence without changing any counter, so the
    audit still passes and only the client's routing quietly drifts.
    """
    unknown = sorted({str(key) for key in mapping} - allowed)
    if unknown:
        raise ValueError(
            f"{where}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(allowed))}"
        )


@dataclass(frozen=True)
class Provider:
    name: str
    kind: str = "http"
    loon: str | None = None
    mihomo: str | None = None
    loon_format: str = "lines"
    mihomo_format: str = "lines"
    zip_url: str | None = None
    entry: str | None = None

    def source(self, name: str) -> Source:
        if self.kind == "v2ray_zip":
            return Source(
                label=f"{self.name}:{name}",
                provider=self.name,
                name=name,
                kind="v2ray_zip",
                loon=self.zip_url or "",
                mihomo=self.zip_url or "",
                loon_format="v2ray",
                mihomo_format="v2ray",
                entry=self.entry or name,
            )
        where = f"provider {self.name!r} source {name!r}"
        return Source(
            label=f"{self.name}:{name}",
            provider=self.name,
            name=name,
            kind="http",
            loon=_http_url(self.loon.format(name=name), where=where, field="loon"),
            mihomo=_http_url(self.mihomo.format(name=name), where=where, field="mihomo"),
            loon_format=self.loon_format,
            mihomo_format=self.mihomo_format,
        )


@dataclass(frozen=True)
class Source:
    label: str
    provider: str
    name: str
    kind: str
    loon: str
    mihomo: str
    loon_format: str
    mihomo_format: str
    entry: str | None = None

    def url(self, platform: str) -> str:
        return self.loon if platform == "Loon" else self.mihomo

    def fmt(self, platform: str) -> str:
        return self.loon_format if platform == "Loon" else self.mihomo_format


@dataclass
class Category:
    name: str
    policy: str
    sources: list[Source] = field(default_factory=list)
    exclude: tuple[Rule, ...] = ()
    rules: tuple[Rule, ...] = ()


@dataclass
class Config:
    user_agent: str
    timeout: int
    retries: int
    workers: int
    max_age: int
    cache_dir: Path
    loon_dir: Path
    mihomo_dir: Path
    categories: list[Category]
    extras: list[Category]
    order: list[str] = field(default_factory=list)
    drop: tuple[Rule, ...] = ()


def _provider_from_dict(item: dict) -> Provider:
    name = _strict_name(item.get("name"), label="provider")
    raw_kind = item.get("type")
    if raw_kind is None or raw_kind == "":
        kind = "http"
    elif not isinstance(raw_kind, str):
        raise ValueError(f"provider {name!r} has unknown type: {raw_kind!r}")
    else:
        kind = raw_kind
    if kind not in {"http", "v2ray_zip"}:
        raise ValueError(f"provider {name!r} has unknown type: {kind!r}")
    allowed = V2RAY_PROVIDER_KEYS if kind == "v2ray_zip" else HTTP_PROVIDER_KEYS
    _reject_unknown(item, allowed, f"provider {name!r}")
    if kind == "v2ray_zip":
        raw_zip = item.get("zip")
        if not isinstance(raw_zip, str) or not raw_zip.strip():
            raise ValueError(f"provider {name!r} needs zip")
        zip_url = _http_url(raw_zip, where=f"provider {name!r}", field="zip")
        raw_entry = item.get("entry")
        if raw_entry is None or raw_entry == "":
            entry = "geolocation-cn"
        elif not isinstance(raw_entry, str) or not raw_entry.strip():
            raise ValueError(f"provider {name!r} entry must be a non-empty string")
        else:
            entry = raw_entry.strip()
            if "/" in entry or "\\" in entry or entry in {".", ".."}:
                raise ValueError(f"provider {name!r} entry is invalid: {entry!r}")
        return Provider(
            name=name,
            kind=kind,
            zip_url=zip_url,
            entry=entry,
        )
    raw_loon = item.get("loon")
    raw_mihomo = item.get("mihomo")
    if (
        not isinstance(raw_loon, str)
        or not raw_loon.strip()
        or not isinstance(raw_mihomo, str)
        or not raw_mihomo.strip()
    ):
        raise ValueError(f"provider {name!r} needs loon and mihomo URLs")
    return Provider(
        name=name,
        loon=_provider_template(raw_loon, where=f"provider {name!r}", field="loon"),
        mihomo=_provider_template(raw_mihomo, where=f"provider {name!r}", field="mihomo"),
        loon_format=_http_format(
            item.get("loon_format"), item.get("format"), where=f"provider {name!r}"
        ),
        mihomo_format=_http_format(
            item.get("mihomo_format"), item.get("format"), where=f"provider {name!r}"
        ),
    )


def _source_from_entry(entry, providers: dict[str, Provider]) -> Source:
    if isinstance(entry, dict) and "name" in entry and "loon" in entry:
        name = _strict_name(entry["name"], label="inline source")
        where = f"inline source {name!r}"
        _reject_unknown(entry, INLINE_SOURCE_KEYS, where)
        raw_loon = entry["loon"]
        if not isinstance(raw_loon, str) or not raw_loon.strip():
            raise ValueError(f"{where} needs a non-empty loon URL")
        loon = _http_url(raw_loon, where=where, field="loon")
        raw_mihomo = entry.get("mihomo")
        if raw_mihomo is None or raw_mihomo == "":
            mihomo = loon
        elif not isinstance(raw_mihomo, str) or not raw_mihomo.strip():
            raise ValueError(f"{where} mihomo URL must be a non-empty string")
        else:
            mihomo = _http_url(raw_mihomo, where=where, field="mihomo")
        return Source(
            label=name,
            provider="inline",
            name=name,
            kind="http",
            loon=loon,
            mihomo=mihomo,
            loon_format=_http_format(
                entry.get("loon_format"), entry.get("format"), where=where
            ),
            mihomo_format=_http_format(
                entry.get("mihomo_format"), entry.get("format"), where=where
            ),
        )
    if isinstance(entry, str):
        provider_name, _, source_name = entry.partition(":")
    elif isinstance(entry, dict) and len(entry) == 1:
        provider_name, source_name = next(iter(entry.items()))
        if not isinstance(provider_name, str) or not isinstance(source_name, str):
            raise ValueError(f"invalid source entry: {entry!r}")
    else:
        raise ValueError(f"invalid source entry: {entry!r}")
    provider_name, source_name = provider_name.strip(), source_name.strip()
    if provider_name not in providers:
        raise ValueError(f"unknown provider: {provider_name!r}")
    if not source_name:
        raise ValueError(f"empty source name for provider {provider_name!r}")
    if not NAME_RE.fullmatch(source_name):
        raise ValueError(
            f"invalid source name for provider {provider_name!r}: {source_name!r}"
        )
    return providers[provider_name].source(source_name)


def _exclude_rule(entry: object) -> Rule:
    if not isinstance(entry, str) or not entry.strip():
        raise ValueError(f"invalid exclude rule: {entry!r}")
    kind, separator, rest = entry.partition(",")
    if not separator:
        raise ValueError(f"invalid exclude rule: {entry!r}")
    parts = [part.strip() for part in rest.split(",")]
    rule = normalize_rule(kind, parts[0], tuple(parts[1:]))
    if rule is None:
        raise ValueError(f"invalid exclude rule: {entry!r}")
    if rule.kind in {"DOMAIN-REGEX", "URL-REGEX"}:
        try:
            re.compile(rule.value)
        except re.error as error:
            raise ValueError(
                f"invalid exclude rule: {entry!r}: {error}"
            ) from error
    return rule


def _rules_from(container: dict, key: str, where: str) -> tuple[Rule, ...]:
    """Parse the rule list stored under ``key`` (``exclude`` / ``rules`` / ``drop``)."""
    entries = container.get(key)
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise ValueError(f"{where} {key!r} must be a list")
    return tuple(_exclude_rule(entry) for entry in entries)


def load_auto_excludes(path: Path) -> dict[str, tuple[Rule, ...]]:
    """Load the optional machine-maintained exact-rule exclusion overlay."""
    path = Path(path)
    if not path.is_file():
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ValueError(f"{path}: cannot read auto-exclude overlay: {error}") from error
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: top-level must be a mapping")
    _reject_unknown(raw, AUTO_EXCLUDE_KEYS, str(path))
    version = raw.get("version")
    if type(version) is not int or version != 1:
        raise ValueError(f"{path}: version must be 1")
    entries = raw.get("exclude")
    if entries is None:
        entries = {}
    if not isinstance(entries, dict):
        raise ValueError(f"{path}: exclude must be a mapping")
    result: dict[str, tuple[Rule, ...]] = {}
    for raw_name, raw_rules in entries.items():
        if not isinstance(raw_name, str):
            raise ValueError(f"{path}: exclude has an invalid category name: {raw_name!r}")
        name = raw_name.strip()
        if not name:
            raise ValueError(f"{path}: exclude has an empty category name")
        if name in result:
            raise ValueError(f"{path}: duplicate category in exclude: {name!r}")
        if not isinstance(raw_rules, list):
            raise ValueError(f"{path}: exclude[{name!r}] must be a list")
        result[name] = tuple(_exclude_rule(entry) for entry in raw_rules)
    return result


def _parse_category(
    item: dict,
    providers: dict[str, Provider],
    names: set[str],
    *,
    label: str,
    default_policy: str,
    duplicate_label: str | None = None,
) -> Category:
    name = _strict_name(item.get("name"), label=label)
    if name in names:
        raise ValueError(f"duplicate {duplicate_label or label}: {name!r}")
    names.add(name)
    where = f"{label} {name!r}"
    _reject_unknown(item, CATEGORY_KEYS, where)
    raw_sources = item.get("sources")
    if raw_sources is None:
        raw_sources = []
    if not isinstance(raw_sources, list):
        raise ValueError(f"{where} 'sources' must be a list")
    sources = [_source_from_entry(entry, providers) for entry in raw_sources]
    rules = _rules_from(item, "rules", where)
    if not sources and not rules:
        raise ValueError(f"{where} has no sources or rules")
    raw_policy = item.get("policy")
    if raw_policy is None:
        policy = default_policy
    elif not isinstance(raw_policy, str):
        raise ValueError(f"{where} has invalid policy: {raw_policy!r}")
    else:
        policy = raw_policy.strip().upper()
    # A comma or newline in the policy name would corrupt every rendered rule.
    if not policy or any(char in policy for char in ",\n\r"):
        raise ValueError(f"{where} has invalid policy: {policy!r}")
    return Category(
        name=name,
        policy=policy,
        sources=sources,
        exclude=_rules_from(item, "exclude", where),
        rules=rules,
    )


def _check_name_casefold(categories: list[Category], path: Path) -> None:
    """Reject names that only differ by case.

    Output files are named after categories, so ``AI`` and ``ai`` collapse into
    one file on case-insensitive filesystems while the manifest still lists both
    categories with different counts.
    """
    seen: dict[str, str] = {}
    for category in categories:
        folded = category.name.casefold()
        previous = seen.get(folded)
        if previous is not None and previous != category.name:
            raise ValueError(
                f"{path}: category names differ only by case: "
                f"{previous!r} and {category.name!r}"
            )
        seen[folded] = category.name


def _check_source_labels(categories: list[Category]) -> None:
    """Reject labels that would make per-source aggregation ambiguous.

    ``build._load_rules`` aggregates rules by ``Source.label``. Two different
    URLs sharing one label in a category would overwrite each other, and the
    flattening pass would then duplicate the survivor while silently dropping
    the other source. Reusing the same provider source in several categories is
    fine: the identity below is identical, so the counts stay the same.
    """
    seen: dict[str, tuple] = {}
    for category in categories:
        labels = [source.label for source in category.sources]
        repeated = sorted({label for label in labels if labels.count(label) > 1})
        if repeated:
            raise ValueError(
                f"category {category.name!r} repeats source(s): {', '.join(repeated)}"
            )
        for source in category.sources:
            identity = (
                source.kind,
                source.loon,
                source.mihomo,
                source.loon_format,
                source.mihomo_format,
                source.entry,
            )
            previous = seen.setdefault(source.label, identity)
            if previous != identity:
                raise ValueError(
                    f"source label {source.label!r} refers to different sources"
                )


def _mapping_list(container: dict, key: str, path: Path) -> list[dict]:
    value = container.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{path}: {key} must be a list of mappings")
    return value


def _int_option(
    mapping: dict,
    key: str,
    default: int,
    *,
    minimum: int,
    path: Path,
    section: str,
) -> int:
    value = mapping.get(key)
    if value is None:
        return default
    if type(value) is not int or value < minimum:
        raise ValueError(
            f"{path}: {section}.{key} must be an integer >= {minimum}"
        )
    return value


def _text_option(
    mapping: dict,
    key: str,
    default: str,
    *,
    path: Path,
    section: str,
) -> str:
    value = mapping.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path}: {section}.{key} must be a non-empty string")
    return value.strip()


def load_config(path: Path, *, use_auto_exclude: bool = True) -> Config:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ValueError(f"{path}: cannot read config: {error}") from error
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: top-level must be a mapping")
    _reject_unknown(raw, TOP_LEVEL_KEYS, str(path))
    version = raw.get("version")
    if type(version) is not int or version != 2:
        raise ValueError(f"{path}: version must be 2")

    providers: dict[str, Provider] = {}
    for item in _mapping_list(raw, "providers", path):
        provider = _provider_from_dict(item)
        if provider.name in providers:
            raise ValueError(f"duplicate provider: {provider.name!r}")
        providers[provider.name] = provider

    names: set[str] = set()
    categories: list[Category] = [
        _parse_category(
            item,
            providers,
            names,
            label="category",
            default_policy="PROXY",
        )
        for item in _mapping_list(raw, "categories", path)
    ]
    extras: list[Category] = [
        _parse_category(
            item,
            providers,
            names,
            label="extra",
            duplicate_label="category/extra",
            default_policy="DIRECT",
        )
        for item in _mapping_list(raw, "extras", path)
    ]
    _check_name_casefold(categories + extras, path)
    _check_source_labels(categories + extras)

    overlay_path = path.parent / AUTO_EXCLUDE_FILE
    overlay = load_auto_excludes(overlay_path) if use_auto_exclude else {}
    known = {category.name for category in categories + extras}
    unknown_overlay = sorted(set(overlay) - known)
    if unknown_overlay:
        raise ValueError(
            f"{overlay_path}: unknown category for auto-exclude: {', '.join(unknown_overlay)}"
        )
    for category in categories + extras:
        extra = overlay.get(category.name)
        if extra:
            category.exclude = category.exclude + extra

    fetch = raw.get("fetch")
    if fetch is None:
        fetch = {}
    output = raw.get("output")
    if output is None:
        output = {}
    if not isinstance(fetch, dict):
        raise ValueError(f"{path}: fetch must be a mapping")
    if not isinstance(output, dict):
        raise ValueError(f"{path}: output must be a mapping")
    _reject_unknown(fetch, FETCH_KEYS, f"{path}: fetch")
    _reject_unknown(output, OUTPUT_KEYS, f"{path}: output")
    order_raw = raw.get("order")
    if order_raw is None:
        order_raw = []
    if not isinstance(order_raw, list):
        raise ValueError(f"{path}: order must be a list")
    if not all(isinstance(name, str) for name in order_raw):
        raise ValueError(f"{path}: order entries must be strings")
    order = [name.strip() for name in order_raw]
    all_names = [category.name for category in categories + extras]
    if order:
        if len(order) != len(set(order)):
            raise ValueError(f"{path}: duplicate name in order")
        missing = [name for name in all_names if name not in order]
        unknown = [name for name in order if name not in all_names]
        if missing or unknown:
            raise ValueError(f"{path}: order mismatch, missing={missing}, unknown={unknown}")
    else:
        order = all_names
    # Shipped configs live in <repo>/Sources/Config/ and resolve paths from
    # the repo root. A standalone config resolves relative to its own
    # directory instead of landing in the grandparent directory.
    if path.parent.name == "Config" and path.parent.parent.name == "Sources":
        root = path.parent.parent.parent
    else:
        root = path.parent
    user_agent = _text_option(
        fetch, "user_agent", "ShuntRules/1.0", path=path, section="fetch"
    )
    timeout = _int_option(fetch, "timeout", 30, minimum=1, path=path, section="fetch")
    retries = _int_option(fetch, "retries", 3, minimum=1, path=path, section="fetch")
    workers = _int_option(fetch, "workers", 12, minimum=1, path=path, section="fetch")
    max_age = _int_option(fetch, "max_age", 0, minimum=0, path=path, section="fetch")
    cache_dir = _text_option(
        fetch, "cache_dir", ".cache/http", path=path, section="fetch"
    )
    loon_rel = _text_option(
        output, "loon", "Dist/Loon", path=path, section="output"
    )
    mihomo_rel = _text_option(
        output, "mihomo", "Dist/Mihomo", path=path, section="output"
    )
    return Config(
        user_agent=user_agent,
        timeout=timeout,
        retries=retries,
        workers=workers,
        max_age=max_age,
        cache_dir=root / cache_dir,
        loon_dir=root / loon_rel,
        mihomo_dir=root / mihomo_rel,
        categories=categories,
        extras=extras,
        order=order,
        drop=_rules_from(raw, "drop", "top-level"),
    )
