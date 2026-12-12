"""Configuration model for ShuntRules."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .model import Rule, normalize_rule

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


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

    def source(self, name: str) -> "Source":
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
                entry=name,
            )
        return Source(
            label=f"{self.name}:{name}",
            provider=self.name,
            name=name,
            kind="http",
            loon=str(self.loon).format(name=name),
            mihomo=str(self.mihomo).format(name=name),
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
    version: int
    user_agent: str
    timeout: int
    retries: int
    workers: int
    max_age: int
    cache_dir: Path
    loon_dir: Path
    mihomo_dir: Path
    providers: dict[str, Provider]
    categories: list[Category]
    extras: list[Category]
    order: list[str] = field(default_factory=list)
    drop: tuple[Rule, ...] = ()


def _provider_from_dict(item: dict) -> Provider:
    name = str(item.get("name") or "").strip()
    if not NAME_RE.fullmatch(name):
        raise ValueError(f"invalid provider name: {name!r}")
    kind = str(item.get("type") or "http")
    if kind == "v2ray_zip":
        return Provider(
            name=name,
            kind=kind,
            zip_url=str(item["zip"]),
            entry=str(item.get("entry") or "geolocation-cn"),
        )
    if not item.get("loon") or not item.get("mihomo"):
        raise ValueError(f"provider {name!r} needs loon and mihomo URLs")
    return Provider(
        name=name,
        loon=str(item["loon"]),
        mihomo=str(item["mihomo"]),
        loon_format=str(item.get("loon_format") or item.get("format") or "lines"),
        mihomo_format=str(item.get("mihomo_format") or item.get("format") or "lines"),
    )


def _source_from_entry(entry, providers: dict[str, Provider]) -> Source:
    if isinstance(entry, dict) and "name" in entry and "loon" in entry:
        name = str(entry["name"]).strip()
        return Source(
            label=name,
            provider="inline",
            name=name,
            kind="http",
            loon=str(entry["loon"]),
            mihomo=str(entry.get("mihomo") or entry["loon"]),
            loon_format=str(entry.get("loon_format") or entry.get("format") or "lines"),
            mihomo_format=str(entry.get("mihomo_format") or entry.get("format") or "lines"),
        )
    if isinstance(entry, str):
        provider_name, _, source_name = entry.partition(":")
    elif isinstance(entry, dict) and len(entry) == 1:
        provider_name, source_name = next(iter(entry.items()))
        provider_name, source_name = str(provider_name), str(source_name)
    else:
        raise ValueError(f"invalid source entry: {entry!r}")
    provider_name, source_name = provider_name.strip(), source_name.strip()
    if provider_name not in providers:
        raise ValueError(f"unknown provider: {provider_name!r}")
    if not source_name:
        raise ValueError(f"empty source name for provider {provider_name!r}")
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
    return rule


def _excludes_from_item(item: dict) -> tuple[Rule, ...]:
    entries = item.get("exclude") or []
    if not isinstance(entries, list):
        raise ValueError("exclude must be a list")
    return tuple(_exclude_rule(entry) for entry in entries)


def _rules_from_item(item: dict, field: str) -> tuple[Rule, ...]:
    entries = item.get(field) or []
    if not isinstance(entries, list):
        raise ValueError(f"{field} must be a list")
    return tuple(_exclude_rule(entry) for entry in entries)


def _drop_from_raw(raw: dict) -> tuple[Rule, ...]:
    entries = raw.get("drop") or []
    if not isinstance(entries, list):
        raise ValueError("drop must be a list")
    return tuple(_exclude_rule(entry) for entry in entries)


def load_config(path: Path) -> Config:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: top-level must be a mapping")
    if int(raw.get("version") or 0) != 2:
        raise ValueError(f"{path}: version must be 2")

    providers: dict[str, Provider] = {}
    for item in raw.get("providers") or []:
        provider = _provider_from_dict(item)
        if provider.name in providers:
            raise ValueError(f"duplicate provider: {provider.name!r}")
        providers[provider.name] = provider

    categories: list[Category] = []
    names: set[str] = set()
    for item in raw.get("categories") or []:
        name = str(item.get("name") or "").strip()
        if not NAME_RE.fullmatch(name):
            raise ValueError(f"invalid category name: {name!r}")
        if name in names:
            raise ValueError(f"duplicate category: {name!r}")
        names.add(name)
        sources = [_source_from_entry(entry, providers) for entry in item.get("sources") or []]
        rules = _rules_from_item(item, "rules")
        if not sources and not rules:
            raise ValueError(f"category {name!r} has no sources or rules")
        categories.append(
            Category(
                name=name,
                policy=str(item.get("policy") or "PROXY").upper(),
                sources=sources,
                exclude=_excludes_from_item(item),
                rules=rules,
            )
        )

    extras: list[Category] = []
    for item in raw.get("extras") or []:
        name = str(item.get("name") or "").strip()
        if not NAME_RE.fullmatch(name):
            raise ValueError(f"invalid extra name: {name!r}")
        sources = [_source_from_entry(entry, providers) for entry in item.get("sources") or []]
        rules = _rules_from_item(item, "rules")
        if not sources and not rules:
            raise ValueError(f"extra {name!r} has no sources or rules")
        extras.append(
            Category(
                name=name,
                policy=str(item.get("policy") or "DIRECT").upper(),
                sources=sources,
                exclude=_excludes_from_item(item),
                rules=rules,
            )
        )

    fetch = raw.get("fetch") or {}
    output = raw.get("output") or {}
    order = [str(name).strip() for name in raw.get("order") or []]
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
    root = path.parent.parent
    if path.parent.name == "Config" and root.name == "Sources":
        root = root.parent
    return Config(
        version=2,
        user_agent=str(fetch.get("user_agent") or "ShuntRules/1.0"),
        timeout=int(fetch.get("timeout") or 30),
        retries=int(fetch.get("retries") or 3),
        workers=int(fetch.get("workers") or 12),
        max_age=int(fetch.get("max_age") or 0),
        cache_dir=root / str(fetch.get("cache_dir") or ".cache/http"),
        loon_dir=root / str(output.get("loon") or "Dist/Loon"),
        mihomo_dir=root / str(output.get("mihomo") or "Dist/Mihomo"),
        providers=providers,
        categories=categories,
        extras=extras,
        order=order,
        drop=_drop_from_raw(raw),
    )
