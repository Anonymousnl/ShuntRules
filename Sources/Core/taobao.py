"""Generate Taobao_remove_ads.lpx from the RuCu6 template plus xingjiu29 supplements."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from .build import now_beijing
from .fetch import HttpCache
from .plugin_utils import (
    fresh_payload as _fresh_payload,
    normalize_author_value,
    parse_sections as _parse_sections,
    replace_files as _replace_files,
    sha256,
    trim_blank as _trim_blank,
)
from .script_version import version_fields

PLUGIN_FILE = "Plugins/Taobao_remove_ads.lpx"
TEMPLATE_URL = "https://hub.kelee.one/plugins/Taobao_remove_ads.lpx"
UPSTREAM_URL = "https://raw.githubusercontent.com/xingjiu29/Taobao/main/Taobao.plugin"
UPSTREAM_REPO_URL = "https://github.com/xingjiu29/Taobao"
UPSTREAM_SCRIPT_BASE = "https://raw.githubusercontent.com/xingjiu29/Taobao/refs/heads/main"
UPSTREAM_ATOM_BASE = "https://github.com/xingjiu29/Taobao/commits/main"
UPSTREAM_API_URL = "https://api.github.com/repos/xingjiu29/Taobao/commits"
SCRIPT_DIR = "Plugins/Scripts"
UPSTREAM_SCRIPT_RE = re.compile(
    r"https://raw\.githubusercontent\.com/xingjiu29/Taobao/"
    r"(?:refs/heads/)?(?:main|master)/([A-Za-z0-9._-]+\.js)"
)
BEIJING = timezone(timedelta(hours=8))


def _normalize(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _clean_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in _normalize(text).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _section_lines(sections: list[tuple[str, list[str]]], name: str) -> list[str]:
    lines: list[str] = []
    for section_name, section_lines in sections:
        if section_name.casefold() == name.casefold():
            lines.extend(_trim_blank(section_lines))
    return lines


def _split_header(text: str, label: str) -> tuple[list[str], str]:
    lines = _normalize(text).removeprefix("\ufeff").splitlines()
    header: list[str] = []
    index = 0
    while index < len(lines) and lines[index].startswith("#!"):
        header.append(lines[index])
        index += 1
    if not header:
        raise ValueError(f"Taobao: {label} header missing")
    return header, "\n".join(lines[index:])


def _header_value(header: list[str], key: str) -> str:
    pattern = re.compile(rf"^#!{re.escape(key)}\s*=\s*(.*)$")
    for line in header:
        match = pattern.match(line)
        if match:
            return match.group(1).strip()
    return ""


def _merge_author(template_header: list[str], upstream_header: list[str]) -> str:
    names: list[str] = []
    for index, header in enumerate((template_header, upstream_header)):
        for part in re.split(r"[,，]\s*", _header_value(header, "author")):
            part = part.strip()
            if index and part and "[" not in part:
                part = f"{part}[{UPSTREAM_REPO_URL}]"
            if part and part not in names:
                names.append(part)
    return normalize_author_value(
        ", ".join(names), fallback_link=UPSTREAM_REPO_URL
    )


def _render_header(
    header: list[str], date: str, upstream_header: list[str] | None = None
) -> str:
    author = _merge_author(header, upstream_header or [])
    rendered: list[str] = []
    found = False
    wrote_author = False
    for line in header:
        if re.match(r"^#!date\s*=", line):
            rendered.append(f"#!date={date}")
            found = True
        elif author and re.match(r"^#!author\s*=", line):
            rendered.append(f"#!author={author}")
            wrote_author = True
        else:
            rendered.append(line)
    if author and not wrote_author:
        rendered.insert(0, f"#!author={author}")
    if not found:
        rendered.append(f"#!date={date}")
    return "\n".join(rendered)


def _header_date(text: str) -> str:
    for line in _normalize(text).removeprefix("\ufeff").splitlines():
        if line.startswith("#!date"):
            match = re.match(r"^#!date\s*=\s*(.*)$", line)
            if match:
                return match.group(1).strip()
    return ""


def _parse_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d %H:%M:%S")
    except (AttributeError, ValueError):
        return None


def _latest_date(*values: str) -> str:
    parsed = [(value, _parse_date(value)) for value in values if value]
    valid = [(value, moment) for value, moment in parsed if moment is not None]
    if not valid:
        return ""
    return max(valid, key=lambda item: item[1])[0]


def extract_script_names(upstream_text: str) -> list[str]:
    """Return xingjiu29 scripts referenced by the upstream plugin, in order."""
    names: list[str] = []
    for name in UPSTREAM_SCRIPT_RE.findall(_normalize(upstream_text)):
        if name not in names:
            names.append(name)
    if not names:
        raise ValueError("Taobao: upstream [Script] references no xingjiu29 scripts")
    return names


def _rule_key(line: str) -> tuple[str, ...]:
    parts = [part.strip() for part in line.split(",")]
    if (
        len(parts) >= 3
        and parts[0].upper()
        in {
            "DOMAIN",
            "DOMAIN-SUFFIX",
            "DOMAIN-KEYWORD",
            "DOMAIN-WILDCARD",
            "IP-CIDR",
            "IP-CIDR6",
            "IP-ASN",
            "GEOIP",
        }
    ):
        return ("rule", parts[0].upper(), parts[1].casefold())
    return ("raw", re.sub(r"\s+", "", line).casefold())


def _merge_rules(template_lines: list[str], upstream_lines: list[str]) -> list[str]:
    merged: list[str] = []
    seen: set[tuple[str, ...]] = set()
    for line in _clean_lines("\n".join(template_lines)):
        key = _rule_key(line)
        if key not in seen:
            merged.append(line)
            seen.add(key)
    for line in _clean_lines("\n".join(upstream_lines)):
        key = _rule_key(line)
        # The template wins on conflicts (e.g. ossgw/hudong REJECT vs DIRECT).
        if key in seen:
            continue
        merged.append(line)
        seen.add(key)
    return merged


def _is_script_handled_rewrite(line: str) -> bool:
    """Rewrites the template already handles with its response scripts."""
    lowered = line.casefold()
    if "reject-dict" not in lowered:
        return False
    if "poplayer\\.template\\.alibaba\\.com" in lowered or "poplayer.template.alibaba.com" in lowered:
        return True
    return "wireless\\.home\\.splash\\.awesome\\.get" in lowered or "wireless.home.splash.awesome.get" in lowered


def _merge_rewrites(template_lines: list[str], upstream_lines: list[str]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for line in _clean_lines("\n".join(template_lines)):
        key = re.sub(r"\s+", " ", line).casefold()
        if key not in seen:
            merged.append(line)
            seen.add(key)
    for line in _clean_lines("\n".join(upstream_lines)):
        if _is_script_handled_rewrite(line):
            continue
        key = re.sub(r"\s+", " ", line).casefold()
        if key in seen:
            continue
        merged.append(line)
        seen.add(key)
    return merged


def _merge_arguments(template_lines: list[str], upstream_lines: list[str]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()

    def add(lines: list[str]) -> None:
        for line in _clean_lines("\n".join(lines)):
            key = line.split("=", 1)[0].strip().casefold() if "=" in line else line.casefold()
            if key not in seen:
                merged.append(line)
                seen.add(key)

    add(template_lines)
    add(upstream_lines)
    return merged


def _merge_scripts(template_lines: list[str], upstream_lines: list[str], base_url: str) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for line in _clean_lines("\n".join(template_lines)):
        key = re.sub(r"\s+", " ", line).casefold()
        if key not in seen:
            merged.append(line)
            seen.add(key)
    base = base_url.rstrip("/")
    for line in _clean_lines("\n".join(upstream_lines)):
        rewritten = UPSTREAM_SCRIPT_RE.sub(
            lambda match: f"{base}/{SCRIPT_DIR}/{match.group(1)}", line
        )
        if "xingjiu29/Taobao" in rewritten:
            raise ValueError(f"Taobao: unsupported upstream script URL: {line}")
        key = re.sub(r"\s+", " ", rewritten).casefold()
        if key in seen:
            continue
        merged.append(rewritten)
        seen.add(key)
    return merged


def _merge_mitm(template_lines: list[str], upstream_lines: list[str]) -> tuple[list[str], list[str]]:
    hosts: list[str] = []
    seen: set[str] = set()
    extras: list[str] = []

    def consume(lines: list[str]) -> None:
        for line in _trim_blank(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key, separator, value = stripped.partition("=")
            if separator and key.strip().casefold() == "hostname":
                for host in value.split(","):
                    host = host.strip()
                    if host and host.casefold() not in seen:
                        hosts.append(host)
                        seen.add(host.casefold())
            elif stripped not in extras:
                extras.append(stripped)

    consume(template_lines)
    consume(upstream_lines)
    return hosts, extras


def merge_plugin(
    template_text: str,
    upstream_text: str,
    *,
    base_url: str,
    date: str,
) -> str:
    """Merge the local RuCu6 template with xingjiu29 supplements, template first."""
    template_header, template_body = _split_header(template_text, "template")
    upstream_header, upstream_body = _split_header(upstream_text, "upstream")
    _, template_sections = _parse_sections(template_body)
    _, upstream_sections = _parse_sections(upstream_body)

    template_rule = _section_lines(template_sections, "Rule")
    upstream_rule = _section_lines(upstream_sections, "Rule")
    if not template_rule and not upstream_rule:
        raise ValueError("Taobao: [Rule] section missing")

    arguments = _merge_arguments(
        _section_lines(template_sections, "Argument"),
        _section_lines(upstream_sections, "Argument"),
    )
    rules = _merge_rules(template_rule, upstream_rule)
    rewrites = _merge_rewrites(
        _section_lines(template_sections, "Rewrite"),
        _section_lines(upstream_sections, "Rewrite"),
    )
    scripts = _merge_scripts(
        _section_lines(template_sections, "Script"),
        _section_lines(upstream_sections, "Script"),
        base_url,
    )
    hosts, mitm_extras = _merge_mitm(
        _section_lines(template_sections, "Mitm"),
        _section_lines(upstream_sections, "Mitm"),
    )

    blocks = [_render_header(template_header, date, upstream_header)]
    if arguments:
        blocks.append("\n".join(["[Argument]", *arguments]))
    if rules:
        blocks.append("\n".join(["[Rule]", *rules]))
    if rewrites:
        blocks.append("\n".join(["[Rewrite]", *rewrites]))
    if scripts:
        blocks.append("\n".join(["[Script]", *scripts]))
    if hosts or mitm_extras:
        mitm_caption = next(
            (name for name, _ in template_sections if name.casefold() == "mitm"),
            next(
                (name for name, _ in upstream_sections if name.casefold() == "mitm"),
                "Mitm",
            ),
        )
        mitm_lines = [f"[{mitm_caption}]"]
        if hosts:
            mitm_lines.append(f"hostname={', '.join(hosts)}")
        mitm_lines.extend(mitm_extras)
        blocks.append("\n".join(mitm_lines))

    known = {"argument", "rule", "rewrite", "script", "mitm"}
    for source_sections in (template_sections, upstream_sections):
        for name, lines in source_sections:
            if name.casefold() in known:
                continue
            content = _clean_lines("\n".join(lines))
            if content:
                blocks.append("\n".join([f"[{name}]", *content]))
    return "\n\n".join(blocks).rstrip() + "\n"


def _parse_atom_updated(raw: bytes) -> str | None:
    match = re.search(r"<updated>([^<]+)</updated>", raw.decode("utf-8", "replace"))
    if not match:
        return None
    return _utc_to_beijing(match.group(1).strip())


def _utc_to_beijing(value: str) -> str | None:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(BEIJING).strftime("%Y-%m-%d %H:%M:%S")


def _parse_api_updated(raw: bytes) -> str | None:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, list) or not data:
        return None
    first = data[0]
    if not isinstance(first, dict):
        return None
    commit = first.get("commit")
    if not isinstance(commit, dict):
        return None
    committer = commit.get("committer")
    if not isinstance(committer, dict):
        return None
    date = committer.get("date")
    return _utc_to_beijing(date) if isinstance(date, str) else None


def _path_updated_time(cache: HttpCache, path: str) -> str | None:
    try:
        atom = cache.fetch(f"{UPSTREAM_ATOM_BASE}/{quote(path)}.atom")
        if not getattr(atom, "stale", False):
            updated = _parse_atom_updated(atom.data)
            if updated:
                return updated
    except Exception:  # noqa: BLE001 - timestamp is best effort
        pass
    try:
        api_url = f"{UPSTREAM_API_URL}?path={quote(path)}&per_page=1"
        result = cache.fetch(api_url)
        if not getattr(result, "stale", False):
            return _parse_api_updated(result.data)
    except Exception:  # noqa: BLE001 - timestamp is best effort
        pass
    return None


def upstream_latest_time(cache: HttpCache, paths: list[str]) -> str:
    """Latest commit time among the upstream plugin and scripts, in Beijing time."""
    dates: list[str] = []
    if not paths:
        return ""
    with ThreadPoolExecutor(max_workers=min(4, len(paths))) as pool:
        futures = [pool.submit(_path_updated_time, cache, path) for path in paths]
        for future in as_completed(futures):
            value = future.result()
            if value:
                dates.append(value)
    return _latest_date(*dates) if dates else ""


def build_taobao_mirror(root: Path, cache: HttpCache, base_url: str) -> dict:
    template_raw = _fresh_payload(cache, TEMPLATE_URL, "Taobao template")
    upstream_raw = _fresh_payload(cache, UPSTREAM_URL, "Taobao upstream")
    try:
        template_text = template_raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"Taobao: template is not UTF-8: {error}") from error
    try:
        upstream_text = upstream_raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"Taobao: upstream is not UTF-8: {error}") from error

    script_names = extract_script_names(upstream_text)
    scripts: dict[str, bytes] = {}
    for name in script_names:
        payload = _fresh_payload(
            cache, f"{UPSTREAM_SCRIPT_BASE}/{name}", f"Taobao script {name}"
        )
        try:
            text = payload.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise RuntimeError(
                f"Taobao: upstream script is not UTF-8: {name}: {error}"
            ) from error
        normalized = _normalize(text).encode("utf-8")
        scripts[name] = normalized

    local_path = root / PLUGIN_FILE
    try:
        local_text = local_path.read_bytes().decode("utf-8-sig", "replace")
    except OSError:
        local_text = ""
    template_date = _header_date(template_text)
    previous_date = _header_date(local_text) if local_text else ""
    upstream_date = upstream_latest_time(cache, ["Taobao.plugin", *script_names])
    if upstream_date:
        stamp = _latest_date(template_date, upstream_date)
    else:
        stamp = _latest_date(template_date, previous_date) or now_beijing()
    plugin_text = merge_plugin(
        template_text, upstream_text, base_url=base_url, date=stamp
    )
    plugin_payload = plugin_text.encode("utf-8")
    plugin_changed = plugin_payload != (local_text.encode("utf-8") if local_text else b"")

    changes: list[tuple[Path, bytes]] = []
    script_rows: list[dict] = []
    any_script_changed = False
    for name in sorted(scripts):
        payload = scripts[name]
        script_path = root / SCRIPT_DIR / name
        try:
            old = script_path.read_bytes()
        except OSError:
            old = b""
        if old != payload:
            changes.append((script_path, payload))
            any_script_changed = True
        # Keep the summary aligned with the file that will be on disk after the write.
        fields = version_fields(payload.decode("utf-8"))
        script_rows.append({
            "file": f"{SCRIPT_DIR}/{name}",
            **fields,
            "sha256": sha256(payload),
            "size": len(payload),
        })
    if plugin_changed:
        changes.append((local_path, plugin_payload))
    _replace_files(changes)
    script_dir = root / SCRIPT_DIR
    if script_dir.is_dir():
        for path in script_dir.glob("Taobao*.js"):
            if path.is_file() and path.name not in scripts:
                path.unlink()

    return {
        "name": "Taobao",
        "plugin": PLUGIN_FILE,
        "plugin_source": TEMPLATE_URL,
        "upstream": UPSTREAM_URL,
        "date": stamp,
        "changed": plugin_changed or any_script_changed,
        "sha256": sha256(plugin_payload),
        "size": len(plugin_payload),
        "scripts": script_rows,
    }
