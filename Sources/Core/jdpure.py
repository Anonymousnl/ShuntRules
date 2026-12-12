"""Mirror and patch JDPure for the ShuntRules plugin repository."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

BEIJING = timezone(timedelta(hours=8))
PLUGIN_URL = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JDPure.plugin"
SCRIPT_RE = re.compile(r"https://raw\.githubusercontent\.com/Hey-sayiwanna/Surge-Modules/main/JD/[A-Za-z0-9._-]+\.js")
HEADER_ORDER = [
    "name", "desc", "openUrl", "author", "tag", "system",
    "system_version", "loon_version", "homepage", "icon", "date",
]
HEADER_DEFAULTS = {"openUrl": "", "system_version": "", "icon": ""}
ICON_PATH = "Icons/App/JD.png"
PLUGIN_VERSION = "v18"


def now_beijing() -> str:
    return datetime.now(BEIJING).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class JDPureResult:
    plugin: bytes
    scripts: dict[str, bytes]
    date: str
    changed: bool


def parse_header(text: str) -> tuple[dict[str, str], str]:
    lines = text.splitlines()
    header: dict[str, str] = {}
    index = 0
    while index < len(lines) and lines[index].startswith("#!"):
        raw = lines[index][2:].strip()
        if "=" in raw:
            key, value = raw.split("=", 1)
            header[key.strip()] = value.strip()
        index += 1
    body = "\n".join(lines[index:]).lstrip("\n")
    return header, body


def reorder_header(header: dict[str, str], body: str) -> str:
    output: list[str] = []
    used: set[str] = set()
    for key in HEADER_ORDER:
        if key in header:
            output.append(f"#!{key}={header[key]}")
            used.add(key)
        elif key in HEADER_DEFAULTS:
            output.append(f"#!{key}={HEADER_DEFAULTS[key]}")
            used.add(key)
    for key, value in header.items():
        if key not in used:
            output.append(f"#!{key}={value}")
    return "\n".join(output) + "\n\n" + body.lstrip("\n")


def _add_argument(body: str) -> str:
    if re.search(r"^keep_tools\s*=", body, re.MULTILINE):
        return body
    lines = body.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == "[Argument]")
    except StopIteration as error:
        raise ValueError("JDPure: [Argument] section missing") from error
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("[")), len(lines))
    wallet = next((i for i in range(start + 1, end) if lines[i].strip().startswith("keep_wallet")), None)
    if wallet is None:
        raise ValueError("JDPure: keep_wallet argument missing")
    lines.insert(
        wallet + 1,
        'keep_tools = switch,true,tag=「我的」页保留我的工具,'
        'desc=开启后保留京东「我的」页的「我的工具」一排（收藏、浏览记录、足迹等入口）；关闭后恢复原版极致精简',
    )
    return "\n".join(lines)


def _add_argument_placeholders(body: str) -> str:
    def replace(match: re.Match[str]) -> str:
        inner = match.group(1)
        if "keep_tools" in inner:
            return match.group(0)
        return f"argument=[{inner},{{keep_tools}}]"

    return re.sub(r"argument=\[([^\]]*)\]", replace, body)


def _rewrite_script_paths(body: str, base_url: str) -> str:
    def replace(match: re.Match[str]) -> str:
        filename = match.group(0).rsplit("/", 1)[-1]
        return f"{base_url.rstrip('/')}/Plugins/Scripts/{filename}"

    return SCRIPT_RE.sub(replace, body)


def patch_plugin(text: str, *, base_url: str, date: str | None = None) -> str:
    header, body = parse_header(text)
    body = _add_argument(body)
    body = _add_argument_placeholders(body)
    body = _rewrite_script_paths(body, base_url)
    header = dict(header)
    header["date"] = date or header.get("date") or now_beijing()[:10]
    header["icon"] = f"{base_url.rstrip('/')}/{ICON_PATH}"
    if header.get("desc"):
        header["desc"] = re.sub(
            r"JDPure\s*v\d+",
            f"JDPure {PLUGIN_VERSION}",
            header["desc"],
            flags=re.IGNORECASE,
        )
    header.setdefault("openUrl", "")
    header.setdefault("system_version", "")
    return reorder_header(header, body)


def _strip_date(text: str) -> str:
    return re.sub(r"^#!date=.*$", "#!date=", text, flags=re.MULTILINE)


def patch_js(text: str) -> str:
    if "keep_tools" not in text:
        text, count = re.subn(
            r"(const args = \{[^}]*?keep_wallet: 0)( \};)",
            r"\1, keep_tools: 1\2",
            text,
            count=1,
        )
        if count != 1:
            raise ValueError("JDPure: args anchor missing")

    if '"我的工具": "keep_tools"' not in text:
        text, count = re.subn(
            r'(keep_wallet: "keep_wallet")( \};)',
            r'\1, "我的工具": "keep_tools", "我的保留工具": "keep_tools", keep_tools: "keep_tools"\2',
            text,
            count=1,
        )
        if count != 1:
            raise ValueError("JDPure: ARG_MAP anchor missing")

    # 楼层名可能落在 mId 或 refId 任意一个字段里；上游 DROP 两个都查，保留判断也必须两个都查。
    keep_line = (
        "        // KEEP_TOOLS_FLOOR: keep the whole tool/history floor, including its inner list.\n"
        "        const KEEP_TOOLS_FLOOR = /^(?:iconToolFloor|actionTNFloor|behaviorFloor|jdmine_behavior_move)(?:TN|_v\\d+)?$/;\n"
        "        if (args.keep_tools && (KEEP_TOOLS_FLOOR.test(String(f.mId || \"\")) || KEEP_TOOLS_FLOOR.test(String(f.refId || \"\")))) { out.push(f); continue; }\n"
    )
    if "KEEP_TOOLS_FLOOR" in text:
        text, count = re.subn(
            r"[ \t]*// KEEP_TOOLS_FLOOR:[^\n]*\n(?:[ \t]*const KEEP_TOOL\w*[^\n]*\n)*[ \t]*if \(args\.keep_tools[^\n]*\n",
            lambda _: keep_line,
            text,
            count=1,
        )
        if count != 1:
            raise ValueError("JDPure: KEEP_TOOLS_FLOOR block not replaceable")
    else:
        anchor = re.compile(
            r'(for \(const f of floors\) \{\n\s*if \(!f \|\| typeof f !== "object"\) continue;\n)'
        )
        text, count = anchor.subn(lambda m: m.group(1) + keep_line, text, count=1)
        if count != 1:
            raise ValueError("JDPure: personinfo floor loop anchor missing")

    if '{ k: "keep_tools"' not in text:
        anchor = re.compile(r'(\{ k: "keep_wallet",[^\n]*\})\n')
        insert = (
            r'\1,\n'
            '      { k: "keep_tools", n: "「我的」页保留我的工具", '
            'd: "收藏、浏览记录、足迹等入口；关闭后恢复极致精简" }\n'
        )
        text, count = anchor.subn(insert, text, count=1)
        if count != 1:
            raise ValueError("JDPure: settings item anchor missing")
    return text


def build_jdpure(
    upstream_plugin: str,
    scripts: dict[str, str],
    *,
    base_url: str,
    local_plugin: str | None = None,
    local_scripts: dict[str, str] | None = None,
    date: str | None = None,
) -> JDPureResult:
    patched_scripts = {name: patch_js(text) for name, text in scripts.items()}
    scripts_changed = local_scripts is not None and (
        set(local_scripts) != set(patched_scripts)
        or any(local_scripts.get(name) != text for name, text in patched_scripts.items())
    )
    # 脚本 URL 保持上游原始文件名，不加查询参数。
    provisional = patch_plugin(upstream_plugin, base_url=base_url, date="1970-01-01 00:00:00")
    if (
        local_plugin
        and not scripts_changed
        and _strip_date(local_plugin) == _strip_date(provisional)
    ):
        return JDPureResult(local_plugin.encode(), {k: v.encode() for k, v in patched_scripts.items()}, parse_header(local_plugin)[0].get("date", ""), False)
    stamp = date or now_beijing()
    plugin = patch_plugin(upstream_plugin, base_url=base_url, date=stamp)
    return JDPureResult(plugin.encode(), {k: v.encode() for k, v in patched_scripts.items()}, stamp, True)


def script_urls(plugin_text: str) -> list[str]:
    return sorted(set(SCRIPT_RE.findall(plugin_text)))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_jdpure(root: Path, result: JDPureResult, scripts: dict[str, str], upstream_urls: dict[str, str]) -> dict:
    plugin_path = root / "Plugins" / "JDPure.lpx"
    script_dir = root / "Plugins" / "Scripts"
    plugin_path.parent.mkdir(parents=True, exist_ok=True)
    script_dir.mkdir(parents=True, exist_ok=True)
    plugin_path.write_bytes(result.plugin)
    rows = []
    keep = set()
    for name, data in result.scripts.items():
        path = script_dir / name
        path.write_bytes(data)
        keep.add(path.name)
        rows.append({
            "file": path.relative_to(root).as_posix(),
            "source": upstream_urls.get(name, ""),
            "sha256": sha256(data),
            "size": len(data),
        })
    for path in script_dir.glob("JDPure*.js"):
        if path.name not in keep:
            path.unlink()
    legacy_dir = script_dir / "JDPure"
    if legacy_dir.is_dir():
        for path in legacy_dir.glob("JDPure*.js"):
            path.unlink()
        try:
            legacy_dir.rmdir()
        except OSError:
            pass
    return {
        "name": "JDPure",
        "plugin": plugin_path.relative_to(root).as_posix(),
        "plugin_source": PLUGIN_URL,
        "date": result.date,
        "changed": result.changed,
        "sha256": sha256(result.plugin),
        "size": len(result.plugin),
        "scripts": rows,
    }
