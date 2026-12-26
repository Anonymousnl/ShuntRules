"""Mirror and patch JDPure for the ShuntRules plugin repository."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .build import now_beijing
from .plugin_utils import (
    AUTHOR_FALLBACK_LINK,
    normalize_author_value,
    sha256,
    strip_date as _strip_date,
)

PLUGIN_URL = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JDPure.plugin"
SCRIPT_RE = re.compile(r"https://raw\.githubusercontent\.com/Hey-sayiwanna/Surge-Modules/main/JD/[A-Za-z0-9._-]+\.js")
HEADER_ORDER = [
    "name", "desc", "openUrl", "author", "tag", "system",
    "system_version", "loon_version", "homepage", "icon", "date",
]
HEADER_DEFAULTS = {"openUrl": "", "system_version": "", "icon": ""}
ICON_PATH = "Icons/App/JD.png"
PLUGIN_OPEN_URL = "https://apps.apple.com/app/id414245413"
PLUGIN_VERSION = "v23"
# 本地脚本文件名固定，不带版本号；上游 JDPure.vNN.js 的版本写进脚本里的
# VERSION 常量。
LOCAL_SCRIPT_NAME = "JDPure.js"
# 本地镜像标题固定为 Loon 插件名称；#!desc 使用上游原文，不做修改。
PLUGIN_NAME = "京东去广告"
VERSION_RE = re.compile(r"JDPure\.(v\d+)\.js")
LOCAL_VERSION_RE = re.compile(r'(?m)^(?:const\s+)?VERSION = "[^"]*";\n')
LEADING_COMMENT_RE = re.compile(
    r"\A(?:\s+|//[^\n]*(?:\n|\Z)|/\*.*?\*/)*",
    re.DOTALL,
)


@dataclass
class JDPureResult:
    plugin: bytes
    scripts: dict[str, bytes]
    date: str
    changed: bool


def parse_header(text: str) -> tuple[dict[str, str], str]:
    text = text.removeprefix("\ufeff")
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
    body = body.lstrip("\n").rstrip("\n")
    text = "\n".join(output) + "\n\n" + body if body else "\n".join(output)
    return text.rstrip("\n") + "\n"


def _add_argument(body: str) -> str:
    lines = body.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == "[Argument]")
    except StopIteration as error:
        raise ValueError("JDPure: [Argument] section missing") from error
    end = next((i for i in range(start + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
    if any(
        "=" in lines[i] and lines[i].split("=", 1)[0].strip() == "keep_tools"
        for i in range(start + 1, end)
    ):
        return body
    wallet = next(
        (
            i
            for i in range(start + 1, end)
            if "=" in lines[i] and lines[i].split("=", 1)[0].strip() == "keep_wallet"
        ),
        None,
    )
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
    return SCRIPT_RE.sub(
        f"{base_url.rstrip('/')}/Plugins/Scripts/{LOCAL_SCRIPT_NAME}",
        body,
    )


def script_version(name: str) -> str | None:
    """Version encoded in an upstream script filename (``JDPure.v23.js``)."""
    match = VERSION_RE.fullmatch(name)
    return match.group(1) if match else None


def local_script_name(name: str) -> str:
    """Map upstream versioned script names to the stable local filename."""
    return LOCAL_SCRIPT_NAME if script_version(name) or name == LOCAL_SCRIPT_NAME else name


def patch_plugin(text: str, *, base_url: str, date: str | None = None) -> str:
    header, body = parse_header(text)
    if not header:
        raise ValueError("JDPure: plugin header missing")
    body = _add_argument(body)
    body = _add_argument_placeholders(body)
    body = _rewrite_script_paths(body, base_url)
    header = dict(header)
    header["date"] = date or header.get("date") or now_beijing()
    header["icon"] = f"{base_url.rstrip('/')}/{ICON_PATH}"
    # 本地品牌头：标题固定，说明保持上游原文不动。
    header["name"] = PLUGIN_NAME
    header["openUrl"] = PLUGIN_OPEN_URL
    header["author"] = normalize_author_value(
        header.get("author", ""),
        fallback_link=header.get("homepage") or AUTHOR_FALLBACK_LINK,
    )
    header.setdefault("system_version", "")
    return reorder_header(header, body)


def strip_leading_comments(text: str) -> str:
    """Drop the leading comment / blank-line header and keep all later comments."""
    return LEADING_COMMENT_RE.sub("", text, count=1)


KEEP_TOOLS_ALIASES = (
    (r'["\']我的工具["\']\s*:', '"我的工具": "keep_tools"'),
    (r'["\']我的保留工具["\']\s*:', '"我的保留工具": "keep_tools"'),
    (r'(?<![A-Za-z0-9_$])keep_tools\s*:', 'keep_tools: "keep_tools"'),
)


def _ensure_keep_tools_aliases(text: str) -> str:
    """Keep upstream ARG_MAP entries and append only missing keep_tools aliases."""
    match = re.search(r"(const\s+ARG_MAP\s*=\s*\{)([^{}]*)(\};)", text, re.DOTALL)
    if not match:
        if all(re.search(pattern, text) for pattern, _ in KEEP_TOOLS_ALIASES):
            return text
        raise ValueError("JDPure: ARG_MAP anchor missing")
    body = match.group(2)
    additions = [
        line for pattern, line in KEEP_TOOLS_ALIASES
        if not re.search(pattern, body)
    ]
    if not additions:
        return text
    core = body.rstrip()
    tail = body[len(core):]
    if core.endswith(","):
        separator = " "
    elif core.strip():
        separator = ", "
    else:
        separator = ""
    new_body = core + separator + ", ".join(additions) + tail
    return text[:match.start(2)] + new_body + text[match.end(2):]


def patch_js(text: str, version: str = PLUGIN_VERSION) -> str:
    text = text.replace("\r\n", "\n")
    args_has_keep_tools = re.search(
        r"const args\s*=\s*\{[^}]*\bkeep_tools\s*:", text
    ) is not None
    if not args_has_keep_tools:
        text, count = re.subn(
            r"(const args\s*=\s*\{[^}]*?\bkeep_wallet:\s*\d+)(?=\s*[,}])",
            r"\1, keep_tools: 1",
            text,
            count=1,
        )
        if count != 1:
            raise ValueError("JDPure: args anchor missing")

    text = _ensure_keep_tools_aliases(text)

    # 楼层名可能落在 mId、refId、type 或 tnConfig.templateId；上游 DROP 检查前两个，
    # 保留判断需覆盖新架构的 jdmine_ 前缀，并同时检查模板 ID，避免只改一个字段。
    # 上游已有 KEEP_TOOLS_FLOOR / KEEP_TOOLS_HIT 实现时原样保留，不再用本地逻辑覆盖。
    keep_line = (
        "        const KEEP_TOOLS_FLOOR = /^(?:(?:jdmine_)?(?:iconToolFloor|actionTNFloor|behaviorFloor)|jdmine_behavior_move)(?:TN|_v\\d+)?$/;\n"
        "        const KEEP_TOOLS_HIT = (f) => KEEP_TOOLS_FLOOR.test(String(f.mId || \"\")) || KEEP_TOOLS_FLOOR.test(String(f.refId || \"\")) || KEEP_TOOLS_FLOOR.test(String(f.type || \"\")) || KEEP_TOOLS_FLOOR.test(String(f.data && f.data.tnConfig && f.data.tnConfig.templateId || \"\"));\n"
        "        if (args.keep_tools && KEEP_TOOLS_HIT(f)) { out.push(f); continue; }\n"
        "        if (!args.keep_tools && KEEP_TOOLS_HIT(f)) { ch = true; continue; }\n"
    )
    keep_declared = re.search(
        r"\b(?:const|let|var)\s+KEEP_TOOLS_(?:FLOOR|HIT)\s*=",
        text,
    ) is not None
    if not keep_declared:
        anchor = re.compile(
            r'(for \(const f of floors\) \{\n\s*if \(!f \|\| typeof f !== "object"\) continue;\n)'
        )
        text, count = anchor.subn(lambda m: m.group(1) + keep_line, text, count=1)
        if count != 1:
            raise ValueError("JDPure: personinfo floor loop anchor missing")

    if re.search(r'\{\s*k\s*:\s*["\']keep_tools["\']', text) is None:
        anchor = re.compile(r'(\{ k: "keep_wallet",[^\n]*\})(,?)\n')
        insert = (
            r'\1,\n'
            '      { k: "keep_tools", n: "「我的」页保留我的工具", '
            r'd: "收藏、浏览记录、足迹等入口；关闭后恢复极致精简" }\2\n'
        )
        text, count = anchor.subn(insert, text, count=1)
        if count != 1:
            raise ValueError("JDPure: settings item anchor missing")
    text = strip_leading_comments(text)
    version_line = f'VERSION = "{version}";\n'
    if LOCAL_VERSION_RE.search(text):
        text = LOCAL_VERSION_RE.sub(version_line, text, count=1)
    else:
        text = version_line + text
    return text


def build_jdpure(
    upstream_plugin: str,
    scripts: dict[str, str],
    *,
    base_url: str,
    local_plugin: str | None = None,
    local_scripts: dict[str, str] | None = None,
    version: str | None = None,
    date: str | None = None,
) -> JDPureResult:
    local_plugin = local_plugin.replace("\r\n", "\n") if local_plugin else local_plugin
    if local_scripts is not None:
        local_scripts = {
            name: text.replace("\r\n", "\n")
            for name, text in local_scripts.items()
        }
    upstream_version = version or next(
        (candidate for name in scripts if (candidate := script_version(name))),
        PLUGIN_VERSION,
    )
    patched_scripts: dict[str, str] = {}
    for name, text in scripts.items():
        local_name = local_script_name(name)
        patched_scripts[local_name] = patch_js(
            text, version=script_version(name) or upstream_version
        )
    scripts_changed = local_scripts is not None and (
        set(local_scripts) != set(patched_scripts)
        or any(local_scripts.get(name) != text for name, text in patched_scripts.items())
    )
    # 本地脚本固定为 JDPure.js，版本写入脚本内的 VERSION 常量。
    provisional = patch_plugin(upstream_plugin, base_url=base_url, date="1970-01-01 00:00:00")
    encoded_scripts = {name: text.encode() for name, text in patched_scripts.items()}
    if (
        local_plugin
        and not scripts_changed
        and _strip_date(local_plugin) == _strip_date(provisional)
    ):
        # Only the date differs, so the file on disk is already current: keep it
        # (and its date) instead of rewriting it every day.
        local_date = parse_header(local_plugin)[0].get("date", "")
        return JDPureResult(local_plugin.encode(), encoded_scripts, local_date, False)
    stamp = date or now_beijing()
    plugin = patch_plugin(upstream_plugin, base_url=base_url, date=stamp)
    return JDPureResult(plugin.encode(), encoded_scripts, stamp, True)


def script_urls(plugin_text: str) -> list[str]:
    return sorted(set(SCRIPT_RE.findall(plugin_text)))


def write_jdpure(root: Path, result: JDPureResult, upstream_urls: dict[str, str]) -> dict:
    plugin_path = root / "Plugins" / "JDPure.lpx"
    script_dir = root / "Plugins" / "Scripts"
    plugin_path.parent.mkdir(parents=True, exist_ok=True)
    script_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    keep = set()
    # Replace scripts before the plugin so an interruption during script updates
    # leaves the previous plugin and its referenced script files intact.
    targets: list[tuple[Path, bytes]] = []
    for name, data in result.scripts.items():
        path = script_dir / name
        keep.add(path.name)
        targets.append((path, data))
        rows.append({
            "file": path.relative_to(root).as_posix(),
            "source": upstream_urls.get(name, ""),
            "sha256": sha256(data),
            "size": len(data),
        })
    targets.append((plugin_path, result.plugin))
    # Skip unchanged targets so daily syncs do not replace identical files.
    pending: list[tuple[Path, bytes]] = []
    for path, data in targets:
        try:
            unchanged = path.read_bytes() == data
        except OSError:
            unchanged = False
        if not unchanged:
            pending.append((path, data))
    staged: list[tuple[Path, Path]] = []
    try:
        for path, data in pending:
            temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            staged.append((temp, path))
            temp.write_bytes(data)
        for temp, path in staged:
            temp.replace(path)
    except BaseException:
        for temp, _ in staged:
            temp.unlink(missing_ok=True)
        raise
    for path in script_dir.glob("JDPure*.js"):
        if path.name not in keep:
            path.unlink()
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
