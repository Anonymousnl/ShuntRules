"""Generate DragonRead_remove_ads.lpx from the upstream plugin plus local rule/script/argument/MITM supplements."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .build import now_beijing
from .fetch import HttpCache
from .jdpure import parse_header, reorder_header
from .plugin_utils import (
    parse_sections as _parse_sections,
    read_json as _read_json,
    replace_files as _replace_files,
    sha256,
    strip_date as _strip_date,
    trim_blank as _trim_blank,
)
from .script_version import sync_version, version_fields

PLUGIN_URL = "https://kelee.one/Tool/Loon/Lpx/DragonRead_remove_ads.lpx"
PLUGIN_FILE = "Plugins/DragonRead_remove_ads.lpx"
SCRIPT_FILE = "Plugins/Scripts/DragonReadPure.js"
SCRIPT_NAME = "DragonReadPure.js"
AUTHOR_ADDITION = "Anonymous[https://github.com/Anonymousnl]"


def _clean_lines(text: str) -> list[str]:
    return [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


ARGUMENT_BLOCK = """[Argument]
empty_ad_sdk = switch,true,tag=广告请求本地秒空,desc=穿山甲/巨量聚合、ads*-normal.zijieapi.com、pglstatp-*toutiao*.com 与 ad-sign.byteimg.com 广告主机的 /api/ad/... 请求直接回 200 空包；ad.zijieapi.com 的阅读流插页 / 底部 Banner / 开屏 / 联盟广告、ib.snssdk.com/api/ad/ 预加载广告，以及 reading.snssdk.com 的章末卡 / 底部 Banner / 推荐 / 书末推荐接口在本地回空列表 JSON（不含激励视频 inspire / incentive），广告位判无填充，不转圈也不换源重试。默认在 [Mitm] 用 3 个穿山甲根域通配主机、ads0/1/2/4-normal.zijieapi.com、pglstatp 四个根域及子域通配、ad-sign.byteimg.com、ad.zijieapi.com 与 ib.snssdk.com 覆盖；关闭本开关会同时停用请求秒空与广告响应兜底脚本，上述主机仍会被 [Mitm] 解密。
clean_api = switch,true,tag=净化阅读接口（进阶）,desc=递归清掉番茄接口 JSON 里的广告字段，支持根对象与根数组响应，并跳过登录 / 鉴权相关接口。默认开：已在 [Mitm] 内置 7 个阅读主机（api5-normal-* 6 个 + reading.snssdk.com）。注意：关闭本开关只会停用脚本改写，7 个主机仍会被 [Mitm] 解密；若出现章节空白 / 转圈，请从 [Mitm] 删除这 7 个主机或关闭本插件。
popup_clean = switch,true,tag=弹窗净化,desc=clean_api 打开时，连 popup / dialog / 浮层 / 开屏配置一起清；误删了正常弹窗就关掉这个，广告字段清理不受影响
drama_clean = switch,true,tag=短剧推荐净化,desc=clean_api 打开时，清掉阅读页底部「推荐短剧」模块、短剧卡片和短剧推广字段；若误删正常短剧入口 / 书架短剧，就关掉这个
reader_clean = switch,true,tag=阅读页广告推广净化,desc=clean_api 打开时，清掉阅读页页面内广告及其位置 / 标签 / 样式 / 埋点 / 事件 / 场景 / 曝光 / 文案 / 策略 / 时长等元数据、文字链 / 章节断点 / 章末 / 页首 / 页间 / 翻页广告（含复合状态开关）、阅读器顶部与底部 banner、底部推广卡片、相关推荐 / 同作者推荐及下载 / 打开 App / 跳转引导模块；仅在识别为章节 / 阅读页响应（含阅读元素根数组）时生效，含登录提示的字段与条目会保留
debug = switch,false,tag=调试日志,desc=把命中的广告请求、清空的广告响应与清掉的字段打到 Loon 脚本日志，方便番茄换域名后自己补规则"""

SCRIPT_NOTES = """# 穿山甲 / 巨量聚合及 ads*-normal.zijieapi.com 广告 SDK 请求：本地 200 空包。脚本必须能访问到，Loon 首次加载会拉一次。
# 广告 SDK 响应兜底：请求秒空未命中时清空非空广告响应体，同样由 empty_ad_sdk 控制。
# 新版语法（Loon 3.5.1(983)+）：script 第二个参数写成「开关名列表」的花括号形式，
# Loon 会把 [Argument] 的开关按对象塞进 $argument；旧的 argument=[{...}] 不是
# Loon 语法，$argument 拿不到开关对象，六个开关全部失效（部分版本还会判整条 script 无效）。
request if ${url} ~= /^https?:\\/\\/(?:(?:[a-z0-9-]+\\.)?pangolin-sdk-toutiao(?:-b)?\\d*\\.com|(?:[a-z0-9-]+\\.)?ads\\d+-normal[a-z0-9-]*\\.zijieapi\\.com)(?::\\d+)?\\/api\\/ad(?:\\/|\\?|$)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, timeout=6, tag="番茄广告请求本地秒空"
response if ${url} ~= /^https?:\\/\\/(?:(?:[a-z0-9-]+\\.)?pangolin-sdk-toutiao(?:-b)?\\d*\\.com|(?:[a-z0-9-]+\\.)?ads\\d+-normal[a-z0-9-]*\\.zijieapi\\.com)(?::\\d+)?\\/api\\/ad(?:\\/|\\?|$)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, requires_body=true, timeout=6, tag="番茄广告响应兜底清空"
# pglstatp 与 ad-sign 专用广告域名：不复刻本地 [Rule]，由 [Mitm] 解密后请求秒空/响应清空兜底。
request if ${url} ~= /^https?:\\/\\/(?:(?:[a-z0-9-]+\\.)?pglstatp-(?:sdk-)?toutiao(?:-b)?\\.com|ad-sign\\.byteimg\\.com)(?::\\d+)?(?:\\/|\\?|$)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, timeout=6, tag="番茄广告域名请求本地秒空"
response if ${url} ~= /^https?:\\/\\/(?:(?:[a-z0-9-]+\\.)?pglstatp-(?:sdk-)?toutiao(?:-b)?\\.com|ad-sign\\.byteimg\\.com)(?::\\d+)?(?:\\/|\\?|$)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, requires_body=true, timeout=6, tag="番茄广告域名响应兜底清空"
# 阅读流广告（ad.zijieapi.com 横幅 / 插页 / 开屏 / 联盟，ib.snssdk.com 预加载）与阅读页推广接口（章末卡 / 底部 Banner / 推荐 / 书末推荐）：
# 请求回空列表 JSON（含 ib.snssdk.com 路径排除激励视频 inspire / incentive），响应兜底同样清空；请求与响应脚本均只受 empty_ad_sdk 控制。
request if ${url} ~= /^https?:\\/\\/(?:ad\\.zijieapi\\.com(?::\\d+)?\\/api\\/ad\\/(?:v1\\/(?:banner|patch|aggregate|recall_ads|byte_union|live_cmm)|splash(?:\\/|\\?|$)|v2\\/ack\\/splash|union\\/sdk\\/get_ads)|ib\\.snssdk\\.com(?::\\d+)?\\/api\\/ad\\/(?!(?:[^\\/?#]*\\/)*(?:inspire|incentive)(?:[\\/?#_-]|$))[^?#]*)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, timeout=6, tag="番茄阅读流广告请求空列表"
response if ${url} ~= /^https?:\\/\\/(?:ad\\.zijieapi\\.com(?::\\d+)?\\/api\\/ad\\/(?:v1\\/(?:banner|patch|aggregate|recall_ads|byte_union|live_cmm)|splash(?:\\/|\\?|$)|v2\\/ack\\/splash|union\\/sdk\\/get_ads)|ib\\.snssdk\\.com(?::\\d+)?\\/api\\/ad\\/(?!(?:[^\\/?#]*\\/)*(?:inspire|incentive)(?:[\\/?#_-]|$))[^?#]*)/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, requires_body=true, timeout=6, tag="番茄阅读流广告响应兜底清空"
request if ${url} ~= /^https?:\\/\\/reading\\.snssdk\\.com(?::\\d+)?\\/reading\\/(?:commerceapi\\/(?:ad(?:\\/|\\?|$)|chapter_end\\/resource)|reader\\/(?:banner\\/mget|recommend(?:\\/|\\?|$)|book\\/lastpage\\/recommend))/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, timeout=6, tag="番茄阅读页推广请求空列表"
response if ${url} ~= /^https?:\\/\\/reading\\.snssdk\\.com(?::\\d+)?\\/reading\\/(?:commerceapi\\/(?:ad(?:\\/|\\?|$)|chapter_end\\/resource)|reader\\/(?:banner\\/mget|recommend(?:\\/|\\?|$)|book\\/lastpage\\/recommend))/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${empty_ad_sdk}, requires_body=true, timeout=6, tag="番茄阅读页推广响应兜底清空"

# 阅读接口兜底：仅 clean_api 开启时启用，关闭后不会为读取 body 缓冲整段响应。
# 7 个阅读接口主机已内置进 [Mitm]；关闭 clean_api 只会停用 response 脚本，主机仍会被解密，
# 若证书校验导致章节空白，需从 [Mitm] 移除这 7 个主机或停用插件。
# 覆盖 reading / bookapi / reader / api 路径，并在 Loon 正则层排除登录、鉴权主机、路径与鉴权查询参数；
# 脚本内部另有登录、鉴权、非 2xx 守卫。生成器会剥掉注释，风险已写入参数说明和插件描述。
response if ${url} ~= /^https?:\\/\\/(?!(?:[a-z0-9-]+\\.)*(?:[a-z0-9-]*(?:passport|login|signin|auth|sso|account|security|captcha|verify)[a-z0-9-]*)(?:\\.|$))(?:[a-z0-9-]+\\.)*fqnovel\\.com(?::\\d+)?\\/(?:reading|bookapi|reader|api)\\/(?!(?:.*\\/)?(?:[a-z0-9_-]*(?:login|logout|signin|signup|register|password|passport|oauth|captcha|sso|verify|vcode|sms[-_]?code|token|session|account|security|authorization|authorize|authentication|authenticate|auth(?!or)|signout)[a-z0-9_-]*|auth(?:[_-][a-z0-9_-]*)?|authorize(?:[_-][a-z0-9_-]*)?)(?:\\/|\\?|$)|[^#]*[?&](?:login[-_]?url|login[-_]?type|login[-_]?scene|login[-_]?status|login[-_]?info|login[-_]?required|login[-_]?prompt|login[-_]?token|is[-_]?login|is[-_]?need[-_]?login|is[-_]?need[-_]?auth|need[-_]?login|must[-_]?login|one[-_]?key[-_]?login|need[-_]?auth|auth[-_]?type|auth[-_]?url|auth[-_]?info|auth[-_]?token|authorization|passport[-_]?info|passport[-_]?url|sso[-_]?url|verify[-_]?type|verify[-_]?code|verify[-_]?url|captcha[-_]?url|sms[-_]?code|vcode|login|passport|sso|captcha|verify|auth)(?:=|&|$))/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${clean_api}, requires_body=true, timeout=10, tag="番茄阅读接口净化（fqnovel）"
response if ${url} ~= /^https?:\\/\\/reading\\.snssdk\\.com(?::\\d+)?\\/(?:reading|bookapi|reader|api)\\/(?!(?:.*\\/)?(?:[a-z0-9_-]*(?:login|logout|signin|signup|register|password|passport|oauth|captcha|sso|verify|vcode|sms[-_]?code|token|session|account|security|authorization|authorize|authentication|authenticate|auth(?!or)|signout)[a-z0-9_-]*|auth(?:[_-][a-z0-9_-]*)?|authorize(?:[_-][a-z0-9_-]*)?)(?:\\/|\\?|$)|[^#]*[?&](?:login[-_]?url|login[-_]?type|login[-_]?scene|login[-_]?status|login[-_]?info|login[-_]?required|login[-_]?prompt|login[-_]?token|is[-_]?login|is[-_]?need[-_]?login|is[-_]?need[-_]?auth|need[-_]?login|must[-_]?login|one[-_]?key[-_]?login|need[-_]?auth|auth[-_]?type|auth[-_]?url|auth[-_]?info|auth[-_]?token|authorization|passport[-_]?info|passport[-_]?url|sso[-_]?url|verify[-_]?type|verify[-_]?code|verify[-_]?url|captcha[-_]?url|sms[-_]?code|vcode|login|passport|sso|captcha|verify|auth)(?:=|&|$))/i then script("{base_url}/Plugins/Scripts/DragonReadPure.js", {${empty_ad_sdk}, ${clean_api}, ${popup_clean}, ${drama_clean}, ${reader_clean}, ${debug}}) with enable=${clean_api}, requires_body=true, timeout=10, tag="番茄阅读接口净化（reading）"
"""

LOCAL_MITM_HOSTS = [
    "*.pangolin-sdk-toutiao.com",
    "*.pangolin-sdk-toutiao1.com",
    "*.pangolin-sdk-toutiao-b.com",
    "ads0-normal.zijieapi.com",
    "ads1-normal.zijieapi.com",
    "ads2-normal.zijieapi.com",
    "ads4-normal.zijieapi.com",
    "pglstatp-toutiao.com",
    "*.pglstatp-toutiao.com",
    "pglstatp-toutiao-b.com",
    "*.pglstatp-toutiao-b.com",
    "pglstatp-sdk-toutiao.com",
    "*.pglstatp-sdk-toutiao.com",
    "pglstatp-sdk-toutiao-b.com",
    "*.pglstatp-sdk-toutiao-b.com",
    "ad-sign.byteimg.com",
    "ad.zijieapi.com",
    "ib.snssdk.com",
    "api5-normal-sinfonlineb.fqnovel.com",
    "api5-normal-sinfonlinea.fqnovel.com",
    "api5-normal-sinfonlinec.fqnovel.com",
    "api5-normal-sinfnormal.fqnovel.com",
    "api5-normal-lf.fqnovel.com",
    "api5-normal-lq.fqnovel.com",
    "reading.snssdk.com",
]
# 上游 [Rule] 只保留原样；以下本地规则追加在其后，用于拦截阅读流广告素材 / 计费域名并封掉新增阅读流 / 阅读页主机的 QUIC。
LOCAL_RULES = (
    "AND,((DOMAIN,ad.zijieapi.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
    "AND,((DOMAIN,ib.snssdk.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
    "AND,((DOMAIN,reading.snssdk.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
    "DOMAIN-KEYWORD,-reading-ad.qznovelvod.com,REJECT",
    "DOMAIN-KEYWORD,-ad-sign.byteimg.com,REJECT",
    "DOMAIN-KEYWORD,mgsdk-sign.byteimg.com,REJECT",
    "DOMAIN-KEYWORD,luckycat.byteimg.com,REJECT",
    "DOMAIN-KEYWORD,orange-sign.byteimg.com,REJECT",
    "DOMAIN-SUFFIX,ads3-normal-hl.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,ads3-normal-lf.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,ads3-normal-lq.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,ads5-normal-hl.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,ads5-normal-lf.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,ads5-normal-lq.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame3-normal-hl.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame3-normal-lf.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame3-normal-lq.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame5-normal-hl.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame5-normal-lf.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,minigame5-normal-lq.zijieapi.com,REJECT",
    "DOMAIN-SUFFIX,httpdns.bytedance.com,REJECT",
    "DOMAIN-SUFFIX,httpdns.volces.com,REJECT",
)
LOCAL_ARGUMENT_LINES = tuple(
    line.strip()
    for line in _clean_lines(ARGUMENT_BLOCK)
    if "=" in line
)
LOCAL_SCRIPT_TEMPLATES = tuple(_clean_lines(SCRIPT_NOTES))
LOCAL_SCRIPT_PATTERNS = tuple(
    re.compile(
        "^"
        + "(?P<base>.+?)".join(
            re.escape(part) for part in template.split("{base_url}")
        )
        + "$"
    )
    for template in LOCAL_SCRIPT_TEMPLATES
)


def _script_rule_identity(line: str) -> str:
    """Identify a script rule by its direction and URL matcher."""
    text = line.strip()
    new = re.search(
        r"\b(request|response)\s+if\s+\$\{url\}\s*~=\s*/(.*?)/i\s+then\b",
        text,
        re.IGNORECASE,
    )
    if new:
        return f"{new.group(1).lower()}:{new.group(2)}"
    old = re.match(r"(?:http-)?(request|response)\s+(\S+)", text, re.IGNORECASE)
    if old:
        return f"{old.group(1).lower()}:{old.group(2)}"
    return re.sub(r"\s+", " ", text)


def _is_local_script_line(line: str) -> bool:
    stripped = line.strip()
    return any(pattern.fullmatch(stripped) for pattern in LOCAL_SCRIPT_PATTERNS)


def _local_script_lines(base_url: str) -> list[str]:
    base = base_url.rstrip("/")
    return [template.replace("{base_url}", base) for template in LOCAL_SCRIPT_TEMPLATES]


@dataclass
class DragonReadResult:
    plugin: bytes
    date: str
    changed: bool


def _script_fields(script: bytes) -> dict[str, str]:
    try:
        text = script.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"DragonRead: local script is not UTF-8: {error}") from error
    fields = version_fields(text)
    if not fields:
        raise RuntimeError('DragonRead: local script must start with VERSION = "vNN";')
    return fields


def _script_block(base_url: str, upstream_script_lines: list[str]) -> str:
    upstream = _clean_lines("\n".join(upstream_script_lines))
    lines = ["[Script]", *upstream]
    seen = {_script_rule_identity(line) for line in upstream}
    for line in _local_script_lines(base_url):
        identity = _script_rule_identity(line)
        if identity not in seen:
            lines.append(line)
            seen.add(identity)
    return "\n".join(lines)


def _merge_arguments(sections: list[tuple[str, list[str]]]) -> list[str]:
    """Keep upstream argument lines first; only append missing local switches."""
    lines: list[str] = []
    for name, section_lines in sections:
        if name.casefold() == "argument":
            lines.extend(_clean_lines("\n".join(section_lines)))
    seen = {
        line.split("=", 1)[0].strip()
        for line in lines
        if "=" in line
    }
    for line in LOCAL_ARGUMENT_LINES:
        key = line.split("=", 1)[0].strip()
        if key not in seen:
            lines.append(line)
            seen.add(key)
    return lines


def _mitm_hosts(sections: list[tuple[str, list[str]]]) -> tuple[list[str], list[str]]:
    """Keep upstream hosts in their original order; only append missing local hosts."""
    hosts: list[str] = []
    seen: set[str] = set()
    extra: list[str] = []
    for name, lines in sections:
        if name.casefold() != "mitm":
            continue
        for line in _trim_blank(lines):
            stripped = line.strip()
            key, separator, value = stripped.partition("=")
            if separator and key.strip().lower() == "hostname":
                for host in value.split(","):
                    host = host.strip()
                    if host and host.casefold() not in seen:
                        hosts.append(host)
                        seen.add(host.casefold())
            elif stripped and not stripped.startswith("#"):
                extra.append(line)
    for host in LOCAL_MITM_HOSTS:
        if host.casefold() not in seen:
            hosts.append(host)
            seen.add(host.casefold())
    return hosts, extra


def patch_plugin(text: str, *, base_url: str, date: str | None = None) -> str:
    header, body = parse_header(text)
    if not header:
        raise ValueError("DragonRead: plugin header missing")
    preamble, sections = _parse_sections(body)

    rule_lines: list[str] = []
    found_rule = False
    for name, lines in sections:
        if name.casefold() == "rule":
            found_rule = True
            rule_lines.extend(_trim_blank(lines))
    if not found_rule:
        raise ValueError("DragonRead: [Rule] section missing")
    rule_lines = [
        line
        for line in rule_lines
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not rule_lines:
        raise ValueError("DragonRead: [Rule] section empty")
    seen_rules = {line.strip() for line in rule_lines}
    for local_rule in LOCAL_RULES:
        if local_rule not in seen_rules:
            rule_lines.append(local_rule)
            seen_rules.add(local_rule)

    upstream_script_lines: list[str] = []
    other_sections: list[str] = []
    repatch = AUTHOR_ADDITION in header.get("author", "")
    for name, lines in sections:
        if name.casefold() == "script":
            upstream_script_lines.extend(
                line
                for line in _trim_blank(lines)
                if line.strip()
                and not line.lstrip().startswith("#")
                and not (repatch and _is_local_script_line(line))
            )
        elif name.casefold() in {"rule", "argument", "mitm"}:
            continue
        else:
            trimmed = _clean_lines("\n".join(lines))
            block = f"[{name}]"
            if trimmed:
                block += "\n" + "\n".join(trimmed)
            other_sections.append(block)

    header = dict(header)
    author = header.get("author", "").strip()
    if not author:
        header["author"] = AUTHOR_ADDITION
    elif AUTHOR_ADDITION not in author:
        header["author"] = f"{author}, {AUTHOR_ADDITION}"
    header["date"] = date or header.get("date") or now_beijing()

    hosts, mitm_extra = _mitm_hosts(sections)
    mitm_lines = ["[Mitm]", f"hostname = {', '.join(hosts)}"]
    mitm_lines.extend(mitm_extra)

    intro = ""
    preamble_lines = [
        line
        for line in _trim_blank(preamble)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if preamble_lines:
        intro = "\n".join(preamble_lines).strip()

    argument_lines = _merge_arguments(sections)
    argument_block = "\n".join(["[Argument]", *argument_lines])

    rule_block = "\n".join(["[Rule]", *rule_lines])
    blocks = [
        block
        for block in (
            intro,
            argument_block,
            rule_block,
            _script_block(base_url, upstream_script_lines),
            "\n".join(mitm_lines),
            *other_sections,
        )
        if block
    ]
    return reorder_header(header, "\n\n".join(blocks) + "\n")


def build_dragonread(
    upstream_plugin: str,
    *,
    base_url: str,
    script_sha256: str = "",
    previous_script_sha256: str | None = None,
    local_plugin: str | None = None,
    date: str | None = None,
) -> DragonReadResult:
    provisional = patch_plugin(
        upstream_plugin, base_url=base_url, date="1970-01-01 00:00:00"
    )
    local_text = local_plugin.replace("\r\n", "\n") if local_plugin else local_plugin
    script_changed = bool(
        script_sha256 and script_sha256 != (previous_script_sha256 or "")
    )
    if (
        local_text
        and not script_changed
        and _strip_date(local_text) == _strip_date(provisional)
    ):
        local_date = parse_header(local_text)[0].get("date", "")
        return DragonReadResult(local_text.encode(), local_date, False)
    stamp = date or now_beijing()
    plugin = patch_plugin(upstream_plugin, base_url=base_url, date=stamp)
    return DragonReadResult(plugin.encode(), stamp, True)


def write_dragonread(
    root: Path,
    result: DragonReadResult,
    script: bytes,
    *,
    update_script: bool = False,
) -> dict:
    script_path = root / SCRIPT_FILE
    if not script_path.is_file():
        raise RuntimeError(f"DragonRead: local script missing: {SCRIPT_FILE}")
    script = script.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    fields = _script_fields(script)
    plugin_path = root / PLUGIN_FILE
    plugin_path.parent.mkdir(parents=True, exist_ok=True)
    changes: list[tuple[Path, bytes]] = []
    try:
        old_script = script_path.read_bytes()
    except OSError:
        old_script = b""
    if update_script and old_script != script:
        changes.append((script_path, script))
    try:
        plugin_unchanged = plugin_path.read_bytes() == result.plugin
    except OSError:
        plugin_unchanged = False
    if not plugin_unchanged:
        changes.append((plugin_path, result.plugin))
    _replace_files(changes)
    return {
        "name": "DragonRead",
        "plugin": PLUGIN_FILE,
        "plugin_source": PLUGIN_URL,
        "date": result.date,
        "changed": result.changed,
        "sha256": sha256(result.plugin),
        "size": len(result.plugin),
        "scripts": [{
            "file": SCRIPT_FILE,
            **fields,
            "sha256": sha256(script),
            "size": len(script),
        }],
    }


def build_dragonread_mirror(root: Path, cache: HttpCache, base_url: str) -> dict:
    fetched = cache.fetch(PLUGIN_URL)
    if getattr(fetched, "stale", False):
        raise RuntimeError(f"DragonRead: upstream cache is stale: {PLUGIN_URL}")
    raw = fetched.data
    try:
        upstream = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"DragonRead: upstream is not UTF-8: {error}") from error
    script_path = root / SCRIPT_FILE
    if not script_path.is_file():
        raise RuntimeError(f"DragonRead: local script missing: {SCRIPT_FILE}")
    local_raw = script_path.read_bytes()
    try:
        local_script = local_raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"DragonRead: local script is not UTF-8: {error}") from error

    local_path = root / PLUGIN_FILE
    local = local_path.read_text(encoding="utf-8-sig") if local_path.exists() else None
    previous = _read_json(root / "Plugins" / "manifest.json").get("dragonread")
    previous_row = None
    previous_script_hash = None
    if isinstance(previous, dict):
        rows = previous.get("scripts")
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict) and row.get("file") == SCRIPT_FILE:
                    previous_row = row
                    candidate = row.get("sha256")
                    if isinstance(candidate, str) and candidate:
                        previous_script_hash = candidate
                    break
    try:
        synced = sync_version(local_script, previous_row)
    except ValueError as error:
        raise RuntimeError(f"DragonRead: {error}") from error
    script = synced.text.encode("utf-8")
    script_hash = sha256(script)

    result = build_dragonread(
        upstream,
        base_url=base_url,
        script_sha256=script_hash,
        previous_script_sha256=previous_script_hash,
        local_plugin=local,
    )
    return write_dragonread(
        root,
        result,
        script,
        update_script=synced.changed or local_raw != script,
    )
