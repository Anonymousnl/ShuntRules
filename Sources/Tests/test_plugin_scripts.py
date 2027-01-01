import hashlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from Sources.Core.plugin_merge import MERGED_HUB_OVERRIDES
from Sources.Core.plugins import LOCAL_OVERRIDES, LOCAL_PLUGINS

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGINS_DIR = REPO_ROOT / "Plugins"
SCRIPTS_DIR = PLUGINS_DIR / "Scripts"
BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"

NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const source = fs.readFileSync(payload.script, "utf8");
const results = [];

for (const scenario of payload.scenarios) {
  if (scenario.response && Array.isArray(scenario.response.bodyBytes)) {
    scenario.response.bodyBytes = new Uint8Array(scenario.response.bodyBytes);
  }
  const store = new Map(Object.entries(scenario.store || {}));
  const prefs = new Map(Object.entries(scenario.store || {}));
  const logs = [];
  const calls = [];
  const ctx = {
    console: { log: (...args) => logs.push(args.map((x) => String(x)).join(" ")) },
    $done: (value) => { calls.push(value === undefined ? null : value); },
    $request: scenario.request || { url: "" },
  };
  if (typeof TextDecoder !== "undefined" && !scenario.noTextDecoder) ctx.TextDecoder = TextDecoder;
  if (Object.prototype.hasOwnProperty.call(scenario, "argument")) ctx.$argument = scenario.argument;
  if (Object.prototype.hasOwnProperty.call(scenario, "response")) ctx.$response = scenario.response;
  if (scenario.loon) ctx.$loon = "Loon";
  if (scenario.qx) {
    ctx.$task = {};
    ctx.$prefs = {
      valueForKey: (k) => (prefs.has(k) ? prefs.get(k) : null),
      setValueForKey: (v, k) => { prefs.set(k, String(v)); return true; },
      removeValueForKey: (k) => { prefs.delete(k); return true; },
    };
  } else {
    ctx.$persistentStore = {
      read: (k) => (store.has(k) ? store.get(k) : null),
      write: (v, k) => {
        if (v === null || v === undefined) store.delete(k);
        else store.set(k, String(v));
        return true;
      },
    };
  }

  let error = null;
  try {
    const context = vm.createContext(ctx);
    new vm.Script(source, { filename: payload.script }).runInContext(context, { timeout: 6000 });
  } catch (err) {
    error = String((err && err.stack) || err);
  }
  const finalStore = {};
  const activeStore = scenario.qx ? prefs : store;
  for (const [k, v] of activeStore.entries()) finalStore[k] = v;
  results.push({ calls, logs, store: finalStore, error });
}
process.stdout.write(JSON.stringify(results));
"""


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _section(text: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^\[{re.escape(name)}\][ \t]*\r?\n(.*?)(?=^\[|\Z)",
        text,
    )
    if match is None:
        raise AssertionError(f"section {name} is missing")
    return match.group(1)


def _script_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in _section(text, "Script").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _header_fields(text: str) -> dict:
    header = {}
    for line in text.splitlines():
        if not line.startswith("#!"):
            break
        key, value = line[2:].split("=", 1)
        header[key] = value
    return header


def _rewrite_rules(text: str) -> list[tuple[str, str]]:
    rules = []
    for raw in _section(text, "Rewrite").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pattern, action = line.rsplit(None, 1)
        rules.append((pattern, action))
    return rules


def _rule_lines(text: str) -> list[str]:
    lines = []
    for raw in _section(text, "Rule").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def _mitm_hosts(text: str) -> set[str]:
    match = re.search(r"(?m)^hostname\s*=\s*(.+)$", text)
    if match is None:
        raise AssertionError("Mitm hostname line is missing")
    value = re.sub(r"^%APPEND%\s+", "", match.group(1).strip())
    return {item.strip() for item in value.split(",") if item.strip()}


def _local_manifest_row(file: str) -> dict:
    manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
    for row in manifest.get("local", []):
        if row.get("file") == file:
            return row
    raise AssertionError(f"manifest local row is missing: {file}")


def run_script(script_name: str, scenarios: list[dict]) -> list[dict]:
    script = SCRIPTS_DIR / script_name
    payload = json.dumps({"script": str(script), "scenarios": scenarios}, ensure_ascii=False)
    proc = subprocess.run(
        ["node", "-e", NODE_HARNESS],
        input=payload.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"node harness failed for {script_name}: {proc.stderr.decode('utf-8', 'replace')}"
        )
    results = json.loads(proc.stdout.decode("utf-8"))
    if len(results) != len(scenarios):
        raise AssertionError(f"expected {len(scenarios)} results, got {len(results)}")
    for index, result in enumerate(results):
        if result["error"]:
            raise AssertionError(f"scenario {index} failed: {result['error']}")
    return results


def _done(result: dict) -> dict:
    if len(result["calls"]) != 1:
        raise AssertionError(f"expected one $done call, got {result['calls']!r}")
    return result["calls"][0]


def _json_body(done: dict) -> dict:
    return json.loads(done["body"])


def _jd_response(url: str, body: object, *, argument: object = None) -> dict:
    scenario = {
        "request": {"url": url, "headers": {}},
        "response": {"body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)},
    }
    if argument is not None:
        scenario["argument"] = argument
    return scenario


class LocalPluginContractTests(unittest.TestCase):
    """Pin locally stored plugin wiring without touching plugin files."""

    def test_jdpure_lpx_uses_app_settings_without_arguments(self):
        text = (PLUGINS_DIR / "JDPure.lpx").read_text(encoding="utf-8")
        self.assertNotIn("[Argument]", text)
        self.assertNotIn("argument=[", text)

        lines = _script_lines(text)
        self.assertTrue(lines)
        script_urls = set()
        for line in lines:
            urls = re.findall(r"script-path=([^,\s]+)", line)
            self.assertEqual(len(urls), 1, line)
            script_urls.add(urls[0])
            self.assertNotIn("argument=", line)
        self.assertEqual(len(script_urls), 1)
        script_url = next(iter(script_urls))
        self.assertTrue(script_url.startswith(f"{BASE_URL}/Plugins/Scripts/"))
        script_name = script_url.rsplit("/", 1)[-1]
        self.assertEqual(script_name, "JDPure__hey__JDPure.js")
        script_text = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
        first_line = script_text.splitlines()[0]
        version_line = re.fullmatch(r'VERSION = "(v\d+)";', first_line)
        self.assertIsNotNone(version_line)
        self.assertTrue((SCRIPTS_DIR / script_name).is_file())

        header = {}
        for line in text.splitlines():
            if not line.startswith("#!"):
                break
            key, value = line[2:].split("=", 1)
            header[key] = value
        self.assertEqual(header["name"], "京东去广告")
        self.assertTrue(header["desc"])
        self.assertNotIn("Surge 模块", header["desc"])
        self.assertEqual(header["icon"], "https://hub.kelee.one/icons/app/JD.png")
        self.assertEqual(script_name, "JDPure__hey__JDPure.js")

    def test_dragonread_lpx_uses_sweliar_pro_merged_contract(self):
        text = (PLUGINS_DIR / "DragonRead_remove_ads.lpx").read_text(encoding="utf-8")
        self.assertIn("[Argument]", text)
        self.assertNotIn("argument=[", text)
        self.assertNotIn("DragonRead__local__DragonReadPure.js", text)
        self.assertNotIn("%APPEND%", text)
        self.assertIn(
            "block_commerce = switch, true, tag=拦截章末卡与底部Banner,", text
        )
        self.assertIn(
            "block_recommend = switch, true, tag=拦截书末猜你喜欢,", text
        )
        self.assertIn(
            "block_inspire = switch, false, tag=拦截激励视频接口,", text
        )

        rules = _rule_lines(text)
        self.assertEqual(len(rules), 125)
        rewrites = _rewrite_rules(text)
        self.assertEqual(len(rewrites), 11)

        lines = _script_lines(text)
        self.assertEqual(len(lines), 8)
        script_url = f"{BASE_URL}/Plugins/Scripts/DragonRead__sweliar__empty_ad.js"
        for line in lines:
            urls = [
                legacy or current
                for legacy, current in re.findall(
                    r'script-path=([^,\s]+)|script\("([^"]+)"', line
                )
            ]
            self.assertEqual(urls, [script_url], line)
            self.assertNotIn("argument=", line)
        self.assertTrue((SCRIPTS_DIR / "DragonRead__sweliar__empty_ad.js").is_file())

        hosts = _mitm_hosts(text)
        self.assertEqual(
            hosts,
            {
                "ad.zijieapi.com",
                "ib.snssdk.com",
                "reading.snssdk.com",
                "fqnovelpic.com",
                "*.fqnovelpic.com",
                "ads3-normal*.zijieapi.com",
                "ads5-normal*.zijieapi.com",
                "*-ad-sign.byteimg.com",
                "*mgsdk-sign.byteimg.com",
                "*luckycat.byteimg.com",
                "dailygn.com",
                "*.dailygn.com",
                "*.pglstatp-toutiao.com",
                "*.pangolin-sdk-toutiao.com",
                "*.pangolin-sdk-toutiao-b.com",
                "api-access.pangolin-sdk-toutiao1.com",
                "api-access.pangolin-sdk-toutiao2.com",
                "api-access.pangolin-sdk-toutiao3.com",
                "api-access.pangolin-sdk-toutiao4.com",
                "api-access.pangolin-sdk-toutiao5.com",
                "*-reading-ad.qznovelvod.com",
            },
        )

    def _assert_local_manifest_row(
        self, plugin_name: str, header: dict, scripts: list[str]
    ) -> None:
        row = _local_manifest_row(f"Plugins/{plugin_name}")
        self.assertEqual(row["name"], header["name"])
        self.assertEqual(row["desc"], header["desc"])
        self.assertEqual(row["icon"], header["icon"])
        self.assertEqual(row["date"], header["date"])
        self.assertEqual(row["source"], "local")
        payload = _lf_bytes(PLUGINS_DIR / plugin_name)
        self.assertEqual(row["sha256"], _sha256(payload))
        self.assertEqual(row["size"], len(payload))
        self.assertEqual(
            [item["file"] for item in row.get("scripts", [])],
            [f"Plugins/Scripts/{name}" for name in scripts],
        )
        for item in row.get("scripts", []):
            script = REPO_ROOT / item["file"]
            self.assertTrue(script.is_file(), item["file"])
            script_payload = _lf_bytes(script)
            self.assertEqual(item["sha256"], _sha256(script_payload), item["file"])
            self.assertEqual(item["size"], len(script_payload), item["file"])
            script_text = script_payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', script_text.splitlines()[0])
            if version is not None:
                self.assertEqual(item["version"], version.group(1), item["file"])
                self.assertEqual(
                    item["body_sha256"],
                    _sha256(script_text.partition("\n")[2].encode("utf-8")),
                    item["file"],
                )

    def _assert_local_header(self, text: str, name: str) -> dict:
        header = _header_fields(text)
        self.assertEqual(header["name"], name)
        self.assertRegex(header["date"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        icon_prefix = f"{BASE_URL}/"
        self.assertTrue(header["icon"].startswith(icon_prefix), header["icon"])
        self.assertTrue((REPO_ROOT / header["icon"][len(icon_prefix):]).is_file())
        return header

    def test_camscanner_lpx_wires_rewrite_script_and_mitm(self):
        text = (PLUGINS_DIR / "CamScanner_unlock.lpx").read_text(encoding="utf-8")
        header = self._assert_local_header(text, "扫描全能王会员")

        rewrites = _rewrite_rules(text)
        self.assertEqual(len(rewrites), 1)
        pattern, action = rewrites[0]
        self.assertEqual(action, "reject-dict")
        rewrite = re.compile(pattern)
        for url in (
            "https://api.intsig.net/user/cs/operating/app/get_startpic/",
            "https://api.intsig.net/user/cs/operating/app/get_startpic",
            "https://api.intsig.net/user/cs/operating/app/get_startpic/?ip=1",
        ):
            self.assertRegex(url, rewrite)
        self.assertNotRegex(
            "https://api.intsig.net/user/cs/operating/app/get_startpic2/", rewrite
        )

        lines = _script_lines(text)
        self.assertEqual(len(lines), 1)
        line = lines[0]
        self.assertTrue(line.startswith("http-response "), line)
        self.assertEqual(
            re.findall(r"script-path=([^,\s]+)", line),
            [f"{BASE_URL}/Plugins/Scripts/CamScanner__local__CamScanner.js"],
        )
        self.assertIn("requires-body=true", line)
        self.assertNotIn("argument=", line)
        script_match = re.match(r"^http-response\s+(\S+)\s+script-path=", line)
        self.assertIsNotNone(script_match)
        script_regex = re.compile(script_match.group(1))
        for url in (
            "https://api.intsig.net/user/cs/purchase/cs/query_property?x=1",
            "https://api.intsig.net/purchase/cs/query_property",
            "https://api.intsig.net/user/cs/queryProperty?x=1",
            "https://api.intsig.net/user/cs/queryproperty?x=1",
            "https://api.intsig.net/user/cs/QUERY_PROPERTY?x=1",
            "https://api.intsig.net/user/cs/getPrivilegeItem?x=1",
            "https://api.intsig.net/user/cs/getPrivilegeItem/?x=1",
            "https://api.intsig.net/user/cs/GetPrivilegeItem?x=1",
            "https://api.intsig.net:443/profile",
            "https://api.camscanner.com/v2/profile?x=1",
        ):
            self.assertRegex(url, script_regex)
        for url in (
            "https://api.intsig.net/other?next=/queryProperty",
            "https://api.intsig.net/other?next=/v2/profile",
            "https://evilcamscanner.com/user/profile",
            "https://api.intsig.net/user/cs/query_property/extra",
            "https://api.intsig.net/user/cs/queryProperty_extra?x=1",
            "https://api.intsig.net/apis/upload/image",
            "https://api.camscanner.com/v2/settings?x=1",
        ):
            self.assertNotRegex(url, script_regex)
        self.assertTrue((SCRIPTS_DIR / "CamScanner__local__CamScanner.js").is_file())
        self.assertTrue({"*.camscanner.com", "*.intsig.net"} <= _mitm_hosts(text))

        self._assert_local_manifest_row(
            "CamScanner_unlock.lpx", header, ["CamScanner__local__CamScanner.js"]
        )

    def test_local_plugin_scripts_have_no_leading_comments(self):
        scripts = set()
        # 合并插件与淘宝模板引用的上游 JS 按原文镜像，允许保留上游头部注释。
        local_maintained = (LOCAL_PLUGINS | LOCAL_OVERRIDES) - MERGED_HUB_OVERRIDES
        for name in sorted(local_maintained):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            scripts.update(re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text))
        self.assertTrue(scripts)
        for name in sorted(scripts):
            if "__keli__" in name:
                continue
            text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines and lines[0].strip(), name)
            self.assertFalse(lines[0].lstrip().startswith(("//", "/*")), name)

    def test_local_plugins_have_no_comments_or_inner_blank_lines(self):
        for name in ("CamScanner__local__CamScanner.js",):
            text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, name)
            for line in lines:
                self.assertTrue(line.strip(), f"{name}: blank line")
                self.assertFalse(
                    line.lstrip().startswith(("//", "/*")),
                    f"{name}: {line}",
                )
        for name in (
            "CamScanner_unlock.lpx",
            "Watermark_remove_ads.lpx",
        ):
            lines = (PLUGINS_DIR / name).read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                if line.startswith("#!"):
                    continue
                if line.lstrip().startswith("#"):
                    self.fail(f"{name}:{index + 1}: {line}")
                if line.strip():
                    continue
                following = next(
                    (item.strip() for item in lines[index + 1 :] if item.strip()),
                    "",
                )
                self.assertTrue(
                    following.startswith("[") and following.endswith("]"),
                    f"{name}:{index + 1}: blank line inside section",
                )

    def test_local_plugin_scripts_declare_versions(self):
        manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
        rows = {}
        for container in [*manifest.get("local", [])]:
            for item in container.get("scripts", []):
                rows[item["file"]] = item
        for name in ("JDPure__hey__JDPure.js", "CamScanner__local__CamScanner.js"):
            with self.subTest(script=name):
                text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
                match = re.fullmatch(r'VERSION = "(v\d+)";', text.splitlines()[0])
                self.assertIsNotNone(match)
                if name == "JDPure__hey__JDPure.js":
                    continue
                row = rows[f"Plugins/Scripts/{name}"]
                self.assertEqual(row["version"], match.group(1))
                body = text.partition("\n")[2]
                self.assertEqual(
                    row["body_sha256"],
                    _sha256(body.encode("utf-8")),
                )

    def test_local_plugin_script_urls_have_no_version_query(self):
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            urls = re.findall(r'script-path=([^,\s]+)|script\("([^"]+)"', text)
            for legacy, current in urls:
                url = legacy or current
                if "Plugins/Scripts/" in url:
                    with self.subTest(plugin=name, url=url):
                        self.assertNotIn("?", url)

    def test_local_plugins_have_no_legacy_fqpure_reference(self):
        files = set()
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            files.add(path)
            text = path.read_text(encoding="utf-8")
            for script in re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text):
                script_path = SCRIPTS_DIR / script
                if script_path.is_file():
                    files.add(script_path)
        self.assertTrue(files)
        for path in sorted(files):
            with self.subTest(file=path.name):
                self.assertNotIn("fqpure", path.read_text(encoding="utf-8").casefold())

    def test_watermark_lpx_rules_rewrites_and_mitm(self):
        text = (PLUGINS_DIR / "Watermark_remove_ads.lpx").read_text(encoding="utf-8")
        header = self._assert_local_header(text, "今日水印相机去广告")
        self.assertNotIn("[Script]", text)

        lines = _rule_lines(text)
        expected_rules = {
            "DOMAIN,ad.xhey.top,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao-b.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-sdk-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-sdk-toutiao-b.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao1.com,REJECT",
            "DOMAIN-SUFFIX,pangolin-sdk-toutiao-b.com,REJECT",
            "DOMAIN-KEYWORD,ad-sign.byteimg.com,REJECT",
            "DOMAIN-KEYWORD,-ad.douyinvod.com,REJECT",
            "AND,((DOMAIN,ad.xhey.top),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pglstatp-sdk-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao1.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao-b.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangle.cn),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN,api.sogaha.cn),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-KEYWORD,ad-sign.byteimg.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-KEYWORD,-ad.douyinvod.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
        }
        self.assertEqual(len(lines), len(expected_rules))
        self.assertEqual(set(lines), expected_rules)
        quic_rules = [line for line in lines if line.startswith("AND,")]
        self.assertEqual(len(quic_rules), 12)
        self.assertEqual(lines, quic_rules + [line for line in lines if not line.startswith("AND,")])
        self.assertEqual(header["loon_version"], "3.5.1(998)")

        rewrites = _rewrite_rules(text)
        self.assertEqual(
            [action for _, action in rewrites],
            ["reject-dict", "reject-200"],
        )
        sogaha, pangle = (re.compile(pattern) for pattern, _ in rewrites)
        for url in (
            "https://api.sogaha.cn/ssp/ad/",
            "https://api.sogaha.cn/ssp/ad",
            "https://api.sogaha.cn/ssp/ad?ip=1",
        ):
            self.assertRegex(url, sogaha)
        self.assertNotRegex("https://api.sogaha.cn/ssp/ad2/", sogaha)

        for url in (
            "https://p3.pangle.cn/ad/x",
            "https://p3.pangle.cn/ad",
            "https://p3.pangle.cn/ad?x=1",
            "https://p3.pangle.cn/api/ad/x",
            "https://p3.pangle.cn/material/x",
            "https://p3.pangle.cn/splash/x",
        ):
            self.assertRegex(url, pangle)
        for url in (
            "https://p3.pangle.cn/other",
            "https://p3.pangle.cn/adventure",
            "https://p3.pangle.cn/materialX",
            "https://p3.pangle.cn/splash_extra",
            "https://p3xpangleYcn/ad/x",
            "https://p3.pangleXcn/ad/x",
        ):
            self.assertNotRegex(url, pangle)

        hosts = _mitm_hosts(text)
        self.assertEqual(hosts, {"*.pangle.cn", "api.sogaha.cn"})

        self._assert_local_manifest_row("Watermark_remove_ads.lpx", header, [])

    def test_manifest_metadata_matches_jdpure_and_dragonread_files(self):
        manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
        jdpure = manifest["jdpure"]
        plugin = REPO_ROOT / jdpure["plugin"]
        self.assertEqual(jdpure["plugin"], "Plugins/JDPure.lpx")
        self.assertEqual(jdpure["sha256"], _sha256(_lf_bytes(plugin)))
        self.assertEqual(jdpure["size"], len(_lf_bytes(plugin)))
        self.assertTrue(jdpure["scripts"])
        lpx_text = plugin.read_text(encoding="utf-8")
        date_match = re.search(r"(?m)^#!date=(.+)$", lpx_text)
        self.assertIsNotNone(date_match)
        self.assertEqual(jdpure["date"], date_match.group(1).strip())
        referenced = re.findall(r"Plugins/Scripts/(JDPure__hey__JDPure\.js)", lpx_text)
        self.assertTrue(referenced)
        self.assertEqual(
            [row["file"] for row in jdpure["scripts"]],
            [f"Plugins/Scripts/{name}" for name in sorted(set(referenced))],
        )
        for row in jdpure["scripts"]:
            script_path = REPO_ROOT / row["file"]
            self.assertTrue(script_path.is_file(), row["file"])
            payload = _lf_bytes(script_path)
            self.assertEqual(row["sha256"], _sha256(payload), row["file"])
            self.assertEqual(row["size"], len(payload), row["file"])
            self.assertRegex(row["source"], r"/JDPure\.v\d+\.js$")

        dragonread = next(
            row
            for row in manifest["merged"]
            if row["file"] == "Plugins/DragonRead_remove_ads.lpx"
        )
        self.assertEqual(dragonread["name"], "番茄小说去广告")
        self.assertEqual(dragonread["kind"], "merged")
        self.assertEqual(
            dragonread["primary"],
            "https://raw.githubusercontent.com/sweliar/loon-fanqie-adblock/main/FanqieNovel_AdBlock_Pro.lpx",
        )
        self.assertEqual(
            dragonread["templates"],
            ["https://hub.kelee.one/plugins/DragonRead_remove_ads.lpx"],
        )
        plugin = REPO_ROOT / dragonread["file"]
        payload = _lf_bytes(plugin)
        self.assertEqual(dragonread["sha256"], _sha256(payload))
        self.assertEqual(dragonread["size"], len(payload))
        date_match = re.search(r"(?m)^#!date=(.+)$", payload.decode("utf-8"))
        self.assertIsNotNone(date_match)
        self.assertEqual(dragonread["date"], date_match.group(1).strip())
        self.assertEqual(
            [row["file"] for row in dragonread["scripts"]],
            ["Plugins/Scripts/DragonRead__sweliar__empty_ad.js"],
        )
        for row in dragonread["scripts"]:
            script_path = REPO_ROOT / row["file"]
            self.assertTrue(script_path.is_file(), row["file"])
            script_payload = _lf_bytes(script_path)
            self.assertEqual(row["sha256"], _sha256(script_payload), row["file"])
            self.assertEqual(row["size"], len(script_payload), row["file"])
            self.assertEqual(
                row["source"],
                "https://raw.githubusercontent.com/sweliar/loon-fanqie-adblock/main/scripts/empty_ad.js",
            )
            self.assertNotIn("version", row)

        snapshot = json.loads(
            (PLUGINS_DIR / "hub-manifest.json").read_text(encoding="utf-8")
        )
        row = next(
            item for item in snapshot["plugins"]
            if item["file"] == "Plugins/DragonRead_remove_ads.lpx"
        )
        plugin = PLUGINS_DIR / "DragonRead_remove_ads.lpx"
        self.assertEqual(row["sha256"], _sha256(_lf_bytes(plugin)))
        self.assertEqual(row["size"], len(_lf_bytes(plugin)))
        self.assertEqual(row["date"], dragonread["date"])
        self.assertEqual(
            [item["file"] for item in row["scripts"]],
            ["Plugins/Scripts/DragonRead__sweliar__empty_ad.js"],
        )
        for script in row["scripts"]:
            script_path = REPO_ROOT / script["file"]
            payload = _lf_bytes(script_path)
            self.assertEqual(script["sha256"], _sha256(payload))
            self.assertEqual(script["size"], len(payload))
            self.assertNotIn("version", script)


class CamScannerScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    @staticmethod
    def _response(url: str, body: object, *, status: object = 200, qx: bool = False) -> dict:
        scenario = {
            "request": {"url": url},
            "response": {
                "status": status,
                "body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False),
            },
        }
        if qx:
            scenario["qx"] = True
        return scenario

    def test_query_property_merges_vip_and_balances(self):
        url = "https://api.intsig.net/user/cs/purchase/cs/query_property?x=1"
        body = {
            "code": 0,
            "msg": "ok",
            "data": {
                "nickname": "keep",
                "psnl_vip_property": {"svip": 0, "grade": 0, "keep": "yes"},
                "fax_balance": "0",
                "ocr_balance": 0,
                "other": {"x": 1},
            },
        }
        object_scenario = {
            "request": {"url": url},
            "response": {
                "status": 200,
                "body": {"code": 0, "data": {"svip": 0}},
            },
        }
        scenarios = [
            self._response(url, body),
            self._response(
                "https://api.intsig.net/purchase/cs/query_property",
                "\ufeff" + json.dumps({"data": {"psnl_vip_property": {"svip": 0}}}, ensure_ascii=False),
            ),
            object_scenario,
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)

        done = _done(results[0])
        self.assertEqual(set(done), {"body"})
        out = _json_body(done)
        self.assertEqual(out["code"], 0)
        self.assertEqual(out["msg"], "ok")
        data = out["data"]
        self.assertEqual(data["nickname"], "keep")
        self.assertEqual(data["other"], {"x": 1})
        vip = data["psnl_vip_property"]
        self.assertEqual(vip["keep"], "yes")
        self.assertEqual(vip["svip"], 1)
        self.assertEqual(vip["vip_type"], "svip")
        self.assertEqual(vip["grade"], 2)
        self.assertEqual(vip["group1_paid"], 1)
        self.assertEqual(vip["group2_paid"], 0)
        self.assertTrue(vip["auto_renewal"])
        self.assertEqual(vip["expiry"], 4092599349)
        self.assertEqual(vip["nxt_renew_tm"], "4092599349")
        self.assertEqual(vip["level_info"], {"level": 1, "days": 1, "end_days": 30})
        self.assertEqual(
            vip["vip_level_info"],
            {"score": 0, "level": 0, "next_score": 1, "start_score": 0, "create_time": 0},
        )
        for key, expected in {
            "fax_balance": "99999",
            "used_points": "99999",
            "points": "99999",
            "pdfword_balance": "100010",
            "bookmode_balance": 100010,
            "immt_expy_points": "99999",
            "ocr_balance": 99999,
            "no_login_ocr_balance": 99999,
            "CamScanner_RoadMap": 100000,
        }.items():
            self.assertEqual(data[key], expected, key)

        bom = _json_body(_done(results[1]))["data"]
        self.assertEqual(bom["psnl_vip_property"]["svip"], 1)
        self.assertEqual(bom["points"], "99999")

        parsed = _json_body(_done(results[2]))["data"]
        self.assertEqual(parsed["svip"], 0)
        self.assertEqual(parsed["psnl_vip_property"]["svip"], 1)
        self.assertEqual(parsed["ocr_balance"], 99999)

    def test_path_segment_boundaries_and_response_url_precedence(self):
        scenarios = [
            self._response(
                "https://api.intsig.net/user/cs/queryProperty_extra?x=1",
                {"data": {"ar_property": {"svip": 0, "ar_keep": 1}}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/purchase/cs/query_property_extra?x=1",
                {"data": {"nickname": "keep"}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/getPrivilegeItem_extra?x=1",
                {"data": {"uid": 7}},
            ),
            {
                "request": {"url": "https://api.intsig.net/other"},
                "response": {
                    "url": "https://api.intsig.net/user/cs/queryProperty?x=1",
                    "status": 200,
                    "body": json.dumps(
                        {"data": {"psnl_vip_property": {"svip": 0}}}
                    ),
                },
            },
            self._response(
                "https://api.intsig.net/user/cs/purchase/cs/query_property/extra?x=1",
                {"data": {"psnl_vip_property": {"svip": 0}}},
            ),
            self._response(
                "https://api.intsig.net/user/cs/getPrivilegeItem/extra?x=1",
                {"data": {"uid": 7}},
            ),
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)
        for result in results[:3] + results[5:]:
            self.assertEqual(_done(result), {})
        changed = _json_body(_done(results[3]))["data"]
        self.assertEqual(changed["psnl_vip_property"]["svip"], 1)
        generic = _json_body(_done(results[4]))["data"]
        self.assertEqual(generic["psnl_vip_property"]["svip"], 1)
        self.assertNotIn("fax_balance", generic)

    def test_query_property_v2_branches_and_query_string_guard(self):
        url = "https://api.intsig.net/user/cs/queryProperty?x=1"
        nested = {
            "data": {
                "ar_property": {
                    "psnl_vip_property": {"svip": 0, "keep": "ar"},
                    "ar_keep": 1,
                },
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        top = {
            "data": {
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        ar_only = {"data": {"ar_property": {"ar_keep": 1}, "other": 2}}
        ar_without_nested = {
            "data": {
                "ar_property": {"ar_keep": 1},
                "psnl_vip_property": {"svip": 0, "keep": "top"},
                "other": 2,
            }
        }
        empty = {"data": {"other": 2}}
        spoof = {
            "request": {"url": "https://api.intsig.net/other?next=/queryProperty"},
            "response": {
                "status": 200,
                "body": json.dumps(
                    {"data": {"ar_property": {"psnl_vip_property": {"svip": 0}}}}
                ),
            },
        }
        scenarios = [
            self._response(url, nested),
            self._response(url, top),
            self._response(url, ar_only),
            self._response(url, empty),
            self._response(url, ar_without_nested),
            spoof,
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)

        nested_out = _json_body(_done(results[0]))["data"]
        vip = nested_out["ar_property"]["psnl_vip_property"]
        self.assertEqual(vip["keep"], "ar")
        self.assertEqual(vip["svip"], 1)
        self.assertEqual(nested_out["ar_property"]["ar_keep"], 1)
        self.assertEqual(nested_out["psnl_vip_property"], {"svip": 0, "keep": "top"})
        self.assertEqual(nested_out["other"], 2)

        top_out = _json_body(_done(results[1]))["data"]
        self.assertEqual(top_out["psnl_vip_property"]["keep"], "top")
        self.assertEqual(top_out["psnl_vip_property"]["svip"], 1)
        self.assertEqual(top_out["other"], 2)
        self.assertNotIn("fax_balance", top_out)

        ar_out = _json_body(_done(results[2]))["data"]
        self.assertEqual(ar_out["ar_property"]["ar_keep"], 1)
        self.assertEqual(ar_out["ar_property"]["psnl_vip_property"]["svip"], 1)
        self.assertEqual(ar_out["other"], 2)

        self.assertEqual(_done(results[3]), {})
        ar_without_nested_out = _json_body(_done(results[4]))["data"]
        self.assertEqual(ar_without_nested_out["ar_property"], {"ar_keep": 1})
        self.assertEqual(ar_without_nested_out["psnl_vip_property"]["keep"], "top")
        self.assertEqual(ar_without_nested_out["psnl_vip_property"]["svip"], 1)
        self.assertEqual(ar_without_nested_out["other"], 2)
        self.assertNotIn("fax_balance", ar_without_nested_out)
        self.assertEqual(_done(results[5]), {})

    def test_get_privilege_item_merges_groups_and_preserves_unrelated_data(self):
        url = "https://api.intsig.net/user/cs/getPrivilegeItem?x=1"
        body = {
            "code": 0,
            "data": {
                "uid": 7,
                "other": "keep",
                "data": {
                    "custom": [{"balance": 1, "item": "Keep"}],
                    "document": [
                        {"balance": 0, "item": "Old"},
                        {"balance": 0, "item": "CamScanner_Pic2pdf"},
                    ],
                },
            },
        }
        spoof = {
            "request": {"url": "https://api.intsig.net/user/profile?next=/getPrivilegeItem"},
            "response": {
                "status": 200,
                "body": json.dumps({"data": {"uid": 7, "data": {"custom": []}}}),
            },
        }
        scenarios = [
            self._response(url, body),
            self._response(url, {"data": {"uid": 8}}),
            spoof,
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)

        out = _json_body(_done(results[0]))
        self.assertEqual(out["code"], 0)
        data = out["data"]
        self.assertEqual(data["uid"], 7)
        self.assertEqual(data["other"], "keep")
        groups = data["data"]
        self.assertEqual(groups["custom"], [{"balance": 1, "item": "Keep"}])
        self.assertEqual(len(groups["document"]), 9)
        self.assertEqual(groups["document"][0], {"balance": -1, "item": "CamScanner_Pic2pdf"})
        self.assertEqual(
            groups["document"][7],
            {"balance": 99999, "item": "CamScanner_Intellect_Erase"},
        )
        self.assertEqual(groups["document"][8], {"balance": 0, "item": "Old"})
        self.assertEqual(
            sum(1 for item in groups["document"] if item["item"] == "CamScanner_Pic2pdf"),
            1,
        )
        self.assertEqual(len(groups["transfer"]), 4)
        self.assertEqual(len(groups["other"]), 6)
        self.assertEqual(len(groups["scaner"]), 7)
        self.assertEqual(groups["pure"], [{"balance": -1, "item": "CamScanner_IP_REMOVEAD"}])
        self.assertIn({"balance": -1, "item": "CamScanner_HDScan"}, groups["scaner"])
        self.assertIn({"balance": 99999, "item": "CamScanner_CloudOCR"}, groups["transfer"])

        fallback = _json_body(_done(results[1]))["data"]
        self.assertEqual(fallback["uid"], 8)
        self.assertEqual(len(fallback["data"]["document"]), 8)

        self.assertEqual(_done(results[2]), {})

    def test_generic_merge_status_and_malformed_body_passthrough(self):
        vip_url = "https://api.camscanner.com/v2/profile?x=1"
        generic_body = {
            "data": {
                "psnl_vip_property": {"svip": 0, "keep": "yes"},
                "other": 1,
            }
        }
        target_url = "https://api.intsig.net/purchase/cs/query_property"
        valid_body = {"data": {"psnl_vip_property": {"svip": 0}}}
        nested_generic = {
            "data": {
                "ar_property": {
                    "psnl_vip_property": {"svip": 0, "keep": "ar"},
                    "ar_keep": 1,
                },
                "other": 1,
            }
        }
        scenarios = [
            self._response(vip_url, generic_body),
            self._response(vip_url, {"data": {"other": 1}}),
            self._response(vip_url, {"data": {"note": "psnl_vip_property"}}),
            self._response(vip_url, '{"data":{"psnl_vip_property":'),
            self._response(target_url, "<html>not json</html>"),
            self._response(target_url, [{"data": {"psnl_vip_property": {"svip": 0}}}]),
            self._response(target_url, {"code": 0}),
            self._response(target_url, ""),
            {"request": {"url": target_url}, "response": {"status": 200}},
            {
                "request": {"url": target_url},
                "response": {"status": 500, "body": json.dumps(valid_body)},
            },
            {
                "request": {"url": target_url},
                "response": {"status": "HTTP/1.1 502 Bad Gateway", "body": json.dumps(valid_body)},
            },
            {
                "request": {"url": target_url},
                "response": {"status": "HTTP/1.1 200 OK", "body": json.dumps(valid_body)},
            },
            {"request": {"url": target_url}},
            self._response(vip_url, nested_generic),
            self._response(vip_url, {"data": {"ar_property": {"ar_keep": 1}}}),
            self._response("https://api.intsig.net/profile?x=1", generic_body),
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)

        generic = _json_body(_done(results[0]))["data"]
        self.assertEqual(generic["psnl_vip_property"]["keep"], "yes")
        self.assertEqual(generic["psnl_vip_property"]["svip"], 1)
        self.assertEqual(generic["other"], 1)
        self.assertNotIn("fax_balance", generic)

        for index, result in enumerate(results[1:11], start=1):
            with self.subTest(scenario=index):
                self.assertEqual(_done(result), {})

        ok = _json_body(_done(results[11]))["data"]
        self.assertEqual(ok["psnl_vip_property"]["svip"], 1)
        self.assertEqual(_done(results[12]), {})
        nested = _json_body(_done(results[13]))["data"]
        self.assertEqual(nested["ar_property"]["psnl_vip_property"]["keep"], "ar")
        self.assertEqual(nested["ar_property"]["psnl_vip_property"]["svip"], 1)
        self.assertEqual(nested["ar_property"]["ar_keep"], 1)
        self.assertEqual(nested["other"], 1)
        self.assertEqual(_done(results[14]), {})
        root_profile = _json_body(_done(results[15]))["data"]
        self.assertEqual(root_profile["psnl_vip_property"]["svip"], 1)
        self.assertEqual(root_profile["other"], 1)

    def test_qx_body_bytes_are_decoded(self):
        url = "https://api.intsig.net/purchase/cs/query_property"
        payload = b"\xef\xbb\xbf" + json.dumps(
            {"data": {"nickname": "扫描", "psnl_vip_property": {"svip": 0}}},
            ensure_ascii=False,
        ).encode("utf-8")
        scenario = {
            "request": {"url": url},
            "qx": True,
            "response": {"status": "HTTP/1.1 200 OK", "bodyBytes": list(payload)},
        }
        fallback = {
            "request": {"url": url},
            "qx": True,
            "noTextDecoder": True,
            "response": {"status": "HTTP/1.1 200 OK", "bodyBytes": list(payload)},
        }
        empty_body = {
            "request": {"url": url},
            "qx": True,
            "response": {
                "status": "HTTP/1.1 200 OK",
                "body": [],
                "bodyBytes": list(payload),
            },
        }
        results = run_script("CamScanner__local__CamScanner.js", [scenario, fallback, empty_body])
        for result in results:
            done = _done(result)
            self.assertEqual(set(done), {"body"})
            data = _json_body(done)["data"]
            self.assertEqual(data["nickname"], "扫描")
            self.assertEqual(data["psnl_vip_property"]["svip"], 1)
            self.assertEqual(data["points"], "99999")

    def test_login_and_auth_paths_and_queries_are_passed_through(self):
        body = {"data": {"psnl_vip_property": {"svip": 0}, "nickname": "keep"}}
        urls = [
            "https://api.intsig.net/user/login/profile",
            "https://api.intsig.net/user/passport/query_property",
            "https://api.intsig.net/auth/queryProperty?x=1",
            "https://api.intsig.net/user/sso/getPrivilegeItem",
            "https://api.intsig.net/oauth/token/profile?x=1",
            "https://api.intsig.net/user/loginCheck/profile",
            "https://api.intsig.net/user/passportLogin/query_property",
            "https://api.intsig.net/oauth2/queryProperty?x=1",
            "https://api.intsig.net/user/authenticate/getPrivilegeItem",
            "https://api.intsig.net/user/signout/profile",
            "https://api.intsig.net/user/profile?need_login=1",
            "https://api.intsig.net/user/profile?logout=1",
            "https://api.intsig.net/purchase/cs/query_property?isNeedLogin=true",
            "https://api.intsig.net/user/profile?auth%5Ftoken=abc",
        ]
        scenarios = [self._response(url, body) for url in urls]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)
        for result in results:
            self.assertEqual(_done(result), {})

    def test_query_property_matches_any_path_suffix_and_normal_queries(self):
        urls = [
            "https://api.intsig.net/vip/query_property?x=1",
            "https://api.camscanner.com/v2/QUERY_PROPERTY",
            "https://api.intsig.net/user/cs/query_property/",
            "https://api.intsig.net/vip/query_property?access_token=abc",
        ]
        scenarios = [
            self._response(url, {"data": {"nickname": "keep"}}) for url in urls
        ]
        results = run_script("CamScanner__local__CamScanner.js", scenarios)
        for result in results:
            data = _json_body(_done(result))["data"]
            self.assertEqual(data["nickname"], "keep")
            self.assertEqual(data["psnl_vip_property"]["svip"], 1)
            self.assertEqual(data["points"], "99999")


class JDPureScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    def test_request_stubs_and_platform_shapes(self):
        scenarios = [
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=queryPagePopWindow&x=1"},
            },
            {
                "request": {"url": "https://color.jddj.com/client.action?functionId=search_recommendRanking"},
            },
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=unknownThing"},
            },
            {
                "request": {"url": "https://api.m.jd.com/client.action?functionId=obtainBffGrowingInfo"},
                "qx": True,
            },
        ]
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        first = _done(results[0])
        self.assertEqual(first["response"]["status"], 200)
        self.assertEqual(first["response"]["headers"], {"Content-Type": "application/json"})
        payload = _json_body(first["response"])
        self.assertEqual(payload["isShow"], "0")
        self.assertEqual(payload["result"], {})

        second = _done(results[1])
        self.assertEqual(_json_body(second["response"]), {"code": "0", "result": []})

        self.assertEqual(_done(results[2]), {})

        qx = _done(results[3])
        self.assertEqual(qx["status"], "HTTP/1.1 200 OK")
        self.assertEqual(qx["headers"], {"Content-Type": "application/json"})
        self.assertEqual(
            _json_body(qx),
            {"code": 0, "data": {"floorList": []}, "success": True, "message": "success"},
        )

    def test_settings_page_uses_defaults_and_saved_state(self):
        def settings(payload: dict) -> dict:
            html = _done(payload)["response"]
            self.assertEqual(html["status"], 200)
            self.assertEqual(html["headers"]["Content-Type"], "text/html; charset=utf-8")
            match = re.search(r"var D=(\{.*?\});var V=", html["body"])
            self.assertIsNotNone(match)
            return json.loads(match.group(1))

        scenarios = [
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "argument": {
                    "keep_tools": 0,
                    "top_keep_new": True,
                    "keep_wallet": "false",
                    "top_keep_tejia": "{{{top_keep_tejia}}}",
                },
                "loon": True,
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "store": {"JDPure_settings": '{"top_keep_new":1,"keep_tools":0}'},
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "store": {"JDPure_settings": "not json"},
            },
        ]
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        first = settings(results[0])
        self.assertEqual(
            [item["k"] for item in first["items"]],
            [
                "top_keep_tejia",
                "top_keep_new",
                "keep_wallet",
                "keep_tools",
                "ms_keep_ziti",
                "ms_keep_butie",
            ],
        )
        self.assertEqual(
            first["cur"],
            {
                "top_keep_tejia": 1,
                "top_keep_new": 0,
                "keep_wallet": 0,
                "keep_tools": 1,
                "ms_keep_ziti": 0,
                "ms_keep_butie": 0,
            },
        )
        self.assertFalse(first["saved"])

        # v24 ignores Loon $argument; all switches come from the App settings page.
        ignored = settings(results[1])
        self.assertEqual(ignored["cur"], first["cur"])
        self.assertFalse(ignored["saved"])

        fourth = settings(results[2])
        self.assertTrue(fourth["saved"])
        self.assertEqual(fourth["cur"]["top_keep_new"], 1)
        self.assertEqual(fourth["cur"]["keep_tools"], 0)
        self.assertEqual(fourth["cur"]["top_keep_tejia"], 1)

        malformed = settings(results[3])
        self.assertFalse(malformed["saved"])
        self.assertEqual(malformed["cur"], first["cur"])

    def test_settings_save_reset_and_qx_body_bytes(self):
        scenarios = [
            {
                "request": {
                    "url": "https://pro.m.jd.com/jdpure/save?keep_tools=0&keep_wallet=1&unknown=1",
                    "body": '{"top_keep_tejia":0,"keep_tools":1,"bogus":1}',
                },
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/reset?_t=123"},
                "store": {"JDPure_settings": '{"keep_tools":0}'},
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/save?foo=1", "body": '{"bar":2}'},
                "store": {"JDPure_settings": '{"keep_tools":0}'},
            },
            {
                "request": {
                    "url": "https://pro.m.jd.com/jdpure/save",
                    "bodyBytes": list('{"keep_wallet":1,"top_keep_new":0}'.encode("utf-8")),
                },
                "qx": True,
            },
        ]
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        saved = _done(results[0])["response"]
        self.assertEqual(saved["status"], 200)
        self.assertEqual(
            _json_body(saved),
            {
                "ok": True,
                "cur": {"top_keep_tejia": 0, "keep_wallet": 1, "keep_tools": 0},
            },
        )
        self.assertEqual(
            json.loads(results[0]["store"]["JDPure_settings"]),
            {"top_keep_tejia": 0, "keep_wallet": 1, "keep_tools": 0},
        )

        reset = _done(results[1])["response"]
        self.assertEqual(reset["status"], 200)
        self.assertEqual(_json_body(reset), {"ok": True})
        self.assertNotIn("JDPure_settings", results[1]["store"])

        rejected = _done(results[2])["response"]
        self.assertEqual(rejected["status"], 400)
        self.assertEqual(_json_body(rejected), {"ok": False})
        self.assertEqual(results[2]["store"]["JDPure_settings"], '{"keep_tools":0}')

        qx_saved = _done(results[3])
        self.assertEqual(qx_saved["status"], "HTTP/1.1 200 OK")
        self.assertEqual(
            _json_body(qx_saved),
            {"ok": True, "cur": {"top_keep_new": 0, "keep_wallet": 1}},
        )
        self.assertEqual(
            json.loads(results[3]["store"]["JDPure_settings"]),
            {"top_keep_new": 0, "keep_wallet": 1},
        )

    @staticmethod
    def _personinfo_body() -> dict:
        return {
            "code": "0",
            "titleBarIconBubble": {"x": 1},
            "floors": [
                {
                    "tag": "tool-mid",
                    "mId": "jdmine_iconToolFloor_v26",
                    "data": {
                        "tnData": {
                            "bigSaleFloor": 1,
                            "cardList": [1],
                            "walletList": [{"x": 1}],
                            "keepInside": 1,
                        },
                        "tnConfig": {"templateId": "iconToolFloor"},
                    },
                },
                {"tag": "tool-behavior", "mId": "behaviorFloor_v26", "data": {}},
                {"tag": "tool-move", "mId": "jdmine_behavior_move", "data": {}},
                {"tag": "tool-ref", "refId": "actionTNFloorTN", "data": {}},
                {"tag": "tool-type", "type": "iconToolFloor", "data": {}},
                {"tag": "tool-tpl", "data": {"tnConfig": {"templateId": "iconToolFloor_v2"}}},
                {"tag": "bigsale", "mId": "bigSaleFloor", "data": {}},
                {"tag": "wallet-simple", "mId": "simpleCardFloor_v26", "data": {}},
                {"tag": "wallet-three", "mId": "jdmine_threeInOneFloor_v26", "data": {}},
                {
                    "tag": "wallet-old",
                    "mId": "walletFloor",
                    "data": {"tnData": {"walletList": [{"x": 1}]}},
                },
                {
                    "tag": "normal",
                    "mId": "normalFloor",
                    "data": {
                        "titleBarIconBubble": {"x": 1},
                        "commonPopup": {"x": 1},
                        "commonTips": [1],
                        "commonWindows": [{"x": 1}],
                        "commentRemindInfo": {"infos": [{"x": 1}]},
                        "topNavigationBar": {
                            "settingInfos": [
                                {"redDot": {"bubbleText": "新"}, "keep": 1},
                                {"keep": 2},
                            ]
                        },
                        "tnData": {
                            "bigSaleFloor": {"x": 1},
                            "cardList": [1],
                            "giftInfo": {"x": 1},
                            "walletList": [{"x": 1}],
                            "equityList": [
                                {"functionId": "couponMiaoSong"},
                                {"functionId": "keepMe"},
                            ],
                            "keepTn": 1,
                        },
                    },
                },
                {
                    "tag": "order",
                    "mId": "orderFloor",
                    "data": {
                        "tnData": {
                            "commentRemindInfo": {"infos": [{"x": 1}]},
                            "walletList": [{"x": 1}],
                        }
                    },
                },
            ],
            "others": {
                "floors": [
                    {"tag": "tool-other", "mId": "iconToolFloor", "data": {}},
                    {"tag": "wallet-other", "mId": "walletFloor", "data": {}},
                ]
            },
        }

    def test_personinfo_keep_tools_wallet_and_v23_cleanup(self):
        url = "https://api.m.jd.com/client.action?functionId=personinfoBusiness"
        base = self._personinfo_body()
        scenarios = [
            _jd_response(url, base),
            _jd_response(url, base),
            _jd_response(url, base),
        ]
        scenarios[1]["store"] = {
            "JDPure_settings": '{"keep_tools":0,"keep_wallet":1}'
        }
        scenarios[2]["store"] = {
            "JDPure_settings": '{"keep_tools":0,"keep_wallet":1}'
        }
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        default = _json_body(_done(results[0]))
        floors = {floor["tag"]: floor for floor in default["floors"]}
        self.assertEqual(
            [floor["tag"] for floor in default["floors"]],
            [
                "tool-mid",
                "tool-behavior",
                "tool-move",
                "tool-ref",
                "tool-type",
                "tool-tpl",
                "normal",
                "order",
            ],
        )
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["keepInside"], 1)
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["bigSaleFloor"], 1)
        self.assertEqual(floors["tool-mid"]["data"]["tnData"]["cardList"], [1])
        self.assertEqual(
            floors["tool-mid"]["data"]["tnData"]["walletList"], [{"x": 1}]
        )
        self.assertEqual([floor["tag"] for floor in default["others"]["floors"]], ["tool-other"])
        self.assertNotIn("titleBarIconBubble", default)

        normal = floors["normal"]["data"]
        self.assertNotIn("titleBarIconBubble", normal)
        self.assertNotIn("commonPopup", normal)
        self.assertEqual(normal["commonTips"], [])
        self.assertEqual(normal["commonWindows"], [])
        self.assertEqual(normal["commentRemindInfo"], {"infos": []})
        self.assertNotIn("redDot", normal["topNavigationBar"]["settingInfos"][0])
        self.assertEqual(normal["topNavigationBar"]["settingInfos"][1], {"keep": 2})
        tn = normal["tnData"]
        for key in ("bigSaleFloor", "cardList", "giftInfo", "walletList"):
            self.assertNotIn(key, tn)
        self.assertEqual(tn["equityList"], [{"functionId": "keepMe"}])
        self.assertEqual(tn["keepTn"], 1)
        order_tn = floors["order"]["data"]["tnData"]
        self.assertEqual(order_tn["commentRemindInfo"], {"infos": []})
        self.assertNotIn("walletList", order_tn)

        expanded = _json_body(_done(results[1]))
        self.assertEqual(
            [floor["tag"] for floor in expanded["floors"]],
            ["wallet-simple", "wallet-three", "wallet-old", "normal", "order"],
        )
        self.assertEqual(
            [floor["tag"] for floor in expanded["others"]["floors"]],
            ["wallet-other"],
        )
        expanded_normal = next(f for f in expanded["floors"] if f["tag"] == "normal")
        self.assertEqual(expanded_normal["data"]["tnData"]["walletList"], [{"x": 1}])
        expanded_order = next(f for f in expanded["floors"] if f["tag"] == "order")
        self.assertEqual(expanded_order["data"]["tnData"]["walletList"], [{"x": 1}])
        # Saved settings override plugin arguments.
        self.assertEqual(_done(results[2])["body"], _done(results[1])["body"])

    def test_welcome_home_tabs_preload_and_channel(self):
        url = "https://api.m.jd.com/client.action?functionId=welcomeHome"
        body = {
            "multipleTabs": {
                "content": {
                    "data": [
                        {"tabName": "首页", "tabType": "0", "url": "https://m.jd.com/"},
                        {"tabName": "秒送", "url": "https://m.jd.com/song"},
                        {
                            "tabName": "特价",
                            "url": "https://pro.m.jd.com/mall/active/x?babelChannel=ttt49&mTabId=1",
                        },
                        {
                            "tabName": "新品",
                            "url": "https://pro.m.jd.com/mall/active/y?mTabId=2&foo=1",
                        },
                    ]
                }
            },
            "promotionTabs": [1],
            "calender": {"x": 1},
            "floatLayer": {"x": 1},
            "topBgImgBig": "x",
            "pullDownFloor": {"x": 1},
            "skinConfig": {"x": 1},
            "searchIcon": {"x": 1},
            "webViewFloorList": [{"x": 1}],
            "futureFloorList": [{"type": "fullload"}, {"type": "fullload"}],
            "floorList": [
                {"tag": "search", "type": "search", "mId": "search"},
                {"tag": "hybrid", "type": "hybrid"},
                {"tag": "icon", "type": "dynamicIcon"},
                {"tag": "ad", "type": "feeds", "isAd": 1},
                {"tag": "feed", "type": "feeds", "mId": "feed"},
            ],
        }
        scenarios = [
            _jd_response(url, body),
            _jd_response(url, body),
        ]
        scenarios[1]["store"] = {
            "JDPure_settings": '{"top_keep_tejia":0,"top_keep_new":1}'
        }
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        default = _json_body(_done(results[0]))
        tabs = default["multipleTabs"]["content"]["data"]
        self.assertEqual([tab["tabName"] for tab in tabs], ["首页", "秒送", "特价"])
        self.assertEqual(
            tabs[2]["url"],
            "https://pro.m.jd.com/mall/active/x?babelChannel=ttt49",
        )
        self.assertEqual(results[0]["store"].get("JDPure_tejia_channel"), "ttt49")
        for key in (
            "promotionTabs",
            "calender",
            "floatLayer",
            "topBgImgBig",
            "pullDownFloor",
            "skinConfig",
            "searchIcon",
        ):
            self.assertNotIn(key, default)
        self.assertEqual(default["webViewFloorList"], [])
        self.assertEqual(default["futureFloorList"], [])
        self.assertEqual([floor["tag"] for floor in default["floorList"]], ["search", "feed"])

        new_tab = _json_body(_done(results[1]))
        tabs = new_tab["multipleTabs"]["content"]["data"]
        self.assertEqual([tab["tabName"] for tab in tabs], ["首页", "秒送", "新品"])
        self.assertEqual(
            tabs[2]["url"],
            "https://pro.m.jd.com/mall/active/y?foo=1",
        )

    def test_seconds_delivery_switches_and_waimai_wallet(self):
        hours_home = {
            "result": {
                "config": {
                    "searchFloor": {
                        "data": [{"searchWords": ["热搜"], "keep": 1}],
                    },
                    "topTabFloor": {
                        "data": [
                            {"tabName": "常点", "selectFlag": 1},
                            {"tabName": "首页", "selectFlag": 0},
                            {"tabName": "购物"},
                        ]
                    },
                },
                "data": [
                    {"tag": "top", "floorStyle": 37},
                    {
                        "tag": "ops",
                        "tnConfigVO": {"businessCode": "nearby_HourlyGo_Operation_Tags"},
                    },
                    {"tag": "ad", "isAd": 1},
                    {"tag": "keep", "floorStyle": 1},
                ],
            }
        }
        hours_feeds = {
            "result": {
                "homeChannelFloorVOS": [
                    {"tag": "ziti", "floorStyle": 92},
                    {
                        "tag": "butie",
                        "tnConfigVO": {"businessCode": "HourlyGo_HotProductFloor"},
                    },
                    {
                        "tag": "ops",
                        "tnConfigVO": {"businessCode": "nearby_HourlyGo_Operation_Tags"},
                    },
                    {"tag": "normal"},
                ],
                "feedsDataList": [
                    {
                        "feedsTabDataSize": "3",
                        "feedsDataVOList": [
                            {
                                "tag": "banner",
                                "tnConfigVO": {"businessCode": "HourlyGo_CMS_Banner"},
                            },
                            {
                                "tag": "store1",
                                "tnConfigVO": {"businessCode": "store"},
                            },
                            {
                                "tag": "super",
                                "tnConfigVO": {"businessCode": "HourlyGo_Retail_Hot_Products"},
                            },
                            {
                                "tag": "store2",
                                "tnConfigVO": {"businessCode": "store"},
                            },
                        ],
                    }
                ],
            }
        }
        wm_home = {
            "floors": [
                {"tag": "rec", "mId": "recommendfloor"},
                {"tag": "icon", "refId": "newIconfloorTN"},
                {
                    "tag": "wallet",
                    "mId": "newWalletIdFloor",
                    "data": {
                        "tnData": {
                            "newsInfo": 1,
                            "cardList": 1,
                            "cardListStatic": 1,
                            "walletList": [{"x": 1}],
                            "keep": 1,
                        }
                    },
                },
                {
                    "tag": "normal",
                    "data": {
                        "tnData": {
                            "newsInfo": 1,
                            "cardList": 1,
                            "cardListStatic": 1,
                            "walletList": [{"x": 1}],
                            "keep": 1,
                        }
                    },
                },
            ]
        }
        home_url = "https://api.m.jd.com/client.action?functionId=hours_home"
        feeds_url = "https://api.m.jd.com/client.action?functionId=hours_feeds_123"
        wm_url = "https://api.m.jd.com/client.action?functionId=wmHome"
        scenarios = [
            _jd_response(home_url, hours_home),
            _jd_response(home_url, hours_home),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(feeds_url, hours_feeds),
            _jd_response(wm_url, wm_home),
            _jd_response(wm_url, wm_home),
        ]
        # 秒送两个开关只在设置页里，不进插件 [Argument]；通过本地设置存储生效。
        scenarios[1]["store"] = {"JDPure_settings": '{"ms_keep_ziti":1}'}
        scenarios[3]["store"] = {
            "JDPure_settings": '{"ms_keep_ziti":1,"ms_keep_butie":1}'
        }
        scenarios[4]["request"]["headers"] = {"User-Agent": "JDWaimai/1.0"}
        scenarios[6]["store"] = {"JDPure_settings": '{"keep_wallet":1}'}
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        home = _json_body(_done(results[0]))["result"]
        self.assertEqual([floor["tag"] for floor in home["data"]], ["keep"])
        self.assertEqual(home["config"]["searchFloor"]["data"], [{"keep": 1}])
        self.assertEqual(
            home["config"]["topTabFloor"]["data"],
            [{"tabName": "首页", "selectFlag": 1}, {"tabName": "购物"}],
        )
        home_keep = _json_body(_done(results[1]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in home_keep["data"]],
            ["top", "ops", "keep"],
        )

        feeds = _json_body(_done(results[2]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds["homeChannelFloorVOS"]],
            ["normal"],
        )
        self.assertEqual(
            [item["tag"] for item in feeds["feedsDataList"][0]["feedsDataVOList"]],
            ["store1", "store2"],
        )
        self.assertEqual(feeds["feedsDataList"][0]["feedsTabDataSize"], "2")
        feeds_keep = _json_body(_done(results[3]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds_keep["homeChannelFloorVOS"]],
            ["ziti", "butie", "ops", "normal"],
        )
        feeds_waimai = _json_body(_done(results[4]))["result"]
        self.assertEqual(
            [floor["tag"] for floor in feeds_waimai["homeChannelFloorVOS"]],
            ["ziti", "butie", "ops", "normal"],
        )
        self.assertEqual(
            [item["tag"] for item in feeds_waimai["feedsDataList"][0]["feedsDataVOList"]],
            ["store1", "store2"],
        )

        wm = _json_body(_done(results[5]))
        self.assertEqual([floor["tag"] for floor in wm["floors"]], ["normal"])
        self.assertEqual(wm["floors"][0]["data"]["tnData"], {"keep": 1})
        wm_keep = _json_body(_done(results[6]))
        self.assertEqual([floor["tag"] for floor in wm_keep["floors"]], ["wallet", "normal"])
        for floor in wm_keep["floors"]:
            self.assertEqual(
                floor["data"]["tnData"],
                {"walletList": [{"x": 1}], "keep": 1},
            )

    def test_basic_config_and_ware_business_patch(self):
        data = {
            "JDHttpToolKit": {
                "httpdns": {"httpdns": "1", "dnsvip": "x"},
                "dnsvipV6": {"dnsvip_v6": "x"},
                "keep": 1,
            },
            "JDFoundationConfig": {
                "NetworkConfig": {"encryptTransmission": "1", "encryptFailedThreshold": 5},
                "PhcEngineConfig": {"phcEngineConfig": "1"},
            },
            "JDReact": {"JDReactDNS": {"switch": "1"}, "keep": True},
            "JDCart": {"requestEncryption": {"isRequestBodyEncrypt": "1"}},
            "JDSearch": {
                "couponEncryptBodySwitcher": {"shouldOpenEncrypt": "1"},
                "searchRequest": {"isEncryptBody": "1"},
            },
            "JDMyJd": {"recommendPreloadSwitchV15110": {"value": "1"}},
            "JDPersonalTN": {
                "TNOtherFloorPerfOptKeys": {"threeInOneFloorCacheOpt": "1", "other": "1"}
            },
            "JDMessage": {
                "socketmonitor": {"isSocketEstablishedAhead": 1, "isSocketReport": 1},
                "pushguide": {
                    "popUpTimes": "1",
                    "requestTimes": "1",
                    "pushDialogStyle4": "1",
                },
            },
            "JDXView": {
                "TejiaTabTip": {"config": {"disable": False}},
                "xviewLaunchReqOptA2": {"close": 0},
            },
            "JDCronet": {"enc_switch": 1, "enc_businessTask": ["a"], "keep": 1},
            "JDUniformRecommend": {"cacheCardCount": {"value": {"101": "5", "102": "5"}}},
        }
        payload = {
            "code": "0",
            "msg": "ok",
            "data": data,
            "traceId": "trace",
            "configs": {"keep": 1},
            "metadata": {"JDReact": {"experiment": "keep"}},
        }
        compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        spaced = json.dumps(payload, ensure_ascii=False, indent=2)
        string_tn = json.dumps(
            {
                "code": "0",
                "data": {
                    "JDPersonalTN": {
                        "TNOtherFloorPerfOptKeys": '{"threeInOneFloorCacheOpt":"1","keep":"1"}'
                    }
                },
            },
            separators=(",", ":"),
        )
        scenarios = [
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", compact
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", spaced
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=basicConfig", string_tn
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=wareBusiness",
                '{"code":"0","data":{"tnOverlayDataMap":{"keep":1,"BottomTipBar":{"text":"}\\"end","nested":{"x":1}},"tail":"ok"},"other":"same"}}',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=wareBusiness",
                '{"code":"0","data":{"tnOverlayDataMap":{"keep":1}}}',
            ),
        ]
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        for result in results[:2]:
            out = _json_body(_done(result))
            patched = out["data"]
            self.assertEqual(patched["JDHttpToolKit"]["httpdns"], {"httpdns": "0", "dnsvip": ""})
            self.assertEqual(patched["JDHttpToolKit"]["dnsvipV6"]["dnsvip_v6"], "")
            self.assertEqual(
                patched["JDFoundationConfig"]["NetworkConfig"],
                {"encryptTransmission": "0", "encryptFailedThreshold": 1},
            )
            self.assertEqual(patched["JDFoundationConfig"]["PhcEngineConfig"]["phcEngineConfig"], "0")
            self.assertEqual(patched["JDReact"]["JDReactDNS"]["switch"], "0")
            self.assertEqual(patched["JDReact"]["keep"], True)
            self.assertEqual(patched["JDCart"]["requestEncryption"]["isRequestBodyEncrypt"], "0")
            self.assertEqual(patched["JDSearch"]["couponEncryptBodySwitcher"]["shouldOpenEncrypt"], "0")
            self.assertEqual(patched["JDSearch"]["searchRequest"]["isEncryptBody"], "0")
            self.assertEqual(patched["JDMyJd"]["recommendPreloadSwitchV15110"]["value"], "0")
            self.assertEqual(
                patched["JDPersonalTN"]["TNOtherFloorPerfOptKeys"],
                {"threeInOneFloorCacheOpt": "0", "other": "1"},
            )
            self.assertEqual(
                patched["JDMessage"]["socketmonitor"],
                {"isSocketEstablishedAhead": 0, "isSocketReport": 0},
            )
            self.assertEqual(
                patched["JDMessage"]["pushguide"],
                {"popUpTimes": "0", "requestTimes": "0", "pushDialogStyle4": "0"},
            )
            self.assertEqual(patched["JDXView"]["TejiaTabTip"]["config"]["disable"], True)
            self.assertEqual(patched["JDXView"]["xviewLaunchReqOptA2"]["close"], 1)
            self.assertEqual(
                patched["JDCronet"],
                {
                    "keep": 1,
                    "switch": {"enable": "0", "switch": "0"},
                    "businessTask": {},
                },
            )
            self.assertEqual(
                patched["JDUniformRecommend"]["cacheCardCount"]["value"],
                {"101": "0", "102": "5"},
            )
            self.assertEqual(out["metadata"], {"JDReact": {"experiment": "keep"}})
            self.assertEqual(out["configs"], {"keep": 1})

        string_out = _json_body(_done(results[2]))["data"]["JDPersonalTN"]["TNOtherFloorPerfOptKeys"]
        self.assertEqual(json.loads(string_out), {"threeInOneFloorCacheOpt": "0", "keep": "1"})

        ware = _json_body(_done(results[3]))
        self.assertEqual(
            ware,
            {
                "code": "0",
                "data": {
                    "tnOverlayDataMap": {"keep": 1, "tail": "ok"},
                    "other": "same",
                },
            },
        )
        self.assertEqual(_done(results[4]), {})

    def test_h5_pages_and_messages_cleanup(self):
        activity = {
            "activityData": {
                "floorList": [
                    {"moduleId": 100, "providerData": {"tabList": []}},
                    {"moduleId": 123},
                    {"moduleId": 456, "template": "floatLayer"},
                ],
                "orderedFloorList": [
                    {"moduleId": 123},
                    {"moduleId": 456, "template": "floatLayer"},
                    {"moduleId": 999},
                ],
                "paginationFlrs": "[[456,789]]",
                "floatLayerList": [{"x": 1}],
                "haveFloatLayer": True,
                "keep": "ok",
            }
        }
        new_body = (
            "<html><head></head><body><script>window.__react_data__ = "
            + json.dumps(activity, separators=(",", ":"))
            + ";\n</script></body></html>"
        )
        new_url = "https://pro.m.jd.com/mall/active/3ejBfFZtaQMQ4RYpBxHekmm9vyrs/index.html"
        shop_url = "https://pro.m.jd.com/mall/active/3qiRpDyYgnnYFbuzuTatBgbKdtFr/index.html"
        message_body = {
            "index": 0,
            "topTabList": [
                {
                    "tabName": "Promotion",
                    "bubblesCount": 3,
                    "oldBubblesCount": 2,
                    "redPoint": True,
                    "oldRedPoint": True,
                    "msgTitle": "促销",
                },
                {"tabName": "Normal", "redPoint": True},
            ],
            "msgEntityList": [{"id": 1}],
            "msgAccountList": [{"id": 2}],
            "activityCard": {"x": 1},
            "harmonyShowTabFeeds": True,
        }
        scenarios = [
            _jd_response(new_url, new_body),
            _jd_response(shop_url, "<html><head></head><body></body></html>"),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=queryMessagesV1326",
                message_body,
            ),
        ]
        results = run_script("JDPure__hey__JDPure.js", scenarios)

        new_html = _done(results[0])["body"]
        self.assertIn('<style id="jdpure-h5">', new_html)
        for selector in (".module_123", ".module_456", ".module_789"):
            self.assertIn(selector, new_html)
        self.assertNotIn(".module_100", new_html)
        match = re.search(r"window\.__react_data__ = (\{.*\});\n", new_html)
        self.assertIsNotNone(match)
        patched = json.loads(match.group(1))["activityData"]
        self.assertEqual([floor["moduleId"] for floor in patched["floorList"]], [100, 123])
        self.assertEqual([floor["moduleId"] for floor in patched["orderedFloorList"]], [123, 999])
        self.assertEqual(patched["floatLayerList"], [])
        self.assertFalse(patched["haveFloatLayer"])
        self.assertEqual(patched["keep"], "ok")

        shop_html = _done(results[1])["body"]
        self.assertIn(
            '<style id="jdpure-h5">.quickLinks{display:none!important}</style></head>',
            shop_html,
        )

        messages = _json_body(_done(results[2]))
        promo = messages["topTabList"][0]
        normal = messages["topTabList"][1]
        self.assertEqual(promo["bubblesCount"], 0)
        self.assertEqual(promo["oldBubblesCount"], 0)
        self.assertFalse(promo["redPoint"])
        self.assertFalse(promo["oldRedPoint"])
        self.assertEqual(promo["msgTitle"], "")
        self.assertEqual(messages["msgEntityList"], [])
        self.assertEqual(messages["msgAccountList"], [])
        self.assertIsNone(messages["cursor"])
        self.assertIsNone(messages["activityCard"])
        self.assertFalse(messages["harmonyShowTabFeeds"])
        self.assertEqual(normal, {"tabName": "Normal", "redPoint": True})

    def test_malformed_responses_and_unknown_targets_pass_through(self):
        scenarios = [
            {
                "request": {"url": "https://example.com/not-jd"},
            },
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=personinfoBusiness",
                '{"floors":',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=start",
                '{"a":1}',
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=start",
                "[1,2,3,4,5,6,7,8,9,0]",
            ),
            _jd_response(
                "https://api.m.jd.com/client.action?functionId=unknownThing",
                '{"a":"long enough body"}',
            ),
        ]
        scenarios[1]["argument"] = "not-json&&=x"
        results = run_script("JDPure__hey__JDPure.js", scenarios)
        for result in results:
            self.assertEqual(_done(result), {})


if __name__ == "__main__":
    unittest.main()
