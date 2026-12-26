import hashlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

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
    new vm.Script(source, { filename: payload.script }).runInContext(context, { timeout: 3000 });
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


def _argument_names(text: str) -> list[str]:
    names = []
    for raw in _section(text, "Argument").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        names.append(line.split("=", 1)[0].strip())
    return names


def _script_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in _section(text, "Script").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _placeholders(line: str) -> list[str]:
    match = re.search(r"argument=\[([^\]]*)\]", line)
    if match is not None:
        return re.findall(r"\{([A-Za-z0-9_]+)\}", match.group(1))
    # Loon 3.5.1(983)+ 新版 Script：script("...", {${a}, ${b}})
    match = re.search(r"script\([^,]+,\s*\{(.*?)\}\)", line)
    return [] if match is None else re.findall(r"\$\{([A-Za-z0-9_]+)\}", match.group(1))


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
    return {item.strip() for item in match.group(1).split(",") if item.strip()}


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

    def test_jdpure_lpx_declares_and_wires_all_arguments(self):
        text = (PLUGINS_DIR / "JDPure.lpx").read_text(encoding="utf-8")
        declared = _argument_names(text)
        self.assertEqual(
            declared,
            ["top_keep_tejia", "top_keep_new", "keep_wallet", "keep_tools"],
        )
        self.assertEqual(len(declared), len(set(declared)))

        lines = _script_lines(text)
        self.assertTrue(lines)
        script_urls = set()
        used = set()
        for line in lines:
            urls = re.findall(r"script-path=([^,\s]+)", line)
            self.assertEqual(len(urls), 1, line)
            script_urls.add(urls[0])
            names = _placeholders(line)
            if "argument=[" in line:
                self.assertEqual(names, declared, line)
                used.update(names)
        self.assertEqual(used, set(declared))
        self.assertEqual(len(script_urls), 1)
        script_url = next(iter(script_urls))
        self.assertTrue(script_url.startswith(f"{BASE_URL}/Plugins/Scripts/"))
        script_name = script_url.rsplit("/", 1)[-1]
        self.assertEqual(script_name, "JDPure.js")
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
        icon_prefix = f"{BASE_URL}/"
        self.assertTrue(header["icon"].startswith(icon_prefix))
        self.assertTrue((REPO_ROOT / header["icon"][len(icon_prefix):]).is_file())
        self.assertEqual(script_name, "JDPure.js")

    def test_dragonread_lpx_declares_and_wires_all_arguments(self):
        text = (PLUGINS_DIR / "DragonRead_remove_ads.lpx").read_text(encoding="utf-8")
        declared = _argument_names(text)
        self.assertEqual(
            declared,
            ["empty_ad_sdk", "clean_api", "popup_clean", "drama_clean", "reader_clean", "debug"],
        )
        self.assertEqual(len(declared), len(set(declared)))
        self.assertIn("clean_api = switch,true,", text)

        lines = _script_lines(text)
        self.assertEqual(len(lines), 10)
        for tag in (
            "番茄阅读流广告请求空列表",
            "番茄阅读流广告响应兜底清空",
            "番茄阅读页推广请求空列表",
            "番茄阅读页推广响应兜底清空",
        ):
            self.assertIn(f'tag="{tag}"', text)
        rules = _rule_lines(text)
        for local_rule in (
            "AND,((DOMAIN-SUFFIX,zijieapi.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "AND,((DOMAIN-SUFFIX,pangolin-sdk-toutiao.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "DOMAIN-KEYWORD,ads0-normal,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
            "DOMAIN-KEYWORD,ad-sign.byteimg.com,REJECT",
            "DOMAIN,mcs.snssdk.com,REJECT-DICT",
        ):
            self.assertNotIn(local_rule, rules)
        for line in lines:
            urls = [
                legacy or current
                for legacy, current in re.findall(
                    r'script-path=([^,\s]+)|script\("([^"]+)"', line
                )
            ]
            self.assertEqual(
                urls,
                [f"{BASE_URL}/Plugins/Scripts/DragonReadPure.js"],
                line,
            )
            self.assertEqual(_placeholders(line), declared, line)
            if line.startswith(("http-response ", "response if ")):
                self.assertTrue(
                    "requires-body=true" in line or "requires_body=true" in line,
                    line,
                )
            else:
                self.assertTrue(
                    line.startswith(("http-request ", "request if ")), line
                )
                self.assertNotIn("requires-body=true", line)
                self.assertNotIn("requires_body=true", line)
        self.assertTrue((SCRIPTS_DIR / "DragonReadPure.js").is_file())

        hostname_line = re.search(r"(?m)^hostname\s*=\s*(.+)$", text)
        self.assertIsNotNone(hostname_line)
        hosts = {item.strip() for item in hostname_line.group(1).split(",")}
        self.assertEqual(
            hosts,
            {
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
            [f"{BASE_URL}/Plugins/Scripts/CamScanner.js"],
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
        self.assertTrue((SCRIPTS_DIR / "CamScanner.js").is_file())
        self.assertTrue({"*.camscanner.com", "*.intsig.net"} <= _mitm_hosts(text))

        self._assert_local_manifest_row(
            "CamScanner_unlock.lpx", header, ["CamScanner.js"]
        )

    def test_local_plugin_scripts_have_no_leading_comments(self):
        scripts = set()
        for name in sorted(LOCAL_PLUGINS | LOCAL_OVERRIDES):
            path = PLUGINS_DIR / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            scripts.update(re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text))
        self.assertGreaterEqual(len(scripts), 3)
        for name in sorted(scripts):
            text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines and lines[0].strip(), name)
            self.assertFalse(lines[0].lstrip().startswith(("//", "/*")), name)

    def test_local_plugins_have_no_comments_or_inner_blank_lines(self):
        for name in ("DragonReadPure.js", "CamScanner.js"):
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
            "DragonRead_remove_ads.lpx",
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
        for container in [manifest.get("dragonread") or {}, *manifest.get("local", [])]:
            for item in container.get("scripts", []):
                rows[item["file"]] = item
        for name in ("JDPure.js", "DragonReadPure.js", "CamScanner.js"):
            with self.subTest(script=name):
                text = (SCRIPTS_DIR / name).read_text(encoding="utf-8")
                match = re.fullmatch(r'VERSION = "(v\d+)";', text.splitlines()[0])
                self.assertIsNotNone(match)
                if name == "JDPure.js":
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
            ["reject-dict", "reject-200", "reject-200"],
        )
        sogaha, pangolin, pangle = (re.compile(pattern) for pattern, _ in rewrites)
        for url in (
            "https://api.sogaha.cn/ssp/ad/",
            "https://api.sogaha.cn/ssp/ad",
            "https://api.sogaha.cn/ssp/ad?ip=1",
        ):
            self.assertRegex(url, sogaha)
        self.assertNotRegex("https://api.sogaha.cn/ssp/ad2/", sogaha)

        pangolin_hosts = [
            f"{prefix}.pangolin-sdk-toutiao{suffix}.com"
            for prefix in ("api-access", "gromore", "sdk")
            for suffix in ("", "1", "-b")
        ]
        for host in pangolin_hosts:
            self.assertRegex(f"https://{host}/api/ad/get_ads?x=1", pangolin)
            self.assertRegex(f"https://{host}/api/ad", pangolin)
            self.assertNotRegex(f"https://{host}/api/ad2", pangolin)
        self.assertNotRegex(
            "https://api-access.pangolin-sdk-toutiao.com/other", pangolin
        )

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
        self.assertTrue({"*.pangle.cn", "api.sogaha.cn"} <= hosts)
        for host in pangolin_hosts:
            self.assertIn(host, hosts)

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
        referenced = re.findall(r"Plugins/Scripts/(JDPure\.js)", lpx_text)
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

        dragonread = manifest["dragonread"]
        self.assertEqual(dragonread["name"], "DragonRead")
        self.assertEqual(dragonread["plugin"], "Plugins/DragonRead_remove_ads.lpx")
        self.assertEqual(
            dragonread["plugin_source"],
            "https://hub.kelee.one/plugins/DragonRead_remove_ads.lpx",
        )
        plugin = REPO_ROOT / dragonread["plugin"]
        payload = _lf_bytes(plugin)
        self.assertEqual(dragonread["sha256"], _sha256(payload))
        self.assertEqual(dragonread["size"], len(payload))
        date_match = re.search(r"(?m)^#!date=(.+)$", payload.decode("utf-8"))
        self.assertIsNotNone(date_match)
        self.assertEqual(dragonread["date"], date_match.group(1).strip())
        self.assertEqual(
            [row["file"] for row in dragonread["scripts"]],
            ["Plugins/Scripts/DragonReadPure.js"],
        )
        for row in dragonread["scripts"]:
            script_path = REPO_ROOT / row["file"]
            self.assertTrue(script_path.is_file(), row["file"])
            script_payload = _lf_bytes(script_path)
            self.assertEqual(row["sha256"], _sha256(script_payload), row["file"])
            self.assertEqual(row["size"], len(script_payload), row["file"])
            script_text = script_payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', script_text.splitlines()[0])
            self.assertIsNotNone(version)
            self.assertEqual(row["version"], version.group(1))
            body = script_text.partition("\n")[2]
            self.assertEqual(row["body_sha256"], _sha256(body.encode("utf-8")))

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
            ["Plugins/Scripts/DragonReadPure.js"],
        )
        for script in row["scripts"]:
            script_path = REPO_ROOT / script["file"]
            payload = _lf_bytes(script_path)
            self.assertEqual(script["sha256"], _sha256(payload))
            self.assertEqual(script["size"], len(payload))
            text = payload.decode("utf-8")
            version = re.fullmatch(r'VERSION = "(v\d+)";', text.splitlines()[0])
            self.assertIsNotNone(version)
            self.assertEqual(script["version"], version.group(1))
            self.assertEqual(
                script["body_sha256"],
                _sha256(text.partition("\n")[2].encode("utf-8")),
            )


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
        results = run_script("CamScanner.js", scenarios)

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
        results = run_script("CamScanner.js", scenarios)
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
        results = run_script("CamScanner.js", scenarios)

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
        results = run_script("CamScanner.js", scenarios)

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
        results = run_script("CamScanner.js", scenarios)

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
        results = run_script("CamScanner.js", [scenario, fallback, empty_body])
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
        results = run_script("CamScanner.js", scenarios)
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
        results = run_script("CamScanner.js", scenarios)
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
        results = run_script("JDPure.js", scenarios)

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

    def test_settings_page_merges_arguments_and_saved_state(self):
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
                "argument": '{"top_keep_new":"true","keep_wallet":"1","keep_tools":false}',
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "argument": "bad&&=x&top_keep_tejia=0&keep_tools=false",
            },
            {
                "request": {"url": "https://pro.m.jd.com/jdpure/settings"},
                "store": {"JDPure_settings": '{"top_keep_new":1,"keep_tools":0}'},
            },
        ]
        results = run_script("JDPure.js", scenarios)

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
                "top_keep_new": 1,
                "keep_wallet": 0,
                "keep_tools": 0,
                "ms_keep_ziti": 0,
                "ms_keep_butie": 0,
            },
        )
        self.assertFalse(first["saved"])
        self.assertFalse(first["qx"])
        self.assertTrue(first["loon"])

        second = settings(results[1])
        self.assertEqual(second["cur"]["top_keep_new"], 1)
        self.assertEqual(second["cur"]["keep_wallet"], 1)
        self.assertEqual(second["cur"]["keep_tools"], 0)

        third = settings(results[2])
        self.assertEqual(third["cur"]["top_keep_tejia"], 0)
        self.assertEqual(third["cur"]["keep_tools"], 0)

        fourth = settings(results[3])
        self.assertTrue(fourth["saved"])
        self.assertEqual(fourth["cur"]["top_keep_new"], 1)
        self.assertEqual(fourth["cur"]["keep_tools"], 0)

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
        results = run_script("JDPure.js", scenarios)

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
            _jd_response(url, base, argument={"keep_tools": 0, "keep_wallet": 1}),
            _jd_response(
                url,
                base,
                argument={"keep_tools": 1, "keep_wallet": 0},
            ),
        ]
        scenarios[2]["store"] = {
            "JDPure_settings": '{"keep_tools":0,"keep_wallet":1}'
        }
        results = run_script("JDPure.js", scenarios)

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
            _jd_response(url, body, argument={"top_keep_tejia": 0, "top_keep_new": 1}),
        ]
        results = run_script("JDPure.js", scenarios)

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
            _jd_response(wm_url, wm_home, argument={"keep_wallet": 1}),
        ]
        # 秒送两个开关只在设置页里，不进插件 [Argument]；通过本地设置存储生效。
        scenarios[1]["store"] = {"JDPure_settings": '{"ms_keep_ziti":1}'}
        scenarios[3]["store"] = {
            "JDPure_settings": '{"ms_keep_ziti":1,"ms_keep_butie":1}'
        }
        scenarios[4]["request"]["headers"] = {"User-Agent": "JDWaimai/1.0"}
        results = run_script("JDPure.js", scenarios)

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
        results = run_script("JDPure.js", scenarios)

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
            self.assertEqual(patched["JDCronet"], {"keep": 1})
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
        results = run_script("JDPure.js", scenarios)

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
        results = run_script("JDPure.js", scenarios)
        for result in results:
            self.assertEqual(_done(result), {})


class DragonReadScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    @staticmethod
    def _response(url: str, body: object, argument: object = None, **extra) -> dict:
        scenario = {
            "request": {"url": url},
            "response": {"body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)},
        }
        if argument is not None:
            scenario["argument"] = argument
        scenario.update(extra)
        return scenario

    def test_ad_sdk_requests_are_stubbed_locally(self):
        scenarios = [
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads?x=1"},
            },
            {
                "request": {"url": "https://gromore.pangolin-sdk-toutiao1.com/api/ad/settings"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/stats"},
                "qx": True,
            },
            {
                "request": {"url": "https://ads0-normal.zijieapi.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://ads3-normal.zijieapi.com/api/ad/settings"},
            },
            {
                "request": {"url": "https://ads4-normal-hl.zijieapi.com:8443/api/ad?x=1"},
            },
            {
                "request": {"url": "https://ads1-normal.zijieapi.com/api/other"},
            },
            {
                "request": {"url": "https://ads2-normal.example.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"empty_ad_sdk": 0},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/other"},
            },
            {
                "request": {"url": "https://example.com/api/ad/get_ads"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": "empty_ad_sdk=false",
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"empty_ad_sdk": "{{{empty_ad_sdk}}}"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao1.com/api/ad?x=1"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com/api/ad2"},
            },
            {
                "request": {"url": "https://api-access.pangolin-sdk-toutiao.com:443/api/ad/get_ads"},
            },
        ]
        results = run_script("DragonReadPure.js", scenarios)

        stub = {
            "response": {
                "status": 200,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "0",
                    "Cache-Control": "no-store",
                },
                "body": "",
            }
        }
        for index in (0, 1, 3, 4, 5, 12, 13, 14, 16):
            self.assertEqual(_done(results[index]), stub, index)
        qx = _done(results[2])
        self.assertEqual(qx["status"], "HTTP/1.1 200 OK")
        self.assertEqual(qx["body"], "")
        self.assertEqual(qx["headers"]["Content-Length"], "0")
        for index in (6, 7, 8, 9, 10, 11, 15):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[13]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告请求本地秒空：",
        )

    def test_ad_sdk_responses_are_cleared_unless_disabled_or_empty(self):
        url = "https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"
        scenarios = [
            self._response(url, "<ad/>"),
            self._response(url, "<ad/>", argument={"empty_ad_sdk": 0}),
            self._response(url, "", argument={"empty_ad_sdk": 1}),
            self._response(url, "<ad/>", argument={"debug": 1}),
            {
                "request": {"url": url},
                "response": {"status": 500, "body": "<ad/>"},
            },
            self._response("https://api-access.pangolin-sdk-toutiao.com/api/ad2", "<ad/>"),
            self._response("https://ads3-normal.zijieapi.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ads4-normal-hl.zijieapi.com:8443/api/ad?x=1", "<ad/>"),
            self._response("https://ads3-normal.example.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ads1-normal.zijieapi.com/api/other", "<ad/>"),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for index in (0, 3, 6, 7):
            self.assertEqual(_done(results[index]), {"body": ""}, index)
        for index in (1, 2, 4, 5, 8, 9):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[3]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告响应清空：",
        )

    def test_ad_domain_requests_and_responses_are_stubbed(self):
        stub = {
            "response": {
                "status": 200,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "0",
                    "Cache-Control": "no-store",
                },
                "body": "",
            }
        }
        request_scenarios = [
            {"request": {"url": "https://pglstatp-toutiao.com/"}},
            {"request": {"url": "https://api-access.pglstatp-toutiao.com/api/ad/get_ads"}},
            {"request": {"url": "https://pglstatp-sdk-toutiao-b.com:8443/collect?x=1"}},
            {"request": {"url": "https://sub.pglstatp-sdk-toutiao.com/anything"}},
            {"request": {"url": "https://ad-sign.byteimg.com/sign?x=1"}},
            {
                "request": {"url": "https://ad-sign.byteimg.com/sign"},
                "argument": {"empty_ad_sdk": 0},
            },
            {
                "request": {"url": "https://pglstatp-toutiao.com/x"},
                "argument": "empty_ad_sdk=false",
            },
            {"request": {"url": "https://pglstatp-toutiao.example.com/x"}},
            {"request": {"url": "https://ad-sign.byteimg.com.example.com/sign"}},
            {"request": {"url": "https://pglstatp-toutiao.com.evil.test/x"}},
            {
                "request": {"url": "https://ad-sign.byteimg.com/sign"},
                "argument": {"debug": 1},
            },
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in range(5):
            self.assertEqual(_done(results[index]), stub, index)
        for index in range(5, 10):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertEqual(_done(results[10]), stub)
        self.assertRegex(
            results[10]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告请求本地秒空：",
        )

        response_scenarios = [
            self._response("https://api-access.pglstatp-toutiao.com/api/ad/get_ads", "<ad/>"),
            self._response("https://ad-sign.byteimg.com/sign", "<sig/>"),
            self._response(
                "https://pglstatp-sdk-toutiao-b.com/collect",
                "<ad/>",
                argument={"empty_ad_sdk": 0},
            ),
            self._response(
                "https://ad-sign.byteimg.com/sign",
                "",
                argument={"empty_ad_sdk": 1},
            ),
            self._response(
                "https://pglstatp-toutiao.com/collect",
                "<ad/>",
                argument={"debug": 1},
            ),
            {
                "request": {"url": "https://pglstatp-toutiao.com/collect"},
                "response": {"status": 500, "body": "<ad/>"},
            },
            self._response("https://pglstatp-toutiao.example.com/collect", "<ad/>"),
            self._response("https://ad-sign.byteimg.com.example.com/sign", "<sig/>"),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 4):
            self.assertEqual(_done(results[index]), {"body": ""}, index)
        for index in (2, 3, 5, 6, 7):
            self.assertEqual(_done(results[index]), {}, index)
        self.assertRegex(
            results[4]["logs"][0],
            r"^\[DragonReadPure v\d+\] 广告响应清空：",
        )

    def _assert_empty_list_response(self, result):
        done = _done(result)
        response = done.get("response") or {}
        self.assertEqual(response.get("status"), 200)
        self.assertEqual(response.get("headers", {}).get("Content-Type"), "application/json; charset=utf-8")
        payload = json.loads(response.get("body") or "")
        self.assertEqual(payload["code"], 0)
        self.assertEqual(payload["status_code"], 0)
        self.assertEqual(payload["data"]["ad_data"], [])
        self.assertEqual(payload["data"]["ad_items"], [])
        self.assertEqual(payload["data"]["banner_list"], [])
        self.assertEqual(payload["data"]["recommend_list"], [])
        self.assertEqual(payload["ads"], [])
        self.assertEqual(payload["data_list"], [])
        self.assertEqual(payload["message"], "success")
        return payload

    def test_reading_feed_ad_requests_and_responses_return_empty_list(self):
        request_scenarios = [
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/recall_ads/banner/?x=1"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/splash/"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v2/ack/splash"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/union/sdk/get_ads"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/preload"}},
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "argument": {"empty_ad_sdk": 0},
            },
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire_preload"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/inspire_send"}},
            {"request": {"url": "https://ad.zijieapi.com/api/incentive/reward"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad/v1/other"}},
            {"request": {"url": "https://ib.snssdk.com/api/other"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad"}},
            {"request": {"url": "https://ad.zijieapi.com/api/ad?x=1"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad?x=1"}},
            {"request": {"url": "https://ad.zijieapi.com/api/adfoo"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in list(range(7)) + [12, 14, 15, 16]:
            self._assert_empty_list_response(results[index])
        self._assert_empty_list_response(results[6])
        self.assertRegex(
            results[6]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读流广告请求本地秒空：",
        )
        for index in (7, 8, 9, 10, 11, 13, 17):
            self.assertEqual(_done(results[index]), {}, index)

        response_scenarios = [
            self._response("https://ad.zijieapi.com/api/ad/v1/banner/", {"code": 0, "data": {"ad_data": [{"id": 1}]}}),
            self._response("https://ib.snssdk.com/api/ad/preload", {"code": 0, "data": {"ad_items": [{"id": 2}]}}),
            self._response(
                "https://ad.zijieapi.com/api/ad/v1/banner/",
                {"code": 0, "data": {"ad_data": [{"id": 1}]}},
                argument={"debug": 1},
            ),
            self._response(
                "https://ad.zijieapi.com/api/ad/v1/banner/",
                {"code": 0, "data": {"ad_data": [{"id": 1}]}},
                argument={"empty_ad_sdk": 0},
            ),
            self._response("https://ad.zijieapi.com/api/ad/v1/banner/", ""),
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/v1/banner/"},
                "response": {"status": 500, "body": '{"code":0}'},
            },
            self._response("https://ad.zijieapi.com/api/ad/v1/inspire", {"code": 0, "data": {"ad_data": [{"id": 3}]}}),
            self._response("https://ad.zijieapi.com/api/ad?x=1", {"code": 0, "data": {"ad_data": [{"id": 4}]}}),
            self._response("https://ib.snssdk.com/api/ad/v1/banner?x=1", {"code": 0, "data": {"banner_list": [{"id": 5}]}}),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 2, 7, 8):
            done = _done(results[index])
            self.assertIn("body", done, index)
            payload = json.loads(done["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["ad_data"], [])
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["ads"], [])
        self.assertRegex(
            results[2]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读流广告响应清空：",
        )
        for index in (3, 4, 5, 6):
            self.assertEqual(_done(results[index]), {}, index)

    def test_reading_promo_endpoints_return_empty_list(self):
        request_scenarios = [
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/ad/"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/ad/mix_game?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/resource"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/recommend/item/v1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/book/lastpage/recommend"}},
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "argument": {"debug": 1},
            },
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "argument": {"empty_ad_sdk": 0},
            },
            {"request": {"url": "https://reading.snssdk.com/reading/bookapi/book_chapter/v1/"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/bonus/coin"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/game_center/list"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?x=1"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer/ad/mix_game"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/book/last_page/recommend"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/recommend"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/paragraph"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"}},
            {"request": {"url": "https://reading.snssdk.com/reading/commerceapi/chapter_end/banner"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/chapter_end/recommend"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/chapterEnd/card"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/chapter_end/paragraph"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/reader/bottom_banner?x=1"}},
            {"request": {"url": "https://reading.snssdk.com/reading/reader/page_bottom/banner?x=1"}},
            {"request": {"url": "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer_ad?x=1"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in range(6):
            self._assert_empty_list_response(results[index])
        self._assert_empty_list_response(results[6])
        self.assertRegex(
            results[6]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读页推广请求本地秒空：",
        )
        for index in range(7, 11):
            self.assertEqual(_done(results[index]), {}, index)
        for index in range(11, 15):
            self._assert_empty_list_response(results[index])
        for index in (15, 16, 20):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (17, 18, 19):
            self._assert_empty_list_response(results[index])
        for index in range(21, 24):
            self._assert_empty_list_response(results[index])

        body = {
            "code": 0,
            "data": {
                "banner_list": [{"ad_id": "1", "title": "底部 banner"}],
                "bottom_banner": {"ad_id": "2", "title": "底部广告"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_scenarios = [
            self._response("https://reading.snssdk.com/reading/reader/banner/mget?x=1", body),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"debug": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"empty_ad_sdk": 0},
            ),
            {
                "request": {"url": "https://reading.snssdk.com/reading/reader/banner/mget"},
                "response": {"status": 500, "body": json.dumps(body)},
            },
            self._response("https://reading.snssdk.com/reading/reader/banner/mget?x=1", ""),
            self._response("https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?x=1", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer/ad/mix_game", body),
            self._response("https://reading.snssdk.com/reading/reader/chapter_end/recommend", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/chapterEnd/banner", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/reader/bottom_banner?x=1", body),
            self._response("https://reading.snssdk.com/reading/reader/page_bottom/banner?x=1", body),
            self._response("https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer_ad?x=1", body),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1, 5, 6, 7, 8, 9, 10, 11):
            payload = json.loads(_done(results[index])["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("bottom_banner", payload["data"])
        self.assertRegex(
            results[1]["logs"][0],
            r"^\[DragonReadPure v\d+\] 阅读页推广响应清空：",
        )
        disabled = _done(results[2])
        self.assertIn("body", disabled)
        self.assertIn("bottom_banner", json.loads(disabled["body"])["data"])
        for index in (3, 4):
            self.assertEqual(_done(results[index]), {}, index)

    def test_auth_hosts_paths_and_queries_skip_ad_and_promo_handlers(self):
        request_urls = [
            "https://ad.zijieapi.com/api/ad/v1/banner?login=1",
            "https://ib.snssdk.com/api/ad/preload?need_login=1",
            "https://ad.zijieapi.com/api/ad/v1/login",
            "https://reading.snssdk.com/reading/reader/banner/mget?isNeedLogin=1",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?foo=1&authToken=x",
            "https://reading.snssdk.com/reading/reader/recommend?login_url=https%3A%2F%2Fexample.com%2Flogin",
        ]
        request_results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": url}} for url in request_urls],
        )
        for index, url in enumerate(request_urls):
            self.assertEqual(_done(request_results[index]), {}, url)

        body = {"code": 0, "data": {"banner_list": [{"ad_id": "1"}]}}
        response_results = run_script(
            "DragonReadPure.js",
            [self._response(url, body) for url in request_urls],
        )
        for index, url in enumerate(request_urls):
            self.assertEqual(_done(response_results[index]), {}, url)

    def test_reading_feed_and_promo_ports_exclusions_and_independent_switch(self):
        request_scenarios = [
            {"request": {"url": "https://ib.snssdk.com/api/ad/inspire"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/v1/inspire_preload"}},
            {"request": {"url": "https://ib.snssdk.com/api/ad/incentive/reward"}},
            {"request": {"url": "https://ad.zijieapi.com:8443/api/ad/v1/banner/"}},
            {"request": {"url": "https://ib.snssdk.com:8443/api/ad/preload"}},
            {"request": {"url": "https://reading.snssdk.com:8443/reading/reader/banner/mget?x=1"}},
        ]
        results = run_script("DragonReadPure.js", request_scenarios)
        for index in (0, 1, 2):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (3, 4, 5):
            self._assert_empty_list_response(results[index])

        body = {"code": 0, "data": {"banner_list": [{"ad_id": "1"}]}}
        response_scenarios = [
            self._response("https://ib.snssdk.com/api/ad/inspire", body),
            self._response("https://ib.snssdk.com/api/ad/v1/incentive/reward", body),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0},
            ),
            self._response(
                "https://reading.snssdk.com:8443/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0},
            ),
            self._response(
                "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
                body,
                argument={"clean_api": 0, "empty_ad_sdk": 0},
            ),
            self._response(
                "https://ib.snssdk.com:8443/api/ad/preload",
                body,
                argument={"clean_api": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", response_scenarios)
        for index in (0, 1):
            self.assertEqual(_done(results[index]), {}, index)
        for index in (2, 3, 5):
            payload = json.loads(_done(results[index])["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
        self.assertEqual(_done(results[4]), {})

    def test_reading_feed_splash_without_trailing_slash_matches(self):
        body = {"code": 0, "data": {"ad_data": [{"id": 1}]}}
        results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://ad.zijieapi.com/api/ad/splash"}},
                {"request": {"url": "https://ad.zijieapi.com/api/ad/splash?x=1"}},
                self._response("https://ad.zijieapi.com/api/ad/splash?x=1", body),
            ],
        )
        for index in (0, 1):
            self._assert_empty_list_response(results[index])
        payload = json.loads(_done(results[2])["body"])
        self.assertEqual(payload["code"], 0)
        self.assertEqual(payload["data"]["ad_data"], [])
        self.assertEqual(payload["data"]["banner_list"], [])

    def test_reader_payload_removes_front_banner_text_link_and_disconnected_ads(self):
        body = {
            "data": {
                "chapter_id": "123",
                "chapter_title": "第一章",
                "chapter_content": "正文内容",
                "page_front_ad": {"ad_id": "f1", "title": "页首广告"},
                "page_middle_ad": {"ad_id": "m1", "title": "页间广告"},
                "page_end_ad": {"ad_id": "e1", "title": "页尾广告"},
                "reader_banner": {"ad_id": "b1", "title": "底部 banner"},
                "reader_text_link_ad": {"ad_id": "t1", "title": "文字链广告"},
                "reader_disconnected_ad": {"ad_id": "d1", "title": "断章广告"},
                "reader_ad_for_sati": {"ad_id": "s1", "title": "阅读器广告"},
                "video_reader_ad": {"ad_id": "v1", "title": "视频广告"},
                "page_front_ad_info": {"ad_id": "f2"},
                "reader_text_link_ad_list": [{"ad_id": "t2"}],
                "reader_disconnected_ad_config": {"ad_id": "d2"},
                "is_page_front_ad": True,
                "is_reader_text_link_ad": True,
                "page_front_ad_id": "f3",
                "reader_text_link_ad_url": "https://example.com/text-link",
                "reader_disconnected_ad_id": "d3",
                "keep": "保留字段",
            }
        }
        results = run_script("DragonReadPure.js", [self._response("https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/book_chapter/v1/", body)])
        data = json.loads(_done(results[0])["body"])["data"]
        for key in (
            "page_front_ad", "page_middle_ad", "page_end_ad", "reader_banner",
            "reader_text_link_ad", "reader_disconnected_ad", "reader_ad_for_sati",
            "video_reader_ad", "page_front_ad_info", "reader_text_link_ad_list",
            "reader_disconnected_ad_config", "page_front_ad_id",
            "reader_text_link_ad_url", "reader_disconnected_ad_id",
        ):
            self.assertNotIn(key, data)
        self.assertIs(data["is_page_front_ad"], False)
        self.assertIs(data["is_reader_text_link_ad"], False)
        self.assertEqual(data["chapter_content"], "正文内容")
        self.assertEqual(data["keep"], "保留字段")

        login_body = {
            "data": {
                "chapter_id": "123",
                "chapter_content": "正文内容",
                "page_front_ad": {"ad_id": "f1", "title": "请先登录后继续阅读"},
            }
        }
        results = run_script("DragonReadPure.js", [self._response("https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/book_chapter/v1/", login_body)])
        self.assertEqual(_done(results[0]), {})

    def test_clean_api_filters_ads_popups_and_drama(self):
        body = {
            "book_id": "book-1",
            "chapter_id": "ch-1",
            "content": "正文内容保持不变",
            "ads": [{"id": 1}],
            "ad_info": {"id": 2},
            "banner_ad": ["b"],
            "ad_list": [],
            "has_ad": True,
            "ad_enable": 1,
            "popup": {"id": 3},
            "show_popup": True,
            "dialog_list": ["d"],
            "splash_config": '{"x":1}',
            "popup_text": "保留",
            "short_play_list": [{"short_play_id": "sp-1", "title": "短剧卡片"}],
            "drama_info": {"drama_id": "d-1", "name": "短剧信息"},
            "drama_genre": "都市",
            "promotion": ["满减", "热销"],
            "promotions": {"discount": 0.8, "title": "满减活动"},
            "promotion_module": [{"id": "p-1", "title": "普通优惠"}],
            "promotion_card": {"book_id": "book-3", "drama_id": "d-5", "title": "书推卡片"},
            "promotion_obj": {"drama_id": "d-2", "title": "推广短剧"},
            "book_promo": {"book_id": "book-2", "drama_id": "d-3", "title": "书内提及短剧"},
            "whitespace_promo": {"drama_id": "   ", "title": "空白ID推广", "cover": "x"},
            "zero_book_promo": {"book_id": 0, "drama_id": "d-7", "title": "零ID图书"},
            "type_card": {"item_type": "short_play", "title": "类型标记短剧"},
            "items": [
                {"id": "normal-1", "title": "普通书", "chapter_id": "c"},
                {"is_ad": True, "title": "广告条目"},
                {"ad_info": {"x": 1}, "title": "带广告字段"},
                {"type": "ad_card", "title": "广告卡片"},
                {"drama_id": "d-4", "title": "短剧卡片2", "cover": "x"},
                {"book_id": "book-4", "drama_id": "d-6", "title": "书内短剧条目"},
                {"book_name": "普通书2", "cover": "x"},
                {"short_play_id": "   ", "title": "空白ID条目", "cover": "x"},
                {"drama_id": True, "name": "布尔ID条目"},
                {"book_id": 0, "drama_id": "d-8", "title": "零ID图书条目"},
                {"is_ad": "TRUE", "title": "大写广告条目"},
                {"isAd": " 1 ", "title": "空白数字广告条目"},
                {"is_ad": "false", "title": "非广告条目"},
            ],
        }
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?x=1"
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "debug": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        out = _json_body(_done(results[0]))
        expected = {
            "book_id": "book-1",
            "chapter_id": "ch-1",
            "content": "正文内容保持不变",
            "ad_list": [],
            "has_ad": False,
            "ad_enable": 0,
            "popup_text": "保留",
            "show_popup": False,
            "drama_genre": "都市",
            "promotion": ["满减", "热销"],
            "promotions": {"discount": 0.8, "title": "满减活动"},
            "promotion_module": [{"id": "p-1", "title": "普通优惠"}],
            "promotion_card": {"book_id": "book-3", "drama_id": "d-5", "title": "书推卡片"},
            "book_promo": {"book_id": "book-2", "drama_id": "d-3", "title": "书内提及短剧"},
            "whitespace_promo": {"drama_id": "   ", "title": "空白ID推广", "cover": "x"},
            "zero_book_promo": {"book_id": 0, "drama_id": "d-7", "title": "零ID图书"},
            "items": [
                {"id": "normal-1", "title": "普通书", "chapter_id": "c"},
                {"book_id": "book-4", "drama_id": "d-6", "title": "书内短剧条目"},
                {"book_name": "普通书2", "cover": "x"},
                {"short_play_id": "   ", "title": "空白ID条目", "cover": "x"},
                {"drama_id": True, "name": "布尔ID条目"},
                {"book_id": 0, "drama_id": "d-8", "title": "零ID图书条目"},
                {"is_ad": "false", "title": "非广告条目"},
            ],
        }
        self.assertEqual(out, expected)
        self.assertTrue(
            any("清理广告 / 弹窗 / 短剧字段" in line for line in results[1]["logs"])
        )

    def test_ad_switch_is_cleaned_and_ad_type_is_not_a_cleanup_hint(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {"ad_switch": {"enabled": True}, "ad_type": "native", "keep": 1},
                argument={"clean_api": 1, "debug": 1},
            ),
            self._response(
                url,
                {"ad_type": "native", "keep": 1},
                argument={"clean_api": 1, "debug": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"ad_type": "native", "keep": 1},
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(results[1]["logs"], [])

    def test_clean_api_toggles_are_independent(self):
        url = "https://reading.snssdk.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "ad_info": {"x": 1},
            "has_ad": 1,
            "popup": {"x": 1},
            "show_popup": True,
            "short_play_list": [{"short_play_id": "s", "title": "t"}],
            "drama_info": {"drama_id": "d", "name": "n"},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 1}),
            self._response(
                url,
                body,
                argument='{"clean_api":"1","popup_clean":"0","drama_clean":"1"}',
            ),
            self._response(
                url,
                body,
                argument="clean_api=1&popup_clean=1&drama_clean=0",
            ),
            self._response(url, body),
            self._response(url, body, argument={"clean_api": 0}),
            self._response(url, body, argument={"clean_api": "{{{clean_api}}}"}),
            self._response(url, body, argument={"净化阅读接口（进阶）": "false"}),
            self._response(
                url,
                body,
                argument={
                    "净化阅读接口（进阶）": "TRUE",
                    "弹窗净化": "FALSE",
                    "短剧推荐净化": "FALSE",
                },
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        parsed = [_json_body(_done(result)) for result in results[:5]]
        for out, clean_popup, clean_drama in (
            (parsed[0], False, False),
            (parsed[1], True, False),
            (parsed[2], False, True),
            (parsed[3], False, True),
            (parsed[4], True, False),
        ):
            self.assertNotIn("ad_info", out)
            self.assertEqual(out["has_ad"], 0)
            if clean_popup:
                self.assertNotIn("popup", out)
                self.assertFalse(out["show_popup"])
            else:
                self.assertEqual(out["popup"], {"x": 1})
                self.assertTrue(out["show_popup"])
            if clean_drama:
                self.assertNotIn("short_play_list", out)
                self.assertNotIn("drama_info", out)
            else:
                self.assertIn("short_play_list", out)
                self.assertIn("drama_info", out)
        default_out = _json_body(_done(results[5]))
        self.assertNotIn("ad_info", default_out)
        self.assertNotIn("popup", default_out)
        self.assertNotIn("short_play_list", default_out)
        self.assertEqual(_done(results[6]), {})
        placeholder_out = _json_body(_done(results[7]))
        self.assertNotIn("ad_info", placeholder_out)
        self.assertEqual(_done(results[8]), {})
        tag_out = _json_body(_done(results[9]))
        self.assertNotIn("ad_info", tag_out)
        self.assertEqual(tag_out["popup"], {"x": 1})
        self.assertTrue(tag_out["show_popup"])
        self.assertIn("short_play_list", tag_out)
        self.assertIn("drama_info", tag_out)

    def test_qx_body_bytes_fallback(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        payload = json.dumps({"book_id": "b", "ad_info": {"x": 1}}).encode("utf-8")
        scenarios = [
            {
                "request": {"url": url},
                "qx": True,
                "noTextDecoder": True,
                "argument": {"clean_api": 1},
                "response": {
                    "status": "HTTP/1.1 200 OK",
                    "body": "",
                    "bodyBytes": list(payload),
                },
            },
            {
                "request": {"url": url},
                "qx": True,
                "noTextDecoder": True,
                "argument": {"clean_api": 1},
                "response": {
                    "status": "HTTP/1.1 200 OK",
                    "body": [],
                    "bodyBytes": list(payload),
                },
            },
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for result in results:
            self.assertEqual(_json_body(_done(result)), {"book_id": "b"})

    def test_clean_api_logs_traversal_limit_in_debug(self):
        nested = {"ad_info": {"x": 1}}
        for _ in range(12):
            nested = {"wrap": nested}
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, nested, argument={"clean_api": 1, "debug": 1})],
        )[0]
        self.assertEqual(_done(result), {})
        self.assertTrue(
            any("清理遍历达到上限" in line for line in result["logs"]), result["logs"]
        )

    def test_reading_api_passthrough_and_safety_guardrails(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, '[{"ad_info":{"x":1}},{"x":1}]', argument={"clean_api": 1}),
            self._response(
                "https://example.com/reading/bookapi/get",
                '{"ad_info":{"x":1}}',
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/other",
                '{"ad_info":{"x":1}}',
                argument={"clean_api": 1},
            ),
            self._response(url, '{"ad_info":{"x":1}', argument={"clean_api": 1}),
            self._response(url, '{"ad_info":1}', argument={"clean_api": 1}),
            self._response(url, '  {"ad_info":{"x":1}}', argument={"clean_api": 1}),
            self._response(
                url,
                '{"book_id":"b","content":"normal text long enough"}',
                argument={"clean_api": 1},
            ),
            self._response(url, "not json but ad_info here", argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(_json_body(_done(results[0])), [{"x": 1}])
        for result in results[1:5] + results[6:]:
            self.assertEqual(_done(result), {})
        self.assertEqual(_json_body(_done(results[5])), {})

    def test_root_arrays_auth_hosts_query_params_and_array_login_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        auth_host_urls = [
            "https://passport.fqnovel.com/api/config",
            "https://login.fqnovel.com/api/config",
            "https://auth.fqnovel.com/api/config",
            "https://sso.fqnovel.com/api/config",
            "https://account.fqnovel.com/api/config",
            "https://security.fqnovel.com/api/config",
            "https://captcha.fqnovel.com/api/config",
            "https://verify.fqnovel.com/api/config",
        ]
        query_urls = [
            f"{url}?login_url=https://example.com/login",
            f"{url}?is_login=1",
            f"{url}?need_login=1",
            f"{url}?must_login=1",
            f"{url}?one_key_login=1",
            f"{url}?need_auth=1",
            f"{url}?auth_type=1",
            f"{url}?auth_url=https://example.com/auth",
            f"{url}?passport_info=1",
            f"{url}?verify_type=1",
        ]
        root_array = [
            {"book_id": "b", "title": "普通书"},
            {"is_ad": True, "title": "广告条目"},
            {"drama_id": "d-1", "title": "短剧卡片", "cover": "x"},
            {"book_id": "b2", "title": "普通书2", "author": "作者"},
        ]
        scenarios = [
            self._response(url, root_array, argument={"clean_api": 1}),
            self._response(
                url,
                [
                    {"is_ad": True, "login_url": "https://example.com/login", "title": "登录提示广告项"},
                    {"is_ad": True, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url + "?access_token=1",
                {"book_id": "b", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        scenarios += [
            self._response(auth_host_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for auth_host_url in auth_host_urls
        ]
        scenarios += [
            self._response(query_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for query_url in query_urls
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            [
                {"book_id": "b", "title": "普通书"},
                {"book_id": "b2", "title": "普通书2", "author": "作者"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"is_ad": True, "login_url": "https://example.com/login", "title": "登录提示广告项"}],
        )
        self.assertEqual(_json_body(_done(results[2])), {"book_id": "b"})
        for result in results[3:]:
            self.assertEqual(_done(result), {})

    def test_response_url_precedence(self):
        scenario = {
            "request": {"url": "https://example.com/not-reading"},
            "response": {
                "url": "https://api5-normal-lf.fqnovel.com/reading/bookapi/get",
                "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
            },
            "argument": {"clean_api": 1},
        }
        result = run_script("DragonReadPure.js", [scenario])[0]
        out = _json_body(_done(result))
        self.assertEqual(out, {"book_id": "b"})

    def test_login_paths_non_2xx_and_login_popups_are_protected(self):
        login_popup = {"login_url": "https://example.com/login", "title": "登录后阅读"}
        auth_popup = {"actions": [{"text": "去登录", "auth": {"token": "t"}}]}
        scenarios = [
            self._response(
                "https://api5-normal-lf.fqnovel.com/reading/bookapi/login",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/passport/auth",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reader/sso/check",
                {"ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            {
                "request": {"url": "https://reading.snssdk.com/reading/bookapi/get"},
                "response": {"status": 500, "body": json.dumps({"ad_info": {"x": 1}})},
                "argument": {"clean_api": 1},
            },
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/reading/get",
                {"book_id": "b", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://api5-normal-lf.fqnovel.com/api/reading/get",
                {"popup": login_popup, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                "https://reading.snssdk.com/reading/bookapi/get",
                {"book_id": "b", "popup": auth_popup, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        for result in results[:4]:
            self.assertEqual(_done(result), {})
        self.assertEqual(_json_body(_done(results[4])), {"book_id": "b"})
        self.assertEqual(_json_body(_done(results[5])), {"popup": login_popup})
        self.assertEqual(
            _json_body(_done(results[6])),
            {"book_id": "b", "popup": auth_popup},
        )

    def test_login_popup_switches_and_field_variants_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        protected = {"login_url": "https://example.com/login", "title": "登录后阅读"}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup_enable": True,
                    "popup": protected,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "show_popup": True,
                    "popup": {"id": 1},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        variants = [
            {"loginStatus": 0},
            {"loginInfo": {"login_url": "https://example.com/login"}},
            {"authUrl": "https://example.com/auth"},
            {"needAuth": True},
            {"action": {"url": "https://example.com/reader/login?next=1"}},
            {"title": "登录后继续阅读"},
            {"authentication": {"method": "sms"}},
            {"authorize": "https://example.com/authorize"},
            {"signout": True},
        ]
        for variant in variants:
            scenarios.append(
                self._response(
                    url,
                    {"book_id": "b", "popup": variant, "ad_info": {"x": 1}},
                    argument={"clean_api": 1},
                )
            )
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "show_popup": True,
                "popup_enable": True,
                "popup": protected,
            },
        )
        self.assertEqual(_json_body(_done(results[1])), {"show_popup": False})
        for variant, result in zip(variants, results[2:]):
            with self.subTest(variant=variant):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", "popup": variant},
                )

    def test_login_window_and_login_config_popups_preserve_popup_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_window = {"login_url": "https://example.com/login", "title": "登录窗口"}
        login_config = {"authentication": True, "show_popup": False}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "login_window": login_window,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "login_config": login_config,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "login_window": login_window},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "show_popup": True,
                "login_config": {"authentication": True, "show_popup": False},
            },
        )

    def test_json_string_login_popup_and_nested_array_item_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_json = '{"loginUrl":"https://example.com/login","needLogin":true,"title":"登录"}'
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": popup_json,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"is_ad": True, "popup": popup_json, "title": "登录字符串广告项"},
                    {"is_ad": True, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "popup": popup_json},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"is_ad": True, "popup": popup_json, "title": "登录字符串广告项"}],
        )

    def test_compound_auth_paths_query_params_and_status_codes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        skip_urls = [
            "https://api5-normal-lf.fqnovel.com/reader/loginCheck",
            "https://api5-normal-lf.fqnovel.com/reading/passportLogin",
            "https://api5-normal-lf.fqnovel.com/api/ssoLogin",
            "https://api5-normal-lf.fqnovel.com/reader/authenticate",
            "https://api5-normal-lf.fqnovel.com/reading/authentication",
            "https://api5-normal-lf.fqnovel.com/api/signout",
            "https://reading.snssdk.com/reading/bookapi/get?login=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?passport=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?auth=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?captcha=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?verify=1",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get?authorization=1",
        ]
        scenarios = [
            self._response(skip_url, {"ad_info": {"x": 1}}, argument={"clean_api": 1})
            for skip_url in skip_urls
        ]
        scenarios.append(
            self._response(
                "https://api5-normal-lf.fqnovel.com/reader/author",
                {
                    "book_id": "b",
                    "author": "作者",
                    "authorInfo": {"name": "作者"},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            )
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {"status": 0, "body": json.dumps({"ad_info": {"x": 1}})},
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": "HTTP/1.1 503 Service Unavailable",
                    "body": json.dumps({"ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": 200,
                    "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        scenarios.append(
            {
                "request": {"url": url},
                "response": {
                    "status": "HTTP/1.1 201 Created",
                    "body": json.dumps({"book_id": "b", "ad_info": {"x": 1}}),
                },
                "argument": {"clean_api": 1},
            }
        )
        results = run_script("DragonReadPure.js", scenarios)
        count = len(skip_urls)
        for result in results[:count]:
            self.assertEqual(_done(result), {})
        self.assertEqual(
            _json_body(_done(results[count])),
            {"book_id": "b", "author": "作者", "authorInfo": {"name": "作者"}},
        )
        self.assertEqual(_done(results[count + 1]), {})
        self.assertEqual(_done(results[count + 2]), {})
        self.assertEqual(
            _json_body(_done(results[count + 3])),
            {"book_id": "b"},
        )
        self.assertEqual(
            _json_body(_done(results[count + 4])),
            {"book_id": "b"},
        )

    def test_single_field_responses_trigger_early_scan(self):
        js = (SCRIPTS_DIR / "DragonReadPure.js").read_text(encoding="utf-8")

        def regex_keys(name: str) -> list[str]:
            match = re.search(rf"const {name} = /\^\(\?:([^)]*)\)\$/;", js)
            self.assertIsNotNone(match, name)
            keys = match.group(1).split("|")
            self.assertTrue(keys)
            for key in keys:
                self.assertRegex(key, r"^[A-Za-z0-9_]+$")
            return keys

        object_keys = list(dict.fromkeys(
            regex_keys("AD_OBJ_KEY") + regex_keys("POPUP_OBJ_KEY")
        ))
        switch_keys = list(dict.fromkeys(
            regex_keys("AD_SWITCH_KEY") + regex_keys("POPUP_SWITCH_KEY")
        ))
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        padding = "padding-value"
        scenarios = [
            self._response(
                url,
                {"book_id": "b", key: {"x": 1}, "padding": padding},
                argument={"clean_api": 1},
            )
            for key in object_keys
        ] + [
            self._response(
                url,
                {"book_id": "b", key: True, "padding": padding},
                argument={"clean_api": 1},
            )
            for key in switch_keys
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for key, result in zip(object_keys, results[:len(object_keys)]):
            with self.subTest(kind="object", key=key):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", "padding": padding},
                )
        for key, result in zip(switch_keys, results[len(object_keys):]):
            with self.subTest(kind="switch", key=key):
                self.assertEqual(
                    _json_body(_done(result)),
                    {"book_id": "b", key: False, "padding": padding},
                )


    def test_reader_page_in_page_ads_and_bottom_promotions_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "chapter_title": "第一章",
            "content": "正文内容保持不变",
            "elements": [
                {"type": "paragraph", "text": "第一段正文"},
                {"type": "ad", "ad_id": "a1", "title": "页内广告"},
                {"element_type": "reader_ad", "ad_type": "native", "id": "a2"},
                {"type": "text_link_ad", "text": "文字链广告"},
                {"rec_id": "rec1", "title": "带推荐ID元素"},
                {"type": "recommend_book", "title": "推荐书元素"},
                {"type": "bottom_book_recommend", "title": "底部书籍元素"},
                {"type": "same_author_books", "title": "同作者元素"},
                {"type": "chapter_end_banner", "title": "章末横幅元素"},
                {"type": "bottom_recommend_list", "title": "底部推荐列表元素"},
                {"type": "page_bottom_recommend_book", "title": "页面底部推荐书元素"},
                {"type": "end_page_recommend", "title": "结束页推荐元素"},
                {"type": "chapter_end_recommend", "title": "章末推荐元素"},
                {"type": "chapter_end_promo_items", "title": "动态类型推广元素"},
                {"page_bottom_promo_id": "pid42", "title": "动态ID推广元素"},
                {"type": "login_banner", "title": "登录横幅元素"},
                {"type": "download_card", "title": "下载卡片元素"},
                {"type": "guide_banner", "title": "引导横幅元素"},
                {"type": "promo_card", "promo_id": "p1", "title": "底部推广卡"},
                {"is_promo": True, "login_url": "https://example.com/login", "title": "登录推广项"},
                {"type": "paragraph", "text": "无广告段落", "ad_type": 0},
                {"type": "paragraph", "text": "第二段正文"},
            ],
            "reader_bottom_ad": {"id": "bottom-ad"},
            "bottom_recommend": [{"book_id": "r1", "title": "底部推荐"}],
            "chapter_end_recommend": {"book_id": "r2", "title": "章末推荐"},
            "recommend_books": [{"book_id": "r3", "title": "推荐书"}],
            "guess_like": [{"book_id": "r4", "title": "猜你喜欢"}],
            "banner_info": {"id": "b1", "title": "顶部横幅"},
            "recommend": [{"book_id": "r6", "title": "推荐模块"}],
            "invite_banner": {"title": "邀请横幅"},
            "float_banner": {"title": "浮层横幅"},
            "reader_promo_banner": "https://example.com/banner.png",
            "bottom_promo": '{"book_id":"r5","title":"JSON推广"}',
            "bottom_ad": {"id": "bottom-ad2"},
            "bottom_ads": [{"id": "bottom-ad3"}],
            "page_bottom_banner": {"title": "底部横幅"},
            "related_books": [{"book_id": "r7", "title": "相关推荐"}],
            "similar_books": [{"book_id": "r8", "title": "相似推荐"}],
            "same_author": {"login_url": "https://example.com/login", "title": "同作者登录提示"},
            "same_category": [{"book_id": "r9", "title": "同分类"}],
            "more_recommend": {"book_id": "r10", "title": "更多推荐"},
            "bottom_modules": [{"type": "bottom_module", "title": "底部模块"}],
            "reader_bottom_modules": [{"type": "recommend_book", "title": "阅读底部模块"}],
            "chapter_end_banner": {"title": "章末横幅"},
            "end_page_ad": {"id": "end-ad"},
            "reader_end_banner": {"title": "阅读结束横幅"},
            "bottom_recommend_card": {"title": "底部推荐卡"},
            "bottom_books": [{"book_id": "r11", "title": "底部书籍"}],
            "bottom_book_recommend": {"book_id": "r12", "title": "底部书籍推荐"},
            "page_bottom_recommend": [{"book_id": "r13", "title": "页面底部推荐"}],
            "reader_related_books": [{"book_id": "r14", "title": "阅读相关书"}],
            "same_author_books": [{"book_id": "r15", "title": "同作者书"}],
            "same_category_books": [{"book_id": "r16", "title": "同分类书"}],
            "author_recommend": [{"book_id": "r17", "title": "作者推荐"}],
            "category_recommend": [{"book_id": "r18", "title": "分类推荐"}],
            "more_books": [{"book_id": "r19", "title": "更多书籍"}],
            "bottom_ad_list": [{"id": "ba1"}],
            "bottom_ad_info": {"id": "ba2"},
            "bottom_ad_data": {"id": "ba3"},
            "bottom_banner_list": [{"title": "底部横幅列表"}],
            "bottom_banner_info": {"title": "底部横幅信息"},
            "bottom_recommend_list": [{"book_id": "r20", "title": "底部推荐列表"}],
            "bottom_recommend_info": {"book_id": "r21", "title": "底部推荐信息"},
            "bottom_recommend_data": {"book_id": "r22", "title": "底部推荐数据"},
            "bottom_recommend_module": {"book_id": "r23", "title": "底部推荐模块"},
            "reader_bottom_recommend_list": [{"book_id": "r24", "title": "阅读底部推荐列表"}],
            "reader_bottom_recommend_info": {"book_id": "r25", "title": "阅读底部推荐信息"},
            "page_bottom_recommend_list": [{"book_id": "r26", "title": "页面底部推荐列表"}],
            "page_bottom_recommend_info": {"book_id": "r27", "title": "页面底部推荐信息"},
            "page_bottom_books": [{"book_id": "r28", "title": "页面底部书"}],
            "end_page_recommend": {"book_id": "r29", "title": "结束页推荐"},
            "end_page_recommend_books": [{"book_id": "r30", "title": "结束页推荐书"}],
            "chapter_end_recommend_books": [{"book_id": "r31", "title": "章末推荐书"}],
            "chapter_end_module": {"login_url": "https://example.com/login", "title": "章末登录模块"},
            "page_bottom_recommend_items": [{"book_id": "r40", "title": "动态推荐项"}],
            "page_author_recommend_items": [{"book_id": "r41", "title": "作者动态推荐项"}],
            "chapter_end_banner_items": {"title": "动态横幅项"},
            "chapter_end_ad_items": "https://example.com/dynamic.png",
            "page_bottom_promo_items": {"login_url": "https://example.com/login", "title": "登录动态推广"},
            "login_banner": {"title": "活动横幅"},
            "passport_banner": {"title": "个人中心横幅"},
            "banner_url": "https://example.com/banner.png",
            "page_bottom_banner_url": "https://example.com/page-banner.png",
            "chapter_end_promo_image": {"url": "https://example.com/promo.png"},
            "recommend_icon": "https://example.com/icon.png",
            "bottom_promo_link": "https://example.com/login",
            "login_banner_url": "https://example.com/login",
            "banner_image_url": "https://example.com/banner-image.png",
            "page_bottom_banner_bg_url": "https://example.com/banner-bg.png",
            "chapter_end_promo_popup_image": "https://example.com/popup.png",
            "page_bottom_recommend_book_cover": "https://example.com/cover.png",
            "banner_login_url": "https://example.com/special-link",
            "bottom_download": {"title": "底部下载"},
            "download_card": {"title": "下载卡片"},
            "download_banner": {"title": "下载横幅"},
            "app_download_card": {"title": "应用下载卡"},
            "app_download_banner": {"title": "应用下载横幅"},
            "open_app_card": {"title": "打开App卡"},
            "open_app_banner": {"title": "打开App横幅"},
            "deeplink_card": {"title": "跳转卡"},
            "deeplink_banner": {"title": "跳转横幅"},
            "cta_card": {"title": "CTA卡"},
            "cta_banner": {"login_url": "https://example.com/login", "title": "登录引导横幅"},
            "guide_card": {"title": "引导卡"},
            "guide_banner": {"title": "引导横幅"},
            "bottom_recommend_books": {"login_url": "https://example.com/login", "title": "登录推荐书"},
            "bottom_download_show": True,
            "download_card_show": "1",
            "download_banner_show": 1,
            "open_app_banner_show": True,
            "deeplink_banner_show": "1",
            "cta_banner_show": 1,
            "guide_card_show": True,
            "bottom_ad_list_show": True,
            "bottom_banner_list_show": "1",
            "bottom_recommend_list_show": 1,
            "bottom_recommend_card_show": True,
            "page_bottom_recommend_show": "1",
            "page_bottom_recommend_enable": 1,
            "end_page_recommend_show": True,
            "end_page_recommend_enable": "1",
            "chapter_end_recommend_show": 1,
            "chapter_end_recommend_enable": True,
            "reader_bottom_modules_show": "1",
            "reader_bottom_modules_enable": 1,
            "reader_related_show": True,
            "chapter_end_promo_visible": True,
            "page_author_recommend_show": True,
            "page_bottom_ad_show": True,
            "page_bottom_banner_show": "1",
            "reader_bottom_banner_show": 1,
            "chapter_banner_show": True,
            "end_page_ad_show": "1",
            "bottom_books_show": 1,
            "related_books_visible": True,
            "same_author_switch": "1",
            "reader_ad_show": True,
            "reader_banner_show": "1",
            "show_bottom_banner": 1,
            "bottom_recommend_show": True,
            "reader_recommend_enable": "1",
            "related_books_show": 1,
            "reader_promo": {"login_url": "https://example.com/login", "title": "登录提示推广"},
            "chapter_list": [{"chapter_id": "c2", "title": "第二章"}],
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "debug": 1})],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            {
                "book_id": "b",
                "chapter_id": "c",
                "chapter_title": "第一章",
                "content": "正文内容保持不变",
                "elements": [
                    {"type": "paragraph", "text": "第一段正文"},
                    {"type": "login_banner", "title": "登录横幅元素"},
                    {"is_promo": True, "login_url": "https://example.com/login", "title": "登录推广项"},
                    {"type": "paragraph", "text": "无广告段落", "ad_type": 0},
                    {"type": "paragraph", "text": "第二段正文"},
                ],
                "reader_ad_show": False,
                "reader_banner_show": "0",
                "show_bottom_banner": 0,
                "bottom_download_show": False,
                "download_card_show": "0",
                "download_banner_show": 0,
                "open_app_banner_show": False,
                "deeplink_banner_show": "0",
                "cta_banner_show": 0,
                "guide_card_show": False,
                "bottom_ad_list_show": False,
                "bottom_banner_list_show": "0",
                "bottom_recommend_list_show": 0,
                "bottom_recommend_card_show": False,
                "page_bottom_recommend_show": "0",
                "page_bottom_recommend_enable": 0,
                "end_page_recommend_show": False,
                "end_page_recommend_enable": "0",
                "chapter_end_recommend_show": 0,
                "chapter_end_recommend_enable": False,
                "reader_bottom_modules_show": "0",
                "reader_bottom_modules_enable": 0,
                "reader_related_show": False,
                "chapter_end_promo_visible": False,
                "page_author_recommend_show": False,
                "page_bottom_ad_show": False,
                "page_bottom_banner_show": "0",
                "reader_bottom_banner_show": 0,
                "chapter_banner_show": False,
                "end_page_ad_show": "0",
                "bottom_books_show": 0,
                "related_books_visible": False,
                "same_author_switch": "0",
                "bottom_recommend_show": False,
                "reader_recommend_enable": "0",
                "related_books_show": 0,
                "same_author": {"login_url": "https://example.com/login", "title": "同作者登录提示"},
                "cta_banner": {"login_url": "https://example.com/login", "title": "登录引导横幅"},
                "chapter_end_module": {"login_url": "https://example.com/login", "title": "章末登录模块"},
                "page_bottom_promo_items": {"login_url": "https://example.com/login", "title": "登录动态推广"},
                "login_banner": {"title": "活动横幅"},
                "passport_banner": {"title": "个人中心横幅"},
                "bottom_promo_link": "https://example.com/login",
                "login_banner_url": "https://example.com/login",
                "banner_login_url": "https://example.com/special-link",
                "bottom_recommend_books": {"login_url": "https://example.com/login", "title": "登录推荐书"},
                "reader_promo": {"login_url": "https://example.com/login", "title": "登录提示推广"},
                "chapter_list": [{"chapter_id": "c2", "title": "第二章"}],
            },
        )
        self.assertTrue(
            any("阅读页推广" in line for line in result["logs"]), result["logs"]
        )

    def test_reader_clean_toggle_aliases_and_non_reader_context(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ad_info": {"core": True},
            "reader_bottom_ad": {"id": "a"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "bottom_ad": {"id": "a2"},
            "related_books": [{"book_id": "r2", "title": "相关推荐"}],
            "bottom_books": [{"book_id": "r3", "title": "底部书籍"}],
            "bottom_recommend_list": [{"book_id": "r4", "title": "底部推荐列表"}],
            "open_app_card": {"title": "打开App卡"},
            "bottom_recommend_show": True,
            "download_card_show": True,
            "end_page_recommend_show": True,
            "page_bottom_ad_show": True,
            "elements": [
                {"element_type": "reader_ad", "title": "阅读页广告"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
            self._response(
                url,
                body,
                argument={"clean_api": 1, "reader_clean": 0, "drama_clean": 0},
            ),
            self._response(
                url,
                body,
                argument={"clean_api": 1, "阅读页广告推广净化": "FALSE", "drama_clean": 0},
            ),
            self._response(url, body, argument=[1, 1, 0, 0, 0, 0]),
            self._response(
                url, body, argument="clean_api=1&reader_clean=0&drama_clean=0"
            ),
            self._response(
                url,
                {"chapter_id": "c", "content": "正文", "reader_bottom_ad": {"id": "a"}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "recommend_books": [{"book_id": "r", "title": "推荐"}],
                    "reader_bottom_ad": {"id": "a"},
                    "bottom_ad": {"id": "a2"},
                    "related_books": [{"book_id": "r2", "title": "相关推荐"}],
                    "bottom_recommend_list": [{"book_id": "r4", "title": "非阅读推荐列表"}],
                    "open_app_card": {"title": "非阅读打开App卡"},
                    "bottom_recommend_show": True,
                    "download_card_show": True,
                    "end_page_recommend_show": True,
                    "page_bottom_recommend_items": [{"book_id": "r5", "title": "非阅读动态推荐"}],
                    "chapter_end_promo_visible": True,
                    "banner_image_url": "https://example.com/nonreader-composite.png",
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "reader_elements": [
                        {"type": "paragraph", "text": "正文"},
                        {"type": "ad", "title": "页内广告"},
                        {"type": "recommend_book", "title": "底部推荐"},
                        {"type": "paragraph", "text": "第二段"},
                    ],
                    "bottom_ad": {"id": "a"},
                    "related_books": [{"book_id": "r", "title": "推荐"}],
                    "bottom_recommend_show": True,
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "ad", "title": "页内广告"},
                    {"type": "bottom_book_recommend", "title": "底部推荐"},
                ],
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                [
                    {"type": "paragraph", "text": "唯一正文"},
                    {"type": "bottom_book_recommend", "title": "普通推荐"},
                    {"type": "link", "title": "普通链接"},
                ],
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "reader_content": "正文",
                    "bottom_books": [{"book_id": "r", "title": "底部书"}],
                    "end_page_ad": {"id": "a"},
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_items": [{"book_id": "r", "title": "动态推荐"}],
                    "chapter_end_promo_visible": True,
                },
                argument={"clean_api": 1, "drama_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        on_out = _json_body(_done(results[0]))
        self.assertEqual(
            on_out,
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bottom_recommend_show": False,
                "download_card_show": False,
                "end_page_recommend_show": False,
                "page_bottom_ad_show": False,
                "elements": [{"type": "paragraph", "text": "正文段落"}],
            },
        )
        expected_off = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_bottom_ad": {"id": "a"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "bottom_ad": {"id": "a2"},
            "related_books": [{"book_id": "r2", "title": "相关推荐"}],
            "bottom_books": [{"book_id": "r3", "title": "底部书籍"}],
            "bottom_recommend_list": [{"book_id": "r4", "title": "底部推荐列表"}],
            "open_app_card": {"title": "打开App卡"},
            "bottom_recommend_show": True,
            "download_card_show": True,
            "end_page_recommend_show": True,
            "page_bottom_ad_show": True,
            "elements": [
                {"element_type": "reader_ad", "title": "阅读页广告"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        for result in results[1:5]:
            with self.subTest(result=result):
                self.assertEqual(_json_body(_done(result)), expected_off)
        self.assertEqual(
            _json_body(_done(results[5])),
            {"chapter_id": "c", "content": "正文"},
        )
        self.assertEqual(
            _json_body(_done(results[6])),
            {
                "book_id": "b",
                "recommend_books": [{"book_id": "r", "title": "推荐"}],
                "reader_bottom_ad": {"id": "a"},
                "bottom_ad": {"id": "a2"},
                "related_books": [{"book_id": "r2", "title": "相关推荐"}],
                "bottom_recommend_list": [{"book_id": "r4", "title": "非阅读推荐列表"}],
                "open_app_card": {"title": "非阅读打开App卡"},
                "bottom_recommend_show": True,
                "download_card_show": True,
                "end_page_recommend_show": True,
                "page_bottom_recommend_items": [{"book_id": "r5", "title": "非阅读动态推荐"}],
                "chapter_end_promo_visible": True,
                "banner_image_url": "https://example.com/nonreader-composite.png",
            },
        )
        self.assertEqual(
            _json_body(_done(results[7])),
            {
                "book_id": "b",
                "reader_elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "第二段"},
                ],
                "bottom_recommend_show": False,
            },
        )
        self.assertEqual(
            _json_body(_done(results[8])),
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[9]), {})
        self.assertEqual(
            _json_body(_done(results[10])),
            {"reader_content": "正文"},
        )
        self.assertEqual(
            _json_body(_done(results[11])),
            {
                "chapter_id": "c",
                "content": "正文",
                "chapter_end_promo_visible": False,
            },
        )

    def test_reader_container_aliases_switch_states_and_nested_promo_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_recommend_area": [{"book_id": "r", "title": "区域推荐"}],
            "chapter_end_promo_box": {"title": "盒推广"},
            "bottom_ad_section": {"id": "s1"},
            "reader_banner_wrapper": "https://example.com/wrapper.png",
            "page_bottom_promo_panel": [{"id": "p1"}],
            "page_bottom_banner_images": [
                "https://example.com/1.png",
                "https://example.com/2.png",
            ],
            "chapter_end_promo_resources": {"items": [1, 2]},
            "page_bottom_ad_links": ["https://example.com/cta"],
            "reader_recommend_covers": ["https://example.com/cover.png"],
            "page_bottom_ad_display": True,
            "chapter_end_promo_allowed": "1",
            "reader_banner_on": "true",
            "page_bottom_promo_on": "open",
            "page_bottom_ad_on": "on",
            "bottom_ad_display": "show",
            "reader_recommend_enabled": "enabled",
            "page_bottom_recommend_panel": {
                "login_url": "https://example.com/login",
                "title": "登录推荐面板",
            },
            "page_bottom_banner_links": ["https://example.com/login"],
            "elements": [
                {
                    "title": "嵌套推荐卡",
                    "recommend_info": {"book_id": "r2", "title": "嵌套推荐"},
                },
                {
                    "title": "嵌套动态推广卡",
                    "page_bottom_promo_card": {"title": "动态推广"},
                },
                {
                    "title": "嵌套登录卡",
                    "recommend_info": {
                        "login_url": "https://example.com/login",
                        "title": "登录推荐",
                    },
                },
                {"title": "空嵌套卡", "recommend_info": {}},
                {
                    "title": "普通段落",
                    "text": "正文",
                    "recommend": False,
                },
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_recommend_area": [
                        {"book_id": "r3", "title": "非阅读区域推荐"}
                    ],
                    "page_bottom_ad_display": True,
                    "page_bottom_banner_images": ["https://example.com/nr.png"],
                    "elements": [
                        {
                            "title": "非阅读嵌套卡",
                            "recommend_info": {"book_id": "r4", "title": "非阅读推荐"},
                        }
                    ],
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_area": [
                        {"book_id": "r5", "title": "关闭开关区域推荐"}
                    ],
                    "page_bottom_ad_display": True,
                    "elements": [
                        {
                            "title": "关闭开关嵌套卡",
                            "recommend_info": {"book_id": "r6", "title": "关闭开关推荐"},
                        }
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "page_bottom_ad_display": False,
                "chapter_end_promo_allowed": "0",
                "reader_banner_on": "false",
                "page_bottom_promo_on": "close",
                "page_bottom_ad_on": "off",
                "bottom_ad_display": "hide",
                "reader_recommend_enabled": "disabled",
                "page_bottom_recommend_panel": {
                    "login_url": "https://example.com/login",
                    "title": "登录推荐面板",
                },
                "page_bottom_banner_links": ["https://example.com/login"],
                "elements": [
                    {
                        "title": "嵌套登录卡",
                        "recommend_info": {
                            "login_url": "https://example.com/login",
                            "title": "登录推荐",
                        },
                    },
                    {"title": "空嵌套卡", "recommend_info": {}},
                    {
                        "title": "普通段落",
                        "text": "正文",
                        "recommend": False,
                    },
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "page_bottom_recommend_area": [
                    {"book_id": "r3", "title": "非阅读区域推荐"}
                ],
                "page_bottom_ad_display": True,
                "page_bottom_banner_images": ["https://example.com/nr.png"],
                "elements": [
                    {
                        "title": "非阅读嵌套卡",
                        "recommend_info": {"book_id": "r4", "title": "非阅读推荐"},
                    }
                ],
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_camel_dynamic_keys_and_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "pageBottomRecommendItems": [{"book_id": "r1", "title": "驼峰推荐"}],
            "chapterEndPromoVisible": True,
            "isPageBottomPromo": True,
            "bannerImageUrl": "https://example.com/banner-image.png",
            "pageBottomPromoLink": "https://example.com/special-offer",
            "pageAuthorRecommendShow": "1",
            "bannerLoginUrl": "https://example.com/special-link",
            "loginBanner": {"title": "活动横幅"},
            "pageLoginBanner": {"title": "登录横幅"},
            "readerConfig": {
                "hasChapterEndRecommend": "1",
                "bannerAuthUrl": "https://example.com/special-link",
            },
            "elements": [
                {"type": "chapterEndPromoItems", "title": "驼峰类型推广"},
                {"pageBottomPromoId": "pid-camel", "title": "驼峰ID推广"},
                {"type": "loginBanner", "title": "驼峰登录横幅"},
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "pageBottomRecommendItems": [
                        {"book_id": "r2", "title": "仅驼峰推荐"}
                    ],
                    "chapterEndPromoVisible": True,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "bookId": "b",
                    "isPageBottomPromo": True,
                    "pageBottomRecommendItems": [
                        {"book_id": "r3", "title": "非阅读驼峰推荐"}
                    ],
                    "bannerImageUrl": "https://example.com/nonreader-camel.png",
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "isPageBottomPromo": True,
                    "bannerImageUrl": "https://example.com/off-camel.png",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "PageBottomRecommendItems": [
                        {"book_id": "r4", "title": "帕斯卡推荐"}
                    ],
                    "ChapterEndPromoVisible": True,
                    "BannerImageUrl": "https://example.com/pascal.png",
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "chapterEndPromoVisible": False,
                "isPageBottomPromo": False,
                "pageAuthorRecommendShow": "0",
                "bannerLoginUrl": "https://example.com/special-link",
                "loginBanner": {"title": "活动横幅"},
                "pageLoginBanner": {"title": "登录横幅"},
                "readerConfig": {
                    "hasChapterEndRecommend": "0",
                    "bannerAuthUrl": "https://example.com/special-link",
                },
                "elements": [
                    {"type": "loginBanner", "title": "驼峰登录横幅"},
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "chapter_id": "c",
                "content": "正文",
                "chapterEndPromoVisible": False,
            },
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "bookId": "b",
                "isPageBottomPromo": True,
                "pageBottomRecommendItems": [
                    {"book_id": "r3", "title": "非阅读驼峰推荐"}
                ],
                "bannerImageUrl": "https://example.com/nonreader-camel.png",
            },
        )
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(
            _json_body(_done(results[4])),
            {
                "chapter_id": "c",
                "content": "正文",
                "ChapterEndPromoVisible": False,
            },
        )

    def test_reader_promo_flags_are_cleared_only_in_reader_context(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "is_promo": True,
            "is_reader_ad": "1",
            "is_recommend": 1,
            "has_promo": "true",
            "is_banner_ad": "yes",
            "is_related_book": True,
            "is_related": True,
            "is_same_author": True,
            "is_page_bottom_promo": True,
            "has_chapter_end_recommend": "1",
            "need_page_bottom_banner": "true",
            "is_page_author_banner": 1,
            "has_recommend": {
                "login_url": "https://example.com/login",
                "title": "登录推荐",
            },
            "reader_config": {
                "is_promo": True,
                "has_recommend": "1",
                "is_banner_ad": 1,
                "is_related": True,
                "is_page_bottom_promo": "yes",
                "login_hint": "登录后查看完整推荐",
            },
            "elements": [
                {"is_promo": True, "title": "数组推广"},
                {"is_page_bottom_promo": True, "title": "动态标记推广"},
                {
                    "has_chapter_end_recommend": True,
                    "login_url": "https://example.com/login",
                    "title": "登录动态标记推广",
                },
                {"type": "paragraph", "text": "正文段落"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1, "debug": 1}),
            self._response(
                url,
                {
                    "book_id": "b",
                    "is_promo": True,
                    "has_recommend": "1",
                    "is_page_bottom_promo": True,
                    "has_chapter_end_recommend": "1",
                    "page_bottom_banner_url": "https://example.com/nonreader-banner.png",
                    "reader_config": {"is_related": True},
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "is_promo": True,
                    "has_recommend": "1",
                    "banner_image_url": "https://example.com/off-composite.png",
                    "elements": [
                        {"type": "chapter_end_promo_items", "title": "关闭开关动态类型"},
                        {"page_bottom_promo_id": "pid-off", "title": "关闭开关动态ID"},
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "is_promo": False,
                "is_reader_ad": "0",
                "is_recommend": 0,
                "has_promo": "false",
                "is_banner_ad": "no",
                "is_related_book": False,
                "is_related": False,
                "is_same_author": False,
                "is_page_bottom_promo": False,
                "has_chapter_end_recommend": "0",
                "need_page_bottom_banner": "false",
                "is_page_author_banner": 0,
                "has_recommend": {
                    "login_url": "https://example.com/login",
                    "title": "登录推荐",
                },
                "reader_config": {
                    "is_promo": False,
                    "has_recommend": "0",
                    "is_banner_ad": 0,
                    "is_related": False,
                    "is_page_bottom_promo": "no",
                    "login_hint": "登录后查看完整推荐",
                },
                "elements": [
                    {
                        "has_chapter_end_recommend": True,
                        "login_url": "https://example.com/login",
                        "title": "登录动态标记推广",
                    },
                    {"type": "paragraph", "text": "正文段落"},
                ],
            },
        )
        self.assertTrue(
            any("阅读页标记:is_promo" in line for line in results[0]["logs"]),
            results[0]["logs"],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "is_promo": True,
                "has_recommend": "1",
                "is_page_bottom_promo": True,
                "has_chapter_end_recommend": "1",
                "page_bottom_banner_url": "https://example.com/nonreader-banner.png",
                "reader_config": {"is_related": True},
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_clean_preserves_login_popup_and_login_hint_fields(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "show_popup": True,
            "popup": {"login_url": "https://example.com/login", "title": "登录弹窗"},
            "reader_bottom_ad": {"id": "ad"},
            "reader_promo": {
                "loginUrl": "https://example.com/login",
                "needLogin": True,
                "title": "登录推广",
            },
            "bottom_recommend": [{"book_id": "r", "title": "普通推荐"}],
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1})],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "show_popup": True,
                "popup": {"login_url": "https://example.com/login", "title": "登录弹窗"},
                "reader_promo": {
                    "loginUrl": "https://example.com/login",
                    "needLogin": True,
                    "title": "登录推广",
                },
            },
        )

    def test_reader_book_prefixes_verb_switches_and_placeholder_values(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "book_page_bottom_ad": {"id": "bpa"},
            "novel_chapter_end_recommend": [{"book_id": "r1"}],
            "book_reader_banner_widget": "https://example.com/widget.png",
            "novel_bottom_promo_layout": {"title": "推广布局"},
            "show_page_bottom_ad": True,
            "showPageBottomPromoList": "1",
            "enable_chapter_end_promo_card": True,
            "need_reader_bottom_banner": "true",
            "page_bottom_ad_creative_id": "crid",
            "chapter_end_banner_template_id": "tpl",
            "page_bottom_ad_html": "<div>ad</div>",
            "chapter_end_promo_desc": "推广描述",
            "book_page_bottom_ad_login_url": "https://example.com/login",
            "elements": [
                {"type": "paragraph", "text": "正文1", "recommend_info": "{}"},
                {"type": "paragraph", "text": "正文2", "page_bottom_banner_images": []},
                {
                    "type": "paragraph",
                    "text": "正文3",
                    "recommend_info": {"enabled": False},
                },
                {"type": "paragraph", "text": "正文4", "recommend_info": "false"},
                {"type": "paragraph", "text": "正文5", "recommend_info": "0"},
                {"is_promo": "on", "title": "开关值推广"},
                {"type": "ad", "is_ad": "enabled", "title": "开关值广告"},
                {
                    "novel_page_bottom_promo_card": {"title": "嵌套动推"},
                    "title": "嵌套推广",
                },
                {"recommend_info": "false", "text": "保留正文", "type": "paragraph"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1, "debug": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "book_page_bottom_ad": {"id": "n1"},
                    "show_page_bottom_ad": True,
                    "need_reader_bottom_banner": "true",
                    "page_bottom_ad_html": "<div>nonreader</div>",
                    "page_bottom_ad_creative_id": "cid",
                    "ad_info": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "book_page_bottom_ad": {"id": "off"},
                    "showPageBottomPromoList": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "show_page_bottom_ad": False,
                "showPageBottomPromoList": "0",
                "enable_chapter_end_promo_card": False,
                "need_reader_bottom_banner": "false",
                "book_page_bottom_ad_login_url": "https://example.com/login",
                "elements": [
                    {"type": "paragraph", "text": "正文1", "recommend_info": "{}"},
                    {
                        "type": "paragraph",
                        "text": "正文2",
                        "page_bottom_banner_images": [],
                    },
                    {
                        "type": "paragraph",
                        "text": "正文3",
                        "recommend_info": {"enabled": False},
                    },
                    {"type": "paragraph", "text": "正文4", "recommend_info": "false"},
                    {"type": "paragraph", "text": "正文5", "recommend_info": "0"},
                    {
                        "recommend_info": "false",
                        "text": "保留正文",
                        "type": "paragraph",
                    },
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "book_page_bottom_ad": {"id": "n1"},
                "show_page_bottom_ad": True,
                "need_reader_bottom_banner": "true",
                "page_bottom_ad_html": "<div>nonreader</div>",
                "page_bottom_ad_creative_id": "cid",
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_placeholder_promo_ids_login_keys_and_status_suffixes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "rec_id": 0,
            "page_bottom_promo_id": "pid-1",
            "page_bottom_ad_status": True,
            "isChapterEndPromoActive": "1",
            "reader_bottom_banner_available": 1,
            "showPageBottomPromoState": True,
            "elements": [
                {"type": "paragraph", "text": "默认ID段落", "rec_id": 0},
                {"type": "paragraph", "text": "默认ID字符串", "rec_id": "0"},
                {
                    "type": "paragraph",
                    "text": "负数ID段落",
                    "page_bottom_promo_id": "-1",
                },
                {"type": "paragraph", "text": "有效ID段落", "rec_id": "rec-2"},
                {"type": "paragraph", "text": "动态有效ID", "page_bottom_promo_id": 42},
                {
                    "type": "paragraph",
                    "text": "嵌套登录键",
                    "reader_bottom_ad": {
                        "loginBanner": {"title": "登录提示"},
                    },
                },
                {"type": "paragraph", "text": "普通正文"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_ad_status": True,
                    "isChapterEndPromoActive": "1",
                    "showPageBottomPromoState": True,
                    "elements": [
                        {"type": "paragraph", "text": "默认ID", "rec_id": 0}
                    ],
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"type": "chapterParagraph", "text": "正文一"},
                    {"type": "pageText", "text": "正文二"},
                    {"type": "pageBottomPromoCard", "title": "底部推广"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_ad_status": True,
                    "showPageBottomPromoState": True,
                    "page_bottom_promo_id": "pid-off",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "rec_id": 0,
                "page_bottom_ad_status": False,
                "isChapterEndPromoActive": "0",
                "reader_bottom_banner_available": 0,
                "showPageBottomPromoState": False,
                "elements": [
                    {"type": "paragraph", "text": "默认ID段落", "rec_id": 0},
                    {"type": "paragraph", "text": "默认ID字符串", "rec_id": "0"},
                    {
                        "type": "paragraph",
                        "text": "负数ID段落",
                        "page_bottom_promo_id": "-1",
                    },
                    {
                        "type": "paragraph",
                        "text": "嵌套登录键",
                        "reader_bottom_ad": {
                            "loginBanner": {"title": "登录提示"},
                        },
                    },
                    {"type": "paragraph", "text": "普通正文"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            [
                {"type": "chapterParagraph", "text": "正文一"},
                {"type": "pageText", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[3]), {})

    def test_reader_ad_login_guards_camel_types_and_bottom_containers(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_recommend_shelf": [{"book_id": "r1"}],
            "reader_chapter_promo_rail": {"title": "栏杆推广"},
            "chapter_end_ad_dock": "https://example.com/dock.png",
            "bottom_banner_tray": [{"id": "t1"}],
            "page_bottom_promo_channel": {"id": "ch"},
            "reader_recommend_band": [{"id": 1}],
            "pageBottomPromoRail": {"title": "驼峰推广栏"},
            "pageBottomPromoBox": True,
            "chapter_end_ad_toggle": "1",
            "isChapterEndAdToggle": "show",
            "ad_enable": True,
            "ad_info": {
                "login_url": "https://example.com/login",
                "title": "登录广告配置",
            },
            "show_ad": {"loginBanner": {"title": "登录提示"}},
            "ad_data": {"id": "normal"},
            "elements": [
                {"type": "paragraph", "text": "正文1"},
                {"type": "paragraph", "text": "正文2"},
                {"type": "adCard", "title": "驼峰广告卡"},
                {"itemType": "nativeAd", "title": "原生广告"},
                {"cardType": "chapterAd", "title": "章节广告"},
                {"type": "pageBottomBannerAd", "title": "页面底部广告"},
                {"type": "paragraph", "text": "正文3"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "page_bottom_recommend_shelf": [{"book_id": "r2"}],
                    "chapter_end_ad_toggle": "1",
                    "ad_data": {"id": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "page_bottom_recommend_shelf": [{"book_id": "r3"}],
                    "chapter_end_ad_toggle": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "pageBottomPromoBox": False,
                "chapter_end_ad_toggle": "0",
                "isChapterEndAdToggle": "hide",
                "ad_enable": False,
                "ad_info": {
                    "login_url": "https://example.com/login",
                    "title": "登录广告配置",
                },
                "show_ad": {"loginBanner": {"title": "登录提示"}},
                "elements": [
                    {"type": "paragraph", "text": "正文1"},
                    {"type": "paragraph", "text": "正文2"},
                    {"type": "paragraph", "text": "正文3"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "bookId": "b",
                "page_bottom_recommend_shelf": [{"book_id": "r2"}],
                "chapter_end_ad_toggle": "1",
            },
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_long_arrays_compound_ad_markers_and_minus_one_placeholders(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        long_elements = [
            {"type": "paragraph", "text": f"正文{i}"} for i in range(1100)
        ]
        long_elements.append({"type": "bottomPromoCard", "title": "长章节底部推广"})
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文1"},
                {"type": "paragraph", "text": "正文2"},
                {
                    "type": "paragraph",
                    "text": "占位负一",
                    "page_bottom_promo_card": "-1",
                },
                {
                    "pageBottomAdType": "native",
                    "title": "复合广告类型",
                },
                {
                    "chapterEndAdCreativeId": "cid-1",
                    "title": "复合广告创意",
                },
                {
                    "readerBottomAdSlotId": "slot-1",
                    "title": "复合广告位",
                },
                {"type": "paragraph", "text": "正文3"},
            ],
        }
        scenarios = [
            self._response(url, long_elements, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "elements": [
                        {"type": "paragraph", "text": "正文"},
                        {
                            "pageBottomAdType": "native",
                            "title": "非阅读复合广告",
                        },
                    ],
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文"},
                        {"pageBottomAdType": "native", "title": "关闭开关广告"},
                    ],
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [{"type": "paragraph", "text": f"正文{i}"} for i in range(1100)],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文1"},
                    {"type": "paragraph", "text": "正文2"},
                    {
                        "type": "paragraph",
                        "text": "占位负一",
                        "page_bottom_promo_card": "-1",
                    },
                    {"type": "paragraph", "text": "正文3"},
                ],
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_long_root_array_with_middle_ad_is_fully_scanned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        elements = [{"type": "paragraph", "text": f"正文{i}"} for i in range(2000)]
        elements[1050] = {"pageAdTitle": "中段广告标题", "type": "paragraph", "text": "正文1050"}
        elements[1500] = {"type": "bottomPromoCard", "title": "中段推广卡片"}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, elements, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        cleaned = _json_body(_done(results[0]))
        self.assertEqual(len(cleaned), 1999)
        self.assertFalse(any(item.get("title") == "中段推广卡片" for item in cleaned))
        self.assertEqual(cleaned[1050], {"type": "paragraph", "text": "正文1050"})

    def test_reader_judgement_prefixed_verb_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "isShowPageBottomAd": True,
            "canShowChapterEndPromo": "1",
            "shouldShowReaderBanner": True,
            "isOpenPageBottomRecommendList": "true",
            "hasShowBottomBanner": 1,
            "isOpenAppCard": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url,
                {
                    "bookId": "b",
                    "isShowPageBottomAd": True,
                    "canShowChapterEndPromo": "1",
                    "shouldShowReaderBanner": True,
                    "isOpenPageBottomRecommendList": "true",
                    "hasShowBottomBanner": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "content": "正文",
                    "isShowPageBottomAd": True,
                    "canShowChapterEndPromo": "1",
                },
                argument={"clean_api": 1, "reader_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "isShowPageBottomAd": False,
                "canShowChapterEndPromo": "0",
                "shouldShowReaderBanner": False,
                "isOpenPageBottomRecommendList": "false",
                "hasShowBottomBanner": 0,
                "isOpenAppCard": False,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_type_tokens_cover_page_and_bottom_ads_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image_ad", "title": "图片广告"},
                {"type": "bottom_image_ad", "title": "底部图片广告"},
                {"item_type": "pic_ad", "title": "图片广告二"},
                {"element_type": "book_recommend_card", "title": "底部推荐"},
                {"type": "bottomPromoCard", "title": "底部推广"},
                {"type": "readerRecommendCard", "title": "阅读器推荐"},
                {"type": "image_ad", "title": "登录广告", "login_url": "https://example.com/login"},
                {"type": "paragraph", "text": "正文二"},
                {"type": "thread", "text": "普通 thread 元素"},
                {"type": "download", "text": "普通 download 元素"},
                {"type": "author", "text": "普通 author 元素"},
                {"type": "adfree", "text": "adfree 非独立 token"},
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_ad",
                        "title": "登录广告",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "thread", "text": "普通 thread 元素"},
                    {"type": "download", "text": "普通 download 元素"},
                    {"type": "author", "text": "普通 author 元素"},
                    {"type": "adfree", "text": "adfree 非独立 token"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_banner_type_tokens_are_cleaned_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image_banner", "title": "图片横幅"},
                {"type": "native_banner", "title": "原生横幅"},
                {"type": "Banner-Card", "title": "混合写法横幅"},
                {
                    "type": "image_banner",
                    "title": "登录横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "bannerless", "text": "非独立 banner token"},
                {"type": "thread", "text": "普通元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_banner",
                        "title": "登录横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "bannerless", "text": "非独立 banner token"},
                    {"type": "thread", "text": "普通元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_hyphen_keys_types_and_root_arrays_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom-promo-card": {"title": "底部推广对象"},
            "bottom-promo-show": True,
            "show-bottom-ad": True,
            "login-url": "https://example.com/login",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "image-ad", "title": "连字符图片广告"},
                {"item-type": "image-ad", "title": "item-type 图片广告"},
                {"type": "bottom-promo-card", "title": "连字符推广"},
                {"element-type": "book-recommend-card", "title": "连字符推荐"},
                {
                    "type": "bottom-promo-card",
                    "title": "登录推广",
                    "login-url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
                {"type": "thread", "text": "普通 thread 元素"},
                {"type": "download", "text": "普通 download 元素"},
                {"type": "adfree", "text": "普通 adfree 元素"},
            ],
        }
        root_array = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "paragraph", "text": "正文二"},
            {"type": "bottom-promo-card", "title": "根数组底部推广"},
            {"type": "image-ad", "title": "根数组图片广告"},
        ]
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, root_array, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bottom-promo-show": False,
                "show-bottom-ad": False,
                "login-url": "https://example.com/login",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "bottom-promo-card",
                        "title": "登录推广",
                        "login-url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "thread", "text": "普通 thread 元素"},
                    {"type": "download", "text": "普通 download 元素"},
                    {"type": "adfree", "text": "普通 adfree 元素"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_done(results[2]), {})


    def test_hyphen_fixed_keys_reader_context_and_login_guards(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, {"popup-config": {"title": "活动弹窗"}, "keep": 1}),
            self._response(url, {"short-drama": {"drama-id": "d1", "title": "短剧"}, "keep": 1}),
            self._response(url, {"ad-config": {"banner": True}, "ad-switch": True, "keep": 1}),
            self._response(
                url,
                {
                    "login-popup": {
                        "need-login": True,
                        "login-url": "https://example.com/login",
                    },
                    "popup-config": {"login-url": "https://example.com/login"},
                    "show-popup": True,
                    "ad-config": {"banner": True},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "in-page-ad": {"x": 1},
                    "bottom-promo-card": {"title": "底部推广"},
                    "is-promo": True,
                    "promo-id": "p1",
                    "show-bottom-ad": True,
                    "keep": 1,
                },
            ),
            self._response(url, {"chapter-id": "c", "bottom-promo-card": {"title": "底部推广"}, "keep": 1}),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "reader-settings": {"font-size": 18}, "keep": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[1])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[2])), {"ad-switch": False, "keep": 1})
        self.assertEqual(
            _json_body(_done(results[3])),
            {
                "login-popup": {
                    "need-login": True,
                    "login-url": "https://example.com/login",
                },
                "popup-config": {"login-url": "https://example.com/login"},
                "show-popup": True,
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[4])),
            {
                "book-id": "b",
                "content": "正文",
                "is-promo": False,
                "show-bottom-ad": False,
                "keep": 1,
            },
        )
        self.assertEqual(_json_body(_done(results[5])), {"chapter-id": "c", "keep": 1})
        self.assertEqual(_done(results[6]), {})


    def test_mixed_camel_hyphen_hints_trigger_cleanup_and_preserve_login(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(url, {"ad-Config": {"banner": True}, "keep": 1}),
            self._response(url, {"ad-Info-List": [{"id": 1}], "keep": 1}),
            self._response(url, {"popup-Config": {"title": "活动弹窗"}, "keep": 1}),
            self._response(url, {"show-Popup": True, "keep": 1}),
            self._response(url, {"short-Drama": {"drama-Id": "d1", "title": "短剧"}, "keep": 1}),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "bottomPromo-card": {"title": "混合推广一"},
                    "bottom-promoCard": {"title": "混合推广二"},
                    "showBottom-ad": True,
                    "in-Page-ad": {"x": 1},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {
                    "login-Popup": {
                        "need-Login": True,
                        "login-Url": "https://example.com/login",
                    },
                    "popup-Config": {"login-Url": "https://example.com/login"},
                    "show-Popup": True,
                    "ad-Config": {"x": 1},
                    "keep": 1,
                },
            ),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "layout-Settings": {"fontSize": 18}, "keep": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[1])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[2])), {"keep": 1})
        self.assertEqual(_json_body(_done(results[3])), {"show-Popup": False, "keep": 1})
        self.assertEqual(_json_body(_done(results[4])), {"keep": 1})
        self.assertEqual(
            _json_body(_done(results[5])),
            {
                "book-id": "b",
                "content": "正文",
                "showBottom-ad": False,
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[6])),
            {
                "login-Popup": {
                    "need-Login": True,
                    "login-Url": "https://example.com/login",
                },
                "popup-Config": {"login-Url": "https://example.com/login"},
                "show-Popup": True,
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[7]), {})

    def test_deeply_nested_login_popups_are_preserved_and_common_popups_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        deep_login_popup = {"content": {"actions": [{"action": "login", "label": "去登录"}]}}
        deep_popup_json = json.dumps(deep_login_popup, ensure_ascii=False)
        deep_common_popup = {"content": {"actions": [{"action": "open_page", "label": "活动弹窗"}]}}
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_login_popup,
                    "ad_info": {"x": 1},
                    "ad_config": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_popup_json,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": deep_common_popup,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "popup": deep_login_popup},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book_id": "b", "show_popup": True, "popup": deep_popup_json},
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {"book_id": "b", "show_popup": False},
        )

    def test_root_array_drama_hyphen_show_fields_and_toggle(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        preserved = [
            {"book-id": "b1", "title": "普通阅读条目", "cover-url": "https://example.com/book.jpg"},
            {"drama-id": "d4"},
            {"drama-id": "d5", "video-url": ""},
        ]
        body = [
            preserved[0],
            {"drama-id": "d1", "cover-url": "https://example.com/c.jpg"},
            {"drama-Id": "d2", "play-Url": "https://example.com/p"},
            {"drama-id": "d3", "total-episode": 80},
            preserved[1],
            preserved[2],
        ]
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), preserved)
        self.assertEqual(_done(results[1]), {})

    def test_drama_promo_objects_hyphen_show_fields_and_toggle(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "promo_slot": {"drama-id": "d1", "total-episode": 80},
            "slot2": {"drama-Id": "d2", "episode-cnt": 60},
            "slot3": {"drama-id": "d3", "video": "https://example.com/v.mp4"},
            "slot4": {"drama-id": "d4", "author": "作者"},
            "keep": 1,
        }
        guarded_slot = {"book-id": "b", "drama-id": "d5", "total-episode": 10}
        guarded_body = {
            "book-id": "b",
            "promo_slot": guarded_slot,
            "ad_config": {"x": 1},
            "keep": 1,
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, guarded_body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_json_body(_done(results[0])), {"book_id": "b", "keep": 1})
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book-id": "b", "promo_slot": guarded_slot, "keep": 1},
        )
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_promo_promotion_keys_and_login_guards(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "promo": {"title": "阅读页推广"},
                    "promotion": [{"promo-id": "p1", "title": "活动"}],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "promo": {"login-url": "https://example.com/login", "title": "登录推广"},
                    "ad-config": {"x": 1},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"promo": {"title": "普通响应"}, "promotion": [{"title": "x"}], "keep": 1},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {"type": "paragraph", "text": "正文二"},
                        {"promo": {"title": "推广条目"}, "keep": 1},
                    ],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book-id": "b", "content": "正文", "note": "普通", "keep": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book-id": "b", "content": "正文", "keep": 1},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book-id": "b",
                "content": "正文",
                "promo": {"login-url": "https://example.com/login", "title": "登录推广"},
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(
            _json_body(_done(results[3])),
            {
                "book-id": "b",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                ],
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[4]), {})

    def test_generic_ad_ads_keys_case_normalized_on_array_items(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                [
                    {"book_id": "b1", "title": "普通书"},
                    {"AD": True, "title": "大写广告条目"},
                    {"Ads": {"id": "a2"}, "title": "混合广告对象"},
                    {"AD": "placeholder", "title": "大写占位条目"},
                    {"AD": {}, "title": "大写空对象条目"},
                    {"book_id": "b2", "title": "普通书2"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"AD": True, "login_url": "https://example.com/login", "title": "登录提示广告项"},
                    {"Ads": {"id": "a2"}, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [
                {"book_id": "b1", "title": "普通书"},
                {"AD": "placeholder", "title": "大写占位条目"},
                {"AD": {}, "title": "大写空对象条目"},
                {"book_id": "b2", "title": "普通书2"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"AD": True, "login_url": "https://example.com/login", "title": "登录提示广告项"}],
        )

    def test_reader_dynamic_uppercase_camel_tokens_trigger_cleanup(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {"title": "阅读页广告"},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book-id": "b",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {"type": "paragraph", "text": "正文二"},
                        {"chapterPROMOBanner": {"title": "推广"}, "keep": 1},
                    ],
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {
                        "login-url": "https://example.com/login",
                        "title": "登录推广",
                    },
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"contentADCard": {"x": 1}, "keep": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "content": "正文", "keep": 1},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book-id": "b",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                ],
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_camel_case_encoded_auth_paths_and_queries_are_protected(self):
        base = "https://api5-normal-lf.fqnovel.com"
        blocked = [
            f"{base}/reading/bookapi/get?isLogin=1",
            f"{base}/reading/bookapi/get?needLogin=1",
            f"{base}/reading/bookapi/get?loginUrl=https%3A%2F%2Fexample.com%2Flogin",
            f"{base}/reading/bookapi/get?authToken=abc",
            f"{base}/reading/bookapi/get?verifyCode=123",
            f"{base}/reading/bookapi/get?isNeedLogin=1",
            f"{base}/reading/bookapi/get?isNeedAuth=1",
            f"{base}/reading/bookapi/get?is%5Fneed%5Flogin=1",
            f"{base}/reading/bookapi/get?loginRequired=1",
            f"{base}/reading/bookapi/get?loginPrompt=1",
            f"{base}/reading/bookapi/get?loginToken=abc",
            f"{base}/reading/bookapi/get?login-token=abc",
            f"{base}/reading/bookapi/get?is-login=1",
            f"{base}/reading/bookapi/get?is%5Flogin=1",
            f"{base}/reading/bookapi/get?author=1&isLogin=1",
            f"{base}/reading/authInfo/config",
            f"{base}/reader/needAuth",
            f"{base}/reading/needAuthorize",
            f"{base}/reading/sms-code/check",
        ]
        allowed = [
            f"{base}/reading/bookapi/get?author=1",
            f"{base}/reading/bookapi/get?access_token=1",
            f"{base}/reading/bookapi/get?authorInfo=1",
            f"{base}/reader/author",
        ]
        scenarios = [
            self._response(url, {"book_id": "b", "ad_info": {"x": 1}}, argument={"clean_api": 1})
            for url in blocked + allowed
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for url, result in zip(blocked, results[:len(blocked)]):
            self.assertEqual(_done(result), {}, url)
        for url, result in zip(allowed, results[len(blocked):]):
            self.assertEqual(_json_body(_done(result)), {"book_id": "b"}, url)

    def test_login_query_and_is_need_auth_fields_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": {"isNeedAuth": True, "title": "登录鉴权弹窗"},
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                [
                    {"AD": True, "isNeedAuth": True, "title": "鉴权广告项"},
                    {"AD": True, "loginRequired": True, "title": "需登录广告项"},
                    {"AD": True, "isNeedLogin": True, "title": "需登录广告项二"},
                    {"AD": True, "sms-count": 1, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "chapter_id": "c",
                    "content": "正文",
                    "elements": [
                        {"type": "paragraph", "text": "正文一"},
                        {
                            "type": "image_banner",
                            "isNeedAuth": True,
                            "title": "登录鉴权横幅",
                        },
                        {"type": "image_banner", "title": "普通横幅"},
                        {"type": "paragraph", "text": "正文二"},
                    ],
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "show_popup": True,
                "popup": {"isNeedAuth": True, "title": "登录鉴权弹窗"},
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [
                {"AD": True, "isNeedAuth": True, "title": "鉴权广告项"},
                {"AD": True, "loginRequired": True, "title": "需登录广告项"},
                {"AD": True, "isNeedLogin": True, "title": "需登录广告项二"},
            ],
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "image_banner",
                        "isNeedAuth": True,
                        "title": "登录鉴权横幅",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )

    def test_hyphenated_login_hint_fields_protect_popups_items_and_reader_promos(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_variants = [
            {"sms-code": "123456", "title": "短信验证码登录"},
            {"phone-number": "13800000000", "title": "手机号登录"},
            {"v-code": "1234", "title": "验证码"},
        ]
        scenarios = [
            self._response(
                url,
                {
                    "book_id": "b",
                    "show_popup": True,
                    "popup": variant,
                    "ad_info": {"x": 1},
                },
                argument={"clean_api": 1},
            )
            for variant in popup_variants
        ]
        scenarios += [
            self._response(
                url,
                [
                    {"AD": True, "sms-code": "123456", "title": "登录提示广告项"},
                    {"AD": True, "sms-count": 1, "title": "普通广告项"},
                ],
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {
                        "phone-number": "13800000000",
                        "title": "登录推广",
                    },
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "book_id": "b",
                    "content": "正文",
                    "contentADCard": {"sms-count": 1, "title": "普通广告"},
                    "keep": 1,
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        for index, variant in enumerate(popup_variants):
            self.assertEqual(
                _json_body(_done(results[index])),
                {"book_id": "b", "show_popup": True, "popup": variant},
            )
        self.assertEqual(
            _json_body(_done(results[3])),
            [{"AD": True, "sms-code": "123456", "title": "登录提示广告项"}],
        )
        self.assertEqual(_done(results[4]), {})
        self.assertEqual(
            _json_body(_done(results[5])),
            {"book_id": "b", "content": "正文", "keep": 1},
        )

    def test_reader_invite_type_tokens_are_cleaned_without_false_positives(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "invite_card", "title": "邀请卡片"},
                {"type": "inviteCard", "title": "camel 邀请卡"},
                {"type": "bottom-invite", "title": "底部邀请"},
                {"type": "inviteGift", "title": "camel 邀请礼包"},
                {
                    "type": "invite_card",
                    "title": "登录邀请",
                    "login_url": "https://example.com/login",
                },
                {"type": "invitation", "text": "普通邀请文案"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "invite_card", "title": "非阅读上下文邀请"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "invite_card",
                        "title": "登录邀请",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "invitation", "text": "普通邀请文案"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_bare_token_switches_and_flags_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "banner_show": True,
            "bannerShow": "1",
            "banner-enable": True,
            "bannerVisible": "1",
            "hasBanner": True,
            "isBanner": "1",
            "has-banner": True,
            "show_banner": True,
            "banner_count": 2,
            "bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"hasBanner": True, "title": "仅标记横幅推广"},
                {
                    "hasBanner": True,
                    "title": "登录标记横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {"banner_show": True, "hasBanner": True, "keep": 1}
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "banner_show": False,
                "bannerShow": "0",
                "banner-enable": False,
                "bannerVisible": "0",
                "hasBanner": False,
                "isBanner": "0",
                "has-banner": False,
                "show_banner": False,
                "banner_count": 2,
                "bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "hasBanner": True,
                        "title": "登录标记横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_welfare_and_activity_cards_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "welfare_card": {"title": "福利卡字段"},
            "activity-card": {"title": "活动卡字段"},
            "activityCard": {
                "title": "登录活动卡字段",
                "login_url": "https://example.com/login",
            },
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "welfare_card", "title": "福利卡元素"},
                {"type": "welfareCard", "title": "camel 福利卡元素"},
                {"type": "activityCard", "title": "camel 活动卡元素"},
                {"type": "activity-card", "title": "连字符活动卡元素"},
                {"type": "activity_center", "text": "普通活动中心元素"},
                {
                    "type": "activityCard",
                    "title": "登录活动卡元素",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "welfare_card": {"title": "非阅读上下文福利卡"},
            "activityCard": {"title": "非阅读上下文活动卡"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "activityCard": {
                    "title": "登录活动卡字段",
                    "login_url": "https://example.com/login",
                },
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "activity_center", "text": "普通活动中心元素"},
                    {
                        "type": "activityCard",
                        "title": "登录活动卡元素",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_banner_compound_object_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "banner_card": {"title": "横幅卡字段"},
            "banner-card": {"title": "连字符横幅卡字段"},
            "bannerModule": {"title": "横幅模块字段"},
            "banner_box": {"title": "横幅盒字段"},
            "bannerCard": {
                "title": "登录横幅卡字段",
                "login_url": "https://example.com/login",
            },
            "banner_count": 2,
            "bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bannerCard": {"title": "横幅卡条目"}},
                {
                    "bannerCard": {"title": "登录横幅卡条目"},
                    "login_url": "https://example.com/login",
                },
                {"type": "banner_card", "title": "横幅卡元素"},
                {"bannerless": True, "text": "普通无横幅元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "bannerCard": {"title": "非阅读上下文横幅卡"},
            "banner_module": {"title": "非阅读上下文横幅模块"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bannerCard": {
                    "title": "登录横幅卡字段",
                    "login_url": "https://example.com/login",
                },
                "banner_count": 2,
                "bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "bannerCard": {"title": "登录横幅卡条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"bannerless": True, "text": "普通无横幅元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_recommendation_objects_and_book_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "recommendation": {"title": "推荐对象"},
            "recommendationList": [{"book_id": "r1"}],
            "recommendation_card": {"title": "推荐卡对象"},
            "recommendationCard": {
                "title": "登录推荐卡对象",
                "login_url": "https://example.com/login",
            },
            "showBookBanner": True,
            "enable-book-banner": "1",
            "book_banner_show": True,
            "book_banner_count": 2,
            "recommendation_count": 2,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {
                    "recommendation": {"title": "推荐对象条目"},
                    "title": "推荐条目",
                },
                {"type": "paragraph", "text": "正文二"},
                {
                    "type": "paragraph",
                    "text": "正文三",
                    "recommendation_info": "{}",
                },
                {"type": "paragraph", "text": "正文四"},
            ],
        }
        non_reader_body = {
            "recommendation": {"title": "非阅读推荐对象"},
            "showBookBanner": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "recommendationCard": {
                    "title": "登录推荐卡对象",
                    "login_url": "https://example.com/login",
                },
                "showBookBanner": False,
                "enable-book-banner": "0",
                "book_banner_show": False,
                "book_banner_count": 2,
                "recommendation_count": 2,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {
                        "type": "paragraph",
                        "text": "正文三",
                        "recommendation_info": "{}",
                    },
                    {"type": "paragraph", "text": "正文四"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_image_native_video_banner_objects_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "image_banner": {"title": "图片横幅字段"},
            "imageBanner": {
                "title": "登录图片横幅字段",
                "login_url": "https://example.com/login",
            },
            "native-banner": {"title": "连字符原生横幅字段"},
            "nativeBanner": {"title": "原生横幅字段"},
            "video_banner": {"title": "视频横幅字段"},
            "videoBanner": {"title": "camel 视频横幅字段"},
            "image_banner_count": 2,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"imageBanner": {"title": "图片横幅条目"}},
                {
                    "imageBanner": {"title": "登录图片横幅条目"},
                    "login_url": "https://example.com/login",
                },
                {"image_banner_count": 2, "text": "统计元素"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "imageBanner": {"title": "非阅读图片横幅"},
            "video_banner": {"title": "非阅读视频横幅"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "imageBanner": {
                    "title": "登录图片横幅字段",
                    "login_url": "https://example.com/login",
                },
                "image_banner_count": 2,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "imageBanner": {"title": "登录图片横幅条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"image_banner_count": 2, "text": "统计元素"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_short_root_arrays_with_single_paragraph_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        short_root_array = [
            {"type": "paragraph", "text": "短章正文"},
            {"type": "bottom-promo-card", "title": "短根数组推广"},
        ]
        short_three_array = [
            {"type": "paragraph", "text": "短章正文"},
            {"type": "image_ad", "title": "短根数组广告"},
            {"type": "bottom-promo-card", "title": "短根数组推广"},
        ]
        short_login_array = [
            {"type": "paragraph", "text": "短章正文"},
            {
                "type": "bottom-promo-card",
                "title": "登录推广",
                "login_url": "https://example.com/login",
            },
        ]
        ambiguous_array = [
            {"type": "paragraph", "text": "普通正文", "is_promo": True},
            {"foo": 1},
        ]
        scenarios = [
            self._response(url, short_root_array, argument={"clean_api": 1}),
            self._response(url, short_three_array, argument={"clean_api": 1}),
            self._response(url, short_login_array, argument={"clean_api": 1}),
            self._response(url, ambiguous_array, argument={"clean_api": 1}),
            self._response(
                url, short_root_array, argument={"clean_api": 1, "reader_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            [{"type": "paragraph", "text": "短章正文"}],
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            [{"type": "paragraph", "text": "短章正文"}],
        )
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(_done(results[4]), {})

    def test_reader_paragraph_items_with_nested_promo_fields_are_preserved(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "recommendation": {"title": "段落内推荐字段"},
                },
                {
                    "type": "paragraph",
                    "text": "正文三",
                    "page_bottom_promo_card": {"title": "段落内推广卡"},
                },
                {
                    "type": "paragraph",
                    "text": "正文四",
                    "recommendationCard": {
                        "title": "段落内登录推荐",
                        "login_url": "https://example.com/login",
                    },
                },
                {
                    "type": "paragraph",
                    "text": "正文五",
                    "recommendation_info": "{}",
                },
                {
                    "type": "paragraph",
                    "text": "正文六",
                    "is_promo": True,
                },
                {
                    "title": "纯标题推广卡",
                    "page_bottom_promo_card": {"title": "整条删除推广"},
                },
            ],
        }
        non_reader_body = {
            "bookId": "b",
            "elements": [
                {
                    "type": "paragraph",
                    "text": "非阅读正文",
                    "recommendation": {"title": "非阅读段内推荐"},
                    "is_promo": True,
                }
            ],
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                    {
                        "type": "paragraph",
                        "text": "正文四",
                        "recommendationCard": {
                            "title": "段落内登录推荐",
                            "login_url": "https://example.com/login",
                        },
                    },
                    {
                        "type": "paragraph",
                        "text": "正文五",
                        "recommendation_info": "{}",
                    },
                    {
                        "type": "paragraph",
                        "text": "正文六",
                        "is_promo": False,
                    },
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_welfare_activity_invite_compound_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "activityRecommend": {"title": "活动推荐对象"},
            "welfareAdCard": {"title": "福利广告卡对象"},
            "invite_recommend_module": {"title": "邀请推荐模块"},
            "welfareRecommend": {
                "title": "登录福利推荐",
                "login_url": "https://example.com/login",
            },
            "activityRecommendShow": True,
            "welfareAdEnable": "1",
            "invitePromoFlag": True,
            "activityRecommendUrl": "https://example.com/activity",
            "invite_promo_id": "pid-1",
            "activity_center": {"title": "普通活动中心"},
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"activityRecommend": {"title": "活动推荐条目"}},
                {
                    "welfareAdCard": {"title": "登录福利广告条目"},
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "activityRecommend": {"title": "段内活动推荐"},
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "activityRecommend": {"title": "非阅读活动推荐"},
            "welfareAdEnable": "1",
            "invitePromoFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "welfareRecommend": {
                    "title": "登录福利推荐",
                    "login_url": "https://example.com/login",
                },
                "activityRecommendShow": False,
                "welfareAdEnable": "0",
                "invitePromoFlag": False,
                "activity_center": {"title": "普通活动中心"},
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "welfareAdCard": {"title": "登录福利广告条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_promo_token_container_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "recommendation_panel": {"title": "推荐面板对象"},
            "promo_box": {"title": "推广盒对象"},
            "banner_container": {"title": "横幅容器对象"},
            "recommend_widget": {"title": "推荐组件对象"},
            "promo_panel": {
                "title": "登录推广面板",
                "login_url": "https://example.com/login",
            },
            "promo_code": "ABC123",
            "recommend_reason": "因为你喜欢",
            "book_promo": {"title": "普通书籍促销"},
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"promo_box": {"title": "推广盒条目"}},
                {
                    "recommendation_panel": {"title": "登录推荐面板条目"},
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "recommendation_panel": {"title": "段内推荐面板"},
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "recommendation_panel": {"title": "非阅读推荐面板"},
            "promo_box": {"title": "非阅读推广盒"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "promo_panel": {
                    "title": "登录推广面板",
                    "login_url": "https://example.com/login",
                },
                "promo_code": "ABC123",
                "recommend_reason": "因为你喜欢",
                "book_promo": {"title": "普通书籍促销"},
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "recommendation_panel": {"title": "登录推荐面板条目"},
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_book_novel_prefix_flag_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bookBannerFlag": True,
            "novelBannerVisible": "1",
            "book_promo_flag": True,
            "bookBanner": {"title": "书横幅对象"},
            "book_banner_card": {"title": "书横幅卡片"},
            "novelBanner": {"title": "小说横幅对象"},
            "bookBannerUrl": "https://example.com/banner.png",
            "book_recommend_id": 123,
            "book_promo_id": 99,
            "book_promo": {"title": "书籍普通促销"},
            "book_banner_count": 2,
            "novel_bannerless": True,
            "keep": 1,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bookBannerFlag": True, "title": "书横幅标记条目"},
                {"bookBanner": {"title": "仅书横幅条目"}},
                {"bookBannerUrl": "https://example.com/banner.png", "title": "仅横幅链接条目"},
                {
                    "novelBannerVisible": "1",
                    "title": "登录书横幅标记条目",
                    "login_url": "https://example.com/login",
                },
                {
                    "type": "paragraph",
                    "text": "正文二",
                    "bookBannerFlag": True,
                },
                {"type": "paragraph", "text": "正文三"},
            ],
        }
        non_reader_body = {
            "bookBannerFlag": True,
            "novelBannerVisible": "1",
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bookBannerFlag": False,
                "novelBannerVisible": "0",
                "book_promo_flag": False,
                "book_promo_id": 99,
                "book_promo": {"title": "书籍普通促销"},
                "book_banner_count": 2,
                "novel_bannerless": True,
                "keep": 1,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "novelBannerVisible": "1",
                        "title": "登录书横幅标记条目",
                        "login_url": "https://example.com/login",
                    },
                    {
                        "type": "paragraph",
                        "text": "正文二",
                        "bookBannerFlag": False,
                    },
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_bare_ad_token_container_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ad_box": {"id": "a1", "title": "广告盒"},
            "adContainer": {"id": "a2"},
            "ads_wrapper": [{"id": "a3"}],
            "advertisement_panel": "https://example.com/ad",
            "ad_slot_config": {"id": "a5"},
            "ad_count": 3,
            "bookShowBanner": True,
            "novelEnableBanner": "1",
            "login_ad_box": {
                "login_url": "https://example.com/login",
                "title": "登录广告盒",
            },
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"ad_container": {"id": "a4"}},
                {
                    "title": "登录广告容器",
                    "ad_box": {"login_url": "https://example.com/login"},
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "ad_box": {"id": "a1"},
            "ads_wrapper": [{"id": "a3"}],
            "bookShowBanner": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "ad_count": 3,
                "bookShowBanner": False,
                "novelEnableBanner": "0",
                "login_ad_box": {
                    "login_url": "https://example.com/login",
                    "title": "登录广告盒",
                },
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "title": "登录广告容器",
                        "ad_box": {"login_url": "https://example.com/login"},
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_book_novel_leading_flags_and_login_sensitive_keys(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bookHasBanner": True,
            "novelIsPromo": "1",
            "book_has_promo": True,
            "book_banner_count": 2,
            "token_ad_box": {"id": "t1"},
            "session_banner": {"id": "s1"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"bookHasBanner": True, "title": "书判断标记条目"},
                {
                    "token_ad_box": {"id": "t2"},
                    "title": "登录敏感条目",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "bookHasBanner": True,
            "token_ad_box": {"id": "t1"},
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bookHasBanner": False,
                "novelIsPromo": "0",
                "book_has_promo": False,
                "book_banner_count": 2,
                "token_ad_box": {"id": "t1"},
                "session_banner": {"id": "s1"},
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "token_ad_box": {"id": "t2"},
                        "title": "登录敏感条目",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_drama_type_only_array_items_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "short_drama_card", "title": "短剧卡片"},
                {"item_type": "short_play", "title": "短剧条目"},
                {"type": "playlet_card", "title": "短剧卡片二"},
                {"type": "short_drama_card", "title": "书内短剧", "book_id": "b"},
                {
                    "item_id": "i1",
                    "item_type": "short_play",
                    "title": "带 item_id 短剧",
                },
                {
                    "type": "short_drama_card",
                    "title": "登录短剧",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [
                {"type": "short_drama_card", "title": "短剧卡片"},
                {"item_type": "short_play", "title": "短剧条目"},
            ]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "short_drama_card", "title": "书内短剧", "book_id": "b"},
                    {
                        "item_id": "i1",
                        "item_type": "short_play",
                        "title": "带 item_id 短剧",
                    },
                    {
                        "type": "short_drama_card",
                        "title": "登录短剧",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {"items": []})

    def test_drama_objects_with_login_hints_are_preserved(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "drama_info": {
                "drama_id": "d1",
                "title": "登录短剧",
                "login_url": "https://example.com/login",
            },
            "playlet_card": {
                "type": "short_drama_card",
                "title": "需要登录短剧",
                "need_login": True,
            },
            "type_card": {
                "item_type": "short_play",
                "title": "仅类型登录短剧",
                "login_url": "https://example.com/login",
            },
            "drama_normal": {"drama_id": "d2", "title": "普通短剧", "cover": "x"},
            "playlet_normal": {"type": "short_drama_card", "title": "普通类型短剧"},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(
                url, body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "drama_info": {
                    "drama_id": "d1",
                    "title": "登录短剧",
                    "login_url": "https://example.com/login",
                },
                "playlet_card": {
                    "type": "short_drama_card",
                    "title": "需要登录短剧",
                    "need_login": True,
                },
                "type_card": {
                    "item_type": "short_play",
                    "title": "仅类型登录短剧",
                    "login_url": "https://example.com/login",
                },
            },
        )
        self.assertEqual(_done(results[1]), {})

    def test_video_drama_type_items_are_detected_and_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "video_drama", "title": "视频短剧"},
                {"type": "video_drama_card", "title": "视频短剧卡"},
                {"type": "video-drama", "title": "连字符视频短剧"},
                {"type": "videoDrama", "title": "驼峰视频短剧"},
                {
                    "type": "video_drama",
                    "title": "登录视频短剧",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(
                url, body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "type": "video_drama",
                        "title": "登录视频短剧",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})

    def test_reader_welfare_and_activity_banner_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "welfare_banner", "title": "福利横幅"},
                {"type": "welfareBanner", "title": "camel 福利横幅"},
                {"type": "activity_banner", "title": "活动横幅"},
                {"type": "activityBanner", "title": "camel 活动横幅"},
                {"type": "activity_center", "text": "普通活动中心元素"},
                {
                    "type": "welfare_banner",
                    "title": "登录福利横幅",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "welfare_banner", "title": "非阅读上下文福利横幅"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "activity_center", "text": "普通活动中心元素"},
                    {
                        "type": "welfare_banner",
                        "title": "登录福利横幅",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_feed_and_end_card_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "bottom_feed", "title": "底部推荐流"},
                {"type": "reader_feed", "title": "阅读器推荐流"},
                {"type": "end_feed", "title": "章末推荐流"},
                {"type": "end_card", "title": "章末卡片"},
                {"type": "chapter-end-card", "title": "连字符章末卡片"},
                {"type": "chapterEndModule", "title": "章末模块"},
                {"type": "content_feed", "title": "普通内容流"},
                {
                    "type": "bottom_feed",
                    "title": "登录底部推荐流",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "bottom_feed", "title": "非阅读上下文推荐流"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "content_feed", "title": "普通内容流"},
                    {
                        "type": "bottom_feed",
                        "title": "登录底部推荐流",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_more_books_and_page_bottom_books_types_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "more_books", "title": "更多书籍"},
                {"type": "moreBookList", "title": "更多书籍列表"},
                {"type": "page_bottom_books", "title": "页面底部书籍"},
                {"type": "pageBottomBook", "title": "页面底部单本"},
                {"type": "book_list", "title": "普通书籍列表"},
                {"type": "my_books", "title": "我的书籍"},
                {
                    "type": "page_bottom_books",
                    "title": "登录页面底部书籍",
                    "login_url": "https://example.com/login",
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "items": [{"type": "more_books", "title": "非阅读上下文更多书籍"}]
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(url, non_reader_body, argument={"clean_api": 1}),
            self._response(url, reader_body, argument={"clean_api": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "book_list", "title": "普通书籍列表"},
                    {"type": "my_books", "title": "我的书籍"},
                    {
                        "type": "page_bottom_books",
                        "title": "登录页面底部书籍",
                        "login_url": "https://example.com/login",
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_reader_drama_and_video_dynamic_prefix_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "dramaRecommendBox": {"title": "短剧推荐框"},
            "shortPlayPromoCard": {"title": "短剧推广卡"},
            "playlet_banner": "https://example.com/p.png",
            "videoDramaBanner": {"title": "视频短剧横幅"},
            "shortDramaBannerShow": True,
            "drama_recommend_flag": True,
            "short_video_banner_count": 2,
            "drama_genre": "都市",
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"dramaRecommendBox": {"title": "条目短剧框"}},
                {
                    "shortPlayPromoCard": {
                        "title": "登录短剧",
                        "login_url": "https://example.com/login",
                    }
                },
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {"dramaRecommendBox": {"title": "非阅读短剧框"}}
        scenarios = [
            self._response(
                url, reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
            self._response(
                url,
                reader_body,
                argument={"clean_api": 1, "drama_clean": 0, "reader_clean": 0},
            ),
            self._response(
                url, non_reader_body, argument={"clean_api": 1, "drama_clean": 0}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "shortDramaBannerShow": False,
                "drama_recommend_flag": False,
                "short_video_banner_count": 2,
                "drama_genre": "都市",
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {
                        "shortPlayPromoCard": {
                            "title": "登录短剧",
                            "login_url": "https://example.com/login",
                        }
                    },
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_judgement_prefixed_status_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "isBottomBannerDisplay": True,
            "isAdEnable": "1",
            "hasReaderPromoVisible": 1,
            "needBookBannerOpen": "true",
            "shouldDramaRecommendSwitch": True,
            "canPageBottomAdShow": "1",
            "willVideoPromoDisplayed": True,
            "isReaderBottomAdAllowed": True,
            "hasPromoEnable": True,
            "promoCount": 2,
            "isLoginBannerDisplay": True,
            "isTokenPromoDisplay": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {"isBottomBannerDisplay": True, "hasPromoEnable": True},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "isBottomBannerDisplay": False,
                "isAdEnable": "0",
                "hasReaderPromoVisible": 0,
                "needBookBannerOpen": "false",
                "shouldDramaRecommendSwitch": False,
                "canPageBottomAdShow": "0",
                "willVideoPromoDisplayed": False,
                "isReaderBottomAdAllowed": False,
                "hasPromoEnable": False,
                "promoCount": 2,
                "isLoginBannerDisplay": True,
                "isTokenPromoDisplay": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_verb_prefixed_status_suffix_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "showBannerFlag": True,
            "enablePromoFlag": "1",
            "displayBannerVisible": "true",
            "showBottomAdEnabled": 1,
            "enableReaderBannerDisplay": "yes",
            "showBookBannerFlag": True,
            "displayDramaRecommendSwitch": True,
            "showBannerCount": 2,
            "isLoginBannerFlag": True,
            "showTokenBannerFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url, {"showBannerFlag": True, "enablePromoFlag": "1"},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showBannerFlag": False,
                "enablePromoFlag": "0",
                "displayBannerVisible": "false",
                "showBottomAdEnabled": 0,
                "enableReaderBannerDisplay": "no",
                "showBookBannerFlag": False,
                "displayDramaRecommendSwitch": False,
                "showBannerCount": 2,
                "isLoginBannerFlag": True,
                "showTokenBannerFlag": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_reader_compound_card_module_dynamic_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "readerDownloadCard": {"title": "下载卡片字段"},
            "showDownloadCardFlag": True,
            "readerGuideCardVisible": "1",
            "welfareCardPanel": {"title": "福利卡面板字段"},
            "showOpenAppCardFlag": True,
            "bookDownloadCard": {"title": "书下载卡片"},
            "readerDeeplinkCardUrl": "https://example.com/deeplink",
            "activityCardId": 123,
            "downloadCardCount": 2,
            "downloadConfig": {"title": "普通下载配置"},
            "download_url": "https://example.com/book.txt",
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "downloadCardLoginUrl": "https://example.com/login?next=/download",
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {
                    "readerDownloadCard": {"title": "非阅读下载卡片"},
                    "showDownloadCardFlag": True,
                    "activityCardId": 123,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapter_id": "c", "welfareCardPanel": {"title": "仅福利卡面板"}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "reader_download_card_url": "https://example.com/x",
                },
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showDownloadCardFlag": False,
                "readerGuideCardVisible": "0",
                "showOpenAppCardFlag": False,
                "downloadCardCount": 2,
                "downloadConfig": {"title": "普通下载配置"},
                "download_url": "https://example.com/book.txt",
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "downloadCardLoginUrl": "https://example.com/login?next=/download",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"chapter_id": "c"})
        self.assertEqual(_json_body(_done(results[4])), {"chapter_id": "c"})

    def test_reader_plural_card_and_container_dynamic_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bannerCards": [{"title": "横幅卡数组"}],
            "promoCards": "https://example.com/promo",
            "recommendCards": [{"title": "推荐卡数组"}],
            "adCards": [{"id": "ad-1"}],
            "readerBannerPanels": {"title": "阅读器横幅面板"},
            "bottomPromoBoxes": [{"title": "底部推广盒数组"}],
            "showBannerCards": True,
            "enablePromoCards": "1",
            "downloadCards": [{"title": "下载卡数组"}],
            "guideCards": [{"title": "引导卡数组"}],
            "welfareCards": [{"title": "福利卡数组"}],
            "activityCards": [{"title": "活动卡数组"}],
            "inviteCards": [{"title": "邀请卡数组"}],
            "openAppCards": [{"title": "打开App卡数组"}],
            "deeplinkCards": [{"title": "跳转卡数组"}],
            "ctaCards": [{"title": "行动卡数组"}],
            "readerDownloadCardsUrl": "https://example.com/download-cards",
            "activityCardsId": 456,
            "readerGuideCardsFlag": True,
            "banner_count": 2,
            "downloadConfig": {"title": "普通下载配置"},
            "download_url": "https://example.com/book.txt",
            "welfare_gift": {"title": "普通福利"},
            "invite_friend": {"title": "普通邀请"},
            "downloadCardLoginUrl": "https://example.com/login?next=/download",
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {
                    "bannerCards": [{"title": "非阅读横幅卡"}],
                    "downloadCards": [{"title": "非阅读下载卡"}],
                    "showBannerCards": True,
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {
                    "chapter_id": "c",
                    "readerDownloadCardsUrl": "https://example.com/download-cards",
                },
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapter_id": "c", "reader_banner_panels": {"title": "仅横幅面板"}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "showBannerCards": False,
                "enablePromoCards": "0",
                "readerGuideCardsFlag": False,
                "banner_count": 2,
                "downloadConfig": {"title": "普通下载配置"},
                "download_url": "https://example.com/book.txt",
                "welfare_gift": {"title": "普通福利"},
                "invite_friend": {"title": "普通邀请"},
                "downloadCardLoginUrl": "https://example.com/login?next=/download",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"chapter_id": "c"})
        self.assertEqual(_json_body(_done(results[4])), {"chapter_id": "c"})

    def test_reader_container_suffix_then_status_switch_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bannerCardsFlag": True,
            "readerDownloadCardsEnable": "1",
            "bottomPromoCardsShow": True,
            "bookBannerPanelsEnabled": "true",
            "isBannerCardsVisible": True,
            "hasActivityCardsSwitch": 1,
            "readerGuideCardsVisible": "yes",
            "bannerCardsCount": 3,
            "panelDataExtra": {"title": "普通数据"},
            "readerBannerCardsLoginFlag": True,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "reader_clean": 0}
            ),
            self._response(
                url,
                {"bannerCardsFlag": True, "hasActivityCardsSwitch": 1},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "bannerCardsFlag": False,
                "readerDownloadCardsEnable": "0",
                "bottomPromoCardsShow": False,
                "bookBannerPanelsEnabled": "false",
                "isBannerCardsVisible": False,
                "hasActivityCardsSwitch": 0,
                "readerGuideCardsVisible": "no",
                "bannerCardsCount": 3,
                "panelDataExtra": {"title": "普通数据"},
                "readerBannerCardsLoginFlag": True,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})

    def test_dynamic_prefixed_popup_objects_and_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "readerPopup": {"id": 1, "title": "阅读弹窗"},
            "pageDialog": {"id": 7, "title": "页面弹窗"},
            "chapterModal": '{"id": 2}',
            "bottomPopupConfig": {"id": 3},
            "readerSplashAd": {"id": 4},
            "readerFloatLayer": {"id": 5},
            "readerFloatWindow": {"id": 8},
            "welfarePopupCard": {"id": 6},
            "pageInterstitial": {"id": 9},
            "showReaderPopup": True,
            "readerPopupEnable": "1",
            "pageDialogVisible": "true",
            "isReaderPopupVisible": True,
            "chapterModalOpen": "yes",
            "readerShowPopup": "1",
            "readerConfig": {"title": "普通配置"},
            "floatValue": 1.5,
            "popupText": "普通文案",
            "readerPopupLogin": {"title": "普通字段"},
            "loginPopup": {"title": "普通字段"},
            "keep": 1,
        }
        login_body = {
            "readerPopup": {
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            "pageDialog": {"title": "登录页面弹窗", "need_login": True},
            "showReaderPopup": True,
            "readerPopupEnable": "1",
            "pageDialogVisible": "true",
            "readerPopupLogin": {"title": "普通字段"},
            "loginPopup": {"title": "普通字段"},
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, reader_body, argument={"clean_api": 1, "popup_clean": 0}
            ),
            self._response(
                url, {"readerPopup": {"id": 1}}, argument={"clean_api": 1}
            ),
            self._response(
                url,
                {"reader_popup_config": {"id": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "showReaderPopup": False,
                "readerPopupEnable": "0",
                "pageDialogVisible": "false",
                "isReaderPopupVisible": False,
                "chapterModalOpen": "no",
                "readerShowPopup": "0",
                "readerConfig": {"title": "普通配置"},
                "floatValue": 1.5,
                "popupText": "普通文案",
                "readerPopupLogin": {"title": "普通字段"},
                "loginPopup": {"title": "普通字段"},
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {})
        self.assertEqual(_json_body(_done(results[4])), {})

    def test_dynamic_popup_plurals_judgement_flags_and_composite_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_body = {
            "readerPopups": [{"id": 1, "title": "复数弹窗"}],
            "pageDialogs": {"id": 2},
            "chapterModals": '{"id": 3}',
            "readerFloatLayers": {"id": 4},
            "pageInterstitials": {"id": 5, "title": "插屏"},
            "bottomOpenScreens": {"id": 6},
            "readerSplashes": {"id": 7},
            "bookAiDramaPopup": {"id": 8},
            "bookDetailPopup": {"id": 9},
            "readerPopover": {"id": 10},
            "aiGcPopup": {"id": 11},
            "openAppPopup": {"id": 12, "title": "打开 App 弹窗"},
            "downloadAppPopup": {"id": 13, "title": "下载 App 弹窗"},
            "isReaderPopup": True,
            "hasPageDialog": "1",
            "needChapterModal": True,
            "shouldReaderSplash": "yes",
            "canPageInterstitial": 1,
            "willBottomPopup": True,
            "readerPopupShowFlag": True,
            "pageDialogConfigEnable": "1",
            "readerPopupEnableFlag": "true",
            "showReaderPopupVisible": "1",
            "isShowReaderPopup": "1",
            "showBookDetailPopup": True,
            "readerPopupsCount": 3,
            "readerConfig": {"title": "普通配置"},
            "floatValue": 1.5,
            "popupText": "普通文案",
            "keep": 1,
        }
        login_body = {
            "readerPopups": [
                {
                    "id": 1,
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                }
            ],
            "isReaderPopup": True,
            "hasPageDialog": "1",
            "readerPopupShowFlag": True,
            "keep": 1,
        }
        scenarios = [
            self._response(url, reader_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url,
                reader_body,
                argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
            ),
            self._response(
                url,
                {"reader_popups": [{"id": 1, "title": "复数弹窗"}]},
                argument={"clean_api": 1},
            ),
            self._response(
                url, {"isReaderPopup": True}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "isReaderPopup": False,
                "hasPageDialog": "0",
                "needChapterModal": False,
                "shouldReaderSplash": "no",
                "canPageInterstitial": 0,
                "willBottomPopup": False,
                "readerPopupShowFlag": False,
                "pageDialogConfigEnable": "0",
                "readerPopupEnableFlag": "false",
                "showReaderPopupVisible": "0",
                "isShowReaderPopup": "0",
                "showBookDetailPopup": False,
                "readerPopupsCount": 3,
                "readerConfig": {"title": "普通配置"},
                "floatValue": 1.5,
                "popupText": "普通文案",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {})
        self.assertEqual(_json_body(_done(results[4])), {"isReaderPopup": False})

    def test_ad_promo_fullscreen_prefixed_popup_and_reader_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_body = {
            "adPopups": [{"id": 1, "title": "广告弹窗"}],
            "adsDialog": {"id": 2},
            "promoPopup": {"id": 3},
            "promotionModal": {"id": 4},
            "readerAdPopup": {"id": 5},
            "adSplash": {"id": 6},
            "fullScreenPopup": {"id": 7},
            "showAdPopup": True,
            "adPopupEnable": "1",
            "isAdSplash": True,
            "promoDialogVisible": "true",
            "fullScreenDialogOpen": "yes",
            "adPopupCount": 2,
            "promoText": "普通文案",
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_popup_body = {
            "adPopups": [
                {
                    "id": 1,
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                }
            ],
            "showAdPopup": True,
            "adPopupEnable": "1",
            "isAdSplash": True,
            "keep": 1,
        }
        fullscreen_body = {
            "chapterId": 1,
            "fullScreenAd": {"id": 1},
            "full_screen_banner": {"id": 2},
            "bottomFullScreenAdConfig": {"id": 3},
            "fullScreenAdShow": True,
            "fullScreenBannerEnable": "1",
            "fullscreenAdUrl": "https://example.com/ad",
            "fullScreenPromoId": 123,
            "fullScreenMode": "normal",
            "fullScreenAdCount": 2,
        }
        combined_body = {
            **popup_body,
            **{
                k: v
                for k, v in fullscreen_body.items()
                if k
                not in {
                    "fullScreenMode",
                    "chapterId",
                    "fullScreenAd",
                    "fullScreenAdShow",
                }
            },
            "chapterId": 1,
        }
        scenarios = [
            self._response(url, popup_body, argument={"clean_api": 1}),
            self._response(url, login_popup_body, argument={"clean_api": 1}),
            self._response(url, fullscreen_body, argument={"clean_api": 1}),
            self._response(
                url,
                combined_body,
                argument={"clean_api": 1, "popup_clean": 0, "reader_clean": 0},
            ),
            self._response(
                url,
                {"adPopups": [{"id": 1, "title": "广告弹窗"}]},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "showAdPopup": False,
                "adPopupEnable": "0",
                "isAdSplash": False,
                "promoDialogVisible": "false",
                "fullScreenDialogOpen": "no",
                "adPopupCount": 2,
                "promoText": "普通文案",
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": 1,
                "fullScreenAdShow": False,
                "fullScreenBannerEnable": "0",
                "fullScreenMode": "normal",
                "fullScreenAdCount": 2,
            },
        )
        self.assertEqual(_done(results[3]), {})
        self.assertEqual(_json_body(_done(results[4])), {})

    def test_generic_fullscreen_ad_keys_are_cleaned_without_login_side_effects(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        generic_body = {
            "fullScreenAd": {"id": 1, "title": "全屏广告"},
            "fullScreenAdConfig": {"id": 2},
            "fullscreenAds": [{"id": 3}],
            "full_screen_ad_info": {"id": 4},
            "fullScreenAdCard": {"id": 5},
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
            "fullScreenAdEnabled": "true",
            "fullScreenAdSwitch": True,
            "fullScreenAdVisible": "true",
            "fullScreenAdFlag": "1",
            "fullScreenAdOpen": "yes",
            "fullScreenAdLoaded": 1,
            "fullScreenAdAvailable": "1",
            "isFullScreenAd": True,
            "has_fullscreen_ad": "yes",
            "needFullScreenAd": True,
            "showFullScreenAd": "1",
            "enableFullScreenAd": True,
            "fullScreenAdCount": 2,
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_body = {
            "fullScreenAd": {
                "id": 1,
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
                "need_login": True,
            },
            "fullScreenAdLoginUrl": "https://example.com/login",
            "keep": 1,
        }
        scenarios = [
            self._response(url, generic_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, {"fullScreenAd": {"id": 1}}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "fullScreenAdShow": False,
                "fullScreenAdEnable": "0",
                "fullScreenAdEnabled": "false",
                "fullScreenAdSwitch": False,
                "fullScreenAdVisible": "false",
                "fullScreenAdFlag": "0",
                "fullScreenAdOpen": "no",
                "fullScreenAdLoaded": 0,
                "fullScreenAdAvailable": "0",
                "isFullScreenAd": False,
                "has_fullscreen_ad": "no",
                "needFullScreenAd": False,
                "showFullScreenAd": "0",
                "enableFullScreenAd": False,
                "fullScreenAdCount": 2,
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {})

    def test_fullscreen_ad_switches_are_protected_when_login_prompt_present(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "fullScreenAd": {
                "id": 1,
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
                "need_login": True,
            },
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
            "isFullScreenAd": True,
            "showFullScreenAd": "1",
            "fullScreenAdSwitch": True,
            "fullScreenAdCount": 2,
            "keep": 1,
        }
        control_body = {
            "fullScreenAd": {"id": 1, "title": "全屏广告"},
            "fullScreenAdShow": True,
            "fullScreenAdEnable": "1",
        }
        scenarios = [
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, login_body, argument={"clean_api": 1, "popup_clean": 0}
            ),
            self._response(url, control_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(_done(results[0]), {})
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {"fullScreenAdShow": False, "fullScreenAdEnable": "0"},
        )

    def test_fullscreen_ad_dynamic_containers_and_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "fullScreenAdData": {"id": 1},
            "fullscreenAdModule": {"id": 2},
            "fullScreenAdsList": {"id": 3},
            "fullScreenAdDisplay": "true",
            "fullScreenAdAllowed": "1",
            "fullScreenAdToggle": True,
            "shouldFullScreenAd": True,
            "canFullScreenAd": "1",
            "mustFullScreenAd": "yes",
            "willFullScreenAd": True,
            "fullScreenAdShowFlag": True,
            "showFullScreenAdVisible": "true",
            "needFullScreenAd": True,
            "fullScreenAdCount": 2,
            "fullScreenMode": "normal",
            "keep": 1,
        }
        login_body = {
            "fullScreenAd": {
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            "shouldFullScreenAd": True,
            "willFullScreenAd": "1",
            "keep": 1,
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url, {"fullScreenAdData": {"id": 1}}, argument={"clean_api": 1}
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "fullScreenAdDisplay": "false",
                "fullScreenAdAllowed": "0",
                "fullScreenAdToggle": False,
                "shouldFullScreenAd": False,
                "canFullScreenAd": "0",
                "mustFullScreenAd": "no",
                "willFullScreenAd": False,
                "fullScreenAdShowFlag": False,
                "showFullScreenAdVisible": "false",
                "needFullScreenAd": False,
                "fullScreenAdCount": 2,
                "fullScreenMode": "normal",
                "keep": 1,
            },
        )
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_json_body(_done(results[2])), {})

    def test_page_between_transition_previous_and_interstitial_keys_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        object_keys = [
            "betweenPageAd",
            "pageBetweenAd",
            "between_pages_ad",
            "interPageAd",
            "midPageAd",
            "middlePageAd",
            "pageTransitionAd",
            "pageFlipAd",
            "previousPageAd",
            "prevPageAd",
            "pageOverlayAd",
            "insertPageAd",
            "pageTurnInterstitial",
        ]
        body = {"chapterId": "1", "chapterContent": "keep"}
        for key in object_keys:
            body[key] = {"adId": "ad-1"}
        body.update(
            {
                "showBetweenPageAd": True,
                "pageTransitionAdFlag": "1",
                "previousPageAdShow": "yes",
                "pageTurnInterstitialEnable": "true",
                "ordinaryPageCount": 3,
            }
        )
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "showBetweenPageAd": False,
                "pageTransitionAdFlag": "0",
                "previousPageAdShow": "no",
                "pageTurnInterstitialEnable": "false",
                "ordinaryPageCount": 3,
            },
        )

    def test_reader_ad_metadata_suffixes_and_compound_status_switches(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "pageAdPosition": {"slot": 1},
            "pageAdTag": {"tag": "x"},
            "pageAdLabel": {"label": "x"},
            "pageAdStyle": {"style": "x"},
            "pageAdTrace": {"trace": "x"},
            "pageAdEvent": {"event": "x"},
            "adFullScreen": {"id": 1},
            "pageDownloadCardPosition": {"slot": 2},
            "fullScreenAdIsShow": True,
            "fullScreenAdIsEnable": "1",
            "fullScreenAdIsOpen": "true",
            "betweenPageAdIsShow": True,
            "betweenPageAdShowFlag": "yes",
            "pageTurnAdIsShow": "1",
            "showFullScreenAdIsShow": "1",
            "pageTurnInterstitialIsShow": True,
            "readerInterstitialIsShow": "true",
            "ordinaryPosition": 2,
        }
        non_reader = {
            "isShowFullScreenAd": True,
            "fullScreenAdIsShow": "1",
            "showFullScreenAdIsShow": True,
            "adFullScreenIsShow": "true",
            "adFullScreen": {"id": 1},
            "fullScreenAdPosition": {"slot": 1},
            "keep": 1,
        }
        reader_only = {
            "chapterId": "2",
            "chapterContent": "keep",
            "pageTurnInterstitialIsShow": "1",
            "readerInterstitialIsOpen": True,
            "lastPageInterstitialIsEnable": "yes",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(url, non_reader, argument={"clean_api": 1, "reader_clean": 0}),
                self._response(url, reader_only, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "fullScreenAdIsShow": False,
                "fullScreenAdIsEnable": "0",
                "fullScreenAdIsOpen": "false",
                "betweenPageAdIsShow": False,
                "betweenPageAdShowFlag": "no",
                "pageTurnAdIsShow": "0",
                "showFullScreenAdIsShow": "0",
                "pageTurnInterstitialIsShow": False,
                "readerInterstitialIsShow": "false",
                "ordinaryPosition": 2,
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "isShowFullScreenAd": False,
                "fullScreenAdIsShow": "0",
                "showFullScreenAdIsShow": False,
                "adFullScreenIsShow": "false",
                "keep": 1,
            },
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "2",
                "chapterContent": "keep",
                "pageTurnInterstitialIsShow": "0",
                "readerInterstitialIsOpen": False,
                "lastPageInterstitialIsEnable": "no",
            },
        )

    def test_reader_interstitial_verb_switches_and_placement_metadata_suffixes(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "book_id": "b1",
            "pageTurnInterstitialExposureId": {"id": "e1"},
            "pageAdPlacement": {"slot": 1},
            "pageAdPlacementId": "p1",
            "pageAdScene": {"scene": "read"},
            "pageAdSceneId": "s1",
            "pageAdType": "banner",
            "pageAdIndex": 1,
            "pageAdPositionId": 9,
            "pageAdCreativeId": "c1",
            "fullScreenAdPlacement": {"slot": 1},
            "isShowPageTurnInterstitial": "1",
            "showPageTurnInterstitial": "1",
            "showPageTurnInterstitialFlag": True,
            "shouldShowPageTurnInterstitial": "1",
            "isNeedShowReaderInterstitial": "true",
            "enableReaderInterstitial": "1",
            "showReaderInterstitial": True,
            "isShowOpenScreen": "1",
            "showOpenScreen": "1",
            "showOpenScreenFlag": "1",
            "isReaderInterstitial": "1",
            "hasPageTurnInterstitial": True,
            "isLoginAdShow": True,
            "openScreenTime": 3,
            "interstitialCount": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "book_id": "b1",
                "pageAdIndex": 0,
                "isShowPageTurnInterstitial": "0",
                "showPageTurnInterstitial": "0",
                "showPageTurnInterstitialFlag": False,
                "shouldShowPageTurnInterstitial": "0",
                "isNeedShowReaderInterstitial": "false",
                "enableReaderInterstitial": "0",
                "showReaderInterstitial": False,
                "isShowOpenScreen": "0",
                "showOpenScreen": "0",
                "showOpenScreenFlag": "0",
                "isReaderInterstitial": "0",
                "hasPageTurnInterstitial": False,
                "isLoginAdShow": True,
                "openScreenTime": 3,
                "interstitialCount": 2,
            },
        )

    def test_reader_descriptive_metadata_suffixes_and_extra_only_elements_are_removed(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "pageAdTitle": "广告标题",
            "pageAdDesc": "广告描述",
            "pageAdStrategy": {"strategy": "s"},
            "pageAdExpireTime": 123,
            "pageAdDuration": 5,
            "pageAdJumpType": "deeplink",
            "pageAdButtonText": "立即下载",
            "fullScreenAdExpireTime": 456,
            "pageTitle": "正常标题",
            "ordinaryTime": 5,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "paragraph", "text": "正文二"},
                {"pageAdPlacement": {"slot": 1}, "title": "推广卡片"},
                {"pageTurnInterstitialExposureId": {"id": "e"}, "title": "插屏卡片"},
                {"pageAdTitle": "卡片广告标题", "title": "推广卡片二"},
                {"pageAdStrategy": {"strategy": "s"}, "title": "策略卡片"},
                {"type": "paragraph", "text": "正文三", "pageAdTitle": "段落广告标题"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "pageAdExpireTime": 0,
                "pageAdDuration": 0,
                "fullScreenAdExpireTime": 0,
                "pageTitle": "正常标题",
                "ordinaryTime": 5,
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "paragraph", "text": "正文二"},
                    {"type": "paragraph", "text": "正文三"},
                ],
            },
        )

    def test_reader_open_screen_only_payload_passes_prescan_without_popup_clean(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "keep",
            "openScreenIsShow": "1",
            "showOpenScreen": "1",
            "pageOpenScreenFlag": "1",
            "pageOpenScreenPosition": {"slot": 1},
            "isLoginOpenScreen": True,
            "openScreenTime": 3,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "keep",
                "openScreenIsShow": "0",
                "showOpenScreen": "0",
                "pageOpenScreenFlag": "0",
                "isLoginOpenScreen": True,
                "openScreenTime": 3,
            },
        )

    def test_reader_camel_case_subtitle_metadata_is_removed(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdSubTitle": "广告副标题",
            "pageTurnInterstitialSubTitle": {"text": "插屏副标题"},
            "fullScreenAdSubTitle": "全屏副标题",
            "fullScreenAdSubtitle": "全屏副标题二",
            "pageSubTitle": "正常副标题",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageSubTitle": "正常副标题",
            },
        )

    def test_flat_login_popup_switches_are_protected_without_blocking_reader_content(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        scenarios = [
            self._response(
                url,
                {"book_id": "b", "show_popup": True, "title": "请登录后继续阅读", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "popup_enable": True, "desc": "登录后可同步阅读进度", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "fullScreenAdShow": True, "title": "登录后领取奖励", "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"chapterId": "1", "chapterContent": "请登录后继续阅读", "show_popup": True, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
            self._response(
                url,
                {"book_id": "b", "show_popup": True, "popup": {"id": 1}, "ad_info": {"x": 1}},
                argument={"clean_api": 1},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {"book_id": "b", "show_popup": True, "title": "请登录后继续阅读"},
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book_id": "b", "popup_enable": True, "desc": "登录后可同步阅读进度"},
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {"book_id": "b", "fullScreenAdShow": True, "title": "登录后领取奖励"},
        )
        self.assertEqual(
            _json_body(_done(results[3])),
            {"chapterId": "1", "chapterContent": "请登录后继续阅读", "show_popup": False},
        )
        self.assertEqual(_json_body(_done(results[4])), {"book_id": "b", "show_popup": False})

    def test_reader_fullscreen_ad_switches_are_preserved_for_login_hint(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_ad = {"login_url": "https://example.com/login", "title": "登录后领取奖励"}
        protected_body = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAdEnable": True,
            "adFullScreenShow": "1",
            "fullScreenAdShow": "1",
            "fullScreenAd": login_ad,
            "ad_info": {"x": 1},
        }
        normal_body = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAd": {"title": "开屏广告"},
            "ad_info": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, protected_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, protected_body, argument={"clean_api": 1, "popup_clean": 1}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        expected = {
            "chapterId": "1",
            "content": "正文",
            "showFullScreenAd": "1",
            "fullScreenAdEnable": True,
            "adFullScreenShow": "1",
            "fullScreenAdShow": "1",
            "fullScreenAd": login_ad,
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(
            _json_body(_done(results[2])),
            {"chapterId": "1", "content": "正文", "showFullScreenAd": "0"},
        )

    def test_reader_related_books_and_guide_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "isReaderRelatedBook": "1",
            "readerRelatedBookVisible": "1",
            "sameAuthorBooksFlag": "1",
            "showGuessLike": "1",
            "moreBooksShow": "1",
            "isShowRelatedBook": True,
            "pageBottomBooksFlag": "1",
            "readerDownloadShow": "1",
            "readerGuideEnable": "1",
            "bookRelatedBookShow": "1",
            "hotRecommendShow": "1",
            "readerRelatedBook": {"id": 1},
            "moreBooks": {"id": 1},
            "guessLike": {"id": 1},
            "pageBottomBooks": {"id": 1},
            "book_list": ["保留书籍"],
            "author": "正常作者",
            "category": "正常分类",
            "downloadConfig": {"x": 1},
            "guideConfig": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "isReaderRelatedBook": "0",
                "readerRelatedBookVisible": "0",
                "sameAuthorBooksFlag": "0",
                "showGuessLike": "0",
                "moreBooksShow": "0",
                "isShowRelatedBook": False,
                "pageBottomBooksFlag": "0",
                "readerDownloadShow": "0",
                "readerGuideEnable": "0",
                "bookRelatedBookShow": "0",
                "hotRecommendShow": "0",
                "book_list": ["保留书籍"],
                "author": "正常作者",
                "category": "正常分类",
                "downloadConfig": {"x": 1},
                "guideConfig": {"x": 1},
            },
        )

    def test_reader_feed_end_card_and_module_switches_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "guessYouLikeShow": "1",
            "guessYouLike": {"id": 1},
            "bottomFeedShow": "1",
            "readerFeedVisible": "1",
            "endCardFlag": "1",
            "chapterEndCardEnable": True,
            "chapterEndModuleShow": "1",
            "bottomModuleShow": "1",
            "bottomModule": {"id": 1},
            "endCard": {"id": 1},
            "content_feed": ["保留"],
            "cardShow": "1",
            "moduleShow": "1",
            "feedShow": "1",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "guessYouLikeShow": "0",
                "bottomFeedShow": "0",
                "readerFeedVisible": "0",
                "endCardFlag": "0",
                "chapterEndCardEnable": False,
                "chapterEndModuleShow": "0",
                "bottomModuleShow": "0",
                "content_feed": ["保留"],
                "cardShow": "1",
                "moduleShow": "1",
                "feedShow": "1",
            },
        )

    def test_flat_login_popup_reader_switches_are_protected_when_popup_clean_off(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        switches = {
            "openScreenShow": True,
            "openScreenIsShow": True,
            "showOpenScreenFlag": True,
            "interstitialShow": True,
            "insertScreenShow": True,
        }
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            **switches,
            "title": "请先登录",
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            **switches,
            "title": "活动提示",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            ],
        )
        for result in results[:2]:
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), login_body)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "openScreenShow": False,
                "openScreenIsShow": False,
                "showOpenScreenFlag": False,
                "interstitialShow": False,
                "insertScreenShow": False,
                "title": "活动提示",
            },
        )

    def test_reader_ad_close_and_confirm_metadata_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdCloseButton": "关闭",
            "pageAdCloseButtonText": "关闭",
            "pageAdConfirmButtonText": "确认",
            "pageTurnInterstitialCloseButton": "跳过",
            "readerPromoCancelText": "取消",
            "fullScreenAdCloseButton": "关闭",
            "bannerConfirmButton": "确认",
            "closeButton": "保留普通关闭按钮",
            "pageCloseButton": "保留页面关闭按钮",
            "confirmText": "保留普通确认文案",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "closeButton": "保留普通关闭按钮",
                "pageCloseButton": "保留页面关闭按钮",
                "confirmText": "保留普通确认文案",
            },
        )


    def test_flat_login_popup_login_key_names_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "showPopup": True,
            "openScreenShow": True,
            "popupEnable": True,
            "showDialog": True,
            "fullScreenAdShow": True,
            "loginTitle": "立即开启",
        }
        passport_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "popupEnable": True,
            "passportInfo": {"visible": True},
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "ordinaryTitle": "普通活动",
            "showPopup": True,
            "openScreenShow": True,
            "popupEnable": True,
            "showDialog": True,
            "fullScreenAdShow": True,
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, passport_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            ],
        )
        for result, expected in zip(results[:2], [login_body, passport_body]):
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), expected)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "ordinaryTitle": "普通活动",
                "showPopup": False,
                "openScreenShow": False,
                "popupEnable": False,
                "showDialog": False,
                "fullScreenAdShow": False,
            },
        )


    def test_reader_ad_app_and_click_report_metadata_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageAdAppName": "应用",
            "pageAdPackageName": "com.app",
            "pageAdDeveloperName": "开发者",
            "pageAdClickArea": "按钮",
            "pageAdClickType": "deeplink",
            "pageAdReportType": "exposure",
            "pageAdCloseMode": "auto",
            "pageAdLandingType": "deeplink",
            "pageAdRiskType": "low",
            "pageAdMode": "normal",
            "pageAdRawData": {"x": 1},
            "pageAdExposureCount": 3,
            "pageAdShowCount": 2,
            "pageAdCount": 2,
            "appName": "普通应用名",
            "packageInfo": {"x": 1},
            "pageMode": "阅读模式",
            "clickType": "normal",
            "closeMode": "manual",
            "readerTitle": "正常标题",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageAdExposureCount": 3,
                "pageAdShowCount": 2,
                "pageAdCount": 2,
                "appName": "普通应用名",
                "packageInfo": {"x": 1},
                "pageMode": "阅读模式",
                "clickType": "normal",
                "closeMode": "manual",
                "readerTitle": "正常标题",
            },
        )


    def test_flat_login_popup_login_state_keys_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "showPopup": True,
            "popupEnable": True,
            "needLogin": True,
            "isNeedLogin": True,
            "title": "继续",
        }
        reader_login_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "openScreenShow": True,
            "fullScreenAdShow": True,
            "needAuth": True,
            "loginRequired": True,
            "title": "继续",
        }
        normal_body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "ordinaryFlag": True,
            "showPopup": True,
            "title": "继续",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, login_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
                self._response(url, reader_login_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
                self._response(url, normal_body, argument={"clean_api": 1, "popup_clean": 1, "drama_clean": 0}),
            ],
        )
        for result, expected in zip(results[:2], [login_body, reader_login_body]):
            done = _done(result)
            if "body" in done:
                self.assertEqual(_json_body(done), expected)
            else:
                self.assertEqual(done, {})
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "ordinaryFlag": True,
                "showPopup": False,
                "title": "继续",
            },
        )

    def test_reader_page_interval_and_break_ad_prefixes_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageIntervalAd": {"id": 1},
            "pageIntervalAdShow": "1",
            "pageBreakAd": {"id": 1},
            "pageBreakAdShow": "1",
            "pageGapAd": {"id": 1},
            "gapAd": {"id": 1},
            "separatorAd": {"id": 1},
            "skipPageAd": {"id": 1},
            "chapterBreakBanner": {"id": 1},
            "chapterBreakBannerShow": "1",
            "gapConfig": {"x": 1},
            "breakPoint": 3,
            "skipConfig": {"x": 1},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "pageIntervalAdShow": "0",
                "pageBreakAdShow": "0",
                "chapterBreakBannerShow": "0",
                "gapConfig": {"x": 1},
                "breakPoint": 3,
                "skipConfig": {"x": 1},
            },
        )

    def test_reader_page_interval_prefix_resources_and_promo_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "pageIntervalAdImageUrl": "https://x/1.png",
            "pageBreakAdBannerUrl": "https://x/2.png",
            "gapAdDeeplinkUrl": "https://x/3",
            "skipPageAdIconUrl": "https://x/4.png",
            "separatorAdCover": "https://x/5.png",
            "pageGapAdJumpUrl": "https://x/6",
            "chapterBreakBannerImage": "https://x/7.png",
            "pageIntervalPromoId": 123,
            "gapAdId": 456,
            "pageBreakAdSlotId": 789,
            "isGapAd": True,
            "gapAdShow": True,
            "gapImageUrl": "https://x/normal.png",
            "pageBreakPoint": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "isGapAd": False,
                "gapAdShow": False,
                "gapImageUrl": "https://x/normal.png",
                "pageBreakPoint": 2,
            },
        )

    def test_flat_login_popup_button_and_action_clue_keys_are_protected(self):
        url = "https://api5-normal-lf.fqnovel.com/api/launch/config"
        login_fields = {
            "loginBtn": "WeChat",
            "loginBtnText": "WeChat",
            "loginButtonLabel": "WeChat",
            "loginAction": "wechat",
            "loginMethod": "phone",
            "loginIcon": "https://x/i.png",
            "loginAgreementUrl": "https://x/agreement",
        }
        for key, value in login_fields.items():
            body = {"showPopup": True, "popupTitle": "欢迎", key: value}
            results = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
            )
            done = _done(results[0])
            self.assertEqual(_json_body(done) if "body" in done else body, body, key)
        ordinary = {"showPopup": True, "title": "活动", "buttonLabel": "立即参与"}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, ordinary, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(_json_body(_done(results[0])), {"showPopup": False, "title": "活动", "buttonLabel": "立即参与"})

    def test_page_interval_and_break_popup_prefixes_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/api/launch/config"
        body = {
            "gapPopup": {"title": "活动"},
            "pageBreakPopup": {"title": "活动"},
            "pageIntervalPopup": {"title": "活动"},
            "skipDialog": {"title": "活动"},
            "separatorModal": {"title": "活动"},
            "gapAdPopup": {"title": "活动"},
            "pageGapPopupShow": True,
            "showGapPopup": True,
            "isGapPopupVisible": True,
            "gapPopupEnable": True,
            "gapConfig": {"a": 1},
            "breakPoint": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "pageGapPopupShow": False,
                "showGapPopup": False,
                "isGapPopupVisible": False,
                "gapPopupEnable": False,
                "gapConfig": {"a": 1},
                "breakPoint": 2,
            },
        )
        login_body = {"gapPopup": {"loginTitle": "WeChat", "loginBtn": "WeChat"}}
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, login_body, argument={"popup_clean": 1, "reader_clean": 0, "drama_clean": 0})],
        )
        done = _done(results[0])
        self.assertEqual(_json_body(done) if "body" in done else login_body, login_body)

    def test_reader_first_last_hot_and_interstitial_prefix_resources_and_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "lastPageAdImageUrl": "https://x/1.png",
            "firstPageAdImageUrl": "https://x/2.png",
            "startPageAdImageUrl": "https://x/3.png",
            "beginPageAdImageUrl": "https://x/4.png",
            "finalPageAdImageUrl": "https://x/5.png",
            "hotRecommendImageUrl": "https://x/6.png",
            "interstitialAdImageUrl": "https://x/7.png",
            "lastPageAdId": 1,
            "firstPagePromoId": 2,
            "finalAdId": 3,
            "hotRecommendId": 4,
            "interstitialAdId": 5,
            "interstitialAdShow": True,
            "lastPageAdShow": True,
            "hotRecommendShow": True,
            "lastReadPage": 2,
            "hotSearch": 2,
            "finalScore": 2,
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "interstitialAdShow": False,
                "lastPageAdShow": False,
                "hotRecommendShow": False,
                "lastReadPage": 2,
                "hotSearch": 2,
                "finalScore": 2,
            },
        )

    def test_reader_recommend_card_resources_and_numeric_ids_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "guessYouLikeImageUrl": "https://x/1.png",
            "youMayLikeImageUrl": "https://x/2.png",
            "moreBooksImageUrl": "https://x/3.png",
            "relatedBooksImageUrl": "https://x/4.png",
            "similarBooksCover": "https://x/5.png",
            "sameAuthorAvatar": "https://x/6.png",
            "bottomFeedImageUrl": "https://x/7.png",
            "endCardImageUrl": "https://x/8.png",
            "chapterEndCardImageUrl": "https://x/9.png",
            "readerDownloadImageUrl": "https://x/10.png",
            "readerGuideImageUrl": "https://x/11.png",
            "guessYouLikeId": 1,
            "moreBooksId": 2,
            "relatedBooksId": 3,
            "endCardId": 4,
            "chapterEndCardId": 5,
            "similarBooksId": 6,
            "bookCover": "https://x/book.png",
            "authorAvatar": "https://x/author.png",
            "coverUrl": "https://x/cover.png",
            "bookName": "平凡的世界",
            "authorName": "路遥",
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "bookCover": "https://x/book.png",
                "authorAvatar": "https://x/author.png",
                "coverUrl": "https://x/cover.png",
                "bookName": "平凡的世界",
                "authorName": "路遥",
            },
        )

    def test_reader_card_elements_with_dynamic_promo_switch_flags_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文"},
                {"type": "paragraph", "text": "正文"},
                {"type": "card", "guessYouLikeShow": True, "title": "猜你喜欢"},
                {"type": "card", "moreBooksShow": True, "title": "更多书籍"},
                {"type": "card", "relatedBooksFlag": True, "title": "相关推荐"},
                {"type": "card", "bottomFeedShow": True, "title": "底部推荐"},
                {"type": "card", "endCardShow": True, "title": "章末卡片"},
                {"type": "card", "cardShow": True, "title": "活动"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "正文"},
                    {"type": "card", "cardShow": True, "title": "活动"},
                ],
            },
        )

    def test_reader_card_elements_with_ad_config_objects_are_deleted(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "chapterId": "1",
            "chapterContent": "正文",
            "elements": [
                {"type": "paragraph", "text": "正文"},
                {"type": "paragraph", "text": "正文"},
                {"type": "card", "adParams": {"x": 1}, "title": "广告"},
                {"type": "card", "adMeta": {"x": 1}, "title": "广告"},
                {"type": "card", "adJson": {"x": 1}, "title": "广告"},
                {"type": "card", "adConfig": {"x": 1}, "title": "广告"},
                {"type": "card", "adParams": {}, "title": "空配置"},
                {"type": "paragraph", "text": "正文三", "adParams": {"x": 1}},
                {"type": "card", "cardShow": True, "title": "活动"},
            ],
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "chapterId": "1",
                "chapterContent": "正文",
                "elements": [
                    {"type": "paragraph", "text": "正文"},
                    {"type": "paragraph", "text": "正文"},
                    {"type": "card", "adParams": {}, "title": "空配置"},
                    {"type": "paragraph", "text": "正文三"},
                    {"type": "card", "cardShow": True, "title": "活动"},
                ],
            },
        )

    def test_ai_interactive_drama_popups_cards_switches_and_login_hints(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_drama_popup": {"ai_drama_id": "ad1", "title": "AI互动剧", "cover": "x"},
            "aiInteractiveDramaPopup": {"title": "AI真人互动剧", "cover": "y"},
            "ai_real_interactive_drama_popup": {"title": "AI真人互动剧弹窗", "cover": "y2"},
            "short_ai_drama_card": {"title": "AI短剧卡片", "cover": "y3"},
            "interactive_drama_guide": {"title": "互动剧引导", "cover": "z"},
            "ai_recommend_popup": {"title": "AI 推荐弹窗"},
            "ai_story_show": True,
            "real_ai_drama_show": True,
            "show_ai_drama_popup": True,
            "enable_ai_interactive_drama": True,
            "reader_config": {
                "ai_drama_popup_enabled": True,
                "reading_bottom_footer_banner": {"ad_id": "1"},
            },
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "ai_interactive_drama", "title": "AI互动剧卡片", "cover": "x"},
                {"type": "real_ai_drama_popup", "title": "AI真人互动剧弹窗"},
                {"item_id": "i1", "item_type": "ai_short_play", "title": "带 item_id 的 AI 短剧"},
                {"item_id": "keep", "type": "short_drama_card", "title": "普通带 item_id 短剧"},
                {"type": "interactive_drama_popup", "title": "互动剧弹窗条目"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_drama_info": {
                "ai_drama_id": "login1",
                "title": "登录后观看 AI 互动剧",
                "login_url": "https://example.com/login",
            },
            "ai_drama_popup": {"title": "登录后查看 AI 互动剧", "need_login": True},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "drama_clean": 0, "popup_clean": 0, "reader_clean": 0}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "ai_story_show": False,
            "real_ai_drama_show": False,
            "show_ai_drama_popup": False,
            "enable_ai_interactive_drama": False,
            "reader_config": {"ai_drama_popup_enabled": False},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"item_id": "keep", "type": "short_drama_card", "title": "普通带 item_id 短剧"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_done(results[3]), {})

    def test_bottom_footer_sticky_dock_bar_ads_and_url_context_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "footer_banner": {"ad_id": "1"},
            "reader_footer_ad": {"ad_id": "2"},
            "bottom_footer_banner": {"ad_id": "3"},
            "page_footer_ad": {"ad_id": "4"},
            "sticky_bottom_ad": {"ad_id": "5"},
            "dock_banner": {"ad_id": "6"},
            "bottom_bar_ad": {"ad_id": "7"},
            "bottom_bar_banner_label": "底栏广告",
            "bar_banner": {"ad_id": "11"},
            "pageFooterBanner": {"ad_id": "8"},
            "bottom_anchor_ad": {"ad_id": "9"},
            "bottom_footer_recommend": [{"book_id": "r", "title": "底栏推荐"}],
            "bottom_bar_card": {"title": "底栏", "footer_ad": {"ad_id": "10"}},
            "footer_banner_show": True,
            "bottom_footer_ad_enable": True,
            "is_footer_banner": True,
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "footer_banner", "title": "页脚广告"},
                {"type": "bottom_sticky_ad", "title": "吸底广告"},
                {"type": "bottom_bar", "title": "底栏"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        non_reader_body = {
            "book_id": "b",
            "footer_banner": {"ad_id": "1"},
            "bottom_footer_ad": {"ad_id": "2"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
        }
        url_context_body = {
            "code": 0,
            "data": {
                "bottom_banner": {"ad_id": "1"},
                "footer_banner": {"ad_id": "2"},
                "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            },
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(url, non_reader_body, argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0}),
            self._response(
                "https://reading.snssdk.com/reading/reader/bottom/banner",
                url_context_body,
                argument={"clean_api": 1, "empty_ad_sdk": 0, "popup_clean": 0, "drama_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "footer_banner_show": False,
                "bottom_footer_ad_enable": False,
                "is_footer_banner": False,
                "bottom_bar_card": {"title": "底栏"},
                "elements": [
                    {"type": "paragraph", "text": "正文一"},
                    {"type": "bottom_bar", "title": "底栏"},
                    {"type": "paragraph", "text": "正文二"},
                ],
            },
        )
        self.assertEqual(
            _json_body(_done(results[1])),
            {
                "book_id": "b",
                "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            },
        )
        self.assertEqual(_json_body(_done(results[2])), {"code": 0, "data": {}})

    def test_ai_interactive_drama_prefixed_video_and_config_variants_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_card": {"title": "AI互动剧卡片", "cover": "x"},
            "page_ai_interactive_drama_info": {"title": "AI互动剧信息", "cover": "y"},
            "bottom_ai_drama_banner": {"title": "底部AI互动剧", "cover": "z"},
            "reader_ai_drama_enable": True,
            "reader_ai_drama_popup": {"title": "AI互动剧弹窗", "cover": "p"},
            "ai_video_popup": {"title": "AI视频弹窗"},
            "interactive_video_card": {"title": "互动视频卡片"},
            "ai_short_video_card": {"title": "AI短视频卡片"},
            "short_video_ai": {"title": "短视频AI"},
            "ai_gc_drama": {"title": "AI GC 短剧"},
            "reader_short_drama_card": {"title": "前缀短剧卡片", "short_play_id": "sp1"},
            "bottom_short_play_list": [{"title": "底部短剧", "short_play_id": "sp2"}],
            "page_short_drama_enable": True,
            "reader_short_video_card": {"title": "前缀视频短剧卡片"},
            "bottom_short_video_list": [{"title": "底部视频短剧"}],
            "page_short_video_enable": True,
            "reader_interactive_ai_drama_popup": {"title": "互动 AI 短剧弹窗"},
            "ai_gc_short_video_card": {"title": "AI GC 短视频卡片"},
            "reader_ai_short_video_card": {"title": "AI 短视频卡片"},
            "book_detail_ai_drama_card": {"title": "书籍详情 AI 互动剧"},
            "reader_ai_drama_widget": {"title": "AI 互动剧组件"},
            "bottom_ai_drama_popover": {"title": "AI 互动剧气泡"},
            "reader_ai_drama_ball": {"title": "AI 互动剧球"},
            "ai_drama_fab": {"title": "AI互动剧悬浮按钮"},
            "ai_drama_orb": {"title": "AI互动剧浮球"},
            "ai_drama_launcher": {"title": "AI互动剧启动器"},
            "ai_drama_full_screen": {"title": "AI互动剧全屏"},
            "reader_ai_drama_entry_button": {"title": "AI互动剧入口按钮"},
            "book_detail_ai_drama_float_button": {"title": "AI互动剧详情浮窗"},
            "ai_manhua_drama_popup": {"title": "AI漫剧弹窗"},
            "ai_animation_drama_card": {"title": "AI动画剧卡片"},
            "manhua_ai_drama_ball": {"title": "漫剧AI互动剧球"},
            "comic_ai_drama_popup": {"title": "漫画AI互动剧弹窗"},
            "ai_manhua_popup": {"title": "AI漫剧"},
            "ai_manga_card": {"title": "AI漫画剧卡"},
            "nav_ai_drama": {"title": "导航AI互动剧"},
            "tab_ai_drama": {"title": "标签AI互动剧"},
            "menu_ai_drama": {"title": "菜单AI互动剧"},
            "underbar_ai_drama": {"title": "底栏AI互动剧"},
            "sidebar_ai_drama": {"title": "侧栏AI互动剧"},
            "corner_ai_drama": {"title": "角标AI互动剧"},
            "fab_ai_drama": {"title": "按钮AI互动剧"},
            "float_ball_ai_drama": {"title": "浮球AI互动剧"},
            "floating_ball_ai_drama": {"title": "浮球AI互动剧"},
            "float_button_ai_drama": {"title": "浮窗按钮AI互动剧"},
            "ai_drama_pip": {"title": "AI互动剧画中画"},
            "ai_drama_mini_window": {"title": "AI互动剧小窗"},
            "show_reader_ai_drama_fab": True,
            "ai_drama_fab_visible": True,
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 工具悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "reader_ai_drama", "title": "AI互动剧"},
                {"type": "ai_video", "title": "AI视频"},
                {"type": "short_video", "title": "短视频短剧"},
                {"scene_type": "interactive_ai_drama_popup", "title": "场景互动剧"},
                {"short_video_id": "sv1", "title": "短视频条目", "image_url": "x"},
                {"ai_video_id": "av1", "image_url": "y"},
                {"book_id": "b2", "title": "书内视频", "short_video_id": "sv9"},
                {"type": "ai_tool", "title": "普通 AI 工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        short_video_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_short_video_card": {"title": "前缀视频短剧卡片"},
            "page_short_video_enable": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_card": {
                "title": "登录后观看 AI 互动剧",
                "login_url": "https://example.com/login",
            },
            "reader_short_drama_card": {
                "title": "登录后观看短剧",
                "need_login": True,
            },
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, short_video_body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_ai_drama_enable": False,
            "page_short_drama_enable": False,
            "page_short_video_enable": False,
            "show_reader_ai_drama_fab": False,
            "ai_drama_fab_visible": False,
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 工具悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"book_id": "b2", "title": "书内视频", "short_video_id": "sv9"},
                {"type": "ai_tool", "title": "普通 AI 工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "page_short_video_enable": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(_done(results[3]), {})

    def test_reader_config_and_bottom_dynamic_prefix_ads_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "layout": "vertical",
            "bottom_bar_banner_config": {"ad_id": "1"},
            "nav_bar_banner": {"ad_id": "2"},
            "read_bottom_ad": {"ad_id": "3"},
            "ad_footer": {"ad_id": "4"},
            "ad_footer_show": True,
            "reader_bottom_ad": {"ad_id": "5"},
            "bottom_tips_ad": {"ad_id": "6"},
            "bottom_reward_banner": {"ad_id": "7"},
            "footer_toast_ad_config": {"ad_id": "8"},
            "bottom_ad_tip": {"ad_id": "9"},
            "bottom_promo_overlay": {"ad_id": "10"},
            "reader_bottom_overlay_ad": {"ad_id": "11"},
            "bottom_banners": {"ad_id": "13"},
            "footer_advertisements": {"ad_id": "14"},
            "reader_promos": {"ad_id": "15"},
            "bottom_recommendations": [{"book_id": "r2", "title": "推荐"}],
            "bottom_banners_show": True,
            "bottom_ad_capsule": {"ad_id": "16"},
            "reader_bottom_ad_orb": {"ad_id": "17"},
            "reader_bottom_ad_button": {"ad_id": "18"},
            "bottom_reward_bubble": {"ad_id": "19"},
            "float_ball_ad": {"ad_id": "20"},
            "reader_orb_ad": {"ad_id": "21"},
            "reader_bottom_float_button_ad": {"ad_id": "22"},
            "bottom_button_ad": {"ad_id": "23"},
            "reader_bottom_reward_orb": {"ad_id": "24"},
            "bottom_reward_capsule": {"ad_id": "25"},
            "readerPromoBall": {"ad_id": "26"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_ai_drama_card": {"title": "AI互动剧卡片"},
            "bottom_recommend": [{"book_id": "r", "title": "推荐"}],
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "layout": "vertical",
                "ad_footer_show": False,
                "bottom_banners_show": False,
                "reader_bottom_mask": {"title": "普通遮罩"},
                "reader_bottom_float_button": {"title": "普通悬浮按钮"},
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )

        generic_config_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        generic_config_body = {
            "book_id": "b",
            "bottom_bar_banner_config": {"ad_id": "1"},
            "nav_bar_banner": {"ad_id": "2"},
            "read_bottom_ad": {"ad_id": "3"},
            "ad_footer": {"ad_id": "4"},
            "ad_footer_show": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        reader_config_path_body = {
            "bottom_banner": {"ad_id": "5"},
            "bottom_banner_switch": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        bare_bottom_banner_body = {
            "book_id": "b",
            "bottom_bar_banner": {"ad_id": "12"},
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        extra_results = run_script(
            "DragonReadPure.js",
            [
                self._response(generic_config_url, generic_config_body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/reader/config",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
                self._response(generic_config_url, bare_bottom_banner_body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/bookapi/book_config",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/reader/read_setting",
                    reader_config_path_body,
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
            ],
        )
        self.assertEqual(
            _json_body(_done(extra_results[0])),
            {
                "book_id": "b",
                "ad_footer_show": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(
            _json_body(_done(extra_results[1])),
            {
                "bottom_banner_switch": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        self.assertEqual(
            _json_body(_done(extra_results[2])),
            {
                "book_id": "b",
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )
        for result in extra_results[3:]:
            self.assertEqual(
                _json_body(_done(result)),
                {
                    "bottom_banner_switch": False,
                    "reader_bottom_widget": {"title": "普通底部组件"},
                },
            )

    def test_reader_plural_only_config_payload_is_cleaned_without_chapter_marker(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "layout": "vertical",
            "bottom_banners": {"ad_id": "1"},
            "footer_advertisements": {"ad_id": "2"},
            "reader_promos": {"ad_id": "3"},
            "bottom_recommendations": [{"book_id": "r", "title": "推荐"}],
            "reader_banners_title": "横幅标题",
            "bottom_banners_show": True,
            "reader_bottom_widget": {"title": "普通底部组件"},
        }
        results = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument={"clean_api": 1, "popup_clean": 0})],
        )
        self.assertEqual(
            _json_body(_done(results[0])),
            {
                "layout": "vertical",
                "bottom_banners_show": False,
                "reader_bottom_widget": {"title": "普通底部组件"},
            },
        )

    def test_reading_promo_adv_sponsor_and_nested_bottom_paths_return_empty_list(self):
        urls = [
            "https://reading.snssdk.com/reading/reader/bottom_adv",
            "https://api5-normal-lf.fqnovel.com/reading/reader/footer_adv",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom_adv?x=1",
            "https://reading.snssdk.com/reading/reader/ad/bottom",
            "https://reading.snssdk.com/reading/reader/banners/bottom",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_end_banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/pageEndBanner?x=1",
            "https://reading.snssdk.com/reading/reader/endPageBanner",
            "https://reading.snssdk.com/reading/reader/bottomBarBanner",
            "https://reading.snssdk.com/reading/reader/bottom/bar/banner",
            "https://reading.snssdk.com/reading/reader/chapter/end/ad",
            "https://reading.snssdk.com/reading/commerceapi/adv",
            "https://api5-normal-lf.fqnovel.com/reading/commerceapi/bottom/sponsored",
            "https://reading.snssdk.com/reading/reader/bottom/promoted",
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        body = {
            "code": 0,
            "data": {
                "adv_list": [{"ad_id": "1", "title": "推广"}],
                "sponsored_card": {"ad_id": "2"},
                "bottom_banner": {"ad_id": "3"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_results = run_script(
            "DragonReadPure.js", [self._response(url, body) for url in urls]
        )
        for result in response_results:
            payload = json.loads(_done(result)["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("bottom_banner", payload["data"])

        for url in (
            "https://reading.snssdk.com/reading/reader/advance",
            "https://reading.snssdk.com/reading/reader/advice",
            "https://reading.snssdk.com/reading/reader/banner",
            "https://reading.snssdk.com/reading/reader/bottom/paragraph",
            "https://reading.snssdk.com/reading/reader/chapter/end/paragraph",
            "https://reading.snssdk.com/reading/bookapi/get",
        ):
            request = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(request), {}, url)
            response = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"empty_ad_sdk": 1, "clean_api": 0})],
            )[0]
            self.assertEqual(_done(response), {}, url)

    def test_reader_adv_sponsor_promoted_and_ai_drama_entry_variants_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom_adv": {"ad_id": "1"},
            "reader_bottom_adv": {"ad_id": "2"},
            "page_bottom_adv_show": True,
            "bottom_adv_id": "adv1",
            "reader_adv_card": {"ad_id": "3"},
            "bottom_sponsored": {"ad_id": "4"},
            "reader_sponsor_card": {"ad_id": "5"},
            "bottom_promote_card": {"ad_id": "6"},
            "page_promoted_banner": {"ad_id": "7"},
            "bottom_sponsor_show": True,
            "reader_promoted_card_switch": True,
            "reader_bottom_adv_url": "https://example.com/adv",
            "bottom_ad_badge": {"ad_id": "8"},
            "bottom_ad_sticker": {"ad_id": "9"},
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_ai_drama_card": {"title": "AI互动剧卡片"},
            "pip_ai_drama": {"title": "画中画互动剧"},
            "interstitial_ai_drama": {"title": "插屏互动剧"},
            "splash_ai_drama": {"title": "开屏互动剧"},
            "window_ai_drama": {"title": "悬浮窗互动剧"},
            "task_ai_drama": {"title": "任务互动剧"},
            "reward_ai_drama": {"title": "奖励互动剧"},
            "bubble_ai_drama": {"title": "气泡互动剧"},
            "card_ai_drama": {"title": "卡片互动剧"},
            "dialog_ai_drama": {"title": "弹窗互动剧"},
            "full_screen_ai_drama": {"title": "全屏互动剧"},
            "top_right_ai_drama": {"title": "角标互动剧"},
            "ai_drama_suspend": {"title": "挂起互动剧"},
            "ai_drama_pendant": {"title": "挂件互动剧"},
            "ai_drama_sticker": {"title": "贴纸互动剧"},
            "ai_drama_task": {"title": "任务入口互动剧"},
            "ai_drama_mission": {"title": "任务互动剧"},
            "ai_drama_exit": {"title": "退出互动剧"},
            "pip_ai_drama_show": True,
            "interstitial_ai_drama_enabled": True,
            "ai_tool_pip": {"title": "普通AI画中画"},
            "ai_tool_card": {"title": "普通AI工具卡"},
            "manhua_card": {"title": "普通漫画卡"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "adv_card", "title": "广告卡"},
                {"type": "bottom_adv", "title": "底部广告"},
                {"type": "reader_adv_tip", "title": "广告提示"},
                {"type": "bottom_sponsored", "title": "赞助卡"},
                {"type": "reader_promoted_card", "title": "推广卡"},
                {"type": "reader_bottom_adv", "title": "底部推广"},
                {"type": "advice", "title": "普通建议"},
                {"type": "pip_ai_drama", "title": "画中画互动剧"},
                {"type": "interstitial_ai_drama", "title": "插屏互动剧"},
                {"type": "ai_drama_sticker", "title": "贴纸互动剧"},
                {"type": "ai_drama_task", "title": "任务互动剧"},
                {"type": "ai_tool", "title": "普通AI工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "reader_bottom_adv": {
                "title": "登录后查看推广",
                "login_url": "https://example.com/login",
            },
            "pip_ai_drama": {"title": "登录后看互动剧", "need_login": True},
        }
        scenarios = [
            self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
            self._response(url, body, argument={"clean_api": 1}),
            self._response(url, login_body, argument={"clean_api": 1}),
            self._response(
                url,
                {"layout": "vertical", "bottom_adv": {"ad_id": "1"}},
                argument={"clean_api": 1, "popup_clean": 0},
            ),
        ]
        results = run_script("DragonReadPure.js", scenarios)
        expected = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "page_bottom_adv_show": False,
            "bottom_sponsor_show": False,
            "reader_promoted_card_switch": False,
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "pip_ai_drama_show": False,
            "interstitial_ai_drama_enabled": False,
            "ai_tool_pip": {"title": "普通AI画中画"},
            "ai_tool_card": {"title": "普通AI工具卡"},
            "manhua_card": {"title": "普通漫画卡"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "advice", "title": "普通建议"},
                {"type": "ai_tool", "title": "普通AI工具"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        self.assertEqual(_json_body(_done(results[0])), expected)
        self.assertEqual(_json_body(_done(results[1])), expected)
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(_json_body(_done(results[3])), {"layout": "vertical"})

    def test_reading_promo_brand_commercial_nested_and_download_paths_return_empty_list(self):
        urls = [
            "https://reading.snssdk.com/reading/reader/brand_ad",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/brand_ad",
            "https://reading.snssdk.com/reading/reader/brand/bottom",
            "https://reading.snssdk.com/reading/commerceapi/brand/ad",
            "https://reading.snssdk.com/reading/commerceapi/ad/brand",
            "https://api5-normal-lf.fqnovel.com/reading/reader/info_flow/ad",
            "https://reading.snssdk.com/reading/reader/native/ad",
            "https://reading.snssdk.com/reading/reader/union/ad",
            "https://reading.snssdk.com/reading/reader/pangle/ad",
            "https://reading.snssdk.com/reading/reader/gromore/ad",
            "https://reading.snssdk.com/reading/reader/bottom/download_bar",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom/download",
            "https://reading.snssdk.com/reading/reader/open_app_card",
            "https://reading.snssdk.com/reading/reader/bottom/open_app",
            "https://reading.snssdk.com/reading/reader/bottom/bar/ad",
            "https://reading.snssdk.com/reading/reader/footer/banner",
            "https://reading.snssdk.com/reading/reader/page/bottom/banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page/footer/banner",
            "https://reading.snssdk.com/reading/reader/chapter/end/banner",
            "https://reading.snssdk.com/reading/reader/chapter/bottom/ad",
            "https://reading.snssdk.com/reading/reader/end/banner",
            "https://reading.snssdk.com/reading/reader/end/ad",
            "https://reading.snssdk.com/reading/reader/ad/end",
            "https://reading.snssdk.com/reading/reader/bottom/commercial",
            "https://reading.snssdk.com/reading/reader/bottom/marketing",
            "https://reading.snssdk.com/reading/reader/commercial/bottom",
            "https://reading.snssdk.com/reading/commerceapi/commercial/ad",
            "https://reading.snssdk.com/reading/commerceapi/brand/bottom",
            "https://reading.snssdk.com/reading/reader/cover/ad",
            "https://reading.snssdk.com/reading/reader/catalog/ad",
            "https://reading.snssdk.com/reading/reader/comment/ad",
            "https://reading.snssdk.com/reading/reader/page/bottom/ad",
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        body = {
            "code": 0,
            "data": {
                "brand_ad": {"ad_id": "1", "title": "品牌广告"},
                "bottom_banner": {"ad_id": "2", "title": "底部广告"},
                "recommend_list": [{"book_id": "9", "book_name": "推荐书"}],
            },
        }
        response_results = run_script(
            "DragonReadPure.js", [self._response(url, body) for url in urls]
        )
        for result in response_results:
            payload = json.loads(_done(result)["body"])
            self.assertEqual(payload["code"], 0)
            self.assertEqual(payload["data"]["banner_list"], [])
            self.assertEqual(payload["data"]["recommend_list"], [])
            self.assertNotIn("brand_ad", payload["data"])
            self.assertNotIn("bottom_banner", payload["data"])

        for url in (
            "https://reading.snssdk.com/reading/reader/brand",
            "https://reading.snssdk.com/reading/reader/bottom/brand",
            "https://reading.snssdk.com/reading/reader/commercial",
            "https://reading.snssdk.com/reading/reader/marketing",
            "https://reading.snssdk.com/reading/reader/end/paragraph",
            "https://reading.snssdk.com/reading/reader/page/bottom/paragraph",
            "https://reading.snssdk.com/reading/reader/cover/paragraph",
            "https://reading.snssdk.com/reading/reader/download",
            "https://reading.snssdk.com/reading/reader/open_app",
            "https://reading.snssdk.com/reading/reader/ad/paragraph",
            "https://reading.snssdk.com/reading/commerceapi/brand",
            "https://reading.snssdk.com/reading/reader/business",
            "https://reading.snssdk.com/reading/reader/bottom/brand_card_placeholder",
        ):
            request = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(request), {}, url)
            response = run_script(
                "DragonReadPure.js",
                [self._response(url, body, argument={"empty_ad_sdk": 1, "clean_api": 0})],
            )[0]
            self.assertEqual(_done(response), {}, url)

        for url, key, value in (
            ("https://reading.snssdk.com/reading/reader/brand_ad", "brand_ad", {"title": "品牌广告"}),
            ("https://reading.snssdk.com/reading/reader/open_app_card", "open_app_card", {"title": "打开 App"}),
        ):
            result = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        url,
                        {"book_name": "正常书籍", key: value},
                        argument={"empty_ad_sdk": 0, "clean_api": 1, "popup_clean": 0},
                    )
                ],
            )[0]
            self.assertEqual(_json_body(_done(result)), {"book_name": "正常书籍"}, url)

    def test_reader_brand_commercial_manju_cross_platform_and_guide_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "ad_pos": "3",
            "ad_click": "click",
            "ad_callback": {"url": "https://example.com/cb"},
            "ad_report": ["report"],
            "brand_ad": {"title": "品牌广告"},
            "brandAd": {"title": "驼峰品牌广告"},
            "brand_banner": {"title": "品牌横幅"},
            "brand_promo": {"title": "品牌推广"},
            "brand_commercial": {"title": "品牌商业推广"},
            "reader_brand_ad": {"title": "阅读器品牌广告"},
            "commercial_card": {"title": "商业卡"},
            "reader_commercial": {"title": "阅读器商业推广"},
            "bottom_commercial": {"title": "底部商业推广"},
            "marketing_banner": {"title": "营销横幅"},
            "marketing_popup": {"title": "营销弹窗"},
            "native_card": {"title": "原生卡"},
            "info_flow_ad": {"title": "信息流广告"},
            "union_ad": {"title": "联盟广告"},
            "union_banner": {"title": "联盟横幅"},
            "pangle_ad": {"title": "穿山甲广告"},
            "gromore_ad": {"title": "巨量广告"},
            "download_bar": {"title": "下载底栏"},
            "download_guide": {"title": "下载引导"},
            "book_download_bar": {"title": "书籍下载底栏"},
            "download_app_bar": {"title": "下载 App 底栏"},
            "app_open_card": {"title": "打开 App 卡片"},
            "open_app_bar": {"title": "打开 App 底栏"},
            "open_url_card": {"title": "打开链接卡片"},
            "deep_link_bar": {"title": "深链底栏"},
            "deeplink_bar": {"title": "深链底栏二"},
            "scheme_bar": {"title": "Scheme 底栏"},
            "ai_manju": {"title": "AI 漫剧"},
            "manju": {"title": "漫剧"},
            "manju_card": {"title": "漫剧卡片"},
            "ai_manju_popup": {"title": "漫剧弹窗"},
            "manju_ai": {"title": "漫剧 AI"},
            "manju_drama": {"title": "漫剧短剧"},
            "interactive_manju": {"title": "互动漫剧"},
            "douyin_short_play": {"title": "抖音短剧"},
            "hongguo_drama": {"title": "红果短剧"},
            "fanqie_short_drama": {"title": "番茄短剧"},
            "tomato_drama": {"title": "番茄短剧二"},
            "red_fruit_short_play": {"title": "红果短剧二"},
            "xigua_short_video": {"title": "西瓜短剧"},
            "related_drama": {"title": "相关短剧"},
            "external_ai_drama": {"title": "站外 AI 互动剧"},
            "app_short_play": {"title": "App 短剧"},
            "ai_drama_tooltip": {"title": "提示"},
            "ai_drama_red_packet": {"title": "红包"},
            "ai_drama_redpacket": {"title": "红包二"},
            "ai_drama_lottery": {"title": "抽奖"},
            "ai_drama_welfare": {"title": "福利"},
            "ai_drama_corner": {"title": "角标"},
            "ai_drama_side": {"title": "侧边入口"},
        }
        preserved = {
            "brand_name": {"title": "普通品牌名"},
            "commerce_order": {"title": "普通商业订单"},
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "ai_drama_player": {"title": "互动剧播放器"},
            "ai_drama_close": {"title": "关闭互动剧"},
            "ai_tool_pip": {"title": "普通 AI 画中画"},
            "manhua_card": {"title": "普通漫画卡"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "bottom_brand_ad_enable": True,
            "brand_ad_show": True,
            "ai_manju_show": True,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "brand_ad", "title": "品牌广告"},
            {"type": "commercial_card", "title": "商业卡"},
            {"type": "ai_manju", "title": "AI 漫剧"},
            {"type": "manju", "title": "漫剧"},
            {"type": "hongguo_short_play", "title": "红果短剧"},
            {"type": "ai_drama_tooltip", "title": "互动剧提示"},
            {"type": "manhua_card", "title": "普通漫画卡"},
            {"type": "paragraph", "text": "正文二"},
        ]
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(
                    url,
                    {"layout": "vertical", "manju_card": {"title": "仅漫剧字段"}},
                    argument={"clean_api": 1, "drama_clean": 1},
                ),
                self._response(
                    url,
                    {"layout": "vertical", "commercial_card": {"title": "仅商业字段"}},
                    argument={"clean_api": 1, "popup_clean": 0},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        self.assertFalse(payload["bottom_brand_ad_enable"])
        self.assertFalse(payload["brand_ad_show"])
        self.assertFalse(payload["ai_manju_show"])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "manhua_card", "title": "普通漫画卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        self.assertEqual(_json_body(_done(results[1])), {"layout": "vertical"})
        self.assertEqual(_json_body(_done(results[2])), {"layout": "vertical"})

        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_ad": {"title": "登录后查看品牌广告", "login_url": "https://example.com/login"},
            "ai_manju": {"title": "登录后查看漫剧", "need_login": True},
        }
        login_result = run_script(
            "DragonReadPure.js", [self._response(url, login_body, argument={"clean_api": 1})]
        )[0]
        self.assertEqual(_done(login_result), {})

    def test_reading_promo_expanded_brand_commercial_infoflow_and_guide_paths_return_empty_list(self):
        paths = (
            "brand_float",
            "brand_entry",
            "brand_module",
            "brand_banner_info",
            "brand_ad_info",
            "commercial_entry",
            "commerce_ad",
            "commerce_banner",
            "commerce_popup",
            "commerce_entry",
            "commerce_module",
            "commerce_tab",
            "info_flow",
            "info_flow_card",
            "info_flow_nav",
            "download_app_card",
            "download_app_banner",
            "open_app_entry",
            "open_app_popup",
            "open_app_float",
            "open_url_popup",
            "deep_link_popup",
            "deeplink_popup",
            "scheme_popup",
            "jump_app_popup",
            "jump_app_card",
            "launch_app_popup",
            "reader_guide",
            "reader_download",
            "bottom_guide",
            "promotion_popup",
            "promo_popup",
            "page/commercial_card",
            "page/bottom/download_app_card",
            "chapter/end/brand_card",
            "chapter_end/brand_card",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/brand_card_placeholder",
            "https://reading.snssdk.com/reading/reader/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/brand/name",
            "https://reading.snssdk.com/reading/reader/commerce/order",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

    def test_reader_brand_infoflow_commerce_tracking_and_drama_nav_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "brand_card": {"title": "品牌卡片"},
            "brand_cards": {"title": "品牌卡片组"},
            "brand_entry": {"title": "品牌入口"},
            "brand_bar": {"title": "品牌底栏"},
            "brand_float": {"title": "品牌浮层"},
            "brand_module": {"title": "品牌模块"},
            "brand_content": {"title": "品牌内容"},
            "brand_guide": {"title": "品牌引导"},
            "brand_tooltip": {"title": "品牌提示"},
            "brand_activity": {"title": "品牌活动"},
            "brand_welfare": {"title": "品牌福利"},
            "brand_lottery": {"title": "品牌抽奖"},
            "brand_btn": {"title": "品牌按钮"},
            "brand_button": {"title": "品牌按钮二"},
            "brand_link": "https://example.com/brand",
            "brand_url": "https://example.com/brand-url",
            "reader_brand_card": {"title": "阅读器品牌卡"},
            "bottom_brand_card": {"title": "底部品牌卡"},
            "brand_popup_card": {"title": "品牌弹窗卡"},
            "brand_float_ball": {"title": "品牌浮球"},
            "brand_popup": {"title": "品牌弹窗"},
            "brand_dialog": {"title": "品牌对话框"},
            "commerce_popup": {"title": "电商弹窗"},
            "native_popup": {"title": "原生弹窗"},
            "native_dialog": {"title": "原生对话框"},
            "union_popup": {"title": "联盟弹窗"},
            "pangle_popup": {"title": "穿山甲弹窗"},
            "gromore_popup": {"title": "巨量弹窗"},
            "info_flow_popup": {"title": "信息流弹窗"},
            "deep_link_popup": {"title": "深链弹窗"},
            "scheme_popup": {"title": "Scheme 弹窗"},
            "jump_app_popup": {"title": "跳转 App 弹窗"},
            "commercial_guide": {"title": "商业引导"},
            "commercial_content": {"title": "商业内容"},
            "commercial_btn": {"title": "商业按钮"},
            "marketing_guide": {"title": "营销引导"},
            "marketing_btn": {"title": "营销按钮"},
            "info_flow": {"title": "信息流"},
            "info_flow_card": {"title": "信息流卡片"},
            "info_flow_popup": {"title": "信息流弹窗二"},
            "info_flow_entry": {"title": "信息流入口"},
            "info_flow_module": {"title": "信息流模块"},
            "info_flow_tab": {"title": "信息流标签"},
            "info_flow_nav": {"title": "信息流导航"},
            "commerce_ad": {"title": "电商广告"},
            "commerce_banner": {"title": "电商横幅"},
            "commerce_entry": {"title": "电商入口"},
            "commerce_module": {"title": "电商模块"},
            "commerce_tab": {"title": "电商标签"},
            "ad_expose": "1",
            "ad_log": "2",
            "adlog": "3",
            "ad_tracking": "4",
            "ad_request_id": "req-1",
            "ad_pos_id": "pos-1",
            "ad_pos_info": {"pos": "1"},
            "ad_material_id": "mat-1",
            "ad_source_id": "src-1",
            "ad_plan_id": "plan-1",
            "ad_show_time": "10",
            "ad_click_id": "click-1",
            "ad_clickid": "click-2",
            "ad_trackid": "track-1",
            "ad_expose_id": "expose-1",
            "ad_show_count": "3",
            "ad_play_count": "4",
            "ad_interval": "30",
            "ad_cooldown": "60",
            "ad_frequency": "5",
            "ad_frequency_control": "6",
            "ad_load_timeout": "3000",
            "ad_wait_time": "1000",
            "ad_retry": "2",
            "ad_max_count": "9",
            "ad_plan": {"title": "广告计划"},
            "download_app_card": {"title": "下载 App 卡片"},
            "download_app_banner": {"title": "下载 App 横幅"},
            "open_app_entry": {"title": "打开 App 入口"},
            "open_app_btn": {"title": "打开 App 按钮"},
            "open_app_float": {"title": "打开 App 浮层"},
            "download_float": {"title": "下载浮层"},
            "open_url_popup": {"title": "打开链接弹窗"},
            "deep_link_popup": {"title": "深链弹窗二"},
            "scheme_popup": {"title": "Scheme 弹窗二"},
            "jump_app_popup": {"title": "跳转 App 弹窗二"},
            "jump_app_card": {"title": "跳转 App 卡片"},
            "launch_app_card": {"title": "启动 App 卡片"},
            "launch_app_popup": {"title": "启动 App 弹窗"},
            "jump_app_bar": {"title": "跳转 App 底栏"},
            "jumpAppBar": {"title": "跳转 App 底栏二"},
            "manju_nav": {"title": "漫剧导航"},
            "manju_center": {"title": "漫剧中心"},
            "manju_mask": {"title": "漫剧蒙层"},
            "manju_interstitial": {"title": "漫剧插屏"},
            "manju_splash": {"title": "漫剧开屏"},
            "manju_launch": {"title": "漫剧启动器"},
            "manju_open_screen": {"title": "漫剧开屏二"},
            "manju_retain": {"title": "漫剧留存"},
            "aigc_manju_nav": {"title": "AIGC 漫剧导航"},
            "interactive_manju_center": {"title": "互动漫剧中心"},
            "ai_drama_nav": {"title": "AI 剧导航"},
            "ai_drama_center": {"title": "AI 剧中心"},
            "ai_drama_mask": {"title": "AI 剧蒙层"},
            "ai_drama_retain": {"title": "AI 剧留存"},
            "ai_manju_interactive_card": {"title": "AI 漫剧互动卡"},
            "drama_tooltip": {"title": "短剧提示"},
            "drama_red_packet": {"title": "短剧红包"},
            "drama_lottery": {"title": "短剧抽奖"},
            "drama_welfare": {"title": "短剧福利"},
            "drama_corner": {"title": "短剧角标"},
            "drama_side": {"title": "短剧侧边入口"},
            "drama_tab": {"title": "短剧标签"},
            "drama_nav": {"title": "短剧导航"},
            "drama_guide": {"title": "短剧引导"},
            "drama_float": {"title": "短剧浮层"},
            "drama_icon": {"title": "短剧图标"},
            "drama_button": {"title": "短剧按钮"},
            "drama_bubble": {"title": "短剧气泡"},
            "drama_badge": {"title": "短剧角标二"},
            "drama_entry": {"title": "短剧入口"},
            "drama_entry_icon": {"title": "短剧入口图标"},
            "drama_popup_card": {"title": "短剧弹窗卡"},
            "drama_promo_card": {"title": "短剧推广卡"},
        }
        preserved = {
            "brand_name": {"title": "普通品牌名"},
            "brand_id": "brand-normal",
            "brand_info": {"title": "品牌介绍"},
            "brand_data": {"title": "品牌资料"},
            "commerce_order": {"order_id": "o1", "title": "普通订单"},
            "commerce_card": {"title": "普通商品卡"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通底部组件"},
            "bottom_welfare_button": {"title": "普通福利按钮"},
            "book_promo": {"book_id": "keep"},
            "book_promo_id": "keep",
            "manhua_card": {"title": "普通漫画卡"},
            "ai_tool_card": {"title": "普通 AI 工具卡"},
            "ai_tool_fab": {"title": "普通 AI 悬浮按钮"},
            "ai_tool_pip": {"title": "普通 AI 画中画"},
            "bottom_advance_card": {"title": "普通进阶卡"},
            "reader_advice": {"title": "普通提示"},
            "advice": "普通建议",
            "ai_drama_player": {"title": "互动剧播放器"},
            "ai_drama_close": {"title": "关闭互动剧"},
            "drama_id": "d1",
            "drama_name": "普通短剧名",
            "drama_type": "normal",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "chapter_content": "正常正文",
            "book_name": "书名",
            "ad_count": "8",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_card_show": True,
            "info_flow_enable": True,
            "manju_nav_show": True,
            "commerce_popup_enable": True,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "brand_card", "title": "品牌卡片"},
            {"type": "info_flow", "title": "信息流"},
            {"type": "commerce_popup", "title": "电商弹窗"},
            {"type": "open_app_entry", "title": "打开 App 入口"},
            {"type": "drama_tooltip", "title": "短剧提示"},
            {"type": "drama_nav", "title": "短剧导航"},
            {"type": "drama_icon", "title": "短剧图标"},
            {"type": "ai_drama_nav", "title": "AI 剧导航"},
            {"type": "manju_nav", "title": "漫剧导航"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "brand_card": {
                "title": "登录后查看品牌卡",
                "login_url": "https://example.com/login",
            },
            "drama_nav": {"title": "登录后观看短剧", "need_login": True},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(url, body, argument={"clean_api": 1, "popup_clean": 0}),
                self._response(url, login_body, argument={"clean_api": 1}),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        self.assertFalse(payload["brand_card_show"])
        self.assertFalse(payload["info_flow_enable"])
        self.assertFalse(payload["manju_nav_show"])
        self.assertFalse(payload["commerce_popup_enable"])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in removed:
            if key.endswith(("_popup", "_dialog")):
                continue
            self.assertNotIn(key, second)
        for key in ("native_popup", "native_dialog", "union_popup", "pangle_popup", "gromore_popup"):
            self.assertIn(key, second)
        self.assertEqual(_done(results[2]), {})


    def test_reading_promo_v136_guide_download_app_infoflow_and_brand_paths_return_empty_list(self):
        paths = (
            "brand_splash",
            "brand_interstitial",
            "brand_task",
            "brand_icon",
            "brand_sticker",
            "brand_capsule",
            "brand_bubble",
            "brand_toast",
            "brand_notice",
            "brand_badge",
            "brand_tag",
            "brand_label",
            "brand_tab",
            "brand_nav",
            "brand_center",
            "brand_mask",
            "brand_red_packet",
            "commerce_red_packet",
            "commerce_welfare",
            "commerce_nav",
            "commerce_guide",
            "commerce_float",
            "commerce_mask",
            "commerce_activity",
            "commerce_recommend",
            "ecommerce/ad",
            "ecommerce_popup",
            "ecommerce_banner",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
            "infoflow",
            "information_flow",
            "infoflow_card",
            "guide_bar",
            "guide_entry",
            "guide_btn",
            "guide_button",
            "guide_float",
            "guide_tab",
            "guide_module",
            "reader_guide_bar",
            "download_entry",
            "download_btn",
            "download_tab",
            "download_mask",
            "app_download_bar",
            "app_download_entry",
            "app_download_btn",
            "book_download_entry",
            "open_url_guide",
            "open_url_entry",
            "open_url_float",
            "open_url_tab",
            "open_app_tab",
            "open_app_mask",
            "open_app_module",
            "open_app_page",
            "jump_app_tab",
            "jump_app_mask",
            "jump_app_guide",
            "deep_link_guide",
            "deep_link_entry",
            "deeplink_guide",
            "scheme_guide",
            "scheme_float",
            "mini_program_card",
            "mini_program_popup",
            "miniprogram_card",
            "app_jump_card",
            "app_redirect_card",
            "app_launch_card",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ]
        request_results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in request_results:
            self._assert_empty_list_response(result)

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/download_url",
            "https://reading.snssdk.com/reading/reader/guide_config",
            "https://reading.snssdk.com/reading/reader/brand_placeholder",
            "https://reading.snssdk.com/reading/reader/brand_tag_placeholder",
            "https://reading.snssdk.com/reading/reader/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/mini_program",
            "https://reading.snssdk.com/reading/reader/app_redirect",
            "https://reading.snssdk.com/reading/reader/commerce_order",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/brand_type",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    "https://reading.snssdk.com/reading/reader/commerce",
                    {"layout": "vertical", "commerce_banner": {"title": "电商横幅"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/brands",
                    {"layout": "vertical", "brand_tab": {"title": "品牌标签"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/promo",
                    {"layout": "vertical", "brand_tab": {"title": "推广标签"}},
                    argument={"clean_api": 1},
                ),
                self._response(
                    "https://reading.snssdk.com/reading/reader/market/banner",
                    {"layout": "vertical", "brand_tab": {"title": "营销标签"}},
                    argument={"clean_api": 1},
                ),
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("commerce_banner", payload)
            self.assertNotIn("brand_tab", payload)

    def test_reader_v136_guide_download_brand_commerce_infoflow_tracking_and_short_drama_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "brand_splash": {"title": "品牌开屏"},
            "brand_interstitial": {"title": "品牌插屏"},
            "brand_red_packet": {"title": "品牌红包"},
            "brand_task": {"title": "品牌任务"},
            "brand_mission": {"title": "品牌任务二"},
            "brand_sign": {"title": "品牌签到"},
            "brand_corner": {"title": "品牌角标"},
            "brand_side": {"title": "品牌侧边"},
            "brand_icon": {"title": "品牌图标"},
            "brand_tag": {"title": "品牌标签"},
            "brand_label": {"title": "品牌文案"},
            "brand_badge": {"title": "品牌徽章"},
            "brand_sticker": {"title": "品牌贴纸"},
            "brand_capsule": {"title": "品牌胶囊"},
            "brand_bubble": {"title": "品牌气泡"},
            "brand_toast": {"title": "品牌轻提示"},
            "brand_notice": {"title": "品牌通知"},
            "commerce_welfare": {"title": "电商福利"},
            "commerce_lottery": {"title": "电商抽奖"},
            "commerce_recommend": {"title": "电商推荐"},
            "commerce_nav": {"title": "电商导航"},
            "commerce_guide": {"title": "电商引导"},
            "commerce_float": {"title": "电商浮层"},
            "commerce_mask": {"title": "电商蒙层"},
            "commerce_splash": {"title": "电商开屏"},
            "commerce_activity": {"title": "电商活动"},
            "commerce_red_packet": {"title": "电商红包"},
            "native_entry": {"title": "原生入口"},
            "native_module": {"title": "原生模块"},
            "union_card": {"title": "联盟卡片"},
            "union_entry": {"title": "联盟入口"},
            "pangle_card": {"title": "穿山甲卡片"},
            "pangle_banner": {"title": "穿山甲横幅"},
            "gromore_card": {"title": "巨量卡片"},
            "gromore_entry": {"title": "巨量入口"},
            "infoflow": {"title": "信息流"},
            "information_flow": {"title": "信息流二"},
            "flow_card": {"title": "信息流卡"},
            "stream_card": {"title": "信息流卡二"},
            "business_card": {"title": "商业卡"},
            "ecommerce_popup": {"title": "电商弹窗"},
            "ecommerce_banner": {"title": "电商横幅"},
            "shop_popup": {"title": "商城弹窗"},
            "mall_popup": {"title": "商场弹窗"},
            "goods_popup": {"title": "商品弹窗"},
            "product_popup": {"title": "商品弹窗二"},
            "native_popup": {"title": "原生弹窗"},
            "native_dialog": {"title": "原生对话框"},
            "union_popup": {"title": "联盟弹窗"},
            "pangle_popup": {"title": "穿山甲弹窗"},
            "gromore_popup": {"title": "巨量弹窗"},
            "guide_bar": {"title": "引导条"},
            "bottom_guide": {"title": "底部引导"},
            "reader_guide_bar": {"title": "阅读器引导条"},
            "guide_entry": {"title": "引导入口"},
            "guide_btn": {"title": "引导按钮"},
            "guide_float": {"title": "引导浮层"},
            "guide_tab": {"title": "引导标签"},
            "guide_nav": {"title": "引导导航"},
            "guide_module": {"title": "引导模块"},
            "download_entry": {"title": "下载入口"},
            "download_button": {"title": "下载按钮"},
            "download_btn": {"title": "下载按钮二"},
            "download_tab": {"title": "下载标签"},
            "download_mask": {"title": "下载蒙层"},
            "app_download_bar": {"title": "应用下载条"},
            "app_download_entry": {"title": "应用下载入口"},
            "app_download_btn": {"title": "应用下载按钮"},
            "book_download_entry": {"title": "书籍下载入口"},
            "open_url_guide": {"title": "外链引导"},
            "open_url_entry": {"title": "外链入口"},
            "open_url_float": {"title": "外链浮层"},
            "open_url_module": {"title": "外链模块"},
            "open_app_tab": {"title": "打开 App 标签"},
            "open_app_mask": {"title": "打开 App 蒙层"},
            "open_app_module": {"title": "打开 App 模块"},
            "open_app_page": {"title": "打开 App 页"},
            "jump_app_tab": {"title": "跳转 App 标签"},
            "jump_app_mask": {"title": "跳转 App 蒙层"},
            "app_jump_card": {"title": "应用跳转卡片"},
            "app_jump_popup": {"title": "应用跳转弹窗"},
            "app_redirect_card": {"title": "应用重定向卡片"},
            "app_launch_card": {"title": "应用启动卡片"},
            "deep_link_guide": {"title": "深链引导"},
            "deep_link_entry": {"title": "深链入口"},
            "deeplink_guide": {"title": "深链引导二"},
            "scheme_guide": {"title": "Scheme 引导"},
            "scheme_entry": {"title": "Scheme 入口"},
            "scheme_card": {"title": "Scheme 卡片"},
            "mini_program_card": {"title": "小程序卡片"},
            "mini_program_popup": {"title": "小程序弹窗"},
            "miniprogram_card": {"title": "小程序卡片二"},
            "app_open_guide": {"title": "打开应用引导"},
            "app_open_tab": {"title": "打开应用标签"},
            "ad_click_time": "100",
            "ad_close_time": "120",
            "ad_show_timestamp": "1700000000",
            "ad_expose_time": "110",
            "ad_expose_count": "2",
            "ad_click_count": "3",
            "ad_show_interval": "30",
            "ad_load_failed": True,
            "ad_fail_count": "1",
            "ad_ecpm": "12.5",
            "ad_cpm": "15",
            "ad_bid_price": "2.5",
            "ad_bidfloor": "2",
            "ad_bid_floor": "2.1",
            "ad_request_time": "50",
            "ad_response_time": "80",
            "drama_pendant": {"title": "短剧挂件"},
            "drama_sticker": {"title": "短剧贴纸"},
            "drama_orb": {"title": "短剧浮球"},
            "drama_drawer": {"title": "短剧抽屉"},
            "drama_sheet": {"title": "短剧面板"},
            "drama_task": {"title": "短剧任务"},
            "drama_mission": {"title": "短剧任务二"},
            "drama_invite": {"title": "短剧邀请"},
            "drama_redpacket": {"title": "短剧红包"},
            "short_drama_tab": {"title": "短剧标签"},
            "short_drama_nav": {"title": "短剧导航"},
            "short_drama_mask": {"title": "短剧蒙层"},
            "short_drama_entry": {"title": "短剧入口"},
            "short_play_tab": {"title": "短剧播放标签"},
            "short_play_nav": {"title": "短剧播放导航"},
            "short_play_entry": {"title": "短剧播放入口"},
            "mini_drama_tab": {"title": "微短剧标签"},
            "video_drama_card": {"title": "视频短剧卡片"},
            "manju_pendant": {"title": "漫剧挂件"},
            "manju_sticker": {"title": "漫剧贴纸"},
            "manju_invite": {"title": "漫剧邀请"},
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_id": "brand-1",
            "brand_info": {"name": "作者品牌"},
            "brand_data": {"id": "brand-2"},
            "brand_logo": "https://example.com/logo.png",
            "commerce_order": {"id": "order-1"},
            "commerce_card": {"id": "card-1"},
            "commerce_order_card": {"id": "card-2"},
            "guide_id": "guide-1",
            "guide_name": "阅读引导",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "short_drama_id": "sd-1",
            "short_drama_name": "普通短剧",
            "short_drama_type": "normal",
            "short_play_id": "sp-1",
            "mini_program_id": "mp-1",
            "chapter_content": "正常正文",
            "book_name": "书名",
            "book_promo": {"book_id": "book-1"},
            "book_promo_id": "bp-1",
            "manhua_card": {"id": "mh-1"},
            "ai_tool_card": {"id": "tool-1"},
            "ai_tool_fab": {"id": "fab-1"},
            "ai_tool_pip": {"id": "pip-1"},
            "ai_drama_player": {"id": "player-1"},
            "ai_drama_close": {"id": "close-1"},
            "drama_id": "drama-1",
            "drama_name": "普通短剧",
            "drama_type": "normal",
            "ad_count": "8",
            "pageAdShowCount": "9",
            "pageAdExposureCount": "10",
            "downloadCardCount": "11",
            "openScreenTime": "12",
            "short_video_banner_count": 2,
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "guide_bar_show": True,
            "bottom_guide_enable": True,
            "brand_tab_enable": True,
            "brand_splash_show": True,
            "commerce_welfare_switch": True,
            "commerce_nav_show": True,
            "short_drama_tab_show": True,
            "short_play_nav_enable": True,
            "infoflow_enable": True,
            "information_flow_show": True,
            "app_download_bar_show": True,
            "mini_program_card_enable": True,
            "ecommerce_popup_show": True,
            "guideConfig": {"step": 2},
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "guide_bar", "title": "引导条"},
            {"type": "bottom_guide", "title": "底部引导"},
            {"type": "download_entry", "title": "下载入口"},
            {"type": "app_download_bar", "title": "应用下载条"},
            {"type": "open_app_tab", "title": "打开 App 标签"},
            {"type": "mini_program_card", "title": "小程序卡片"},
            {"type": "ecommerce_popup", "title": "电商弹窗"},
            {"type": "brand_tab", "title": "品牌标签"},
            {"type": "native_entry", "title": "原生入口"},
            {"type": "union_card", "title": "联盟卡片"},
            {"type": "short_drama_tab", "title": "短剧标签"},
            {"type": "short_play_entry", "title": "短剧播放入口"},
            {"type": "drama_pendant", "title": "短剧挂件"},
            {"type": "guide_config", "title": "普通引导配置"},
            {"type": "download", "title": "普通下载元素"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        login_body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "guide_bar": {"title": "登录后查看引导", "need_login": True},
            "brand_tab": {"title": "登录后查看品牌", "login_url": "https://example.com/login"},
            "short_drama_tab": {"title": "登录后观看短剧", "need_login": True},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                ),
                self._response(url, login_body, argument={"clean_api": 1}),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        for key in (
            "guide_bar_show",
            "bottom_guide_enable",
            "brand_tab_enable",
            "brand_splash_show",
            "commerce_welfare_switch",
            "commerce_nav_show",
            "short_drama_tab_show",
            "short_play_nav_enable",
            "infoflow_enable",
            "information_flow_show",
            "app_download_bar_show",
            "mini_program_card_enable",
            "ecommerce_popup_show",
        ):
            self.assertFalse(payload[key])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "guide_config", "title": "普通引导配置"},
                {"type": "download", "title": "普通下载元素"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in (
            "native_popup",
            "native_dialog",
            "union_popup",
            "pangle_popup",
            "gromore_popup",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
            "guideConfig",
            "short_drama_tab",
            "drama_pendant",
        ):
            self.assertIn(key, second)
        self.assertEqual(_done(results[2]), {})


    def test_reading_promo_v137_shop_mall_goods_product_and_sdk_paths_return_empty_list(self):
        paths = (
            "shop_banner",
            "mall_ad",
            "goods_welfare",
            "product_red_packet",
            "shop_sticker",
            "mall_splash",
            "goods_task",
            "product_guide",
            "shop_nav",
            "mall_masks",
            "goods_activity",
            "product_dialog",
            "shop_entries",
            "mall_modules",
            "goods_tabs",
            "product_links",
            "shop_btn",
            "mall_urls",
            "goods_tags",
            "product_labels",
            "shop_icons",
            "mall_badges",
            "goods_toasts",
            "product_notices",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ] + [
            "https://reading.snssdk.com/reading/reader/page/shop_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/mall_welfare?x=1",
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/mall_card",
            "https://reading.snssdk.com/reading/reader/goods_card",
            "https://reading.snssdk.com/reading/reader/shop_order",
            "https://reading.snssdk.com/reading/reader/product_detail",
            "https://reading.snssdk.com/reading/reader/shop_cart",
            "https://reading.snssdk.com/reading/reader/mall_detail",
            "https://reading.snssdk.com/reading/reader/goods_order",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_name": "书名",
                        "content": "正常正文",
                        "brand_name": "作者品牌",
                        "shop_card": {"id": "shop-card"},
                        "product_card": {"id": "product-card"},
                        "shop_banner": {"title": "商城横幅广告"},
                    },
                    argument={"clean_api": 1, "empty_ad_sdk": 0},
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/shop_welfare",
                    "https://reading.snssdk.com/reading/reader/page/shop_welfare",
                    "https://reading.snssdk.com/reading/reader/bottom/mall_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("shop_banner", payload)
            self.assertEqual(payload["book_name"], "书名")
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["brand_name"], "作者品牌")
            self.assertEqual(payload["shop_card"], {"id": "shop-card"})
            self.assertEqual(payload["product_card"], {"id": "product-card"})

    def test_reader_v137_shop_mall_goods_product_sdk_business_and_tracking_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            key: {"title": "电商推广"}
            for key in (
                "ecommerce_welfare",
                "ecommerce_lottery",
                "ecommerce_activity",
                "ecommerce_recommend",
                "ecommerce_nav",
                "ecommerce_mask",
                "ecommerce_red_packet",
                "ecommerce_task",
                "ecommerce_sign",
                "ecommerce_sticker",
                "ecommerce_capsule",
                "ecommerce_bubble",
                "ecommerce_toast",
                "ecommerce_notice",
                "ecommerce_badge",
                "ecommerce_icon",
                "ecommerce_tag",
                "ecommerce_label",
                "ecommerce_corner",
                "ecommerce_side",
                "ecommerce_button",
                "ecommerce_link",
                "ecommerce_url",
                "ecommerce_popup",
            )
        }
        for prefix in ("shop", "mall", "goods", "product"):
            for suffix in (
                "banner",
                "ad",
                "welfare",
                "task",
                "red_packet",
                "sticker",
                "capsule",
                "bubble",
                "toast",
                "notice",
                "badge",
                "icon",
                "tag",
                "label",
                "guide",
                "float",
                "nav",
                "mask",
                "splash",
                "activity",
                "popup",
            ):
                removed[f"{prefix}_{suffix}"] = {"title": "商城推广"}
        for prefix in ("native", "union", "pangle", "gromore"):
            for suffix in (
                "splash",
                "interstitial",
                "task",
                "mission",
                "sign",
                "checkin",
                "welfare",
                "activity",
                "red_packet",
                "corner",
                "side",
                "bubble",
                "toast",
                "notice",
                "badge",
                "icon",
                "tag",
                "label",
                "button",
                "link",
                "url",
                "sticker",
                "capsule",
                "popup",
            ):
                removed[f"{prefix}_{suffix}"] = {"title": "联盟广告"}
        tracking = (
            "ad_show_duration",
            "ad_play_duration",
            "ad_play_time",
            "ad_close_timestamp",
            "ad_impression_count",
            "ad_impression_time",
            "ad_impression_timestamp",
            "ad_load_count",
            "ad_load_time",
            "ad_load_duration",
            "ad_load_timestamp",
            "ad_request_count",
            "ad_render_time",
            "ad_render_duration",
            "ad_fetch_time",
            "ad_fill_time",
            "ad_timeout",
            "ad_timeout_count",
            "ad_retry_count",
            "ad_retry_time",
            "ad_show_gap",
            "ad_show_position",
            "ad_show_index",
            "ad_click_ratio",
            "ad_show_ratio",
            "ad_refresh_count",
            "ad_refresh_interval",
        )
        for key in tracking:
            removed[key] = "12"
        for key in (
            "infoflow_task",
            "information_flow_activity",
            "business_welfare",
            "business_task",
            "flow_task",
            "flow_activity",
            "stream_welfare",
            "stream_sticker",
            "business_nav",
            "flow_nav",
            "stream_nav",
            "business_splash",
            "flow_capsule",
            "stream_badge",
        ):
            removed[key] = {"title": "信息流推广"}
        preserved = {
            "brand_name": "作者品牌",
            "brand_id": "brand-1",
            "brand_info": {"name": "作者品牌"},
            "brand_data": {"id": "brand-2"},
            "brand_logo": "https://example.com/logo.png",
            "shop_card": {"id": "shop-card"},
            "product_card": {"id": "product-card"},
            "commerce_order": {"id": "order-1"},
            "commerce_card": {"id": "card-1"},
            "commerce_order_card": {"id": "card-2"},
            "guide_id": "guide-1",
            "guide_name": "阅读引导",
            "download_url": "https://example.com/book.epub",
            "app_open_time": "12:00",
            "short_drama_id": "sd-1",
            "short_drama_name": "普通短剧",
            "short_drama_type": "normal",
            "short_play_id": "sp-1",
            "mini_program_id": "mp-1",
            "drama_id": "drama-1",
            "drama_name": "普通短剧",
            "drama_type": "normal",
            "book_promo": {"book_id": "book-1"},
            "book_promo_id": "bp-1",
            "manhua_card": {"id": "mh-1"},
            "ai_tool_card": {"id": "tool-1"},
            "ai_tool_fab": {"id": "fab-1"},
            "ai_tool_pip": {"id": "pip-1"},
            "ai_drama_player": {"id": "player-1"},
            "ai_drama_close": {"id": "close-1"},
            "ad_count": "8",
            "pageAdShowCount": "9",
            "pageAdExposureCount": "10",
            "downloadCardCount": "11",
            "openScreenTime": "12",
            "chapter_content": "正常正文",
            "book_name": "书名",
        }
        switches = {
            "shop_welfare_show": True,
            "native_splash_enable": True,
            "ecommerce_activity_switch": True,
            "business_nav_show": True,
            "pangle_task_show": True,
            "flow_welfare_enable": True,
            "goods_sticker_show": True,
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            **switches,
            **removed,
            **preserved,
        }
        body["elements"] = [
            {"type": "paragraph", "text": "正文一"},
            {"type": "shop_banner", "title": "商城横幅"},
            {"type": "ecommerce_welfare", "title": "电商福利"},
            {"type": "native_welfare", "title": "联盟福利"},
            {"type": "pangle_splash", "title": "穿山甲开屏"},
            {"type": "business_nav", "title": "商业导航"},
            {"type": "infoflow_task", "title": "信息流任务"},
            {"type": "goods_red_packet", "title": "商品红包"},
            {"type": "product_card", "title": "普通商品卡"},
            {"type": "shop_card", "title": "普通商城卡"},
            {"type": "brand_name", "title": "普通作者品牌"},
            {"type": "guide_config", "title": "普通引导配置"},
            {"type": "download", "title": "普通下载元素"},
            {"type": "advice", "title": "普通建议"},
            {"type": "paragraph", "text": "正文二"},
        ]
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in removed:
            self.assertNotIn(key, payload)
        for key, value in preserved.items():
            self.assertEqual(payload[key], value)
        for key in switches:
            self.assertFalse(payload[key])
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "product_card", "title": "普通商品卡"},
                {"type": "shop_card", "title": "普通商城卡"},
                {"type": "brand_name", "title": "普通作者品牌"},
                {"type": "guide_config", "title": "普通引导配置"},
                {"type": "download", "title": "普通下载元素"},
                {"type": "advice", "title": "普通建议"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )
        second = _json_body(_done(results[1]))
        for key in (
            "native_popup",
            "union_popup",
            "pangle_popup",
            "gromore_popup",
            "shop_popup",
            "mall_popup",
            "goods_popup",
            "product_popup",
        ):
            self.assertEqual(second[key], removed[key])
        for key in (
            "ecommerce_popup",
            "shop_banner",
            "native_splash",
            "business_nav",
            "ad_show_duration",
            "infoflow_task",
        ):
            self.assertNotIn(key, second)

        camel_keys = (
            "nativeWelfare",
            "flowSticker",
            "streamBadge",
            "businessTask",
            "unionRedPacket",
            "pangleSplash",
            "gromoreSticker",
        )
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "驼峰推广"},
                    },
                    argument={"clean_api": 1},
                )
                for key in camel_keys
            ],
        )
        for key, result in zip(camel_keys, camel_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload)


    def test_reader_v139_task_lottery_red_packet_tooltip_splash_and_widget_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            "tooltip_ad": {"id": "1"},
            "tooltip_banner": {"id": "1"},
            "red_packet_ad": {"id": "1"},
            "red_packet_banner": {"id": "1"},
            "redpacket_banner": {"id": "1"},
            "lottery_ad": {"id": "1"},
            "lottery_banner": {"id": "1"},
            "task_ad": {"id": "1"},
            "task_banner": {"id": "1"},
            "mission_ad": {"id": "1"},
            "mission_banner": {"id": "1"},
            "corner_ad": {"id": "1"},
            "corner_banner": {"id": "1"},
            "side_ad": {"id": "1"},
            "side_banner": {"id": "1"},
            "sticker_ad": {"id": "1"},
            "sticker_banner": {"id": "1"},
            "notice_ad": {"id": "1"},
            "notice_banner": {"id": "1"},
            "badge_ad": {"id": "1"},
            "badge_banner": {"id": "1"},
            "icon_ad": {"id": "1"},
            "icon_banner": {"id": "1"},
            "tag_ad": {"id": "1"},
            "tag_banner": {"id": "1"},
            "label_ad": {"id": "1"},
            "label_banner": {"id": "1"},
            "url_ad": {"id": "1"},
            "link_ad": {"id": "1"},
            "splash_banner": {"id": "1"},
            "launch_ad": {"id": "1"},
            "launch_banner": {"id": "1"},
            "side_ball": {"id": "1"},
            "corner_ball": {"id": "1"},
            "side_badge": {"id": "1"},
            "task_ball": {"id": "1"},
            "red_packet_ball": {"id": "1"},
            "lottery_ball": {"id": "1"},
            "shop_ball": {"id": "1"},
            "task_capsule": {"id": "1"},
            "sign_orb": {"id": "1"},
            "download_ball": {"id": "1"},
            "guide_capsule": {"id": "1"},
            "side_icon": {"id": "1"},
            "corner_sticker": {"id": "1"},
            "task_banner_url": "https://example.com/task",
            "task_banner_id": "1",
            "splash_ad_id": "1",
            "red_packet_ad_url": "https://example.com/red-packet",
            "tooltip_banner_url": "https://example.com/tooltip",
            "mission_banner_image": "https://example.com/mission.png",
            "sticker_banner_link": "https://example.com/sticker",
            "shop_task_banner": {"id": "1"},
        }
        switches = {
            "task_banner_show": True,
            "lottery_banner_show": True,
            "side_ball_show": True,
            "tooltip_banner_enable": True,
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_logo": "https://example.com/logo.png",
            "shop_card": {"id": "shop"},
            "product_card": {"id": "product"},
            "guide_config": {"id": "guide"},
            "download_url": "https://example.com/book",
            "app_open_time": "12:00",
            "task_id": "t1",
            "task_name": "正常任务",
            "task_progress": 3,
            "task_status": "ok",
            "task_url": "https://example.com/task-detail",
            "mission_title": "正常任务",
            "side_button": {"id": "side-button"},
            "side_config": {"id": "side-config"},
            "lottery_info": {"draw": 1},
            "red_packet_amount": "1.2",
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通组件"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "chapter_content": "正文",
            "book_name": "书名",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_banner", "title": "任务横幅"},
                {"type": "red_packet_banner", "title": "红包横幅"},
                {"type": "tooltip_banner", "title": "提示横幅"},
                {"type": "splash_banner", "title": "开屏横幅"},
                {"type": "side_badge", "title": "侧边角标"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        camel_keys = [
            "taskBanner",
            "lotteryBanner",
            "redPacketBanner",
            "tooltipBanner",
            "splashBanner",
            "launchBanner",
            "sideBadge",
            "taskBall",
            "shopBall",
            "sideBall",
            "redPacketBall",
            "taskBannerUrl",
            "taskBannerId",
            "taskBannerShow",
        ]
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: ({"title": "驼峰推广"} if not key.endswith("Show") else True),
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in camel_keys
            ],
        )
        for key, result in zip(camel_keys, camel_results):
            payload = _json_body(_done(result))
            if key.endswith("Show"):
                self.assertIs(payload.get(key), False)
            else:
                self.assertNotIn(key, payload)

        popup_camel_keys = ["taskFloat", "taskPopup", "redPacketTaskPopup"]
        popup_camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "弹窗推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in popup_camel_keys
            ],
        )
        for key, result in zip(popup_camel_keys, popup_camel_results):
            self.assertEqual(_done(result), {})

    def test_dynamic_popup_v139_task_lottery_red_packet_tooltip_and_widget_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "lottery_popup",
            "task_popup",
            "task_float",
            "lottery_dialog",
            "sign_task_popup",
            "corner_popup",
            "side_popup",
            "sticker_popup",
            "capsule_popup",
            "bubble_popup",
            "toast_popup",
            "notice_popup",
            "badge_popup",
            "icon_popup",
            "tag_popup",
            "label_popup",
            "button_popup",
            "tooltip_popup",
            "tip_popup",
            "hint_popup",
            "reminder_popup",
            "red_packet_task_popup",
            "welfare_task_popup",
            "activity_task_popup",
            "shop_task_popup",
            "mall_red_packet_popup",
            "ecommerce_lottery_popup",
            "native_task_popup",
            "drama_task_popup",
            "redPacketTaskPopup",
            "taskFloat",
            "lotteryPopup",
            "tooltipPopup",
            "sidePopup",
            "cornerPopup",
            "stickerPopup",
            "capsulePopup",
            "bubblePopup",
            "toastPopup",
            "noticePopup",
            "badgePopup",
            "iconPopup",
            "tagPopup",
            "labelPopup",
            "buttonPopup",
            "tipPopup",
            "hintPopup",
            "reminderPopup",
            "taskPopupButton",
            "taskFloatBall",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update({"task_float_show": True, "task_popup_show": True})
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        self.assertIs(payload.get("task_float_show"), False)
        self.assertIs(payload.get("task_popup_show"), False)

        preserved_body = {
            "lottery_popup": {"title": "抽奖弹窗"},
            "task_popup": {"title": "任务弹窗"},
            "task_float": {"title": "任务浮球"},
            "corner_popup": {"title": "角标弹窗"},
            "side_popup": {"title": "侧边弹窗"},
            "sticker_popup": {"title": "贴纸弹窗"},
            "tooltip_popup": {"title": "提示弹窗"},
            "redPacketTaskPopup": {"title": "红包任务弹窗"},
            "taskFloat": {"title": "任务浮球"},
            "taskFloatShow": True,
            "native_popup": {"title": "原生弹窗"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})


    def test_reading_promo_v141_task_lottery_tooltip_splash_and_interaction_paths_return_empty_list(self):
        paths = (
            "task_banner",
            "mission_banner",
            "lottery_banner",
            "red_packet_banner",
            "tooltip_banner",
            "sticker_banner",
            "capsule_banner",
            "bubble_banner",
            "toast_banner",
            "notice_banner",
            "badge_banner",
            "icon_banner",
            "tag_banner",
            "label_banner",
            "corner_banner",
            "side_banner",
            "shake_banner",
            "splash_banner",
            "splash_screen_banner",
            "cold_start_banner",
            "launch_banner",
            "launch_screen_banner",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ] + [
            "https://reading.snssdk.com/reading/reader/page/task_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/lottery_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/side_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/corner_banner?x=1",
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/task_card",
            "https://reading.snssdk.com/reading/reader/task_detail",
            "https://reading.snssdk.com/reading/reader/task_config",
            "https://reading.snssdk.com/reading/reader/side_button",
            "https://reading.snssdk.com/reading/reader/corner_info",
            "https://reading.snssdk.com/reading/reader/label_config",
            "https://reading.snssdk.com/reading/reader/splash_config",
            "https://reading.snssdk.com/reading/reader/vip_card",
            "https://reading.snssdk.com/reading/reader/coupon_config",
            "https://reading.snssdk.com/reading/reader/stay_card",
            "https://reading.snssdk.com/reading/reader/retention_detail",
            "https://reading.snssdk.com/reading/reader/cold_start_config",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_name": "书名",
                        "content": "正常正文",
                        "brand_name": "作者品牌",
                        "product_card": {"id": "product-card"},
                        "task_banner": {"title": "任务横幅广告"},
                        "coupon_banner": {"title": "优惠券横幅广告"},
                    },
                    argument={"clean_api": 1, "empty_ad_sdk": 0},
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/task_banner",
                    "https://reading.snssdk.com/reading/commerceapi/lottery_banner",
                    "https://reading.snssdk.com/reading/reader/page/corner_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("task_banner", payload)
            self.assertNotIn("coupon_banner", payload)
            self.assertEqual(payload["book_name"], "书名")
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["brand_name"], "作者品牌")
            self.assertEqual(payload["product_card"], {"id": "product-card"})

    def test_reader_v141_cold_start_interaction_vip_coupon_and_welfare_button_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            key: {"title": "推广"}
            for key in (
                "cold_start_ad",
                "cold_launch_ad",
                "startup_ad",
                "boot_ad",
                "shake_ad",
                "shake_banner",
                "shake_ball",
                "twist_ad",
                "tilt_ad",
                "rotate_ad",
                "gyro_ad",
                "motion_ad",
                "swipe_ad",
                "cold_start_banner",
                "cold_launch_banner",
                "startup_banner",
                "stay_ad",
                "stay_banner",
                "retain_ad",
                "retention_banner",
                "rebate_ad",
                "rebate_banner",
                "cash_ad",
                "cash_banner",
                "withdraw_ad",
                "withdraw_banner",
                "benefit_banner",
                "vip_ad",
                "vip_banner",
                "coupon_ad",
                "coupon_banner",
                "task_button",
                "mission_button",
                "lottery_button",
                "red_packet_button",
                "sign_button",
                "checkin_button",
                "invite_button",
                "reward_button",
                "coin_button",
                "corner_button",
                "sticker_button",
                "capsule_button",
                "bubble_button",
                "toast_button",
                "notice_button",
                "badge_button",
                "icon_button",
                "tag_button",
                "label_button",
                "tooltip_button",
                "twist_ball",
                "tilt_ball",
                "rotate_ball",
                "gyro_ball",
                "motion_ball",
                "swipe_ball",
                "vip_ball",
                "coupon_ball",
                "rebate_ball",
                "cash_ball",
                "withdraw_ball",
                "benefit_ball",
                "stay_ball",
                "retain_ball",
                "retention_ball",
                "cold_start_ball",
                "startup_ball",
                "boot_ball",
                "shake_capsule",
                "vip_capsule",
                "coupon_capsule",
                "rebate_sticker",
                "withdraw_badge",
                "benefit_icon",
                "vip_tag",
                "coupon_label",
                "shake_banner_url",
                "vip_banner_id",
                "coupon_ad_link",
                "task_button_url",
                "reward_button_link",
            )
        }
        switches = {
            "cold_start_banner_show": True,
            "shake_banner_show": True,
            "vip_banner_show": True,
            "coupon_banner_show": True,
            "task_button_show": True,
            "reward_button_enable": True,
            "rebate_ad_switch": True,
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_logo": "https://example.com/logo.png",
            "shop_card": {"id": "shop"},
            "product_card": {"id": "product"},
            "vip_card": {"id": "vip"},
            "coupon_info": {"id": "coupon"},
            "shake_config": {"id": "shake"},
            "guide_config": {"id": "guide"},
            "download_url": "https://example.com/book",
            "app_open_time": "12:00",
            "task_id": "t1",
            "task_name": "正常任务",
            "task_progress": 3,
            "task_status": "ok",
            "task_url": "https://example.com/task-detail",
            "mission_title": "正常任务",
            "side_button": {"id": "side-button"},
            "side_config": {"id": "side-config"},
            "lottery_info": {"draw": 1},
            "red_packet_amount": "1.2",
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通组件"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "bottom_welfare_button": {"title": "底部福利按钮"},
            "chapter_content": "正文",
            "book_name": "书名",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "shake_banner", "title": "摇一摇横幅"},
                {"type": "vip_banner", "title": "会员横幅"},
                {"type": "coupon_banner", "title": "优惠券横幅"},
                {"type": "reward_button", "title": "奖励按钮"},
                {"type": "shake_ball", "title": "摇一摇浮球"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        camel_keys = [
            "shakeBanner",
            "vipBanner",
            "couponBanner",
            "coldStartBanner",
            "taskButton",
            "lotteryButton",
            "rewardButton",
            "inviteButton",
            "signButton",
            "checkinButton",
            "coinButton",
            "shakeBall",
            "vipBall",
            "couponCapsule",
            "shakeBannerId",
            "couponBannerUrl",
            "taskButtonLink",
        ]
        camel_switch_keys = ["shakeBannerShow", "couponBannerShow"]
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: (True if key in camel_switch_keys else {"title": "驼峰推广"}),
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in camel_keys + camel_switch_keys
            ],
        )
        for key, result in zip(camel_keys + camel_switch_keys, camel_results):
            payload = _json_body(_done(result))
            if key in camel_switch_keys:
                self.assertIs(payload.get(key), False)
            else:
                self.assertNotIn(key, payload)

    def test_dynamic_popup_v141_cold_start_interaction_vip_coupon_and_stay_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "coupon_popup",
            "vip_popup",
            "rebate_popup",
            "cash_popup",
            "withdraw_popup",
            "shake_popup",
            "cold_start_popup",
            "startup_popup",
            "stay_popup",
            "retention_popup",
            "benefit_popup",
            "mission_popup",
            "cold_launch_popup",
            "boot_popup",
            "twist_popup",
            "tilt_popup",
            "rotate_popup",
            "gyro_popup",
            "motion_popup",
            "swipe_popup",
            "retain_popup",
            "couponFloat",
            "vipFloat",
            "shakeFloat",
            "rebateFloat",
            "cashFloat",
            "withdrawFloat",
            "shakeFloatBall",
            "couponFloatBall",
            "vipPopup",
            "couponPopup",
            "vip_splash",
            "coupon_splash",
            "vip_dialog",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "coupon_popup_show": True,
                "vip_popup_show": True,
                "shake_float_show": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in ("coupon_popup_show", "vip_popup_show", "shake_float_show"):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "coupon_info": {"id": "coupon"},
                "vip_card": {"id": "vip"},
                "task_id": "t1",
                "side_button": {"id": "side"},
                "bottom_welfare_button": {"title": "底部福利按钮"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})


    def test_reading_promo_v142_red_envelope_member_gold_voucher_and_hub_paths_return_empty_list(self):
        paths = (
            "member_banner",
            "member_popup",
            "member_center",
            "gold_banner",
            "gold_popup",
            "gold_button",
            "red_envelope_banner",
            "red_envelope_popup",
            "redenvelope_ball",
            "hongbao_banner",
            "voucher_banner",
            "voucher_popup",
            "voucher_ball",
            "wheel_popup",
            "wheel_banner",
            "game_center_banner",
            "preroll_ad",
            "midroll_banner",
            "postroll_popup",
            "warm_start_banner",
            "landing_page_banner",
            "landing_page_popup",
            "new_user_banner",
            "daily_banner",
            "task_center",
            "welfare_center",
            "welfare_page",
            "lottery_page",
            "red_envelope_center",
            "welfare_banner",
            "invite_banner",
            "reward_banner",
            "coin_banner",
            "sign_banner",
            "checkin_banner",
            "mission_banner",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ] + [
            "https://reading.snssdk.com/reading/reader/page/member_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/gold_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/red_envelope_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfare_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/task_center?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfare_page?x=1",
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/commerceapi/game_center/",
            "https://reading.snssdk.com/reading/commerceapi/game_center/list",
            "https://reading.snssdk.com/reading/reader/activity_center",
            "https://reading.snssdk.com/reading/reader/member_card",
            "https://reading.snssdk.com/reading/reader/member_info",
            "https://reading.snssdk.com/reading/reader/gold_balance",
            "https://reading.snssdk.com/reading/reader/red_envelope_amount",
            "https://reading.snssdk.com/reading/reader/voucher_card",
            "https://reading.snssdk.com/reading/reader/wheel_card",
            "https://reading.snssdk.com/reading/reader/task_card",
            "https://reading.snssdk.com/reading/reader/task_detail",
            "https://reading.snssdk.com/reading/reader/task_config",
            "https://reading.snssdk.com/reading/reader/side_button",
            "https://reading.snssdk.com/reading/reader/vip_card",
            "https://reading.snssdk.com/reading/reader/coupon_config",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/mall_card",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_name": "书名",
                        "content": "正常正文",
                        "brand_name": "作者品牌",
                        "product_card": {"id": "product-card"},
                        "member_banner": {"title": "会员横幅广告"},
                        "red_envelope_banner": {"title": "红包横幅广告"},
                    },
                    argument={"clean_api": 1, "empty_ad_sdk": 0},
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/member_banner",
                    "https://reading.snssdk.com/reading/commerceapi/red_envelope_banner",
                    "https://reading.snssdk.com/reading/reader/page/welfare_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("member_banner", payload)
            self.assertNotIn("red_envelope_banner", payload)
            self.assertEqual(payload["book_name"], "书名")
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["brand_name"], "作者品牌")
            self.assertEqual(payload["product_card"], {"id": "product-card"})

    def test_reader_v142_red_envelope_member_gold_voucher_game_and_hub_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            key: {"title": "推广"}
            for key in (
                "member_banner",
                "member_ball",
                "member_button",
                "member_center",
                "gold_banner",
                "gold_ball",
                "gold_button",
                "gold_coin_banner",
                "red_envelope_banner",
                "red_envelope_ball",
                "red_envelope_button",
                "redenvelope_banner",
                "hongbao_banner",
                "envelope_banner",
                "voucher_banner",
                "voucher_ball",
                "cashback_ad",
                "discount_banner",
                "seckill_banner",
                "group_buy_banner",
                "game_center_banner",
                "game_banner",
                "game_ball",
                "wheel_banner",
                "wheel_ball",
                "turntable_banner",
                "preroll_ad",
                "midroll_banner",
                "postroll_ad",
                "warm_start_banner",
                "landing_page_banner",
                "new_user_banner",
                "novice_banner",
                "daily_banner",
                "daily_ball",
                "task_center",
                "welfare_center",
                "welfare_page",
                "lottery_center",
                "wheel_center",
                "wheel_page",
                "spin_center",
                "turntable_page",
                "welfare_float",
                "welfare_ball",
            )
        }
        switches = {
            "member_center_show": True,
            "gold_center_show": True,
            "member_banner_show": True,
            "red_envelope_banner_show": True,
            "warm_start_banner_show": True,
        }
        preserved = {
            "brand_name": "作者品牌",
            "brand_logo": "https://example.com/logo.png",
            "brand_info": {"name": "作者品牌"},
            "shop_card": {"id": "shop"},
            "product_card": {"id": "product"},
            "vip_card": {"id": "vip"},
            "member_card": {"id": "member"},
            "member_info": {"id": "member-info"},
            "member_status": {"level": 1},
            "voucher_card": {"id": "voucher"},
            "gold_balance": 12,
            "gold_info": {"id": "gold"},
            "red_envelope_amount": "1.2",
            "red_envelope_id": "r1",
            "coupon_info": {"id": "coupon"},
            "vip_info": {"id": "vip-info"},
            "activity_center": {"title": "普通活动中心"},
            "task_id": "t1",
            "task_name": "正常任务",
            "task_progress": 3,
            "task_status": "ok",
            "task_url": "https://example.com/task-detail",
            "task_card": {"id": "task-card"},
            "task_detail": {"id": "task-detail"},
            "task_config": {"id": "task-config"},
            "side_button": {"id": "side-button"},
            "side_config": {"id": "side-config"},
            "bottom_welfare_button": {"title": "底部福利按钮"},
            "reader_bottom_float_button": {"title": "普通悬浮按钮"},
            "reader_bottom_widget": {"title": "普通组件"},
            "reader_bottom_mask": {"title": "普通遮罩"},
            "guide_config": {"id": "guide"},
            "download_url": "https://example.com/book",
            "app_open_time": "12:00",
            "lottery_info": {"draw": 1},
            "login_url": "https://example.com/login",
            "chapter_content": "正文",
            "book_name": "书名",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "member_banner", "title": "会员横幅"},
                {"type": "gold_button", "title": "金币按钮"},
                {"type": "red_envelope_ball", "title": "红包浮球"},
                {"type": "voucher_banner", "title": "优惠券横幅"},
                {"type": "wheel_banner", "title": "转盘横幅"},
                {"type": "preroll_ad", "title": "前贴广告"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "task_card", "title": "普通任务卡"},
                {"type": "side_button", "title": "普通侧边按钮"},
                {"type": "shop_card", "title": "商城卡"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        camel_keys = [
            "memberBanner",
            "goldButton",
            "redEnvelopeBall",
            "voucherBanner",
            "gameCenterBanner",
            "newUserBanner",
            "dailyBall",
            "prerollBannerUrl",
            "warmStartBanner",
            "landingPageBanner",
            "memberCenter",
            "taskCenter",
            "welfarePage",
            "welfareCenter",
            "welfareFloat",
            "welfareBall",
            "wheelCenter",
            "wheelPage",
            "spinCenter",
            "turntablePage",
        ]
        camel_switch_keys = ["memberBannerShow", "goldCenterShow"]
        camel_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: (True if key in camel_switch_keys else {"title": "驼峰推广"}),
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in camel_keys + camel_switch_keys
            ],
        )
        for key, result in zip(camel_keys + camel_switch_keys, camel_results):
            payload = _json_body(_done(result))
            if key in camel_switch_keys:
                self.assertIs(payload.get(key), False)
            else:
                self.assertNotIn(key, payload)

        standalone_removed = [
            "welfare_center",
            "welfare_page",
            "wheel_center",
            "wheel_page",
            "spin_center",
            "turntable_page",
            "welfare_float",
            "welfare_ball",
            "welfarePage",
            "welfareCenter",
            "welfareFloat",
            "welfareBall",
            "wheelCenter",
            "wheelPage",
            "spinCenter",
            "turntablePage",
        ]
        standalone_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "单独推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in standalone_removed
            ],
        )
        for key, result in zip(standalone_removed, standalone_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload, key)
            self.assertEqual(payload["content"], "正文")


        protected_solo = [
            "activity_center",
            "bottom_welfare_button",
            "member_card",
            "gold_balance",
            "task_card",
            "side_button",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "受保护字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v142_red_envelope_member_gold_voucher_wheel_and_new_user_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "member_popup",
            "gold_popup",
            "red_envelope_popup",
            "voucher_popup",
            "wheel_popup",
            "game_center_popup",
            "new_user_popup",
            "daily_popup",
            "preroll_popup",
            "warm_start_popup",
            "landing_page_popup",
            "memberFloat",
            "goldFloatBall",
            "redEnvelopeFloat",
            "voucherFloat",
            "wheelFloat",
            "gameCenterFloat",
            "newUserFloat",
            "dailyFloat",
            "landingPagePopup",
            "hotStartPopup",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "memberPopupShow": True,
                "goldFloatShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in ("memberPopupShow", "goldFloatShow"):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "activity_center": {"title": "普通活动中心"},
                "member_info": {"id": "member-info"},
                "vip_card": {"id": "vip"},
                "task_card": {"id": "task"},
                "side_button": {"id": "side"},
                "bottom_welfare_button": {"title": "底部福利按钮"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v144_listen_audio_tts_voice_player_and_share_paths_return_empty_list(self):
        paths = (
            "listen_banner",
            "listen_ad",
            "listen_popup",
            "listen_float",
            "listen_ball",
            "listen_task",
            "listen_reward",
            "listen_lottery",
            "listen_red_packet",
            "listen_guide",
            "listen_download",
            "listen_splash",
            "listen_interstitial",
            "listen_tooltip",
            "listen_sticker",
            "listen_badge",
            "listen_toast",
            "listen_notice",
            "listen_pill",
            "listen_chip",
            "listen_orb",
            "listen_capsule",
            "listen_bubble",
            "audio_banner",
            "audio_ad",
            "audio_popup",
            "audio_float",
            "audio_ball",
            "audio_task",
            "audio_book_banner",
            "audioBookBanner",
            "listenBookBanner",
            "listenBanner",
            "tts_banner",
            "tts_popup",
            "tts_ball",
            "player_banner",
            "player_ad",
            "player_popup",
            "player_float",
            "voice_banner",
            "voice_popup",
            "voice_float",
            "audiobook_banner",
            "audiobook_popup",
            "share_banner",
            "share_ad",
            "share_popup",
            "share_float",
            "share_task",
            "share_reward",
            "share_lottery",
            "share_guide",
            "share_splash",
            "share_sticker",
            "shareBanner",
            "sharePopup",
        )
        urls = [
            prefix + path + "?x=1"
            for prefix in (
                "https://reading.snssdk.com/reading/reader/",
                "https://reading.snssdk.com/reading/commerceapi/",
            )
            for path in paths
        ] + [
            "https://reading.snssdk.com/reading/reader/page/listen_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/audio_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/share_popup?x=1",
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": urls[index]},
                    "argument": {"empty_ad_sdk": 0},
                }
                for index in (0, len(paths), len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for url in (
            "https://reading.snssdk.com/reading/reader/listen_config",
            "https://reading.snssdk.com/reading/reader/listen_page",
            "https://reading.snssdk.com/reading/reader/listen_center",
            "https://reading.snssdk.com/reading/reader/listen_player",
            "https://reading.snssdk.com/reading/reader/listen_card",
            "https://reading.snssdk.com/reading/reader/listen_entry",
            "https://reading.snssdk.com/reading/reader/audio_config",
            "https://reading.snssdk.com/reading/reader/audio_card",
            "https://reading.snssdk.com/reading/reader/player_config",
            "https://reading.snssdk.com/reading/reader/player_page",
            "https://reading.snssdk.com/reading/reader/voice_config",
            "https://reading.snssdk.com/reading/reader/voice_pack",
            "https://reading.snssdk.com/reading/reader/share_config",
            "https://reading.snssdk.com/reading/reader/share_card",
            "https://reading.snssdk.com/reading/reader/share_info",
            "https://reading.snssdk.com/reading/reader/invite_friend",
            "https://reading.snssdk.com/reading/commerceapi/game_center/",
            "https://reading.snssdk.com/reading/commerceapi/game_center/list",
            "https://reading.snssdk.com/reading/reader/activity_center",
            "https://reading.snssdk.com/reading/reader/member_card",
            "https://reading.snssdk.com/reading/reader/gold_balance",
            "https://reading.snssdk.com/reading/reader/task_card",
            "https://reading.snssdk.com/reading/reader/side_button",
        ):
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_name": "书名",
                        "content": "正常正文",
                        "audio_content": {"title": "正常音频内容"},
                        "player_status": {"playing": False},
                        "share_card": {"title": "普通分享卡片"},
                        "invite_friend": {"title": "普通邀请"},
                        "audio_banner": {"title": "音频横幅广告"},
                        "share_popup": {"title": "分享弹窗广告"},
                    },
                    argument={"clean_api": 1, "empty_ad_sdk": 0},
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/audio_banner",
                    "https://reading.snssdk.com/reading/commerceapi/share_popup",
                    "https://reading.snssdk.com/reading/reader/page/listen_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("audio_banner", payload)
            self.assertNotIn("share_popup", payload)
            self.assertEqual(payload["book_name"], "书名")
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["audio_content"], {"title": "正常音频内容"})
            self.assertEqual(payload["player_status"], {"playing": False})
            self.assertEqual(payload["share_card"], {"title": "普通分享卡片"})
            self.assertEqual(payload["invite_friend"], {"title": "普通邀请"})

    def test_reader_v144_listen_audio_tts_voice_player_and_share_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed = {
            key: {"title": "推广"}
            for key in (
                "listen_banner",
                "listen_ad",
                "listen_popup",
                "listen_float",
                "listen_ball",
                "listen_task",
                "listen_reward",
                "listen_lottery",
                "listen_red_packet",
                "listen_guide",
                "listen_download",
                "listen_splash",
                "listen_interstitial",
                "listen_tooltip",
                "listen_sticker",
                "listen_badge",
                "listen_toast",
                "listen_notice",
                "listen_pill",
                "listen_chip",
                "listen_orb",
                "listen_capsule",
                "listen_bubble",
                "audio_banner",
                "audio_ad",
                "audio_popup",
                "audio_float",
                "audio_ball",
                "audio_task",
                "audio_book_banner",
                "tts_banner",
                "tts_popup",
                "player_banner",
                "player_ad",
                "player_popup",
                "player_float",
                "voice_banner",
                "voice_popup",
                "audiobook_banner",
                "audiobook_popup",
                "share_banner",
                "share_ad",
                "share_popup",
                "share_float",
                "share_task",
                "share_reward",
                "share_lottery",
                "share_guide",
                "share_splash",
                "share_sticker",
            )
        }
        switches = {
            "listen_banner_show": True,
            "audio_popup_show": True,
            "share_banner_show": True,
            "tts_ball_show": True,
            "player_banner_show": True,
        }
        preserved = {
            "brand_name": "作者品牌",
            "product_card": {"id": "product"},
            "shop_card": {"id": "shop"},
            "member_card": {"id": "member"},
            "gold_balance": 12,
            "red_envelope_amount": "1.2",
            "task_card": {"id": "task"},
            "side_button": {"id": "side"},
            "vip_card": {"id": "vip"},
            "coupon_info": {"id": "coupon"},
            "activity_center": {"title": "普通活动中心"},
            "audio_content": {"title": "正常音频内容"},
            "listen_config": {"id": "listen-config"},
            "listen_page": {"id": "listen-page"},
            "listen_center": {"id": "listen-center"},
            "listen_player": {"id": "listen-player"},
            "listen_card": {"id": "listen-card"},
            "listen_info": {"id": "listen-info"},
            "listen_url": "https://example.com/listen",
            "listen_module": {"id": "listen-module"},
            "listen_entry": {"id": "listen-entry"},
            "audio_config": {"id": "audio-config"},
            "audio_page": {"id": "audio-page"},
            "audio_card": {"id": "audio-card"},
            "audio_module": {"id": "audio-module"},
            "player_config": {"id": "player-config"},
            "player_status": {"playing": False},
            "player_card": {"id": "player-card"},
            "voice_config": {"id": "voice-config"},
            "voice_pack": {"id": "voice-pack"},
            "share_config": {"id": "share-config"},
            "share_info": {"id": "share-info"},
            "share_url": "https://example.com/share",
            "share_text": "分享好友",
            "share_card": {"id": "share-card"},
            "share_entry": {"id": "share-entry"},
            "invite_friend": {"title": "普通邀请"},
            "chapter_content": "正文",
            "book_name": "书名",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "listen_banner", "title": "听书横幅广告"},
                {"type": "audio_float", "title": "音频浮层广告"},
                {"type": "tts_ball", "title": "朗读浮球广告"},
                {"type": "share_popup", "title": "分享弹窗广告"},
                {"type": "player_ad", "title": "播放器广告"},
                {"type": "audio_content", "title": "正常音频内容"},
                {"type": "player_status", "title": "正常播放状态"},
                {"type": "share_card", "title": "普通分享卡片"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "audio_content", "title": "正常音频内容"},
                {"type": "player_status", "title": "正常播放状态"},
                {"type": "share_card", "title": "普通分享卡片"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        standalone_removed = [
            "listen_banner",
            "listen_ball",
            "listen_task",
            "audio_popup",
            "audio_float",
            "audio_book_banner",
            "audioBookBanner",
            "listenBookBanner",
            "listenBanner",
            "tts_popup",
            "ttsFloat",
            "player_ad",
            "playerBanner",
            "voice_popup",
            "voiceBanner",
            "audiobook_banner",
            "share_popup",
            "share_float",
            "shareBanner",
            "sharePopup",
        ]
        standalone_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "单独推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in standalone_removed
            ],
        )
        for key, result in zip(standalone_removed, standalone_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload, key)
            self.assertEqual(payload["content"], "正文")

        protected_solo = [
            "audio_content",
            "listen_config",
            "listen_page",
            "listen_center",
            "listen_player",
            "listen_card",
            "audio_config",
            "audio_card",
            "player_config",
            "player_status",
            "voice_config",
            "voice_pack",
            "share_config",
            "share_card",
            "share_info",
            "invite_friend",
            "activity_center",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v144_listen_audio_tts_voice_player_and_share_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "listen_popup",
            "listenPopup",
            "audioDialog",
            "audioFloat",
            "listenFloatBall",
            "sharePopup",
            "shareDialog",
            "shareFloat",
            "voicePopup",
            "playerPopup",
            "ttsPopup",
            "ttsFloat",
            "audio_popup_config",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "listen_popup_show": True,
                "listenPopupShow": True,
                "sharePopupShow": True,
                "audioFloatShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "listen_popup_show",
            "listenPopupShow",
            "sharePopupShow",
            "audioFloatShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "audio_content": {"title": "正常音频内容"},
                "audio_config": {"id": "audio-config"},
                "listen_page": {"id": "listen-page"},
                "player_config": {"id": "player-config"},
                "share_card": {"id": "share-card"},
                "share_info": {"id": "share-info"},
                "invite_friend": {"title": "普通邀请"},
                "activity_center": {"title": "普通活动中心"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v145_search_bookshelf_bookstore_rank_detail_and_comment_paths_return_empty_list(self):
        paths = (
            "search_banner",
            "search_ad",
            "search_popup",
            "search_float",
            "search_ball",
            "search_task",
            "search_reward",
            "search_lottery",
            "search_guide",
            "search_splash",
            "hot_search_ad",
            "hot_search_banner",
            "search_hot_banner",
            "search_word_ad",
            "search_suggest_banner",
            "search_sug_ad",
            "sug_banner",
            "bookshelf_ad",
            "bookshelf_banner",
            "bookshelf_popup",
            "bookshelf_float",
            "bookshelf_ball",
            "bookshelf_task",
            "bookshelf_recommend",
            "book_shelf_banner",
            "shelf_ad",
            "shelf_banner",
            "shelf_popup",
            "shelf_float",
            "shelf_ball",
            "shelf_recommend",
            "bookstore_ad",
            "bookstore_banner",
            "bookstore_popup",
            "bookstore_float",
            "bookstore_recommend",
            "book_store_banner",
            "book_mall_banner",
            "book_mall_ad",
            "bookmall_banner",
            "store_ad",
            "store_banner",
            "rank_ad",
            "rank_banner",
            "rank_popup",
            "rank_float",
            "ranking_ad",
            "ranking_banner",
            "book_rank_banner",
            "hot_rank_banner",
            "rank_list_ad",
            "book_detail_ad",
            "book_detail_banner",
            "book_detail_popup",
            "book_detail_float",
            "detail_banner",
            "detail_ad",
            "detail_popup",
            "comment_ad",
            "comment_banner",
            "comment_popup",
            "comment_float",
            "comment_task",
            "book_comment_banner",
            "comments_banner",
            "review_ad",
            "review_banner",
            "book_review_ad",
            "book_reviews_popup",
            "discussion_banner",
            "discuss_ad",
        )
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for path in (
            "search_config",
            "search_page",
            "search_card",
            "search_word",
            "search_suggest",
            "search_history",
            "bookshelf_config",
            "bookshelf_page",
            "shelf_book",
            "shelf_list",
            "bookstore_config",
            "book_store_page",
            "store_config",
            "rank_config",
            "rank_list",
            "book_detail",
            "book_detail_config",
            "detail_config",
            "detail_page",
            "comment_config",
            "review_list",
            "review_config",
            "activity_center",
            "listen_config",
            "listen_page",
            "share_config",
            "invite_friend",
            "game_center/list",
        ):
            url = "https://reading.snssdk.com/reading/reader/" + path
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "search_config": {"id": "search-config"},
                        "shelf_book": {"id": "shelf-book"},
                        "book_detail": {"id": "book-detail"},
                        "review_list": [{"title": "正常书评"}],
                        "activity_center": {"title": "普通活动中心"},
                        "search_banner": {"title": "搜索横幅广告"},
                        "bookshelf_float": {"title": "书架浮层广告"},
                        "book_detail_popup": {"title": "详情弹窗广告"},
                        "comment_ad": {"title": "评论广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/search_banner",
                    "https://reading.snssdk.com/reading/commerceapi/bookstore_popup",
                    "https://reading.snssdk.com/reading/reader/page/detail_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            self.assertNotIn("search_banner", payload)
            self.assertNotIn("bookshelf_float", payload)
            self.assertNotIn("book_detail_popup", payload)
            self.assertNotIn("comment_ad", payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["search_config"], {"id": "search-config"})
            self.assertEqual(payload["shelf_book"], {"id": "shelf-book"})
            self.assertEqual(payload["book_detail"], {"id": "book-detail"})
            self.assertEqual(payload["review_list"], [{"title": "正常书评"}])
            self.assertEqual(payload["activity_center"], {"title": "普通活动中心"})

    def test_reader_v145_search_bookshelf_bookstore_rank_detail_and_comment_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed_keys = (
            "search_banner",
            "search_ad",
            "search_popup",
            "search_float",
            "search_ball",
            "search_task",
            "search_reward",
            "search_lottery",
            "search_guide",
            "search_splash",
            "hot_search_ad",
            "hot_search_banner",
            "search_hot_banner",
            "search_word_ad",
            "search_suggest_banner",
            "search_sug_ad",
            "sug_ad",
            "bookshelf_ad",
            "bookshelf_banner",
            "bookshelf_popup",
            "bookshelf_float",
            "bookshelf_ball",
            "bookshelf_task",
            "bookshelf_recommend",
            "book_shelf_banner",
            "shelf_ad",
            "shelf_banner",
            "shelf_popup",
            "shelf_float",
            "shelf_ball",
            "shelf_recommend",
            "bookstore_ad",
            "bookstore_banner",
            "bookstore_popup",
            "bookstore_float",
            "bookstore_recommend",
            "book_store_banner",
            "book_mall_banner",
            "book_mall_ad",
            "bookmall_banner",
            "store_ad",
            "store_banner",
            "rank_ad",
            "rank_banner",
            "rank_popup",
            "rank_float",
            "ranking_ad",
            "ranking_banner",
            "book_rank_banner",
            "hot_rank_banner",
            "rank_list_ad",
            "book_detail_ad",
            "book_detail_banner",
            "book_detail_popup",
            "book_detail_float",
            "detail_banner",
            "detail_ad",
            "detail_popup",
            "comment_ad",
            "comment_banner",
            "comment_popup",
            "comment_float",
            "comment_task",
            "book_comment_banner",
            "comments_banner",
            "review_ad",
            "review_banner",
            "book_review_ad",
            "book_reviews_popup",
            "discussion_banner",
            "discuss_ad",
        )
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "search_banner_show": True,
            "searchPopupShow": True,
            "bookshelf_popup_show": True,
            "book_detail_banner_show": True,
            "comment_float_show": True,
        }
        preserved = {
            "search_config": {"id": "search-config"},
            "search_page": {"id": "search-page"},
            "search_card": {"id": "search-card"},
            "search_word": "搜索词",
            "search_suggest": {"word": "搜索建议"},
            "search_history": ["搜索历史"],
            "bookshelf_config": {"id": "bookshelf-config"},
            "bookshelf_page": {"id": "bookshelf-page"},
            "shelf_book": {"id": "shelf-book"},
            "shelf_list": [{"title": "书架书籍"}],
            "bookstore_config": {"id": "bookstore-config"},
            "book_store_config": {"id": "book-store-config"},
            "store_config": {"id": "store-config"},
            "rank_config": {"id": "rank-config"},
            "rank_list": [{"title": "榜单书籍"}],
            "ranking_page": {"id": "ranking-page"},
            "book_detail": {"id": "book-detail"},
            "book_detail_config": {"id": "book-detail-config"},
            "detail_config": {"id": "detail-config"},
            "detail_page": {"id": "detail-page"},
            "comment_config": {"id": "comment-config"},
            "comment_list": [{"title": "评论列表"}],
            "review_list": [{"title": "书评列表"}],
            "review_config": {"id": "review-config"},
            "activity_center": {"title": "普通活动中心"},
            "audio_content": {"title": "正常音频内容"},
            "listen_config": {"id": "listen-config"},
            "share_config": {"id": "share-config"},
            "invite_friend": {"title": "普通邀请"},
            "brand_name": "作者品牌",
            "product_card": {"id": "product"},
            "shop_card": {"id": "shop"},
            "member_card": {"id": "member"},
            "gold_balance": 12,
            "red_envelope_amount": "1.2",
            "task_card": {"id": "task"},
            "side_button": {"id": "side"},
            "vip_card": {"id": "vip"},
            "coupon_info": {"id": "coupon"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "search_banner", "title": "搜索横幅广告"},
                {"type": "bookshelf_float", "title": "书架浮层广告"},
                {"type": "bookstore_popup", "title": "书城弹窗广告"},
                {"type": "ranking_ad", "title": "榜单广告"},
                {"type": "book_detail_banner", "title": "详情横幅广告"},
                {"type": "comment_popup", "title": "评论弹窗广告"},
                {"type": "search_card", "title": "搜索卡片"},
                {"type": "shelf_book", "title": "书架书籍"},
                {"type": "book_detail", "title": "书籍详情"},
                {"type": "review_list", "title": "书评列表"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "search_card", "title": "搜索卡片"},
                {"type": "shelf_book", "title": "书架书籍"},
                {"type": "book_detail", "title": "书籍详情"},
                {"type": "review_list", "title": "书评列表"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        standalone_removed = [
            "search_banner",
            "searchSuggestPopup",
            "hotSearchAd",
            "bookshelfFloat",
            "bookShelfPopup",
            "bookStoreBanner",
            "bookMallPopup",
            "rankingFloat",
            "rankListBanner",
            "bookDetailBanner",
            "detailPopup",
            "commentPopup",
            "commentFloat",
            "bookReviewAd",
            "discussFloat",
        ]
        standalone_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "单独推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in standalone_removed
            ],
        )
        for key, result in zip(standalone_removed, standalone_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload, key)
            self.assertEqual(payload["content"], "正文")

        protected_solo = [
            "search_config",
            "search_page",
            "search_card",
            "search_word",
            "search_suggest",
            "search_history",
            "bookshelf_config",
            "shelf_book",
            "shelf_list",
            "bookstore_config",
            "book_store_config",
            "store_config",
            "rank_config",
            "rank_list",
            "ranking_page",
            "book_detail",
            "book_detail_config",
            "detail_config",
            "detail_page",
            "comment_config",
            "comment_list",
            "review_list",
            "review_config",
            "activity_center",
            "invite_friend",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v145_search_bookshelf_bookstore_rank_detail_and_comment_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "searchPopup",
            "searchDialog",
            "searchFloat",
            "searchFloatBall",
            "hotSearchFloat",
            "bookshelfPopup",
            "bookshelfFloat",
            "shelfPopup",
            "shelfFloat",
            "bookstorePopup",
            "bookStoreDialog",
            "book_mall_popup",
            "bookMallFloat",
            "storePopup",
            "rankPopup",
            "rankFloat",
            "rankingDialog",
            "book_detail_popup",
            "bookDetailPopup",
            "detailPopup",
            "detailFloat",
            "commentPopup",
            "commentDialog",
            "commentFloat",
            "commentFloatBall",
            "bookReviewPopup",
            "reviewPopup",
            "reviewFloat",
            "discussPopup",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "search_popup_show": True,
                "searchPopupShow": True,
                "bookshelfFloatShow": True,
                "bookDetailPopupShow": True,
                "commentPopupShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "search_popup_show",
            "searchPopupShow",
            "bookshelfFloatShow",
            "bookDetailPopupShow",
            "commentPopupShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "search_config": {"id": "search-config"},
                "shelf_book": {"id": "shelf-book"},
                "book_detail": {"id": "book-detail"},
                "review_list": [{"title": "正常书评"}],
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v146_discover_profile_message_and_video_paths_return_empty_list(self):
        paths = (
            "discover_ad",
            "discover_banner",
            "discover_popup",
            "discover_float",
            "discover_ball",
            "discover_task",
            "discover_guide",
            "feed_banner",
            "feed_popup",
            "feed_float",
            "feed_recommend",
            "feed_task",
            "feed_reward",
            "feed_guide",
            "home_banner",
            "home_popup",
            "home_float",
            "profile_ad",
            "profile_banner",
            "profile_popup",
            "profile_float",
            "profile_task",
            "mine_banner",
            "mine_ad",
            "mine_popup",
            "mine_float",
            "personal_banner",
            "personal_popup",
            "user_profile_banner",
            "user_profile_popup",
            "message_ad",
            "message_banner",
            "message_popup",
            "message_float",
            "message_task",
            "notification_ad",
            "notification_banner",
            "notification_popup",
            "push_ad",
            "push_popup",
            "push_banner",
            "msg_ad",
            "msg_banner",
            "inbox_ad",
            "system_message_ad",
            "video_popup",
            "video_float",
            "video_task",
            "video_recommend",
            "live_popup",
            "live_float",
            "live_task",
            "live_recommend",
            "live_stream_banner",
            "live_stream_popup",
            "livestream_ad",
            "livestream_popup",
            "broadcast_ad",
            "broadcast_banner",
            "broadcast_popup",
            "short_video_ad",
            "short_video_popup",
        )
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        for path in (
            "discover_config",
            "discover_page",
            "discover_card",
            "feed_config",
            "feed_list",
            "home_config",
            "home_page",
            "profile_config",
            "profile_info",
            "mine_config",
            "mine_info",
            "personal_config",
            "user_profile",
            "user_info",
            "message_config",
            "message_list",
            "notification_config",
            "notification_list",
            "push_config",
            "push_token",
            "msg_config",
            "inbox_list",
            "system_message",
            "video_config",
            "video_page",
            "live_config",
            "live_room",
            "live_stream",
            "activity_center",
            "search_config",
            "book_detail",
        ):
            url = "https://reading.snssdk.com/reading/reader/" + path
            result = run_script("DragonReadPure.js", [{"request": {"url": url}}])[0]
            self.assertEqual(_done(result), {}, url)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "discover_config": {"id": "discover-config"},
                        "message_list": [{"title": "正常消息"}],
                        "profile_info": {"id": "profile-info"},
                        "live_room": {"id": "live-room"},
                        "book_detail": {"id": "book-detail"},
                        "discover_banner": {"title": "发现横幅广告"},
                        "message_ad": {"title": "消息广告"},
                        "live_stream_ad": {"title": "直播广告"},
                        "shortVideoBanner": {"title": "短视频广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/page/discover_banner",
                    "https://reading.snssdk.com/reading/commerceapi/message_popup",
                    "https://reading.snssdk.com/reading/reader/live_banner",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            for key in (
                "discover_banner",
                "message_ad",
                "live_stream_ad",
                "shortVideoBanner",
            ):
                self.assertNotIn(key, payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["discover_config"], {"id": "discover-config"})
            self.assertEqual(payload["message_list"], [{"title": "正常消息"}])
            self.assertEqual(payload["profile_info"], {"id": "profile-info"})
            self.assertEqual(payload["live_room"], {"id": "live-room"})
            self.assertEqual(payload["book_detail"], {"id": "book-detail"})

    def test_reader_v146_discover_profile_message_and_video_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        removed_keys = (
            "discover_ad",
            "discover_banner",
            "discover_popup",
            "discover_float",
            "discover_ball",
            "discover_task",
            "discover_guide",
            "feed_banner",
            "feed_popup",
            "feed_float",
            "feed_recommend",
            "feed_task",
            "feed_reward",
            "feed_guide",
            "home_banner",
            "home_popup",
            "home_float",
            "profile_ad",
            "profile_banner",
            "profile_popup",
            "profile_float",
            "profile_task",
            "mine_banner",
            "mine_ad",
            "mine_popup",
            "mine_float",
            "personal_banner",
            "personal_popup",
            "user_profile_banner",
            "user_profile_popup",
            "message_ad",
            "message_banner",
            "message_popup",
            "message_float",
            "message_task",
            "notification_ad",
            "notification_banner",
            "notification_popup",
            "push_ad",
            "push_popup",
            "push_banner",
            "msg_ad",
            "msg_banner",
            "inbox_ad",
            "system_message_ad",
            "video_popup",
            "video_float",
            "video_task",
            "video_recommend",
            "live_popup",
            "live_float",
            "live_task",
            "live_recommend",
            "live_stream_banner",
            "live_stream_popup",
            "livestream_ad",
            "livestream_popup",
            "broadcast_ad",
            "broadcast_banner",
            "broadcast_popup",
            "short_video_ad",
            "short_video_popup",
        )
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "discover_banner_show": True,
            "discoverPopupShow": True,
            "message_popup_show": True,
            "profile_float_show": True,
            "live_banner_show": True,
            "shortVideoPopupShow": True,
        }
        preserved = {
            "discover_config": {"id": "discover-config"},
            "discover_page": {"id": "discover-page"},
            "discover_card": {"id": "discover-card"},
            "feed_config": {"id": "feed-config"},
            "feed_page": {"id": "feed-page"},
            "feed_list": [{"title": "内容列表"}],
            "feed_card": {"id": "feed-card"},
            "home_config": {"id": "home-config"},
            "profile_config": {"id": "profile-config"},
            "profile_info": {"id": "profile-info"},
            "mine_config": {"id": "mine-config"},
            "mine_info": {"id": "mine-info"},
            "personal_config": {"id": "personal-config"},
            "user_profile": {"id": "user-profile"},
            "user_info": {"id": "user-info"},
            "message_config": {"id": "message-config"},
            "message_page": {"id": "message-page"},
            "message_list": [{"title": "消息列表"}],
            "notification_config": {"id": "notification-config"},
            "push_config": {"id": "push-config"},
            "push_token": "token",
            "msg_config": {"id": "msg-config"},
            "inbox_list": [{"title": "收件箱"}],
            "system_message": {"title": "系统消息"},
            "video_config": {"id": "video-config"},
            "video_info": {"id": "video-info"},
            "video_page": {"id": "video-page"},
            "live_config": {"id": "live-config"},
            "live_info": {"id": "live-info"},
            "live_page": {"id": "live-page"},
            "live_room": {"id": "live-room"},
            "live_stream": {"id": "live-stream"},
            "activity_center": {"title": "普通活动中心"},
            "search_config": {"id": "search-config"},
            "book_detail": {"id": "book-detail"},
            "audio_content": {"title": "正常音频内容"},
            "listen_config": {"id": "listen-config"},
            "share_config": {"id": "share-config"},
            "invite_friend": {"title": "普通邀请"},
            "brand_name": "作者品牌",
            "product_card": {"id": "product"},
            "shop_card": {"id": "shop"},
            "member_card": {"id": "member"},
            "gold_balance": 12,
            "red_envelope_amount": "1.2",
            "task_card": {"id": "task"},
            "side_button": {"id": "side"},
            "vip_card": {"id": "vip"},
            "coupon_info": {"id": "coupon"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "discover_banner", "title": "发现横幅广告"},
                {"type": "message_popup", "title": "消息弹窗广告"},
                {"type": "profile_float", "title": "我的页面浮层广告"},
                {"type": "live_stream_ad", "title": "直播广告"},
                {"type": "shortVideoPopup", "title": "短视频弹窗广告"},
                {"type": "discover_card", "title": "发现卡片"},
                {"type": "feed_list", "title": "内容列表"},
                {"type": "profile_info", "title": "资料"},
                {"type": "message_list", "title": "消息列表"},
                {"type": "video_config", "title": "配置"},
                {"type": "live_room", "title": "直播间"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "discover_card", "title": "发现卡片"},
                {"type": "feed_list", "title": "内容列表"},
                {"type": "profile_info", "title": "资料"},
                {"type": "message_list", "title": "消息列表"},
                {"type": "video_config", "title": "配置"},
                {"type": "live_room", "title": "直播间"},
                {"type": "activity_center", "title": "普通活动中心"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        standalone_removed = [
            "discoverBanner",
            "feedFloat",
            "homePopup",
            "profilePopup",
            "mineBanner",
            "personalFloat",
            "userProfileBanner",
            "messageBanner",
            "notificationFloat",
            "pushDialog",
            "msgPopup",
            "inboxAd",
            "systemMessagePopup",
            "videoFloat",
            "livePopup",
            "liveStreamBanner",
            "livestreamAd",
            "broadcastFloat",
            "shortVideoBanner",
        ]
        standalone_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "单独推广"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in standalone_removed
            ],
        )
        for key, result in zip(standalone_removed, standalone_results):
            payload = _json_body(_done(result))
            self.assertNotIn(key, payload, key)
            self.assertEqual(payload["content"], "正文")

        protected_solo = [
            "discover_config",
            "discover_page",
            "discover_card",
            "feed_config",
            "feed_list",
            "home_config",
            "profile_config",
            "profile_info",
            "mine_config",
            "mine_info",
            "personal_config",
            "user_profile",
            "user_info",
            "message_config",
            "message_list",
            "notification_config",
            "push_config",
            "push_token",
            "msg_config",
            "inbox_list",
            "system_message",
            "video_config",
            "video_info",
            "video_page",
            "live_config",
            "live_room",
            "live_stream",
            "activity_center",
            "search_config",
            "book_detail",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v146_discover_profile_message_and_video_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "discoverPopup",
            "discoverFloat",
            "feedPopup",
            "feedFloat",
            "homePopup",
            "profilePopup",
            "profileFloat",
            "minePopup",
            "mineFloat",
            "personalFloat",
            "userProfilePopup",
            "messagePopup",
            "messageDialog",
            "messageFloat",
            "notificationPopup",
            "notificationFloat",
            "pushPopup",
            "pushDialog",
            "msgPopup",
            "inboxPopup",
            "systemMessagePopup",
            "videoPopup",
            "videoFloat",
            "livePopup",
            "liveFloat",
            "liveStreamPopup",
            "livestreamPopup",
            "broadcastPopup",
            "shortVideoPopup",
            "shortVideoFloat",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "discover_popup_show": True,
                "discoverPopupShow": True,
                "messagePopupShow": True,
                "profileFloatShow": True,
                "livePopupShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "discover_popup_show",
            "discoverPopupShow",
            "messagePopupShow",
            "profileFloatShow",
            "livePopupShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "discover_config": {"id": "discover-config"},
                "message_list": [{"title": "正常消息"}],
                "profile_info": {"id": "profile-info"},
                "live_room": {"id": "live-room"},
                "book_detail": {"id": "book-detail"},
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v148_operations_reading_tools_system_and_author_paths_return_empty_list(self):
        categories = (
            "campaign",
            "operation",
            "ops",
            "event",
            "growth",
            "festival",
            "holiday",
            "annual_report",
            "reading_report",
            "speech",
            "read_aloud",
            "translate",
            "dictionary",
            "note",
            "bookmark",
            "highlight",
            "annotation",
            "catalog",
            "toc",
            "contents",
            "offline",
            "cache",
            "preload",
            "widget",
            "launcher",
            "desktop",
            "calendar",
            "author",
            "writer",
            "book_info",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        paths = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ]
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        protected_paths = (
            "campaign_config",
            "campaign_list",
            "operation_config",
            "operation_page",
            "event_config",
            "event_list",
            "festival_config",
            "annual_report_config",
            "reading_report_config",
            "speech_config",
            "translate_config",
            "dictionary_config",
            "note_list",
            "bookmark_list",
            "highlight_list",
            "annotation_list",
            "catalog_list",
            "contents_list",
            "offline_config",
            "offline_list",
            "cache_config",
            "preload_config",
            "widget_config",
            "launcher_config",
            "desktop_config",
            "calendar_list",
            "author_info",
            "author_page",
            "writer_info",
            "book_info",
            "comment_list",
            "discover_config",
            "feed_list",
            "message_list",
            "live_room",
            "search_config",
            "book_detail",
            "listen_config",
            "activity_center",
            "invite_friend",
        )
        protected_results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://reading.snssdk.com/reading/reader/" + path}}
                for path in protected_paths
            ],
        )
        for path, result in zip(protected_paths, protected_results):
            self.assertEqual(_done(result), {}, path)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "campaign_config": {"id": "campaign-config"},
                        "event_list": [{"title": "正常活动"}],
                        "catalog_list": [{"title": "目录"}],
                        "comment_list": [{"title": "评论"}],
                        "author_info": {"id": "author-info"},
                        "book_info": {"id": "book-info"},
                        "widget_config": {"id": "widget-config"},
                        "campaign_banner": {"title": "运营横幅广告"},
                        "bookmark_popup": {"title": "书签弹窗广告"},
                        "author_popup": {"title": "作者弹窗广告"},
                        "bookInfoPopup": {"title": "书籍信息弹窗广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/page/campaign_banner",
                    "https://reading.snssdk.com/reading/commerceapi/event_popup",
                    "https://reading.snssdk.com/reading/reader/author_popup",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            for key in (
                "campaign_banner",
                "bookmark_popup",
                "author_popup",
                "bookInfoPopup",
            ):
                self.assertNotIn(key, payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["campaign_config"], {"id": "campaign-config"})
            self.assertEqual(payload["event_list"], [{"title": "正常活动"}])
            self.assertEqual(payload["catalog_list"], [{"title": "目录"}])
            self.assertEqual(payload["comment_list"], [{"title": "评论"}])
            self.assertEqual(payload["author_info"], {"id": "author-info"})
            self.assertEqual(payload["book_info"], {"id": "book-info"})
            self.assertEqual(payload["widget_config"], {"id": "widget-config"})

    def test_reader_v148_operations_reading_tools_system_and_author_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        categories = (
            "campaign",
            "operation",
            "ops",
            "event",
            "growth",
            "festival",
            "holiday",
            "annual_report",
            "reading_report",
            "speech",
            "read_aloud",
            "translate",
            "dictionary",
            "note",
            "bookmark",
            "highlight",
            "annotation",
            "catalog",
            "toc",
            "contents",
            "offline",
            "cache",
            "preload",
            "widget",
            "launcher",
            "desktop",
            "calendar",
            "author",
            "writer",
            "book_info",
        )
        removed_keys = [
            category + "_" + suffix
            for category in categories
            for suffix in ("ad", "banner", "popup", "float", "task", "ball")
        ]
        removed_keys += [
            "campaignBanner",
            "operationPopup",
            "eventFloat",
            "festivalAd",
            "annualReportPopup",
            "readingReportBanner",
            "speechPopup",
            "readAloudFloat",
            "translateAd",
            "dictionaryBanner",
            "bookmarkPopup",
            "offlineFloat",
            "cacheAd",
            "widgetBanner",
            "launcherAd",
            "authorPopup",
            "writerBanner",
            "bookInfoPopup",
            "calendarPopup",
            "desktopBanner",
        ]
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "campaign_banner_show": True,
            "campaignPopupShow": True,
            "operation_popup_show": True,
            "eventFloatShow": True,
            "bookmark_banner_show": True,
            "authorPopupShow": True,
            "bookInfoPopupShow": True,
        }
        preserved = {
            "campaign_config": {"id": "campaign-config"},
            "campaign_list": [{"title": "运营列表"}],
            "operation_config": {"id": "operation-config"},
            "operation_page": {"id": "operation-page"},
            "event_config": {"id": "event-config"},
            "event_list": [{"title": "正常活动"}],
            "festival_config": {"id": "festival-config"},
            "annual_report_config": {"id": "annual-report-config"},
            "reading_report_config": {"id": "reading-report-config"},
            "speech_config": {"id": "speech-config"},
            "translate_config": {"id": "translate-config"},
            "dictionary_config": {"id": "dictionary-config"},
            "note_list": [{"title": "笔记"}],
            "bookmark_list": [{"title": "书签"}],
            "highlight_list": [{"title": "划线"}],
            "annotation_list": [{"title": "批注"}],
            "catalog_list": [{"title": "目录"}],
            "contents_list": [{"title": "目录内容"}],
            "offline_config": {"id": "offline-config"},
            "offline_list": [{"title": "离线缓存"}],
            "cache_config": {"id": "cache-config"},
            "preload_config": {"id": "preload-config"},
            "widget_config": {"id": "widget-config"},
            "launcher_config": {"id": "launcher-config"},
            "desktop_config": {"id": "desktop-config"},
            "calendar_list": [{"title": "日历"}],
            "author_info": {"id": "author-info"},
            "author_page": {"id": "author-page"},
            "writer_info": {"id": "writer-info"},
            "book_info": {"id": "book-info"},
            "comment_list": [{"title": "评论"}],
            "activity_center": {"title": "普通活动中心"},
            "invite_friend": {"title": "普通邀请"},
            "listen_config": {"id": "listen-config"},
            "share_config": {"id": "share-config"},
            "product_card": {"id": "product"},
            "member_card": {"id": "member"},
            "gold_balance": 12,
            "task_card": {"id": "task"},
            "vip_card": {"id": "vip"},
            "brand_name": "作者品牌",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "campaign_banner", "title": "运营横幅广告"},
                {"type": "bookmark_popup", "title": "书签弹窗广告"},
                {"type": "author_popup", "title": "作者弹窗广告"},
                {"type": "book_info_popup", "title": "书籍信息弹窗广告"},
                {"type": "author_info", "title": "作者信息"},
                {"type": "book_info", "title": "书籍信息"},
                {"type": "contents_list", "title": "目录"},
                {"type": "note_list", "title": "笔记"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "author_info", "title": "作者信息"},
                {"type": "book_info", "title": "书籍信息"},
                {"type": "contents_list", "title": "目录"},
                {"type": "note_list", "title": "笔记"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        protected_solo = [
            "campaign_config",
            "campaign_list",
            "operation_config",
            "event_config",
            "event_list",
            "festival_config",
            "annual_report_config",
            "reading_report_config",
            "speech_config",
            "translate_config",
            "dictionary_config",
            "note_list",
            "bookmark_list",
            "highlight_list",
            "annotation_list",
            "catalog_list",
            "contents_list",
            "offline_config",
            "offline_list",
            "cache_config",
            "preload_config",
            "widget_config",
            "launcher_config",
            "desktop_config",
            "calendar_list",
            "author_info",
            "author_page",
            "writer_info",
            "book_info",
            "comment_list",
            "activity_center",
            "invite_friend",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v148_operations_reading_tools_system_and_author_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "campaignPopup",
            "campaignFloat",
            "operationDialog",
            "eventPopup",
            "festivalFloat",
            "annualReportPopup",
            "readingReportFloat",
            "speechPopup",
            "readAloudDialog",
            "translatePopup",
            "dictionaryFloat",
            "bookmarkPopup",
            "offlineFloat",
            "cachePopup",
            "widgetPopup",
            "launcherFloat",
            "desktopPopup",
            "calendarFloat",
            "authorPopup",
            "writerFloat",
            "bookInfoPopup",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "campaignPopupShow": True,
                "campaign_popup_show": True,
                "operationDialogShow": True,
                "bookInfoPopupShow": True,
                "authorFloatShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "campaignPopupShow",
            "campaign_popup_show",
            "operationDialogShow",
            "bookInfoPopupShow",
            "authorFloatShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "campaign_config": {"id": "campaign-config"},
                "event_list": [{"title": "活动"}],
                "catalog_list": [{"title": "目录"}],
                "comment_list": [{"title": "评论"}],
                "author_info": {"id": "author-info"},
                "book_info": {"id": "book-info"},
                "widget_config": {"id": "widget-config"},
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v149_teen_service_external_and_entertainment_paths_return_empty_list(self):
        categories = (
            "teen",
            "teenager",
            "youth",
            "minor",
            "student",
            "parent",
            "guardian",
            "setting",
            "settings",
            "feedback",
            "service",
            "customer",
            "help",
            "about",
            "contact",
            "update",
            "upgrade",
            "rating",
            "webview",
            "web_view",
            "h5",
            "browser",
            "external",
            "sdk",
            "mini_program",
            "miniprogram",
            "interactive",
            "full_screen",
            "fullscreen",
            "theater",
            "cinema",
            "movie",
            "film",
            "tv",
            "episode",
            "series",
            "playlet",
            "category",
            "channel",
            "tab",
            "nav",
            "navigation",
            "menu",
            "keyword",
            "query",
            "shortcut",
            "shortcuts",
            "app_icon",
            "icon_badge",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        paths = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ]
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        protected_paths = (
            "teen_config",
            "teen_mode",
            "teen_mode_config",
            "minor_config",
            "student_info",
            "parent_info",
            "guardian_info",
            "setting_config",
            "settings_config",
            "settings_list",
            "feedback_config",
            "feedback_list",
            "service_config",
            "service_page",
            "customer_config",
            "help_config",
            "help_page",
            "about_config",
            "about_page",
            "contact_config",
            "update_config",
            "update_info",
            "upgrade_config",
            "rating_config",
            "webview_config",
            "web_view_config",
            "h5_config",
            "browser_config",
            "external_config",
            "sdk_config",
            "mini_program_config",
            "miniprogram_config",
            "interactive_config",
            "full_screen_config",
            "theater_config",
            "cinema_config",
            "movie_config",
            "film_config",
            "tv_config",
            "episode_list",
            "series_list",
            "playlet_config",
            "category_list",
            "category_config",
            "channel_list",
            "channel_config",
            "tab_list",
            "tab_config",
            "nav_list",
            "nav_config",
            "navigation_list",
            "menu_list",
            "menu_config",
            "keyword_config",
            "keyword_list",
            "query_config",
            "shortcut_list",
            "shortcut_config",
            "app_icon_config",
            "icon_badge_config",
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "campaign_config",
            "catalog_list",
            "comment_list",
        )
        protected_results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://reading.snssdk.com/reading/reader/" + path}}
                for path in protected_paths
            ],
        )
        for path, result in zip(protected_paths, protected_results):
            self.assertEqual(_done(result), {}, path)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "teen_config": {"id": "teen-config"},
                        "teen_mode_config": {"id": "teen-mode-config"},
                        "setting_config": {"id": "setting-config"},
                        "service_page": {"id": "service-page"},
                        "update_info": {"id": "update-info"},
                        "webview_config": {"id": "webview-config"},
                        "category_list": [{"title": "分类"}],
                        "episode_list": [{"title": "剧集"}],
                        "pay_config": {"id": "pay-config"},
                        "teen_banner": {"title": "青少年横幅广告"},
                        "movie_popup": {"title": "电影弹窗广告"},
                        "tab_popup": {"title": "标签弹窗广告"},
                        "iconBadgeBanner": {"title": "角标广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/page/teen_banner",
                    "https://reading.snssdk.com/reading/commerceapi/category_popup",
                    "https://reading.snssdk.com/reading/reader/movie_popup",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            for key in (
                "teen_banner",
                "movie_popup",
                "tab_popup",
                "iconBadgeBanner",
            ):
                self.assertNotIn(key, payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["teen_config"], {"id": "teen-config"})
            self.assertEqual(payload["teen_mode_config"], {"id": "teen-mode-config"})
            self.assertEqual(payload["setting_config"], {"id": "setting-config"})
            self.assertEqual(payload["service_page"], {"id": "service-page"})
            self.assertEqual(payload["update_info"], {"id": "update-info"})
            self.assertEqual(payload["webview_config"], {"id": "webview-config"})
            self.assertEqual(payload["category_list"], [{"title": "分类"}])
            self.assertEqual(payload["episode_list"], [{"title": "剧集"}])
            self.assertEqual(payload["pay_config"], {"id": "pay-config"})

    def test_reader_v149_teen_service_external_and_entertainment_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        categories = (
            "teen",
            "teenager",
            "youth",
            "minor",
            "student",
            "parent",
            "guardian",
            "setting",
            "settings",
            "feedback",
            "service",
            "customer",
            "help",
            "about",
            "contact",
            "update",
            "upgrade",
            "rating",
            "webview",
            "web_view",
            "h5",
            "browser",
            "external",
            "sdk",
            "mini_program",
            "miniprogram",
            "interactive",
            "full_screen",
            "fullscreen",
            "theater",
            "cinema",
            "movie",
            "film",
            "tv",
            "episode",
            "series",
            "playlet",
            "category",
            "channel",
            "tab",
            "nav",
            "navigation",
            "menu",
            "keyword",
            "query",
            "shortcut",
            "shortcuts",
            "app_icon",
            "icon_badge",
        )
        removed_keys = [
            category + "_" + suffix
            for category in categories
            for suffix in ("ad", "banner", "popup", "float", "task", "ball")
        ]
        removed_keys += [
            "teenBanner",
            "minorPopup",
            "settingFloat",
            "serviceAd",
            "updatePopup",
            "webviewBanner",
            "miniProgramPopup",
            "fullScreenBanner",
            "theaterAd",
            "moviePopup",
            "episodeFloat",
            "categoryBanner",
            "tabPopup",
            "shortcutAd",
            "iconBadgeBanner",
            "SDKPopup",
            "H5Banner",
            "webViewPopup",
        ]
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "teen_banner_show": True,
            "teenPopupShow": True,
            "minor_popup_show": True,
            "updateFloatShow": True,
            "moviePopupShow": True,
            "webview_banner_show": True,
            "tabPopupShow": True,
        }
        preserved = {
            "teen_config": {"id": "teen-config"},
            "teen_mode": {"id": "teen-mode"},
            "teen_mode_config": {"id": "teen-mode-config"},
            "minor_config": {"id": "minor-config"},
            "student_info": {"id": "student-info"},
            "parent_info": {"id": "parent-info"},
            "guardian_info": {"id": "guardian-info"},
            "setting_config": {"id": "setting-config"},
            "settings_config": {"id": "settings-config"},
            "settings_list": [{"title": "设置项"}],
            "feedback_config": {"id": "feedback-config"},
            "feedback_list": [{"title": "反馈"}],
            "service_config": {"id": "service-config"},
            "service_page": {"id": "service-page"},
            "customer_config": {"id": "customer-config"},
            "help_config": {"id": "help-config"},
            "help_page": {"id": "help-page"},
            "about_config": {"id": "about-config"},
            "about_page": {"id": "about-page"},
            "contact_config": {"id": "contact-config"},
            "update_config": {"id": "update-config"},
            "update_info": {"id": "update-info"},
            "upgrade_config": {"id": "upgrade-config"},
            "rating_config": {"id": "rating-config"},
            "webview_config": {"id": "webview-config"},
            "web_view_config": {"id": "web-view-config"},
            "h5_config": {"id": "h5-config"},
            "browser_config": {"id": "browser-config"},
            "external_config": {"id": "external-config"},
            "sdk_config": {"id": "sdk-config"},
            "mini_program_config": {"id": "mini-program-config"},
            "miniprogram_config": {"id": "miniprogram-config"},
            "interactive_config": {"id": "interactive-config"},
            "full_screen_config": {"id": "full-screen-config"},
            "theater_config": {"id": "theater-config"},
            "cinema_config": {"id": "cinema-config"},
            "movie_config": {"id": "movie-config"},
            "film_config": {"id": "film-config"},
            "tv_config": {"id": "tv-config"},
            "episode_list": [{"title": "剧集"}],
            "series_list": [{"title": "系列"}],
            "playlet_config": {"id": "playlet-config"},
            "category_list": [{"title": "分类"}],
            "category_config": {"id": "category-config"},
            "channel_list": [{"title": "频道"}],
            "channel_config": {"id": "channel-config"},
            "tab_list": [{"title": "标签"}],
            "tab_config": {"id": "tab-config"},
            "nav_list": [{"title": "导航"}],
            "nav_config": {"id": "nav-config"},
            "navigation_list": [{"title": "导航列表"}],
            "menu_list": [{"title": "菜单"}],
            "menu_config": {"id": "menu-config"},
            "keyword_config": {"id": "keyword-config"},
            "keyword_list": [{"title": "关键词"}],
            "query_config": {"id": "query-config"},
            "shortcut_list": [{"title": "快捷方式"}],
            "shortcut_config": {"id": "shortcut-config"},
            "app_icon_config": {"id": "app-icon-config"},
            "icon_badge_config": {"id": "icon-badge-config"},
            "pay_config": {"id": "pay-config"},
            "payment_config": {"id": "payment-config"},
            "order_config": {"id": "order-config"},
            "order_list": [{"title": "订单"}],
            "wallet_config": {"id": "wallet-config"},
            "recharge_config": {"id": "recharge-config"},
            "cashier_config": {"id": "cashier-config"},
            "subscription_config": {"id": "subscription-config"},
            "category_list": [{"title": "分类"}],
            "activity_center": {"title": "普通活动中心"},
            "invite_friend": {"title": "普通邀请"},
            "listen_config": {"id": "listen-config"},
            "share_config": {"id": "share-config"},
            "product_card": {"id": "product"},
            "member_card": {"id": "member"},
            "gold_balance": 12,
            "task_card": {"id": "task"},
            "vip_card": {"id": "vip"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "teen_banner", "title": "青少年横幅广告"},
                {"type": "movie_popup", "title": "电影弹窗广告"},
                {"type": "tab_popup", "title": "标签弹窗广告"},
                {"type": "category_list", "title": "分类列表"},
                {"type": "episode_list", "title": "剧集列表"},
                {"type": "teen_mode", "title": "青少年模式"},
                {"type": "setting_config", "title": "设置"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "category_list", "title": "分类列表"},
                {"type": "episode_list", "title": "剧集列表"},
                {"type": "teen_mode", "title": "青少年模式"},
                {"type": "setting_config", "title": "设置"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        protected_solo = [
            "teen_config",
            "teen_mode",
            "teen_mode_config",
            "minor_config",
            "setting_config",
            "service_config",
            "service_page",
            "update_config",
            "update_info",
            "webview_config",
            "category_list",
            "episode_list",
            "tab_config",
            "menu_config",
            "shortcut_list",
            "icon_badge_config",
            "pay_config",
            "payment_config",
            "order_list",
            "wallet_config",
            "activity_center",
            "invite_friend",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v149_teen_service_external_and_entertainment_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "teenPopup",
            "teenFloat",
            "minorDialog",
            "settingPopup",
            "serviceFloat",
            "updatePopup",
            "updateFloat",
            "webViewPopup",
            "webviewPopup",
            "h5Popup",
            "browserFloat",
            "sdkPopup",
            "miniProgramPopup",
            "fullScreenPopup",
            "theaterPopup",
            "movieFloat",
            "episodePopup",
            "categoryFloat",
            "tabPopup",
            "shortcutFloat",
            "iconBadgePopup",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "teenPopupShow": True,
                "teen_popup_show": True,
                "updateFloatShow": True,
                "moviePopupShow": True,
                "categoryPopupShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "teenPopupShow",
            "teen_popup_show",
            "updateFloatShow",
            "moviePopupShow",
            "categoryPopupShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "teen_config": {"id": "teen-config"},
                "teen_mode": {"id": "teen-mode"},
                "setting_config": {"id": "setting-config"},
                "service_page": {"id": "service-page"},
                "update_info": {"id": "update-info"},
                "webview_config": {"id": "webview-config"},
                "category_list": [{"title": "分类"}],
                "episode_list": [{"title": "剧集"}],
                "pay_config": {"id": "pay-config"},
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v150_floating_reader_ai_entertainment_and_game_paths_return_empty_list(self):
        categories = (
            "shake",
            "twist",
            "tilt",
            "rotate",
            "gyro",
            "motion",
            "swipe",
            "insert_screen",
            "insert",
            "startup",
            "launch",
            "boot",
            "cold_start",
            "warm_start",
            "hot_start",
            "open_screen",
            "half_screen",
            "pip",
            "mini_player",
            "floating_button",
            "floating_ball",
            "float_button",
            "font",
            "fonts",
            "theme",
            "skin",
            "background",
            "brightness",
            "night_mode",
            "eye_care",
            "reader_theme",
            "reading_theme",
            "page_turn",
            "turn_page",
            "chapter_comment",
            "paragraph_comment",
            "chapter_recommend",
            "end_recommend",
            "music",
            "song",
            "radio",
            "fm",
            "mv",
            "playlist",
            "album",
            "comic",
            "comics",
            "manhua",
            "manga",
            "animation",
            "cartoon",
            "story",
            "stories",
            "ai",
            "ai_assistant",
            "ai_chat",
            "ai_ask",
            "ai_summary",
            "ai_search",
            "ai_voice",
            "ai_writer",
            "ai_creation",
            "ai_tool",
            "game",
            "games",
            "mini_game",
            "mini_games",
            "cloud_game",
            "cloud_play",
            "kids",
            "children",
            "child",
            "elder",
            "senior",
            "sports",
            "news",
            "history",
            "science",
            "education",
            "knowledge",
            "course",
            "class",
            "learn",
            "study",
            "plugin",
            "extension",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        paths = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ]
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        protected_paths = (
            "shake_config",
            "sensor_config",
            "half_screen_config",
            "pip_config",
            "mini_player_config",
            "floating_button_config",
            "font_config",
            "fonts_config",
            "theme_config",
            "theme_list",
            "skin_config",
            "background_config",
            "brightness_config",
            "night_mode_config",
            "eye_care_config",
            "page_turn_config",
            "chapter_comment_config",
            "paragraph_comment_config",
            "chapter_comment_list",
            "paragraph_comment_list",
            "ai_config",
            "ai_assistant_config",
            "ai_chat_config",
            "ai_summary_config",
            "ai_search_config",
            "ai_voice_config",
            "ai_writer_config",
            "music_config",
            "music_list",
            "song_list",
            "playlist_config",
            "album_list",
            "comic_config",
            "comics_config",
            "manhua_config",
            "story_config",
            "story_list",
            "game_config",
            "mini_game_config",
            "cloud_game_config",
            "kids_config",
            "elder_config",
            "sports_config",
            "news_config",
            "education_config",
            "course_list",
            "class_list",
            "study_config",
            "plugin_config",
            "extension_config",
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
        )
        protected_results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://reading.snssdk.com/reading/reader/" + path}}
                for path in protected_paths
            ],
        )
        for path, result in zip(protected_paths, protected_results):
            self.assertEqual(_done(result), {}, path)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "theme_config": {"id": "theme-config"},
                        "ai_search_config": {"id": "ai-search-config"},
                        "game_config": {"id": "game-config"},
                        "pay_config": {"id": "pay-config"},
                        "shake_banner": {"title": "摇一摇广告"},
                        "half_screen_popup": {"title": "半屏弹窗广告"},
                        "aiChatPopup": {"title": "AI 对话弹窗"},
                        "musicPopup": {"title": "音乐推广弹窗"},
                        "gameBanner": {"title": "游戏横幅广告"},
                        "studyPopup": {"title": "学习弹窗广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/page/shake_banner",
                    "https://reading.snssdk.com/reading/commerceapi/music_popup",
                    "https://reading.snssdk.com/reading/reader/ai_chat_popup",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            for key in (
                "shake_banner",
                "half_screen_popup",
                "aiChatPopup",
                "musicPopup",
                "gameBanner",
                "studyPopup",
            ):
                self.assertNotIn(key, payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["theme_config"], {"id": "theme-config"})
            self.assertEqual(payload["ai_search_config"], {"id": "ai-search-config"})
            self.assertEqual(payload["game_config"], {"id": "game-config"})
            self.assertEqual(payload["pay_config"], {"id": "pay-config"})

    def test_reader_v150_floating_reader_ai_entertainment_and_game_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        categories = (
            "shake",
            "twist",
            "tilt",
            "rotate",
            "gyro",
            "motion",
            "swipe",
            "insert_screen",
            "insert",
            "startup",
            "launch",
            "boot",
            "cold_start",
            "warm_start",
            "hot_start",
            "open_screen",
            "half_screen",
            "pip",
            "mini_player",
            "floating_button",
            "floating_ball",
            "float_button",
            "font",
            "fonts",
            "theme",
            "skin",
            "background",
            "brightness",
            "night_mode",
            "eye_care",
            "reader_theme",
            "reading_theme",
            "page_turn",
            "turn_page",
            "chapter_comment",
            "paragraph_comment",
            "chapter_recommend",
            "end_recommend",
            "music",
            "song",
            "radio",
            "fm",
            "mv",
            "playlist",
            "album",
            "comic",
            "comics",
            "manhua",
            "manga",
            "animation",
            "cartoon",
            "story",
            "stories",
            "ai",
            "ai_assistant",
            "ai_chat",
            "ai_ask",
            "ai_summary",
            "ai_search",
            "ai_voice",
            "ai_writer",
            "ai_creation",
            "ai_tool",
            "game",
            "games",
            "mini_game",
            "mini_games",
            "cloud_game",
            "cloud_play",
            "kids",
            "children",
            "child",
            "elder",
            "senior",
            "sports",
            "news",
            "history",
            "science",
            "education",
            "knowledge",
            "course",
            "class",
            "learn",
            "study",
            "plugin",
            "extension",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        removed_keys = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ] + [
            "shakeBanner",
            "insertScreenPopup",
            "halfScreenBanner",
            "miniPlayerFloat",
            "pageTurnPopup",
            "chapterCommentBanner",
            "aiAssistantBanner",
            "aiChatPopup",
            "AIAssistantBanner",
            "musicPopup",
            "comicBanner",
            "storyPopup",
            "gameBanner",
            "miniGamePopup",
            "sportsBanner",
            "studyPopup",
            "pluginBanner",
            "readerThemeBanner",
            "floatingButtonBanner",
        ]
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "shake_banner_show": True,
            "shakePopupShow": True,
            "ai_chat_popup_show": True,
            "musicPopupShow": True,
            "gameBannerShow": True,
            "studyPopupShow": True,
        }
        preserved = {
            "shake_config": {"title": "功能字段"},
            "sensor_config": {"title": "功能字段"},
            "half_screen_config": {"title": "功能字段"},
            "pip_config": {"title": "功能字段"},
            "mini_player_config": {"title": "功能字段"},
            "floating_button_config": {"title": "功能字段"},
            "font_config": {"title": "功能字段"},
            "fonts_config": {"title": "功能字段"},
            "theme_config": {"title": "功能字段"},
            "theme_list": {"title": "功能字段"},
            "skin_config": {"title": "功能字段"},
            "background_config": {"title": "功能字段"},
            "brightness_config": {"title": "功能字段"},
            "night_mode_config": {"title": "功能字段"},
            "eye_care_config": {"title": "功能字段"},
            "page_turn_config": {"title": "功能字段"},
            "chapter_comment_config": {"title": "功能字段"},
            "paragraph_comment_config": {"title": "功能字段"},
            "chapter_comment_list": {"title": "功能字段"},
            "paragraph_comment_list": {"title": "功能字段"},
            "ai_config": {"title": "功能字段"},
            "ai_assistant_config": {"title": "功能字段"},
            "ai_chat_config": {"title": "功能字段"},
            "ai_summary_config": {"title": "功能字段"},
            "ai_search_config": {"title": "功能字段"},
            "ai_voice_config": {"title": "功能字段"},
            "ai_writer_config": {"title": "功能字段"},
            "music_config": {"title": "功能字段"},
            "music_list": {"title": "功能字段"},
            "song_list": {"title": "功能字段"},
            "playlist_config": {"title": "功能字段"},
            "album_list": {"title": "功能字段"},
            "comic_config": {"title": "功能字段"},
            "comics_config": {"title": "功能字段"},
            "manhua_config": {"title": "功能字段"},
            "story_config": {"title": "功能字段"},
            "story_list": {"title": "功能字段"},
            "game_config": {"title": "功能字段"},
            "mini_game_config": {"title": "功能字段"},
            "cloud_game_config": {"title": "功能字段"},
            "kids_config": {"title": "功能字段"},
            "elder_config": {"title": "功能字段"},
            "sports_config": {"title": "功能字段"},
            "news_config": {"title": "功能字段"},
            "education_config": {"title": "功能字段"},
            "course_list": {"title": "功能字段"},
            "class_list": {"title": "功能字段"},
            "study_config": {"title": "功能字段"},
            "plugin_config": {"title": "功能字段"},
            "extension_config": {"title": "功能字段"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "shake_ad", "title": "摇一摇广告"},
                {"type": "ai_chat_popup", "title": "AI 对话弹窗"},
                {"type": "music_popup", "title": "音乐弹窗"},
                {"type": "page_turn_config", "title": "翻页设置"},
                {"type": "theme_config", "title": "阅读主题"},
                {"type": "ai_search_config", "title": "AI 搜索"},
                {"type": "game_config", "title": "游戏功能"},
                {"type": "paragraph_comment_list", "title": "段评列表"},
                {"type": "story_list", "title": "故事列表"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "page_turn_config", "title": "翻页设置"},
                {"type": "theme_config", "title": "阅读主题"},
                {"type": "ai_search_config", "title": "AI 搜索"},
                {"type": "game_config", "title": "游戏功能"},
                {"type": "paragraph_comment_list", "title": "段评列表"},
                {"type": "story_list", "title": "故事列表"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        protected_solo = [
            "shake_config",
            "sensor_config",
            "half_screen_config",
            "pip_config",
            "mini_player_config",
            "floating_button_config",
            "font_config",
            "fonts_config",
            "theme_config",
            "theme_list",
            "skin_config",
            "background_config",
            "brightness_config",
            "night_mode_config",
            "eye_care_config",
            "page_turn_config",
            "chapter_comment_config",
            "paragraph_comment_config",
            "chapter_comment_list",
            "paragraph_comment_list",
            "ai_config",
            "ai_assistant_config",
            "ai_chat_config",
            "ai_summary_config",
            "ai_search_config",
            "ai_voice_config",
            "ai_writer_config",
            "music_config",
            "music_list",
            "song_list",
            "playlist_config",
            "album_list",
            "comic_config",
            "comics_config",
            "manhua_config",
            "story_config",
            "story_list",
            "game_config",
            "mini_game_config",
            "cloud_game_config",
            "kids_config",
            "elder_config",
            "sports_config",
            "news_config",
            "education_config",
            "course_list",
            "class_list",
            "study_config",
            "plugin_config",
            "extension_config",
            "pay_config",
            "payment_config",
            "order_list",
            "wallet_config",
            "activity_center",
            "invite_friend",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v150_floating_reader_ai_entertainment_and_game_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "shakePopup",
            "themeFloat",
            "floatingButtonPopup",
            "insertScreenPopup",
            "miniPlayerPopup",
            "pageTurnPopup",
            "chapterCommentPopup",
            "aiAssistantPopup",
            "AIAssistantPopup",
            "aiChatPopup",
            "musicPopup",
            "comicPopup",
            "storyPopup",
            "gamePopup",
            "miniGamePopup",
            "kidsPopup",
            "sportsPopup",
            "studyPopup",
            "pluginPopup",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "shakePopupShow": True,
                "shake_popup_show": True,
                "aiChatPopupShow": True,
                "musicPopupShow": True,
                "pageTurnPopupShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "shakePopupShow",
            "shake_popup_show",
            "aiChatPopupShow",
            "musicPopupShow",
            "pageTurnPopupShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "theme_config": {"id": "theme-config"},
                "ai_search_config": {"id": "ai-search-config"},
                "story_list": [{"title": "故事"}],
                "game_config": {"id": "game-config"},
                "pay_config": {"id": "pay-config"},
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reading_promo_v151_ad_platform_paths_return_empty_list(self):
        categories = (
            "gdt",
            "ks",
            "kuaishou",
            "baidu",
            "mobads",
            "mob_ads",
            "sigmob",
            "mintegral",
            "applovin",
            "app_lovin",
            "unity",
            "unityads",
            "unity_ads",
            "vungle",
            "inmobi",
            "chartboost",
            "ironsource",
            "iron_source",
            "fyber",
            "adcolony",
            "tapjoy",
            "admob",
            "doubleclick",
            "double_click",
            "adsense",
            "ad_sense",
            "admanager",
            "ad_manager",
            "adx",
            "ssp",
            "dsp",
            "rtb",
            "mediation",
            "waterfall",
            "bidding",
            "adnetwork",
            "ad_network",
            "ad_channel",
            "bytedance",
            "toutiao",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        paths = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ]
        prefixes = (
            "https://reading.snssdk.com/reading/reader/",
            "https://reading.snssdk.com/reading/commerceapi/",
            "https://reading.snssdk.com/reading/",
            "https://reading.snssdk.com/reading/reader/page/",
        )
        urls = [prefix + path + "?x=1" for prefix in prefixes for path in paths]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": url}} for url in urls]
        )
        for result in results:
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"])

        disabled = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": urls[index]}, "argument": {"empty_ad_sdk": 0}}
                for index in (0, len(paths), len(paths) * 2, len(urls) - 1)
            ],
        )
        for result in disabled:
            self.assertEqual(_done(result), {})
            self.assertIsNone(result["error"])

        protected_paths = (
            "gdt_config",
            "ks_config",
            "kuaishou_config",
            "baidu_config",
            "mobads_config",
            "mob_ads_config",
            "sigmob_config",
            "mintegral_config",
            "applovin_config",
            "app_lovin_config",
            "unity_config",
            "unityads_config",
            "vungle_config",
            "inmobi_config",
            "chartboost_config",
            "ironsource_config",
            "iron_source_config",
            "fyber_config",
            "adcolony_config",
            "tapjoy_config",
            "admob_config",
            "doubleclick_config",
            "double_click_config",
            "adsense_config",
            "ad_sense_config",
            "admanager_config",
            "ad_manager_config",
            "adx_config",
            "ssp_config",
            "dsp_config",
            "rtb_config",
            "mediation_config",
            "waterfall_config",
            "bidding_config",
            "adnetwork_config",
            "ad_network_config",
            "bytedance_config",
            "toutiao_config",
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
        )
        protected_results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": "https://reading.snssdk.com/reading/reader/" + path}}
                for path in protected_paths
            ],
        )
        for path, result in zip(protected_paths, protected_results):
            self.assertEqual(_done(result), {}, path)

        context_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正常正文",
                        "gdt_config": {"id": "gdt-config"},
                        "app_lovin_config": {"id": "app-lovin-config"},
                        "pay_config": {"id": "pay-config"},
                        "gdt_banner": {"title": "优量汇横幅广告"},
                        "ksPopup": {"title": "快手联盟弹窗"},
                        "mintegral_float": {"title": "Mintegral 浮层广告"},
                        "appLovinPopup": {"title": "AppLovin 弹窗"},
                        "unityAdsPopup": {"title": "Unity Ads 弹窗"},
                        "ironSourceBanner": {"title": "IronSource 横幅广告"},
                        "doubleClickPopup": {"title": "DoubleClick 弹窗"},
                        "bytedanceBanner": {"title": "字节广告"},
                        "toutiaoPopup": {"title": "头条广告"},
                    },
                    argument={
                        "clean_api": 1,
                        "empty_ad_sdk": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
                for url in (
                    "https://reading.snssdk.com/reading/reader/page/gdt_banner",
                    "https://reading.snssdk.com/reading/commerceapi/ks_popup",
                    "https://reading.snssdk.com/reading/reader/appLovinPopup",
                )
            ],
        )
        for result in context_results:
            payload = _json_body(_done(result))
            for key in (
                "gdt_banner",
                "ksPopup",
                "mintegral_float",
                "appLovinPopup",
                "unityAdsPopup",
                "ironSourceBanner",
                "doubleClickPopup",
                "bytedanceBanner",
                "toutiaoPopup",
            ):
                self.assertNotIn(key, payload)
            self.assertEqual(payload["content"], "正常正文")
            self.assertEqual(payload["gdt_config"], {"id": "gdt-config"})
            self.assertEqual(payload["app_lovin_config"], {"id": "app-lovin-config"})
            self.assertEqual(payload["pay_config"], {"id": "pay-config"})

        camel_only = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正常正文",
            "gdtBanner": {"title": "优量汇横幅广告"},
            "ksPopup": {"title": "快手联盟弹窗"},
            "mintegralFloat": {"title": "Mintegral 浮层广告"},
            "appLovinPopup": {"title": "AppLovin 弹窗"},
            "unityAdsPopup": {"title": "Unity Ads 弹窗"},
            "ironSourceFloat": {"title": "IronSource 浮层广告"},
            "doubleClickPopup": {"title": "DoubleClick 弹窗"},
            "adNetworkBanner": {"title": "广告网络横幅"},
            "bytedancePopup": {"title": "字节广告"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config",
                    camel_only,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in camel_only:
            if key not in ("book_id", "chapter_id", "content"):
                self.assertNotIn(key, payload)
        self.assertEqual(payload["content"], "正常正文")

    def test_reader_v151_ad_platform_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/reader_config"
        categories = (
            "gdt",
            "ks",
            "kuaishou",
            "baidu",
            "mobads",
            "mob_ads",
            "sigmob",
            "mintegral",
            "applovin",
            "app_lovin",
            "unity",
            "unityads",
            "unity_ads",
            "vungle",
            "inmobi",
            "chartboost",
            "ironsource",
            "iron_source",
            "fyber",
            "adcolony",
            "tapjoy",
            "admob",
            "doubleclick",
            "double_click",
            "adsense",
            "ad_sense",
            "admanager",
            "ad_manager",
            "adx",
            "ssp",
            "dsp",
            "rtb",
            "mediation",
            "waterfall",
            "bidding",
            "adnetwork",
            "ad_network",
            "ad_channel",
            "bytedance",
            "toutiao",
        )
        suffixes = ("ad", "banner", "popup", "float", "task", "ball")
        removed_keys = [
            category + "_" + suffix
            for category in categories
            for suffix in suffixes
        ] + [
            "gdtBanner",
            "ksPopup",
            "mintegralFloat",
            "appLovinPopup",
            "unityAdsPopup",
            "ironSourceBanner",
            "doubleClickPopup",
            "adsenseBanner",
            "adManagerPopup",
            "adNetworkBanner",
            "bytedancePopup",
            "toutiaoFloat",
            "mobAdsPopup",
        ]
        removed = {key: {"title": "推广"} for key in removed_keys}
        switches = {
            "gdtPopupShow": True,
            "ks_popup_show": True,
            "mintegral_banner_show": True,
            "appLovinPopupShow": True,
            "bytedanceBannerShow": True,
            "toutiaoPopupShow": True,
        }
        preserved = {
            "gdt_config": {"title": "功能字段"},
            "ks_config": {"title": "功能字段"},
            "kuaishou_config": {"title": "功能字段"},
            "baidu_config": {"title": "功能字段"},
            "mobads_config": {"title": "功能字段"},
            "mob_ads_config": {"title": "功能字段"},
            "sigmob_config": {"title": "功能字段"},
            "mintegral_config": {"title": "功能字段"},
            "applovin_config": {"title": "功能字段"},
            "app_lovin_config": {"title": "功能字段"},
            "unity_config": {"title": "功能字段"},
            "unityads_config": {"title": "功能字段"},
            "vungle_config": {"title": "功能字段"},
            "inmobi_config": {"title": "功能字段"},
            "chartboost_config": {"title": "功能字段"},
            "ironsource_config": {"title": "功能字段"},
            "iron_source_config": {"title": "功能字段"},
            "fyber_config": {"title": "功能字段"},
            "adcolony_config": {"title": "功能字段"},
            "tapjoy_config": {"title": "功能字段"},
            "admob_config": {"title": "功能字段"},
            "doubleclick_config": {"title": "功能字段"},
            "double_click_config": {"title": "功能字段"},
            "adsense_config": {"title": "功能字段"},
            "ad_sense_config": {"title": "功能字段"},
            "admanager_config": {"title": "功能字段"},
            "ad_manager_config": {"title": "功能字段"},
            "adx_config": {"title": "功能字段"},
            "ssp_config": {"title": "功能字段"},
            "dsp_config": {"title": "功能字段"},
            "rtb_config": {"title": "功能字段"},
            "mediation_config": {"title": "功能字段"},
            "waterfall_config": {"title": "功能字段"},
            "bidding_config": {"title": "功能字段"},
            "adnetwork_config": {"title": "功能字段"},
            "ad_network_config": {"title": "功能字段"},
            "bytedance_config": {"title": "功能字段"},
            "toutiao_config": {"title": "功能字段"},
            "pay_config": {"id": "pay-config"},
            "activity_center": {"title": "普通活动中心"},
            "invite_friend": {"title": "普通邀请"},
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "paragraphs": [{"type": "paragraph", "text": "正文"}],
            "elements": [
                {"type": "paragraph", "text": "正文一"},
                {"type": "gdt_banner", "title": "优量汇横幅广告"},
                {"type": "appLovinPopup", "title": "AppLovin 弹窗"},
                {"type": "gdt_config", "title": "优量汇配置"},
                {"type": "app_lovin_config", "title": "AppLovin 配置"},
                {"type": "pay_config", "title": "支付配置"},
                {"type": "paragraph", "text": "正文二"},
            ],
        }
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_keys:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)
        self.assertEqual(
            payload["elements"],
            [
                {"type": "paragraph", "text": "正文一"},
                {"type": "gdt_config", "title": "优量汇配置"},
                {"type": "app_lovin_config", "title": "AppLovin 配置"},
                {"type": "pay_config", "title": "支付配置"},
                {"type": "paragraph", "text": "正文二"},
            ],
        )

        protected_solo = [
            "gdt_config",
            "ks_config",
            "kuaishou_config",
            "baidu_config",
            "mobads_config",
            "mob_ads_config",
            "sigmob_config",
            "mintegral_config",
            "applovin_config",
            "app_lovin_config",
            "unity_config",
            "unityads_config",
            "vungle_config",
            "inmobi_config",
            "chartboost_config",
            "ironsource_config",
            "iron_source_config",
            "fyber_config",
            "adcolony_config",
            "tapjoy_config",
            "admob_config",
            "doubleclick_config",
            "double_click_config",
            "adsense_config",
            "ad_sense_config",
            "admanager_config",
            "ad_manager_config",
            "adx_config",
            "ssp_config",
            "dsp_config",
            "rtb_config",
            "mediation_config",
            "waterfall_config",
            "bidding_config",
            "adnetwork_config",
            "ad_network_config",
            "bytedance_config",
            "toutiao_config",
            "pay_config",
            "payment_config",
            "order_list",
            "wallet_config",
            "activity_center",
            "invite_friend",
        ]
        protected_results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        key: {"title": "功能字段"},
                    },
                    argument={"clean_api": 1, "popup_clean": 0, "drama_clean": 0},
                )
                for key in protected_solo
            ],
        )
        for key, result in zip(protected_solo, protected_results):
            self.assertEqual(_done(result), {}, key)

    def test_dynamic_popup_v151_ad_platform_categories(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_keys = [
            "gdtPopup",
            "ksFloat",
            "kuaishouDialog",
            "baiduPopup",
            "mobAdsFloat",
            "sigmobPopup",
            "mintegralFloat",
            "appLovinPopup",
            "unityAdsPopup",
            "vunglePopup",
            "inmobiFloat",
            "chartboostPopup",
            "ironSourceFloat",
            "fyberPopup",
            "adcolonyFloat",
            "tapjoyPopup",
            "admobPopup",
            "doubleClickPopup",
            "adsenseFloat",
            "adManagerPopup",
            "adxFloat",
            "mediationPopup",
            "waterfallFloat",
            "biddingPopup",
            "adNetworkPopup",
            "bytedancePopup",
            "toutiaoFloat",
        ]
        body = {key: {"title": "推广弹窗"} for key in popup_keys}
        body.update(
            {
                "gdtPopupShow": True,
                "ks_popup_show": True,
                "appLovinPopupShow": True,
                "bytedancePopupShow": True,
                "toutiaoFloatShow": True,
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload)
        for key in (
            "gdtPopupShow",
            "ks_popup_show",
            "appLovinPopupShow",
            "bytedancePopupShow",
            "toutiaoFloatShow",
        ):
            self.assertIs(payload.get(key), False)

        preserved_body = {key: {"title": "普通界面"} for key in popup_keys}
        preserved_body.update(
            {
                "gdt_config": {"id": "gdt-config"},
                "app_lovin_config": {"id": "app-lovin-config"},
                "pay_config": {"id": "pay-config"},
                "activity_center": {"title": "普通活动中心"},
                "invite_friend": {"title": "普通邀请"},
            }
        )
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    preserved_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reader_v152_non_reader_ad_platform_fields_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/splash_config"
        categories = (
            "gdt",
            "ks",
            "kuaishou",
            "baidu",
            "mobads",
            "mob_ads",
            "sigmob",
            "mintegral",
            "applovin",
            "app_lovin",
            "unity",
            "unityads",
            "unity_ads",
            "vungle",
            "inmobi",
            "chartboost",
            "ironsource",
            "iron_source",
            "fyber",
            "adcolony",
            "tapjoy",
            "admob",
            "doubleclick",
            "double_click",
            "adsense",
            "ad_sense",
            "admanager",
            "ad_manager",
            "adx",
            "ssp",
            "dsp",
            "rtb",
            "mediation",
            "waterfall",
            "bidding",
            "adnetwork",
            "ad_network",
            "ad_channel",
            "bytedance",
            "toutiao",
        )
        suffixes = ("ad", "banner", "card", "task")
        removed = {
            category + "_" + suffix: {"title": "推广"}
            for category in categories
            for suffix in suffixes
        }
        switches = {
            "gdtPopupShow": True,
            "ks_popup_show": True,
            "mintegral_banner_show": True,
            "appLovinPopupShow": True,
            "bytedanceBannerShow": True,
            "toutiaoPopupShow": True,
        }
        preserved = {
            "gdt_config": {"id": "gdt-config"},
            "ks_config": {"id": "ks-config"},
            "kuaishou_config": {"id": "kuaishou-config"},
            "unityads_config": {"id": "unityads-config"},
            "app_lovin_config": {"id": "app-lovin-config"},
            "pay_config": {"id": "pay-config"},
            "activity_center": {"title": "普通活动中心"},
            "invite_friend": {"title": "普通邀请"},
            "gdt_login_popup": {
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            "gdtPopup": {"title": "优量汇弹窗"},
            "ksPopup": {"title": "快手联盟弹窗"},
            "mintegralFloat": {"title": "Mintegral 浮层"},
        }
        body = {"code": 0, "title": "正常内容"}
        body.update(removed)
        body.update(switches)
        body.update(preserved)
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed:
            self.assertNotIn(key, payload)
        for key in switches:
            self.assertIs(payload.get(key), False)
        for key, value in preserved.items():
            self.assertEqual(payload.get(key), value)

        camel_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        camel_body = {
            "code": 0,
            "gdtBanner": {"title": "优量汇横幅"},
            "baiduTask": {"title": "百度任务"},
            "ksPopup": {"title": "快手联盟弹窗"},
            "mintegralFloat": {"title": "Mintegral 浮层"},
            "appLovinPopup": {"title": "AppLovin 弹窗"},
            "bytedancePopup": {"title": "字节弹窗"},
            "toutiaoFloatShow": True,
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    camel_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in ("gdtBanner", "baiduTask"):
            self.assertNotIn(key, payload)
        for key in ("ksPopup", "mintegralFloat", "appLovinPopup", "bytedancePopup"):
            self.assertEqual(payload.get(key), camel_body[key])
        self.assertIs(payload.get("toutiaoFloatShow"), False)

        popup_result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    camel_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        popup_payload = _json_body(_done(popup_result))
        for key in camel_body:
            if key == "code":
                continue
            if key == "toutiaoFloatShow":
                self.assertIs(popup_payload.get(key), False)
            else:
                self.assertNotIn(key, popup_payload)

        protected_keys = (
            "gdt_config",
            "ks_config",
            "kuaishou_config",
            "unityads_config",
            "app_lovin_config",
            "pay_config",
            "activity_center",
            "invite_friend",
        )
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    {"code": 0, key: {"id": "keep"}},
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
                for key in protected_keys
            ],
        )
        for key, result in zip(protected_keys, results):
            self.assertEqual(_done(result), {}, key)

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    camel_body,
                    argument={
                        "clean_api": 0,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reader_v154_ad_platform_type_items_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        base_items = [
            {"type": "gdt_banner", "title": "优量汇广告"},
            {"type": "baiduTask", "title": "百度任务"},
            {"type": "appLovinPopup", "title": "AppLovin 弹窗"},
            {"type": "gdtSplash", "title": "优量汇开屏"},
            {"type": "paragraph", "text": "正文"},
            {
                "type": "gdt_banner",
                "title": "登录弹窗",
                "login_url": "https://example.com/login",
            },
            {"type": "app_lovin_config", "id": "keep"},
            {"itemType": "ks_banner", "title": "快手横幅"},
            {"cardType": "appLovinPopup", "title": "AppLovin 卡片弹窗"},
            {"renderType": "adsenseFloat", "title": "AdSense 浮层"},
        ]
        body = {"code": 0, "list": base_items}
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(
            payload["list"],
            [
                {"type": "appLovinPopup", "title": "AppLovin 弹窗"},
                {"type": "gdtSplash", "title": "优量汇开屏"},
                {"type": "paragraph", "text": "正文"},
                {
                    "type": "gdt_banner",
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                },
                {"type": "app_lovin_config", "id": "keep"},
                {"cardType": "appLovinPopup", "title": "AppLovin 卡片弹窗"},
                {"renderType": "adsenseFloat", "title": "AdSense 浮层"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(
            payload["list"],
            [
                {"type": "paragraph", "text": "正文"},
                {
                    "type": "gdt_banner",
                    "title": "登录弹窗",
                    "login_url": "https://example.com/login",
                },
                {"type": "app_lovin_config", "id": "keep"},
            ],
        )

        root_items = [
            {"type": "gdt_banner", "title": "优量汇广告"},
            {"type": "paragraph", "text": "正文"},
            {"type": "baiduTask", "title": "百度任务"},
        ]
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    root_items,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            [
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 0,
                        "popup_clean": 1,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})

    def test_reader_v155_aggregation_platform_tokens_and_extended_type_keys(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        body = {
            "code": 0,
            "pangle_banner": {"title": "穿山甲横幅"},
            "gromore_ad": {"title": "GroMore 广告"},
            "toponBanner": {"title": "TopOn 横幅"},
            "takuTask": {"title": "Taku 任务"},
            "anythinkPopup": {"title": "AnyThink 弹窗"},
            "mbridge_ad": {"title": "MBridge 广告"},
            "mobvistaAd": {"title": "Mobvista 广告"},
            "klevinFloat": {"title": "Klevin 浮层"},
            "mobtech_ad": {"title": "MobTech 广告"},
            "gdt_config": {"id": "gdt-config"},
            "pay_config": {"id": "pay-config"},
            "activity_center": {"title": "普通活动中心"},
            "invite_friend": {"title": "普通邀请"},
            "unityads_config": {"id": "unityads-config"},
            "list": [
                {"elementType": "gdt_banner", "title": "元素广告"},
                {"moduleType": "topon_banner", "title": "模块广告"},
                {"styleType": "pangleBanner", "title": "样式广告"},
                {"subType": "anythinkFloat", "title": "子类浮层"},
                {"contentType": "appLovinPopup", "title": "内容弹窗"},
                {"type": "paragraph", "text": "正文"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "pangle_banner",
            "gromore_ad",
            "toponBanner",
            "takuTask",
            "mbridge_ad",
            "mobvistaAd",
            "mobtech_ad",
        ):
            self.assertNotIn(key, payload)
        for key in ("anythinkPopup", "klevinFloat"):
            self.assertEqual(payload.get(key), body[key])
        for key in (
            "gdt_config",
            "pay_config",
            "activity_center",
            "invite_friend",
            "unityads_config",
        ):
            self.assertEqual(payload.get(key), body[key])
        self.assertEqual(
            payload["list"],
            [
                {"subType": "anythinkFloat", "title": "子类浮层"},
                {"contentType": "appLovinPopup", "title": "内容弹窗"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in body:
            if key in ("code", "gdt_config", "pay_config", "activity_center", "invite_friend", "unityads_config"):
                continue
            if key == "list":
                self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])
            else:
                self.assertNotIn(key, payload)
        for key in ("gdt_config", "pay_config", "activity_center", "invite_friend", "unityads_config"):
            self.assertEqual(payload.get(key), body[key])

        urls = (
            "https://reading.snssdk.com/reading/reader/pangle_banner?x=1",
            "https://reading.snssdk.com/reading/reader/gromore_ad?x=1",
            "https://reading.snssdk.com/reading/reader/topon_banner?x=1",
            "https://reading.snssdk.com/reading/reader/taku_task?x=1",
            "https://reading.snssdk.com/reading/reader/anythink_float?x=1",
            "https://reading.snssdk.com/reading/reader/mbridge_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mobvista_popup?x=1",
            "https://reading.snssdk.com/reading/reader/klevin_ad?x=1",
            "https://reading.snssdk.com/reading/reader/mobtech_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/topon_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/gromore_popup?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/pangle_config?x=1",
            "https://reading.snssdk.com/reading/reader/gromore_config?x=1",
            "https://reading.snssdk.com/reading/reader/topon_config?x=1",
            "https://reading.snssdk.com/reading/reader/taku_config?x=1",
            "https://reading.snssdk.com/reading/reader/anythink_config?x=1",
            "https://reading.snssdk.com/reading/reader/mbridge_config?x=1",
            "https://reading.snssdk.com/reading/reader/mobvista_config?x=1",
            "https://reading.snssdk.com/reading/reader/klevin_config?x=1",
            "https://reading.snssdk.com/reading/reader/mobtech_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_v156_ad_formats_and_extended_platform_tokens(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        body = {
            "code": 0,
            "appodeal_native": {"title": "Appodeal 原生"},
            "huaweiads_banner": {"title": "华为联盟横幅"},
            "criteo_reward_video": {"title": "Criteo 激励视频"},
            "taboola_banner": {"title": "Taboola 横幅"},
            "huawei_ads_fullscreen": {"title": "华为全屏"},
            "honorads_native": {"title": "荣耀原生"},
            "oppoads_reward_video": {"title": "OPPO 激励视频"},
            "vivoads_fullscreen": {"title": "vivo 全屏"},
            "xiaomiads_banner": {"title": "小米横幅"},
            "mi_ads_rewarded": {"title": "小米激励"},
            "samsungads_video": {"title": "三星视频"},
            "yandex_ads_ad": {"title": "Yandex 广告"},
            "popup_topon": {"title": "TopOn 弹窗"},
            "dialog_criteo": {"title": "Criteo 弹窗"},
            "topon_popup": {"title": "TopOn 弹窗后缀"},
            "pangle_fullscreen": {"title": "穿山甲全屏"},
            "huawei_account_config": {"id": "huawei-account"},
            "vivo_pay_config": {"id": "vivo-pay"},
            "xiaomi_login_config": {"id": "xiaomi-login"},
            "amazon_order_config": {"id": "amazon-order"},
            "yandex_auth_config": {"id": "yandex-auth"},
            "samsung_config": {"id": "samsung-config"},
            "pay_config": {"id": "pay"},
            "activity_center": {"title": "普通活动中心"},
            "list": [
                {"type": "appodeal_native", "title": "原生类型"},
                {"type": "huawei_ads_banner", "title": "横幅类型"},
                {"type": "topon_reward_video", "title": "激励类型"},
                {"type": "pangle_fullscreen", "title": "全屏类型"},
                {"type": "popup_topon", "title": "弹窗类型"},
                {"type": "paragraph", "text": "正文"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "appodeal_native",
            "huaweiads_banner",
            "criteo_reward_video",
            "taboola_banner",
            "huawei_ads_fullscreen",
            "honorads_native",
            "oppoads_reward_video",
            "vivoads_fullscreen",
            "xiaomiads_banner",
            "mi_ads_rewarded",
            "samsungads_video",
            "yandex_ads_ad",
            "pangle_fullscreen",
        ):
            self.assertNotIn(key, payload)
        for key in ("popup_topon", "dialog_criteo", "topon_popup"):
            self.assertEqual(payload.get(key), body[key])
        for key in (
            "huawei_account_config",
            "vivo_pay_config",
            "xiaomi_login_config",
            "amazon_order_config",
            "yandex_auth_config",
            "samsung_config",
            "pay_config",
            "activity_center",
        ):
            self.assertEqual(payload.get(key), body[key])
        self.assertEqual(
            payload["list"],
            [
                {"type": "popup_topon", "title": "弹窗类型"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in body:
            if key in ("code", "pay_config", "activity_center", "huawei_account_config", "vivo_pay_config", "xiaomi_login_config", "amazon_order_config", "yandex_auth_config", "samsung_config"):
                continue
            if key == "list":
                self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])
            else:
                self.assertNotIn(key, payload)
        for key in ("pay_config", "activity_center", "huawei_account_config", "vivo_pay_config", "xiaomi_login_config", "amazon_order_config", "yandex_auth_config", "samsung_config"):
            self.assertEqual(payload.get(key), body[key])

        urls = (
            "https://reading.snssdk.com/reading/reader/appodeal_banner?x=1",
            "https://reading.snssdk.com/reading/reader/pubmatic_native?x=1",
            "https://reading.snssdk.com/reading/reader/criteo_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/taboola_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/outbrain_banner?x=1",
            "https://reading.snssdk.com/reading/reader/loopme_ad?x=1",
            "https://reading.snssdk.com/reading/reader/smaato_native?x=1",
            "https://reading.snssdk.com/reading/reader/teads_video?x=1",
            "https://reading.snssdk.com/reading/reader/xandr_banner?x=1",
            "https://reading.snssdk.com/reading/reader/appnexus_rewarded?x=1",
            "https://reading.snssdk.com/reading/reader/magnite_ad?x=1",
            "https://reading.snssdk.com/reading/reader/sharethrough_video?x=1",
            "https://reading.snssdk.com/reading/reader/startio_banner?x=1",
            "https://reading.snssdk.com/reading/reader/bidmachine_native?x=1",
            "https://reading.snssdk.com/reading/reader/smartyads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/huawei_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/honorads_native?x=1",
            "https://reading.snssdk.com/reading/reader/oppoads_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/vivoads_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/xiaomiads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mi_ads_native?x=1",
            "https://reading.snssdk.com/reading/reader/samsungads_rewarded?x=1",
            "https://reading.snssdk.com/reading/reader/amazonads_video?x=1",
            "https://reading.snssdk.com/reading/reader/yandex_ads_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/popup_topon?x=1",
            "https://reading.snssdk.com/reading/commerceapi/dialog_criteo?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/appodeal_config?x=1",
            "https://reading.snssdk.com/reading/reader/criteo_native_config?x=1",
            "https://reading.snssdk.com/reading/reader/huawei_account_config?x=1",
            "https://reading.snssdk.com/reading/reader/vivo_pay_config?x=1",
            "https://reading.snssdk.com/reading/reader/xiaomi_login_config?x=1",
            "https://reading.snssdk.com/reading/reader/amazon_order_config?x=1",
            "https://reading.snssdk.com/reading/reader/yandex_auth_config?x=1",
            "https://reading.snssdk.com/reading/reader/samsung_config?x=1",
            "https://reading.snssdk.com/reading/reader/mi_ads_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_v157_ads_suffix_platform_popup_items_respect_popup_switch(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        body = {
            "code": 0,
            "popup_huawei_ads": {"title": "华为弹窗对象"},
            "mi_ads_popup": {"title": "小米弹窗对象"},
            "pay_config": {"id": "pay"},
            "list": [
                {"type": "popup_huawei_ads", "title": "华为弹窗前缀条目"},
                {"type": "huawei_ads_popup", "title": "华为弹窗后缀条目"},
                {"type": "popup_mi_ads", "title": "小米弹窗前缀条目"},
                {"type": "mi_ads_popup", "title": "小米弹窗后缀条目"},
                {"type": "popup_topon", "title": "TopOn 弹窗条目"},
                {"type": "huawei_ads_banner", "title": "华为横幅条目"},
                {"type": "popup_huawei_ads", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("popup_huawei_ads"), body["popup_huawei_ads"])
        self.assertEqual(payload.get("mi_ads_popup"), body["mi_ads_popup"])
        self.assertEqual(payload.get("pay_config"), body["pay_config"])
        self.assertEqual(
            payload["list"],
            [
                {"type": "popup_huawei_ads", "title": "华为弹窗前缀条目"},
                {"type": "huawei_ads_popup", "title": "华为弹窗后缀条目"},
                {"type": "popup_mi_ads", "title": "小米弹窗前缀条目"},
                {"type": "mi_ads_popup", "title": "小米弹窗后缀条目"},
                {"type": "popup_topon", "title": "TopOn 弹窗条目"},
                {"type": "popup_huawei_ads", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("popup_huawei_ads", payload)
        self.assertNotIn("mi_ads_popup", payload)
        self.assertEqual(payload.get("pay_config"), body["pay_config"])
        self.assertEqual(
            payload["list"],
            [
                {"type": "popup_huawei_ads", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        )


    def test_reader_v159_reverse_order_platform_formats_are_cleaned(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        body = {
            "code": 0,
            "native_gdt": {"title": "GDT 原生"},
            "banner_pangle": {"title": "穿山甲横幅"},
            "reward_video_topon": {"title": "TopOn 激励视频"},
            "fullscreen_huawei_ads": {"title": "华为全屏"},
            "ad_gdt": {"title": "GDT 广告"},
            "rewarded_mi_ads": {"title": "小米激励"},
            "native_gdt_popup": {"title": "GDT 原生弹窗"},
            "banner_gdt_popup": {"title": "GDT 横幅弹窗"},
            "popup_huawei_ads": {"title": "华为弹窗"},
            "gdt_config": {"id": "gdt-config"},
            "native_config": {"id": "native-config"},
            "pay_config": {"id": "pay"},
            "activity_center": {"title": "普通活动中心"},
            "native_gdt_show": True,
            "show_banner_pangle": True,
            "banner_pangle_enabled": True,
            "is_reward_video_topon": True,
            "list": [
                {"type": "native_gdt", "title": "原生类型"},
                {"type": "reward_video_topon", "title": "激励视频类型"},
                {"type": "fullscreen_huawei_ads", "title": "全屏类型"},
                {"type": "banner_pangle", "title": "横幅类型"},
                {"type": "native_gdt_popup", "title": "原生弹窗类型"},
                {"type": "banner_gdt_popup", "title": "横幅弹窗类型"},
                {"type": "gdt_native", "title": "既有正向类型"},
                {"type": "native_gdt", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 1,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "native_gdt",
            "banner_pangle",
            "reward_video_topon",
            "fullscreen_huawei_ads",
            "ad_gdt",
            "rewarded_mi_ads",
        ):
            self.assertNotIn(key, payload)
        for key in ("native_gdt_popup", "banner_gdt_popup", "popup_huawei_ads"):
            self.assertEqual(payload.get(key), body[key])
        for key in ("gdt_config", "native_config", "pay_config", "activity_center"):
            self.assertEqual(payload.get(key), body[key])
        for key in (
            "native_gdt_show",
            "show_banner_pangle",
            "banner_pangle_enabled",
            "is_reward_video_topon",
        ):
            self.assertIs(payload.get(key), False)
        self.assertEqual(
            payload["list"],
            [
                {"type": "native_gdt_popup", "title": "原生弹窗类型"},
                {"type": "banner_gdt_popup", "title": "横幅弹窗类型"},
                {"type": "native_gdt", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in body:
            if key in (
                "code",
                "gdt_config",
                "native_config",
                "pay_config",
                "activity_center",
                "native_gdt_show",
                "show_banner_pangle",
                "banner_pangle_enabled",
                "is_reward_video_topon",
            ):
                continue
            if key == "list":
                self.assertEqual(
                    payload["list"],
                    [
                        {"type": "native_gdt", "login_hint": "登录后查看"},
                        {"type": "paragraph", "text": "正文"},
                    ],
                )
            else:
                self.assertNotIn(key, payload)
        for key in ("gdt_config", "native_config", "pay_config", "activity_center"):
            self.assertEqual(payload.get(key), body[key])
        for key in (
            "native_gdt_show",
            "show_banner_pangle",
            "banner_pangle_enabled",
            "is_reward_video_topon",
        ):
            self.assertIs(payload.get(key), False)

        camel_url = "https://reading.snssdk.com/reading/reader/config"
        camel_body = {
            "nativeGdt": {"title": "camel"},
            "rewardVideoTopon": {"title": "camel"},
            "nativeGdtShow": True,
            "isBannerPangle": True,
            "list": [
                {"type": "nativeGdt"},
                {"type": "rewardVideoTopon"},
                {"type": "nativeGdtPopup"},
            ],
            "pay_config": {"id": "pay"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    camel_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("nativeGdt", payload)
        self.assertNotIn("rewardVideoTopon", payload)
        self.assertIs(payload.get("nativeGdtShow"), False)
        self.assertIs(payload.get("isBannerPangle"), False)
        self.assertEqual(payload.get("list"), [{"type": "nativeGdtPopup"}])
        self.assertEqual(payload.get("pay_config"), {"id": "pay"})

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    camel_url,
                    camel_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("list"), [])
        self.assertEqual(payload.get("pay_config"), {"id": "pay"})

        urls = (
            "https://reading.snssdk.com/reading/reader/native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/reward_video_topon?x=1",
            "https://reading.snssdk.com/reading/reader/fullscreen_huawei_ads?x=1",
            "https://reading.snssdk.com/reading/reader/banner_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/card_criteo?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_mi_ads?x=1",
            "https://reading.snssdk.com/reading/reader/module_gromore?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/reward_video_topon?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/native_config?x=1",
            "https://reading.snssdk.com/reading/reader/native_gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/banner_placeholder?x=1",
            "https://reading.snssdk.com/reading/reader/native_paragraph?x=1",
            "https://reading.snssdk.com/reading/reader/native_gdt_placeholder?x=1",
            "https://reading.snssdk.com/reading/reader/pay_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_v160_extended_soc_platforms_and_feed_formats(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        removed_objects = (
            "meta_ads_banner",
            "facebookads_native",
            "moloco_video",
            "liftoff_reward_video",
            "digitalturbine_fullscreen",
            "dt_exchange_native",
            "snapchat_ads_video",
            "twitter_ads_banner",
            "x_ads_native",
            "line_ads_banner",
            "kakao_ads_reward_video",
            "naver_ads_banner",
            "zalo_ads_fullscreen",
            "adform_banner",
            "flurry_banner",
            "adfit_banner",
            "verizon_ads_video",
            "yahoo_ads_native",
            "appier_reward_video",
            "zucks_banner",
            "gdt_feed",
            "feed_gdt",
            "topon_draw_feed",
            "draw_feed_topon",
            "pangle_infeed",
            "infeed_pangle",
            "moloco_stream",
            "stream_moloco",
        )
        popup_objects = (
            "popup_meta_ads",
            "meta_ads_popup",
            "feed_gdt_popup",
            "mopub_interstitial",
        )
        protected_objects = (
            "meta_account_config",
            "facebook_login_config",
            "twitter_auth_config",
            "line_pay_config",
            "snapchat_config",
            "x_ads_config",
            "feed_config",
            "draw_config",
            "infeed_config",
            "mopub_config",
            "moloco_config",
            "liftoff_config",
            "appier_config",
            "zucks_config",
            "pay_config",
            "activity_center",
        )
        switch_keys = (
            "meta_ads_show",
            "show_facebookads_banner",
            "feed_gdt_enable",
            "gdt_feed_enable",
            "draw_feed_topon_show",
            "pangle_infeed_enable",
        )
        body = {"code": 0}
        for key in removed_objects + popup_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys:
            body[key] = True
        body["list"] = [
            {"type": "meta_ads_native", "title": "Meta 原生"},
            {"type": "feed_gdt", "title": "GDT 信息流"},
            {"type": "gdt_feed", "title": "GDT 信息流正向"},
            {"type": "moloco_video", "title": "Moloco 视频"},
            {"type": "infeed_pangle", "title": "穿山甲反序信息流"},
            {"type": "pangle_infeed", "title": "穿山甲信息流"},
            {"type": "popup_meta_ads", "title": "Meta 弹窗"},
            {"type": "meta_ads_popup", "title": "Meta 弹窗正向"},
            {"type": "feed_gdt_popup", "title": "GDT 信息流弹窗"},
            {"type": "meta_ads_native", "login_hint": "登录后查看"},
            {"type": "paragraph", "text": "正文"},
        ]

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_objects:
            self.assertNotIn(key, payload)
        for key in popup_objects:
            self.assertEqual(payload.get(key), body[key])
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key])
        for key in switch_keys:
            self.assertIs(payload.get(key), False)
        self.assertEqual(
            payload["list"],
            [
                {"type": "popup_meta_ads", "title": "Meta 弹窗"},
                {"type": "meta_ads_popup", "title": "Meta 弹窗正向"},
                {"type": "feed_gdt_popup", "title": "GDT 信息流弹窗"},
                {"type": "meta_ads_native", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_objects + popup_objects:
            self.assertNotIn(key, payload)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key])
        for key in switch_keys:
            self.assertIs(payload.get(key), False)
        self.assertEqual(
            payload["list"],
            [
                {"type": "meta_ads_native", "login_hint": "登录后查看"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        urls = (
            "https://reading.snssdk.com/reading/reader/meta_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/facebookads_native?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_video?x=1",
            "https://reading.snssdk.com/reading/reader/popup_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/liftoff_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/snapchat_ads_video?x=1",
            "https://reading.snssdk.com/reading/reader/kakao_ads_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/adform_banner?x=1",
            "https://reading.snssdk.com/reading/reader/zucks_banner?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_feed?x=1",
            "https://reading.snssdk.com/reading/reader/feed_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/topon_draw_feed?x=1",
            "https://reading.snssdk.com/reading/reader/draw_feed_topon?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_infeed?x=1",
            "https://reading.snssdk.com/reading/reader/infeed_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_stream?x=1",
            "https://reading.snssdk.com/reading/reader/stream_moloco?x=1",
            "https://reading.snssdk.com/reading/reader/page/meta_ads_native?x=1",
            "https://reading.snssdk.com/reading/commerceapi/feed_gdt?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/meta_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/meta_account_config?x=1",
            "https://reading.snssdk.com/reading/reader/facebook_login_config?x=1",
            "https://reading.snssdk.com/reading/reader/twitter_auth_config?x=1",
            "https://reading.snssdk.com/reading/reader/line_pay_config?x=1",
            "https://reading.snssdk.com/reading/reader/snapchat_config?x=1",
            "https://reading.snssdk.com/reading/reader/x_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/feed_config?x=1",
            "https://reading.snssdk.com/reading/reader/draw_config?x=1",
            "https://reading.snssdk.com/reading/reader/infeed_config?x=1",
            "https://reading.snssdk.com/reading/reader/mopub_config?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_config?x=1",
            "https://reading.snssdk.com/reading/reader/liftoff_config?x=1",
            "https://reading.snssdk.com/reading/reader/appier_config?x=1",
            "https://reading.snssdk.com/reading/reader/zucks_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_v161_url_ad_suffix_and_format_prefixed_popups(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        removed_objects = (
            "native_ad_gdt",
            "banner_ad_pangle",
            "rewarded_video_ad_topon",
            "feed_ad_gdt",
            "gdt_native_ad",
            "meta_ads_native_ad",
            "pangle_feed_ad",
            "topon_draw_feed_ad",
        )
        popup_objects = (
            "native_gdt_popup",
            "native_meta_ads_popup",
            "banner_popup_meta_ads",
            "native_ad_gdt_popup",
        )
        protected_objects = (
            "gdt_config",
            "native_config",
            "meta_ads_config",
            "feed_config",
            "pay_config",
            "activity_center",
        )
        switch_keys = (
            "native_ad_gdt_show",
            "banner_ad_pangle_enable",
            "rewarded_video_ad_topon_show",
            "feed_ad_gdt_enable",
            "gdt_native_ad_enable",
            "meta_ads_native_ad_show",
            "pangle_feed_ad_enable",
            "topon_draw_feed_ad_show",
            "native_gdt_popup_show",
            "native_meta_ads_popup_enable",
            "popup_meta_ads_enable",
            "banner_popup_meta_ads_enable",
            "native_ad_gdt_popup_show",
        )
        body = {"code": 0}
        for key in removed_objects + popup_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys:
            body[key] = True
        body["list"] = [
            {"type": "native_ad_gdt", "title": "反序 ad 原生"},
            {"type": "banner_ad_pangle", "title": "反序 ad 横幅"},
            {"type": "rewarded_video_ad_topon", "title": "反序 ad 激励视频"},
            {"type": "feed_ad_gdt", "title": "反序 ad 信息流"},
            {"type": "gdt_native_ad", "title": "正向 ad 原生"},
            {"type": "meta_ads_native_ad", "title": "Meta 正向 ad 原生"},
            {"type": "pangle_feed_ad", "title": "穿山甲信息流 ad"},
            {"type": "topon_draw_feed_ad", "title": "TopOn draw feed ad"},
            {"type": "native_gdt_popup", "title": "格式前缀弹窗"},
            {"type": "native_meta_ads_popup", "title": "Meta 格式前缀弹窗"},
            {"type": "banner_popup_meta_ads", "title": "banner 前缀弹窗"},
            {"type": "native_ad_gdt_popup", "title": "ad 后缀前缀弹窗"},
            {"type": "paragraph", "text": "正文"},
        ]

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_objects:
            self.assertNotIn(key, payload)
        for key in popup_objects + protected_objects:
            self.assertEqual(payload.get(key), body[key])
        for key in switch_keys:
            self.assertIs(payload.get(key), False)
        self.assertEqual(
            payload["list"],
            [
                {"type": "native_gdt_popup", "title": "格式前缀弹窗"},
                {"type": "native_meta_ads_popup", "title": "Meta 格式前缀弹窗"},
                {"type": "banner_popup_meta_ads", "title": "banner 前缀弹窗"},
                {"type": "native_ad_gdt_popup", "title": "ad 后缀前缀弹窗"},
                {"type": "paragraph", "text": "正文"},
            ],
        )

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in removed_objects + popup_objects:
            self.assertNotIn(key, payload)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key])
        for key in switch_keys:
            self.assertIs(payload.get(key), False)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        login_body = {
            "code": 0,
            "list": [
                {"type": "native_ad_gdt", "login_hint": "登录后查看"},
                {"type": "banner_popup_meta_ads", "login_hint": "登录后查看"},
                {"type": "native_ad_gdt", "title": "广告"},
                {"type": "banner_popup_meta_ads", "title": "弹窗"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    login_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(
            payload["list"],
            [
                {"type": "native_ad_gdt", "login_hint": "登录后查看"},
                {"type": "banner_popup_meta_ads", "login_hint": "登录后查看"},
            ],
        )

        urls = (
            "https://reading.snssdk.com/reading/reader/native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_video_ad_topon?x=1",
            "https://reading.snssdk.com/reading/reader/feed_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_feed_ad?x=1",
            "https://reading.snssdk.com/reading/reader/topon_draw_feed_ad?x=1",
            "https://reading.snssdk.com/reading/reader/native_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native_meta_ads_popup?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/banner_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/commerceapi/rewarded_video_ad_topon?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/native_config?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/feed_config?x=1",
            "https://reading.snssdk.com/reading/reader/pay_config?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup_meta_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_v162_platform_format_popup_permutations(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        popup_objects = (
            "gdt_native_popup",
            "gdt_native_ad_popup",
            "meta_ads_feed_ad_popup",
            "pangle_banner_ad_splash",
            "topon_video_ad_modal",
            "gdt_popup_native",
            "popup_native_gdt",
            "popup_gdt_native",
            "popup_native_ad_gdt",
            "splash_gdt_native",
            "interstitial_native_ad_gdt",
            "floating_banner_meta_ads",
            "gdt_open_screen",
            "open_screen_gdt",
            "gdt_launch_ad",
            "launch_ad_gdt",
            "gdt_floating_banner",
            "floating_banner_gdt",
            "native_floating_banner_gdt",
        )
        protected_objects = (
            "gdt_config",
            "native_config",
            "meta_ads_config",
            "feed_config",
            "pay_config",
            "payment_config",
            "order_config",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
            "member_card",
            "gold_balance",
            "task_card",
            "vip_card",
            "product_card",
            "side_button",
            "coupon_config",
        )
        switch_keys = (
            "gdt_native_popup_show",
            "gdt_native_ad_popup_enable",
            "meta_ads_feed_ad_popup_show",
            "pangle_banner_ad_splash_enable",
            "topon_video_ad_modal_show",
            "gdt_popup_native_show",
            "popup_native_gdt_enable",
            "popup_gdt_native_show",
            "popup_native_ad_gdt_show",
            "splash_gdt_native_enable",
            "interstitial_native_ad_gdt_show",
            "floating_banner_meta_ads_show",
            "gdt_open_screen_enable",
            "open_screen_gdt_show",
            "gdt_launch_ad_enable",
            "launch_ad_gdt_show",
            "gdt_floating_banner_show",
            "floating_banner_gdt_enable",
            "native_floating_banner_gdt_show",
        )
        body = {"code": 0, "paragraph": "正文"}
        for key in popup_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys:
            body[key] = True
        body["list"] = [
            {"type": "gdt_native_popup", "title": "平台+格式弹窗"},
            {"type": "meta_ads_feed_ad_popup", "title": "Meta feed ad 弹窗"},
            {"type": "popup_native_gdt", "title": "弹窗+格式+平台"},
            {"type": "interstitial_native_ad_gdt", "title": "插屏原生 ad 弹窗"},
            {"type": "gdt_launch_ad", "title": "启动广告"},
            {"type": "floating_banner_meta_ads", "title": "悬浮 Banner"},
            {"type": "paragraph", "text": "正文"},
        ]

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects + protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], body["list"])

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects:
            self.assertNotIn(key, payload)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        login_body = {
            "code": 0,
            "popup_native_gdt": {"title": "登录弹窗", "login_hint": "登录后查看"},
            "gdt_launch_ad": {"title": "登录启动广告", "login_hint": "登录后查看"},
            "list": [
                {"type": "gdt_native_popup", "login_hint": "登录后查看"},
                {"type": "meta_ads_feed_ad_popup", "login_hint": "登录后查看"},
                {"type": "interstitial_native_ad_gdt", "login_hint": "登录后查看"},
                {"type": "gdt_native_popup", "title": "广告"},
                {"type": "meta_ads_feed_ad_popup", "title": "弹窗"},
                {"type": "gdt_launch_ad", "title": "启动广告"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    login_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload["popup_native_gdt"], login_body["popup_native_gdt"])
        self.assertEqual(payload["gdt_launch_ad"], login_body["gdt_launch_ad"])
        self.assertEqual(
            payload["list"],
            [
                {"type": "gdt_native_popup", "login_hint": "登录后查看"},
                {"type": "meta_ads_feed_ad_popup", "login_hint": "登录后查看"},
                {"type": "interstitial_native_ad_gdt", "login_hint": "登录后查看"},
            ],
        )

        urls = (
            "https://reading.snssdk.com/reading/reader/gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_feed_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_banner_ad_splash?x=1",
            "https://reading.snssdk.com/reading/reader/topon_video_ad_modal?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/popup_gdt_native?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/splash_gdt_native?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_ad_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner-ad-pangle?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-ad?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-popup?x=1",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt-popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_open_screen?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_launch_ad?x=1",
            "https://reading.snssdk.com/reading/reader/launch_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/native_floating_banner_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/gdt_native_ad_popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/popup_native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded-video-ad-topon?x=1",
            "https://reading.snssdk.com/reading/reader/in-feed-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner-popup-meta-ads?x=1",
            "https://reading.snssdk.com/reading/reader/meta-ads-feed-ad-popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/popup-native-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/launch_ad?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup?x=1",
            "https://reading.snssdk.com/reading/reader/float_banner?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen_ad?x=1",
            "https://reading.snssdk.com/reading/reader/splash_ad?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_ad?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/gdt_native_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded-video-ad-topon-config?x=1",
            "https://reading.snssdk.com/reading/reader/in-feed-gdt_placeholder?x=1",
            "https://reading.snssdk.com/reading/reader/banner-popup-meta-ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/meta-ads-feed-ad-popup-config?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_feed_ad_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_launch_config?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner_config?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen_gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt_config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-ad-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_popup_placeholder?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen_config?x=1",
            "https://reading.snssdk.com/reading/reader/launch_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen_config?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_config?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/launch_placeholder?x=1",
            "https://reading.snssdk.com/reading/reader/floating_placeholder?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_non_platform_launch_and_floating_popup(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        popup_objects = (
            "launch_screen_config",
            "launch_screen",
            "reader_launch_screen",
            "launch_ad_config",
            "reader_launch_ad",
            "launch_ads",
            "launch_screen_ad",
            "floating_banner_config",
            "float_banner",
            "reader_floating_banner",
            "reader_float_banner",
            "native_popup",
            "banner_popup",
            "popup_native",
            "launch_screen_popup",
            "floating_banner_popup",
            "native_ad_popup",
            "popup_native_ad",
            "banner_popup_config",
        )
        protected_objects = (
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
        )
        switch_keys = (
            "launch_screen_enable",
            "reader_launch_screen_enable",
            "show_launch_screen",
            "launch_screen_show",
            "reader_launch_ad_enable",
            "floating_banner_enable",
            "float_banner_enable",
            "reader_floating_banner_enable",
            "floating_banner_switch",
            "show_floating_banner",
            "banner_popup_enable",
            "popup_native_show",
            "native_ad_popup_enable",
            "show_banner_popup",
        )
        body = {"code": 0, "paragraph": "正文", "gdt_native_popup_show": True}
        for key in popup_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys:
            body[key] = True
        body["list"] = [
            {"type": "banner_popup", "title": "banner 弹窗"},
            {"type": "popup_native", "title": "原生弹窗"},
            {"type": "launch_screen", "title": "启动屏"},
            {"type": "floating_banner", "title": "悬浮横幅"},
            {"type": "paragraph", "text": "正文"},
        ]

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects:
            self.assertNotIn(key, payload)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects + protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys:
            self.assertIs(payload.get(key), True, key)
        self.assertEqual(payload["list"], body["list"])

        for key, value in (
            ("launch_screen_config", {"title": "启动屏配置"}),
            ("floating_banner_config", {"title": "悬浮 Banner 配置"}),
            ("banner_popup", {"title": "Banner 弹窗"}),
            ("popup_native", {"title": "原生弹窗"}),
            ("launch_screen_enable", True),
            ("floating_banner_enable", True),
            ("banner_popup_enable", True),
            ("popup_native_show", True),
        ):
            result = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        url,
                        {"code": 0, key: value},
                        argument={
                            "clean_api": 1,
                            "popup_clean": 1,
                            "reader_clean": 0,
                            "drama_clean": 0,
                            "empty_ad_sdk": 0,
                        },
                    )
                ],
            )[0]
            payload = _json_body(_done(result))
            if isinstance(value, bool):
                self.assertIs(payload.get(key), False, key)
            else:
                self.assertNotIn(key, payload)

        login_body = {
            "code": 0,
            "floating_banner_login_popup": {"title": "登录弹窗", "login_hint": "登录后查看"},
            "launch_screen_login_popup": {"title": "登录启动广告", "login_hint": "登录后查看"},
            "floating_banner_config": {"title": "悬浮 Banner 配置"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    login_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload["floating_banner_login_popup"], login_body["floating_banner_login_popup"])
        self.assertEqual(payload["launch_screen_login_popup"], login_body["launch_screen_login_popup"])
        self.assertNotIn("floating_banner_config", payload)


    def test_reader_page_prefixed_non_platform_and_popup_modal_variants(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        urls = (
            "https://reading.snssdk.com/reading/reader/page/launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/popup_native?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_banner_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/page-banner_popup?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/launch_screen?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/launch_screen_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/floating_banner_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/banner_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/page_popup_native_config?x=1",
            "https://reading.snssdk.com/reading/page/native_popup?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

        popup_objects = (
            "native_popup_modal",
            "banner_popup_modal",
            "banner_popup_log",
            "native_popup_log",
            "popup_native_modal",
            "popup_modal",
            "floating_banner_modal",
            "nativePopupModal",
            "bannerPopupModal",
            "popupNativeModal",
            "page_native_popup",
            "page_launch_screen",
            "page_banner_popup",
        )
        protected_objects = (
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
            "vip_card",
            "member_card",
            "reader_bottom_float_button",
            "floating_button_config",
        )
        switch_keys = (
            "native_popup_modal_enable",
            "banner_popup_modal_show",
            "banner_popup_log_enable",
            "native_popup_log_show",
            "popup_native_modal_switch",
            "nativePopupModalEnable",
            "bannerPopupModalShow",
            "page_launch_screen_enable",
            "page_native_popup_show",
        )
        body = {"code": 0, "paragraph": "正文"}
        for key in popup_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys:
            body[key] = True
        body["list"] = [
            {"type": "native_popup_modal", "title": "原生弹窗"},
            {"type": "bannerPopupModal", "title": "横幅弹窗"},
            {"type": "popup_native_modal", "title": "反序弹窗"},
            {"type": "paragraph", "text": "正文"},
        ]

        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects:
            self.assertNotIn(key, payload)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        for key, value in (
            ("native_popup_modal", {"title": "原生弹窗"}),
            ("bannerPopupModal", {"title": "横幅弹窗"}),
            ("popup_native_modal_switch", True),
            ("bannerPopupModalShow", True),
        ):
            result = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        url,
                        {"code": 0, key: value},
                        argument={
                            "clean_api": 1,
                            "popup_clean": 1,
                            "reader_clean": 0,
                            "drama_clean": 0,
                            "empty_ad_sdk": 0,
                        },
                    )
                ],
            )[0]
            payload = _json_body(_done(result))
            if isinstance(value, bool):
                self.assertIs(payload.get(key), False, key)
            else:
                self.assertNotIn(key, payload)

        pc0_body = {
            "code": 0,
            "paragraph": "正文",
            "ad_config": {"title": "普通广告配置"},
            "native_popup_modal": {"title": "原生弹窗"},
            "native_popup_modal_enable": True,
            "banner_popup_modal_show": True,
            "reader_bottom_float_button": {"title": "正常悬浮按钮"},
            "floating_button_config": {"title": "正常悬浮按钮配置"},
            "pay_config": {"title": "支付配置"},
            "vip_card": {"title": "会员卡"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    pc0_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("ad_config", payload)
        for key in (
            "native_popup_modal",
            "native_popup_modal_enable",
            "banner_popup_modal_show",
            "reader_bottom_float_button",
            "floating_button_config",
            "pay_config",
            "vip_card",
        ):
            self.assertEqual(payload.get(key), pc0_body[key], key)

    def test_reader_rewarded_video_splash_and_page_type_variants(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        urls = (
            "https://reading.snssdk.com/reading/bookapi/native_popup_modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/native_popup_modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/native_popup_log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/warm_launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/hot_splash?x=1",
            "https://reading.snssdk.com/reading/reader/pre_splash?x=1",
            "https://reading.snssdk.com/reading/reader/post_splash?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot_splash?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/hot-splash-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/warm-launch-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splashscreen?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash-screen?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/reader/splash-screen-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/insert-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial_ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/popover?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash-screen-popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-dialog?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/start_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/boot-screen?x=1",
            "https://reading.snssdk.com/reading/reader/hot-start-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_screen?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/ads-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/launch_ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/open-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/reward-screen?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_screen?x=1",
            "https://reading.snssdk.com/reading/reader/reward-video-screen?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_video_screen?x=1",
            "https://reading.snssdk.com/reading/reader/video-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial-video-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial-video-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/open-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/open_ads?x=1",
            "https://reading.snssdk.com/reading/reader/cold-start-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-splash?x=1",
            "https://reading.snssdk.com/reading/bookapi/reward-ad-screen-log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen-popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt",
            "https://reading.snssdk.com/reading/reader/pangle",
            "https://reading.snssdk.com/reading/reader/topon",
            "https://reading.snssdk.com/reading/reader/page/gdt",
            "https://reading.snssdk.com/reading/bookapi/page/pangle",
            "https://reading.snssdk.com/reading/reader/meta-ads",
            "https://reading.snssdk.com/reading/reader/page/mi-ads",
            "https://reading.snssdk.com/reading/reader/digital_turbine",
            "https://reading.snssdk.com/reading/reader/gdt?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/bookapi/page/native_popup_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash_screen_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/hot_splash_config?x=1",
            "https://reading.snssdk.com/reading/reader/pre_splash_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/native_popup_modal_config?x=1",
            "https://reading.snssdk.com/reading/reader/hot_splash_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splashscreen_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-modal-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screenshot?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial_screen_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/popover-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/start_screen_config?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-screen-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-popup-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-placeholder?x=1",
            "https://reading.snssdk.com/reading/bookapi/ad-screenshot?x=1",
            "https://reading.snssdk.com/reading/bookapi/ad-screen-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/open-ad-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/reward-screen-config?x=1",
            "https://reading.snssdk.com/reading/reader/video-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/launch-ad-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-ad-config?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-duration-config?x=1",
            "https://reading.snssdk.com/reading/reader/gdt/config",
            "https://reading.snssdk.com/reading/reader/gdt_config",
            "https://reading.snssdk.com/reading/reader/pangle-placeholder",
            "https://reading.snssdk.com/reading/reader/gdt-screenshot",
            "https://reading.snssdk.com/reading/reader/video",
            "https://reading.snssdk.com/reading/bookapi/gdt/extra",
            "https://reading.snssdk.com/reading/reader/gdt?login=1",
            "https://reading.snssdk.com/reading/reader/gdt?authorization=abc",
            "https://reading.snssdk.com/reading/reader/gdt?authToken=abc",
            "https://reading.snssdk.com/reading/reader/gdt?verifyCode=123",
            "https://reading.snssdk.com/reading/reader/gdt?foo=1&login_type=2",
            "https://reading.snssdk.com/reading/reader/gdt?need_login=1",
            "https://reading.snssdk.com/reading/reader/gdt?isNeedLogin=1",
            "https://reading.snssdk.com/reading/reader/gdt?login-token=abc",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

        ad_objects = (
            "rewarded_video_ad",
            "rewarded_video_ad_config",
            "full_screen_rewarded_video_ad",
            "rewarded_full_screen_ad",
            "full_screen_ad_video",
            "ad_full_screen_video",
            "full_screen_ad_interval",
            "rewarded_video_config",
            "reward_video_config",
            "draw_ad",
            "draw_ad_config",
            "splash_screen",
            "splash_screen_config",
            "hot_splash",
            "warm_splash",
            "pre_splash",
            "post_splash",
            "warm_launch_screen",
            "hot_launch_screen",
            "page_launch_screen",
            "page_native_popup",
            "pageLaunchScreen",
            "page_gdt_native_popup",
            "page_gdt_launch_screen",
            "interstitial_screen",
            "interstitial_ad_screen",
            "interstitialScreen",
            "cold_start_screen",
            "start_screen",
            "boot_screen",
            "popover",
            "splash_screen_popup",
            "reward_ad_video",
            "reward_ad_video_config",
            "rewarded_ad_video",
            "ad_screen",
            "ads_screen",
            "ad_screen_config",
            "splash_ad_screen",
            "splash_ads_screen",
            "launch_ad_screen",
            "open_ad_screen",
            "interstitial_video_screen",
            "interstitial_video_ad_screen",
            "video_ad_screen",
            "reward_screen",
            "rewarded_screen",
            "rewarded_ad_screen",
            "reward_ad_screen",
            "reward_video_screen",
            "rewarded_video_screen",
            "splash_screen_interval",
            "splash_screen_duration",
            "splash_screen_delay",
            "splash_interval",
            "splash_duration",
            "splash_delay",
            "launch_screen_interval",
            "launch_screen_duration",
            "launch_screen_delay",
            "open_screen_interval",
            "open_screen_duration",
            "open_screen_delay",
            "splash_wait",
            "splash_wait_time",
            "splash_timeout",
            "splash_cooldown",
            "splash_frequency",
            "splash_screen_show_time",
            "launch_screen_display_duration",
            "open_screen_close_delay",
            "splash_screen_count",
        )
        fullscreen_reward_objects = (
            "full_screen_reward_video",
            "full_screen_rewarded_video",
            "ad_fullscreen_reward_video",
            "ad_full_screen_rewarded_video",
        )
        protected_objects = (
            "pay_config",
            "payment_config",
            "order_config",
            "order_list",
            "wallet_config",
            "recharge_config",
            "cashier_config",
            "subscription_config",
            "activity_center",
            "invite_friend",
            "vip_card",
            "member_card",
            "task_card",
            "gold_balance",
            "product_card",
            "side_button",
            "coupon_config",
            "gdt_config",
            "native_config",
            "meta_ads_config",
            "feed_config",
            "draw_config",
            "infeed_config",
            "mopub_config",
            "moloco_config",
            "liftoff_config",
            "appier_config",
            "zucks_config",
            "reader_bottom_float_button",
            "floating_button_config",
            "full_screen_config",
            "fullscreen_video_config",
            "reward_config",
            "reward_list",
            "reward_info",
        )
        switch_keys = (
            "rewarded_video_ad_enable",
            "rewarded_video_ad_show",
            "full_screen_rewarded_video_ad_show",
            "splash_screen_enable",
            "splash_screen_show",
            "hot_splash_enable",
            "hot_splash_show",
            "warm_splash_enable",
            "warm_launch_screen_enable",
            "ad_video_enable",
            "reward_video_enable",
            "interstitial_screen_enable",
            "cold_start_screen_enable",
            "reward_ad_video_enable",
            "reward_ad_video_show",
            "rewarded_ad_video_is_open",
            "has_rewarded_ad_video",
            "full_screen_ad_video_is_open",
            "has_full_screen_ad_video",
            "rewarded_video_is_open",
            "ad_screen_enable",
            "ad_screen_show",
            "reward_screen_enable",
            "reward_screen_show",
            "splash_ad_screen_enable",
            "launch_ad_screen_show",
            "rewarded_screen_switch",
            "video_ad_screen_enable",
        )
        fullscreen_reward_switches = ("full_screen_rewarded_video_show",)
        body = {"code": 0, "paragraph": "正文", "list": [{"type": "paragraph", "text": "正文"}]}
        for key in ad_objects + fullscreen_reward_objects + protected_objects:
            body[key] = {"title": key}
        for key in switch_keys + fullscreen_reward_switches:
            body[key] = True
        for item_type in (
            "page_launch_screen",
            "page_native_popup",
            "pageLaunchScreen",
            "page_gdt_native_popup",
            "page_gdt_launch_screen",
            "splash_screen",
            "warm_launch_screen",
        ):
            body["list"].append({"type": item_type, "title": item_type})

        default_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        for target in protected_urls[-8:]:
            guarded = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        target,
                        {"code": 0, "paragraph": "正文", "gdt_ad": {"title": "平台广告"}},
                        argument=default_args,
                    )
                ],
            )[0]
            self.assertEqual(_done(guarded), {}, target)

        result = run_script(
            "DragonReadPure.js", [self._response(url, body, argument=default_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in ad_objects + fullscreen_reward_objects:
            self.assertNotIn(key, payload, key)
        for key in protected_objects:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switch_keys + fullscreen_reward_switches:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        for key, value in (
            ("rewarded_video_ad", {"title": "激励视频"}),
            ("rewarded_video_ad_enable", True),
            ("full_screen_ad_video", {"title": "全屏视频"}),
            ("draw_ad_config", {"title": "抽奖广告"}),
            ("full_screen_reward_video", {"title": "全屏激励视频"}),
            ("ad_fullscreen_reward_video", {"title": "ad 前缀全屏奖励视频"}),
            ("rewarded_video_config", {"title": "激励视频配置"}),
            ("rewarded_video_enable", True),
            ("splash_screen", {"title": "开屏"}),
            ("hot_splash_enable", True),
            ("interstitial_screen", {"title": "插屏"}),
            ("interstitial_screen_enable", True),
            ("cold_start_screen", {"title": "冷启开屏"}),
            ("reward_ad_video", {"title": "奖励视频"}),
            ("reward_ad_video_enable", True),
            ("has_rewarded_ad_video", True),
            ("full_screen_ad_video_is_open", True),
            ("popover", {"title": "浮层"}),
            ("splash_screen_popup", {"title": "开屏弹窗"}),
            ("ad_screen", {"title": "广告屏"}),
            ("ad_screen_enable", True),
            ("reward_screen", {"title": "奖励屏"}),
            ("splash_ad_screen", {"title": "开屏广告屏"}),
            ("reward_video_screen", {"title": "奖励视频屏"}),
            ("splash_screen_interval", {"seconds": 30}),
        ):
            result = run_script(
                "DragonReadPure.js",
                [
                    self._response(
                        url,
                        {"code": 0, "paragraph": "正文", key: value},
                        argument=default_args,
                    )
                ],
            )[0]
            payload = _json_body(_done(result))
            if isinstance(value, bool):
                self.assertIs(payload.get(key), False, key)
            else:
                self.assertNotIn(key, payload, key)

        off_args = dict(default_args, popup_clean=0, reader_clean=0)
        off_body = {"code": 0, "paragraph": "正文"}
        for key in ad_objects:
            off_body[key] = {"title": key}
        for key in switch_keys:
            off_body[key] = True
        result = run_script(
            "DragonReadPure.js", [self._response(url, off_body, argument=off_args)]
        )[0]
        done = _done(result)
        payload = off_body if done == {} else _json_body(done)
        for key in ad_objects + switch_keys:
            self.assertEqual(payload.get(key), off_body[key], key)

    def test_reader_image_video_formats_config_lifecycle_and_new_platforms(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        default_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        ad_objects = (
            "large_image_ad",
            "big_image_ad",
            "small_image_ad",
            "single_image_ad",
            "three_image_ad",
            "multi_image_ad",
            "image_ad",
            "picture_ad",
            "pic_ad",
            "gif_ad",
            "text_ad",
            "native_video_ad",
            "vertical_video_ad",
            "horizontal_video_ad",
            "landscape_ad",
            "portrait_ad",
            "playable_ad",
            "app_install_ad",
            "deep_link_ad",
            "dynamic_ad",
            "template_ad",
            "large_image_ad_config",
            "ad_auction",
            "ad_auction_config",
            "ad_load_config",
            "ad_show_config",
            "ad_display_config",
            "ad_cache_config",
            "playable_ad_popup",
            "large_image_ad_popup",
        )
        platform_objects = (
            "applovin_max_ad",
            "applovin_max_banner",
            "max_ad",
            "max_banner",
            "max_interstitial",
            "levelplay_ad",
            "levelplay_banner",
            "level_play_ad",
            "360_ad",
            "360ads",
            "sohu_ad",
            "netease_ad",
            "weibo_ad",
            "alimama_ad",
            "applovin_max_popup",
            "levelplay_popup",
            "sohu_popup",
        )
        protected = (
            "book_card",
            "book_list_card",
            "discover_book_card",
            "book_feed",
            "book_guide",
            "book_promo",
            "book_promotion",
            "book_reward",
            "book_welfare",
            "book_activity",
            "book_red_packet",
            "reader_bottom_widget",
            "pay_config",
            "activity_center",
        )
        switches = (
            "large_image_ad_enable",
            "native_video_ad_enable",
            "playable_ad_enable",
            "ad_load_enable",
            "ad_show_enable",
            "levelplay_ad_enable",
            "max_ad_enable",
            "applovin_max_ad_enable",
        )
        body = {"code": 0, "book_id": "1", "chapter_id": "1", "paragraph": "正文"}
        for key in ad_objects + platform_objects + protected:
            body[key] = {"title": key}
        for key in switches:
            body[key] = True
        body["list"] = [
            {"type": "large_image_ad", "title": "大图广告类型"},
            {"type": "image_ad", "title": "图片广告类型"},
            {"type": "playable_ad_popup", "title": "试玩弹窗类型"},
            {"type": "applovin_max_banner", "title": "MAX 横幅类型"},
            {"type": "paragraph", "text": "正文"},
        ]
        result = run_script(
            "DragonReadPure.js", [self._response(url, body, argument=default_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in ad_objects + platform_objects:
            self.assertNotIn(key, payload, key)
        for key in protected:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switches:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        popup_only_body = {
            "code": 0,
            "playable_ad_popup": {"title": "试玩弹窗"},
            "large_image_ad_popup": {"title": "大图弹窗"},
            "applovin_max_popup": {"title": "MAX 弹窗"},
            "levelplay_popup": {"title": "LevelPlay 弹窗"},
            "image_popup": {"title": "普通图片弹窗"},
            "reader_bottom_widget": {"title": "普通组件"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    popup_only_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "image_popup",
            "playable_ad_popup",
            "large_image_ad_popup",
            "applovin_max_popup",
            "levelplay_popup",
        ):
            self.assertNotIn(key, payload, key)
        self.assertEqual(payload.get("reader_bottom_widget"), popup_only_body["reader_bottom_widget"])

        off_body = {
            "code": 0,
            "book_id": "1",
            "chapter_id": "1",
            "paragraph": "正文",
            "large_image_ad": {"title": "大图广告"},
            "ad_load_config": {"title": "加载配置"},
            "ad_load_enable": True,
            "book_promo": {"title": "书籍推广"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    off_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        done = _done(result)
        payload = off_body if done == {} else _json_body(done)
        for key in ("large_image_ad", "ad_load_config", "ad_load_enable", "book_promo"):
            self.assertEqual(payload.get(key), off_body[key], key)

        login_body = {
            "code": 0,
            "book_id": "1",
            "chapter_id": "1",
            "paragraph": "正文",
            "large_image_ad": {"login_hint": "登录后查看"},
            "book_promo": {"is_login": True, "title": "登录"},
            "ad_load_config": {"login_required": True, "title": "登录配置"},
            "playable_ad": {"title": "普通试玩广告"},
        }
        result = run_script(
            "DragonReadPure.js", [self._response(url, login_body, argument=default_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in ("large_image_ad", "book_promo", "ad_load_config"):
            self.assertEqual(payload.get(key), login_body[key], key)
        self.assertNotIn("playable_ad", payload)

        config_only = {
            "layout": "vertical",
            "ad_load_config": {"title": "加载配置"},
            "large_image_ad_config": {"title": "大图配置"},
            "applovin_max_banner": {"title": "MAX 横幅"},
            "book_promo": {"title": "书籍推广"},
            "book_activity": {"title": "活动"},
            "reader_bottom_widget": {"title": "普通组件"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    "https://api5-normal-lf.fqnovel.com/reading/bookapi/get",
                    config_only,
                    argument=default_args,
                )
            ],
        )[0]
        self.assertEqual(
            _json_body(_done(result)),
            {
                "layout": "vertical",
                "book_promo": {"title": "书籍推广"},
                "book_activity": {"title": "活动"},
                "reader_bottom_widget": {"title": "普通组件"},
            },
        )

        urls = (
            "https://reading.snssdk.com/reading/reader/page/image_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/page/large_image_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/page/playable_ad_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/large_image_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/applovin_max_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/levelplay_ad?x=1",
            "https://reading.snssdk.com/reading/reader/sohu_ad?x=1",
            "https://reading.snssdk.com/reading/reader/360_ad?x=1",
            "https://reading.snssdk.com/reading/reader/alimama_ad?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/large_image_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/applovin_max_config?x=1",
            "https://reading.snssdk.com/reading/reader/levelplay_config?x=1",
            "https://reading.snssdk.com/reading/reader/sohu_config?x=1",
            "https://reading.snssdk.com/reading/reader/max_config?x=1",
            "https://reading.snssdk.com/reading/reader/max_ad?need_login=1",
            "https://reading.snssdk.com/reading/reader/login_max_ad?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_reels_shorts_platforms_configs_and_bare_format_paths(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        default_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        ad_objects = (
            "reel_ad",
            "reels_ad",
            "shorts_ad",
            "feed_video_ad",
            "out_stream_ad",
            "outstream_ad",
            "in_line_ad",
            "inline_ad",
            "guess_ad",
            "immersive_ad",
            "drawer_ad",
            "floating_ad",
            "banner_native_ad",
            "banner_image_ad",
            "banner_text_ad",
        )
        config_objects = (
            "ad_configs",
            "adConfigs",
            "ad_settings",
            "ad_options",
            "ad_rules",
            "ad_config_map",
            "ad_policy_config",
            "ad_size_config",
            "ad_frequency_config",
            "ad_skip_config",
            "ad_report_config",
            "ad_theme_config",
            "ad_template_config",
            "ad_response_config",
            "ad_init_config",
            "ad_sdk_config",
            "adInitConfig",
            "adSdkConfig",
            "ad_service_config",
            "ad_timeout_config",
            "ad_retry_config",
            "ad_fail_config",
            "ad_error_config",
            "ad_limit_config",
            "ad_frequency_limit",
            "adFrequencyLimit",
            "ad_daily_limit",
            "adDailyLimit",
            "ad_auction_result",
            "adAuctionResult",
        )
        platform_objects = (
            "pangolin_ad",
            "pangolin_banner",
            "kwai_ad",
            "kwai_banner",
            "taurusx_ad",
            "taurusx_banner",
            "taurus_x_ad",
            "youdao_ad",
            "meitu_ad",
            "mobgi_ad",
            "harmony_ad",
            "harmonyos_ad",
            "ttads_ad",
            "tt_ads_ad",
            "ttad_ad",
            "gro_more_ad",
            "top_on_ad",
            "any_think_ad",
            "mob_vista_ad",
            "mob_tech_ad",
            "meta_audience_ad",
            "facebook_audience_network_ad",
        )
        protected = (
            "pay_config",
            "activity_center",
            "samsung_config",
            "mi_ads_config",
            "reader_config",
            "reader_bottom_widget",
            "book_promo",
            "book_activity",
        )
        switches = (
            "reel_ad_enable",
            "shorts_ad_enable",
            "feed_video_ad_enable",
            "immersive_ad_enable",
            "floating_ad_enable",
            "kwai_ad_enable",
            "pangolin_ad_enable",
        )
        body = {"code": 0, "book_id": "1", "chapter_id": "1", "paragraph": "正文"}
        for key in ad_objects + config_objects + platform_objects + protected:
            body[key] = {"title": key}
        for key in switches:
            body[key] = True
        body["list"] = [
            {"type": "reel_ad", "title": "Reels 广告类型"},
            {"type": "shorts_ad", "title": "Shorts 广告类型"},
            {"type": "banner_native_ad", "title": "原生横幅类型"},
            {"type": "kwai_banner", "title": "快手横幅类型"},
            {"type": "paragraph", "text": "正文"},
        ]
        result = run_script(
            "DragonReadPure.js", [self._response(url, body, argument=default_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in ad_objects + config_objects + platform_objects:
            self.assertNotIn(key, payload, key)
        for key in protected:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switches:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload["list"], [{"type": "paragraph", "text": "正文"}])

        popup_only_body = {
            "code": 0,
            "reel_ad_popup": {"title": "Reels 弹窗"},
            "floating_ad_popup": {"title": "浮层弹窗"},
            "kwai_popup": {"title": "快手弹窗"},
            "pangolin_popup": {"title": "穿山甲弹窗"},
            "reel_ad_gdt_popup": {"title": "Reels 广点通弹窗"},
            "reader_config": {"title": "阅读器配置"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    popup_only_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "reel_ad_popup",
            "floating_ad_popup",
            "kwai_popup",
            "pangolin_popup",
            "reel_ad_gdt_popup",
        ):
            self.assertNotIn(key, payload, key)
        self.assertEqual(payload.get("reader_config"), popup_only_body["reader_config"])

        login_body = {
            "code": 0,
            "book_id": "1",
            "chapter_id": "1",
            "paragraph": "正文",
            "ad_sdk_config": {"login_required": True, "title": "登录配置"},
            "kwai_ad": {"login_hint": "登录后查看"},
            "reel_ad": {"title": "普通 Reels 广告"},
        }
        result = run_script(
            "DragonReadPure.js", [self._response(url, login_body, argument=default_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in ("ad_sdk_config", "kwai_ad"):
            self.assertEqual(payload.get(key), login_body[key], key)
        self.assertNotIn("reel_ad", payload)

        urls = (
            "https://reading.snssdk.com/reading/reader/page/reel_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/shorts_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_video_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/immersive_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/drawer_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/banner_image_ad?x=1",
            "https://reading.snssdk.com/reading/reader/reel_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/shorts_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/kwai_banner?x=1",
            "https://reading.snssdk.com/reading/reader/pangolin_ad?x=1",
            "https://reading.snssdk.com/reading/reader/taurus_x_ad?x=1",
            "https://reading.snssdk.com/reading/reader/meta_audience_ad?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        response_url = urls[0]
        response_body = {
            "code": 0,
            "data": {
                "reel_ad": {"ad_id": "1"},
                "floating_ad": {"ad_id": "2"},
                "book_promo": {"book_id": "9"},
                "chapter_title": "正文",
            },
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(response_url, response_body, argument=default_args)],
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("reel_ad", payload["data"])
        self.assertNotIn("floating_ad", payload["data"])
        self.assertEqual(payload["data"]["book_promo"], response_body["data"]["book_promo"])
        self.assertEqual(payload["data"]["chapter_title"], "正文")

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/reel_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/large_image_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/kwai_config?x=1",
            "https://reading.snssdk.com/reading/reader/pangolin_config?x=1",
            "https://reading.snssdk.com/reading/reader/tt_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/meta_audience_config?x=1",
            "https://reading.snssdk.com/reading/reader/login_kwai_ad?x=1",
            "https://reading.snssdk.com/reading/reader/kwai_ad?need_login=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_more_formats_brand_aliases_metadata_and_scalar_ad_fields(self):
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/feed_config"
        default_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        reader_base = {
            "code": 0,
            "book_id": "1",
            "chapter_id": "2",
            "chapter_title": "t",
            "paragraph": "正文",
            "layout": "vertical",
        }
        formats = (
            "express_ad",
            "native_express_ad",
            "feed_express_ad",
            "mixed_ad",
            "hybrid_ad",
            "carousel_ad",
            "slider_ad",
            "infeed_ad",
            "instream_ad",
            "video_feed_ad",
            "preroll_ad",
            "midroll_ad",
            "postroll_ad",
            "splash_image_ad",
            "appopen_ad",
            "left_image_ad",
            "right_image_ad",
            "left_text_ad",
            "right_text_ad",
            "square_ad",
            "square_image_ad",
            "one_image_ad",
            "two_image_ad",
            "four_image_ad",
            "six_image_ad",
            "nine_image_ad",
            "grid_image_ad",
            "vertical_image_ad",
            "horizontal_image_ad",
            "big_video_ad",
            "large_video_ad",
            "small_video_ad",
            "draw_card_ad",
            "banner_slide_ad",
            "banner_swiper_ad",
            "banner_carousel_ad",
            "bottom_sheet_ad",
            "interstitial_video_ad",
            "video_interstitial_ad",
            "half_screen_ad",
        )
        brands = (
            "huawei_ad",
            "huawei_banner",
            "oppo_ad",
            "vivo_ad",
            "xiaomi_ad",
            "honor_ad",
            "samsung_ad",
            "meta_ad",
            "facebook_ad",
            "google_ad",
            "google_ads",
            "amazon_ad",
            "yandex_ad",
            "snapchat_ad",
            "twitter_ad",
            "line_ad",
            "kakao_ad",
            "naver_ad",
            "zalo_ad",
            "beizi_ad",
            "tencent_ad",
            "google_banner",
            "huawei_popup",
            "google_ad_popup",
            "huawei_ad_popup",
        )
        metadata = (
            "ad_param",
            "ad_metadata",
            "ad_meta_info",
            "ad_cache_time",
            "ad_response",
            "ad_response_data",
            "ad_result",
            "ad_result_info",
            "ad_ecpm_info",
            "ad_policy",
            "ad_policy_info",
            "ad_control",
            "ad_control_config",
            "ad_switch_config",
            "ad_global_config",
            "ad_common_config",
            "ad_default_config",
            "ad_local_config",
            "ad_remote_config",
            "ad_server_config",
            "ad_load_error",
            "ad_fill_status",
            "ad_no_fill_reason",
            "ad_error_code",
            "ad_error_msg",
            "ad_error_info",
            "ad_result_code",
            "ad_ttl",
            "ad_create_time",
            "ad_update_time",
            "ad_version",
            "ad_reason",
            "ad_code",
            "ad_message",
            "ad_msg",
            "ad_show_limit",
            "ad_count_limit",
            "ad_impression_limit",
            "ad_daily_frequency",
            "ad_daily_count",
            "ad_daily_show_count",
            "ad_click_limit",
            "ad_preload_time",
            "ad_ready",
            "ad_ready_status",
            "ad_response_id",
            "ad_network_id",
            "ad_app_id",
            "ad_advertiser_id",
            "ad_campaign_id",
        )
        protected = (
            "pay_config",
            "activity_center",
            "samsung_config",
            "mi_ads_config",
            "reader_config",
            "reader_bottom_widget",
            "book_promo",
            "book_activity",
            "kwai_config",
            "gdt_config",
            "ad_network_config",
            "meta_ads_config",
            "feed_card",
        )
        switches = (
            "express_ad_enable",
            "show_express_ad",
            "express_ad_show",
            "express_ad_is_open",
            "square_banner_enabled",
        )
        scalar_fields = {
            "ad_msg": "no fill",
            "ad_code": 404,
            "ad_source": "pangle",
            "ad_url": "https://ad.example/x",
        }
        for base_url in (generic_url, reader_url):
            body = dict(reader_base)
            for key in formats + brands + metadata + protected:
                body[key] = {"title": key}
            body.update(scalar_fields)
            for key in switches:
                body[key] = True
            body["request_ad_enabled"] = True
            body["ad_disabled"] = True
            result = run_script(
                "DragonReadPure.js", [self._response(base_url, body, argument=default_args)]
            )[0]
            payload = _json_body(_done(result))
            for key in formats + brands + metadata + tuple(scalar_fields):
                self.assertNotIn(key, payload, f"{base_url} {key}")
            for key in protected:
                self.assertEqual(payload.get(key), body[key], f"{base_url} {key}")
            for key in switches:
                self.assertIs(payload.get(key), False, f"{base_url} {key}")
            self.assertIs(payload.get("ad_disabled"), True)
            self.assertIs(payload.get("request_ad_enabled"), True)

        login_scalars = {
            "code": 0,
            "layout": "vertical",
            "ad_url": "https://example.com/login",
            "ad_source": "pangle",
            "ad_sdk_config": {"login_required": True, "title": "登录配置"},
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, login_scalars, argument=default_args)],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("ad_url"), login_scalars["ad_url"])
        self.assertEqual(payload.get("ad_sdk_config"), login_scalars["ad_sdk_config"])
        self.assertNotIn("ad_source", payload)

        popup_body = {
            "code": 0,
            "express_ad_popup": {"title": "Express 弹窗"},
            "square_popup": {"title": "方格弹窗"},
            "bottom_sheet_ad_popup": {"title": "底栏弹窗"},
            "huawei_popup": {"title": "华为弹窗"},
            "google_ad_popup": {"title": "Google 弹窗"},
            "request_ad_popup": {"title": "请求弹窗"},
            "reader_config": {"title": "阅读器配置"},
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    popup_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "express_ad_popup",
            "square_popup",
            "bottom_sheet_ad_popup",
            "huawei_popup",
            "google_ad_popup",
        ):
            self.assertNotIn(key, payload, key)
        self.assertEqual(payload.get("request_ad_popup"), popup_body["request_ad_popup"])
        self.assertEqual(payload.get("reader_config"), popup_body["reader_config"])

        urls = (
            "https://reading.snssdk.com/reading/reader/page/express_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/square_image_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom_sheet_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/huawei_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/google_ad?x=1",
            "https://reading.snssdk.com/reading/reader/express_ad_kwai?x=1",
            "https://reading.snssdk.com/reading/reader/reel_ad_pangolin?x=1",
            "https://reading.snssdk.com/reading/reader/express_kwai_popup?x=1",
            "https://reading.snssdk.com/reading/reader/huawei_ad?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in urls]
        )
        for target, result in zip(urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/express_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/huawei_config?x=1",
            "https://reading.snssdk.com/reading/reader/google_config?x=1",
            "https://reading.snssdk.com/reading/reader/login_huawei_ad?x=1",
            "https://reading.snssdk.com/reading/reader/huawei_ad?need_login=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_more_formats_platforms_metadata_and_feed_card_ad(self):
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://reading.snssdk.com/reading/reader/page/splash_ad?x=1"
        reader_base = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        formats = (
            "full_screen_video_ad",
            "fullScreenVideoAd",
            "full_screen_image_ad",
            "landscape_video_ad",
            "portrait_video_ad",
            "native_banner_ad",
            "nativeBannerAd",
            "banner_video_ad",
            "feed_banner_ad",
            "video_reward_ad",
        )
        brands = (
            "tiktok_ad",
            "tiktok_banner",
            "tiktok_ads",
            "tiktokads_banner",
            "linkedin_ad",
            "linkedin_ads",
            "pinterest_ad",
            "reddit_ad",
            "douyin_ad",
            "douyin_banner",
            "soul_ad",
            "zhihu_ad",
            "bilibili_ad",
            "bilibili_banner",
            "iqiyi_ad",
            "youku_ad",
            "mgtv_ad",
            "taptap_ad",
            "tiktokPopup",
            "tiktok_ad_popup",
            "linkedinPopup",
            "linkedin_popup",
        )
        metadata = (
            "ad_template_id",
            "ad_network_name",
            "ad_platform",
            "ad_sdk_version",
            "ad_app_version",
            "ad_cache_key",
            "ad_filled",
            "ad_error",
            "ad_error_detail",
            "ad_cpc",
            "ad_floor_price",
            "ad_limit",
            "adTemplateId",
            "adNetworkName",
            "adPlatform",
            "adSdkVersion",
            "adAppVersion",
            "adCacheKey",
            "adFilled",
            "adError",
            "adErrorDetail",
            "adCpc",
            "adFloorPrice",
            "adLimit",
        )
        protected = (
            "feed_card",
            "feed_card_config",
            "tiktok_config",
            "linkedin_config",
            "tiktok_ad_config",
            "tiktok_ads_config",
            "linkedin_ad_config",
            "bilibili_ads_config",
            "ad_platform_config",
            "ad_network_config",
            "meta_ads_config",
        )
        switches = (
            "feedCardAdEnable",
            "showFeedCardAd",
            "fullScreenVideoAdEnable",
            "showFullScreenVideoAd",
            "landscapeVideoAdShow",
            "nativeBannerAdEnable",
            "bannerVideoAdSwitch",
            "feedBannerAdShow",
            "videoRewardAdEnable",
        )
        body = dict(reader_base)
        body["feed_card_ad"] = {"title": "信息流广告卡片"}
        for key in formats + brands + metadata + protected:
            body[key] = {"title": key}
        for key in switches:
            body[key] = True
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in formats + brands + metadata:
            self.assertNotIn(key, payload, key)
        for key in protected:
            self.assertEqual(payload.get(key), body[key], key)
        for key in switches:
            self.assertIs(payload.get(key), False, key)
        self.assertNotIn("feed_card_ad", payload)

        scalar_body = dict(reader_base)
        scalar_body.update(
            {
                "ad_cpc": 12,
                "ad_error_detail": "timeout",
                "ad_platform": "pangle",
                "ad_filled": 1,
                "ad_limit": "3",
                "ad_floor_price": 0.5,
            }
        )
        result = run_script(
            "DragonReadPure.js", [self._response(generic_url, scalar_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "ad_cpc",
            "ad_error_detail",
            "ad_platform",
            "ad_filled",
            "ad_limit",
            "ad_floor_price",
        ):
            self.assertNotIn(key, payload, key)

        login_body = dict(reader_base)
        login_body.update(
            {
                "ad_platform": {"login_required": True},
                "ad_error_detail": "timeout",
                "tiktok_ad": {"login_url": "https://example.com/login"},
                "feed_card_ad": {"login_hint": "登录后查看"},
                "adTemplateId": {"need_login": True},
            }
        )
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, login_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("ad_platform"), {"login_required": True})
        self.assertEqual(payload.get("tiktok_ad"), {"login_url": "https://example.com/login"})
        self.assertEqual(payload.get("feed_card_ad"), {"login_hint": "登录后查看"})
        self.assertEqual(payload.get("adTemplateId"), {"need_login": True})
        self.assertNotIn("ad_error_detail", payload)

        off_args = {
            "clean_api": 1,
            "popup_clean": 0,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        off_body = dict(reader_base)
        off_body.update(
            {
                "full_screen_video_ad": {"title": "全屏视频"},
                "nativeBannerAd": {"title": "原生横幅"},
                "feed_card_ad": {"title": "广告卡片"},
                "fullScreenVideoAdEnable": True,
                "feedCardAdEnable": True,
                "feed_card": {"id": "ok"},
            }
        )
        result = run_script(
            "DragonReadPure.js", [self._response(generic_url, off_body, argument=off_args)]
        )[0]
        self.assertEqual(_done(result), {})

        urls = (
            "full_screen_video_ad",
            "full_screen_video_ad_popup",
            "full-screen-video-ad",
            "full_screen_image_ad",
            "landscape_video_ad",
            "portrait_video_ad",
            "native_banner_ad",
            "banner_video_ad",
            "feed_banner_ad",
            "video_reward_ad",
            "tiktok_ad",
            "tiktok_banner",
            "tiktok_popup",
            "linkedin_ad",
            "pinterest_ad",
            "reddit_ad",
            "douyin_ad",
            "douyin_banner",
            "soul_ad",
            "zhihu_ad",
            "bilibili_ad",
            "iqiyi_ad",
            "youku_ad",
            "mgtv_ad",
            "taptap_ad",
            "express_ad_tiktok",
            "express_ad_linkedin",
            "square_tiktok",
            "square_linkedin",
            "express_tiktok_popup",
            "native_express_ad_pinterest",
            "full_screen_video_ad_kwai",
            "native_banner_ad_pangle",
            "tiktokads_banner",
            "tiktokads_ad",
        )
        targets = [
            f"https://reading.snssdk.com/reading/reader/page/{name}?x=1"
            for name in urls
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in targets]
        )
        for target, result in zip(targets, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/native_banner_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/tiktok_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/douyin_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/express_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/full_screen_video_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/full_screen_video_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/login_tiktok_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/tiktok_ad?need_login=1",
            "https://reading.snssdk.com/reading/reader/page/login_express_ad_kwai?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_card?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_card_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_card_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/ad_platform_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/ad_template_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/tiktok_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/tiktok_ads_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/bilibili_config?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

        config_args = dict(args)
        config_args["empty_ad_sdk"] = 1
        config_result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    "https://reading.snssdk.com/reading/reader/page/native_banner_config?x=1",
                    {"code": 0, "native_banner_config": {"title": "配置"}},
                    argument=config_args,
                )
            ],
        )[0]
        self.assertEqual(_json_body(_done(config_result)), {"code": 0})

    def test_reader_more_metadata_load_states_popup_formats_and_url_tokens(self):
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://reading.snssdk.com/reading/reader/page/splash_ad?x=1"
        reader_base = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        meta_names = (
            "size",
            "width",
            "height",
            "status",
            "state",
            "ctype",
            "debug",
            "token",
            "nonce",
            "response_type",
            "template_name",
            "geo",
            "country",
            "city",
            "language",
            "orientation",
            "os",
            "device",
            "model",
            "brand",
            "maker",
            "network_version",
            "sdk_name",
            "load_status",
            "load_state",
            "fill_rate",
            "cost",
            "revenue",
            "income",
            "click_rate",
            "ctr",
            "cvr",
            "expire_at",
            "start_time",
            "end_time",
            "publish_time",
            "update_timestamp",
            "raw",
            "extra_json",
            "json",
            "content_json",
            "meta_json",
            "debug_info",
            "template",
            "network",
            "sdk",
            "version_name",
            "sub_channel",
            "media_id",
            "publisher_id",
            "account_id",
            "user_id",
            "device_id",
            "idfa",
            "oaid",
            "imei",
            "android_id",
            "ip",
            "ua",
        )
        meta_keys = []
        for name in meta_names:
            meta_keys.append("ad_" + name)
            meta_keys.append("ad" + "".join(part.title() for part in name.split("_")))
        meta_body = dict(reader_base)
        for key in meta_keys:
            meta_body[key] = "meta-value"
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, meta_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in meta_keys:
            self.assertNotIn(key, payload, key)

        login_body = dict(reader_base)
        login_body.update(
            {
                "ad_template": {"login_required": True},
                "ad_sdk": "login_required",
                "ad_network": {"need_login": True},
                "ad_geo": "请登录后查看",
                "ad_size": "x",
                "ad_state": "timeout",
            }
        )
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, login_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("ad_template"), {"login_required": True})
        self.assertEqual(payload.get("ad_sdk"), "login_required")
        self.assertEqual(payload.get("ad_network"), {"need_login": True})
        self.assertEqual(payload.get("ad_geo"), "请登录后查看")
        self.assertNotIn("ad_size", payload)
        self.assertNotIn("ad_state", payload)

        switch_keys = (
            "banner_video_ad_load",
            "banner_video_ad_loading",
            "banner_video_ad_preload",
            "banner_video_ad_preloading",
            "loadBannerVideoAd",
            "preloadBannerVideoAd",
            "showNativeCardAdLoading",
            "full_screen_video_ad_preload",
            "video_banner_ad_load",
            "native_card_ad_preload",
            "draw_video_ad_loading",
            "showVideoBannerAdPreload",
            "imageBannerAdLoading",
        )
        switch_body = dict(reader_base)
        switch_body["ad_size"] = "x"
        for key in switch_keys:
            switch_body[key] = True
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, switch_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertNotIn("ad_size", payload)

        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_keys = (
            "banner_video_popup",
            "banner_video_dialog",
            "banner_video_ad_popup",
            "banner_video_ad_dialog",
            "linkedin_banner_video_popup",
            "tiktok_full_screen_video_popup",
            "pinterest_native_banner_popup",
            "full_screen_video_ad_linkedin_popup",
            "video_banner_popup",
            "image_banner_dialog",
            "native_card_popup",
            "draw_video_ad_dialog",
            "linkedin_native_card_popup",
            "tiktok_video_banner_popup",
        )
        popup_switches = (
            "show_banner_video_popup",
            "banner_video_popup_enable",
            "video_banner_popup_enable",
            "native_card_dialog_enable",
            "image_banner_popup_enable",
            "draw_video_popup_enable",
            "linkedin_native_card_popup_enable",
        )
        popup_body = {"code": 0, "layout": "vertical"}
        for key in popup_keys:
            popup_body[key] = {"title": key}
        for key in popup_switches:
            popup_body[key] = True
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload, key)
        for key in popup_switches:
            self.assertIs(payload.get(key), False, key)

        url_names = (
            "video_banner_ad",
            "video_banner_ad_linkedin",
            "video-banner-ad-tiktok",
            "image_banner_ad",
            "image_banner_ad_tiktok",
            "native_card_ad",
            "native_card_ad_pangle",
            "draw_video_ad",
            "draw_video_ad_linkedin",
            "draw-video-ad",
        )
        targets = [
            f"https://reading.snssdk.com/reading/reader/page/{name}?x=1"
            for name in url_names
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in targets]
        )
        for target, result in zip(targets, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/video_banner_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/image_banner_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_card_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/draw_video_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/login_video_banner_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_card_ad?need_login=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_more_prefix_platform_formats_short_metadata_and_text_link(self):
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://reading.snssdk.com/reading/reader/page/splash_ad?x=1"
        reader_base = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        formats = (
            "large_image",
            "gif",
            "text_link",
            "short",
            "native_video",
            "vertical_video",
            "horizontal_video",
            "landscape",
            "portrait",
            "app_install",
            "deep_link",
            "dynamic",
            "template",
            "image",
            "playable",
        )
        object_keys = []
        for fmt in formats:
            object_keys.extend(
                (
                    f"{fmt}_ad",
                    f"ad_{fmt}",
                    f"ads_{fmt}",
                    f"adv_{fmt}",
                    f"{fmt}_ad_linkedin",
                    f"linkedin_{fmt}_ad",
                    f"ad_{fmt}_linkedin",
                    f"ad_linkedin_{fmt}",
                    f"ad_{fmt}_linkedin_ad",
                    f"ad_linkedin_{fmt}_ad",
                )
            )
        protected_config_keys = [
            "ad_large_image_config",
            "ad_text_link_config",
            "ad_short_config",
        ]
        for fmt in formats:
            protected_config_keys.extend(
                (
                    f"linkedin_{fmt}_config",
                    f"{fmt}_ad_linkedin_config",
                )
            )
        object_body = dict(reader_base)
        for key in object_keys:
            object_body[key] = {"title": key}
        for key in protected_config_keys:
            object_body[key] = {"enabled": True}
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, object_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in object_keys:
            self.assertNotIn(key, payload, key)
        for key in protected_config_keys:
            self.assertEqual(payload.get(key), {"enabled": True}, key)

        login_keys = (
            "ad_large_image",
            "ad_large_image_title",
            "linkedin_large_image_ad",
            "ad_large_image_linkedin",
            "ad_linkedin_large_image",
            "show_linkedin_large_image_ad",
            "ad_short_linkedin",
        )
        login_body = dict(reader_base)
        login_body["ad_size"] = "x"
        for key in login_keys:
            login_body[key] = "请登录后查看"
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, login_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("ad_size", payload)
        for key in login_keys:
            self.assertEqual(payload.get(key), "请登录后查看", key)

        switch_keys = []
        for fmt in formats:
            switch_keys.extend(
                (
                    f"ad_{fmt}_enable",
                    f"show_ad_{fmt}",
                    f"is_ad_{fmt}_loading",
                    f"ad_{fmt}_linkedin_enable",
                    f"ad_linkedin_{fmt}_enable",
                    f"show_ad_linkedin_{fmt}",
                    f"is_ad_{fmt}_linkedin_loading",
                    f"ad_{fmt}_linkedin_ad_enable",
                )
            )
        switch_body = dict(reader_base)
        for key in switch_keys:
            switch_body[key] = True
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, switch_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)

        meta_names = (
            "ad_code ad_flag ad_format ad_key ad_keyword ad_size advertiser advertiser_name app_version_name aspect_ratio audio auto_refresh "
            "bid_amount bidfloor_price brand_name budget caid campaign_name carrier category channel_name client_time close_enable close_seconds "
            "config_json copywriting cpm_rate create_at creative_name cta cta_button currency daily_budget data_json debug_mode density "
            "desc_str device_brand device_model display_time district ecpm_rate end end_at end_timestamp exchange_rate expire_timestamp expired "
            "ext extension extension_json format freq freq_cap gaid headline height_px imei_md5 imp_id is_ad "
            "is_ads is_advert is_test json_data json_json json_str keyword keywords lat latitude lat_lng lng "
            "location longitude mac media_name meta metadata_json mock modify_time net_type network_type oaid_md5 openudid "
            "os_version params params_json payload payload_json provider province publisher_name px quality query ratio "
            "refresh_enable refresh_time region render_timeout request_timestamp response_code response_json response_msg response_timestamp result_json risk risk_level "
            "score screen_height screen_orientation screen_width sdk_ver sdk_version_name search_query server_time show_timeout signature sim_operator skip_duration "
            "skip_enable skip_seconds skip_time slogan start start_at start_timestamp status_code sub_category sub_channel_name system_version template_version "
            "test_mode time timestamp title_str total_budget ts udid update_at user_agent vendor version_code video_duration "
            "width_px wifi wifi_bssid wifi_ssid "
        ).split()
        self.assertEqual(len(meta_names), 148)
        meta_body = dict(reader_base)
        meta_keys = []
        for name in meta_names:
            meta_keys.append("ad_" + name)
            meta_keys.append("ad" + "".join(part.title() for part in name.split("_")))
        for key in meta_keys:
            meta_body[key] = "meta-value"
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, meta_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in meta_keys:
            self.assertNotIn(key, payload, key)

        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_keys = (
            "large_image_popup",
            "small_image_dialog",
            "single_image_popup",
            "three_image_popup",
            "multi_image_popup",
            "image_popup",
            "gif_popup",
            "text_link_popup",
            "text_link_dialog",
            "linkedin_large_image_popup",
            "tiktok_text_link_popup",
            "linkedin_text_link_popup",
            "large_image_linkedin_popup",
            "short_popup",
            "linkedin_short_popup",
            "short_ad_popup",
            "short_ad_dialog",
            "linkedin_gif_popup",
            "playable_popup",
            "native_video_popup",
            "vertical_video_popup",
            "horizontal_video_popup",
            "landscape_popup",
            "portrait_popup",
            "app_install_popup",
            "deep_link_popup",
            "dynamic_popup",
            "template_popup",
            "popup_large_image",
            "popup_text_link",
            "popup_short",
            "dialog_large_image",
            "dialog_text_link",
        )
        popup_switches = (
            "text_link_popup_enable",
            "show_text_link_popup",
            "large_image_popup_enable",
            "show_large_image_popup",
            "short_popup_enable",
            "show_short_popup",
            "linkedin_text_link_popup_enable",
            "show_linkedin_large_image_popup",
            "show_linkedin_text_link_popup",
            "short_ad_popup_enable",
            "gif_popup_enable",
            "show_tiktok_large_image_popup",
            "linkedin_large_image_popup_enable",
        )
        popup_body = {"code": 0, "layout": "vertical"}
        for key in popup_keys:
            popup_body[key] = {"title": key}
        for key in popup_switches:
            popup_body[key] = True
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            self.assertNotIn(key, payload, key)
        for key in popup_switches:
            self.assertIs(payload.get(key), False, key)

        popup_login_body = {"code": 0, "layout": "vertical"}
        for key in (
            "large_image_popup",
            "text_link_popup",
            "linkedin_large_image_popup",
            "short_popup",
            "ad_large_image_popup",
        ):
            popup_login_body[key] = "请登录后查看"
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_login_body, argument=popup_args)],
        )[0]
        self.assertEqual(_done(result), {})

        url_names = (
            "short_ad",
            "linkedin_short_ad",
            "short_ad_linkedin",
            "short_popup",
            "linkedin_short_popup",
            "short_ad_popup",
            "text_link_popup",
            "text_link_dialog",
            "linkedin_text_link_popup",
            "large_image_popup",
            "linkedin_large_image_popup",
            "large_image_linkedin_popup",
            "large_image_ad_linkedin",
            "linkedin_large_image_ad",
            "gif_ad_linkedin",
            "playable_popup",
            "native_video_popup",
            "vertical_video_popup",
            "horizontal_video_popup",
            "landscape_popup",
            "portrait_popup",
            "app_install_popup",
            "deep_link_popup",
            "dynamic_popup",
            "template_popup",
            "image_ad",
            "small_image_dialog",
            "short_ad_dialog",
        )
        targets = [
            f"https://reading.snssdk.com/reading/reader/page/{name}?x=1"
            for name in url_names
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in targets]
        )
        for target, result in zip(targets, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/text_link_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin_large_image_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/short_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/short_popup_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/login_text_link_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/long_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_card?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_platform_ad_format_urls_popup_metadata_and_extra_fields(self):
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://reading.snssdk.com/reading/reader/page/splash_ad?x=1"
        reader_base = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        formats = (
            "large_image",
            "text_link",
            "short",
            "native",
            "video",
            "gif",
            "image",
            "banner_native",
            "feed_video",
            "splash_image",
            "rewarded_video",
            "native_video",
            "vertical_video",
            "horizontal_video",
            "landscape",
            "portrait",
            "app_install",
            "deep_link",
            "dynamic",
            "template",
            "playable",
        )
        object_keys = []
        switch_keys = []
        for fmt in formats:
            object_keys.extend(
                (
                    f"linkedin_ad_{fmt}",
                    f"linkedin_ad_{fmt}_card",
                    f"meta_ad_{fmt}",
                )
            )
            switch_keys.extend(
                (
                    f"linkedin_ad_{fmt}_enable",
                    f"show_linkedin_ad_{fmt}",
                    f"is_linkedin_ad_{fmt}_loading",
                    f"linkedin_ad_{fmt}_popup_enable",
                )
            )
        protected_config_keys = (
            "linkedin_ad_large_image_config",
            "linkedin_ad_text_link_setting",
            "large_image_linkedin_ad_config",
            "meta_ad_native_config",
        )
        object_body = dict(reader_base)
        for key in object_keys:
            object_body[key] = {"title": key}
        for key in switch_keys:
            object_body[key] = True
        for key in protected_config_keys:
            object_body[key] = {"enabled": True}
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, object_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in object_keys:
            self.assertNotIn(key, payload, key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        for key in protected_config_keys:
            self.assertEqual(payload.get(key), {"enabled": True}, key)

        login_keys = (
            "linkedin_ad_large_image",
            "linkedin_ad_text_link_title",
            "show_linkedin_ad_native",
            "linkedin_ad_gif_enable",
        )
        login_body = dict(reader_base)
        login_body["ad_size"] = "x"
        for key in login_keys:
            login_body[key] = "请登录后查看"
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, login_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        self.assertNotIn("ad_size", payload)
        for key in login_keys:
            self.assertEqual(payload.get(key), "请登录后查看", key)

        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_keys = (
            "linkedin_ad_native_popup",
            "linkedin_ad_large_image_dialog",
            "linkedin_ad_text_link_ad_popup",
            "meta_ad_large_image_popup",
            "linkedin_ad_large_image_modal",
            "large_image_linkedin_ad_popup",
            "text_link_meta_ad_popup",
            "popup_linkedin_ad_native",
            "dialog_text_link_linkedin_ad",
            "large_image_linkedin_ad_popup_enable",
            "linkedin_ad_large_image_popup_enable",
            "show_linkedin_ad_native_popup",
        )
        popup_body = {"code": 0, "layout": "vertical"}
        for key in popup_keys:
            popup_body[key] = True if ("_enable" in key or key.startswith("show_")) else {"title": key}
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_keys:
            if "_enable" in key or key.startswith("show_"):
                self.assertIs(payload.get(key), False, key)
            else:
                self.assertNotIn(key, payload, key)

        popup_login_body = {"code": 0, "layout": "vertical"}
        for key in (
            "linkedin_ad_native_popup",
            "linkedin_ad_large_image_dialog",
            "large_image_linkedin_ad_popup",
        ):
            popup_login_body[key] = "请登录后查看"
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_login_body, argument=popup_args)],
        )[0]
        self.assertEqual(_done(result), {})

        url_names = (
            "large_image_linkedin_ad",
            "text_link_meta_ad",
            "large_image_linkedin_ads",
            "large_image_linkedin_ad_popup",
            "linkedin_ad_large_image",
            "linkedin_ad_text_link_popup",
            "linkedin_ad_text_link_dialog",
            "linkedin_ads_native",
            "linkedin_ad_large_image_ad",
            "linkedin_ad_gif_popup",
            "short_ad",
            "linkedin_large_image",
        )
        targets = [
            f"https://reading.snssdk.com/reading/reader/page/{name}?x=1"
            for name in url_names
        ]
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in targets]
        )
        for target, result in zip(targets, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        protected_urls = (
            "https://reading.snssdk.com/reading/reader/page/large_image_linkedin_ad_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin_ad_large_image_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin_ad_large_image?login=1",
            "https://reading.snssdk.com/reading/reader/page/login_short_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/long_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/feed_card?x=1",
        )
        results = run_script(
            "DragonReadPure.js", [{"request": {"url": target}} for target in protected_urls]
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

        meta_names = (
            "activity_name age age_range album_id author author_id auto_close auto_close_time bg_color book_name brand_id browser "
            "business category_id chapter_id classify client client_ip color comment company cost_type crowd_id currency_code "
            "daily_limit day_limit delivery delivery_type device_type discount district_id download draw effect end_date enter "
            "episode_id event_name exchange expire_days fall feedback fill finish flag font font_size frequency_limit "
            "from gender grade has_ad hide history home hour_limit identifier init installed keyword_list "
            "launch level like limit_count local location_id lock mark max_age media min_age money "
            "month_limit multi name name_id new next night note notify number offer offer_id "
            "operator order_id origin other owner page_id partner pattern pkg_name place play player "
            "plugin post pre preview priority_level product product_id progress provider_id public push quality_score "
            "rank rate record redirect region_id register release remain repeat reset resource_id reward "
            "rule rule_id sale save screen search select send server service set share "
            "sort stop store sub_type summary support system term test theme tool trade "
            "traffic uid union update upgrade upload use user valid value wait web "
            "week_limit win year_limit "
        ).split()
        self.assertEqual(len(meta_names), 159)
        meta_body = dict(reader_base)
        meta_keys = []
        for name in meta_names:
            meta_keys.append("ad_" + name)
            meta_keys.append("ad" + "".join(part.title() for part in name.split("_")))
        for key in meta_keys:
            meta_body[key] = "meta-value"
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, meta_body, argument=args)]
        )[0]
        payload = _json_body(_done(result))
        for key in meta_keys:
            self.assertNotIn(key, payload, key)

    def test_reader_placement_formats_platform_popups_and_url_boundaries(self):
        reader_url = "https://reading.snssdk.com/reading/reader/page/content?x=1"
        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_base = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        reader_args = {
            "clean_api": 1,
            "popup_clean": 0,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        new_formats = (
            "app_download app_jump app_redirect bottom_banner top_banner sticky_banner "
            "footer_banner header_banner side_banner corner_banner floating_banner float_banner "
            "popup_banner lock_screen exit_screen open_screen launch_screen splash_screen"
        ).split()
        ad_names = (
            "exit back pause resume welcome lock guide notification push inbox message search rank "
            "detail book chapter page reader widget startup boot pre mid post warm cold hot live audio "
            "home online"
        ).split()
        base_bases = (
            "app_download app_jump app_redirect bottom_banner top_banner sticky_banner footer_banner "
            "header_banner side_banner corner_banner floating_banner float_banner popup_banner lock_screen "
            "exit_screen open_screen launch_screen splash_screen notification push inbox message search rank "
            "detail book chapter page reader widget live audio home online exit back pause resume welcome lock "
            "startup boot pre mid post warm cold hot guide start"
        ).split()
        platforms = ("linkedin", "meta", "tiktok")
        object_keys = []
        switch_keys = []
        for fmt in new_formats:
            object_keys.extend((
                f"linkedin_{fmt}",
                f"{fmt}_meta",
                f"linkedin_ad_{fmt}",
                f"ad_{fmt}",
            ))
            switch_keys.extend((
                f"linkedin_{fmt}_enable",
                f"show_linkedin_ad_{fmt}",
                f"show_{fmt}_linkedin",
                f"show_ad_{fmt}",
            ))
        for name in ad_names:
            object_keys.extend((
                f"{name}_ad",
                f"{name}_ads",
                f"linkedin_{name}_ad",
                f"{name}_meta_ad",
                f"linkedin_ad_{name}_ad",
                f"ad_{name}_ad",
            ))
            switch_keys.extend((
                f"{name}_ad_enable",
                f"show_{name}_ad",
                f"show_{name}_linkedin_ad",
                f"{name}_linkedin_ad_enable",
            ))
        for base in base_bases:
            for platform in platforms:
                object_keys.extend((f"{base}_{platform}_ad", f"{base}_{platform}_ads"))
                switch_keys.extend((f"show_{base}_{platform}_ad", f"{base}_{platform}_ad_enable"))
        protected = {
            "audio_card": {"id": "audio-card"},
            "share_card": {"id": "share-card"},
            "product_card": {"id": "product-card"},
            "search_card": {"id": "search-card"},
            "book_name": "书名",
            "chapter_content": "正文",
            "side_button": {"id": "side-button"},
            "task_card": {"id": "task-card"},
            "member_card": {"id": "member-card"},
        }
        body = dict(reader_base)
        for key in object_keys:
            body[key] = {"id": key}
        for key in switch_keys:
            body[key] = True
        for key, value in protected.items():
            body[key] = value
        result = run_script(
            "DragonReadPure.js", [self._response(reader_url, body, argument=reader_args)]
        )[0]
        payload = _json_body(_done(result))
        for key in object_keys:
            self.assertNotIn(key, payload, key)
        for key in switch_keys:
            self.assertIs(payload.get(key), False, key)
        for key, value in protected.items():
            self.assertEqual(payload.get(key), value, key)

        url_targets = (
            "https://reading.snssdk.com/reading/reader/page/lock_screen_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom_banner_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin_exit_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/search_linkedin_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/back_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot_ad?x=1",
        )
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in url_targets],
        )
        for target, result in zip(url_targets, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        protected_urls = (
            "https://reading.snssdk.com/reading/bookapi/splash-screenshot",
            "https://reading.snssdk.com/reading/reader/page/audio_card?x=1",
        )
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in protected_urls],
        )
        for target, result in zip(protected_urls, results):
            self.assertEqual(_done(result), {}, target)

        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_objects = (
            "exit_popup",
            "back_popup",
            "pause_popup",
            "resume_popup",
            "lock_popup",
            "lock_screen_popup",
            "welcome_popup",
            "pre_popup",
            "post_popup",
            "online_popup",
            "linkedin_notification_popup",
            "linkedin_ad_notification_popup",
            "douyin_search_popup",
            "meta_exit_popup",
            "pinterest_guide_popup",
            "reddit_book_popup",
            "notification_popup_linkedin",
            "exit_popup_meta",
            "search_popup_tiktok",
            "book_popup_douyin",
        )
        popup_switches = (
            "tiktok_notification_popup_enable",
            "linkedin_notification_popup_show",
            "show_exit_popup",
            "exit_popup_enable",
            "show_back_popup",
            "back_popup_enable",
            "notification_popup_linkedin_show",
            "show_notification_popup_linkedin",
            "exit_popup_meta_enable",
            "show_exit_popup_meta",
            "search_popup_tiktok_show",
            "show_search_popup_tiktok",
        )
        popup_body = {"code": 0, "layout": "vertical"}
        for key in popup_objects:
            popup_body[key] = {"title": key}
        for key in popup_switches:
            popup_body[key] = True
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in popup_objects:
            self.assertNotIn(key, payload, key)
        for key in popup_switches:
            self.assertIs(payload.get(key), False, key)

        login_body = {"code": 0, "layout": "vertical"}
        for key in (
            "linkedin_exit_popup",
            "notification_popup_linkedin",
            "linkedin_notification_popup_show",
        ):
            login_body[key] = "请登录后查看"
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, login_body, argument=popup_args)],
        )[0]
        self.assertEqual(_done(result), {})

        gate_body = dict(reader_base)
        for key in (
            "exit_popup",
            "linkedin_notification_popup",
            "back_ad",
            "search_linkedin_ad",
            "linkedin_exit_ad",
            "hot_ad",
            "floating_banner_meta_ads",
        ):
            gate_body[key] = {"id": key}
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    gate_body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 0,
                        "reader_clean": 0,
                        "drama_clean": 0,
                        "empty_ad_sdk": 0,
                    },
                )
            ],
        )[0]
        self.assertEqual(_done(result), {})


    def test_reader_bare_placement_urls_camel_platforms_and_reverse_popup_login_guard(self):
        bare_urls = (
            "https://reading.snssdk.com/reading/reader/page/app_download?x=1",
            "https://reading.snssdk.com/reading/reader/page/app_jump?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/top_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/sticky_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/footer_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/header_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/side_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/corner_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/float_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/popup_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/exit_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/open_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/splash_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/app_download?x=1",
        )
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in bare_urls],
        )
        for target, result in zip(bare_urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        for token in (
            "app_download",
            "app_jump",
            "top_banner",
            "sticky_banner",
            "header_banner",
            "side_banner",
            "corner_banner",
            "lock_screen",
            "exit_screen",
        ):
            parts = token.split("_")
            camel = parts[0] + "".join(part.capitalize() for part in parts[1:])
            variant_urls = [
                f"https://reading.snssdk.com/reading/reader/page/{variant}?x=1"
                for variant in (token, token.replace("_", "-"), camel, token.replace("_", ""))
            ]
            variant_results = run_script(
                "DragonReadPure.js",
                [{"request": {"url": target}, "argument": url_args} for target in variant_urls],
            )
            for target, result in zip(variant_urls, variant_results):
                self._assert_empty_list_response(result)
                self.assertIsNone(result["error"], target)
        variant_urls = [
            f"https://reading.snssdk.com/reading/reader/page/{variant}?x=1"
            for variant in (
                "largeImageLinkedInAd",
                "large_image_linked_in_ad",
                "large-image-linked-in-ad",
                "linkedinAdLargeImage",
                "linkedin-ad-large-image",
                "linkedinadlargeimage",
                "nativeGdtAdPopup",
                "native_gdt_ad_popup",
                "native-gdt-ad-popup",
                "searchLinkedInAd",
                "search_linked_in_ad",
                "search-linkedin-ad",
                "searchlinkedinad",
                "bottomBannerLinkedInAd",
                "bottom_banner_linked_in_ad",
                "bottom-banner-linkedin-ad",
                "lockScreenLinkedInAd",
                "lock_screen_linked_in_ad",
                "lock-screen-linked-in-ad",
                "appDownloadAd",
                "app-download-ad",
                "lockScreenAd",
                "backAd",
                "hot-ad",
            )
        ]
        variant_results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in variant_urls],
        )
        for target, result in zip(variant_urls, variant_results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        for target in (
            "https://reading.snssdk.com/reading/bookapi/splash-screenshot?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock_screen_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/app_download_config?x=1",
            "https://reading.snssdk.com/reading/reader/page/appRedirect?x=1",
            "https://reading.snssdk.com/reading/reader/page/app-redirect?x=1",
            "https://reading.snssdk.com/reading/reader/page/lockScreenConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock-screen-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/appDownloadConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/app-download-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/splashScreenshot?x=1",
            "https://reading.snssdk.com/reading/reader/page/splash-screenshot?x=1",
            "https://reading.snssdk.com/reading/reader/page/notificationLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notification-linkedin?x=1",
            "https://reading.snssdk.com/reading/reader/page/backAdConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot-ad-config?x=1",
        ):
            result = run_script(
                "DragonReadPure.js", [{"request": {"url": target}, "argument": url_args}]
            )[0]
            self.assertEqual(_done(result), {}, target)

        reader_url = "https://reading.snssdk.com/reading/reader/page/content?x=1"
        reader_args = {
            "clean_api": 1,
            "popup_clean": 0,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        camel_objects = (
            "searchLinkedInAd",
            "backAdLinkedIn",
            "popupBannerLinkedIn",
            "searchTikTokAd",
            "searchTapTapAd",
            "searchAdMobAd",
            "searchInMobiAd",
            "searchAdColonyAd",
            "searchAppNexusAd",
            "searchBidMachineAd",
            "searchPubMaticAd",
            "searchSmartyAdsAd",
            "searchStartIOAd",
            "searchMBridgeAd",
            "searchAdFitAd",
            "searchAdFormAd",
            "searchLoopMeAd",
            "searchIQiyiAd",
        )
        camel_switches = (
            "showSearchLinkedInAd",
            "searchLinkedInAdEnable",
            "showSearchTikTokAd",
            "searchTikTokAdEnable",
            "searchAdMobAdEnable",
            "showSearchInMobiAd",
        )
        body = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
        }
        for key in camel_objects:
            body[key] = {"id": key}
        for key in camel_switches:
            body[key] = True
        protected = {
            "audio_card": {"id": "audio-card"},
            "share_card": {"id": "share-card"},
            "search_card": {"id": "search-card"},
            "book_name": "书名",
            "chapter_content": "正文",
        }
        body.update(protected)
        result = run_script(
            "DragonReadPure.js",
            [self._response(reader_url, body, argument=reader_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in camel_objects:
            self.assertNotIn(key, payload, key)
        for key in camel_switches:
            self.assertIs(payload.get(key), False, key)
        for key, value in protected.items():
            self.assertEqual(payload.get(key), value, key)

        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_body = {
            "code": 0,
            "layout": "vertical",
            "notificationPopupLinkedIn": {"title": "弹窗"},
            "exitPopupAdMob": {"title": "弹窗"},
            "notificationPopupTikTokShow": True,
            "searchPopupInMobiShow": True,
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(set(payload), {"code", "layout", "notificationPopupTikTokShow", "searchPopupInMobiShow"})
        self.assertIs(payload.get("notificationPopupTikTokShow"), False)
        self.assertIs(payload.get("searchPopupInMobiShow"), False)

        for switch_key in (
            "notification_popup_linkedin_show",
            "notificationPopupLinkedInShow",
        ):
            login_body = {
                "book_id": "b",
                switch_key: True,
                "title": "请登录后继续阅读",
                "linkedin_notification_popup": {"id": 1},
                "ad_info": {"x": 1},
            }
            result = run_script(
                "DragonReadPure.js",
                [self._response(generic_url, login_body, argument=popup_args)],
            )[0]
            payload = _json_body(_done(result))
            self.assertIs(payload.get(switch_key), True, switch_key)
            self.assertEqual(payload.get("title"), "请登录后继续阅读")
            self.assertNotIn("linkedin_notification_popup", payload)
            self.assertNotIn("ad_info", payload)


    def test_reader_category_widget_and_reverse_popup_url_variants(self):
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        positive_urls = [
            "https://reading.snssdk.com/reading/reader/page/shop_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopPopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/shoppopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadAppCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadappcard?x=1",
            "https://reading.snssdk.com/reading/reader/bottom/downloadBar",
            "https://reading.snssdk.com/reading/reader/bottom/downloadbar",
            "https://reading.snssdk.com/reading/reader/page/bottom/downloadAppCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom/downloadappcard?x=1",
            "https://reading.snssdk.com/reading/reader/page/openAppPopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/guideFloat?x=1",
            "https://reading.snssdk.com/reading/reader/page/taskBanner?x=1",
            "https://reading.snssdk.com/reading/reader/page/mallWelfare?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfarePage?x=1",
            "https://reading.snssdk.com/reading/reader/page/miAdsNative?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupTikTok?x=1",
            "https://reading.snssdk.com/reading/reader/page/exit-screen-popup-tiktok?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notificationPopupLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notification-popup-linkedin?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchPopupTikTok?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchPopupAdMob?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupLinkedInAd?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in positive_urls],
        )
        for target, result in zip(positive_urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        negative_urls = [
            "https://reading.snssdk.com/reading/reader/catalogList",
            "https://reading.snssdk.com/reading/reader/cataloglist",
            "https://reading.snssdk.com/reading/reader/commentList",
            "https://reading.snssdk.com/reading/reader/commentlist",
            "https://reading.snssdk.com/reading/reader/page/productCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/productcard?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/mallCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/goodsCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/taskCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/sideButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/vipCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/stayCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/memberCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/voucherCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/wheelCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadUrl?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadurl?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupConfig?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in negative_urls],
        )
        for target, result in zip(negative_urls, results):
            self.assertEqual(_done(result), {}, target)


    def test_reader_multitoken_category_button_and_bottom_footer_url_variants(self):
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        positive_urls = [
            "https://reading.snssdk.com/reading/reader/page/book_mall_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/book-mall-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bookMallAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/bookmallad?x=1",
            "https://reading.snssdk.com/reading/reader/page/live-stream-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/liveStreamBanner?x=1",
            "https://reading.snssdk.com/reading/reader/page/half-screen-banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/halfScreenFloat?x=1",
            "https://reading.snssdk.com/reading/reader/page/insert-screen-float?x=1",
            "https://reading.snssdk.com/reading/reader/page/insertScreenGuides?x=1",
            "https://reading.snssdk.com/reading/reader/page/brand-check-in?x=1",
            "https://reading.snssdk.com/reading/reader/page/infoFlowCheckIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/pangle-check-in?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfare-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfareButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/product-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/gold_coin_button?x=1",
            "https://reading.snssdk.com/reading/reader/page/goldCoinButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-guide-bar?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottomGuideBar?x=1",
            "https://reading.snssdk.com/reading/reader/page/footerTaskButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-welfare-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottomSplashAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/footer-guide-button?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in positive_urls],
        )
        for target, result in zip(positive_urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        negative_urls = [
            "https://reading.snssdk.com/reading/reader/page/sideButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/side-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/shareButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/feedbackButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/search-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/settingButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/footerShareButton?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in negative_urls],
        )
        for target, result in zip(negative_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_hyphen_platform_alias_url_variants(self):
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        positive_urls = [
            "https://reading.snssdk.com/reading/commerceapi/page/post-xiaomi-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/live-youku-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/meta-ads-ad-slider?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/top-banner-honor-ads-ad?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/top-banner-douyin-ads-ad?x=1",
            "https://api5-normal.fqnovel.com:8080/reading/reader/zalo-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/post_honor_ads_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/meta_ads_ad_slider?x=1",
            "https://reading.snssdk.com/reading/reader/page/dou_yin-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/dou-yin-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/i_qiyi-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/linked_in-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/snap_chat-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/tap_tap-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/tik_tok-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-dou_yin-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-i_qiyi-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-linked_in-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-snap_chat-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-tap_tap-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-tik_tok-ads-ad?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in positive_urls],
        )
        for target, result in zip(positive_urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)
        negative_urls = [
            "https://reading.snssdk.com/reading/reader/page/meta-ads-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/side-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/product-card?x=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in negative_urls],
        )
        for target, result in zip(negative_urls, results):
            self.assertEqual(_done(result), {}, target)

    def test_reader_extended_camel_platform_aliases(self):
        url_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        platforms = (
            ("byte_dance", "ByteDance"),
            ("net_ease", "NetEase"),
            ("harmony_os", "HarmonyOS"),
            ("mo_pub", "MoPub"),
            ("chart_boost", "ChartBoost"),
            ("tap_joy", "TapJoy"),
            ("snap_chat", "SnapChat"),
            ("kuai_shou", "KuaiShou"),
            ("you_dao", "YouDao"),
            ("dou_yin", "DouYin"),
            ("tou_tiao", "TouTiao"),
        )
        positive_urls = []
        for snake, camel in platforms:
            variants = (
                f"search_{snake}_ad",
                f"search-{snake.replace('_', '-')}-ad",
                f"search{camel}Ad",
                f"search{snake.replace('_', '')}ad",
            )
            positive_urls.extend(
                f"https://reading.snssdk.com/reading/reader/page/{variant}?x=1" for variant in variants
            )
            positive_urls.append(f"https://reading.snssdk.com/reading/reader/page/notificationPopup{camel}?x=1")
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": target}, "argument": url_args} for target in positive_urls],
        )
        for target, result in zip(positive_urls, results):
            self._assert_empty_list_response(result)
            self.assertIsNone(result["error"], target)

        reader_url = "https://reading.snssdk.com/reading/reader/page/content?x=1"
        reader_args = {
            "clean_api": 1,
            "popup_clean": 0,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        objects = [f"search{camel}Ad" for _, camel in platforms]
        switches = [f"showSearch{camel}Ad" for _, camel in platforms]
        switches += [f"search{camel}AdEnable" for _, camel in platforms[:3]]
        body = {
            "code": 0,
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
            "book_name": "书名",
        }
        for key in objects:
            body[key] = {"id": key}
        for key in switches:
            body[key] = True
        result = run_script(
            "DragonReadPure.js",
            [self._response(reader_url, body, argument=reader_args)],
        )[0]
        payload = _json_body(_done(result))
        for key in objects:
            self.assertNotIn(key, payload, key)
        for key in switches:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload.get("book_name"), "书名")
        self.assertEqual(payload.get("chapter_id"), "chapter-2")

        generic_url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        popup_args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        popup_body = {
            "code": 0,
            "layout": "vertical",
            "notificationPopupByteDance": {"title": "弹窗"},
            "notificationPopupHarmonyOS": {"title": "弹窗"},
            "notificationPopupMoPubShow": True,
            "searchPopupChartBoostShow": True,
        }
        result = run_script(
            "DragonReadPure.js",
            [self._response(generic_url, popup_body, argument=popup_args)],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(
            set(payload),
            {"code", "layout", "notificationPopupMoPubShow", "searchPopupChartBoostShow"},
        )
        self.assertIs(payload.get("notificationPopupMoPubShow"), False)
        self.assertIs(payload.get("searchPopupChartBoostShow"), False)

    def test_reader_feed_ad_item_detection_with_coalesced_ad_fields(self):
        url = "https://reading.snssdk.com/reading/reader/page/feed"
        args = {
            "clean_api": 1,
            "popup_clean": 1,
            "reader_clean": 1,
            "drama_clean": 0,
            "empty_ad_sdk": 1,
        }
        ad_items = [
            {"ad": None, "ads": [{"id": "1"}], "title": "广告卡片"},
            {"ad": False, "ads": True, "title": "广告卡片"},
            {"ad": {}, "advs": [{"id": "2"}], "title": "广告卡片"},
            {"adv": True, "title": "广告卡片"},
            {"advert": {"id": "3"}, "title": "广告卡片"},
            {"ad": None, "advertisements": [{"id": "4"}], "title": "广告卡片"},
        ]
        kept_items = [
            {"ad": {}, "title": "空占位"},
            {"ad": None, "ads": [{"id": "login"}], "title": "请登录后继续阅读"},
            {"id": "2", "title": "正文", "content": "正文内容"},
        ]
        body = {"code": 0, "items": ad_items + kept_items}
        result = run_script(
            "DragonReadPure.js",
            [self._response(url, body, argument=args)],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload.get("items"), kept_items)

    def test_platform_popup_switches_preserve_login_popup_protection(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        reader_url = "https://reading.snssdk.com/reading/reader/page/content?x=1"
        popup_switches = (
            "linkedinPopupShow",
            "linkedinDialogEnable",
            "popup_linkedin_native_show",
            "showLinkedinSplash",
            "exitScreenPopupLinkedInShow",
            "splash_admob_ads_show",
            "open_splash_admob_banner_show",
            "open_screen_linkedin_show",
        )
        popup_object = {"title": "弹窗"}
        p_only_popup_object = {"title": "广告弹窗"}
        base_args = {
            "clean_api": 1,
            "popup_clean": 0,
            "reader_clean": 0,
            "drama_clean": 0,
            "empty_ad_sdk": 0,
        }
        clean_body = {
            "code": 0,
            "layout": "vertical",
            "ad_info": {"id": "ad"},
            "linkedinAdsShow": True,
            "showLinkedInPopup": popup_object,
            "popup_linkedin_native_enable": p_only_popup_object,
        }
        for key in popup_switches:
            clean_body[key] = True
        login_body = {
            "book_id": "book-1",
            "chapter_id": "chapter-2",
            "layout": "vertical",
            "paragraphs": [{"content": "正文内容"}],
            "content": "正文内容",
            "ad_info": {"id": "ad"},
            "login_popup": {"title": "请登录后查看"},
            "showLinkedInPopup": popup_object,
            "popup_linkedin_native_enable": p_only_popup_object,
        }
        for key in popup_switches:
            login_body[key] = True
        scenarios = [self._response(url, clean_body, argument=base_args)]
        login_patches = (
            {"popup_clean": 1, "reader_clean": 1},
            {"popup_clean": 0, "reader_clean": 1},
            {"popup_clean": 1, "reader_clean": 0},
        )
        for patch in login_patches:
            scenarios.append(
                self._response(
                    reader_url,
                    login_body,
                    argument=dict(base_args, **patch),
                )
            )
        results = run_script("DragonReadPure.js", scenarios)
        payload = _json_body(_done(results[0]))
        self.assertNotIn("ad_info", payload)
        self.assertIs(payload.get("linkedinAdsShow"), False)
        self.assertNotIn("showLinkedInPopup", payload)
        self.assertNotIn("popup_linkedin_native_enable", payload)
        for key in popup_switches:
            self.assertIs(payload.get(key), False, key)

        for patch, result in zip(login_patches, results[1:]):
            with self.subTest(patch=patch):
                payload = _json_body(_done(result))
                self.assertNotIn("ad_info", payload)
                self.assertEqual(
                    payload.get("login_popup"), {"title": "请登录后查看"}
                )
                self.assertEqual(
                    payload.get("showLinkedInPopup"), popup_object
                )
                self.assertEqual(
                    payload.get("popup_linkedin_native_enable"),
                    p_only_popup_object,
                )
                for key in popup_switches:
                    self.assertIs(payload.get(key), True, key)


    def test_round1_ad_formats_promotion_metadata_popup_scalar_and_status_strings(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/bookapi/get"
        args = {
            "empty_ad_sdk": 0,
            "clean_api": 1,
            "popup_clean": 1,
            "drama_clean": 1,
            "reader_clean": 1,
        }
        format_objects = (
            "mrecAd",
            "offerWallConfig",
            "companionAd",
            "loadingSplashAd",
            "safeAreaAdConfig",
            "rewardedModalAd",
            "popup_mrec_linkedin",
            "popupNativeLinkedin",
        )
        promotion_objects = (
            "promotion_info",
            "promotion_obj",
            "promotion_object",
            "promotionInfo",
        )
        metadata_keys = (
            "ad_skip",
            "adSkips",
            "ad_times",
            "ad_charge_info",
            "ad_count_down",
            "ad_clickable",
            "ad_ext_json",
        )
        preserved_objects = {
            "safe_area": {"top": 1},
            "loading_splash": {"image": "普通启动图"},
            "in_page": {"enabled": 1},
            "out_page": {"enabled": 1},
            "companion": {"name": "普通伴随信息"},
            "shopping": {"items": [1]},
            "ad_count": "8",
            "promotion": ["满减", "热销"],
            "promotions": {"discount": 0.8, "title": "满减活动"},
            "promotion_module": [{"id": "p-1", "title": "普通优惠"}],
            "promotion_card": {"book_id": "book-3", "drama_id": "d-5", "title": "书推卡片"},
            "book_promotion": {"title": "书籍推广"},
        }
        object_body = {
            "code": 0,
            "chapter_id": "chapter-1",
            "content": "正文内容",
            "ad_info": {"id": "ad"},
            **preserved_objects,
        }
        for key in format_objects + promotion_objects:
            object_body[key] = {"id": key, "title": "推广"}
        for key in metadata_keys:
            object_body[key] = {"value": 1}

        switch_keys = (
            "mrecAd",
            "mrecAdEnable",
            "offerWallAd",
            "loadingSplashAd",
            "safeAreaAd",
            "rewardedModalAd",
            "companionAd",
            "nativeDisplayAd",
            "shoppableAd",
            "linkedinMrecAd",
            "mrecAdLinkedin",
            "showPopupMrecLinkedin",
            "isPopupMrecLinkedin",
        )
        popup_keys = (
            "popupAd",
            "popupHome",
            "splashPopup",
            "loadingSplashPopup",
            "mrecPopup",
            "offerwallPopup",
            "popupMrecLinkedin",
            "mrecPopupLinkedin",
            "linkedinMrecPopup",
        )
        expected_status = {
            "promotion_enable": "disabled",
            "promotion_show": "hide",
            "mrecAdShow": "hidden",
            "offerWallAdEnable": "inactive",
            "safeAreaAdShow": "disallowed",
            "loadingSplashAdEnable": "unavailable",
            "popupAdShow": "unloaded",
            "popupMrecLinkedinShow": "hide",
            "popup_mrec_linkedin_show": "hide",
            "linkedinMrecAdShow": "hidden",
            "mrecAdLinkedinShow": "hidden",
        }
        switch_body = {
            "code": 0,
            "chapter_id": "chapter-1",
            "content": "正文内容",
            "ad_info": {"id": "ad"},
            "promotion_enable": "enable",
            "promotion_show": "display",
            "mrecAdShow": "visible",
            "offerWallAdEnable": "active",
            "safeAreaAdShow": "allowed",
            "loadingSplashAdEnable": "available",
            "popupAdShow": "loaded",
            "popupMrecLinkedinShow": "display",
            "popup_mrec_linkedin_show": "display",
            "linkedinMrecAdShow": "visible",
            "mrecAdLinkedinShow": "visible",
        }
        for key in switch_keys + popup_keys:
            switch_body[key] = True

        ad_types = (
            "mrec",
            "medium_rectangle",
            "offerwall",
            "offer_wall",
            "companion_ad",
            "interscroller",
            "native_display",
            "shoppable",
            "shopping_ad",
            "inpage_ad",
            "loading_splash_ad",
            "rewarded_modal_ad",
            "safe_area_ad",
        )
        array_body = [
            {"type": "paragraph", "id": 1, "content": "正文一"},
            {"type": "paragraph", "id": 2, "content": "正文二"},
            {"type": "shopping_cart", "id": 99},
        ]
        for index, ad_type in enumerate(ad_types, 3):
            array_body.append({"type": ad_type, "id": index, "title": "广告"})

        scenarios = [
            self._response(url, object_body, argument=args),
            self._response(url, switch_body, argument=args),
            self._response(url, array_body, argument=args),
        ]
        results = run_script("DragonReadPure.js", scenarios)

        obj_payload = _json_body(_done(results[0]))
        self.assertEqual(obj_payload.get("content"), "正文内容")
        self.assertEqual(obj_payload.get("chapter_id"), "chapter-1")
        for key in ("ad_info",) + format_objects + promotion_objects + metadata_keys:
            self.assertNotIn(key, obj_payload, key)
        for key, expected in preserved_objects.items():
            self.assertEqual(obj_payload.get(key), expected, key)

        switch_payload = _json_body(_done(results[1]))
        self.assertEqual(switch_payload.get("content"), "正文内容")
        self.assertNotIn("ad_info", switch_payload)
        for key in switch_keys + popup_keys:
            self.assertIs(switch_payload.get(key), False, key)
        for key, expected in expected_status.items():
            self.assertEqual(switch_payload.get(key), expected, key)

        array_payload = _json_body(_done(results[2]))
        self.assertIsInstance(array_payload, list)
        kept_types = [item.get("type") for item in array_payload if isinstance(item, dict)]
        self.assertEqual(kept_types, ["paragraph", "paragraph", "shopping_cart"])

    def test_login_named_subtrees_are_preserved_without_leaking_ad_fields(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/reader/chapter"
        login_popup = {
            "title": "请登录",
            "login_title": "登录",
            "ad_banner": {"id": "banner-1"},
            "has_ad": True,
            "popup_show": True,
        }
        popup = {
            "title": "登录弹窗",
            "login_url": "https://example.com/login",
            "ad_banner": {"id": "banner-2"},
            "popup_show": True,
            "has_ad": True,
        }
        login_item = {
            "title": "请登录",
            "login_title": "登录",
            "ad_banner": {"id": "banner-3"},
            "has_ad": True,
        }
        body = {
            "chapter_id": "1",
            "content": "正文",
            "ad_info": {"id": "ad-1"},
            "login_popup": login_popup,
            "popup": popup,
            "elements": [
                login_item,
                {"type": "paragraph", "text": "正文"},
            ],
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "drama_clean": 1,
                        "reader_clean": 1,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        self.assertEqual(payload["login_popup"], login_popup)
        self.assertEqual(payload["popup"], popup)
        self.assertEqual(payload["elements"], [login_item, {"type": "paragraph", "text": "正文"}])
        self.assertNotIn("ad_info", payload)

    def test_numeric_popup_switches_clean_but_count_and_timing_metadata_survive(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/reader/chapter"
        body = {
            "chapter_id": "1",
            "content": "正文",
            "member_popup": 1,
            "popup_interstitial_ad": 1,
            "search_native": 1,
            "profile_page_banner": 1,
            "popup_count": 2,
            "popup_show_count": 2,
            "popup_cooldown": 60,
            "popup_wait": 3,
            "popup_interval": 5,
            "popup_limit": 1,
            "ad_count": 3,
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "drama_clean": 1,
                        "reader_clean": 1,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in ("member_popup", "popup_interstitial_ad", "search_native"):
            self.assertEqual(payload.get(key), 0, key)
        self.assertEqual(payload.get("profile_page_banner"), 0)
        for key, expected in {
            "popup_count": 2,
            "popup_show_count": 2,
            "popup_cooldown": 60,
            "popup_wait": 3,
            "popup_interval": 5,
            "popup_limit": 1,
            "ad_count": 3,
        }.items():
            self.assertEqual(payload.get(key), expected, key)

    def test_page_placement_popup_interstitial_and_permission_popup_tokens(self):
        url = "https://api5-normal-lf.fqnovel.com/reading/reader/chapter"
        body = {
            "chapter_id": "1",
            "content": "正文",
            "home_page_ad": True,
            "home_page_banner": True,
            "detail_page_ad": True,
            "profile_ad": True,
            "profile_page_banner": True,
            "search_native": True,
            "search_page_banner": True,
            "return_ad": True,
            "reopen_ad": True,
            "reenter_ad": True,
            "reentry_ad": True,
            "permission_ad": True,
            "permission_popup": True,
            "teen_mode_popup": True,
            "activity_center_popup": True,
            "popup_interstitial": True,
            "popup_interstitial_ad": True,
            "popup_interstitial_show": "enable",
            "article_ad": True,
        }
        result = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    url,
                    body,
                    argument={
                        "clean_api": 1,
                        "popup_clean": 1,
                        "drama_clean": 1,
                        "reader_clean": 1,
                    },
                )
            ],
        )[0]
        payload = _json_body(_done(result))
        for key in (
            "home_page_ad",
            "home_page_banner",
            "detail_page_ad",
            "profile_ad",
            "profile_page_banner",
            "search_native",
            "search_page_banner",
            "return_ad",
            "reopen_ad",
            "reenter_ad",
            "reentry_ad",
            "permission_ad",
            "permission_popup",
            "teen_mode_popup",
            "activity_center_popup",
            "popup_interstitial",
            "popup_interstitial_ad",
            "article_ad",
        ):
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(payload.get("popup_interstitial_show"), "disabled")

    def test_page_placement_reader_popup_and_article_urls_return_empty_list(self):
        positive = [
            "https://reading.snssdk.com/reading/reader/page/home_page_ad",
            "https://reading.snssdk.com/reading/reader/page/home_page_banner",
            "https://reading.snssdk.com/reading/reader/page/detail_page_ad",
            "https://reading.snssdk.com/reading/reader/page/profile_page_banner",
            "https://reading.snssdk.com/reading/reader/page/search_page_banner",
            "https://reading.snssdk.com/reading/reader/page/search_native",
            "https://reading.snssdk.com/reading/reader/page/search_native_ad",
            "https://reading.snssdk.com/reading/reader/page/home_page_gdt_ad",
            "https://reading.snssdk.com/reading/reader/page/profile_page_banner_tiktok",
            "https://reading.snssdk.com/reading/reader/page/home_page_banner_gdt",
            "https://reading.snssdk.com/reading/reader/page/permission_popup",
            "https://reading.snssdk.com/reading/reader/page/teen_mode_popup",
            "https://reading.snssdk.com/reading/reader/page/activity_center_popup",
            "https://reading.snssdk.com/reading/reader/page/popup_interstitial",
            "https://reading.snssdk.com/reading/reader/page/popup_interstitial_ad",
            "https://reading.snssdk.com/reading/reader/page/homePageBanner",
            "https://reading.snssdk.com/reading/reader/page/permission-popup",
            "https://reading.snssdk.com/reading/reader/page/popup-interstitial-ad",
            "https://reading.snssdk.com/reading/reader/page/article_ad",
            "https://reading.snssdk.com/reading/reader/article_ad",
        ]
        negative = [
            "https://reading.snssdk.com/reading/reader/page/search_page",
            "https://reading.snssdk.com/reading/reader/page/home_page",
            "https://reading.snssdk.com/reading/reader/page/profile",
            "https://reading.snssdk.com/reading/reader/page/permission",
            "https://reading.snssdk.com/reading/reader/page/search_history",
            "https://reading.snssdk.com/reading/reader/page/home_page_config",
            "https://reading.snssdk.com/reading/reader/page/downloadUrlConfig",
            "https://reading.snssdk.com/reading/reader/page/popup_config",
            "https://reading.snssdk.com/reading/reader/page/permission_request",
            "https://reading.snssdk.com/reading/reader/page/content",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad_config",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad?login_url=x",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad?need_login=1",
        ]
        results = run_script(
            "DragonReadPure.js",
            [{"request": {"url": url}} for url in positive + negative],
        )
        for index, result in enumerate(results[: len(positive)]):
            self._assert_empty_list_response(result)
        for index, result in enumerate(results[len(positive) :]):
            self.assertEqual(_done(result), {}, negative[index])

    def test_generic_ad_status_switches_banner_and_non_reader_format_cleanup(self):
        url = "https://reading.snssdk.com/reading/reader/general"
        body = {
            "ad_info": {"id": 0},
            "is_show_ad": True,
            "ad_response_status": True,
            "ad_close_switch": "1",
            "ad_skip_status": 1,
            "ad_sdk_enable": "true",
            "ad_service_switch": "yes",
            "ad_frequency_switch": True,
            "ad_show_control": "on",
            "ad_load_control": True,
            "ad_is_show": 1,
            "show_feed_ad": True,
            "is_banner_ad": "1",
            "banner_ad_switch": True,
            "banner_ad_enable": "true",
            "ad_banner_show_status": 1,
            "native_ad_switch": True,
            "feed_ad_switch": "1",
            "mrec_ad_switch": True,
            "text_link_ad_switch": True,
            "large_image_ad_switch": True,
            "ad_native_switch": True,
            "ad_banner_switch": True,
            "ad_feed_switch": True,
            "native_ad_info": {"id": 1},
            "ad_native_info": {"id": 2},
            "banner_ad_obj": {"id": 3},
            "ad_banner_info": {"id": 4},
            "ad_load_interval": 30000,
            "ad_request_interval": 5000,
            "ad_config": "true",
            "banner_ad": 1,
            "feed_card_ad": True,
            "banner_address": "x",
            "book_note": "c1",
        }
        gated_body = {
            "ad_info": {
                "login_url": "https://example.com/login",
                "title": "登录广告配置",
            },
            "native_ad_switch": True,
            "feed_ad_switch": True,
            "ad_native_info": {"id": 1},
            "ad_popup_enable": True,
            "is_ad_splash": True,
            "book_note": "c1",
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1}),
                self._response(
                    url,
                    {"ad_info": True, "chapter_id": "c1", "normal": "keep"},
                    argument={"clean_api": 1},
                ),
                self._response(
                    url,
                    gated_body,
                    argument={"clean_api": 1, "reader_clean": 0, "popup_clean": 0},
                ),
                self._response(
                    url, gated_body, argument={"clean_api": 1, "reader_clean": 1}
                ),
            ],
        )
        cleaned = _json_body(_done(results[0]))
        expected_switches = {
            "is_show_ad": False,
            "ad_response_status": False,
            "ad_close_switch": "0",
            "ad_skip_status": 0,
            "ad_sdk_enable": "false",
            "ad_service_switch": "no",
            "ad_frequency_switch": False,
            "ad_show_control": "off",
            "ad_load_control": False,
            "ad_is_show": 0,
            "show_feed_ad": False,
            "is_banner_ad": "0",
            "banner_ad_switch": False,
            "banner_ad_enable": "false",
            "ad_banner_show_status": 0,
            "native_ad_switch": False,
            "feed_ad_switch": "0",
            "mrec_ad_switch": False,
            "text_link_ad_switch": False,
            "large_image_ad_switch": False,
            "ad_native_switch": False,
            "ad_banner_switch": False,
            "ad_feed_switch": False,
            "feed_card_ad": False,
        }
        for key, expected in expected_switches.items():
            self.assertEqual(cleaned.get(key), expected, key)
        for key in (
            "ad_info",
            "native_ad_info",
            "ad_native_info",
            "banner_ad_obj",
            "ad_banner_info",
            "ad_load_interval",
            "ad_request_interval",
        ):
            self.assertNotIn(key, cleaned, key)
        self.assertEqual(cleaned.get("ad_config"), "false")
        self.assertEqual(cleaned.get("banner_ad"), 0)
        self.assertEqual(cleaned.get("banner_address"), "x")
        self.assertEqual(cleaned.get("book_note"), "c1")
        self.assertEqual(
            _json_body(_done(results[1])),
            {"ad_info": False, "chapter_id": "c1", "normal": "keep"},
        )
        self.assertEqual(_done(results[2]), {})
        enabled = _json_body(_done(results[3]))
        self.assertIs(enabled.get("native_ad_switch"), False)
        self.assertIs(enabled.get("feed_ad_switch"), False)
        self.assertEqual(
            enabled.get("ad_info"),
            {
                "login_url": "https://example.com/login",
                "title": "登录广告配置",
            },
        )
        self.assertEqual(enabled.get("book_note"), "c1")
        self.assertNotIn("ad_native_info", enabled)
        self.assertIs(enabled.get("ad_popup_enable"), True)


    def test_reader_metadata_precedence_timing_index_and_readiness_flags(self):
        url = "https://reading.snssdk.com/reading/reader/general"
        body = {
            "chapter_id": "c1",
            "content": "normal",
            "load_delay": 10,
            "show_priority": 2,
            "chapter_index": 3,
            "shadow_delay": 5,
            "ad_closed": True,
            "request_ad_enabled": True,
            "ad_disabled": True,
            "adStatus": 1,
            "ad_state": "loaded",
            "adLoadStatus": 1,
            "ad_load_state": "loaded",
            "adRefreshEnable": "true",
            "ad_close_enable": "true",
            "adSkipEnable": "true",
            "adInitTimeout": 12345,
            "ad_fill_timeout": 12345,
            "adPreloadTimeout": 12345,
            "adInitInterval": 12345,
            "ad_load_interval": 30000,
            "ad_load_delay": 12345,
            "adShowDelay": 12345,
            "ad_request_delay": 12345,
            "adRetryDelay": 12345,
            "ad_refresh_delay": 12345,
            "ad_delay": 120,
            "adLoadIndex": 1,
            "ad_show_index": 2,
            "adLoadSeq": 3,
            "adShowPriority": 10,
            "ad_priority": 5,
            "ad_response_status": True,
            "ad_skip_status": 1,
            "ad_banner_show_status": 1,
            "ad_close_switch": "1",
            "adShowable": True,
            "ad_loadable": True,
            "adRenderable": True,
            "ad_playable": True,
            "adPrepared": True,
            "ad_initialized": True,
            "adRequesting": True,
            "ad_loading": True,
            "adSuccess": True,
            "ad_load_success": True,
            "ad_succeeded": True,
        }
        non_reader = {
            "book_id": "b",
            "adLoadDelay": 12345,
            "adInitTimeout": 12345,
            "ad_show_priority": 12345,
            "ad_showable": True,
            "load_delay": 10,
        }
        login_meta = {
            "chapter_id": "c1",
            "content": "normal",
            "ad_status": {"login_url": "https://example.com/login", "title": "登录"},
            "ad_load_status": 1,
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(url, body, argument={"clean_api": 1, "reader_clean": 1}),
                self._response(
                    "https://reading.snssdk.com/reading/bookapi/get",
                    non_reader,
                    argument={"clean_api": 1, "reader_clean": 1},
                ),
                self._response(url, login_meta, argument={"clean_api": 1, "reader_clean": 1}),
            ],
        )
        cleaned = _json_body(_done(results[0]))
        self.assertEqual(cleaned.get("load_delay"), 10)
        self.assertEqual(cleaned.get("show_priority"), 2)
        self.assertEqual(cleaned.get("chapter_index"), 3)
        self.assertEqual(cleaned.get("shadow_delay"), 5)
        self.assertIs(cleaned.get("ad_closed"), True)
        self.assertIs(cleaned.get("request_ad_enabled"), True)
        self.assertIs(cleaned.get("ad_disabled"), True)
        for key in (
            "adStatus",
            "ad_state",
            "adLoadStatus",
            "ad_load_state",
            "adRefreshEnable",
            "ad_close_enable",
            "adSkipEnable",
            "adInitTimeout",
            "ad_fill_timeout",
            "adPreloadTimeout",
            "adInitInterval",
            "ad_load_interval",
            "ad_load_delay",
            "adShowDelay",
            "ad_request_delay",
            "adRetryDelay",
            "ad_refresh_delay",
            "ad_delay",
            "adLoadIndex",
            "ad_show_index",
            "adLoadSeq",
            "adShowPriority",
            "ad_priority",
        ):
            self.assertNotIn(key, cleaned, key)
        self.assertIs(cleaned.get("ad_response_status"), False)
        self.assertEqual(cleaned.get("ad_skip_status"), 0)
        self.assertEqual(cleaned.get("ad_banner_show_status"), 0)
        self.assertEqual(cleaned.get("ad_close_switch"), "0")
        for key in (
            "adShowable",
            "ad_loadable",
            "adRenderable",
            "ad_playable",
            "adPrepared",
            "ad_initialized",
            "adRequesting",
            "ad_loading",
            "adSuccess",
            "ad_load_success",
            "ad_succeeded",
        ):
            self.assertIs(cleaned.get(key), False, key)
        self.assertEqual(
            _json_body(_done(results[1])),
            {"book_id": "b", "ad_showable": False, "load_delay": 10},
        )
        self.assertEqual(
            _json_body(_done(results[2])),
            {
                "chapter_id": "c1",
                "content": "normal",
                "ad_status": {"login_url": "https://example.com/login", "title": "登录"},
            },
        )



    def test_generic_ad_containers_and_switch_isolation(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        container_body = {
            "chapter_id": "c1",
            "content": "normal",
            "book_note": "keep",
            "adCount": 5,
            "load_delay": 10,
            "adTaskInfo": {"id": 1},
            "adBrandInfo": {"id": 2},
            "ad_response_info": {"id": 3},
            "adCouponInfo": {"id": 4},
            "adDownloadInfo": {"id": 5},
            "adShowConfig": {"id": 6},
            "adTaskCount": 7,
            "ad_info": {"login_url": "https://example.com/login", "title": "登录"},
            "ad_login_info": {"id": 1},
            "ad_account_info": {"id": 2},
        }
        non_reader_body = {
            "book_id": "b",
            "adTaskInfo": {"id": 1},
            "ad_response_info": {"id": 2},
            "book_note": "keep",
        }
        gated_body = {
            "ad_task_info": {"id": 1},
            "book_note": "keep",
        }
        mixed_body = {
            "chapter_id": "c1",
            "content": "normal",
            "book_note": "keep",
            "ad_task_info": {"id": 1},
            "ad_drama_info": {"id": 2},
            "ad_splash_info": {"id": 3},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(reader_url, container_body, argument={"clean_api": 1, "reader_clean": 1}),
                self._response(non_reader_url, non_reader_body, argument={"clean_api": 1, "reader_clean": 1}),
                self._response(
                    reader_url,
                    gated_body,
                    argument={"clean_api": 1, "reader_clean": 0, "popup_clean": 0},
                ),
                self._response(
                    reader_url,
                    mixed_body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 0, "drama_clean": 0},
                ),
            ],
        )
        cleaned = _json_body(_done(results[0]))
        self.assertEqual(cleaned.get("book_note"), "keep")
        self.assertEqual(cleaned.get("adCount"), 5)
        self.assertEqual(cleaned.get("load_delay"), 10)
        self.assertEqual(cleaned.get("adTaskCount"), 7)
        self.assertEqual(
            cleaned.get("ad_info"),
            {"login_url": "https://example.com/login", "title": "登录"},
        )
        self.assertEqual(cleaned.get("ad_login_info"), {"id": 1})
        self.assertEqual(cleaned.get("ad_account_info"), {"id": 2})
        for key in (
            "adTaskInfo",
            "adBrandInfo",
            "ad_response_info",
            "adCouponInfo",
            "adDownloadInfo",
            "adShowConfig",
        ):
            self.assertNotIn(key, cleaned, key)
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})
        self.assertEqual(
            _json_body(_done(results[3])),
            {
                "chapter_id": "c1",
                "content": "normal",
                "book_note": "keep",
                "ad_drama_info": {"id": 2},
                "ad_splash_info": {"id": 3},
            },
        )



    def test_reader_extended_metadata_event_flags_and_container_variants(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_keys = (
            "adKey",
            "ad_ad_key",
            "adInitTime",
            "adCallbackTime",
            "adCountdown",
            "adSeconds",
            "adRemaining",
            "adMaxWait",
            "adTimeoutMs",
            "adIntervalMs",
            "adDelayMs",
            "adLoopCount",
            "adFillCount",
            "adErrorCount",
            "adRenderCount",
            "adWeight",
            "adPosition",
            "adPos",
            "adPlacementId",
            "adScenario",
            "adScene",
            "adChannel",
            "adElapsedTime",
            "adElapsed",
            "adDurationMs",
            "adRemainingSeconds",
            "adCountdownSeconds",
            "adDelaySeconds",
            "adIntervalSeconds",
            "adTimeoutSeconds",
            "adSkipCountdown",
            "adMaxRetry",
            "adRetryLimit",
            "adMaxRetryCount",
            "adMaxLoadRetry",
            "adPreloadCount",
            "adInitTimeoutMs",
            "adFillTimeoutMs",
            "adFetchTimeout",
            "adCallbackTimeout",
            "adResponseTimeout",
            "adWaitMs",
            "adLoopInterval",
            "adCacheTimeout",
            "adFillTimestamp",
            "adInitTimestamp",
            "adInitAt",
            "adLoadAt",
            "adShowAt",
            "adClickAt",
            "adCloseAt",
            "adLastShowTime",
            "adFirstShowTime",
            "adLastShow",
            "adFirstShow",
            "adEverShown",
            "adSkipCount",
            "adCloseCount",
            "adRefreshAt",
            "adLoadStartTime",
            "adLoadEndTime",
            "adShowStartTime",
            "adShowEndTime",
            "adDuration",
            "adTimeStamp",
            "adDelayTime",
            "adIntervalTime",
            "adExposeTime",
            "adClickTime",
            "adFailed",
            "adFailure",
            "adStale",
        )
        flag_keys = (
            "adCanLoad",
            "adNeedLoad",
            "adHasCache",
            "adShowNow",
            "adLoadNow",
            "adRendered",
            "adShown",
            "adRequested",
            "adImpressed",
            "adClicked",
            "adViewed",
            "adWatched",
            "adStarted",
            "adCompleted",
            "adFinished",
            "adDisplaying",
            "adPlaying",
            "adShowing",
            "adIsShowing",
            "adDone",
            "adOk",
            "adCached",
            "adWatch",
            "adLoadOk",
            "adLoadedOk",
            "adShownOk",
        )
        container_keys = (
            "adReports",
            "adStats",
            "adRecords",
            "adSnapshots",
            "adStores",
            "adCollections",
            "adMaps",
            "adDicts",
            "adArrays",
            "adBundles",
            "adNodes",
            "adTrees",
            "adQueues",
            "adPools",
            "adTables",
            "adDocs",
            "adDocuments",
            "adModels",
            "adSpecs",
            "adDescriptors",
            "adMessages",
            "adResultSet",
        )
        body = {
            "chapter_id": "c1",
            "content": "normal",
            "book_note": "keep",
            "adTimeoutMs": 0,
            "adDuration": 0,
            "adRefreshEnable": False,
            "adCount": 5,
            "load_delay": 10,
            "position": 2,
            "weight": 8,
            "channel": "reader",
            "adClosed": True,
            "adDisabled": True,
            "requestAdEnabled": True,
            "showCount": 123,
            "retryCount": 456,
            "loadTime": 789,
            "watchTime": 321,
            "viewTime": 654,
            "cacheDuration": 11,
            "viewDuration": 12,
            "watchDuration": 13,
            "playedDuration": 14,
            "showDuration": 15,
            "playDuration": 16,
            "loadDuration": 17,
            "renderDuration": 18,
            "adSession": {"id": 9},
            "adsSession": {"id": 8},
            "ad_network_config": {"title": "网络配置"},
            "gdt_config": {"title": "优量汇配置"},
            "ad_info": {"login_url": "https://example.com/login", "title": "登录"},
            "adReports": {"title": "报告", "login_url": "https://example.com/login"},
            "adSnapshots": [{"id": 1}],
        }
        for key in metadata_keys:
            body[key] = 12345
        for key in flag_keys:
            body[key] = True
        for key in container_keys:
            if key not in body:
                body[key] = {"id": 1}
        non_reader_body = {
            "book_note": "keep",
            "adReports": {"id": 1},
            "adStats": {"id": 2},
        }
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {"chapter_id": "c1", "content": "normal", "adInitTime": 123, "adShown": True},
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    non_reader_body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        self.assertEqual(payload.get("book_note"), "keep")
        self.assertEqual(payload.get("adCount"), 5)
        self.assertEqual(payload.get("load_delay"), 10)
        self.assertEqual(payload.get("position"), 2)
        self.assertEqual(payload.get("weight"), 8)
        self.assertEqual(payload.get("channel"), "reader")
        self.assertIs(payload.get("adClosed"), True)
        self.assertIs(payload.get("adDisabled"), True)
        self.assertIs(payload.get("requestAdEnabled"), True)
        self.assertEqual(payload.get("showCount"), 123)
        self.assertEqual(payload.get("retryCount"), 456)
        self.assertEqual(payload.get("loadTime"), 789)
        self.assertEqual(payload.get("watchTime"), 321)
        self.assertEqual(payload.get("viewTime"), 654)
        self.assertEqual(payload.get("cacheDuration"), 11)
        self.assertEqual(payload.get("viewDuration"), 12)
        self.assertEqual(payload.get("watchDuration"), 13)
        self.assertEqual(payload.get("playedDuration"), 14)
        self.assertEqual(payload.get("showDuration"), 15)
        self.assertEqual(payload.get("playDuration"), 16)
        self.assertEqual(payload.get("loadDuration"), 17)
        self.assertEqual(payload.get("renderDuration"), 18)
        self.assertEqual(payload.get("adSession"), {"id": 9})
        self.assertEqual(payload.get("adsSession"), {"id": 8})
        self.assertEqual(payload.get("ad_network_config"), {"title": "网络配置"})
        self.assertEqual(payload.get("gdt_config"), {"title": "优量汇配置"})
        self.assertEqual(
            payload.get("ad_info"),
            {"login_url": "https://example.com/login", "title": "登录"},
        )
        self.assertEqual(
            payload.get("adReports"),
            {"title": "报告", "login_url": "https://example.com/login"},
        )
        for key in metadata_keys + container_keys:
            if key == "adReports":
                continue
            self.assertNotIn(key, payload, key)
        for key in flag_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})


    def test_reader_compound_counts_timestamps_lifecycle_flags_and_telemetry_containers(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_keys = (
            "adDisplayCount",
            "adFinishCount",
            "adCompleteCount",
            "adStartCount",
            "adWatchCount",
            "adViewCount",
            "adSuccessCount",
            "adCacheCount",
            "adDismissCount",
            "adJumpCount",
            "adOpenCount",
            "adDownloadCount",
            "adCallbackTimestamp",
            "adRenderTimestamp",
            "adPlayTimestamp",
            "adFinishTimestamp",
            "adCreateTimestamp",
            "adLastShowTimestamp",
            "adNextRefreshTime",
            "adNextShowTime",
            "adCountdownTime",
            "adElapsedMs",
            "adRemainingMs",
            "adTotalTime",
            "adRequestFailed",
            "adShowFailed",
            "adRenderFailed",
            "adPlayFailed",
            "adHasFailed",
            "adHasError",
            "adShowError",
            "adFillError",
            "adExpireTime",
            "adLastLoaded",
            "adFirstLoaded",
        )
        flag_keys = (
            "adLoadFinish",
            "adLoadComplete",
            "adShowComplete",
            "adIsRendering",
            "adHasPlayed",
            "adNeedPreload",
        )
        container_keys = (
            "adAnalytics",
            "adTelemetry",
            "adDiagnostics",
            "adOverview",
            "adLifecycle",
            "adTimeline",
            "adPerformance",
            "adEngagement",
            "adInteraction",
        )
        body = {
            "chapter_id": "c1",
            "content": "normal",
            "book_note": "keep",
            "adCount": 5,
            "load_delay": 10,
            "position": 2,
            "weight": 8,
            "channel": "reader",
            "adClosed": True,
            "adDisabled": True,
            "adIsClosed": True,
            "requestAdEnabled": True,
            "ad_network_config": {"title": "网络配置"},
            "adAnalytics": {"title": "分析", "login_url": "https://example.com/login"},
            "adEngagement": [{"id": 1}],
        }
        for key in metadata_keys:
            body[key] = 12345
        for key in flag_keys:
            body[key] = True
        for key in container_keys:
            if key not in body:
                body[key] = {"id": 1}
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {"chapter_id": "c1", "content": "normal", "adDisplayCount": 123, "adLoadFinish": True, "adAnalytics": {"id": 1}},
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    {"book_note": "keep", "adAnalytics": {"id": 1}, "adTelemetry": {"id": 2}},
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        for key in (
            "book_note",
            "adCount",
            "load_delay",
            "position",
            "weight",
            "channel",
        ):
            self.assertIn(key, payload)
        self.assertEqual(payload.get("book_note"), "keep")
        self.assertEqual(payload.get("adCount"), 5)
        self.assertEqual(payload.get("load_delay"), 10)
        self.assertEqual(payload.get("position"), 2)
        self.assertEqual(payload.get("weight"), 8)
        self.assertEqual(payload.get("channel"), "reader")
        self.assertIs(payload.get("adClosed"), True)
        self.assertIs(payload.get("adDisabled"), True)
        self.assertIs(payload.get("adIsClosed"), True)
        self.assertIs(payload.get("requestAdEnabled"), True)
        self.assertEqual(payload.get("ad_network_config"), {"title": "网络配置"})
        self.assertEqual(
            payload.get("adAnalytics"),
            {"title": "分析", "login_url": "https://example.com/login"},
        )
        for key in metadata_keys + ("adTimeoutMs", "adDuration", "adRefreshEnable"):
            self.assertNotIn(key, payload, key)
        for key in flag_keys:
            self.assertIs(payload.get(key), False, key)
        for key in container_keys:
            if key == "adAnalytics":
                continue
            self.assertNotIn(key, payload, key)
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})


    def test_reader_plural_advert_prefix_metadata_switches_and_infra_containers(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_keys = (
            "adsTimeoutMs",
            "adsInitTime",
            "adsShowCount",
            "adsLastShowTime",
            "adsDuration",
            "adsFailed",
            "adsStale",
            "adsElapsedTime",
            "adsDurationMs",
            "adsRetryCount",
            "adsCallbackTime",
            "adsPlacementId",
            "adsChannel",
            "adsScene",
            "adsWeight",
            "adsPosition",
            "advTimeoutMs",
            "advLastShowTime",
            "advShowCount",
            "advDuration",
            "advFailed",
            "advElapsedTime",
            "advLoadTime",
            "advInitTime",
            "advertTimeoutMs",
            "advertShowCount",
            "advertDuration",
            "advertInitTime",
            "advertFailed",
            "adCacheDuration",
            "adViewDuration",
            "adWatchDuration",
            "adPlayedDuration",
            "adShowDuration",
            "adPlayDuration",
            "adLoadDuration",
            "adRenderDuration",
            "adsRenderFailed",
            "advertisementWatchDuration",
            "advertisementPlayedDuration",
            "advertisementCacheDuration",
        )
        flag_keys = (
            "advertCanLoad",
            "advertShowNow",
            "advCanFinish",
            "adsLoadFinish",
            "adsLoadSuccess",
            "adsRenderSuccess",
            "adsShowNow",
            "adsNeedPreload",
            "isAdsCanLoad",
            "hasAdsShown",
            "showAdsNow",
        )
        container_keys = (
            "adInsights",
            "adBenchmarks",
            "adAudit",
            "adAudits",
            "adServing",
            "adController",
            "adManager",
            "adDispatcher",
            "adFetcher",
            "adHandler",
            "adProcessor",
            "adScheduler",
            "adRouting",
            "adDispatch",
            "adService",
            "adsInsights",
            "adsController",
            "adsManager",
            "adsService",
            "advertAnalytics",
            "advertTelemetry",
        )
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [{"type": "paragraph", "text": "正文"}],
            "book_note": "keep",
            "adShown": True,
            "adCount": 5,
            "adsCount": 4,
            "advCount": 3,
            "position": 2,
            "weight": 8,
            "channel": "reader",
            "adClosed": True,
            "adDisabled": True,
            "requestAdEnabled": True,
            "ad_network_config": {"title": "网络配置"},
            "adInsights": {"title": "分析", "login_url": "https://example.com/login"},
        }
        for key in metadata_keys:
            body[key] = 12345 if not key.endswith("Duration") else 0
        for key in flag_keys:
            body[key] = True
        for key in container_keys:
            if key not in body:
                body[key] = {"id": 1}
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {"book_id": "b", "chapter_id": "c", "content": "正文", "adShown": True, "adsTimeoutMs": 123, "advertCanLoad": True},
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    {"book_note": "keep", "adInsights": {"id": 1}, "adManager": {"id": 2}},
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        self.assertEqual(payload.get("book_note"), "keep")
        self.assertEqual(payload.get("adCount"), 5)
        self.assertEqual(payload.get("adsCount"), 4)
        self.assertEqual(payload.get("advCount"), 3)
        self.assertEqual(payload.get("position"), 2)
        self.assertEqual(payload.get("weight"), 8)
        self.assertEqual(payload.get("channel"), "reader")
        self.assertIs(payload.get("adClosed"), True)
        self.assertIs(payload.get("adDisabled"), True)
        self.assertIs(payload.get("requestAdEnabled"), True)
        self.assertEqual(payload.get("ad_network_config"), {"title": "网络配置"})
        self.assertEqual(
            payload.get("adInsights"),
            {"title": "分析", "login_url": "https://example.com/login"},
        )
        for key in metadata_keys + container_keys:
            if key == "adInsights":
                continue
            self.assertNotIn(key, payload, key)
        for key in flag_keys:
            self.assertIs(payload.get(key), False, key)
        self.assertEqual(_done(results[1]), {})
        self.assertEqual(_done(results[2]), {})


    def test_reader_extended_count_time_failure_infra_and_platform_containers(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_keys = (
            "adsClickCount",
            "advPlayCount",
            "advertLoadCount",
            "advertisementRequestCount",
            "adResponseCount",
            "adExposureCount",
            "adsImpressionCount",
            "adTimeoutCount",
            "adActionCount",
            "adsInstallCount",
            "advConvertCount",
            "advertConversionCount",
            "advertisementPayCount",
            "adsRequestTime",
            "advResponseTime",
            "advertRenderTime",
            "advertisementShowTime",
            "adPlayTime",
            "adsFinishTime",
            "advCompleteTime",
            "advertCloseTime",
            "advertisementDismissTime",
            "adReportTime",
            "adsTrackTime",
            "advExposureTime",
            "advertExposeTime",
            "advertisementServeTime",
            "adFetchTime",
            "adsFirstLoadTime",
            "advLastLoadTime",
            "advertFirstRequestTime",
            "advertisementLastRequestTime",
            "adReadyTime",
            "adsCostTime",
            "advTimeCost",
            "advertLatency",
            "advertisementLatencyMs",
            "adsTimeout",
            "adsLoadFailed",
            "advLoadError",
            "advertRenderError",
            "advertisementDisplayFailed",
            "adRequestFailed",
            "adsRequestError",
            "advTimeoutFailed",
            "advertPlayFailed",
            "advertisementPlayError",
            "adsClickFailed",
            "advReportFailed",
            "advertUploadFailed",
            "adInvalid",
            "adsIsExpired",
            "advPhase",
            "advertStage",
            "advertisementId",
            "adsAdvId",
            "advAdvertId",
            "adRefreshCount",
            "adsFrequency",
            "adsDownloadApp",
            "advOpenApp",
            "advertOffline",
            "advertisementOfflineAd",
            "adRotator",
            "adsCallback",
            "advertDrawAd",
            "advertisementImageAd",
            "adNative",
            "adsNativeAd",
            "advPictureAd",
            "advertRewardVideo",
            "advertisementRewardVideoAd",
            "adsRewarded",
            "advRewardedVideo",
            "advertStream",
            "advertisementStreamAd",
        )
        container_keys = (
            "adProvider",
            "adsProviders",
            "adAdapter",
            "adsAdapters",
            "adAgent",
            "adBridge",
            "adsBroker",
            "adClient",
            "adsClients",
            "adContext",
            "adsContexts",
            "adCoordinator",
            "adsCoordinator",
            "adEngine",
            "adsEngines",
            "adFacade",
            "adsFactories",
            "adFactory",
            "adGateway",
            "adsGateways",
            "adHelper",
            "adsHelpers",
            "adHolder",
            "adsHolders",
            "adInstance",
            "adsInstances",
            "adInterceptor",
            "adsInterceptors",
            "adMiddleware",
            "adsMiddlewares",
            "adPipeline",
            "adsPipelines",
            "adPlugin",
            "adsPlugins",
            "adPresenter",
            "adsPresenters",
            "adProxy",
            "adsProxies",
            "adRepo",
            "adsRepos",
            "adRepository",
            "adsRepositories",
            "adRouter",
            "adsRouters",
            "adRuntime",
            "adsRuntimes",
            "adTracker",
            "adsTrackers",
            "adUtil",
            "adsUtils",
        )
        platform_keys = (
            "tencentAdManager",
            "tencentAdService",
            "gdtAdManager",
            "gdtAdService",
            "pangleAdManager",
            "pangleAdService",
            "bytedanceAdManager",
            "bytedanceAdService",
            "toutiaoAdManager",
            "toutiaoAdService",
            "ksAdManager",
            "kuaishouAdManager",
            "baiduAdManager",
            "sigmobAdManager",
            "mintegralAdManager",
            "gromoreAdManager",
            "gromoreAdService",
            "pangleAdProvider",
            "tencentAdTracker",
            "bytedanceAdController",
            "toutiaoAdScheduler",
        )
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [{"type": "paragraph", "text": "正文"}],
            "book_note": "keep",
            "adShown": True,
            "requestTime": 55,
            "clickCount": 66,
            "loadFailed": 77,
            "phase": "reading",
            "stage": "content",
            "callback": "keep",
            "native": "keep",
            "stream": "keep",
            "offline": "keep",
            "invalid": 0,
            "timeout": 5000,
            "userProvider": {"title": "用户"},
            "bookRouter": {"title": "书籍"},
            "pageEngine": {"title": "页面"},
            "adClosed": True,
            "adDisabled": True,
            "adIsClosed": True,
            "requestAdEnabled": True,
            "adCount": 5,
            "showCount": 123,
            "adSession": {"id": 9},
            "adsSession": {"id": 8},
            "ad_network_config": {"title": "网络配置"},
            "gdt_config": {"title": "优量汇配置"},
            "adTrackerConfig": {"id": 1},
        }
        for key in metadata_keys:
            body[key] = 12345 if not key.endswith(("Timeout", "Duration")) else 0
        for key in container_keys + platform_keys:
            body[key] = {"title": "x"}
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "elements": [{"type": "paragraph", "text": "正文"}],
                        "adShown": True,
                        "adContext": {"title": "上下文", "login_tip": "请登录"},
                        "tencentAdManager": {"title": "平台", "need_login": True},
                    },
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "adShown": True,
                        "adsClickCount": 5,
                        "adTracker": {"id": 1},
                        "tencentAdManager": {"id": 1},
                    },
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    {"book_note": "keep", "adShown": True, "adsClickCount": 5, "adTracker": {"id": 1}, "tencentAdManager": {"id": 1}},
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        self.assertEqual(payload.get("book_note"), "keep")
        self.assertEqual(payload.get("requestTime"), 55)
        self.assertEqual(payload.get("clickCount"), 66)
        self.assertEqual(payload.get("loadFailed"), 77)
        self.assertEqual(payload.get("phase"), "reading")
        self.assertEqual(payload.get("stage"), "content")
        self.assertEqual(payload.get("callback"), "keep")
        self.assertEqual(payload.get("native"), "keep")
        self.assertEqual(payload.get("stream"), "keep")
        self.assertEqual(payload.get("offline"), "keep")
        self.assertEqual(payload.get("invalid"), 0)
        self.assertEqual(payload.get("timeout"), 5000)
        self.assertEqual(payload.get("userProvider"), {"title": "用户"})
        self.assertEqual(payload.get("bookRouter"), {"title": "书籍"})
        self.assertEqual(payload.get("pageEngine"), {"title": "页面"})
        self.assertIs(payload.get("adClosed"), True)
        self.assertIs(payload.get("adDisabled"), True)
        self.assertIs(payload.get("adIsClosed"), True)
        self.assertIs(payload.get("requestAdEnabled"), True)
        self.assertEqual(payload.get("adCount"), 5)
        self.assertEqual(payload.get("showCount"), 123)
        self.assertEqual(payload.get("adSession"), {"id": 9})
        self.assertEqual(payload.get("adsSession"), {"id": 8})
        self.assertEqual(payload.get("ad_network_config"), {"title": "网络配置"})
        self.assertEqual(payload.get("gdt_config"), {"title": "优量汇配置"})
        self.assertEqual(payload.get("adTrackerConfig"), {"id": 1})
        for key in metadata_keys:
            self.assertNotIn(key, payload, key)
        for key in container_keys + platform_keys:
            self.assertNotIn(key, payload, key)
        second = _json_body(_done(results[1]))
        self.assertEqual(second.get("adContext"), {"title": "上下文", "login_tip": "请登录"})
        self.assertEqual(second.get("tencentAdManager"), {"title": "平台", "need_login": True})
        third = _json_body(_done(results[2]))
        self.assertEqual(third.get("book_id"), "b")
        self.assertIs(third.get("adShown"), False)
        self.assertEqual(third.get("adTracker"), {"id": 1})
        self.assertNotIn("adsClickCount", third)
        self.assertNotIn("tencentAdManager", third)
        fourth = _json_body(_done(results[3]))
        self.assertEqual(fourth.get("book_note"), "keep")
        self.assertIs(fourth.get("adShown"), False)
        self.assertEqual(fourth.get("adTracker"), {"id": 1})
        self.assertNotIn("adsClickCount", fourth)
        self.assertNotIn("tencentAdManager", fourth)


    def test_reader_fetch_metrics_creative_fields_infra_loaders_and_csj_platform(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_stems = (
            "fetch_duration",
            "fetch_count",
            "no_fill",
            "no_fill_count",
            "ecpm",
            "cpm",
            "request_id",
            "trace_id",
            "auction_id",
            "bid_id",
            "dispatch_id",
            "placement",
            "slot_id",
            "scene_id",
            "source_id",
            "group_id",
            "group_name",
            "creative_id",
            "position_id",
            "zone_id",
            "area_id",
            "slot_index",
            "request_at",
            "skip_at",
            "play_progress",
            "fail_code",
            "status_msg",
            "load_type",
            "show_type",
            "source_type",
            "updated_at",
            "retry_times",
            "show_times",
            "click_times",
            "load_times",
            "refresh_times",
            "play_times",
            "show_ts",
            "click_ts",
            "load_ts",
            "request_ts",
            "title",
            "subtitle",
            "description",
            "button_text",
            "close_text",
            "icon_url",
            "image_url",
            "logo_url",
            "video_url",
            "landing_url",
            "deeplink",
            "deep_link",
            "app_package",
            "app_name",
            "app_download_url",
        )
        container_stems = (
            "loader",
            "loaders",
            "listener",
            "listeners",
            "callback",
            "callbacks",
            "renderer",
            "renderers",
            "logger",
            "loggers",
            "reporter",
            "reporters",
            "observer",
            "observers",
            "mediator",
            "mediators",
            "orchestrator",
            "orchestrators",
            "registry",
            "registries",
            "builder",
            "builders",
            "driver",
            "drivers",
            "worker",
            "workers",
            "thread",
            "threads",
            "executor",
            "executors",
            "delegate",
            "delegates",
            "resolver",
            "resolvers",
            "selector",
            "selectors",
            "bidder",
            "bidders",
            "event_bus",
            "event_buses",
            "state_machine",
            "state_machines",
            "hook",
            "hooks",
            "linker",
            "linkers",
            "surface",
            "surfaces",
        )
        prefixes = ("ad", "ads", "adv", "advert", "advertisement")

        def _camel(stem):
            parts = stem.split("_")
            return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])

        def _key(prefix, stem):
            body = _camel(stem)
            return prefix + body[:1].upper() + body[1:]

        metadata_keys = tuple(_key(prefix, stem) for prefix in prefixes for stem in metadata_stems)
        container_keys = tuple(_key(prefix, stem) for prefix in prefixes for stem in container_stems)
        platform_keys = (
            "csjAdManager",
            "csjAdService",
            "csjAdLoader",
            "csjAdListener",
            "csjAdReporter",
            "csjAdEventBus",
            "csjAdStateMachine",
            "csjAdObserver",
            "csjAdOrchestrator",
            "csjAdRegistry",
            "csjAdUnit",
            "csjAdSlot",
            "csjAdPlacement",
        )
        plain_protected = (
            "title",
            "subtitle",
            "description",
            "buttonText",
            "closeText",
            "iconUrl",
            "imageUrl",
            "logoUrl",
            "videoUrl",
            "landingUrl",
            "deeplink",
            "deepLink",
            "appPackage",
            "appName",
            "appDownloadUrl",
            "requestId",
            "traceId",
            "auctionId",
            "bidId",
            "dispatchId",
            "placement",
            "slotId",
            "sceneId",
            "sourceId",
            "groupId",
            "groupName",
            "creativeId",
            "positionId",
            "zoneId",
            "areaId",
            "slotIndex",
            "requestAt",
            "skipAt",
            "playProgress",
            "failCode",
            "statusMsg",
            "loadType",
            "showType",
            "sourceType",
            "updatedAt",
            "retryTimes",
            "showTimes",
            "clickTimes",
            "loadTimes",
            "refreshTimes",
            "playTimes",
            "showTs",
            "clickTs",
            "loadTs",
            "requestTs",
            "ecpm",
            "cpm",
            "noFill",
            "noFillCount",
            "fetchCount",
            "fetchDuration",
            "loader",
            "listener",
            "callbacks",
            "renderer",
            "logger",
            "reporter",
            "observer",
            "mediator",
            "orchestrator",
            "registry",
            "builder",
            "driver",
            "worker",
            "thread",
            "executor",
            "delegate",
            "resolver",
            "selector",
            "bidder",
            "eventBus",
            "stateMachine",
            "hook",
            "linker",
            "surface",
        )
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [{"type": "paragraph", "text": "正文"}],
            "adShown": True,
        }
        body.update({key: 7 for key in metadata_keys})
        body.update({key: {"id": 1} for key in container_keys})
        body.update({key: {"id": 1} for key in platform_keys})
        body.update({key: "KEEP" for key in plain_protected})
        body.update(
            {
                "adClosed": True,
                "adDisabled": True,
                "adIsClosed": True,
                "requestAdEnabled": True,
                "adCount": 5,
                "showCount": 123,
                "requestTime": 55,
                "clickCount": 66,
                "loadFailed": 77,
                "phase": "reading",
                "stage": "content",
                "ad_network_config": {"title": "网络配置"},
                "gdt_config": {"title": "优量汇配置"},
                "adTrackerConfig": {"id": 1},
                "adSession": {"id": 9},
                "adsSession": {"id": 8},
                "csjConfig": {"title": "穿山甲配置"},
                "csjAdConfig": {"title": "穿山甲广告配置"},
            }
        )
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "elements": [{"type": "paragraph", "text": "正文"}],
                        "adShown": True,
                        "adFetchDuration": 7,
                        "csjAdManager": {"title": "平台", "need_login": True},
                        "adEventBus": {"title": "总线", "login_tip": "请登录"},
                    },
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "elements": [{"type": "paragraph", "text": "正文"}],
                        "adShown": True,
                        "adLoader": {"id": 1},
                        "csjAdManager": {"id": 1},
                        "adFetchDuration": 7,
                        "adClosed": True,
                    },
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    {
                        "book_note": "keep",
                        "adShown": True,
                        "adLoader": {"id": 1},
                        "csjAdManager": {"id": 1},
                        "adFetchDuration": 7,
                    },
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        self.assertEqual(payload.get("book_id"), "b")
        self.assertIs(payload.get("adShown"), False)
        for key in plain_protected:
            self.assertEqual(payload.get(key), "KEEP", key)
        self.assertEqual(
            {key: payload.get(key) for key in (
                "adClosed",
                "adDisabled",
                "adIsClosed",
                "requestAdEnabled",
                "adCount",
                "showCount",
                "requestTime",
                "clickCount",
                "loadFailed",
                "phase",
                "stage",
                "ad_network_config",
                "gdt_config",
                "adTrackerConfig",
                "adSession",
                "adsSession",
                "csjConfig",
                "csjAdConfig",
            )},
            {
                "adClosed": True,
                "adDisabled": True,
                "adIsClosed": True,
                "requestAdEnabled": True,
                "adCount": 5,
                "showCount": 123,
                "requestTime": 55,
                "clickCount": 66,
                "loadFailed": 77,
                "phase": "reading",
                "stage": "content",
                "ad_network_config": {"title": "网络配置"},
                "gdt_config": {"title": "优量汇配置"},
                "adTrackerConfig": {"id": 1},
                "adSession": {"id": 9},
                "adsSession": {"id": 8},
                "csjConfig": {"title": "穿山甲配置"},
                "csjAdConfig": {"title": "穿山甲广告配置"},
            },
        )
        for key in metadata_keys:
            self.assertNotIn(key, payload, key)
        for key in container_keys + platform_keys:
            self.assertNotIn(key, payload, key)
        second = _json_body(_done(results[1]))
        self.assertIs(second.get("adShown"), False)
        self.assertEqual(second.get("csjAdManager"), {"title": "平台", "need_login": True})
        self.assertEqual(second.get("adEventBus"), {"title": "总线", "login_tip": "请登录"})
        self.assertNotIn("adFetchDuration", second)
        third = _json_body(_done(results[2]))
        self.assertIs(third.get("adShown"), False)
        self.assertEqual(third.get("adLoader"), {"id": 1})
        self.assertIs(third.get("adClosed"), True)
        self.assertNotIn("csjAdManager", third)
        self.assertNotIn("adFetchDuration", third)
        fourth = _json_body(_done(results[3]))
        self.assertEqual(fourth.get("book_note"), "keep")
        self.assertIs(fourth.get("adShown"), False)
        self.assertEqual(fourth.get("adLoader"), {"id": 1})
        self.assertNotIn("csjAdManager", fourth)
        self.assertNotIn("adFetchDuration", fourth)

    def test_reader_creative_attribution_metrics_bus_config_guard_and_csj_static_urls(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        non_reader_url = "https://reading.snssdk.com/reading/bookapi/get"
        metadata_stems = (
            "desc", "text", "btn_text", "button", "button_label", "btn_label",
            "close_btn", "close_icon", "action_text", "cta_text", "cta_label",
            "label_text", "tip_text", "notice_text", "cover", "cover_url",
            "cover_urls", "video_cover", "video_cover_url", "video_cover_image",
            "icon", "image", "logo", "image_urls", "icon_urls", "logo_urls",
            "creative_url", "creative_urls", "material_url", "material_urls",
            "media_url", "media_urls", "play_url", "play_urls", "preview_url",
            "preview_urls", "video_urls", "img_url", "img_urls", "pic_url",
            "pic_urls", "picture_url", "big_image_url", "small_image_url",
            "banner_url", "banner_urls", "splash_url", "splash_urls",
            "creative_type", "material_type", "media_type", "cover_type",
            "click_url", "click_urls", "click_url_list", "click_url_list_v2",
            "click_track_url", "click_track_urls", "track_url", "track_urls",
            "tracking_url", "tracking_urls", "report_url", "report_urls",
            "monitor_url", "monitor_urls", "impression_url", "impression_urls",
            "expose_url", "expose_urls", "exposure_url", "exposure_urls",
            "event_url", "event_urls", "log_url", "log_urls", "notify_url",
            "callback_url", "callback_urls", "feedback_url", "landing_page",
            "landing_page_url", "landing_pages", "jump_url", "jump_urls",
            "open_url", "open_urls", "app_url", "app_urls", "h5_url", "h5_urls",
            "web_url", "web_urls", "scheme", "scheme_url", "deeplink_url",
            "deep_link_url", "universal_link", "universal_url", "action_url",
            "action_urls", "package_name", "package", "download_url",
            "download_urls", "event_id", "event_ids", "event_type", "event_types",
            "log_id", "log_ids", "log_type", "scene_code", "scene_codes",
            "placement_code", "placement_codes", "unit_code", "slot_code",
            "position_code", "creative_code", "material_code", "template_code",
            "group_code", "plan_code", "campaign_code", "advertiser_code",
            "bid_type", "bid_types", "bid_price", "bid_price_cny",
            "bid_price_cents", "bid_floor", "bid_floor_price", "floor_price_cny",
            "ecpm_cny", "cpm_cny", "income_cny", "revenue_cny", "cost_cny",
            "price_cny", "auction_price", "win_price", "win_price_cny",
            "bid_result", "bid_result_type", "auction_result",
            "auction_result_type", "auction_status", "bid_status",
            "render_status", "show_status", "display_status",
            "load_success_count", "load_fail_count", "load_error_count",
            "fill_success_count", "fill_fail_count", "fill_error_count",
            "request_success_count", "request_fail_count", "request_error_count",
            "show_success_count", "show_fail_count", "show_error_count",
            "click_success_count", "click_fail_count", "render_success_count",
            "render_fail_count", "render_error_count", "timeout_error_count",
            "play_success_count", "play_error_count", "finish_success_count",
            "close_success_count", "jump_success_count", "download_success_count",
            "convert_success_count", "exposure_success_count",
            "impression_success_count", "load_success_rate", "load_fail_rate",
            "fill_success_rate", "fill_reason", "fail_reason", "error_reason",
            "load_error_code", "render_error_code", "render_error_msg",
            "show_error_code", "click_error_code", "fail_msg",
            "error_description", "error_stack", "load_error_msg",
            "timeout_error_msg", "app_icon", "app_icon_url", "app_logo",
            "app_logo_url", "app_size", "app_category", "app_developer",
            "app_score", "app_rating", "app_download_count", "app_privacy_url",
            "app_permission_url", "app_package_name", "app_deeplink",
            "app_scheme", "app_universal_link", "developer", "developer_name",
            "company_name", "privacy_url", "permission_url",
            "privacy_policy_url", "user_agreement_url", "source_url",
            "click_event", "click_event_name", "expose_event",
            "expose_event_name", "show_event", "show_event_name",
            "track_event", "report_event", "impression_event",
            "conversion_event", "event_params", "click_id", "expose_id",
            "impression_id", "show_id", "conversion_id", "install_id",
            "channel_id", "track_id", "tracking_id",
        )
        self.assertEqual(len(metadata_stems), len(set(metadata_stems)))

        def camel(stem):
            parts = stem.split("_")
            return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])

        prefixes = ("ad", "ads", "adv", "advert", "advertisement")
        metadata_keys = [
            f"{prefix}{camel(stem)[0].upper()}{camel(stem)[1:]}"
            for prefix in prefixes
            for stem in metadata_stems
        ] + [
            "ad_desc", "ads_click_urls", "adv_load_success_count",
            "advert_event_id", "advertisement_track_urls",
            "ad_scheme", "ads_package_name", "adv_error_stack",
        ]
        container_keys = [f"{prefix}Bus" for prefix in prefixes] + [
            "csjAdBus",
            "csjAdConfigManager",
        ]
        config_preserved = {
            "csjAdConfig": {"title": "穿山甲广告配置"},
            "csjConfig": {"title": "穿山甲配置"},
            "csjBannerConfig": {"title": "穿山甲横幅配置"},
            "csjNativeConfig": {"title": "穿山甲原生配置"},
            "csj_ad_config": {"title": "穿山甲广告配置"},
            "csj_config": {"title": "穿山甲配置"},
            "csj_banner_config": {"title": "穿山甲横幅配置"},
            "csj_native_config": {"title": "穿山甲原生配置"},
            "gdtAdConfig": {"title": "优量汇广告配置"},
            "gdtBannerConfig": {"title": "优量汇横幅配置"},
            "gdt_config": {"title": "优量汇配置"},
            "ksAdConfig": {"title": "快手广告配置"},
            "pangleAdConfig": {"title": "Pangle 广告配置"},
            "tencentAdConfig": {"title": "腾讯广告配置"},
            "ad_network_config": {"title": "网络配置"},
            "adTrackerConfig": {"title": "埋点配置"},
            "csjAdPolicyConfig": {"title": "穿山甲策略配置"},
        }
        plain_protected = {
            "desc": "KEEP", "text": "KEEP", "button": "KEEP",
            "cover": "KEEP", "cover_url": "KEEP", "icon": "KEEP",
            "image": "KEEP", "logo": "KEEP", "click_url": "KEEP",
            "track_url": "KEEP", "report_url": "KEEP", "landing_page": "KEEP",
            "jump_url": "KEEP", "scheme": "KEEP", "package_name": "KEEP",
            "download_url": "KEEP", "event_id": "KEEP", "log_id": "KEEP",
            "scene_code": "KEEP", "bid_price": "KEEP",
            "load_success_count": "KEEP", "error_stack": "KEEP",
            "fill_reason": "KEEP", "auction_status": "KEEP",
            "app_icon": "KEEP", "developer": "KEEP", "company_name": "KEEP",
            "privacy_url": "KEEP", "source_url": "KEEP",
            "click_event": "KEEP", "event_params": "KEEP", "click_id": "KEEP",
        }
        guard_fields = {
            "adClosed": True,
            "adDisabled": True,
            "adIsClosed": True,
            "requestAdEnabled": True,
            "adCount": 5,
            "showCount": 123,
            "requestTime": 55,
            "clickCount": 66,
            "loadFailed": 77,
            "phase": "reading",
            "stage": "content",
        }
        body = {
            "book_id": "b",
            "chapter_id": "c",
            "content": "正文",
            "elements": [{"type": "paragraph", "text": "正文"}],
            "adShown": True,
        }
        for key in metadata_keys:
            body[key] = 7
        for key in container_keys:
            body[key] = {"id": 1}
        body.update(config_preserved)
        body.update(plain_protected)
        body.update(guard_fields)
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(
                    reader_url,
                    body,
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "elements": [{"type": "paragraph", "text": "正文"}],
                        "adShown": True,
                        "csjAdManager": {"id": 1, "need_login": True},
                        "adEventBus": {"id": 1, "login_tip": "请登录"},
                        "adBus": {"id": 1, "login_tip": "请登录"},
                        "adDesc": {"login_tip": "请登录"},
                    },
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
                self._response(
                    reader_url,
                    {
                        "book_id": "b",
                        "chapter_id": "c",
                        "content": "正文",
                        "elements": [{"type": "paragraph", "text": "正文"}],
                        "adShown": True,
                        "adBus": {"id": 1},
                        "csjAdManager": {"id": 1},
                        "adDesc": 7,
                        "adClosed": True,
                    },
                    argument={"clean_api": 1, "reader_clean": 0},
                ),
                self._response(
                    non_reader_url,
                    {
                        "book_note": "keep",
                        "adShown": True,
                        "adBus": {"id": 1},
                        "csjAdManager": {"id": 1},
                        "adDesc": 7,
                        "csjAdConfig": {"title": "配置"},
                    },
                    argument={"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1},
                ),
            ],
        )
        payload = _json_body(_done(results[0]))
        self.assertEqual(payload.get("book_id"), "b")
        self.assertIs(payload.get("adShown"), False)
        for key, value in config_preserved.items():
            self.assertEqual(payload.get(key), value, key)
        for key, value in plain_protected.items():
            self.assertEqual(payload.get(key), value, key)
        for key, value in guard_fields.items():
            self.assertEqual(payload.get(key), value, key)
        for key in metadata_keys:
            self.assertNotIn(key, payload, key)
        for key in container_keys:
            self.assertNotIn(key, payload, key)
        second = _json_body(_done(results[1]))
        self.assertIs(second.get("adShown"), False)
        self.assertEqual(second.get("csjAdManager"), {"id": 1, "need_login": True})
        self.assertEqual(second.get("adEventBus"), {"id": 1, "login_tip": "请登录"})
        self.assertEqual(second.get("adBus"), {"id": 1, "login_tip": "请登录"})
        self.assertEqual(second.get("adDesc"), {"login_tip": "请登录"})
        third = _json_body(_done(results[2]))
        self.assertEqual(third.get("adBus"), {"id": 1})
        self.assertNotIn("csjAdManager", third)
        self.assertIs(third.get("adClosed"), True)
        self.assertNotIn("adDesc", third)
        fourth = _json_body(_done(results[3]))
        self.assertEqual(fourth.get("book_note"), "keep")
        self.assertEqual(fourth.get("adBus"), {"id": 1})
        self.assertEqual(fourth.get("csjAdConfig"), {"title": "配置"})
        self.assertNotIn("csjAdManager", fourth)
        self.assertNotIn("adDesc", fourth)

        csj_urls = [
            "https://reading.snssdk.com/reading/reader/csj_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/csj_banner?x=1",
            "https://reading.snssdk.com/reading/reader/csj_feed?x=1",
            "https://reading.snssdk.com/reading/reader/csj_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/csj_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/csj-native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/reader/csj-interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/reader/csj?x=1",
            "https://reading.snssdk.com/reading/reader/page/csj?x=1",
            "https://reading.snssdk.com/reading/commerceapi/feed_csj?x=1",
            "https://reading.snssdk.com/reading/bookapi/csj_native_ad_popup?x=1",
        ]
        csj_negative = [
            "https://reading.snssdk.com/reading/reader/csj_config?x=1",
            "https://reading.snssdk.com/reading/reader/csj_banner/config",
            "https://reading.snssdk.com/reading/reader/csj?login=1",
            "https://reading.snssdk.com/reading/reader/csj?need_login=1",
            "https://reading.snssdk.com/reading/reader/csjLogin",
        ]
        argument = {"clean_api": 1, "reader_clean": 1, "popup_clean": 1, "drama_clean": 1, "empty_ad_sdk": 1}
        request_results = run_script(
            "DragonReadPure.js",
            [
                {"request": {"url": url, "headers": {}}, "argument": argument}
                for url in csj_urls + csj_negative
            ],
        )
        for index, url in enumerate(csj_urls):
            done = _done(request_results[index])
            self.assertIn("response", done, url)
            self.assertEqual(done["response"].get("status"), 200, url)
            self.assertTrue(done["response"].get("body"), url)
        for offset, url in enumerate(csj_negative, start=len(csj_urls)):
            self.assertEqual(_done(request_results[offset]), {}, url)
        promo_result = run_script(
            "DragonReadPure.js",
            [
                {
                    "request": {"url": csj_urls[0], "headers": {}},
                    "response": {
                        "status": 200,
                        "body": json.dumps({"data": {"ads": [{"id": 1}]}}, ensure_ascii=False),
                    },
                    "argument": argument,
                }
            ],
        )
        cleared_body = _done(promo_result[0]).get("body", "")
        cleared = json.loads(cleared_body)
        self.assertEqual(cleared.get("ads"), [])
        self.assertEqual(cleared.get("data", {}).get("ads"), [])
        self.assertNotIn('"id"', cleared_body)


    def test_reader_round30_lifecycle_attribution_meta_popup_config_guard_and_switch_semantics(self):
        reader_url = "https://reading.snssdk.com/reading/reader/general"
        actions = (
            "fill", "request", "show", "click", "render", "play", "finish",
            "close", "jump", "download", "convert", "exposure", "impression",
            "track", "report", "event", "preload", "fetch",
        )
        metric_suffixes = (
            "success_count", "fail_count", "error_count", "success_rate",
            "fail_rate", "error_rate", "failed", "error_code", "error_msg",
            "error_reason", "fail_reason",
        )
        attribution_stems = (
            "material_name", "landing_id", "landing_ids", "landing_name",
            "landing_title", "landing_time", "landing_timestamp",
            "deeplink_name", "deeplink_title", "deeplink_type", "deeplink_time",
            "deeplink_timestamp", "deep_link_name", "deep_link_title",
            "deep_link_type", "deep_link_time", "deep_link_timestamp",
            "scheme_id", "scheme_ids", "scheme_name", "scheme_title",
            "scheme_type", "scheme_time", "scheme_timestamp", "download_id",
            "download_ids", "download_name", "download_title", "download_type",
            "download_time", "download_timestamp", "convert_id", "convert_ids",
            "convert_name", "convert_title", "convert_type", "convert_time",
            "convert_timestamp", "jump_name", "jump_time", "jump_timestamp",
            "fill_id", "fill_ids", "fill_name", "fill_title", "fill_type",
            "event_value", "track_name", "track_timestamp", "report_id",
            "report_ids", "report_name", "report_title", "report_timestamp",
        )
        metadata_stems = sorted(
            {f"{action}_{suffix}" for action in actions for suffix in metric_suffixes}
            | set(attribution_stems)
        )
        self.assertEqual(len(metadata_stems), 252)
        self.assertEqual(len(metadata_stems), len(set(metadata_stems)))

        def camel(stem):
            parts = stem.split("_")
            return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])

        snake_prefixes = ("ad", "ads", "adv", "advs", "advert", "adverts", "advertisement", "advertisements")
        camel_prefixes = ("ad", "ads", "adv", "advert", "advertisement")
        snake_keys = [f"{prefix}_{stem}" for prefix in snake_prefixes for stem in metadata_stems]
        camel_keys = [
            f"{prefix}{camel(stem)[0].upper()}{camel(stem)[1:]}"
            for prefix in camel_prefixes
            for stem in metadata_stems
        ]
        hyphen_keys = [
            f"{prefix}-{stem.replace('_', '-')}"
            for prefix in camel_prefixes
            for stem in metadata_stems
        ]
        self.assertEqual(len(snake_keys), 2016)
        self.assertEqual(len(camel_keys), 1260)
        self.assertEqual(len(hyphen_keys), 1260)

        login_keys = {
            "adLandingId": {"login_tip": "请登录", "title": "keep"},
            "adsFillEventName": {"login_tip": "请登录", "title": "keep"},
            "advDownloadSuccessRate": {"login_tip": "请登录", "title": "keep"},
            "advertReportTitle": {"login_tip": "请登录", "title": "keep"},
            "advertisementTrackTimestamp": {"login_tip": "请登录", "title": "keep"},
        }
        plain_protected = {
            "material_name": "KEEP", "landing_name": "KEEP",
            "event_value": "KEEP", "report_title": "KEEP",
            "track_name": "KEEP", "download_type": "KEEP",
            "convert_id": "KEEP", "scheme_title": "KEEP",
            "jump_time": "KEEP", "fill_type": "KEEP",
            "online_count": "KEEP", "is_register": "KEEP",
        }

        platform_tokens = (
            "csj", "gdt", "ks", "kuaishou", "pangle", "gromore", "topon",
            "taku", "anythink", "mbridge", "mobvista",
        )
        popup_formats = ("Popup", "Splash", "Interstitial", "Float")
        popup_config_preserved = {}
        for platform in platform_tokens:
            for fmt in popup_formats:
                for kind in ("Config", "Settings", "Switches"):
                    popup_config_preserved[f"{platform}{fmt}{kind}"] = {
                        "platform": platform, "format": fmt, "kind": kind,
                    }
                    popup_config_preserved[f"{platform}_{fmt.lower()}_{kind.lower()}"] = {
                        "platform": platform, "format": fmt.lower(), "kind": kind.lower(),
                    }
        popup_config_preserved.update(
            {
                "csjAdConfig": {"title": "穿山甲广告配置"},
                "gdtBannerConfig": {"title": "优量汇横幅配置"},
                "ksNativeConfig": {"title": "快手原生配置"},
            }
        )
        config_deleted = {
            "csjPopupConfigManager": {"v": 1},
            "gdtSplashSettingsManager": {"v": 1},
            "csjAdConfigManager": {"v": 1},
            "csjAdManager": {"v": 1},
        }
        switch_obj_keys = [
            f"{platform}{fmt}Switch"
            for platform in platform_tokens
            for fmt in popup_formats
        ] + [
            "csjPopupOpenSwitch", "gdtSplashShowSwitch",
            "ksInterstitialEnable", "pangleFloatSwitch",
        ]
        switch_bool_keys = list(switch_obj_keys)

        def body_with(extra):
            body = {
                "book_id": "b",
                "chapter_id": "c",
                "content": "正文",
                "elements": [{"type": "paragraph", "text": "正文"}],
                "adShown": True,
            }
            body.update(extra)
            return body

        arguments = {
            "empty_ad_sdk": 1, "clean_api": 1,
            "popup_clean": 1, "drama_clean": 1, "reader_clean": 1,
        }
        snake_body = body_with({key: 7 for key in snake_keys})
        snake_body.update(login_keys)
        snake_body.update(plain_protected)
        snake_body.update(popup_config_preserved)
        snake_body.update(config_deleted)
        results = run_script(
            "DragonReadPure.js",
            [
                self._response(reader_url, snake_body, argument=arguments),
                self._response(
                    reader_url,
                    body_with({key: 7 for key in camel_keys} | plain_protected),
                    argument=arguments,
                ),
                self._response(
                    reader_url,
                    body_with({key: 7 for key in hyphen_keys} | plain_protected),
                    argument=arguments,
                ),
                self._response(
                    reader_url,
                    body_with({key: {"v": 1} for key in switch_obj_keys}),
                    argument=arguments,
                ),
                self._response(
                    reader_url,
                    body_with({key: True for key in switch_bool_keys}),
                    argument=arguments,
                ),
            ],
        )
        first = _json_body(_done(results[0]))
        for key in snake_keys:
            self.assertNotIn(key, first, key)
        for key, value in login_keys.items():
            self.assertEqual(first.get(key), value, key)
        for key, value in plain_protected.items():
            self.assertEqual(first.get(key), value, key)
        for key, value in popup_config_preserved.items():
            self.assertEqual(first.get(key), value, key)
        for key in config_deleted:
            self.assertNotIn(key, first, key)

        second = _json_body(_done(results[1]))
        for key in camel_keys:
            self.assertNotIn(key, second, key)
        for key, value in plain_protected.items():
            self.assertEqual(second.get(key), value, key)

        third = _json_body(_done(results[2]))
        for key in hyphen_keys:
            self.assertNotIn(key, third, key)
        for key, value in plain_protected.items():
            self.assertEqual(third.get(key), value, key)

        fourth = _json_body(_done(results[3]))
        for key in switch_obj_keys:
            self.assertNotIn(key, fourth, key)

        fifth = _json_body(_done(results[4]))
        for key in switch_bool_keys:
            self.assertIs(fifth.get(key), False, key)


if __name__ == "__main__":
    unittest.main()
