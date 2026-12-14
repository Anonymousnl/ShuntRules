VERSION = "v10";
(function () {
const DEBUG = false;
const VIP_PROPERTY = {
  group1_paid: 1,
  group2_paid: 0,
  ms_first_pay: 0,
  ys_first_pay: 0,
  svip: 1,
  vip_type: "svip",
  grade: 2,
  auto_renewal: true,
  in_trial: 1,
  members_page: 0,
  pc_vip: 1,
  pending: 0,
  inherited_flag: 0,
  renew_type: "year",
  renew_method: "appstore",
  last_payment_method: "appstore",
  initial_tm: "1614867690",
  nxt_renew_tm: "4092599349",
  expiry: 4092599349,
  product_id: "com.intsig.camscanner.premiums.oneyear.autorenewable.svip.low",
  level_info: { level: 1, days: 1, end_days: 30 },
  vip_level_info: {
    score: 0,
    level: 0,
    next_score: 1,
    start_score: 0,
    create_time: 0
  }
};
const BALANCES = {
  fax_balance: "99999",
  used_points: "99999",
  points: "99999",
  pdfword_balance: "100010",
  bookmode_balance: 100010,
  immt_expy_points: "99999",
  ocr_balance: 99999,
  no_login_ocr_balance: 99999,
  CamScanner_RoadMap: 100000
};
const PRIVILEGE_GROUPS = {
  document: [
    { balance: -1, item: "CamScanner_Pic2pdf" },
    { balance: -1, item: "CamScanner_PdfCompress" },
    { balance: -1, item: "CamScanner_PdfEncrypt" },
    { balance: -1, item: "CamScanner_FileMerge" },
    { balance: -1, item: "CamScanner_PdfExtract" },
    { balance: -1, item: "CamScanner_PdfWatermark" },
    { balance: -1, item: "CamScanner_PdfSign" },
    { balance: 99999, item: "CamScanner_Intellect_Erase" }
  ],
  transfer: [
    { balance: -1, item: "CamScanner_ExcelRecoginze" },
    { balance: -1, item: "CamScanner_RoadMap" },
    { balance: -1, item: "CamScanner_Pdf2ppt" },
    { balance: 99999, item: "CamScanner_CloudOCR" }
  ],
  other: [
    { balance: 99999, item: "CamScanner_Translation" },
    { balance: -1, item: "CamScanner_DirNum" },
    { balance: -1, item: "CamScanner_IP_REMOVEAD" },
    { balance: -1, item: "CamScanner_PingTu" },
    { balance: 99999, item: "CamScanner_Points" },
    { balance: 99999, item: "CamScanner_Fax_Balance" }
  ],
  scaner: [
    { balance: 99999, item: "CamScanner_ImageRestore" },
    { balance: -1, item: "CamScanner_Patting" },
    { balance: 99999, item: "CamScanner_Profile_Card_Format" },
    { balance: -1, item: "CamScanner_BookMode" },
    { balance: -1, item: "CamScanner_CertMode" },
    { balance: -1, item: "CamScanner_HDScan" },
    { balance: 99999, item: "CamScanner_CloudOCR" }
  ],
  pure: [
    { balance: -1, item: "CamScanner_IP_REMOVEAD" }
  ]
};
function log() {
  if (!DEBUG || typeof console === "undefined") return;
  var args = Array.prototype.slice.call(arguments);
  args.unshift("[CamScanner " + VERSION + "]");
  console.log.apply(console, args);
}
function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function getUrl() {
  if (typeof $response !== "undefined" && $response && $response.url) return $response.url;
  if (typeof $request !== "undefined" && $request && $request.url) return $request.url;
  return "";
}
function getPath(url) {
  var value = String(url || "");
  var match = /^[a-z][a-z0-9+.-]*:\/\/[^\/?#]*([^?#]*)/i.exec(value);
  if (match) return match[1] || "/";
  return value.split("#")[0].split("?")[0];
}
function hasPathSuffix(path, suffix) {
  var end = path.length;
  if (end > 1 && path.charAt(end - 1) === "/") end -= 1;
  var start = end - suffix.length;
  if (start < 0) return false;
  if (start > 0 && path.charAt(start - 1) !== "/") return false;
  return path.slice(start, end) === suffix;
}
function bytesToText(raw) {
  try {
    var view = null;
    if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView && ArrayBuffer.isView(raw)) {
      view = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    } else if (raw && Object.prototype.toString.call(raw) === "[object ArrayBuffer]") {
      view = new Uint8Array(raw);
    } else if (Array.isArray(raw)) {
      view = new Uint8Array(raw);
    }
    if (!view) return null;
    if (typeof TextDecoder !== "undefined") return new TextDecoder("utf-8").decode(view);
    var binary = "";
    for (var i = 0; i < view.length; i++) binary += String.fromCharCode(view[i]);
    return decodeURIComponent(escape(binary));
  } catch (_) {
    return null;
  }
}
function readRawBody() {
  if (typeof $response === "undefined" || !$response) return null;
  var raw = $response.body;
  if (typeof raw === "string" && raw !== "") return raw;
  var decoded = bytesToText(raw);
  if (decoded !== null && decoded !== "") return decoded;
  var isBinary = typeof ArrayBuffer !== "undefined" &&
    ((ArrayBuffer.isView && ArrayBuffer.isView(raw)) ||
      Object.prototype.toString.call(raw) === "[object ArrayBuffer]");
  if (isObject(raw) && !isBinary) return raw;
  var fallback = $response.bodyBytes;
  var bytes = fallback !== undefined && fallback !== null && fallback !== "" && fallback !== raw
    ? fallback
    : raw;
  var text = bytesToText(bytes);
  if ((text === null || text === "") && bytes !== raw) text = bytesToText(raw);
  return text === null || text === "" ? null : text;
}
function isErrorStatus(status) {
  if (status === undefined || status === null || status === "") return false;
  var code = typeof status === "number"
    ? status
    : parseInt(String(status).replace(/^HTTP\/\S+\s+/, ""), 10);
  return !isNaN(code) && (code < 200 || code >= 300);
}
function parseBody(raw) {
  if (typeof raw !== "string") return isObject(raw) ? raw : null;
  var text = raw.replace(/^\uFEFF/, "").replace(/^\s+/, "");
  if (text.charAt(0) !== "{") return null;
  return JSON.parse(text);
}
function finish(result) {
  if (typeof $done === "function") $done(result);
}
function mergeVip(current) {
  return Object.assign({}, isObject(current) ? current : {}, VIP_PROPERTY);
}
function setBalances(data) {
  Object.keys(BALANCES).forEach(function (key) {
    data[key] = BALANCES[key];
  });
}
function handleQueryProperty(data) {
  data.psnl_vip_property = mergeVip(data.psnl_vip_property);
  setBalances(data);
  return true;
}
function handleQueryPropertyV2(data) {
  if (isObject(data.ar_property) && isObject(data.ar_property.psnl_vip_property)) {
    data.ar_property.psnl_vip_property = mergeVip(data.ar_property.psnl_vip_property);
    return true;
  }
  if (isObject(data.psnl_vip_property)) {
    data.psnl_vip_property = mergeVip(data.psnl_vip_property);
    return true;
  }
  if (isObject(data.ar_property)) {
    data.ar_property.psnl_vip_property = mergeVip(undefined);
    return true;
  }
  return false;
}
function mergePrivilegeGroups(current) {
  var result = {};
  if (isObject(current)) {
    Object.keys(current).forEach(function(key) {
      result[key] = current[key];
    });
  }
  Object.keys(PRIVILEGE_GROUPS).forEach(function(group) {
    var local = PRIVILEGE_GROUPS[group];
    var known = {};
    local.forEach(function(entry) {
      if (isObject(entry) && typeof entry.item === "string") known[entry.item] = true;
    });
    var extras = [];
    if (Array.isArray(result[group])) {
      result[group].forEach(function(entry) {
        if (isObject(entry) && typeof entry.item === "string" && known[entry.item]) return;
        extras.push(entry);
      });
    }
    var merged = local.map(function(entry) {
      return isObject(entry) ? Object.assign({}, entry) : entry;
    });
    extras.forEach(function(entry) { merged.push(entry); });
    result[group] = merged;
  });
  return result;
}
function handlePrivilege(data) {
  data.data = mergePrivilegeGroups(data.data);
  return true;
}
function normalizeKey(key) {
  return String(key || "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/-/g, "_").toLowerCase();
}
function hasAuthQuery(url) {
  var value = String(url || "").split("#")[0];
  var index = value.indexOf("?");
  if (index < 0) return false;
  var pairs = value.slice(index + 1).split("&");
  var authKey = /^(?:login_url|login_type|login_scene|login_status|login_info|login_required|login_prompt|login_token|is_login|is_need_login|is_need_auth|need_login|must_login|one_key_login|need_auth|auth_type|auth_url|auth_info|auth_token|authorization|passport_info|passport_url|sso_url|verify_type|verify_code|verify_url|captcha_url|sms_code|vcode|login|logout|signout|register|passport|sso|captcha|verify|auth)$/i;
  for (var i = 0; i < pairs.length; i++) {
    var key = pairs[i];
    var eq = key.indexOf("=");
    if (eq >= 0) key = key.slice(0, eq);
    if (!key) continue;
    try { key = decodeURIComponent(key); } catch (_) {}
    if (authKey.test(key) || authKey.test(normalizeKey(key))) return true;
  }
  return false;
}
function isAuthPath(path) {
  return /(?:^|\/)(?:[a-z0-9_-]*(?:login|logout|signout|signin|signup|register|password|passport|oauth|captcha|sso|verify|vcode|sms[-_]?code|token|session|account|security|authorization|authorize|authentication|authenticate|auth(?!or))[a-z0-9_-]*|auth(?:[_-][a-z0-9_-]*)?|authorize(?:[_-][a-z0-9_-]*)?)(?:\/|$)/i.test(path);
}
function isGenericPath(path) {
  return /^\/(?:user|purchase|apis|v2)(?:\/|$)/.test(path) || hasPathSuffix(path, "profile");
}
function handleGeneric(data) {
  if (isObject(data.psnl_vip_property)) {
    data.psnl_vip_property = mergeVip(data.psnl_vip_property);
    return true;
  }
  if (isObject(data.ar_property) && isObject(data.ar_property.psnl_vip_property)) {
    data.ar_property.psnl_vip_property = mergeVip(data.ar_property.psnl_vip_property);
    return true;
  }
  return false;
}
(function main() {
  try {
    if (typeof $response !== "undefined" && $response && isErrorStatus($response.status)) {
      return finish({});
    }
    var url = getUrl();
    var path = getPath(url).toLowerCase();
    if (isAuthPath(path) || hasAuthQuery(url)) return finish({});
    var raw = readRawBody();
    if (raw === null) return finish({});
    var isQueryProperty = hasPathSuffix(path, "query_property");
    var isQueryPropertyV2 = !isQueryProperty && hasPathSuffix(path, "queryproperty");
    var isPrivilege = hasPathSuffix(path, "getprivilegeitem");
    if (!isQueryProperty && !isQueryPropertyV2 && !isPrivilege) {
      if (!isGenericPath(path)) return finish({});
      if (typeof raw === "string" && raw.indexOf("psnl_vip_property") === -1) {
        return finish({});
      }
    }
    var body = parseBody(raw);
    if (!isObject(body) || !isObject(body.data)) return finish({});
    var data = body.data;
    var changed = false;
    if (isQueryProperty) {
      changed = handleQueryProperty(data);
    } else if (isQueryPropertyV2) {
      changed = handleQueryPropertyV2(data);
    } else if (isPrivilege) {
      changed = handlePrivilege(data);
    } else {
      changed = handleGeneric(data);
    }
    if (!changed) return finish({});
    return finish({ body: JSON.stringify(body) });
  } catch (error) {
    log("error", error);
    return finish({});
  }
})();
})();
