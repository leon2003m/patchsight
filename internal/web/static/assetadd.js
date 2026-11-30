/* Generator of the [[asset]] block on /assets. It only builds text for the
 * reader to copy into the assets file: nothing is sent anywhere.
 * The rules mirror internal/config/assets.go (id, cpe, kind, version, zabbix). */
(function () {
  "use strict";

  var ID_RE = /^[a-z0-9-]{1,48}$/;

  function tomlStr(s) { return JSON.stringify(s); }

  // badText: TOML rejects control characters, U+007F and lone surrogates in strings
  // (JSON.stringify leaves U+007F raw and writes a lone surrogate as \udXXX).
  function badText(s) {
    if (/[\x00-\x08\x0a-\x1f\x7f]/.test(s)) return true;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var n = s.charCodeAt(i + 1);
        if (n >= 0xdc00 && n <= 0xdfff) { i++; continue; }
        return true;
      }
      if (c >= 0xdc00 && c <= 0xdfff) return true;
    }
    return false;
  }

  // reCheck compiles a Go (RE2) regular expression as well as JS can. RE2 has no
  // lookaround and no backreferences; it has inline flags such as (?i) and (?P<n>...),
  // which are translated for the JS check. Returns {error} or {groups}.
  function reCheck(src) {
    var out = "", flags = "", inClass = false;
    for (var i = 0; i < src.length; i++) {
      var c = src[i];
      if (c === "\\") {
        var n = src[i + 1] || "";
        if (/[1-9]/.test(n) || n === "k") return { error: "The regular expression uses a backreference, which the loader does not accept." };
        out += c + n; i++; continue;
      }
      if (inClass) { if (c === "]") inClass = false; out += c; continue; }
      if (c === "[") { inClass = true; out += c; if (src[i + 1] === "^") { out += "^"; i++; } if (src[i + 1] === "]") { out += "\\]"; i++; } continue; }
      if (c === "(" && src[i + 1] === "?") {
        var rest = src.slice(i + 2);
        if (/^(=|!|<=|<!)/.test(rest)) return { error: "The regular expression uses lookahead or lookbehind, which the loader does not accept." };
        var m = /^([imsU]*)(?:-([imsU]*))?([:)])/.exec(rest);
        if (m && (m[1] || m[2] !== undefined || m[3])) {
          (m[1] || "").split("").forEach(function (f) { if (f !== "U" && flags.indexOf(f) < 0) flags += f; });
          i += 1 + m[0].length;
          if (m[3] === ":") out += "(?:";
          continue;
        }
        if (/^P</.test(rest)) { out += "(?<"; i += 3; continue; }
      }
      out += c;
    }
    try {
      var r = new RegExp(out + "|", flags).exec("");
      return { groups: r.length - 1 };
    } catch (x) { return { error: "The regular expression does not compile." }; }
  }

  // nextFree suggests id-2, id-3, ... that is not in used.
  function nextFree(id, used) {
    var base = id.slice(0, 44);
    for (var n = 2; n < 1000; n++) { if (used.indexOf(base + "-" + n) < 0) return base + "-" + n; }
    return base;
  }

  function slug(s) {
    return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48).replace(/-+$/, "");
  }

  // build returns {toml, errors}. v: kind, name, id, tenant, part, vendor, product,
  // version, host, itemKey, versionRe, owner. ctx (optional): ids = ids already used,
  // tenants = valid tenant names, tenantsRequired = the loader demands a tenant.
  function build(v, ctx) {
    ctx = ctx || {};
    var e = [];
    function t(k) { return (v[k] || "").trim(); }
    var kind = t("kind") || "manual", id = t("id") || slug(t("name"));
    if (["manual", "zabbix", "saas"].indexOf(kind) < 0) e.push("Kind must be manual, zabbix or saas.");
    if (!t("name")) e.push("Name is required.");
    if (!ID_RE.test(id)) e.push("ID must be 1 to 48 characters of a-z, 0-9 and minus.");
    else if (ctx.ids && ctx.ids.indexOf(id) >= 0) e.push("ID " + id + " is already used by another asset. Try " + nextFree(id, ctx.ids) + ".");
    if (ctx.tenants) {
      var tn = t("tenant");
      if (!tn && ctx.tenantsRequired) e.push("Tenant is required when tenants are configured.");
      else if (tn && ctx.tenants.indexOf(tn) < 0) e.push("Tenant " + tn + " is unknown" + (ctx.tenants.length ? ". Known: " + ctx.tenants.join(", ") + "." : ". No tenants are configured: leave it empty."));
    }
    ["vendor", "product"].forEach(function (k) {
      var x = t(k).toLowerCase(); // NVD CPE names are lower case
      if (!x || x === "*" || x === "-" || x.indexOf(":") >= 0 || /\s/.test(x)) {
        e.push("CPE " + k + " is required: no spaces, no colon, not * or -.");
      }
    });
    var part = t("part") || "a";
    if (["a", "o", "h"].indexOf(part) < 0) e.push("CPE part must be a, o or h.");
    var oneLine = ["name", "owner", "tenant", "vendor", "product"];
    if (kind === "manual") oneLine.push("version");
    if (kind === "zabbix") oneLine.push("host", "itemKey", "versionRe");
    if (oneLine.some(function (k) { return badText(v[k] || ""); })) {
      e.push("Fields must be one line of plain text: no line break, control character or broken character.");
    }
    if (kind === "zabbix") {
      if (!t("host") || !t("itemKey") || !t("versionRe")) e.push("Kind zabbix needs host, item key and version regular expression.");
      else {
        var rc = reCheck(t("versionRe"));
        if (rc.error) e.push(rc.error);
        else if (rc.groups !== 1) e.push("The regular expression needs exactly one capture group.");
      }
    }
    var cpe = "cpe:2.3:" + part + ":" + t("vendor").toLowerCase() + ":" + t("product").toLowerCase() + ":*:*:*:*:*:*:*:*";
    var l = ["[[asset]]",
      "id     = " + tomlStr(id),
      "name   = " + tomlStr(t("name"))];
    if (t("tenant")) l.push("tenant = " + tomlStr(t("tenant")));
    l.push("kind   = " + tomlStr(kind), "cpe    = " + tomlStr(cpe));
    if (kind === "manual" && t("version")) l.push("version = " + tomlStr(t("version")));
    if (t("owner")) l.push("owner  = " + tomlStr(t("owner")));
    if (kind === "zabbix") {
      l.push("[asset.zabbix]", "host       = " + tomlStr(t("host")), "item_key   = " + tomlStr(t("itemKey")));
      var re = t("versionRe");
      l.push("version_re = " + (re.indexOf("'") < 0 ? "'" + re + "'" : tomlStr(re)));
    }
    return { toml: l.join("\n") + "\n", errors: e };
  }

  window.PWAssetToml = { build: build, slug: slug };

  function init() {
    var form = document.getElementById("asset-gen");
    if (!form) return;
    var out = document.getElementById("asset-gen-out"),
      errs = document.getElementById("asset-gen-errors"),
      copy = document.getElementById("asset-gen-copy"),
      status = document.getElementById("asset-gen-status");
    var idTouched = false, shown = false, timer = null;
    function list(a) { return (form.getAttribute(a) || "").split(" ").filter(Boolean); }
    var ctx = { ids: list("data-ids"), tenants: list("data-tenants"), tenantsRequired: form.getAttribute("data-tenants-required") === "1" };
    function val(n) { var c = form.elements[n]; return c ? c.value : ""; }
    function update() {
      var kind = val("kind");
      Array.prototype.forEach.call(form.querySelectorAll("[data-kind]"), function (el) {
        el.hidden = el.getAttribute("data-kind").split(" ").indexOf(kind) < 0;
      });
      if (!idTouched) form.elements.id.value = slug(val("name"));
      var r = build({ kind: kind, name: val("name"), id: val("id"), tenant: val("tenant"), part: val("part"),
        vendor: val("vendor"), product: val("product"), version: val("version"), host: val("host"),
        itemKey: val("itemKey"), versionRe: val("versionRe"), owner: val("owner") }, ctx);
      out.textContent = r.toml;
      errs.textContent = "";
      // no error text before the reader has typed something
      (shown ? r.errors : []).forEach(function (m) {
        var li = document.createElement("li");
        li.textContent = m;
        errs.appendChild(li);
      });
      copy.disabled = r.errors.length > 0;
      status.textContent = "";
    }
    form.addEventListener("input", function (ev) {
      if (ev.target && ev.target.name === "id") idTouched = true;
      shown = true;
      clearTimeout(timer);
      timer = setTimeout(update, 300); // one update per pause in typing: screen readers hear the final list
    });
    form.addEventListener("change", function () {
      shown = true;
      clearTimeout(timer);
      update();
    });
    form.addEventListener("submit", function (ev) { ev.preventDefault(); });
    copy.addEventListener("click", function () {
      var text = out.textContent;
      function done(ok) { status.textContent = ok ? "Copied." : "Copy failed: select the text and copy it by hand."; }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
        return;
      }
      var r = document.createRange();
      r.selectNodeContents(out);
      var s = window.getSelection();
      s.removeAllRanges();
      s.addRange(r);
      try { done(document.execCommand("copy")); } catch (x) { done(false); }
    });
    update();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
