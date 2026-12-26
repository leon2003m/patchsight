/* Phone navigation drawer (progressive enhancement). Without this script the
 * nav links are a plain list above the page. With it, at phone widths (see
 * "drawer" in style.css), the menu button in the top bar opens the links as a
 * drawer from the left over a dimmed page. The close button, a tap on the
 * dimmed page, Escape or a link close it. While it is open the rest of the page
 * is inert and Tab stays in the drawer.
 * Loaded in <head> without defer, so the class is set before the first paint. */
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("drawer");
  document.addEventListener("DOMContentLoaded", function () {
    var nav = document.getElementById("nav"), btn = document.getElementById("navbtn");
    var close = document.getElementById("navclose"), scrim = document.getElementById("navscrim");
    if (!nav || !btn || !close || !scrim) { root.classList.remove("drawer"); return; }
    var rest = document.querySelectorAll(".skip, .mast, main, .foot");
    function isOpen() { return root.classList.contains("drawer-open"); }
    function set(open, focus) {
      if (open === isOpen()) return;
      root.classList.toggle("drawer-open", open);
      btn.setAttribute("aria-expanded", open ? "true" : "false");
      for (var i = 0; i < rest.length; i++) {
        if (open) rest[i].setAttribute("inert", ""); else rest[i].removeAttribute("inert");
      }
      if (!focus) return;
      if (open) close.focus(); else btn.focus();
    }
    btn.addEventListener("click", function () { set(!isOpen(), true); });
    close.addEventListener("click", function () { set(false, true); });
    scrim.addEventListener("click", function () { set(false, true); });
    nav.addEventListener("click", function (e) {
      if (e.target.closest && e.target.closest("a")) set(false, false);
    });
    document.addEventListener("keydown", function (e) {
      if (!isOpen()) return;
      if (e.key === "Escape") { e.preventDefault(); set(false, true); return; }
      if (e.key !== "Tab") return;
      // browsers without "inert": keep Tab inside the drawer
      var f = nav.querySelectorAll("a[href], button"), first = f[0], last = f[f.length - 1];
      var a = document.activeElement;
      if (!nav.contains(a)) { e.preventDefault(); first.focus(); }
      else if (e.shiftKey && a === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && a === last) { e.preventDefault(); first.focus(); }
    });
    // the drawer does not exist at desktop width, and a page from the back/forward cache starts closed
    var mq = window.matchMedia("(max-width: 900px)");
    function wide() { if (!mq.matches) set(false, false); }
    if (mq.addEventListener) mq.addEventListener("change", wide); else if (mq.addListener) mq.addListener(wide);
    window.addEventListener("pageshow", function (e) { if (e.persisted) set(false, false); });
  });
})();

/* Old links into the host page (#not-covered, #containers, ...): the page is split
 * in tabs, and the server never sees a #hash, so the browser moves to the right tab.
 * Only on /hosts/{name}; hashes that still exist on the overview (#kernels, #approve,
 * #todo, #suggested-playbooks, #auto-update) stay. */
(function () {
  "use strict";
  var m = /^\/hosts\/[^\/]+\/?$/.exec(location.pathname), h = location.hash.replace(/^#/, "");
  if (!m || !h) return;
  var base = location.pathname.replace(/\/$/, ""), to = {
    "not-covered": "/software#not-covered", "out-of-distro": "/software?origin=outside", "files": "/software?origin=unmanaged",
    "procs": "/software?origin=unmanaged", "php": "/software?origin=php", "apps": "/software?origin=php#apps",
    "lang": "/software?origin=language", "upgradable": "/software?origin=upgradable", "packages": "/software",
    "containers": "/containers", "facts": "/facts#facts", "assessed": "/facts#assessed", "ai-hints": "/vulns?status=ai"
  };
  if (Object.prototype.hasOwnProperty.call(to, h)) location.replace(base + to[h]);
})();

/* Host sub-navigation: on a narrow screen the tab row scrolls sideways; bring
 * the active tab into view. Display only. */
document.addEventListener("DOMContentLoaded", function () {
  try {
    var a = document.querySelector(".subnav a.on"), n = a && a.parentNode;
    if (n) n.scrollLeft = a.offsetLeft - (n.clientWidth - a.offsetWidth) / 2;
  } catch (e) { /* the row stays at its start */ }
});
