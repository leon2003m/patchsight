/* A link to a part of a page that sits in a closed fold (details) opens the fold, so the
 * target is visible. Works for links on the page and for a #fragment in the address. */
(function () {
  "use strict";
  function openFor(id) {
    var el = id && document.getElementById(id);
    if (!el) return;
    for (var d = el.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) {
      d.open = true;
    }
    if (el.scrollIntoView) el.scrollIntoView();
  }
  function fromHash() { openFor(decodeURIComponent(location.hash.slice(1))); }
  window.addEventListener("hashchange", fromHash);
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[href^='#']");
    if (a && a.getAttribute("href").length > 1) setTimeout(function () { openFor(a.getAttribute("href").slice(1)); }, 0);
  });
  document.addEventListener("DOMContentLoaded", function () { if (location.hash) fromHash(); });
})();
