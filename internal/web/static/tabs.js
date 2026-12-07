/* Tabs for the history charts (progressive enhancement). Without this script
 * every chart panel is shown, one below the other. With it the tab bar
 * appears and only the chosen panel is visible. Arrow keys, Home and End move
 * between the tabs. */
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    var boxes = document.querySelectorAll("[data-tabs]");
    Array.prototype.forEach.call(boxes, function (box) {
      var list = box.querySelector("[role=tablist]");
      var tabs = Array.prototype.slice.call(box.querySelectorAll("[role=tab]"));
      if (!list || tabs.length < 2) return;
      function panel(t) { return document.getElementById(t.getAttribute("aria-controls")); }
      function select(t, focus) {
        tabs.forEach(function (x) {
          var on = x === t, p = panel(x);
          x.setAttribute("aria-selected", on ? "true" : "false");
          x.tabIndex = on ? 0 : -1;
          if (p) p.hidden = !on;
        });
        if (focus) t.focus();
      }
      list.hidden = false;
      box.classList.add("on");
      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () { select(t, false); });
        t.addEventListener("keydown", function (e) {
          var n = -1;
          if (e.key === "ArrowRight") n = (i + 1) % tabs.length;
          else if (e.key === "ArrowLeft") n = (i + tabs.length - 1) % tabs.length;
          else if (e.key === "Home") n = 0;
          else if (e.key === "End") n = tabs.length - 1;
          if (n < 0) return;
          e.preventDefault();
          select(tabs[n], true);
        });
      });
      select(tabs[0], false);
    });
  });
})();
