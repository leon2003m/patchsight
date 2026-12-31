/* Click a table row marked data-expand to show or hide the detail row below
 * it. Clicks on links and form controls keep their own behaviour; the
 * .rowtoggle buttons are the keyboard-operable switches. */
(function () {
  "use strict";
  function toggle(row) {
    var d = row.nextElementSibling;
    if (!d || !d.classList.contains("usesrow")) return;
    var open = d.hasAttribute("hidden");
    if (open) d.removeAttribute("hidden"); else d.setAttribute("hidden", "");
    row.classList.toggle("open", open);
    var bs = row.querySelectorAll("[data-toggle]");
    for (var i = 0; i < bs.length; i++) bs[i].setAttribute("aria-expanded", open ? "true" : "false");
  }
  document.addEventListener("click", function (e) {
    var t = e.target;
    if (!t.closest) return;
    var row = t.closest("tr[data-expand]");
    if (!row) return;
    var inner = t.closest("a, input, select, textarea, label, summary");
    if (inner && row.contains(inner)) return;
    toggle(row); // includes the [data-toggle] buttons
  });
})();
