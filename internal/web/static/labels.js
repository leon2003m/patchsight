/* Phone layout helper: copies each column header text onto its cells as a
 * data-label attribute, so the stacked card layout (style.css) can print a
 * label before every value. Pure display; sorting is in sortable.js. */
(function () {
  "use strict";
  // The accessible name of a table: the nearest heading before it, else the page title.
  var heads = Array.prototype.slice.call(document.querySelectorAll("main h1, main h2, main h3, main summary"));
  function tableName(table) {
    var name = "", i;
    for (i = 0; i < heads.length; i++) {
      if (heads[i].compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING) name = heads[i].textContent.replace(/\s+/g, " ").trim();
      else break;
    }
    return name || document.title;
  }
  var tables = document.getElementsByTagName("table");
  for (var t = 0; t < tables.length; t++) {
    var table = tables[t], head = table.rows[0];
    if (!head || !head.cells.length) continue;
    var names = [], ok = true;
    for (var i = 0; i < head.cells.length; i++) {
      if (head.cells[i].tagName !== "TH") { ok = false; break; }
      var hc = head.cells[i].cloneNode(true), ar = hc.querySelectorAll(".arrow"), k;
      for (k = 0; k < ar.length; k++) ar[k].parentNode.removeChild(ar[k]);
      names.push(hc.textContent.replace(/[\u25B2\u25BC\u2191\u2193\u25B4\u25BE]/g, "").replace(/\s+/g, " ").trim());
    }
    if (!ok) continue;
    table.className += (table.className ? " " : "") + "st";
    if (!table.caption && !table.getAttribute("aria-label")) table.setAttribute("aria-label", tableName(table));
    if (table.rows.length < 3) table.className += " nosort";
    for (var r = 1; r < table.rows.length; r++) {
      var row = table.rows[r], pos = 0;
      for (var c = 0; c < row.cells.length; c++) {
        var cell = row.cells[c];
        if ((cell.colSpan || 1) > 1) { cell.className += " wide"; pos += cell.colSpan; continue; }
        if (/^\s*(\u2014|\u2013|-|n\/a)?\s*$/.test(cell.textContent) && !cell.children.length) cell.className += " empty";
        if (names[pos] && !cell.hasAttribute("data-label")) cell.setAttribute("data-label", names[pos]);
        pos += 1;
      }
    }
  }
})();

// Phone: legends that are marked data-phone-closed start collapsed.
(function () {
  "use strict";
  if (!window.matchMedia || !window.matchMedia("(max-width: 700px)").matches) return;
  var boxes = document.querySelectorAll("details[data-phone-closed]");
  for (var i = 0; i < boxes.length; i++) boxes[i].removeAttribute("open");
})();
