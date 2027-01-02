/* Click-to-sort for every table with a header row of <th> cells.
 * No per-table code: any <table> whose first row is all <th> is covered.
 * Without JavaScript the tables stay as the server sent them.
 * A detail row (its first cell spans several columns, or it has a single
 * cell) stays attached to the data row above it. Rows of a server-side
 * paginated table (data-serversort) is sorted by the server instead:
 * its headers are links, see listing.go. */
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  var EMPTY = /^\s*$/;
  var NUM = /^[+-]?\d+$/; // plain integers; anything with dots is a version
  var CHUNK = /(\d+|\D+)/g;

  // naturalCompare orders numbers numerically and text case-insensitively,
  // chunk by chunk, so "1.10" > "1.2" and "10.0.0.9" < "10.0.0.10".
  function naturalCompare(a, b) {
    if (NUM.test(a.trim()) && NUM.test(b.trim())) {
      return parseFloat(a) - parseFloat(b);
    }
    var x = a.match(CHUNK) || [], y = b.match(CHUNK) || [];
    for (var i = 0; i < Math.min(x.length, y.length); i++) {
      var p = x[i], q = y[i], d;
      if (/^\d/.test(p) && /^\d/.test(q)) {
        d = parseInt(p, 10) - parseInt(q, 10);
        if (d === 0) d = p.length - q.length;
      } else {
        p = p.toLowerCase(); q = q.toLowerCase();
        d = p < q ? -1 : p > q ? 1 : 0;
      }
      if (d !== 0) return d;
    }
    return x.length - y.length;
  }

  function cellAt(row, col) {
    var pos = 0;
    for (var i = 0; i < row.cells.length; i++) {
      var c = row.cells[i], span = c.colSpan || 1;
      if (col < pos + span) return span === 1 ? c : null;
      pos += span;
    }
    return null;
  }

  // sevRank is the sort key of a severity cell (class sev-X on the cell or on its first
  // element): severities order by rank, the worst first, not by the alphabet.
  var SEV = { CRITICAL: "0", HIGH: "1", MEDIUM: "2", LOW: "3", UNKNOWN: "4" };
  function sevRank(c) {
    var m = null, els = [c, c.firstElementChild];
    for (var i = 0; i < els.length && !m; i++) {
      if (els[i]) m = /(?:^|\s)sev-(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)(?:\s|$)/.exec(els[i].getAttribute("class") || "");
    }
    return m && c.textContent.trim().indexOf(m[1]) === 0 ? SEV[m[1]] : null;
  }

  function keyOf(row, col) {
    var c = cellAt(row, col);
    if (!c) return "";
    var v = c.getAttribute("data-sort");
    if (v === null) v = sevRank(c);
    return (v !== null ? v : c.textContent).replace(/\s+/g, " ").trim();
  }

  function isDetail(row) {
    return row.cells.length === 1 || (row.cells[0] && row.cells[0].colSpan > 1);
  }

  function headerRow(table) {
    var r = table.rows[0];
    if (!r || !r.cells.length) return null;
    for (var i = 0; i < r.cells.length; i++) {
      if (r.cells[i].tagName !== "TH") return null;
    }
    return r;
  }

  function enhance(table) {
    // paged tables are sorted by the server (header links), over all pages
    if (table.hasAttribute("data-serversort")) return;
    var head = headerRow(table);
    if (!head) return;
    var ths = Array.prototype.slice.call(head.cells);
    ths.forEach(function (th, col) {
      if (th.classList.contains("nosort")) return; // a link or button column
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sort";
      if (EMPTY.test(th.textContent)) btn.setAttribute("aria-label", "Sort by column " + (col + 1));
      while (th.firstChild) btn.appendChild(th.firstChild);
      th.appendChild(btn);
      btn.addEventListener("click", function () {
        var dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
        sortBy(table, head, ths, col, dir);
      });
    });
  }

  // regroup gives grouped rows (class "ag", data-group) the style classes g0..g3 in the
  // new order, so neighbouring groups differ after a sort.
  function regroup(body) {
    var last = null, n = -1;
    Array.prototype.forEach.call(body.rows, function (r) {
      var g = r.getAttribute("data-group");
      if (g === null || !r.classList.contains("ag")) return;
      if (g !== last) { n = (n + 1) % 4; last = g; }
      for (var k = 0; k < 4; k++) r.classList.remove("g" + k);
      r.classList.add("g" + n);
    });
  }

  function sortBy(table, head, ths, col, dir) {
    var rows = Array.prototype.slice.call(table.rows).filter(function (r) { return r !== head; });
    // group each data row with the detail rows below it; detail rows before the
    // first data row stay on top
    var lead = [], units = [];
    rows.forEach(function (r) {
      if (isDetail(r)) {
        (units.length ? units[units.length - 1].rows : lead).push(r);
      } else {
        units.push({ rows: [r], key: keyOf(r, col), idx: units.length });
      }
    });
    var sign = dir === "ascending" ? 1 : -1;
    units.sort(function (a, b) {
      var ea = EMPTY.test(a.key), eb = EMPTY.test(b.key);
      if (ea || eb) return ea && eb ? a.idx - b.idx : ea ? 1 : -1; // empty always last
      var d = naturalCompare(a.key, b.key) * sign;
      return d !== 0 ? d : a.idx - b.idx; // stable
    });
    if (!rows.length) return;
    // take the parent BEFORE moving rows into the fragment: afterwards
    // rows[0].parentNode is the fragment itself and the rows would vanish
    var body = rows[0].parentNode; // the tbody the browser created, or the given one
    var frag = document.createDocumentFragment();
    lead.forEach(function (r) { frag.appendChild(r); });
    units.forEach(function (u) { u.rows.forEach(function (r) { frag.appendChild(r); }); });
    body.appendChild(frag);
    regroup(body);
    ths.forEach(function (t, i) {
      if (i === col) t.setAttribute("aria-sort", dir); else t.removeAttribute("aria-sort");
    });
  }

  // the page-size select submits its form on change (the button is the no-JS fallback)
  var autos = document.querySelectorAll("select[data-autosubmit]");
  for (var a = 0; a < autos.length; a++) {
    autos[a].addEventListener("change", function () { this.form.submit(); });
  }

  var tables = document.getElementsByTagName("table");
  for (var i = 0; i < tables.length; i++) enhance(tables[i]);
})();
