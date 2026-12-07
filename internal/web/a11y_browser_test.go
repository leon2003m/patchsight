package web

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// a11yCheck runs in the page after load (and after the deferred scripts). It
// reports one "FAIL ..." line per problem, or "OK".
const a11yCheck = `
window.addEventListener("load", function () {
  var f = [], wide = window.innerWidth >= 1000;
  function vis(e) { var r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }
  // skip link and landmark
  var skip = document.querySelector('a.skip[href="#main"]');
  if (!skip) f.push("no skip link"); else if (!document.getElementById("main")) f.push("skip link target #main missing");
  // exactly one h1, heading levels never jump down by more than one
  if (document.querySelectorAll("h1").length !== 1) f.push("h1 count " + document.querySelectorAll("h1").length);
  var last = 1;
  document.querySelectorAll("h1,h2,h3,h4").forEach(function (h) {
    var n = +h.tagName.charAt(1);
    if (n > last + 1) f.push("heading jump to " + h.tagName + " '" + h.textContent.trim().slice(0, 30) + "'");
    last = n;
  });
  // duplicate ids
  var seen = {};
  document.querySelectorAll("[id]").forEach(function (e) { if (seen[e.id]) f.push("duplicate id " + e.id); seen[e.id] = 1; });
  // labels
  document.querySelectorAll("input,select,textarea").forEach(function (e) {
    if (e.type === "hidden" || e.type === "submit" || e.type === "button") return;
    var ok = (e.labels && e.labels.length) || e.getAttribute("aria-label") || e.getAttribute("aria-labelledby");
    if (!ok) f.push("control without label: " + e.tagName + "[name=" + e.name + "]");
  });
  document.querySelectorAll("button").forEach(function (b) {
    if (!b.textContent.trim() && !b.getAttribute("aria-label")) f.push("button without name");
  });
  // tables: a caption or an aria-label
  document.querySelectorAll("table").forEach(function (t) {
    if (!t.caption && !t.getAttribute("aria-label")) f.push("table without caption/aria-label");
  });
  // active nav entry is announced
  if (!document.querySelector('nav a[aria-current="page"]')) f.push("no aria-current in nav");
  // charts have a text alternative
  document.querySelectorAll("svg.sbar").forEach(function (s) {
    if (s.getAttribute("role") !== "img" || !s.getAttribute("aria-label")) f.push("chart without role=img + aria-label");
  });
  // target size 24x24 (desktop widths only: phone layouts reflow)
  document.querySelectorAll("button, .seg a, th > button, nav a, ul.legend a, summary, select, input:not([type=checkbox]):not([type=radio]):not([type=hidden])").forEach(function (e) {
    if (!vis(e)) return;
    var r = e.getBoundingClientRect();
    if (r.width < 24 || r.height < 24) f.push("target " + Math.round(r.width) + "x" + Math.round(r.height) + " " + e.tagName + "." + e.className + " '" + e.textContent.trim().slice(0, 20) + "'");
  });
  // reflow: no horizontal page scroll
  var de = document.documentElement;
  if (de.scrollWidth > de.clientWidth + 1) f.push("horizontal page scroll " + de.scrollWidth + ">" + de.clientWidth);
  var p = document.createElement("pre"); p.id = "a11y";
  p.textContent = "A11Y " + (f.length ? f.join(" | ") : "OK") + " END";
  document.body.appendChild(p);
});
`

// Every main page passes a few cheap WCAG checks in a real browser, at desktop
// and phone widths: skip link, one h1 and sane heading order, no duplicate ids,
// a label on every control, captions on tables, aria-current, chart text
// alternatives, 24px targets, and no horizontal page scroll (reflow).
func TestPagesAccessibilityInBrowser(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short, or under the race detector: the fixture is slow")
	}
	browser := headlessBrowser(t)
	dir := t.TempDir()
	names := writeSnapshots(t, dir, 6)
	if err := os.WriteFile(filepath.Join(dir, "_a11y.js"), []byte(a11yCheck), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		html, err := os.ReadFile(filepath.Join(dir, name+".html"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "overdue") && !strings.HasSuffix(name, "-dark") && !strings.Contains(name, "classic") {
			// the overdue table is sorted by the server over all rows: every header is a sort link, sortable.js leaves it alone
			for _, want := range []string{"data-serversort", `class="sortlink"`, "Items per page", `data-label="CVE"`} {
				if !strings.Contains(string(html), want) && name != "overdue-host" {
					t.Errorf("%s: the page lacks %q", name, want)
				}
			}
		}
		if name == "start" && !strings.Contains(string(html), `aria-label="Overdue"`) {
			t.Error("start page: no overdue card with [sla] on")
		}
		page := strings.Replace(string(html), "</body>", `<script src="_a11y.js"></script></body>`, 1)
		pf := filepath.Join(dir, "_"+name+".html")
		if err := os.WriteFile(pf, []byte(page), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, width := range []string{"1280", "375", "320"} {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			out, err := exec.CommandContext(ctx, browser, "--headless", "--no-sandbox", "--disable-gpu", "--password-store=basic",
				"--allow-file-access-from-files", "--user-data-dir="+filepath.Join(dir, "profile"),
				"--window-size="+width+",900", "--virtual-time-budget=3000", "--dump-dom", "file://"+pf).Output()
			cancel()
			if err != nil {
				t.Fatalf("%s %s: browser: %v", name, width, err)
			}
			m := regexp.MustCompile(`A11Y (.*?) END`).FindStringSubmatch(string(out))
			if m == nil {
				t.Fatalf("%s %s: no result in the dumped DOM", name, width)
			}
			res := m[1]
			if width != "1280" {
				// target size is judged on the desktop layout only
				var keep []string
				for _, p := range strings.Split(res, " | ") {
					if !strings.HasPrefix(p, "target ") {
						keep = append(keep, p)
					}
				}
				res = strings.Join(keep, " | ")
				if res == "" {
					res = "OK"
				}
			}
			if res != "OK" {
				t.Errorf("%s at %spx: %s", name, width, res)
			}
		}
	}
}
