package web

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// headlessBrowser finds a Chromium-type browser that supports --dump-dom.
// PW_BROWSER overrides the search. Without one the browser tests skip.
func headlessBrowser(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("PW_BROWSER"); b != "" {
		return b
	}
	for _, n := range []string{"chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		m, _ := filepath.Glob(filepath.Join(home, ".cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell"))
		if len(m) > 0 {
			return m[len(m)-1]
		}
	}
	t.Skip("no headless Chromium found (set PW_BROWSER)")
	return ""
}

// The real sortable.js runs in a real browser: clicking a header must reorder
// the rows and never drop any. A 2026-11 bug appended the rows to the
// temporary fragment instead of the table, so one click emptied every table.
func TestSortableInBrowser(t *testing.T) {
	t.Parallel()
	browser := headlessBrowser(t)
	js, err := fs.ReadFile(staticFS, "static/sortable.js")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sortable.js"), js, 0o644); err != nil {
		t.Fatal(err)
	}
	// table 1: no tbody (the browser adds one), clicked once (ascending by host)
	// table 2: explicit thead/tbody, a detail row and an empty key, clicked
	// twice (descending by count); the detail row must stay under its row and
	// the empty key must stay last
	page := `<!doctype html><html><head><meta charset="utf-8"><script src="sortable.js" defer></script></head><body>
<table id="t1">
<tr><th>Host</th><th>CVEs</th></tr>
<tr><td>b-host</td><td data-sort="5">5</td></tr>
<tr><td>a-host</td><td data-sort="9">9</td></tr>
<tr><td>c-host</td><td data-sort="10">10</td></tr>
</table>
<table id="t2"><thead><tr><th>Name</th><th>Count</th></tr></thead><tbody>
<tr><td>x</td><td>2</td></tr>
<tr><td colspan="2">detail-of-x</td></tr>
<tr><td>y</td><td></td></tr>
<tr><td>z</td><td>11</td></tr>
</tbody></table>
<pre id="out"></pre>
<script>
function hit(id, col, n){var b=document.querySelectorAll("#"+id+" th button")[col];for(var i=0;i<n;i++)b.click();}
function dump(id){var t=document.getElementById(id),r=[];for(var i=1;i<t.rows.length;i++)r.push(t.rows[i].cells[0].textContent);return id+"="+r.join(",");}
document.addEventListener("DOMContentLoaded",function(){hit("t1",0,1);hit("t2",1,2);
document.getElementById("out").textContent="RES"+"ULT "+dump("t1")+" "+dump("t2")+" E"+"ND";});
</script></body></html>`
	if err := os.WriteFile(filepath.Join(dir, "p.html"), []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, browser, "--headless", "--no-sandbox", "--disable-gpu", "--password-store=basic",
		"--allow-file-access-from-files", "--user-data-dir="+filepath.Join(dir, "profile"),
		"--virtual-time-budget=3000", "--dump-dom", "file://"+filepath.Join(dir, "p.html"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("browser: %v", err)
	}
	m := regexp.MustCompile(`RESULT (.*?) END`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("no result in the dumped DOM (script did not run?):\n%.2000s", out)
	}
	got := strings.Fields(m[1])
	want := []string{"t1=a-host,b-host,c-host", "t2=z,x,detail-of-x,y"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("after sorting:\n got  %v\n want %v", got, want)
	}
}
