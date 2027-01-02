package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// slaEnv: host u1 with two fixable host findings and a container image with one, all first seen 30 days
// ago, so they are past the act-now limit (7 days) and not past the rest limit (90 days). on turns [sla] on.
func slaEnv(t *testing.T, on bool) (*env, string) {
	t.Helper()
	e := setup(t, false)
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	then := time.Now().AddDate(0, 0, -30)
	e.st.SetClock(func() time.Time { return then })
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("b", 64)
	snap := store.HostSnapshot{Name: "u1", ZabbixID: "1", ContainersKnown: true,
		OS:       inventory.OS{ID: "ubuntu", Version: "24.04"},
		Packages: []inventory.Package{{Name: "libx", Version: "1", Arch: "amd64", SourceName: "libx", SourceVersion: "1"}, {Name: "liby", Version: "1", Arch: "amd64", SourceName: "liby", SourceVersion: "1"}},
		Containers: []inventory.Container{
			{Name: "app", ImageRef: "registry:5000/app:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/app@" + d}}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	hf := func(pkg, id, vec, imp, priv string) store.Finding {
		return store.Finding{Pkg: pkg, Installed: "1", FixedVersion: "2", VulnID: id, Severity: "CRITICAL", Status: "fixed", Title: "title " + id,
			SourceName: pkg, SourceVersion: "1", AttackVector: vec, PrivRequired: priv, UserInteraction: "none", Impact: imp}
	}
	if err := e.st.SaveScan(ctx, "u1", "h", "d", []store.Finding{hf("libx", "CVE-2099-1", "network", "code-exec", "none"), hf("liby", "CVE-2099-2", "network", "code-exec", "none")}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-3", Severity: "CRITICAL", FixedVersion: "1.2", Status: "affected", Title: "c", AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true}}); err != nil {
		t.Fatal(err)
	}
	e.st.SetClock(time.Now)
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	if on {
		e.srv.sla = &[store.SLATiers]int{7, 30, 90}
	}
	e.h = e.srv.Handler()
	return e, d
}

func get(e *env, path string) (int, string) {
	r := do(e, "GET", path, viewer, nil)
	return r.Code, r.Body.String()
}

func TestOverdueHiddenWhenSLAOff(t *testing.T) {
	t.Parallel()
	e, d := slaEnv(t, false)
	if code, _ := get(e, "/fix/overdue"); code != http.StatusNotFound {
		t.Errorf("/fix/overdue with [sla] off: %d", code)
	}
	for _, p := range []string{"/", "/hosts/u1", "/containers", "/images/" + d} {
		code, b := get(e, p)
		if code != http.StatusOK || strings.Contains(strings.ToLower(b), "overdue") {
			t.Errorf("%s with [sla] off: code %d, mentions overdue: %v", p, code, strings.Contains(strings.ToLower(b), "overdue"))
		}
	}
}

func TestOverdueOnEveryPage(t *testing.T) {
	t.Parallel()
	e, d := slaEnv(t, true)
	_, start := get(e, "/")
	for _, want := range []string{`aria-label="Overdue"`, `href="/fix/overdue?tier=0"`, `href="/fix/overdue?source=images&amp;tier=0"`, "Limits: Now 7 days, Soon 30 days, Plan 90 days", `tier=0">Now</a> 2`} {
		if !strings.Contains(start, want) {
			t.Errorf("start page lacks %q", want)
		}
	}
	_, host := get(e, "/hosts/u1")
	if !strings.Contains(host, `<span class="k">Overdue</span><a href="/fix/overdue?host=u1"`) || !strings.Contains(host, "2 findings") || !strings.Contains(host, "1 image finding") {
		t.Errorf("host page overdue fact missing:\n%.2000s", host)
	}
	for _, p := range []string{"/containers", "/containers?view=containers"} {
		if _, b := get(e, p); !strings.Contains(b, "1 image finding is overdue") || !strings.Contains(b, "Now 1, Soon 0, Plan 0.") || !strings.Contains(b, `href="/fix/overdue?source=images"`) {
			t.Errorf("%s lacks the overdue note", p)
		}
	}
	_, img := get(e, "/images/"+d)
	if !strings.Contains(img, "<h2>Overdue</h2>") || !strings.Contains(img, "CVE-2099-3") || !strings.Contains(img, "(Now 7 days, Soon 30 days, Plan 90 days). Now 1, Soon 0, Plan 0.") || !strings.Contains(img, "source=images") {
		t.Errorf("image page lacks the overdue card:\n%.3000s", img)
	}
}

func TestOverdueList(t *testing.T) {
	t.Parallel()
	e, d := slaEnv(t, true)
	_, b := get(e, "/fix/overdue")
	for _, want := range []string{"CVE-2099-1", "CVE-2099-2", "u1", `<td data-label="Tier">Now</td>`, "Now (and KEV) 7 days, Soon 30 days, Plan 90 days", `data-serversort`, `aria-sort="ascending"`, "Items per page", "Overdue by (days)"} {
		if !strings.Contains(b, want) {
			t.Errorf("/fix/overdue lacks %q", want)
		}
	}
	if strings.Contains(b, "CVE-2099-3") {
		t.Error("an image finding is in the host list")
	}
	_, b = get(e, "/fix/overdue?sort=cve&dir=desc")
	if i, j := strings.Index(b, "CVE-2099-2"), strings.Index(b, "CVE-2099-1"); i < 0 || j < 0 || i > j {
		t.Error("sort by CVE descending is not applied")
	}
	_, b = get(e, "/fix/overdue?source=images")
	if !strings.Contains(b, "CVE-2099-3") || !strings.Contains(b, "/images/"+d) || strings.Contains(b, "CVE-2099-1") {
		t.Errorf("image list:\n%.2500s", b)
	}
	_, b = get(e, "/fix/overdue?tier=1")
	if !strings.Contains(b, "No overdue finding in this tier") {
		t.Error("tier 1 has no overdue finding")
	}
	_, b = get(e, "/fix/overdue?host=u1&per=25")
	if !strings.Contains(b, "CVE-2099-1") {
		t.Error("host filter")
	}
	_, b = get(e, "/fix/overdue?host=nobody")
	if !strings.Contains(b, "No overdue finding for this host") {
		t.Error("unknown host")
	}
}
