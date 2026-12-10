package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// parkWebEnv: host web1 has two old findings without a fix (CVE-2026-PCRIT critical,
// CVE-2026-PHIGH high: parked with the 30 day rule), a fresh one without a fix
// (CVE-2026-FRESH), one with a fix (CVE-2026-FIXED) and the container finding
// CVE-2026-C1 (no fix, never parked).
func parkWebEnv(t *testing.T) *env {
	t.Helper()
	e := locationEnv(t)
	e.st.SetParkDays(30)
	ctx := context.Background()
	f := func(id, sev, fix string) store.Finding {
		return store.Finding{Pkg: "bash", Installed: "5", VulnID: id, Severity: sev, FixedVersion: fix, Status: "affected", Title: "t " + id,
			AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true}
	}
	old := []store.Finding{f("CVE-2026-PCRIT", "CRITICAL", ""), f("CVE-2026-PHIGH", "HIGH", ""), f("CVE-2026-FIXED", "MEDIUM", "6")}
	e.st.SetClock(func() time.Time { return time.Now().Add(-60 * 24 * time.Hour) })
	err := e.st.SaveScan(ctx, "web1", "h1", "db", old)
	e.st.SetClock(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h2", "db", append(old, f("CVE-2026-FRESH", "HIGH", ""))); err != nil {
		t.Fatal(err)
	}
	return e
}

func listed(body string, ids ...string) (got []string) {
	for _, id := range ids {
		if strings.Contains(body, ">"+id+"<") {
			got = append(got, id)
		}
	}
	return got
}

var parkIDs = []string{"CVE-2026-PCRIT", "CVE-2026-PHIGH", "CVE-2026-FRESH", "CVE-2026-FIXED", "CVE-2026-C1"}

func TestVulnsParkedDefaultListAndBucket(t *testing.T) {
	t.Parallel()
	e := parkWebEnv(t)
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", []string{"CVE-2026-FRESH", "CVE-2026-FIXED", "CVE-2026-C1"}},
		{"?fix=available", []string{"CVE-2026-FIXED"}},
		{"?fix=parked", []string{"CVE-2026-PCRIT", "CVE-2026-PHIGH"}},
		{"?fix=none", []string{"CVE-2026-PCRIT", "CVE-2026-PHIGH", "CVE-2026-FRESH", "CVE-2026-C1"}},
		{"?fix=parked&severity=CRITICAL", []string{"CVE-2026-PCRIT"}},
		{"?fix=parked&location=container", nil},
	} {
		w := do(e, "GET", findingsPath("/vulns"+tc.query), viewer, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d", tc.query, w.Code)
		}
		got := listed(w.Body.String(), parkIDs...)
		if strings.Join(got, ",") != strings.Join(orderOf(tc.want), ",") {
			t.Errorf("%q lists %v, want %v", tc.query, got, tc.want)
		}
	}
	// default view: the bucket link with the right count, the explanation, the counts without the parked ones
	body := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	for _, want := range []string{`<a href="/vulns?view=findings&amp;fix=parked">2 parked: no fix for 30+ days</a>`, "These findings still exist", "mitigation", "(<a href=\"/vulns?view=findings&amp;fix=parked\">2 of them parked</a>)", "5 findings: "} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(want)) {
			t.Errorf("default /vulns lacks %q", want)
		}
	}
	if !strings.Contains(body, "3 finding") {
		t.Errorf("the list total must leave the parked findings out")
	}
	// the bucket explains itself and keeps the mitigation hint of a critical without a fix
	b := do(e, "GET", "/vulns?view=findings&fix=parked", viewer, nil).Body.String()
	for _, want := range []string{"no fix has existed for 30+ days", "still exist", "shut down or isolate the service", "2 finding"} {
		if !strings.Contains(b, want) {
			t.Errorf("bucket lacks %q", want)
		}
	}
	if strings.Contains(b, "2 parked: no fix") {
		t.Error("the bucket must not offer a link to itself")
	}
	// the parked option is in the filter form
	if !strings.Contains(body, `value="parked"`) {
		t.Error("filter form lacks the parked choice")
	}
}

// orderOf puts ids in the order the page lists them in parkIDs, for comparison with listed.
func orderOf(ids []string) (out []string) {
	for _, id := range parkIDs {
		for _, w := range ids {
			if w == id {
				out = append(out, id)
			}
		}
	}
	return
}

func TestVulnsParkingOffListsEverything(t *testing.T) {
	t.Parallel()
	e := parkWebEnv(t)
	e.st.SetParkDays(0)
	body := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	if got := listed(body, parkIDs...); len(got) != 5 {
		t.Errorf("N=0 lists %v, want all five", got)
	}
	if strings.Contains(body, "parked") {
		t.Error("N=0: no mention of parking")
	}
	if b := do(e, "GET", "/vulns?view=findings&fix=parked", viewer, nil).Body.String(); len(listed(b, parkIDs...)) != 0 {
		t.Errorf("N=0: the bucket must be empty")
	}
}

func TestParkedHostAndOverviewCounts(t *testing.T) {
	t.Parallel()
	e := parkWebEnv(t)
	hosts := do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, want := range []string{`<a href="/vulns?fix=parked">2 parked</a>: no fix for 30+ days`, `<a href="/vulns?fix=parked&amp;severity=CRITICAL">1 of them critical</a>`,
		`/vulns?host=web1&amp;location=host&amp;fix=parked`, "<b>2</b> parked (1 critical)"} {
		if !strings.Contains(hosts, want) {
			t.Errorf("/hosts lacks %q", want)
		}
	}
	// the CVE column counts host groups: four, two of them parked
	if !strings.Contains(hosts, `<a href="/vulns?host=web1&amp;location=host" title="Open findings in the packages of this host. Findings in container images are counted next to it, and on the Containers tab and the host page.">2</a>`) {
		t.Errorf("/hosts: open count of web1 must leave the parked findings out")
	}
	host := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	// the host page counts the findings of the host: the two open host groups and the container finding
	for _, want := range []string{`<a href="/hosts/web1/vulns">3</a>`, "<b>2</b> parked (1 critical)", `href="/hosts/web1/vulns?status=parked"`} {
		if !strings.Contains(host, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	// the mitigation hints for no-fix findings stay on the host page
	e.st.SetParkDays(0)
	off := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if strings.Contains(off, "parked") || !strings.Contains(off, `<a href="/vulns?host=web1&amp;location=host" title="Open findings in the packages of this host. Findings in container images are counted next to it, and on the Containers tab and the host page.">4</a>`) {
		t.Errorf("N=0: /hosts must show the full count and no parked text")
	}
}
