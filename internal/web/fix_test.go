package web

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// fixEnv has four findings on host web1: a deb with a fix and one without
// (both LOW, local, dos = plan), a container finding with a fix and one without.
func fixEnv(t *testing.T) *env {
	t.Helper()
	e := locationEnv(t)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	low := func(id, fix string) store.Finding {
		return store.Finding{Pkg: "bash", Installed: "5", VulnID: id, Severity: "LOW", FixedVersion: fix, Status: "affected", Title: "t",
			AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: "dos"}
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{low("CVE-2026-HFIX", "6"), low("CVE-2026-HNO", "")}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/shop@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2026-CFIX", Severity: "CRITICAL", FixedVersion: "2", Status: "affected", Title: "c",
			AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true},
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2026-CNO", Severity: "CRITICAL", Status: "affected", Title: "c",
			AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true},
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestVulnsFixFilter(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	all := []string{"CVE-2026-HFIX", "CVE-2026-HNO", "CVE-2026-CFIX", "CVE-2026-CNO"}
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", all},
		{"?fix=available", []string{"CVE-2026-HFIX", "CVE-2026-CFIX"}},
		{"?fix=none", []string{"CVE-2026-HNO", "CVE-2026-CNO"}},
		{"?fix=bogus", all},
	} {
		w := do(e, "GET", findingsPath("/vulns"+tc.query), viewer, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d", tc.query, w.Code)
		}
		body := w.Body.String()
		for _, id := range all {
			has := strings.Contains(body, ">"+id+"<")
			if want := slices.Contains(tc.want, id); has != want {
				t.Errorf("%q: %s listed=%v want %v", tc.query, id, has, want)
			}
		}
	}
}

func TestVulnsFixSummary(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	const sum = "4 findings: "
	for _, tc := range []struct {
		name, query string
		want        []string
		notWant     string
	}{
		{"all", "", []string{sum, ">2 with a fix</a>", ">2 no fix yet</a>"}, ""},
		// The fix filter itself does not change the counts.
		{"fix filter ignored", "?fix=none", []string{sum, ">2 with a fix</a>", ">2 no fix yet</a>"}, ""},
		// Another filter does.
		{"location filter", "?location=host", []string{"2 findings: ", ">1 with a fix</a>", ">1 no fix yet</a>"}, sum},
		{"location+fix", "?location=container&fix=available", []string{"2 findings: ", ">1 with a fix</a>", ">1 no fix yet</a>"}, sum},
	} {
		body := do(e, "GET", findingsPath("/vulns"+tc.query), viewer, nil).Body.String()
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: lacks %q", tc.name, w)
			}
		}
		if tc.notWant != "" && strings.Contains(body, tc.notWant) {
			t.Errorf("%s: has %q", tc.name, tc.notWant)
		}
	}
	// Links keep the other filters, encoded, and replace fix.
	body := do(e, "GET", "/vulns?view=findings&"+url.Values{"q": {"a b&c"}, "location": {"host"}, "fix": {"none"}}.Encode(), viewer, nil).Body.String()
	if !strings.Contains(body, `href="/vulns?location=host&amp;q=a&#43;b%26c&amp;view=findings&amp;fix=available"`) {
		t.Errorf("summary links lack the other filters: %s", body)
	}
}

func TestFixNote(t *testing.T) {
	t.Parallel()
	deb := store.ListedFinding{Finding: store.Finding{Ecosystem: "deb", FixedVersion: "1"}}
	npm := store.ListedFinding{Finding: store.Finding{Ecosystem: "npm", FixedVersion: "1"}}
	img := store.ListedFinding{Finding: store.Finding{FixedVersion: "1"}, Container: "c"}
	kern := store.ListedFinding{Finding: store.Finding{Ecosystem: "npm", FixedVersion: "1", KernelInactive: true}}
	vendor := store.ListedFinding{Finding: store.Finding{Ecosystem: store.EcoNVDCPE, FixedVersion: "1"}}
	for _, tc := range []struct {
		l    store.ListedFinding
		want string
	}{{deb, ""}, {npm, "manual fix needed"}, {vendor, "update from the vendor repo"}, {img, "update the image"}, {kern, ""}} {
		if got := tc.l.FixNote(); got != tc.want {
			t.Errorf("%+v: %q want %q", tc.l, got, tc.want)
		}
	}
}
