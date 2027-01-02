package web

import (
	"strings"
	"testing"
)

// History is the fleet-wide part only. The history of one CVE, one package or one host is a tab of the page of
// that object, so no History page links to the old /history/cve or /history/package.
func TestHistoryIsFleetWide(t *testing.T) {
	e := newHistEnv(t)
	for _, p := range []string{"/history", "/history/day", "/history/changes", "/history/trends"} {
		b := e.get(t, histG, p, 200)
		if p == "/history" {
			// the two lookups are forms, not links: a fixed CVE or a removed package stays reachable
			for _, want := range []string{`action="/history/cve"`, `name="id"`, `action="/history/package"`, `name="name"`} {
				if !strings.Contains(b, want) {
					t.Errorf("/history lacks the lookup %q", want)
				}
			}
			b = strings.NewReplacer(`action="/history/cve"`, "", `action="/history/package"`, "").Replace(b)
		}
		for _, bad := range []string{"/history/cve", "/history/package", "CVE timeline"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s still offers %q", p, bad)
			}
		}
		for _, want := range []string{`href="/history/day"`, `href="/history/changes"`, `href="/history/trends"`} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	// the host history stays a tab of the host page
	if b := e.get(t, histG, "/hosts/alpha-1/history", 200); !strings.Contains(b, `href="/hosts/alpha-1/history" class="on" aria-current="page"`) {
		t.Error("the host History tab is not marked")
	}
}
