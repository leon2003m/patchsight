package web

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// hostHintEnv is a host with 24 LOW hints and one CRITICAL one, so the cap of
// the list matters.
func hostHintEnv(t *testing.T) *leakEnv {
	t.Helper()
	ctx := context.Background()
	e := newLeakEnv(t)
	e.srv.aiSuggest = true
	var fs []store.Finding
	for i := 0; i < 24; i++ {
		fs = append(fs, store.Finding{Pkg: "lowpkg", Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", 100+i), Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "low", Description: fmt.Sprintf("low advisory %d", i)})
	}
	fs = append(fs, store.Finding{Pkg: "critpkg", Installed: "1", VulnID: "CVE-2026-9999", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed", Title: "crit", Description: "crit advisory"})
	if err := e.st.SaveScan(ctx, "alpha-web", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.st.ExtractionCandidates(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		ps := []store.Precondition{{Fact: "x.flag", Question: "flag?", Safe: "false"}}
		if err := e.st.SaveExtraction(ctx, j.VulnID, j.Hash, ps); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestHostAIHintsFilterSortsBySeverity(t *testing.T) {
	t.Parallel()
	e := hostHintEnv(t)
	code, body := e.get(t, uAAdmin, "/hosts/alpha-web/vulns?status=ai&sort=severity")
	if code != 200 {
		t.Fatalf("%d", code)
	}
	crit := strings.Index(body, "CVE-2026-9999")
	low := strings.Index(body, "CVE-2026-0100")
	if crit < 0 || low < 0 || crit > low {
		t.Errorf("CRITICAL must come before LOW (crit %d, low %d)", crit, low)
	}
	// 25 hints, one page of 25: no cap any more (the table pages)
	if !strings.Contains(body, "CVE-2026-0123") {
		t.Error("the last LOW hint is missing")
	}
	if !strings.Contains(body, `aria-sort="ascending"`) || !strings.Contains(body, "data-serversort") {
		t.Error("severity column is not the sorted, server-sorted one")
	}
}

func TestHostPageSectionsAreCards(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	for path, ids := range map[string][]string{
		"/hosts/alpha-web":       {"todo"},
		"/hosts/alpha-web/facts": {"facts", "assessed"},
	} {
		_, body := e.get(t, uAAdmin, path)
		for _, id := range ids {
			if !strings.Contains(body, `<section class="card`) || !strings.Contains(body, `id="`+id+`"`) {
				t.Errorf("%s: section %s is not a card", path, id)
			}
		}
	}
}
