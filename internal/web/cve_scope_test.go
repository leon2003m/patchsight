package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// A CVE that only a proposal of tenant b lists: tenant b gets the page, tenant a gets
// a 404 (no state line, nothing), an unknown id is a 404 for everyone.
func TestProposalCVEPageIsScoped(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	ctx := context.Background()
	fix := store.Finding{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-7000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "b proposal"}
	if err := e.st.SaveScan(ctx, "bravo-1", "h", "db", []store.Finding{fix}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "bravo-1", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "bravo-1", "h", "db", nil); err != nil { // fixed and rescanned
		t.Fatal(err)
	}
	a, b := store.Scope{Tenants: []string{"a"}}, store.Scope{Tenants: []string{"b"}}
	for _, c := range []struct {
		sc   store.Scope
		want int
	}{{a, 0}, {b, 1}, {store.Scope{All: true}, 1}} {
		if n, err := e.st.ProposalsOfCVEScoped(ctx, c.sc, "CVE-2026-7000"); err != nil || n != c.want {
			t.Errorf("scope %+v: %d proposals (%v), want %d", c.sc, n, err, c.want)
		}
	}
	e.get(t, histB, "/cves/CVE-2026-7000", 200)
	e.get(t, histG, "/cves/CVE-2026-7000", 200)
	if body := e.get(t, histA, "/cves/CVE-2026-7000", 404); strings.Contains(body, "CVE-2026-7000") || strings.Contains(body, "fix proposal of your hosts") {
		t.Errorf("tenant a learns about the proposal:\n%s", body)
	}
	e.get(t, histB, "/cves/CVE-2026-7999", 404)
}
