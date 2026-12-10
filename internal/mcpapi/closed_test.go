package mcpapi

import (
	"context"
	"fmt"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// manyHosts builds n extra hosts; the first big ones carry many findings
// (large proposal targets).
func manyHosts(n, bigFindings int) []extraHost {
	var out []extraHost
	for i := 0; i < n; i++ {
		h := extraHost{snap: store.HostSnapshot{Name: fmt.Sprintf("mass-%03d", i), TenantID: "a", IPs: []string{fmt.Sprintf("10.20.0.%d", i+1)}}}
		cnt := 2
		if i < 3 {
			cnt = bigFindings
		}
		for j := 0; j < cnt; j++ {
			pkg := fmt.Sprintf("pkg%d", j)
			h.snap.Packages = append(h.snap.Packages, inventory.Package{Name: pkg, Version: "1", Arch: "amd64", SourceName: pkg, SourceVersion: "1"})
			h.snap.Upgradable = append(h.snap.Upgradable, inventory.Upgradable{Name: pkg, Current: "1", Candidate: "2"})
			h.findings = append(h.findings, store.Finding{Pkg: pkg, Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%d", 20000+j), Severity: "HIGH", FixedVersion: "2",
				Status: "fixed", Title: "t", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", SourceName: pkg, SourceVersion: "1"})
		}
		out = append(out, h)
	}
	return out
}

// Bug: list_proposals state=all limit=100 answered "internal error" when most
// proposals were closed (no stored rank) and some hosts had left the inventory.
func TestListProposalsAllWithManyClosed(t *testing.T) {
	ctx := context.Background()
	extra := manyHosts(40, 400)
	f := newFixtureWith(t, nil, extra)
	// close most proposals: their findings are gone, a sync supersedes them
	for i, x := range extra {
		if i%4 == 0 {
			continue
		}
		if err := f.st.SaveScan(ctx, x.snap.Name, "h2", "db", nil); err != nil {
			t.Fatal(err)
		}
		if err := f.st.SyncProposals(ctx, x.snap.Name, ""); err != nil {
			t.Fatal(err)
		}
	}
	// some hosts leave the inventory: their proposals are dismissed. The kept
	// hosts keep their Zabbix ids (newFixtureWith): a new id is a new host.
	zid := map[string]string{"alpha-web": "1", "alpha-db": "2", "bravo-web": "3", "orphan-x": "4"}
	for i, x := range extra {
		zid[x.snap.Name] = fmt.Sprint(100 + i)
	}
	var keep []store.HostSnapshot
	hs, err := f.st.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if len(h.Name) > 5 && h.Name[:5] == "mass-" && (h.Name[len(h.Name)-1]-'0')%2 == 1 {
			continue // gone
		}
		keep = append(keep, store.HostSnapshot{Name: h.Name, ZabbixID: zid[h.Name], TenantID: "a", IPs: []string{"10.1.1.1"},
			Packages: []inventory.Package{{Name: "x", Version: "1", Arch: "amd64"}}})
	}
	if err := f.st.ReplaceSnapshot(ctx, keep); err != nil {
		t.Fatal(err)
	}
	if err := f.st.CloseOrphanProposals(ctx); err != nil {
		t.Fatal(err)
	}
	for _, u := range []user{uAll, uA} {
		var out ListProposalsOut
		r := f.call(t, u, "list_proposals", map[string]any{"state": "all", "limit": 100}, &out)
		if r.Result.IsError {
			t.Fatalf("list_proposals %s: %s", u.name, r.errText())
		}
		if out.Total < 20 || len(out.Proposals) != out.Total {
			t.Errorf("%s: total %d, rows %d", u.name, out.Total, len(out.Proposals))
		}
	}
}
