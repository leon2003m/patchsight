package mcpapi

import (
	"fmt"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// manyFindingsHost has n findings with varied severity, impact and fix state, so that the
// cursor has to cross every sort key.
func manyFindingsHost(name string, n int) extraHost {
	h := extraHost{snap: store.HostSnapshot{Name: name, TenantID: "a", IPs: []string{"10.30.0.1"}}}
	sev := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	imp := []string{"code-exec", "dos", "privesc", "info-leak", "other"}
	for i := 0; i < n; i++ {
		pkg := fmt.Sprintf("lib%04d", i%97)
		h.snap.Packages = append(h.snap.Packages, inventory.Package{Name: pkg, Version: "1", Arch: "amd64", SourceName: pkg, SourceVersion: "1"})
		f := store.Finding{Pkg: pkg, Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%05d", 30000+i), Severity: sev[i%4], Status: "affected", Title: "t",
			AttackVector: "network", PrivRequired: "none", Impact: imp[i%5], SourceName: pkg, SourceVersion: "1"}
		if i%3 == 0 {
			f.FixedVersion, f.Status = "2", "fixed"
		}
		h.findings = append(h.findings, f)
	}
	return h
}

// list_vulns pages through the whole list with the cursor: every row exactly
// once, past the offset limit, for the fleet and for one host.
func TestListVulnsCursorPastOffsetLimit(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{manyFindingsHost("big-1", 700), manyFindingsHost("big-2", 700)})
	for _, host := range []string{"", "big-1"} {
		args := func(more map[string]any) map[string]any {
			m := map[string]any{"limit": 100}
			if host != "" {
				m["host"] = host
			}
			for k, v := range more {
				m[k] = v
			}
			return m
		}
		var first ListVulnsOut
		f.call(t, uAll, "list_vulns", args(nil), &first)
		if first.Total < 700 || first.NextCursor == "" {
			t.Fatalf("host %q: total %d cursor %q", host, first.Total, first.NextCursor)
		}
		seen := map[string]bool{}
		out := first
		pages := 0
		for {
			pages++
			for _, v := range out.Vulns {
				k := v.Host + "|" + v.Package + "|" + v.VulnID
				if seen[k] {
					t.Fatalf("host %q: row %s twice", host, k)
				}
				seen[k] = true
			}
			if out.NextCursor == "" {
				break
			}
			if pages > 100 {
				t.Fatal("no end")
			}
			var next ListVulnsOut
			f.call(t, uAll, "list_vulns", args(map[string]any{"cursor": out.NextCursor}), &next)
			if next.Total != first.Total {
				t.Errorf("total changed: %d != %d", next.Total, first.Total)
			}
			out = next
		}
		if len(seen) != first.Total {
			t.Errorf("host %q: %d rows through the cursor, total %d", host, len(seen), first.Total)
		}
		if host == "" && first.Total <= MaxOffset+100 {
			t.Errorf("fixture too small to pass the offset limit: %d", first.Total)
		}
	}
	// offset keeps working for old clients and says how to continue
	var old ListVulnsOut
	f.call(t, uAll, "list_vulns", map[string]any{"limit": 10, "offset": 20}, &old)
	if len(old.Vulns) != 10 || old.NextOffset != 30 || old.NextCursor == "" {
		t.Errorf("offset paging: %+v", old.Page)
	}
	// a cursor and an offset together, and a bad cursor, are refused
	for _, args := range []map[string]any{{"cursor": old.NextCursor, "offset": 5}, {"cursor": "!!"}, {"cursor": "bm90LWpzb24"}} {
		if r := f.call(t, uAll, "list_vulns", args, nil); !r.Result.IsError && r.Error == nil {
			t.Errorf("accepted %v", args)
		}
	}
	// a tenant never sees the rows of another tenant through a cursor taken from a wider caller
	var wide, narrow ListVulnsOut
	f.call(t, uAll, "list_vulns", map[string]any{"limit": 5}, &wide)
	f.call(t, uB, "list_vulns", map[string]any{"limit": 100, "cursor": wide.NextCursor}, &narrow)
	for _, v := range narrow.Vulns {
		if v.Host != "bravo-web" {
			t.Errorf("tenant b sees %s", v.Host)
		}
	}
}
