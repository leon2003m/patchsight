package store

import (
	"context"
	"testing"
)

func TestScopedReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	snaps := []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a"},
		{Name: "b1", ZabbixID: "2", TenantID: "b"},
		{Name: "n1", ZabbixID: "3"},
		{Name: "n2", ZabbixID: "4", Ambiguous: true},
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a1", "b1", "n1", "n2"} {
		if err := s.SaveScan(ctx, h, "h", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
			t.Fatal(err)
		}
	}
	names := func(sc Scope) string {
		hs, err := s.ListHostsScoped(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, h := range hs {
			out += h.Name + " "
		}
		return out
	}
	cases := []struct {
		sc       Scope
		want     string
		findings int
	}{
		{AllScope, "a1 b1 n1 n2 ", 4},
		{TenantScope("a"), "a1 ", 1},
		{TenantScope("a", "b"), "a1 b1 ", 2},
		{TenantScope("nope"), "", 0},
		{TenantScope(), "", 0},
		{Scope{}, "", 0}, // the zero value is empty, not everything
		{Scope{Tenants: []string{}}, "", 0},
	}
	for _, c := range cases {
		if got := names(c.sc); got != c.want {
			t.Errorf("%+v hosts %q, want %q", c.sc, got, c.want)
		}
		l, err := s.ListCombinedScoped(ctx, c.sc, CombinedFilter{}, 100)
		if err != nil || l.Total != c.findings {
			t.Errorf("%+v findings %d (%v), want %d", c.sc, l.Total, err, c.findings)
		}
		if _, n, err := s.ListFindingsScoped(ctx, c.sc, "", "", 100); err != nil || n != c.findings {
			t.Errorf("%+v ListFindingsScoped %d (%v), want %d", c.sc, n, err, c.findings)
		}
		if _, ok, _ := s.GetHostScoped(ctx, c.sc, "b1"); ok != (c.want != "" && (c.sc.All || len(c.sc.Tenants) == 2)) {
			t.Errorf("%+v GetHostScoped b1 ok=%v", c.sc, ok)
		}
	}
	if _, ok, _ := s.HostTenantScoped(ctx, TenantScope("a"), "n1"); ok {
		t.Error("tenant scope sees a host without tenant")
	}
	if tn, ok, _ := s.HostTenantScoped(ctx, AllScope, "n1"); !ok || tn != "" {
		t.Errorf("all scope n1: %q %v", tn, ok)
	}
	if _, err := s.CreateApprovalScoped(ctx, TenantScope("a"), "u", "b1", "os_update", "{}"); err != ErrHostNotVisible {
		t.Errorf("create approval on a host of another tenant: %v", err)
	}
	if as, _ := s.ListApprovals(ctx, 10); len(as) != 0 {
		t.Errorf("approval recorded: %+v", as)
	}
}
