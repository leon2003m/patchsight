package collector

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func tenantHosts() []zabbix.Host {
	return []zabbix.Host{
		{ID: "1", Name: "acme1", Groups: []string{"ACME/Linux"}},
		{ID: "2", Name: "beta1", Groups: []string{"Beta"}},
		{ID: "3", Name: "orphan", Groups: []string{"Other"}},
		{ID: "4", Name: "both", Groups: []string{"ACME/Linux", "Beta"}},
	}
}

var tenantRules = []TenantRule{
	{ID: "acme", HostGroups: []string{"ACME/Linux", "ACME/Windows"}},
	{ID: "beta", HostGroups: []string{"Beta"}},
}

// tenantOf returns hosts.tenant_id by host name (NULL = "") and checks source_id.
func tenantOf(t *testing.T, st *store.Store) map[string]string {
	t.Helper()
	m, err := st.HostTenants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for n, h := range m {
		if h.SourceID != "default" {
			t.Errorf("%s: source_id %q", n, h.SourceID)
		}
		out[n] = h.TenantID
	}
	return out
}

func TestNoTenantsEveryHostIsDefault(t *testing.T) {
	ctx := context.Background()
	c, st := newRefreshCollector(t, &fakeSrc{hosts: tenantHosts()})
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	for n, ten := range tenantOf(t, st) {
		if ten != "default" {
			t.Errorf("%s: tenant %q, want default", n, ten)
		}
	}
	rs, _ := st.RefreshState(ctx)
	if rs.UnassignedCount != 0 || rs.AmbiguousCount != 0 {
		t.Errorf("counters must be 0: %+v", rs)
	}
	if n, _ := st.HostCount(ctx); n != 4 {
		t.Errorf("hosts: %d", n)
	}
}

func TestTenantAssignment(t *testing.T) {
	ctx := context.Background()
	var logs bytes.Buffer
	c, st := newRefreshCollector(t, &fakeSrc{hosts: tenantHosts()})
	c.Tenants = tenantRules
	c.Log = slog.New(slog.NewTextHandler(&logs, nil))
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	got := tenantOf(t, st)
	want := map[string]string{"acme1": "acme", "beta1": "beta", "orphan": "", "both": ""}
	for n, w := range want {
		if g, ok := got[n]; !ok || g != w {
			t.Errorf("%s: tenant %q (present %v), want %q", n, g, ok, w)
		}
	}
	// Unassigned and ambiguous hosts are still collected (and so scanned).
	if len(got) != 4 {
		t.Errorf("a host was dropped: %v", got)
	}
	rs, _ := st.RefreshState(ctx)
	if rs.UnassignedCount != 1 || rs.AmbiguousCount != 1 {
		t.Errorf("counters: %+v", rs)
	}
	if !strings.Contains(logs.String(), "tenants=\"[acme beta]\"") || !strings.Contains(logs.String(), "host=both") {
		t.Errorf("ambiguous host not logged with its tenants:\n%s", logs.String())
	}
}

// A config change takes effect at the next run.
func TestTenantReassignmentAfterConfigChange(t *testing.T) {
	ctx := context.Background()
	c, st := newRefreshCollector(t, &fakeSrc{hosts: tenantHosts()})
	c.Tenants = tenantRules
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	c.Tenants = []TenantRule{
		{ID: "acme", HostGroups: []string{"ACME/Linux"}},
		{ID: "beta", HostGroups: []string{"Beta"}},
		{ID: "misc", HostGroups: []string{"Other"}},
	}
	// "both" is still in two tenants; "orphan" now has one.
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	got := tenantOf(t, st)
	if got["orphan"] != "misc" || got["both"] != "" || got["acme1"] != "acme" {
		t.Errorf("after change: %v", got)
	}
	rs, _ := st.RefreshState(ctx)
	if rs.UnassignedCount != 0 || rs.AmbiguousCount != 1 {
		t.Errorf("counters: %+v", rs)
	}
	// Back to no tenants: everything is default again.
	c.Tenants = nil
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	for n, ten := range tenantOf(t, st) {
		if ten != "default" {
			t.Errorf("%s: %q", n, ten)
		}
	}
	if rs, _ = st.RefreshState(ctx); rs.UnassignedCount != 0 || rs.AmbiguousCount != 0 {
		t.Errorf("counters after reset: %+v", rs)
	}
}

func TestAssignTenant(t *testing.T) {
	id, m := AssignTenant([]string{"Beta"}, tenantRules)
	if id != "beta" || !slices.Equal(m, []string{"beta"}) {
		t.Errorf("%q %v", id, m)
	}
	if id, m = AssignTenant([]string{"x"}, tenantRules); id != "" || len(m) != 0 {
		t.Errorf("%q %v", id, m)
	}
	if id, m = AssignTenant([]string{"Beta", "ACME/Windows"}, tenantRules); id != "" || !slices.Equal(m, []string{"acme", "beta"}) {
		t.Errorf("%q %v", id, m)
	}
	if id, _ = AssignTenant(nil, nil); id != "default" {
		t.Errorf("%q", id)
	}
}
