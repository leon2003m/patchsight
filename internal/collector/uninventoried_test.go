package collector

import (
	"context"
	"net/netip"
	"testing"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func uninvHosts() []zabbix.Host {
	return []zabbix.Host{
		{ID: "1", Name: "web1", Groups: []string{"Linux"}, IPs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
		{ID: "2", Name: "lm-web-checks", Groups: []string{"Checks"}},
		// active-only agent host: items, but no interface
		{ID: "3", Name: "active1", Groups: []string{"Linux"}},
	}
}

func TestHostWithoutPatchSightItemsIsListedApart(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts(), noItems: map[string]bool{"2": true}}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hosts, _ := st.ListHostsScoped(ctx, store.AllScope)
	names := map[string]bool{}
	for _, h := range hosts {
		names[h.Name] = true
	}
	if names["lm-web-checks"] || !names["web1"] || !names["active1"] {
		t.Errorf("inventory hosts = %v: the host with items but no interface must stay, the one without items must go", names)
	}
	u, err := st.ListUninventoriedScoped(ctx, store.AllScope)
	if err != nil || len(u) != 1 || u[0].Name != "lm-web-checks" || u[0].ZabbixID != "2" {
		t.Fatalf("uninventoried = %+v, %v", u, err)
	}
	if n, _ := st.HostCount(ctx); n != 2 {
		t.Errorf("host count = %d, want 2", n)
	}
	rs, _ := st.RefreshState(ctx)
	if rs.UninventoriedCount != 1 {
		t.Errorf("uninventoried count = %d", rs.UninventoriedCount)
	}
	// The template gets linked: the host moves into the inventory and out of the list.
	src.noItems = nil
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.ListUninventoriedScoped(ctx, store.AllScope); len(u) != 0 {
		t.Errorf("still listed apart: %+v", u)
	}
	if n, _ := st.HostCount(ctx); n != 3 {
		t.Errorf("host count = %d, want 3", n)
	}
}

// Only the OS item is not a PatchSight item: such a machine is a coverage gap and is listed.
func TestOSItemAloneIsNotPatchSight(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts(), osOnly: map[string]bool{"3": true}}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	u, _ := st.ListUninventoriedScoped(ctx, store.AllScope)
	if len(u) != 1 || u[0].Name != "active1" {
		t.Errorf("uninventoried = %+v", u)
	}
}

// If no host has any item the item read itself is suspect: nothing is split off.
func TestNoItemsAnywhereKeepsEveryHost(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts(), noItems: map[string]bool{"1": true, "2": true, "3": true}}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.HostCount(ctx); n != 3 {
		t.Errorf("host count = %d, want 3", n)
	}
	if u, _ := st.ListUninventoriedScoped(ctx, store.AllScope); len(u) != 0 {
		t.Errorf("uninventoried = %+v", u)
	}
}

func TestExcludeHostGroupsSkipsHostCompletely(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts(), noItems: map[string]bool{"2": true}}
	c, st := newRefreshCollector(t, src)
	c.ExcludeHostGroups = []string{"Checks"}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.ListUninventoriedScoped(ctx, store.AllScope); len(u) != 0 {
		t.Errorf("excluded host listed: %+v", u)
	}
	if n, _ := st.HostCount(ctx); n != 2 {
		t.Errorf("host count = %d, want 2", n)
	}
	// Exclusion wins over host_groups; excluding every host is a zero-host refresh, never an empty inventory.
	c.HostGroups = []string{"Linux"}
	c.ExcludeHostGroups = []string{"Linux"}
	if err := c.Once(ctx); err == nil {
		t.Error("every host excluded must fail as zero hosts")
	}
}
