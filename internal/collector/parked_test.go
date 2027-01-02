package collector

import (
	"context"
	"slices"
	"testing"

	"patchsight/internal/store"
)

func TestParkedHostIsSkipped(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts()}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ParkHost(ctx, store.AllScope, "admin", "web1", "off on purpose"); err != nil {
		t.Fatal(err)
	}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.HostCount(ctx); n != 2 {
		t.Errorf("host count = %d, want 2", n)
	}
	if u, _ := st.ListUninventoriedScoped(ctx, store.AllScope); len(u) != 0 {
		t.Errorf("parked host listed apart: %+v", u)
	}
	if err := st.UnparkHost(ctx, store.AllScope, "admin", "1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.HostCount(ctx); n != 3 {
		t.Errorf("after unpark: host count = %d, want 3", n)
	}
	hs, err := st.ListHostsScoped(ctx, store.AllScope)
	if err != nil || !slices.ContainsFunc(hs, func(h store.HostSummary) bool { return h.Name == "web1" }) {
		t.Errorf("after unpark: web1 is not back: %+v %v", hs, err)
	}
}

func TestParkedIDSurvivesReusedName(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: healthyHosts()}
	c, st := newRefreshCollector(t, src)
	refresh := func() {
		t.Helper()
		if err := c.Once(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	if err := st.ParkHost(ctx, store.AllScope, "admin", "web1", "off"); err != nil {
		t.Fatal(err)
	}
	src.hosts = uninvHosts()[:2]
	src.hosts[0].Name, src.hosts[1].Name = "web-old", "web1"
	refresh()
	refresh()
	hs, err := st.ListHosts(ctx)
	if err != nil || len(hs) != 1 || hs[0].Name != "web1" {
		t.Fatalf("replacement: %+v %v", hs, err)
	}
	if err := st.ParkHost(ctx, store.AllScope, "admin", "web1", "also off"); err != nil {
		t.Fatal(err)
	}
	refresh()
	if ps, err := st.ParkedHostsScoped(ctx, store.AllScope); err != nil || len(ps) != 2 {
		t.Fatalf("parks: %+v %v", ps, err)
	}
	if err := st.UnparkHost(ctx, store.AllScope, "admin", "2"); err != nil {
		t.Fatal(err)
	}
	refresh()
	if ids, err := st.ParkedIDs(ctx); err != nil || len(ids) != 1 || !ids["1"] {
		t.Fatalf("wrong park removed: %v %v", ids, err)
	}
}
