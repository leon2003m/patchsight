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
	if err := st.UnparkHost(ctx, store.AllScope, "admin", "web1"); err != nil {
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
