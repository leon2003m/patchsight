package web

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/updatecover"
)

// The fallback of the host list (the hosts ordered in Go, when a rollup is missing) gives the page that the SQL
// order gives, for every key and direction.
func TestHostsFallbackOrderEqualsSQL(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	no := false
	var snaps []store.HostSnapshot
	for i := 0; i < 9; i++ {
		var ps []inventory.Package
		for j := 0; j < (i*5)%7+1; j++ {
			ps = append(ps, inventory.Package{Name: fmt.Sprintf("p%d", j), Version: "1", Arch: "amd64"})
		}
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("host-%d", (i*4)%9), ZabbixID: fmt.Sprint(i + 1), PackagesAt: time.Now(), RebootRequired: &no,
			OS: inventory.OS{ID: []string{"debian", "ubuntu"}[i%2], Version: "12"}, IPs: []string{fmt.Sprintf("10.0.%d.%d", i%3, i)}, Packages: ps})
	}
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RefreshRollups(ctx); err != nil {
		t.Fatal(err)
	}
	pg, err := e.st.HostsPageScoped(ctx, store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	upd := map[string]updatecover.Verdict{}
	for i, h := range pg.Hosts {
		upd[h.Name] = updatecover.Verdict{State: []updatecover.State{updatecover.Covered, updatecover.NotCovered, updatecover.Unknown}[i%3]}
	}
	for _, key := range append([]string{store.HostSortWorst, store.HostSortHost, store.HostSortIP, store.HostSortType, store.HostSortOS, store.HostSortPackages, store.HostSortContainers}, store.HostSortKeyed...) {
		for _, desc := range []bool{false, true} {
			for _, per := range []int{4, 50} {
				for page := 1; page <= 3; page++ {
					p := listParams{Sort: key, Desc: desc, Per: per, Page: page}
					fallback := orderHostsInGo(pg.Hosts, p, upd)
					keys := map[string]int64{}
					for _, h := range pg.Hosts {
						keys[h.Name] = hostKeys(h, upd[h.Name])[key]
					}
					names, _, ok, err := e.st.HostsOrderPage(ctx, store.AllScope, store.HostOrder{Sort: key, Desc: desc, Offset: p.Offset(), Limit: per, Keys: keys})
					if err != nil || !ok {
						t.Fatalf("%s: ok=%v err=%v", key, ok, err)
					}
					var got []string
					for _, h := range fallback {
						got = append(got, h.Name)
					}
					if !slices.Equal(got, names) {
						t.Fatalf("sort %s desc %v per %d page %d: Go %v, SQL %v", key, desc, per, page, got, names)
					}
				}
			}
		}
	}
}
