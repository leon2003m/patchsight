package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestHostsOrderPageEqualsTheGoSort: the host names of a page, ordered in SQL, equal the order of the same keys over
// the HostSummary rows (the numbers the page shows), for every key and direction, several pages, every scope and
// a name filter.
func TestHostsOrderPageEqualsTheGoSort(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	if err := s.RefreshRollups(ctx); err != nil {
		t.Fatal(err)
	}
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("zzz")} {
		pg, err := s.HostsPageScoped(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		hs := pg.Hosts
		keyed := map[string]map[string]int64{"cves": {}, "data": {}, "update": {}, "reboot": {}}
		for i, h := range hs {
			keyed["cves"][h.Name] = int64(h.CVESortKey())
			keyed["data"][h.Name] = int64(h.DataRank())
			keyed["update"][h.Name] = int64(i % 3)
			keyed["reboot"][h.Name] = int64((i + 1) % 3)
		}
		minIP := func(h HostSummary) string {
			m := ""
			for _, ip := range h.IPs {
				if m == "" || ip < m {
					m = ip
				}
			}
			return m
		}
		// the key of a host under a sort key; asc is the order of the key, desc the reverse of it
		cmpKey := func(key string, a, b HostSummary) int {
			switch key {
			case HostSortHost:
				return strings.Compare(a.Name, b.Name)
			case HostSortIP:
				x, y := minIP(a), minIP(b)
				if (x == "") != (y == "") { // a host without an IP comes after the others in both directions: handled by the caller
					return 0
				}
				return strings.Compare(x, y)
			case HostSortType:
				return cmp.Or(strings.Compare(a.VirtContainer, b.VirtContainer), strings.Compare(a.VirtMachine, b.VirtMachine))
			case HostSortOS:
				return strings.Compare(strings.ToLower(a.OS.Pretty), strings.ToLower(b.OS.Pretty))
			case HostSortPackages:
				return cmp.Compare(a.Packages, b.Packages)
			case HostSortContainers:
				return cmp.Compare(a.Containers, b.Containers)
			case HostSortWorst: // worst first is the ascending order
				return cmp.Or(cmp.Compare(b.VulnCritical-b.VulnParkedCritical, a.VulnCritical-a.VulnParkedCritical), cmp.Compare(b.OpenHigh(), a.OpenHigh()), cmp.Compare(b.Upgradable, a.Upgradable))
			}
			return cmp.Compare(keyed[key][a.Name], keyed[key][b.Name])
		}
		for _, key := range append([]string{HostSortWorst, HostSortHost, HostSortIP, HostSortType, HostSortOS, HostSortPackages, HostSortContainers}, HostSortKeyed...) {
			for _, desc := range []bool{false, true} {
				for _, only := range [][]string{nil, {"h00", "h03", "h04", "h07", "nope"}} {
					want := slices.Clone(hs)
					if only != nil {
						want = slices.DeleteFunc(want, func(h HostSummary) bool { return !slices.Contains(only, h.Name) })
					}
					slices.SortStableFunc(want, func(a, b HostSummary) int {
						if key == HostSortIP {
							if x, y := minIP(a) == "", minIP(b) == ""; x != y { // no IP: last
								if x {
									return 1
								}
								return -1
							}
						}
						c := cmpKey(key, a, b)
						if desc {
							c = -c
						}
						return cmp.Or(c, strings.Compare(a.Name, b.Name))
					})
					for _, lim := range []int{3, 100} {
						for off := 0; off < 12; off += lim {
							o := HostOrder{Sort: key, Desc: desc, Offset: off, Limit: lim, Only: only, Keys: keyed[key]}
							got, total, ok, err := s.HostsOrderPage(ctx, sc, o)
							if err != nil || !ok {
								t.Fatalf("%v %s: ok=%v err=%v", sc.json(), key, ok, err)
							}
							var exp []string
							for i := off; i < min(off+lim, len(want)); i++ {
								exp = append(exp, want[i].Name)
							}
							if total != len(want) || fmt.Sprint(got) != fmt.Sprint(exp) {
								t.Fatalf("%v sort %s desc %v only %v page %d/%d:\n got %v (total %d)\nwant %v (total %d)", sc.json(), key, desc, only, off, lim, got, total, exp, len(want))
							}
						}
					}
				}
			}
		}
	}
}

// TestHostsOrderPageNeedsValidRollups: a host without a stored rollup makes the SQL order unusable (ok=false).
func TestHostsOrderPageNeedsValidRollups(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	if err := s.RefreshRollups(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.HostsOrderPage(ctx, AllScope, HostOrder{Limit: 5}); err != nil || !ok {
		t.Fatalf("fresh rollups: ok=%v err=%v", ok, err)
	}
	if _, err := s.db.Exec(`DELETE FROM host_rollup WHERE host='h01'`); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.HostsOrderPage(ctx, AllScope, HostOrder{Limit: 5}); err != nil || ok {
		t.Fatalf("missing rollup: ok=%v err=%v", ok, err)
	}
}
