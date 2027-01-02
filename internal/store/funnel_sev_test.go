package store

import (
	"context"
	"reflect"
	"testing"
)

// The severity counts of a funnel of the whole scope come from the rollup; with the host list
// of the scope given (the path of a subnet filter) they come from the count tables of the hosts.
func TestFunnelSeveritiesRollupEqualsCountTables(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("b")} {
		hs, err := s.ListHostNamesScoped(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, h := range hs {
			names = append(names, h.Name)
		}
		for _, loc := range []string{"", LocHost, LocContainer} {
			f := CombinedFilter{Location: loc, Park: true}
			_, exc, fs, err := s.listCombinedPage(ctx, sc, funnelFilter(f), 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			var a, b Funnel
			a.Sev, b.Sev = map[string]FunnelSev{}, map[string]FunnelSev{}
			if err := s.funnelSeverities(ctx, fs, exc, &a); err != nil {
				t.Fatal(err)
			}
			fh := fs
			fh.Hosts = names
			if err := s.funnelSeverities(ctx, fh, exc, &b); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(a.Sev, b.Sev) {
				t.Errorf("%s location %q: rollup %v, count tables %v", sc.json(), loc, a.Sev, b.Sev)
			}
		}
	}
}
