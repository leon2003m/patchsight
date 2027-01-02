package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestHostStatusStaleItems(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	full := func(name, id string, stale []string, origin *inventory.Origins) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: id, PackagesAt: e.s.now(), Stale: stale, Origin: origin,
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()}}
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		full("a", "1", nil, &inventory.Origins{Known: true}),
		full("b", "2", []string{"patchsight.dpkg", "patchsight.dpkg.origin"}, &inventory.Origins{Known: true}),
		full("c", "3", []string{"patchsight.dpkg"}, &inventory.Origins{}), // no-distro, but stale wins
	}); err != nil {
		t.Fatal(err)
	}
	hs, err := e.s.HostStatus(ctx)
	if err != nil || len(hs) != 3 {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[0].CoverageState != StateOK || hs[0].StaleItems != nil {
		t.Errorf("a: %+v", hs[0])
	}
	if hs[1].CoverageState != StateUnknown || len(hs[1].StaleItems) != 2 || hs[1].StaleItems[1] != "patchsight.dpkg.origin" {
		t.Errorf("b: %+v", hs[1])
	}
	if hs[2].CoverageState != StateUnknown {
		t.Errorf("c: stale must take precedence over no-distro: %q", hs[2].CoverageState)
	}
	list, err := e.s.ListHosts(ctx)
	if err != nil || !list[1].CoverageUnknown() || len(list[1].StaleItems) != 2 || list[0].CoverageUnknown() {
		t.Errorf("list: %+v %v", list, err)
	}
}
