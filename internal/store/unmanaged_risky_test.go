package store

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// Programs from /tmp, /dev/shm, a user folder and deleted programs count as not covered, and the software
// tab marks the ones that are a security signal.
func TestUnmanagedTmpHomeDeletedNotCovered(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h1", ZabbixID: "1",
		Origin: &inventory.Origins{Known: true}, ContainersKnown: true, Lang: &inventory.LangScan{},
		Files: &inventory.Result[string]{Items: []string{"/home/u/.cargo/bin/rg", "/tmp/dropper"}},
		Procs: &inventory.Result[string]{Items: []string{"/tmp/miner (deleted)", "/dev/shm/x", "/home/u/bin/tool"}}}})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[0].NotCovered() != 5 || hs[0].UnmanagedFiles != 2 || hs[0].UnmanagedProcs != 3 {
		t.Errorf("coverage: %+v", hs[0].Coverage)
	}
	sw, err := s.HostSoftwarePageScoped(ctx, AllScope, "h1", HostSoftwareFilter{Origin: OriginUnmanaged}, 0, 25)
	if err != nil || sw.Total != 5 {
		t.Fatalf("%d %v", sw.Total, err)
	}
	for _, r := range sw.Rows {
		if r.Scanned {
			t.Errorf("%s is scanned", r.Name)
		}
		signal := strings.Contains(r.Origin, "security signal") || strings.Contains(r.Origin, "temporary folder")
		if want := strings.HasPrefix(r.Name, "/tmp/") || strings.HasPrefix(r.Name, "/dev/shm/"); want != signal {
			t.Errorf("%s: origin %q", r.Name, r.Origin)
		}
	}
}
