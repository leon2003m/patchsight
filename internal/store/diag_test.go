package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestFindingCountsAndHostContainers(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{ctr("web", digA, "r/web", "")}}, {Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a", fnd("CVE-1", "HIGH", "2"), fnd("CVE-2", "HIGH", ""), fnd("CVE-3", "LOW", ""))
	got, err := e.s.FindingCounts(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0] != (FindingCount{"a", "deb", "HIGH", 2}) || got[1] != (FindingCount{"a", "deb", "LOW", 1}) {
		t.Errorf("%+v", got)
	}
	cs, err := e.s.HostContainers(ctx, "a")
	if err != nil || len(cs) != 1 || cs[0].Name != "web" || cs[0].Scan != ImagePending {
		t.Fatalf("%+v %v", cs, err)
	}
	if cs, err := e.s.HostContainers(ctx, "b"); err != nil || len(cs) != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
}
