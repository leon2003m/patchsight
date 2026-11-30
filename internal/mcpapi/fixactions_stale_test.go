package mcpapi

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

// The containers of a host whose container list is not reported are from the last known list: their
// findings are real, but no action is offered for them. They are counted in skipped.stale_container_list.
func TestListFixActionsSkipsStaleContainerList(t *testing.T) {
	f := fxFixture(t)
	before := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200})
	if _, ok := rowsBy(before)["fx-dock/web"]; !ok || before.Skipped.StaleContainerList != 0 {
		t.Fatalf("before: container row %v, skipped %+v", ok, before.Skipped)
	}
	var snaps []store.HostSnapshot
	for _, h := range fxHosts() {
		s := h.snap
		if s.Name == "fx-dock" {
			s.ContainersKnown, s.Containers = false, nil // the container list is not reported now
		}
		snaps = append(snaps, s)
	}
	if err := f.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	after := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200, "host": "fx-dock"}) // another filter: not the cached answer of the first call
	by := rowsBy(after)
	if _, ok := by["fx-dock/web"]; ok {
		t.Error("an action is offered for a container of a stale list")
	}
	if _, ok := by["fx-dock/web2"]; ok {
		t.Error("an action is offered for a container of a stale list")
	}
	if after.Skipped.StaleContainerList == 0 {
		t.Errorf("the findings of the stale containers are not counted as skipped: %+v", after.Skipped)
	}
}
