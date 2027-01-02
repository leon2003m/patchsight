package mcpapi

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

// The containers of a host whose container list is not reported are from the last known list: their
// findings are real, and the page counts them. The tool lists them with stale_data true.
func TestListFixActionsKeepsStaleContainerList(t *testing.T) {
	f := fxFixture(t)
	before := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200})
	if r, ok := rowsBy(before)["fx-dock/web"]; !ok || r.StaleData {
		t.Fatalf("before: container row %v, stale_data %v", ok, r.StaleData)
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
	for _, n := range []string{"fx-dock/web", "fx-dock/web2"} {
		if r, ok := by[n]; !ok || !r.StaleData {
			t.Errorf("%s: row %v, stale_data %v: want a row with stale_data true", n, ok, r.StaleData)
		}
	}
}
