package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// The host list has one Data column (fresh, incomplete or unknown) instead of the columns
// Upgradable and Not covered; the reason is the tooltip and a line on the phone card.
func TestHostListDataColumn(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	no := false
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "host-a", ZabbixID: "1", PackagesAt: time.Now(), RebootRequired: &no, OS: inventory.OS{ID: "debian", Version: "12"}, Stale: []string{"item.one", "item.two"}},
		{Name: "host-b", ZabbixID: "2", PackagesAt: time.Now(), RebootRequired: &no, OS: inventory.OS{ID: "debian", Version: "12"}},
	}); err != nil {
		t.Fatal(err)
	}
	b := getBody(t, e, viewer, "/hosts")
	if strings.Contains(b, ">Upgradable<") || strings.Contains(b, ">Not covered<") {
		t.Error("the old columns are still there")
	}
	if !strings.Contains(b, "Data</a></th>") {
		t.Fatal("no Data column")
	}
	if !strings.Contains(b, `<span class="warn">incomplete</span></a><small class="reason">older than 24 hours, missing or unsupported: item.one, item.two</small>`) {
		t.Error("the incomplete host does not show its reason")
	}
	if !strings.Contains(b, `href="/hosts/host-a/software#not-covered"`) {
		t.Error("the Data cell does not link to the Software tab")
	}
}
