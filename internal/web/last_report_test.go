package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The host page and the host report show the Zabbix time of the host data, not
// the sync time. (The host list shows the reboot state instead: hostreboot_test.go.)
func TestHostLastReportIsZabbixTime(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	snaps := []store.HostSnapshot{
		{Name: "down-a", ZabbixID: "11", PackagesAt: old},
		{Name: "noclock-b", ZabbixID: "12"},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	page := do(e, "GET", "/hosts/down-a", viewer, nil).Body.String()
	if !strings.Contains(page, "Last report") || !strings.Contains(page, "2020-01-02 03:04 UTC") {
		t.Errorf("host page lacks the Zabbix time:\n%s", page)
	}
	rep := do(e, "GET", "/hosts/down-a/report", viewer, nil).Body.String()
	if !strings.Contains(rep, `"last_report": "2020-01-02T03:04:05Z"`) {
		t.Errorf("report lacks last_report:\n%s", rep)
	}
}
