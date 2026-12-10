package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The host list, the host page and the host report show the Zabbix time of the
// host data, not the sync time; no clock reads "unknown".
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
	syncDay := time.Now().UTC().Format("2006-01-02")
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(list, "Last report") || !strings.Contains(list, "2020-01-02 03:04 UTC") {
		t.Errorf("host list lacks the Zabbix time:\n%s", list)
	}
	if strings.Contains(list, syncDay+" ") && strings.Contains(list, "UTC</td>") {
		t.Errorf("host list shows the sync time:\n%s", list)
	}
	if !strings.Contains(list, "unknown</span></td>") {
		t.Errorf("no unknown for the host without a clock:\n%s", list)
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
