package statusapi

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

type fleetSrc struct {
	fakeSrc
	af store.ActNowFleet
}

func (f fleetSrc) ActNowFleetScoped(context.Context, store.Scope) (store.ActNowFleet, error) {
	return f.af, nil
}

func fleetOf(t *testing.T, src Source) map[string]any {
	t.Helper()
	var v struct{ Fleet map[string]any }
	if err := json.Unmarshal(do(Handler(src, Health{}, fixed), "GET", "/api/v1/status").Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v.Fleet
}

func TestFleetNumbers(t *testing.T) {
	ts := time.Date(2026, 11, 8, 9, 0, 0, 0, time.UTC)
	three, zero := 3, 0
	scanned := func(name string, upg *int) store.HostStatus {
		return store.HostStatus{Name: name, ScanState: store.ScanOK, LastScanOK: ts, Findings: &store.Severities{}, Upgradable: upg, CoverageState: store.StateOK}
	}
	b := scanned("b", &zero)
	b.ContainersNotScanned = 2
	src := fleetSrc{fakeSrc{hs: []store.HostStatus{scanned("a", &three), b, scanned("c", nil),
		{Name: "new", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}}, store.ActNowFleet{CVEs: 7, Images: 2}}
	f := fleetOf(t, src)
	want := map[string]float64{"act_now_cves": 7, "images_act_now": 2, "images_unscanned": 2, "unscanned_hosts": 1,
		"hosts_updates_pending": 1, "packages_to_update": 3, "updates_unknown_hosts": 2}
	for k, w := range want {
		if f[k] != w {
			t.Errorf("%s = %v, want %v", k, f[k], w)
		}
	}
}

// A host that does not run this server's agent scripts counts once, in the fleet and on the host.
func TestFleetAgentOutdated(t *testing.T) {
	cur := store.HostStatus{Name: "cur", ScanState: store.ScanNever, CoverageState: store.StateUnknown}
	old := store.HostStatus{Name: "old", ScanState: store.ScanNever, CoverageState: store.StateUnknown, AgentOutdated: true}
	src := fleetSrc{fakeSrc{hs: []store.HostStatus{cur, old, old}}, store.ActNowFleet{}}
	if f := fleetOf(t, src); f["agent_outdated_hosts"] != 2.0 {
		t.Errorf("agent_outdated_hosts = %v, want 2", f["agent_outdated_hosts"])
	}
	if h := convert(old); !h.AgentOutdated || convert(cur).AgentOutdated {
		t.Error("per host flag wrong")
	}
}

// With no scan and no usable package data every count that needs them is null, never 0.
func TestFleetUnknownIsNullNotZero(t *testing.T) {
	src := fleetSrc{fakeSrc{hs: []store.HostStatus{{Name: "new", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}}, store.ActNowFleet{}}
	f := fleetOf(t, src)
	for _, k := range []string{"act_now_cves", "images_act_now", "hosts_updates_pending", "packages_to_update"} {
		if v, ok := f[k]; !ok || v != nil {
			t.Errorf("%s = %v, want null", k, v)
		}
	}
	if f["unscanned_hosts"] != 1.0 || f["updates_unknown_hosts"] != 1.0 {
		t.Errorf("coverage counts: %v", f)
	}
	// a source that cannot count act-now CVEs: null as well
	if v := fleetOf(t, fakeSrc{}); v["act_now_cves"] != nil {
		t.Errorf("no fleet source: %v", v)
	}
}

// The fleet triggers must follow the new items and use min() over a window, so one scan cannot
// make them flap.
func TestFleetTemplate(t *testing.T) {
	b, err := os.ReadFile("../../lab/zabbix/patchsight-status-template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	for _, k := range []string{"act_now_cves", "images_act_now", "images_unscanned", "unscanned_hosts", "hosts_updates_pending", "packages_to_update", "updates_unknown_hosts", "agent_outdated_hosts"} {
		i := strings.Index(raw, "key: 'patchsight.fleet["+k+"]'")
		if i < 0 {
			t.Errorf("item %s missing", k)
			continue
		}
		if !strings.Contains(raw[i:i+900], "$.fleet."+k) {
			t.Errorf("item %s reads the wrong path", k)
		}
	}
	if !strings.Contains(raw, "min(/PatchSight status/patchsight.fleet[images_act_now],1h)>0") {
		t.Error("image trigger missing")
	}
	// The other fleet numbers never get a trigger: act-now CVEs duplicate the per-host HIGH trigger
	// and some host always has updates pending, so such a trigger would never clear.
	if !strings.Contains(raw, "min(/PatchSight status/patchsight.fleet[agent_outdated_hosts],1d)>0") {
		t.Error("agent outdated trigger missing")
	}
	if n := strings.Count(raw, "patchsight.fleet[") - strings.Count(raw, "key: 'patchsight.fleet["); n != 2 {
		t.Errorf("want exactly two fleet trigger expressions, found %d", n)
	}
	if strings.Contains(raw, "last(/PatchSight status/patchsight.fleet") {
		t.Error("fleet triggers must use min over a window, not last()")
	}
}
