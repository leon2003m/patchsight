package statusapi

import (
	"encoding/json"
	"testing"

	"patchsight/internal/store"
)

// TestParkedFieldIsInformational: the new parked object has the shape of findings, is
// null exactly when findings is null, and findings itself is exactly what the store
// reports (the parked part is not taken out of it).
func TestParkedFieldIsInformational(t *testing.T) {
	h := Handler(fakeSrc{hs: []store.HostStatus{
		{Name: "new", ScanState: store.ScanNever, CoverageState: store.StateUnknown},
		{Name: "web1", ScanState: store.ScanOK, Findings: &store.Severities{Critical: 3, High: 2, Low: 1},
			Parked: &store.Severities{Critical: 2, High: 1}, CoverageState: store.StateOK},
	}}, Health{}, fixed)
	var got struct {
		Hosts []struct {
			Name     string         `json:"name"`
			Findings map[string]int `json:"findings"`
			Parked   map[string]int `json:"parked"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(do(h, "GET", "/api/v1/status").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Hosts) != 2 || got.Hosts[0].Findings != nil || got.Hosts[0].Parked != nil {
		t.Errorf("never scanned: findings and parked must both be null: %+v", got.Hosts[0])
	}
	w := got.Hosts[1]
	if w.Findings["critical"] != 3 || w.Findings["high"] != 2 || w.Findings["low"] != 1 {
		t.Errorf("findings changed: %v", w.Findings)
	}
	if w.Parked["critical"] != 2 || w.Parked["high"] != 1 || w.Parked["medium"] != 0 || len(w.Parked) != 5 {
		t.Errorf("parked: %v", w.Parked)
	}
}
