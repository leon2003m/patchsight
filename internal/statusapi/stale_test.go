package statusapi

import (
	"encoding/json"
	"testing"

	"patchsight/internal/store"
)

func TestStaleItemsAlwaysArray(t *testing.T) {
	h := Handler(fakeSrc{hs: []store.HostStatus{
		{Name: "ok", ScanState: store.ScanOK, CoverageState: store.StateOK},
		{Name: "old", ScanState: store.ScanOK, CoverageState: store.StateUnknown, StaleItems: []string{"patchsight.dpkg"}},
	}}, Health{}, fixed)
	body := do(h, "GET", "/api/v1/status").Body.Bytes()
	var got struct {
		Hosts []map[string]json.RawMessage `json:"hosts"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Hosts[0]["stale_items"]) != "[]" || string(got.Hosts[1]["stale_items"]) != `["patchsight.dpkg"]` {
		t.Errorf("%s", body)
	}
	if string(got.Hosts[1]["not_covered"]) != "null" || string(got.Hosts[1]["coverage_state"]) != `"unknown"` {
		t.Errorf("%s", body)
	}
}
