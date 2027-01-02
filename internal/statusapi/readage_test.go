package statusapi

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A host whose inventory data is older than 24h is not covered in the status
// API, whatever the refresh state says.
func TestStatusPerHostStaleData(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host := func(name string, at time.Time) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: name, PackagesAt: at,
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}}
	}
	now := time.Now()
	if err := s.ReplaceSnapshot(t.Context(), []store.HostSnapshot{host("fresh", now.Add(-time.Hour)), host("old", now.Add(-25*time.Hour))}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRefresh(t.Context(), ""); err != nil { // the refresh itself is fine
		t.Fatal(err)
	}
	body := do(Handler(s, Health{Refresh: s.RefreshState, MaxAge: time.Hour}, nil), "GET", "/api/v1/status").Body.Bytes()
	var got struct {
		Hosts []map[string]json.RawMessage `json:"hosts"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Hosts[0]["coverage_state"]) != `"ok"` || string(got.Hosts[1]["coverage_state"]) != `"unknown"` ||
		string(got.Hosts[1]["not_covered"]) != "null" || string(got.Hosts[1]["stale_items"]) != `["patchsight.dpkg"]` {
		t.Errorf("%s", body)
	}
}
