package statusapi

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Containers feed the status API in two ways: unscanned containers raise
// not_covered, findings of scanned images add to the host's severities. A host
// that did not deliver the docker item is coverage unknown (null), never ok.
func TestContainersInStatus(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("c", 64)
	base := func(name string) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: name, PackagesAt: time.Now(), ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()},
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	web1, nodocker := base("web1"), base("nodocker")
	nodocker.ContainersKnown = false
	web1.Containers = []inventory.Container{
		{Name: "app", ImageRef: "registry:5000/app:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/app@" + d},
		{Name: "app2", ImageRef: "registry:5000/app:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/app@" + d},
		{Name: "pending", ImageRef: "registry:5000/p:1", ImageDigest: "sha256:" + strings.Repeat("d", 64), State: "running",
			ScanRef: "registry:5000/p@sha256:" + strings.Repeat("d", 64)},
		{Name: "local", ImageRef: "x:dev", State: "running", SkipReason: "no digest"},
	}
	if err := s.ReplaceSnapshot(ctx, []store.HostSnapshot{web1, nodocker}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "web1", "h", "db", []store.Finding{{Pkg: "bash", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, d, "registry:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2", Severity: "CRITICAL", Status: "affected"},
		{Pkg: "zlib", Installed: "1", VulnID: "CVE-3", Severity: "LOW", Status: "affected"},
	}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Hosts []map[string]json.RawMessage `json:"hosts"`
	}
	body := do(Handler(s, Health{}, fixed), "GET", "/api/v1/status").Body.Bytes()
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	var w1, nd map[string]json.RawMessage
	for _, h := range got.Hosts {
		switch string(h["name"]) {
		case `"web1"`:
			w1 = h
		case `"nodocker"`:
			nd = h
		}
	}
	// 1 host CVE + 2 containers x (1 critical + 1 low); pending and local are not covered.
	if string(w1["findings"]) != `{"critical":2,"high":1,"medium":0,"low":2,"unknown":0,"act_now":0}` {
		t.Errorf("findings: %s", w1["findings"])
	}
	if string(w1["coverage_state"]) != `"ok"` || string(w1["not_covered"]) != "2" {
		t.Errorf("web1 coverage: %s %s", w1["coverage_state"], w1["not_covered"])
	}
	if string(nd["coverage_state"]) != `"unknown"` || string(nd["not_covered"]) != "null" {
		t.Errorf("nodocker coverage: %s %s", nd["coverage_state"], nd["not_covered"])
	}
	for _, bad := range []string{"CVE-", "musl", "registry:5000", "sha256"} {
		if strings.Contains(string(body), bad) {
			t.Errorf("leaked %q", bad)
		}
	}
}
