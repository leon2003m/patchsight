package statusapi

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// tenantFixture: tenants a and b with overlapping CVEs, one unassigned and one
// ambiguous host, and skipped hosts in the refresh state.
func tenantFixture(t *testing.T, tenants ...string) (*store.Store, http.Handler) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "alpha1", ZabbixID: "1", TenantID: "a"},
		{Name: "alpha2", ZabbixID: "2", TenantID: "a"},
		{Name: "bravo1", ZabbixID: "3", TenantID: "b"},
		{Name: "orphan1", ZabbixID: "4"},
		{Name: "both1", ZabbixID: "5", Ambiguous: true},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"alpha1", "alpha2", "bravo1", "orphan1", "both1"} {
		if err := s.SaveScan(ctx, h, "h", "db", []store.Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordSkippedHosts(ctx, []string{"777"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRefresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
	return s, HandlerTenants(s, Health{Refresh: s.RefreshState}, fixed, tenants)
}

func TestTenantEndpointNoLeak(t *testing.T) {
	_, h := tenantFixture(t, "a", "b")
	w := do(h, "GET", "/api/v1/status/tenant/a")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	body := w.Body.String()
	for _, bad := range []string{"bravo1", "orphan1", "both1", "unassigned", "ambiguous", "skipped", "777"} {
		if strings.Contains(body, bad) {
			t.Errorf("tenant a response contains %q: %s", bad, body)
		}
	}
	var got struct {
		Health struct {
			HostCount int `json:"host_count"`
		} `json:"health"`
		Hosts []struct {
			Name     string `json:"name"`
			Findings struct {
				High int `json:"high"`
			} `json:"findings"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Health.HostCount != 2 || len(got.Hosts) != 2 || got.Hosts[0].Name != "alpha1" || got.Hosts[1].Name != "alpha2" ||
		got.Hosts[0].Findings.High != 1 {
		t.Errorf("%s", body)
	}
	b := do(h, "GET", "/api/v1/status/tenant/b").Body.String()
	if !strings.Contains(b, "bravo1") || strings.Contains(b, "alpha") || strings.Contains(b, `"host_count":1`) == false {
		t.Errorf("tenant b: %s", b)
	}
	// the global endpoint still shows everything, including the counters
	g := do(h, "GET", "/api/v1/status").Body.String()
	for _, want := range []string{"alpha1", "bravo1", "orphan1", "both1", `"unassigned_hosts":1`, `"ambiguous_hosts":1`, `"skipped_hosts":1`, `"host_count":5`} {
		if !strings.Contains(g, want) {
			t.Errorf("global lacks %q: %s", want, g)
		}
	}
}

func TestTenantEndpointPaths(t *testing.T) {
	_, h := tenantFixture(t, "a", "b")
	for _, p := range []string{
		"/api/v1/status/tenant/", "/api/v1/status/tenant", "/api/v1/status/tenant/c", "/api/v1/status/tenant/A",
		"/api/v1/status/tenant/a/", "/api/v1/status/tenant/a/x", "/api/v1/status/tenant/a%2Fx", "/api/v1/status/tenant/a%2f",
		"/api/v1/status/tenant/..", "/api/v1/status/tenant/a/..", "/api/v1/status/tenant/%2e%2e", "/api/v1/status/tenant/%61",
		"/api/v1/status/tenant/default", "/api/v1/status/tenant/" + strings.Repeat("a", 33), "/api/v1/status/tenant/a%00",
		"/api/v1/status/tenant//a", "/api/v1/status/tenanta", "/api/v1/status/%74enant/a",
	} {
		if w := do(h, "GET", p); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "alpha") {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
	// the query string changes nothing
	if w := do(h, "GET", "/api/v1/status/tenant/a?tenant=b"); w.Code != 200 || strings.Contains(w.Body.String(), "bravo") {
		t.Errorf("query: %d %s", w.Code, w.Body.String())
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := do(h, m, "/api/v1/status/tenant/a"); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
			t.Errorf("%s: %d", m, w.Code)
		}
		if w := do(h, m, "/api/v1/status/tenant/zzz"); w.Code != http.StatusNotFound {
			t.Errorf("%s unknown: %d", m, w.Code)
		}
	}
}

func TestTenantEndpointDefaultAndDisabled(t *testing.T) {
	// no [[tenant]] blocks: the implicit "default" tenant takes every host
	s, h := tenantFixture(t, "default")
	if err := s.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "d1", ZabbixID: "1", TenantID: "default"}}); err != nil {
		t.Fatal(err)
	}
	if w := do(h, "GET", "/api/v1/status/tenant/default"); w.Code != 200 || !strings.Contains(w.Body.String(), "d1") {
		t.Errorf("default: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/status/tenant/a"); w.Code != 404 {
		t.Errorf("a: %d", w.Code)
	}
	// Handler (no tenant list) and a source that cannot scope: 404, never the global list
	if w := do(Handler(s, Health{}, fixed), "GET", "/api/v1/status/tenant/default"); w.Code != 404 {
		t.Errorf("Handler: %d", w.Code)
	}
	if w := do(HandlerTenants(fakeSrc{}, Health{}, fixed, []string{"a"}), "GET", "/api/v1/status/tenant/a"); w.Code != 404 {
		t.Errorf("unscoped source: %d", w.Code)
	}
}

func TestTenantHealthFields(t *testing.T) {
	_, h := tenantFixture(t, "a")
	var got struct {
		Health map[string]json.RawMessage `json:"health"`
	}
	if err := json.Unmarshal(do(h, "GET", "/api/v1/status/tenant/a").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var inv map[string]json.RawMessage
	if err := json.Unmarshal(got.Health["inventory"], &inv); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"last_ok_at", "age_seconds", "last_attempt_at", "failed", "reason", "stale"} {
		if _, ok := inv[k]; !ok {
			t.Errorf("inventory.%s missing", k)
		}
	}
	for _, k := range []string{"skipped_hosts", "skipped_host_ids", "unassigned_hosts", "ambiguous_hosts", "uninventoried_hosts"} {
		if _, ok := inv[k]; ok {
			t.Errorf("inventory.%s must be absent", k)
		}
	}
	for _, k := range []string{"trivy_db", "host_count"} {
		if _, ok := got.Health[k]; !ok {
			t.Errorf("health.%s missing", k)
		}
	}
}

// A refresh that moves a host to another tenant moves it out of the response.
func TestTenantEndpointFollowsReassignment(t *testing.T) {
	s, h := tenantFixture(t, "a", "b")
	if err := s.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "alpha1", ZabbixID: "1", TenantID: "b"}}); err != nil {
		t.Fatal(err)
	}
	if w := do(h, "GET", "/api/v1/status/tenant/a"); strings.Contains(w.Body.String(), "alpha1") {
		t.Errorf("a: %s", w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/status/tenant/b"); !strings.Contains(w.Body.String(), "alpha1") {
		t.Errorf("b: %s", w.Body.String())
	}
}
