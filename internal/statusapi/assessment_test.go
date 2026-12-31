package statusapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"patchsight/internal/store"
)

type naHost struct {
	Name     string `json:"name"`
	Findings *struct {
		High int `json:"high"`
	} `json:"findings"`
	NotAffected int `json:"not_affected"`
}

func naHosts(t *testing.T, body string) map[string]naHost {
	t.Helper()
	var got struct {
		Hosts []naHost `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	out := map[string]naHost{}
	for _, h := range got.Hosts {
		out[h.Name] = h
	}
	return out
}

// TestNotAffectedCounts: a current not_affected assessment leaves the open
// counters and shows up in not_affected, on the global endpoint and, scoped in
// SQL, on the tenant endpoint.
func TestNotAffectedCounts(t *testing.T) {
	s, h := tenantFixture(t, "a", "b")
	ctx := context.Background()
	for _, host := range []string{"alpha1", "bravo1"} {
		in := store.AssessInput{Host: host, VulnID: "CVE-1", State: store.AssessNotAffected, Justification: "component_not_present", Note: "n"}
		if _, err := s.AssessScoped(ctx, store.AllScope, "admin@x", in); err != nil {
			t.Fatal(err)
		}
	}
	// a state that does not lower anything is not counted
	if _, err := s.AssessScoped(ctx, store.AllScope, "admin@x", store.AssessInput{Host: "alpha2", VulnID: "CVE-1", State: store.AssessInvestigating}); err != nil {
		t.Fatal(err)
	}
	g := naHosts(t, do(h, "GET", "/api/v1/status").Body.String())
	for name, want := range map[string][2]int{"alpha1": {0, 1}, "alpha2": {1, 0}, "bravo1": {0, 1}, "orphan1": {1, 0}, "both1": {1, 0}} {
		if g[name].Findings == nil || g[name].Findings.High != want[0] || g[name].NotAffected != want[1] {
			t.Errorf("global %s: %+v, want high=%d not_affected=%d", name, g[name], want[0], want[1])
		}
	}
	a := do(h, "GET", "/api/v1/status/tenant/a").Body.String()
	for _, bad := range []string{"bravo1", "orphan1", "both1"} {
		if strings.Contains(a, bad) {
			t.Errorf("tenant a response contains %q", bad)
		}
	}
	ta := naHosts(t, a)
	if len(ta) != 2 || ta["alpha1"].NotAffected != 1 || ta["alpha1"].Findings.High != 0 || ta["alpha2"].NotAffected != 0 || ta["alpha2"].Findings.High != 1 {
		t.Errorf("tenant a: %+v", ta)
	}
	tb := naHosts(t, do(h, "GET", "/api/v1/status/tenant/b").Body.String())
	if len(tb) != 1 || tb["bravo1"].NotAffected != 1 || tb["bravo1"].Findings.High != 0 {
		t.Errorf("tenant b: %+v", tb)
	}
}
