package statusapi

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// A parked host is in no status answer, fleet or tenant; unpark brings it back
// (its rows are still there before the next inventory update).
func TestStatusLeavesParkedHostOut(t *testing.T) {
	ctx := context.Background()
	s, h := tenantFixture(t, "a", "b")
	paths := []string{"/api/v1/status", "/api/v1/status/tenant/a"}
	check := func(present bool) {
		t.Helper()
		for _, p := range paths {
			w := do(h, "GET", p)
			if w.Code != 200 {
				t.Fatalf("%s: %d %s", p, w.Code, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, `"alpha1"`) {
				t.Errorf("%s: the other host is missing: %s", p, body)
			}
			if got := strings.Contains(body, `"alpha2"`); got != present {
				t.Errorf("%s: alpha2 present = %v, want %v: %s", p, got, present, body)
			}
		}
	}
	check(true)
	if err := s.ParkHost(ctx, store.AllScope, "admin", "alpha2", "off on purpose"); err != nil {
		t.Fatal(err)
	}
	check(false)
	if body := do(h, "GET", "/api/v1/status/tenant/a").Body.String(); !strings.Contains(body, `"host_count":1`) {
		t.Errorf("parked host counted: %s", body)
	}
	if err := s.UnparkHost(ctx, store.AllScope, "admin", "alpha2"); err != nil {
		t.Fatal(err)
	}
	check(true)
}
