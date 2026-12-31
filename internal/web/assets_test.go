package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestAssetsPageScopeAndState(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, tc := range map[string]struct {
		h         http.Header
		want, not []string
	}{
		"tenant a viewer": {uAViewer, []string{"alpha-fw"}, []string{"bravo-fw", "bravovendor", "ops-b"}},
		"tenant a admin":  {uAAdmin, []string{"alpha-fw"}, []string{"bravo-fw", "bravovendor", "ops-b"}},
		"global viewer":   {uGViewer, []string{"alpha-fw", "bravo-fw"}, nil},
		"global admin":    {uGAdmin, []string{"alpha-fw", "bravo-fw"}, nil},
	} {
		w := do(e.env, "GET", "/assets", tc.h, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", name, w.Code)
		}
		b := w.Body.String()
		for _, s := range tc.want {
			if !strings.Contains(b, s) {
				t.Errorf("%s: %q missing", name, s)
			}
		}
		for _, s := range tc.not {
			if strings.Contains(b, s) {
				t.Errorf("%s: leaks %q", name, s)
			}
		}
		// No feed was ever fetched in this environment: every asset is "not checked yet", never clean.
		if n := strings.Count(b, "not checked yet"); n != len(tc.want) {
			t.Errorf("%s: %d 'not checked yet', want %d", name, n, len(tc.want))
		}
		if strings.Contains(strings.ToLower(b), "clean") {
			t.Errorf("%s: page mentions clean", name)
		}
	}
	// A user in no tenant is refused, never shown an empty list.
	if w := do(e.env, "GET", "/assets", uNobody, nil); w.Code != http.StatusForbidden {
		t.Errorf("nobody: %d, want 403", w.Code)
	}
}

func TestAssetsOffHasNoRouteAndNoNav(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if w := do(e, "GET", "/assets", admin, nil); w.Code != http.StatusNotFound {
		t.Errorf("assets off: %d, want 404", w.Code)
	}
	if b := do(e, "GET", "/hosts", admin, nil).Body.String(); strings.Contains(b, `href="/assets"`) {
		t.Error("nav link shown with the feature off")
	}
}

func TestAssetsNavLinkWhenOn(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if b := do(e.env, "GET", "/hosts", uGViewer, nil).Body.String(); !strings.Contains(b, `href="/assets"`) {
		t.Error("nav link missing with the feature on")
	}
}
