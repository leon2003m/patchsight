package web

import (
	"net/http"
	"testing"
)

// The authorization invariant from SECURITY.md:
// every route declares a role, and every state-changing route is admin-only.
func TestRouteTable(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	routes := e.srv.Routes()
	if len(routes) == 0 {
		t.Fatal("no routes")
	}
	seen := map[string]bool{}
	for _, rt := range routes {
		id := rt.Method + " " + rt.Path
		if seen[id] {
			t.Errorf("duplicate route %s", id)
		}
		seen[id] = true
		if rt.Role != RoleViewer && rt.Role != RoleAdmin {
			t.Errorf("%s: missing role", id)
		}
		if rt.Method != http.MethodGet && rt.Role != RoleAdmin && id != "POST /whats-new/seen" { // viewers may dismiss the update bar (a cookie only)
			t.Errorf("%s: non-GET route must require admin", id)
		}
		if rt.Method != http.MethodGet && rt.Method != http.MethodPost {
			t.Errorf("%s: unexpected method", id)
		}
		if rt.Handler == nil {
			t.Errorf("%s: no handler", id)
		}
	}
}
