package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"patchsight/internal/mcpapi"
	"patchsight/internal/store"
)

func TestMCPIdentify(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	req := func(h http.Header) (mcpapi.Caller, int) {
		r := httptest.NewRequest("POST", "/mcp", nil)
		for k, v := range h {
			r.Header[k] = v
		}
		return e.srv.MCPIdentify(r)
	}
	if _, st := req(nil); st != 401 {
		t.Errorf("no headers: %d", st)
	}
	if _, st := req(hdr("", "patchsight-admin")); st != 401 {
		t.Errorf("groups without user: %d", st)
	}
	bad := hdr("u@x", "patchsight-admin")
	bad.Set("X-Forwarded-Groups", "patchsight-admin\n")
	if _, st := req(bad); st != 401 {
		t.Errorf("control character in groups: %d", st)
	}
	if _, st := req(uNobody); st != 403 {
		t.Errorf("no group: %d", st)
	}
	if c, st := req(uGViewer); st != 0 || !c.Scope.All || c.Name != "g-viewer@x" {
		t.Errorf("global viewer: %+v %d", c, st)
	}
	if c, st := req(uGAdmin); st != 0 || !c.Scope.All {
		t.Errorf("global admin: %+v %d", c, st)
	}
	for _, u := range []http.Header{uAViewer, uAAdmin} {
		if c, st := req(u); st != 0 || c.Scope.All || len(c.Scope.Tenants) != 1 || c.Scope.Tenants[0] != "a" {
			t.Errorf("tenant a user: %+v %d", c, st)
		}
	}
	// the same mapping as the UI: Scope.Store() of the UI scope
	if got, want := (Scope{Tenants: map[string]Role{"a": RoleViewer, "b": RoleAdmin}}).Store(), store.TenantScope("a", "b"); got.All || len(got.Tenants) != 2 || want.Tenants[0] != got.Tenants[0] {
		t.Errorf("scope mapping: %+v", got)
	}
}

// mcpCall runs a tool through the real handler chain (identity from headers, like behind oauth2-proxy).
func (e *leakEnv) mcpCall(t *testing.T, h http.Header, tool string, args any) (status int, body string) {
	t.Helper()
	handler, err := mcpapi.Handler(mcpapi.Options{Store: e.st, Identify: e.srv.MCPIdentify, Log: e.srv.log, Rank: e.srv.rank, RankBackground: e.srv.rankBG})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range h {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	out, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(out)
}

// The MCP tools are held to the same leak standard as the pages: for every
// user and every tool, requested with the names and ids of the other side,
// nothing of the other tenants, the unassigned or the ambiguous hosts shows up.
func TestMCPToolsLeakNothing(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	ctx := context.Background()
	for _, h := range []string{"bravo-web", "orphan-x", "ambig-x"} {
		if _, err := e.st.AddFeedbackScoped(ctx, store.AllScope, "other@x", e.proposal[h], "not_applicable", "feedback-of-"+h); err != nil {
			t.Fatal(err)
		}
	}
	foreign := []string{"bravo", "orphan", "ambig", "feedback-of-", "10.2.0.", "10.9.0.", "CVE-2026-2000", "CVE-2026-2001", "otherpkg", "other side"}
	type call struct {
		tool string
		args any
	}
	var calls []call
	for _, p := range e.proposal {
		id := int(p)
		calls = append(calls, call{"get_proposal", map[string]any{"id": id}}, call{"list_feedback", map[string]any{"proposal_id": id}},
			call{"submit_feedback", map[string]any{"proposal_id": id, "verdict": "ok"}})
	}
	calls = append(calls, call{"get_proposal", map[string]any{"id": 9999}}, call{"list_proposals", map[string]any{}}, call{"list_proposals", map[string]any{"state": "all"}},
		call{"list_hosts", map[string]any{}}, call{"list_vulns", map[string]any{}}, call{"list_feedback", map[string]any{}})
	for _, h := range leakHosts {
		calls = append(calls, call{"list_vulns", map[string]any{"host": h.name}}, call{"list_vulns", map[string]any{"host": h.name, "severity": "CRITICAL"}})
	}
	// tenant users: the foreign names and ids must never appear, in any answer
	for name, u := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, c := range calls {
			st, body := e.mcpCall(t, u, c.tool, c.args)
			if st != 200 {
				t.Errorf("%s %s: status %d", name, c.tool, st)
			}
			for _, s := range foreign {
				if strings.Contains(body, s) {
					t.Errorf("%s %s %v leaks %q: %s", name, c.tool, c.args, s, body)
				}
			}
			// their own host names are fine, but never a foreign proposal id answered as found
			if c.tool == "get_proposal" {
				if id, _ := c.args.(map[string]any)["id"].(int); id != int(e.proposal["alpha-web"]) && id != int(e.proposal["alpha-db"]) && !strings.Contains(body, "proposal not found") {
					t.Errorf("%s get_proposal %d is not 'proposal not found': %s", name, id, body)
				}
			}
		}
	}
	// no group: refused before any tool runs
	if st, _ := e.mcpCall(t, uNobody, "list_hosts", map[string]any{}); st != 403 {
		t.Errorf("nobody: %d", st)
	}
	if st, _ := e.mcpCall(t, nil, "list_hosts", map[string]any{}); st != 401 {
		t.Errorf("no identity: %d", st)
	}
	// a global account sees the other side (so the check above is not vacuous)
	_, body := e.mcpCall(t, uGViewer, "list_hosts", map[string]any{})
	for _, s := range []string{"alpha-web", "bravo-web", "orphan-x"} {
		if !strings.Contains(body, s) {
			t.Errorf("global list_hosts lacks %s: %s", s, body)
		}
	}
	_, body = e.mcpCall(t, uGViewer, "list_feedback", map[string]any{})
	if !strings.Contains(body, "feedback-of-bravo-web") {
		t.Errorf("global list_feedback: %s", body)
	}
	// feedback by a tenant viewer lands on their own proposal only
	st, body := e.mcpCall(t, uAViewer, "submit_feedback", map[string]any{"proposal_id": int(e.proposal["alpha-web"]), "verdict": "wrong_rank", "reason": "rank me"})
	if st != 200 || strings.Contains(body, `"isError":true`) {
		t.Errorf("own feedback: %d %s", st, body)
	}
	if _, body := e.mcpCall(t, uAViewer, "submit_feedback", map[string]any{"proposal_id": int(e.proposal["bravo-web"]), "verdict": "ok"}); !strings.Contains(body, "proposal not found") {
		t.Errorf("foreign feedback: %s", body)
	}
}

// Feedback shows on the proposal page, labelled with actor and time, escaped,
// and only for users who may see the proposal.
func TestProposalPageShowsFeedbackEscaped(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	ctx := context.Background()
	id := e.proposal["alpha-web"]
	if _, err := e.st.AddFeedbackScoped(ctx, store.AllScope, "agent<b>@x", id, "wrong_rank", `<script>alert(1)</script> & "quotes"`); err != nil {
		t.Fatal(err)
	}
	path := "/proposals/" + strconv.FormatInt(id, 10)
	w := do(e.env, "GET", path, uAViewer, nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "Feedback (1)") || !strings.Contains(body, "wrong_rank") {
		t.Fatalf("page: %d %s", w.Code, body)
	}
	for _, raw := range []string{"<script>alert(1)</script>", "agent<b>@x"} {
		if strings.Contains(body, raw) {
			t.Errorf("unescaped %q on the page", raw)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(body, "agent&lt;b&gt;@x") {
		t.Errorf("escaped text missing: %s", body)
	}
	// another proposal's page and another tenant never show it
	other := do(e.env, "GET", "/proposals/"+strconv.FormatInt(e.proposal["alpha-db"], 10), uAViewer, nil).Body.String()
	if strings.Contains(other, "wrong_rank") || strings.Contains(other, "Feedback (") {
		t.Errorf("feedback on another proposal's page")
	}
	bw := do(e.env, "GET", path, hdr("b-viewer@x", "pw-b-viewer"), nil)
	if bw.Code != 404 || strings.Contains(bw.Body.String(), "wrong_rank") {
		t.Errorf("tenant b: %d", bw.Code)
	}
	// no feedback, no section
	if clean := do(e.env, "GET", "/proposals/"+strconv.FormatInt(e.proposal["bravo-db"], 10), uGViewer, nil).Body.String(); strings.Contains(clean, "Feedback (") {
		t.Errorf("feedback section without feedback")
	}
}
