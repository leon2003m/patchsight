package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/playbook"
	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/web"
)

func mcpTestServer(t *testing.T) (*store.Store, *web.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sem, err := semaphore.New(semaphore.Config{BaseURL: "http://127.0.0.1:1", HostExists: st.HostExists})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(web.Options{Store: st, Runner: rollout.New(rollout.Options{Sem: sem}), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "adm", ViewerGroup: "view", Tenants: []web.TenantAccess{{ID: "a", ViewerGroup: "a-view"}}})
	if err != nil {
		t.Fatal(err)
	}
	return st, srv
}

// Disabled (the default): no server, no listener, no socket file.
func TestStartMCPDisabledHasNoListener(t *testing.T) {
	st, srv := mcpTestServer(t)
	sock := filepath.Join(t.TempDir(), "mcp.sock")
	cfg := &config.Config{MCP: config.MCP{Enabled: false, Listen: "unix:" + sock}}
	s, ln, err := startMCP(context.Background(), cfg, st, st, srv, playbook.New(playbook.Options{}), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || s != nil || ln != nil {
		t.Fatalf("disabled: %v %v %v", s, ln, err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Errorf("socket exists although [mcp] is disabled: %v", err)
	}
}

// Enabled: the listener serves only /mcp and refuses a request without an identity.
func TestStartMCPEnabledRefusesWithoutIdentity(t *testing.T) {
	st, srv := mcpTestServer(t)
	sock := filepath.Join(t.TempDir(), "mcp.sock")
	cfg := &config.Config{MCP: config.MCP{Enabled: true, Listen: "unix:" + sock}}
	s, ln, err := startMCP(context.Background(), cfg, st, st, srv, playbook.New(playbook.Options{}), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || s == nil || ln == nil {
		t.Fatalf("enabled: %v %v %v", s, ln, err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	post := func(path string, hdr map[string]string) int {
		req, _ := http.NewRequest("POST", "http://mcp"+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("/mcp", nil); c != 401 {
		t.Errorf("no identity: %d", c)
	}
	if c := post("/mcp", map[string]string{"X-Forwarded-User": "u"}); c != 403 { // identity, but in no group
		t.Errorf("no group: %d", c)
	}
	if c := post("/mcp", map[string]string{"X-Forwarded-User": "u", "X-Forwarded-Groups": "view"}); c != 200 {
		t.Errorf("viewer: %d", c)
	}
	if c := post("/hosts", map[string]string{"X-Forwarded-User": "u", "X-Forwarded-Groups": "view"}); c != 404 {
		t.Errorf("web route on the MCP listener: %d", c)
	}
	// an unusable listen address fails start
	bad := &config.Config{MCP: config.MCP{Enabled: true, Listen: "0.0.0.0:9"}}
	if _, _, err := startMCP(context.Background(), bad, st, st, srv, playbook.New(playbook.Options{}), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Errorf("non-loopback accepted")
	}
}

// MCP reads go through the read pool, the feedback write through the writer,
// and the pool still sees the written row.
func TestMCPStoreSplitsReadsAndWrite(t *testing.T) {
	st, _ := mcpTestServer(t)
	ctx := context.Background()
	pool, err := store.OpenReadPool(st, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "h1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScan(ctx, "h1", "h", "db", []store.Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "2", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncProposals(ctx, "h1", ""); err != nil {
		t.Fatal(err)
	}
	ps, err := st.ListProposals(ctx, 10)
	if err != nil || len(ps) != 1 {
		t.Fatalf("proposals %v %d", err, len(ps))
	}
	m := mcpStore{Store: pool, w: st}
	if _, err := pool.AddFeedbackScoped(ctx, store.AllScope, "a@x", ps[0].ID, store.VerdictOK, ""); err == nil {
		t.Fatal("the read pool accepted a write")
	}
	if _, err := m.AddFeedbackScoped(ctx, store.AllScope, "a@x", ps[0].ID, store.VerdictOK, ""); err != nil {
		t.Fatal(err)
	}
	if _, total, err := m.ListFeedbackScoped(ctx, store.AllScope, ps[0].ID, 10, 0); err != nil || total != 1 {
		t.Fatalf("read after write: %v total=%d", err, total)
	}
}

// The MCP reads proposals through the query_only pool, but the stored ranks
// that a scan dropped must be refilled through the writer: list_proposals
// answered "internal error" while a rank was dirty.
func TestMCPStoreRefillsDirtyRanksThroughWriter(t *testing.T) {
	st, _ := mcpTestServer(t)
	ctx := context.Background()
	pool, err := store.OpenReadPool(st, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "h1", ZabbixID: "1"}, {Name: "h2", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"h1", "h2"} {
		if err := st.SaveScan(ctx, h, "h", "db", []store.Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "2", Status: "fixed"}}); err != nil {
			t.Fatal(err)
		}
		if err := st.SyncProposals(ctx, h, ""); err != nil {
			t.Fatal(err)
		}
	}
	// h2 is closed afterwards: its findings are gone
	if err := st.SaveScan(ctx, "h2", "h2", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncProposals(ctx, "h2", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := proprank.Page(ctx, pool, nil, nil, store.AllScope, true, 100, 0); err == nil {
		t.Fatal("the read pool alone refilled the ranks (the test no longer shows the bug)")
	}
	m := mcpStore{Store: pool, w: st}
	items, total, err := proprank.Page(ctx, m, nil, nil, store.AllScope, true, 100, 0)
	if err != nil || total != 2 || len(items) != 2 {
		t.Fatalf("through the writer: %v total=%d rows=%d", err, total, len(items))
	}
}
