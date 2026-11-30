package rollout

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"patchsight/internal/store"
)

// The poller's task result drives the proposal: success only awaits a re-scan,
// anything else fails it.
func TestPollerDrivesProposal(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	hosts := []store.HostSnapshot{{Name: "a", ZabbixID: "1"}, {Name: "b", ZabbixID: "2"}}
	if err := st.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a", "b"} {
		if err := st.SaveScan(ctx, h, "h", "db", []store.Finding{
			{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "6", Status: "fixed"}}); err != nil {
			t.Fatal(err)
		}
		if err := st.SyncProposals(ctx, h, ""); err != nil {
			t.Fatal(err)
		}
	}
	ps, _ := st.ListProposals(ctx, 10)
	src := fakeStatus{}
	for i, p := range ps { // newest first: b (task 21), a (task 20)
		id, err := st.CreateProposalApproval(ctx, "admin", p.ID, p.Host, p.Template, "{}")
		if err != nil {
			t.Fatal(err)
		}
		task := 20 + i
		if err := st.FinishApproval(ctx, "admin", id, "started", task, ""); err != nil {
			t.Fatal(err)
		}
		src[task] = struct {
			st  string
			err error
		}{st: map[bool]string{true: "success", false: "error"}[p.Host == "a"]}
	}
	p := &Poller{Sem: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.Once(ctx)
	ps, _ = st.ListProposals(ctx, 10)
	got := map[string]string{}
	for _, q := range ps {
		got[q.Host] = q.State
	}
	if got["a"] != store.StateAwaitingRescan || got["b"] != store.StateFailed {
		t.Fatalf("%v", got)
	}
	for _, q := range ps {
		if q.State == store.StateVerifiedFixed {
			t.Fatal("task success must never verify")
		}
	}
}
