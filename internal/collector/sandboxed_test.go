package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func TestOnceSandboxed(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	good := "#pw-v1 sandboxed\n@truncated\t0\nsnap\tfirefox\t128.0\tlatest/stable\t/snap/firefox/current\n"
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1"}},
		values: map[string]string{"1-" + KeySandboxed: good},
		now:    func() time.Time { return now },
	}
	c := &Collector{Src: src, Store: st, Sandboxed: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return now }}
	ctx := context.Background()
	state := func() (string, int) {
		if err := c.Once(ctx); err != nil {
			t.Fatal(err)
		}
		hs, err := st.ListHosts(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatalf("%v %v", hs, err)
		}
		return hs[0].SandboxedState, hs[0].Sandboxed
	}
	if s, n := state(); s != store.StateOK || n != 1 {
		t.Fatalf("fresh item: state=%s apps=%d", s, n)
	}
	// An empty list is none found.
	src.values["1-"+KeySandboxed] = "#pw-v1 sandboxed\n@truncated\t0\n"
	if s, n := state(); s != store.StateOK || n != 0 {
		t.Fatalf("empty item: state=%s apps=%d", s, n)
	}
	// A list that can be incomplete marks the item, so the host is not fully covered.
	src.values["1-"+KeySandboxed] = "#pw-v1 sandboxed\n@truncated\t1\n"
	state()
	hs, _ := st.ListHosts(ctx)
	if len(hs[0].TruncatedItems) != 1 || hs[0].TruncatedItems[0] != KeySandboxed || !hs[0].CoverageUnknown() {
		t.Fatalf("truncated list: %+v", hs[0].Coverage)
	}
	// Directories the agent could not read: not covered, but the host is not unknown.
	src.values["1-"+KeySandboxed] = "#pw-v1 sandboxed\n@truncated\t0\n@unreadable\t2\n"
	if s, n := state(); s != store.StateOK || n != 1 {
		t.Fatalf("unreadable: state=%s rows=%d", s, n)
	}
	hs, _ = st.ListHosts(ctx)
	if len(hs[0].TruncatedItems) != 0 || hs[0].NotCovered() != 1 {
		t.Fatalf("unreadable must not be truncated: %+v", hs[0].Coverage)
	}
	// Unsupported, damaged and missing items are unknown, never none found.
	src.values["1-"+KeySandboxed] = good
	src.unsupported = map[string]bool{"1-" + KeySandboxed: true}
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("unsupported item: state=%s", s)
	}
	src.unsupported = nil
	src.values["1-"+KeySandboxed] = "snap list failed"
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("failure text: state=%s", s)
	}
	delete(src.values, "1-"+KeySandboxed)
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("missing item: state=%s", s)
	}
	// Feature off: the item is ignored and the source is not part of coverage.
	src.values["1-"+KeySandboxed] = good
	c.Sandboxed = false
	if s, n := state(); s != store.StateOff || n != 0 {
		t.Fatalf("feature off: state=%s apps=%d", s, n)
	}
}
