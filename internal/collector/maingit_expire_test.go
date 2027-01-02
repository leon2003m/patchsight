package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A round of the collector expires the checkout lists that are too old: their modules explain no path any more.
func TestIngestGitExpiresOldLists(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "srv", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{{Path: "/opt/tool", Remote: "https://github.com/acme/tool",
		Head: "0123456789abcdef", Describe: "v1.0.0"}}, time.Now().Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c := &Collector{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.ingestGit(ctx, nil, nil)
	ms, err := st.SoftwareModulesScoped(ctx, store.AllScope, "srv")
	if err != nil || len(ms) != 1 || ms[0].Coverage != store.ModNotCovered {
		t.Fatalf("%+v %v", ms, err)
	}
	if want := "the git checkout list of this host is old"; !strings.Contains(ms[0].Reason, want) {
		t.Errorf("reason %q lacks %q", ms[0].Reason, want)
	}
}
