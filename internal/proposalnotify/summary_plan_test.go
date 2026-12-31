package proposalnotify

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The chat text carries the plan-derived fix summary (kernel, obsolete, container kernel), not "upgrade N packages" for everything.
func TestOpenTextFixSummaryFollowsPlan(t *testing.T) {
	for _, c := range []struct{ virt, want string }{
		{"", "Fix: upgrade 1 package: bash; kernel: upgrade metapackage + reboot (1); remove 1 obsolete package: libssl1.1\n"},
		{"docker", "Fix: upgrade 1 package: bash; remove 1 obsolete package: libssl1.1; 1 kernel package without effect (container)\n"},
		{"lxc", "Fix: upgrade 1 package: bash; remove 1 obsolete package: libssl1.1\n"}, // a system container: no kernel target at all
	} {
		e := newEnv(t)
		if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", VirtContainer: c.virt}}); err != nil {
			t.Fatal(err)
		}
		l := e.loop(nil)
		l.Tick(context.Background())
		fs := []store.Finding{
			{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "6", Status: "fixed", Title: "bash"},
			{Pkg: "linux-image-6.1.0-18-amd64", Installed: "6.1.76-1", VulnID: "CVE-2026-2", Severity: "HIGH", FixedVersion: "6.1.90-1", Status: "fixed", Title: "kernel"},
			{Pkg: "libssl1.1", Installed: "1.1.1n-0+deb11u5", VulnID: "CVE-2026-3", Severity: "HIGH", FixedVersion: "3.0.11-1~deb12u2", Status: "fixed", Title: "ssl"},
		}
		if err := e.st.SaveScan(context.Background(), "web1", "h", "db", fs); err != nil {
			t.Fatal(err)
		}
		if err := e.st.SyncProposals(context.Background(), "web1", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		l.Tick(context.Background())
		if len(e.snd.msgs) != 1 || !strings.HasPrefix(e.snd.msgs[0].Text, c.want) {
			t.Errorf("virt %q: want prefix %q, got %+v", c.virt, c.want, e.snd.msgs)
		}
	}
}
