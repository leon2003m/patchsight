package web

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func newThirdEnv(t *testing.T, on bool) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetThirdPartyRepos(on)
	o := &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "zabbix-agent2", Version: "1:8.0.0-1", Origin: `Zab<b>bix`}}}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "alpha-web", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"}, Origin: o}}); err != nil {
		t.Fatal(err)
	}
	fs := []store.Finding{
		{Pkg: "zabbix-agent2", Installed: "1:8.0.0-1", VulnID: "CVE-2023-32728", Severity: "CRITICAL", Status: "affected", Title: "t", SourceName: "zabbix", SourceVersion: "1:8.0.0-1",
			AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec},
		{Pkg: "libplain", Installed: "1", VulnID: "CVE-2026-1", Severity: "HIGH", Status: "affected", Title: "t", FixedVersion: "2",
			AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec},
	}
	if err := st.SaveScan(ctx, "alpha-web", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Store: st, Runner: rollout.New(rollout.Options{Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 1}), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer"})
	if err != nil {
		t.Fatal(err)
	}
	srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	return &env{srv: srv, h: srv.Handler(), st: st}
}

func TestThirdPartyLabelFilterAndHostLink(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		e := newThirdEnv(t, on)
		get := func(p string) string { return do(e, "GET", p, hdr("g@x", "patchsight-viewer"), nil).Body.String() }
		body := get("/vulns?view=findings")
		for _, want := range []string{"CVE-2023-32728", "third-party package (origin Zab&lt;b&gt;bix)", `name="thirdparty"`} {
			if !strings.Contains(body, want) {
				t.Errorf("on=%v: /vulns lacks %q", on, want)
			}
		}
		if strings.Contains(body, "Zab<b>bix") {
			t.Errorf("on=%v: origin rendered unescaped", on)
		}
		only := get("/vulns?view=findings&thirdparty=only")
		if !strings.Contains(only, "CVE-2023-32728") || strings.Contains(only, "CVE-2026-1") {
			t.Errorf("on=%v: thirdparty=only wrong", on)
		}
		none := get("/vulns?view=findings&thirdparty=none")
		if strings.Contains(none, "CVE-2023-32728") || !strings.Contains(none, "CVE-2026-1") {
			t.Errorf("on=%v: thirdparty=none wrong", on)
		}
		hosts := get("/hosts")
		if got := strings.Contains(hosts, "critical, third-party"); got != on {
			t.Errorf("on=%v: host list link present=%v", on, got)
		}
		if on != strings.Contains(only, "Plan tier") {
			t.Errorf("on=%v: lowered note mismatch", on)
		}
	}
}
