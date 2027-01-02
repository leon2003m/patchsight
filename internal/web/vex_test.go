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

const vexDigest = "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"

func newVEXEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetVEX(true, 0)
	// nothing is lowered unless both exploitability feeds have data
	if err := st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-1999-0001", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, []store.EPSSRow{{CVE: "CVE-1999-0001", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
		t.Fatal(err)
	}
	ctr := inventory.Container{Name: "nc", ImageRef: "nextcloud:29", ImageDigest: vexDigest, State: "running", ScanRef: "reg/nextcloud@" + vexDigest}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "alpha-web", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{ctr}},
	}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Pkg: "libx", Installed: "1", VulnID: "CVE-2026-7000", Severity: "CRITICAL", Status: "affected", Title: "t",
		AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec,
		VexStatus: store.VexNotAffected, VexStatement: `<script>alert("x")</script> & more`, VexSource: "OpenVEX <b>", VexURL: "https://vex.example/doc"}
	if err := st.SaveImageScan(ctx, vexDigest, "reg/nextcloud@"+vexDigest, "db", 0, []store.Finding{f}); err != nil {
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

func TestMaintainerVEXLabelEscapedAndFindingStaysListed(t *testing.T) {
	t.Parallel()
	e := newVEXEnv(t)
	for _, path := range []string{"/vulns?view=findings", "/hosts/alpha-web/vulns"} {
		body := do(e, "GET", path, hdr("g@x", "patchsight-viewer"), nil).Body.String()
		if strings.HasPrefix(path, "/vulns") && !strings.Contains(body, "sort=vex") {
			t.Errorf("%s: no VEX header", path)
		}
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "OpenVEX <b>") {
			t.Errorf("%s: VEX text rendered unescaped", path)
		}
		for _, want := range []string{"CVE-2026-7000", "Maintainer says: not affected", "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &amp; more", "https://vex.example/doc", "lowered to Plan"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", path, want)
			}
		}
	}
}
