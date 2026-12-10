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

// Two tenants with a Debian host each; a vendor verdict with a hostile note.
func newVendorEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	deb := inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12"}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "alpha-web", ZabbixID: "1", TenantID: "a", OS: deb, IPs: []string{"10.1.0.1"}},
		{Name: "bravo-web", ZabbixID: "2", TenantID: "b", OS: deb, IPs: []string{"10.2.0.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	for host, f := range map[string]store.Finding{
		"alpha-web": {Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-1000", Severity: "CRITICAL", Status: "affected", Title: "shared"},
		"bravo-web": {Pkg: "secretpkg", Installed: "1", VulnID: "CVE-2026-2000", Severity: "CRITICAL", Status: "affected", Title: "b only"},
	} {
		if err := st.SaveScan(ctx, host, "h", "db", []store.Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ReplaceVendorSource(ctx, store.VendorDebian, []store.VendorVerdict{
		{Source: "debian", Release: "bookworm", Pkg: "openssl", CVE: "CVE-2026-1000", Verdict: store.VerdictWontFix,
			RawState: "open, ignored", Note: `<script>alert("x")</script> & "quotes"`, URL: "https://security-tracker.debian.org/tracker/CVE-2026-1000"},
		{Source: "debian", Release: "bookworm", Pkg: "secretpkg", CVE: "CVE-2026-2000", Verdict: store.VerdictMinor,
			Note: "bravo-secret-note", URL: "https://security-tracker.debian.org/tracker/CVE-2026-2000"},
	}, "bookworm"); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Store: st, Runner: rollout.New(rollout.Options{Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 1}), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer",
		Tenants: []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer", AdminGroup: "pw-a-admin"}, {ID: "b", ViewerGroup: "pw-b-viewer", AdminGroup: "pw-b-admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	return &env{srv: srv, h: srv.Handler(), st: st}
}

func TestVendorColumnEscapedScopedAndSortable(t *testing.T) {
	t.Parallel()
	e := newVendorEnv(t)
	body := do(e, "GET", "/vulns?view=findings", hdr("g@x", "patchsight-viewer"), nil).Body.String()
	if !strings.Contains(body, "sort=vex") {
		t.Fatal("no Vendor and VEX header")
	}
	// the header row is all <th> (sortable.js) and the cell is escaped
	if strings.Contains(body, "<script>alert") {
		t.Fatal("note rendered unescaped")
	}
	for _, want := range []string{"will not fix", "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &amp; &#34;quotes&#34;", "security-tracker.debian.org/tracker/CVE-2026-1000", "bravo-secret-note", "minor issue"} {
		if !strings.Contains(body, want) {
			t.Errorf("global viewer: missing %q", want)
		}
	}
	// tenant A sees its own host's verdict and nothing of B's finding or verdict
	a := do(e, "GET", "/vulns?view=findings", hdr("a@x", "pw-a-viewer"), nil).Body.String()
	if !strings.Contains(a, "will not fix") || !strings.Contains(a, "alpha-web") {
		t.Error("tenant A misses its own verdict")
	}
	for _, bad := range []string{"bravo-secret-note", "secretpkg", "CVE-2026-2000", "bravo-web", "minor issue"} {
		if strings.Contains(a, bad) {
			t.Errorf("tenant A page leaks %q", bad)
		}
	}
	// a verdict never hides or removes a finding
	if !strings.Contains(a, "CVE-2026-1000") {
		t.Error("finding with a will-not-fix verdict vanished")
	}
	b := do(e, "GET", "/vulns?view=findings", hdr("b@x", "pw-b-viewer"), nil).Body.String()
	if strings.Contains(b, "will not fix") || strings.Contains(b, "alpha-web") {
		t.Error("tenant B sees A's verdict or host")
	}
}

func TestVendorVerdictsNeverChangeCounts(t *testing.T) {
	t.Parallel()
	e := newVendorEnv(t)
	before := do(e, "GET", "/vulns?view=findings", hdr("g@x", "patchsight-viewer"), nil).Body.String()
	if err := e.st.ClearVendorSource(context.Background(), store.VendorDebian); err != nil {
		t.Fatal(err)
	}
	after := do(e, "GET", "/vulns?view=findings", hdr("g@x", "patchsight-viewer"), nil).Body.String()
	if strings.Contains(after, "will not fix") {
		t.Error("verdict kept after the source was cleared")
	}
	// same findings listed with and without verdicts
	for _, s := range []string{"CVE-2026-1000", "CVE-2026-2000", "2 findings"} {
		if strings.Contains(before, s) != strings.Contains(after, s) {
			t.Errorf("%q differs with and without verdicts", s)
		}
	}
}
