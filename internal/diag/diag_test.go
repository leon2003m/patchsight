package diag

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/inventory"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

const (
	dig1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	dig2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

var fixedNow = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.SetClock(func() time.Time { return fixedNow })
	return s
}

func ctr(name, digest, ref string) inventory.Container {
	return inventory.Container{Name: name, ImageRef: "harbor.example/" + name + ":1", ImageDigest: digest, State: "running", ScanRef: ref + "@" + digest}
}

// fixture builds two hosts: alpha with findings (long title included), a failed
// scan after a good one, a scanned and a failed container image, and an open
// proposal; beta never scanned and without containers.
func fixture(t *testing.T, s *store.Store, nFindings int) {
	t.Helper()
	ctx := context.Background()
	snap := store.HostSnapshot{Name: "alpha", ZabbixID: "1", VirtContainer: "lxc", OS: inventory.OS{ID: "debian", Version: "12"},
		PackagesAt: fixedNow.Add(-time.Hour), ContainersKnown: true, Lang: &inventory.LangScan{},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		Packages:   []inventory.Package{{Name: "bash", Version: "5.1", Arch: "amd64", SourceName: "bash", SourceVersion: "5.1"}},
		Containers: []inventory.Container{ctr("web", dig1, "harbor.example/web"), ctr("db", dig2, "harbor.example/db")}}
	if err := s.ReplaceSnapshot(ctx, []store.HostSnapshot{snap, {Name: "beta", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	sevs := []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}
	for i := 0; i < nFindings; i++ {
		f := store.Finding{Pkg: fmt.Sprintf("pkg%d", i), Installed: "1.0", VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: sevs[i%4],
			Status: "affected", Title: strings.Repeat("long title ", 50)}
		if i%2 == 0 {
			f.FixedVersion = "1.1"
		}
		fs = append(fs, f)
	}
	if err := s.SaveScan(ctx, "alpha", "h1", "db1", fs); err != nil {
		t.Fatal(err)
	}
	at, _ := s.PackagesAt(ctx, "alpha")
	if err := s.SyncProposals(ctx, "alpha", at); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanFailure(ctx, "alpha", "trivy: pull https://svc:hunter2pass@harbor.example/v2 failed\npassword=hunter2pass "+strings.Repeat("x", 1000)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, dig1, "harbor.example/web@"+dig1, "db1", 0, []store.Finding{
		{Pkg: "libssl", Installed: "3.0", VulnID: "CVE-IMG-1", Severity: "CRITICAL", FixedVersion: "3.1", Status: "fixed", Title: "openssl"},
		{Pkg: "zlib", Installed: "1.2", VulnID: "CVE-IMG-2", Severity: "LOW", Status: "affected", Title: "zlib"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScanFailure(ctx, dig2, "harbor.example/db@"+dig2, "unauthorized: token abc123secret rejected"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRefresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, s *store.Store, max int) []string {
	t.Helper()
	var buf bytes.Buffer
	sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), Version: "v1.2.3", MaxFindings: max, Now: func() time.Time { return fixedNow },
		DB: func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: fixedNow.Add(-5 * time.Hour)} }}
	if err := sn.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

func byKind(lines []string, kind string) []string {
	var out []string
	for _, l := range lines {
		if strings.Contains(l, "diag_kind="+kind+" ") || strings.HasSuffix(l, "diag_kind="+kind) {
			out = append(out, l)
		}
	}
	return out
}

func TestSnapshotRecords(t *testing.T) {
	s := newStore(t)
	fixture(t, s, 20)
	lines := run(t, s, 5)
	for _, l := range lines {
		t.Log(l)
	}
	if n := len(byKind(lines, "summary")); n != 1 {
		t.Fatalf("summary lines: %d", n)
	}
	sum := byKind(lines, "summary")[0]
	for _, want := range []string{"msg=diag.summary", "app_version=v1.2.3", "trivy_db_age=5h0m0s", "hosts=2", "hosts_container=1", "images_scanned=1", "images_failed=1", "findings_total=22", "findings_critical=6", "open_proposals=1"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q: %s", want, sum)
		}
	}
	hosts := byKind(lines, "host")
	if len(hosts) != 2 || !strings.Contains(hosts[0], "host=alpha") || !strings.Contains(hosts[1], "host=beta") {
		t.Fatalf("host lines: %v", hosts)
	}
	a := hosts[0]
	// the last scan of the host failed: the format of its kept findings is not named
	for _, want := range []string{"packages=1", `findings_by_ecosystem="os=20"`, "container_scans=", "db=failed(0)", "web=scanned(2)", "findings_cut=17", "scan_error=", "open_proposals=1:open:"} {
		if !strings.Contains(a, want) {
			t.Errorf("host lacks %q: %s", want, a)
		}
	}
	if !strings.Contains(hosts[1], "scan_state=never") || !strings.Contains(hosts[1], "coverage_state=unknown") {
		t.Errorf("beta: %s", hosts[1])
	}
	fs := byKind(lines, "finding")
	if len(fs) != 5 {
		t.Fatalf("finding lines: %d", len(fs))
	}
	if !strings.Contains(fs[0], "severity=CRITICAL") || !strings.Contains(fs[4], "severity=CRITICAL") {
		t.Errorf("worst first expected:\n%s\n%s", fs[0], fs[4])
	}
	img := 0
	all := byKind(run(t, s, 500), "finding")
	if len(all) != 22 {
		t.Fatalf("with a high limit every finding is logged: %d", len(all))
	}
	for _, f := range all {
		if strings.Contains(f, "vuln_id=CVE-IMG-1") && strings.Contains(f, "location=container") && strings.Contains(f, "container=web") && strings.Contains(f, "image_ref=harbor.example/web:1") {
			img++
		}
	}
	if img != 1 {
		t.Errorf("want the CRITICAL image finding with its container, got %d", img)
	}
	cut := byKind(lines, "findings_cut")
	if len(cut) != 1 || !strings.Contains(cut[0], "findings_cut=17") || !strings.Contains(cut[0], "findings_total=22") {
		t.Errorf("cut line: %v", cut)
	}
	ps := byKind(lines, "proposal")
	if len(ps) != 1 || !strings.Contains(ps[0], "host=alpha") || !strings.Contains(ps[0], "state=open") || !strings.Contains(ps[0], "pkg0 1.0 -> 1.1") {
		t.Errorf("proposal lines: %v", ps)
	}
}

func TestTruncation(t *testing.T) {
	s := newStore(t)
	fixture(t, s, 4)
	lines := run(t, s, 50)
	if cut := byKind(lines, "findings_cut"); len(cut) != 0 {
		t.Errorf("nothing was cut: %v", cut)
	}
	for _, f := range byKind(lines, "finding") {
		i := strings.Index(f, "title=")
		if i < 0 || len(f[i:]) > 120+len(`title=""`)+len(" location=host")+40 {
			t.Errorf("title not truncated: %s", f)
		}
		if strings.Contains(f, "pkg0") && !strings.Contains(f, "...") {
			t.Errorf("no truncation mark: %s", f)
		}
	}
	h := byKind(lines, "host")[0]
	i := strings.Index(h, "scan_error=")
	if i < 0 || len(h[i:]) > MaxErrorLen+60 {
		t.Errorf("scan error not truncated (%d): %s", len(h[i:]), h[i:])
	}
	if got := cut("äöü€äöü€", 5); got != "äö..." {
		t.Errorf("rune-safe cut: %q", got)
	}
}

func TestRecordSize(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	// Many containers, stale items, a long host name and a proposal with hundreds of packages.
	var cs []inventory.Container
	for i := 0; i < 300; i++ {
		cs = append(cs, ctr(fmt.Sprintf("container-with-a-long-name-%03d", i), fmt.Sprintf("sha256:%064d", i), "harbor.example/x"))
	}
	name := strings.Repeat("h", 400)
	if err := s.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: name, ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"},
		PackagesAt: fixedNow, Containers: cs, ContainersKnown: true, Stale: []string{"a", "b"}}}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for i := 0; i < 600; i++ {
		fs = append(fs, store.Finding{Pkg: fmt.Sprintf("package-with-a-long-name-%04d", i), Installed: "1:1.2.3-4+deb12u1", VulnID: fmt.Sprintf("CVE-2026-%05d", i),
			Severity: "HIGH", FixedVersion: "1:1.2.3-5+deb12u2", Status: "fixed", Title: strings.Repeat("\"quoted\" title\n", 40)})
	}
	if err := s.SaveScan(ctx, name, "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	at, _ := s.PackagesAt(ctx, name)
	if err := s.SyncProposals(ctx, name, at); err != nil {
		t.Fatal(err)
	}
	lines := run(t, s, 500)
	if n := len(byKind(lines, "finding")); n != 500 {
		t.Errorf("findings logged: %d", n)
	}
	parts := byKind(lines, "proposal")
	if len(parts) < 2 {
		t.Errorf("a proposal with 600 packages must be split, got %d part(s)", len(parts))
	}
	for _, l := range lines {
		if len(l) >= 8*1024 {
			t.Errorf("record of %d bytes: %.200s", len(l), l)
		}
		if strings.Contains(l, "\n") {
			t.Errorf("record spans lines")
		}
	}
	big := 0
	for _, l := range lines {
		big = max(big, len(l))
	}
	t.Logf("largest record: %d bytes of %d lines", big, len(lines))
}

func TestFitBackstop(t *testing.T) {
	a := fit([]slog.Attr{slog.String("k", strings.Repeat("\"", 20000)), slog.String("kk", "short")}, MaxRecordBytes)
	if len(a[0].Value.String()) > MaxRecordBytes/2 || a[1].Value.String() != "short" {
		t.Errorf("fit: %d", len(a[0].Value.String()))
	}
}

// The snapshot is built from the store only, but the store may hold a registry
// error that echoes a credential; and the config holds secret files. Neither a
// config secret nor a logged-in user may ever appear.
func TestNoSecrets(t *testing.T) {
	dir := t.TempDir()
	secrets := map[string]string{}
	mk := func(name, val string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(val+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		secrets[name] = val
		return p
	}
	cfgText := fmt.Sprintf(`kill_switch_path = "/k"
audit_key_file = %q
public_url = "https://pw.example"
[zabbix]
url = "https://zbx.example/api_jsonrpc.php"
token_file = %q
[semaphore]
enabled = true
url = "https://sem.example"
status_token_file = %q
project_id = 1
[semaphore.templates.a]
alias = "abcdefgh"
hmac_secret_file = %q
[trivy]
enabled = true
[images]
registries = ["harbor.example"]
username = "pulluser"
password_file = %q
[llm]
api_key_file = %q
[notify]
enabled = true
[notify.rocketchat]
webhook_file = %q
[notify.matrix]
homeserver = "https://m.example"
room_id = "!r:m.example"
token_file = %q
[advisories]
token_file = %q
[diagnostics]
log_snapshot = true
`, mk("audit", "AUDITKEY-0123456789abcdef0123456789abcdef"), mk("zbx", "ZBXTOKEN-9f8e7d6c"), mk("sem", "SEMSTATUS-77aa66bb"),
		mk("hmac", "HMACSECRET-55cc44dd"), mk("imgpw", "REGPASSWORD-33ee22ff"), mk("llm", "LLMKEY-11gg00hh"),
		mk("rc", "https://chat.example/hooks/ROCKETTOKEN-aa11bb22"), mk("mx", "MATRIXTOKEN-cc33dd44"), mk("gh", "GHTOKEN-ee55ff66"))
	cfgPath := filepath.Join(dir, "c.toml")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	values := []string{cfg.Images.Username} // the registry account name is a credential too
	for _, f := range []string{cfg.AuditKeyFile, cfg.Zabbix.TokenFile, cfg.Semaphore.StatusTokenFile, cfg.Semaphore.Templates["a"].HMACSecretFile,
		cfg.Images.PasswordFile, cfg.LLM.APIKeyFile, cfg.Notify.RocketChat.WebhookFile, cfg.Notify.Matrix.TokenFile, cfg.Advisories.TokenFile} {
		v, err := secret.FromFile(f)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, v.Reveal())
	}
	if len(values) != 10 {
		t.Fatalf("secret values: %d", len(values))
	}
	s := newStore(t)
	fixture(t, s, 12)
	// Audit-log actors and approval users live in the store; they must not leak either.
	p := func() store.Proposal { ps, _ := s.ListProposals(context.Background(), 5); return ps[0] }()
	if _, err := s.CreateProposalApproval(context.Background(), "admin-alice@corp.example", p.ID, p.Host, p.Template, `{"target_hosts":"alpha"}`); err != nil {
		t.Fatal(err)
	}
	values = append(values, "admin-alice", "hunter2pass", "abc123secret")
	out := strings.Join(run(t, s, 500), "\n")
	for _, v := range values {
		if v == "" || strings.Contains(out, v) {
			t.Errorf("snapshot contains or is blind to secret value %q", v)
		}
	}
	for _, kind := range []string{"summary", "host", "finding", "proposal"} {
		if !strings.Contains(out, "diag_kind="+kind) {
			t.Errorf("no %s record: the secret check proved nothing", kind)
		}
	}
	if !strings.Contains(out, "password=***") || !strings.Contains(out, "https://***@harbor.example") {
		t.Errorf("credentials in error texts were not redacted:\n%s", out)
	}
}

func TestRunStopsOnCancelAndLogsAtFirstDelay(t *testing.T) {
	s := newStore(t)
	fixture(t, s, 2)
	var buf syncBuf
	sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), MaxFindings: 5}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sn.Run(ctx, time.Hour, 10*time.Millisecond); close(done) }()
	deadline := time.After(5 * time.Second)
	for !strings.Contains(buf.String(), "diag.summary") {
		select {
		case <-deadline:
			t.Fatal("no snapshot after the first delay")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}
