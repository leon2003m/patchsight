package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSnapshotRoundTrip(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	yes := true
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{{
		Name: "web1", ZabbixID: "1", RebootRequired: &yes, Rejected: 2,
		OS:         inventory.OS{ID: "ubuntu", Version: "24.04", Pretty: "Ubuntu 24.04.5 LTS"},
		Packages:   []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}},
		Upgradable: []inventory.Upgradable{{Name: "bash", Current: "5", Candidate: "6", OriginSuite: "trixie-security"}},
		Containers: []inventory.Container{{Name: "c", ImageRef: "nginx:1", State: "running"}},
	}, {Name: "db1", ZabbixID: "2"}})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 2 || hs[0].Name != "db1" || hs[1].Packages != 1 || hs[1].Rejected != 2 ||
		hs[0].RebootRequired != nil || hs[1].RebootRequired == nil || !*hs[1].RebootRequired {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[1].OS.ID != "ubuntu" || hs[1].OS.Version != "24.04" || hs[0].OS.Supported() {
		t.Fatalf("os: %+v", hs)
	}
	d, ok, err := s.GetHost(ctx, "web1")
	if err != nil || !ok || len(d.PackageList) != 1 || len(d.UpgradableList) != 1 || len(d.ContainerViews) != 1 {
		t.Fatalf("%+v %v %v", d, ok, err)
	}
	if _, ok, _ := s.GetHost(ctx, "nope"); ok {
		t.Error("unknown host found")
	}
	if ex, _ := s.HostExists(ctx, "web1"); !ex {
		t.Error("HostExists")
	}
	// A second snapshot replaces the first.
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "only", ZabbixID: "3"}}); err != nil {
		t.Fatal(err)
	}
	if ex, _ := s.HostExists(ctx, "web1"); ex {
		t.Error("old host still present")
	}
}

func TestReopenKeepsData(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(context.Background(), "a", "x", "t", ""); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(p) // migrations must be idempotent
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalFlow(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	id, err := s.CreateApproval(ctx, "admin@x", "web1", "os_update", `{"target_host":"web1"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishApproval(ctx, "admin@x", id, "started", 42, ""); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListApprovals(ctx, 10)
	if err != nil || len(as) != 1 || as[0].Status != "started" || as[0].TaskID != 42 {
		t.Fatalf("%+v %v", as, err)
	}
	log, _ := s.AuditList(ctx, 10)
	if len(log) != 2 || log[0].Action != "task_started" || log[1].Action != "approve" {
		t.Fatalf("%+v", log)
	}
	if err := s.Audit(ctx, "system", ActionTaskStartAttempt, "", ""); err != nil {
		t.Fatal(err)
	}
	ts, err := s.StartAttemptTimes(ctx, time.Now().Add(-time.Hour))
	if err != nil || len(ts) != 1 {
		t.Fatalf("%v %v", ts, err)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

func fill(t *testing.T, s *Store, n int) {
	for i := 0; i < n; i++ {
		if err := s.Audit(context.Background(), "u", "act", "host", strings.Repeat("p", i)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditVerifyOK(t *testing.T) {
	t.Parallel()
	s := open(t)
	if err := s.Verify(context.Background()); err != nil {
		t.Fatal("empty log must verify:", err)
	}
	fill(t, s, 5)
	if err := s.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAuditAppendOnlyTriggers(t *testing.T) {
	t.Parallel()
	s := open(t)
	fill(t, s, 2)
	if _, err := s.db.Exec(`UPDATE audit_log SET actor='evil' WHERE id=1`); err == nil {
		t.Error("UPDATE must be refused by trigger")
	}
	if _, err := s.db.Exec(`DELETE FROM audit_log WHERE id=1`); err == nil {
		t.Error("DELETE must be refused by trigger")
	}
}

// Tampering by someone who bypasses the triggers (e.g. editing the file
// offline) must be caught by Verify.
func TestAuditDetectsTampering(t *testing.T) {
	t.Parallel()
	tamper := map[string]string{
		"edit content":    `UPDATE audit_log SET actor='evil' WHERE id=3`,
		"edit and rehash": `UPDATE audit_log SET actor='evil', hash='` + strings.Repeat("a", 64) + `' WHERE id=3`,
		"delete middle":   `DELETE FROM audit_log WHERE id=3`,
		"change prev":     `UPDATE audit_log SET prev_hash='` + strings.Repeat("b", 64) + `' WHERE id=4`,
		"swap ts":         `UPDATE audit_log SET ts='2000-01-01T00:00:00Z' WHERE id=2`,
		"delete first":    `DELETE FROM audit_log WHERE id=1`,
	}
	for name, stmt := range tamper {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			fill(t, s, 5)
			for _, trg := range []string{"audit_log_no_update", "audit_log_no_delete"} {
				if _, err := s.db.Exec(`DROP TRIGGER ` + trg); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(context.Background()); err == nil {
				t.Fatal("tampering not detected")
			}
		})
	}
}

func TestCanonicalUnambiguous(t *testing.T) {
	t.Parallel()
	a := AuditEntry{ID: 1, TS: "t", Actor: "ab", Action: "c"}
	b := AuditEntry{ID: 1, TS: "t", Actor: "a", Action: "bc"}
	if computeHash(a) == computeHash(b) {
		t.Fatal("field boundary ambiguity")
	}
}

func TestStartedApprovalsToFinal(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	a, _ := s.CreateApproval(ctx, "u", "h", "os_update", "{}")
	b, _ := s.CreateApproval(ctx, "u", "h", "os_update", "{}")
	if err := s.FinishApproval(ctx, "u", a, "started", 5, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishApproval(ctx, "u", b, "refused", 0, "x"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListStartedApprovals(ctx)
	if err != nil || len(got) != 1 || got[0].ID != a {
		t.Fatalf("%v %v", got, err)
	}
	if err := s.FinishApproval(ctx, "system", a, "success", 5, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListStartedApprovals(ctx); len(got) != 0 {
		t.Fatalf("still pending: %v", got)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHostRolloutTargetExcludesDerivedNames(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "web1", ZabbixID: "1"},
		{Name: "db-01", ZabbixID: "2", ZabbixName: "db 01"},
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HostRolloutTarget(ctx, "web1"); err != nil || !ok {
		t.Errorf("plain host must be a target: %v %v", ok, err)
	}
	if ok, _ := s.HostRolloutTarget(ctx, "db-01"); ok {
		t.Error("host with a derived name must not be a rollout target")
	}
	if ex, _ := s.HostExists(ctx, "db-01"); !ex {
		t.Error("derived host must still exist for analysis")
	}
	if ok, _ := s.HostRolloutTarget(ctx, "nope"); ok {
		t.Error("unknown host")
	}
}

func TestNewDatabaseFilesAre0600(t *testing.T) {
	t.Parallel()
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "perm.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(context.Background(), "a", "x", "t", ""); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		fi, err := os.Stat(p + suffix)
		if err != nil {
			if suffix == "" {
				t.Fatal(err)
			}
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o, want 600", p+suffix, fi.Mode().Perm())
		}
	}
	// An older, permissive file is tightened on open.
	_ = s.Close()
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("existing file mode %o", fi.Mode().Perm())
	}
}

func TestStartAttemptsSinceCountsPreUpgradeStarted(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	// A start written before attempts were recorded: only task_started exists.
	if err := s.Audit(ctx, "admin", "task_started", "h1", "approval=1 task=7 detail="); err != nil {
		t.Fatal(err)
	}
	at, err := s.StartAttemptsSince(ctx, time.Now().Add(-time.Hour))
	if err != nil || len(at) != 1 || at[0].Tenant != "" {
		t.Fatalf("pre-upgrade start not seeded: %+v %v", at, err)
	}
	// After the upgrade every start writes an attempt and a task_started row:
	// the pair must count once.
	if err := s.Audit(ctx, "system", ActionTaskStartAttempt, "", StartAttemptTenantParams("a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(ctx, "admin", "task_started", "h1", "approval=2 task=8 detail="); err != nil {
		t.Fatal(err)
	}
	at, err = s.StartAttemptsSince(ctx, time.Now().Add(-time.Hour))
	if err != nil || len(at) != 2 {
		t.Fatalf("want 1 old + 1 attempt, got %+v %v", at, err)
	}
	if at, _ = s.StartAttemptsSince(ctx, time.Now().Add(time.Hour)); len(at) != 0 {
		t.Fatalf("future cutoff should drop all: %+v", at)
	}
}
