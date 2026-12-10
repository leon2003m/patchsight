package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

// oldSchema creates a database at path with only the migrations up to and
// including last applied (a file name such as "0009_advisories.sql"), as an
// older release would have left it, and returns the path.
func oldSchema(t *testing.T, last string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	found := false
	for _, n := range names {
		body, err := migrationsFS.ReadFile("migrations/" + n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES (?,?)`, n, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		if n == last {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no migration %q", last)
	}
	return path
}

func hasTable(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestNotifyBackoffMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0009_advisories.sql")
	// Data of the old release that must survive.
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`INSERT INTO notify_cursor(target,event_id,updated_at) VALUES ('matrix',7,'x')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0009: %v", err)
	}
	defer s.Close()
	if !hasTable(t, s, "notify_backoff") {
		t.Fatal("notify_backoff missing after upgrade")
	}
	ctx := context.Background()
	if id, err := s.NotifyCursor(ctx, "matrix"); err != nil || id != 7 {
		t.Errorf("old cursor lost: %d %v", id, err)
	}
	if fails, next, err := s.NotifyBackoff(ctx, "matrix"); err != nil || fails != 0 || !next.IsZero() {
		t.Errorf("fresh target: %d %v %v", fails, next, err)
	}
}

func TestNotifyBackoffRoundTrip(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 8, 12, 0, 0, 123, time.UTC)
	if err := s.SetNotifyBackoff(ctx, "matrix", 3, at); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNotifyBackoff(ctx, "matrix", 4, at.Add(time.Minute)); err != nil { // upsert
		t.Fatal(err)
	}
	fails, next, err := s.NotifyBackoff(ctx, "matrix")
	if err != nil || fails != 4 || !next.Equal(at.Add(time.Minute)) {
		t.Fatalf("%d %v %v", fails, next, err)
	}
	if f, _, _ := s.NotifyBackoff(ctx, "rocketchat"); f != 0 {
		t.Errorf("targets are independent: %d", f)
	}
	if err := s.ClearNotifyBackoff(ctx, "matrix"); err != nil {
		t.Fatal(err)
	}
	if f, n, _ := s.NotifyBackoff(ctx, "matrix"); f != 0 || !n.IsZero() {
		t.Errorf("not cleared: %d %v", f, n)
	}
}

func TestTenantsMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0021_finding_source.sql")
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('web1','10','x')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0021: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	ht, err := s.HostTenants(ctx)
	if err != nil || ht["web1"] != (HostTenant{TenantID: "default", SourceID: "default"}) {
		t.Fatalf("existing host: %+v %v", ht, err)
	}
	if rs, err := s.RefreshState(ctx); err != nil || rs.UnassignedCount != 0 || rs.AmbiguousCount != 0 {
		t.Errorf("counters: %+v %v", rs, err)
	}
	// A snapshot without a tenant stores NULL and counts it.
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1"}, {Name: "b", ZabbixID: "2", Ambiguous: true}, {Name: "c", ZabbixID: "3", TenantID: "t"}}); err != nil {
		t.Fatal(err)
	}
	rs, _ := s.RefreshState(ctx)
	ht, _ = s.HostTenants(ctx)
	if rs.UnassignedCount != 1 || rs.AmbiguousCount != 1 || ht["a"].TenantID != "" || ht["c"].TenantID != "t" || ht["a"].SourceID != "default" {
		t.Errorf("%+v %+v", rs, ht)
	}
}

func TestItemClockBackfillAgesOldHosts(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0028_item_clocks.sql")
	old := time.Now().Add(-30 * time.Hour).UTC().Format(time.RFC3339Nano)
	db, _ := sql.Open("sqlite", "file:"+path)
	for _, q := range []string{
		`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('old','1','` + old + `')`,
		`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('new','2','` + old + `')`,
		`INSERT INTO host_item_clocks(host,item,at) VALUES ('new','patchsight.lang','` + old + `')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0028: %v", err)
	}
	defer s.Close()
	count := func(host string) int {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM host_item_clocks WHERE host=? AND at=?`, host, old).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("old"); n != 7 {
		t.Fatalf("host without clocks got %d backfilled clocks, want 7", n)
	}
	if n := count("new"); n != 1 {
		t.Fatalf("host with clocks changed: %d rows, want 1", n)
	}
	stale := ageStale(nil, "", old, "patchsight.unmanaged.files="+old, time.Now())
	if !slices.Contains(stale, "patchsight.unmanaged.files") {
		t.Fatalf("backfilled clock older than MaxItemAge not stale: %v", stale)
	}
}

// Migration 0050 drops the legacy pair tables and their indexes on a database
// that was migrated up to the release before it (every migration but 0050), keeps
// the data, and leaves the derived tables the image facts read verifiable.
func TestDropLegacyPairsMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Name() != "0050_drop_legacy_pairs.sql" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		body, _ := migrationsFS.ReadFile("migrations/" + n)
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES (?,?)`, n, "x"); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('web1','10','x')`,
		`INSERT INTO container_finding_counts(host,severity,sevrank,tier_rank,hasfix,attack_vector,impact,remote_unauth,n) VALUES ('web1','HIGH',1,1,0,'network','dos',0,3)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade over the pair tables: %v", err)
	}
	defer s.Close()
	for _, tb := range []string{"container_findings", "container_finding_counts", "cve_summary"} {
		if hasTable(t, s, tb) {
			t.Errorf("%s still there", tb)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'container_finding%' OR name LIKE 'cve_summary%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d objects of the dropped tables left: %v", n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE name='web1'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("host lost: %d %v", n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name='0050_drop_legacy_pairs.sql'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("0050 not recorded: %d %v", n, err)
	}
	if bad, err := s.VerifyAggregates(context.Background()); err != nil || len(bad) > 0 {
		t.Errorf("VerifyAggregates after the upgrade: %v %v", bad, err)
	}
}
