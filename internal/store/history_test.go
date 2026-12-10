package store

import (
	"database/sql"
	"testing"
)

// TestHistoryMigrationUpgrade: a database at 0047 with hosts, containers and
// image scans gets 0048, and the dimension tables start equal to them.
func TestHistoryMigrationUpgrade(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0047_proposal_rank.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO hosts(name, zabbix_id, zabbix_name, updated_at, tenant_id) VALUES ('h1','1','h1','x','t'), ('h2','2','h2','x',NULL)`,
		`INSERT INTO containers(host,name,image_ref,image_digest,compose_project,state) VALUES ('h1','c','r/a:1','sha256:aa','','running'), ('h1','d','r/a:1','sha256:aa','','running')`,
		`INSERT INTO image_scans(digest,ref,db_version,scanned_at,ok,error) VALUES ('sha256:bb','r/b','',  'x',1,'')`,
	} {
		if _, err := db.Exec(q); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	histCheck(t, s, "upgrade")
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_hosts`).Scan(&n); err != nil || n != 2 {
		t.Errorf("hist_hosts %d %v", n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_digests`).Scan(&n); err != nil || n != 2 {
		t.Errorf("hist_digests %d %v", n, err)
	}
	for _, tbl := range []string{"hist_hosts", "hist_digests", "pkg_changes", "pkg_last_good", "host_events", "finding_life",
		"cve_flag_history", "image_life", "container_deploy", "image_transitions", "daily_counts", "daily_host_counts",
		"daily_host_activity", "history_state"} {
		if !hasTable(t, s, tbl) {
			t.Errorf("table %s missing", tbl)
		}
	}
}

// TestHistoryDisabledHooksWriteNothing: with history off the hooks leave every
// capture table empty after the write paths.
func TestHistoryDisabledHooksWriteNothing(t *testing.T) {
	t.Parallel()
	s := open(t)
	if s.HistoryEnabled() {
		t.Fatal("history must be off by default")
	}
	histCheck(t, s, "empty")
	for _, tbl := range []string{"pkg_changes", "host_events", "finding_life", "image_life", "container_deploy", "daily_host_activity"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows %v", tbl, n, err)
		}
	}
}
