package store

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
)

// Upgrading a database that has findings fills finding_groups with what a
// refresh would write.
func TestFindingGroupsBackfill(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0032_assess_images.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version)
	 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	rows := [][]any{
		{"h1", "deb", "libssl3", "3", "", "CVE-1", "LOW", "", "affected", "t", "", "a", "b", "network", "none", "none", "dos", 0, "openssl", "3"},
		{"h1", "deb", "openssl", "3", "", "CVE-1", "HIGH", "3+fix", "fixed", "t", "", "a", "b", "network", "none", "none", "dos", 0, "openssl", "3"},
		{"h1", "deb", "aaa", "3", "", "CVE-1", "HIGH", "", "fixed", "t", "", "a", "b", "network", "none", "none", "dos", 0, "openssl", "3"},
		{"h1", "deb", "bash", "5", "", "CVE-2", "MEDIUM", "", "affected", "t", "", "a", "b", "local", "low", "none", "privesc", 0, "", ""},
		{"h2", "pypi", "requests", "2", "/x", "CVE-3", "WEIRD", "", "affected", "t", "", "a", "b", "unknown", "unknown", "unknown", "unknown", 1, "", ""},
	}
	if _, err := db.Exec(`INSERT INTO hosts(name,zabbix_id,updated_at) VALUES ('h1','1','x'),('h2','2','x')`); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if _, err := db.Exec(ins, r...); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	count := func() (n int) {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM finding_groups`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	if n := count(); n != 3 {
		t.Fatalf("%d groups after the upgrade, want 3 (CVE-1 on h1 as one group of three binaries)", n)
	}
	type snap struct {
		Pkg, Sev string
		Rank     int
		Bins     int
	}
	grab := func() map[string]snap {
		m := map[string]snap{}
		rs, err := s.db.Query(`SELECT host||'/'||vuln_id, pkg, severity, sevrank, length(binaries)-length(replace(binaries,char(10),''))+1 FROM finding_groups`)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		for rs.Next() {
			var k string
			var v snap
			if err := rs.Scan(&k, &v.Pkg, &v.Sev, &v.Rank, &v.Bins); err != nil {
				t.Fatal(err)
			}
			m[k] = v
		}
		return m
	}
	before := grab()
	if got := before["h1/CVE-1"]; got != (snap{"aaa", "HIGH", 1, 3}) {
		t.Errorf("CVE-1 group: %+v (representative is the highest severity, then the smallest name)", got)
	}
	// a refresh of every host writes the same rows
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"h1", "h2"} {
		if err := refreshFindingGroups(ctx, tx, `host=?`, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if after := grab(); !reflect.DeepEqual(before, after) {
		t.Errorf("backfill and refresh differ:\n%+v\n%+v", before, after)
	}
}
