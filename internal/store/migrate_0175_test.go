package store

import (
	"database/sql"
	"testing"
)

// Migration 0175: an existing successful digest scan counts as a success for the
// reference it stored. A container of another host that names the digest with
// another reference is not covered until its own reference has a successful scan.
func TestMigrate0175RefOK(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0174_image_ref_scans.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	const d = "sha256:0175"
	for _, h := range []struct{ name, tenant, ref string }{
		{"ha", "A", "reg.a/app@" + d}, {"ha2", "A", "reg.a/app@" + d}, {"hb", "B", "reg.b/fake@" + d}, {"hl", "A", "local-image/hl/x"},
	} {
		insertRow(t, db, "hosts", map[string]any{"name": h.name, "zabbix_id": h.name, "tenant_id": h.tenant, "updated_at": "2026-11-01T00:00:00Z"})
		insertRow(t, db, "containers", map[string]any{"host": h.name, "name": "c", "image_ref": "x", "image_digest": d, "scan_ref": h.ref, "state": "running"})
	}
	insertRow(t, db, "containers", map[string]any{"host": "ha", "name": "skip", "image_ref": "y", "image_digest": "", "scan_ref": "", "state": "running"})
	insertRow(t, db, "image_scans", map[string]any{"digest": d, "ref": "reg.a/app@" + d, "ok": 1, "scanned_at": "2026-11-01T00:00:00Z"})
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0174: %v", err)
	}
	defer s.Close()
	got := map[string]int{}
	rows, err := s.db.Query(`SELECT host || '/' || name, ref_ok FROM containers`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var v int
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		got[k] = v
	}
	_ = rows.Close()
	want := map[string]int{"ha/c": 1, "ha2/c": 1, "hb/c": 0, "hl/c": 1, "ha/skip": 0}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: ref_ok %d, want %d (all %v)", k, got[k], v, got)
		}
	}
	var ok int
	if err := s.db.QueryRow(`SELECT ok FROM image_ref_scans WHERE digest=? AND ref=?`, d, "reg.a/app@"+d).Scan(&ok); err != nil || ok != 1 {
		t.Fatalf("image_ref_scans of the stored reference: ok %d, %v", ok, err)
	}
	verifyAggregates(t, s, "after 0175")
}
