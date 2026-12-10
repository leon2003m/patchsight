package store

import (
	"testing"
	"time"
)

// A host name that comes back with a different Zabbix id is a new host: it must
// not inherit the old hist_hosts row (and with it the old tenant's history).
func TestHistorySyncHostsNameReuseNewZabbixID(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", TenantID: "A", Packages: debs("x", "1")})
	var oldID int64
	if err := s.db.QueryRow(`SELECT id FROM hist_hosts WHERE name='h'`).Scan(&oldID); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "2", TenantID: "B", Packages: debs("y", "1")})
	var newID int64
	var tenant string
	if err := s.db.QueryRow(`SELECT id,tenant_id FROM hist_hosts WHERE name='h'`).Scan(&newID, &tenant); err != nil {
		t.Fatal(err)
	}
	if newID == oldID || tenant != "B" {
		t.Fatalf("new host reused the old row: id %d/%d tenant %q", newID, oldID, tenant)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM hist_hosts WHERE id=? AND gone_at IS NOT NULL AND name<>'h'`, oldID); n != 1 {
		t.Fatal("old row not retired under another name")
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE host_id=?`, newID); n == 0 {
		// the new host has its own baseline/changes; the old ones stay with the old id
		t.Log("no pkg_changes for the new host (baseline only)")
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND kind='tenant_changed'`, newID); n != 0 {
		t.Fatal("tenant move recorded for a new host")
	}
}
