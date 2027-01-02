package store

import (
	"context"
	"database/sql"
	"testing"

	"patchsight/internal/inventory"
)

func bindCount(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// bindEnv: host a1 (Zabbix id 1, tenant a) with CVE-1 assessed not_affected
// relying on a fact, an open fix proposal and a confirmed unmanaged file.
func bindEnv(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s := open(t)
	snap := HostSnapshot{Name: "a1", ZabbixID: "1", TenantID: "a",
		Origin: &inventory.Origins{Known: true},
		Files:  &inventory.Result[string]{Items: []string{"/opt/redis/bin/redis"}}, Procs: &inventory.Result[string]{}}
	mustSnap(t, s, snap)
	fs := []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t1"}}
	if err := s.SaveScan(ctx, "a1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	in := notAffected("a1", "CVE-1")
	in.NewFacts = []FactInput{{"gitlab.public", "no"}}
	if _, err := s.AssessScoped(ctx, AllScope, "al", in); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", redisIn()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO proposals(host,template,state,targets,target_hash,created_at,updated_at,zabbix_id)
VALUES ('a1','os-update','open','[]','h','2026-01-01','2026-01-01','1')`); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"assessments", "host_facts", "unmanaged_confirmations"} {
		if n := bindCount(t, s, `SELECT COUNT(*) FROM `+tbl+` WHERE host='a1' AND zabbix_id='1'`); n == 0 {
			t.Fatalf("%s: the write did not record the Zabbix host id", tbl)
		}
	}
	return s
}

// A Zabbix host deleted and created again under the same name is another
// machine: it must not inherit not_affected, facts, proposals or confirmations.
// The old rows stay under a retired name for the audit trail.
func TestRecreatedHostDoesNotInheritDecisions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		tenant string
	}{{"same tenant", "a"}, {"other tenant", "b"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := bindEnv(t)
			if open, _ := openCount(t, s, AllScope, "a1"); open != 0 {
				t.Fatalf("setup: CVE-1 must be assessed, open=%d", open)
			}
			mustSnap(t, s, HostSnapshot{Name: "a1", ZabbixID: "7", TenantID: tc.tenant,
				Origin: &inventory.Origins{Known: true},
				Files:  &inventory.Result[string]{Items: []string{"/opt/redis/bin/redis"}}, Procs: &inventory.Result[string]{}})
			fs := []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t1"}}
			if err := s.SaveScan(ctx, "a1", "h", "db", fs); err != nil {
				t.Fatal(err)
			}
			if open, assessed := openCount(t, s, AllScope, "a1"); open != 1 || assessed != 0 {
				t.Fatalf("new host inherited the assessment: open=%d assessed=%d", open, assessed)
			}
			if v, _, err := s.AssessmentViewScoped(ctx, AllScope, "a1", "CVE-1"); err != nil || v.Current != nil || len(v.History) != 0 {
				t.Fatalf("new host sees the old assessment: %+v %v", v, err)
			}
			for _, tbl := range []string{"assessments", "host_facts", "proposals", "unmanaged_confirmations"} {
				if n := bindCount(t, s, `SELECT COUNT(*) FROM `+tbl+` WHERE host='a1'`); n != 0 {
					t.Errorf("%s: %d rows still on the new host", tbl, n)
				}
				if n := bindCount(t, s, `SELECT COUNT(*) FROM `+tbl+` WHERE host LIKE 'a1#z1%' AND zabbix_id='1'`); n == 0 {
					t.Errorf("%s: old rows not kept under the retired name", tbl)
				}
			}
			if n := bindCount(t, s, `SELECT COUNT(*) FROM proposals WHERE state='dismissed'`); n != 1 {
				t.Error("the active proposal of the old host was not dismissed")
			}
			if n := bindCount(t, s, `SELECT COUNT(*) FROM audit_log WHERE action='host_replaced' AND target='a1'`); n != 1 {
				t.Error("no audit entry for the replaced host")
			}
			cs, err := s.HostUnmanagedConfirmationsScoped(ctx, AllScope, "a1")
			if err != nil || len(cs) != 0 {
				t.Fatalf("new host sees the old confirmation: %+v %v", cs, err)
			}
			if tc.tenant == "b" {
				cs, err := s.ListUnmanagedConfirmationsScoped(ctx, TenantScope("b"))
				if err != nil || len(cs) != 0 {
					t.Fatalf("tenant b sees the confirmation of tenant a: %+v %v", cs, err)
				}
			}
			// A new decision on the new host binds to the new id and survives the next snapshot.
			if _, err := s.AssessScoped(ctx, AllScope, "al", notAffected("a1", "CVE-1")); err != nil {
				t.Fatal(err)
			}
			mustSnap(t, s, HostSnapshot{Name: "a1", ZabbixID: "7", TenantID: tc.tenant})
			if n := bindCount(t, s, `SELECT COUNT(*) FROM assessments WHERE host='a1' AND zabbix_id='7'`); n != 1 {
				t.Errorf("assessment of the new host lost: %d", n)
			}
		})
	}
}

// The same host with the same Zabbix id keeps its decisions, also when it was
// missing from one snapshot (the patch history keeps the id of the name).
func TestSameHostKeepsDecisions(t *testing.T) {
	t.Parallel()
	s := bindEnv(t)
	mustSnap(t, s, HostSnapshot{Name: "other", ZabbixID: "9"})
	mustSnap(t, s, HostSnapshot{Name: "a1", ZabbixID: "1", TenantID: "a"})
	for _, tbl := range []string{"assessments", "host_facts", "proposals", "unmanaged_confirmations"} {
		if n := bindCount(t, s, `SELECT COUNT(*) FROM `+tbl+` WHERE host='a1'`); n == 0 {
			t.Errorf("%s: the same host lost its rows", tbl)
		}
	}
	if n := bindCount(t, s, `SELECT COUNT(*) FROM audit_log WHERE action='host_replaced'`); n != 0 {
		t.Error("audit entry for a host that was not replaced")
	}
}

// A row without a known Zabbix id (” from the backfill) does not pass to a
// host with an id: a lost decision is acceptable, an inherited one is not.
func TestUnboundRowsDoNotPassToNewHost(t *testing.T) {
	t.Parallel()
	s := bindEnv(t)
	if _, err := s.db.Exec(`UPDATE assessments SET zabbix_id=''`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM hosts`); err != nil {
		t.Fatal(err)
	}
	mustSnap(t, s, HostSnapshot{Name: "a1", ZabbixID: "1", TenantID: "a"})
	if n := bindCount(t, s, `SELECT COUNT(*) FROM assessments WHERE host='a1#unbound'`); n == 0 {
		t.Error("unbound assessment not retired")
	}
	if n := bindCount(t, s, `SELECT COUNT(*) FROM host_facts WHERE host='a1'`); n != 1 {
		t.Error("bound fact of the same host was retired")
	}
}

// The facts of a retired host name expire without a reopen or a chat alert.
func TestSweepSkipsRetiredFacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := bindEnv(t)
	mustSnap(t, s, HostSnapshot{Name: "a1", ZabbixID: "7", TenantID: "a"})
	if _, err := s.db.Exec(`UPDATE host_facts SET expires_at='2000-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	ev := bindCount(t, s, `SELECT COUNT(*) FROM assessment_events`)
	n, err := s.SweepAssessments(ctx)
	if err != nil || n != 0 {
		t.Fatalf("reopened %d %v", n, err)
	}
	if got := bindCount(t, s, `SELECT COUNT(*) FROM assessment_events`); got != ev {
		t.Error("sweep wrote events for a retired host")
	}
	if n := bindCount(t, s, `SELECT COUNT(*) FROM host_facts WHERE instr(host,'#')>0`); n != 1 {
		t.Error("retired fact not kept")
	}
}

// Migration 0176 binds the existing rows to the Zabbix host id of the current
// host, else of the patch history of the name, else ”.
func TestHostBindingMigrationBackfillValues(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0175_container_ref_ok.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('cur','11','x')`,
		`INSERT INTO hist_hosts(name, zabbix_id, tenant_id, first_seen) VALUES ('gone','22','',0)`,
		`INSERT INTO assessments(host,vuln_id,state,actor,created_at) VALUES ('cur','CVE-1','affected','al','x'),('gone','CVE-1','affected','al','x'),('nobody','CVE-1','affected','al','x')`,
		`INSERT INTO host_facts(host,key,value,source,confirmed_by,confirmed_at,expires_at) VALUES ('cur','k','v','human','al','x','y')`,
		`INSERT INTO proposals(host,template,state,targets,target_hash,created_at,updated_at) VALUES ('gone','os-update','open','[]','h','x','x')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	got := map[string]string{}
	rows, err := s.db.Query(`SELECT 'a:'||host, zabbix_id FROM assessments UNION ALL SELECT 'f:'||host, zabbix_id FROM host_facts UNION ALL SELECT 'p:'||host, zabbix_id FROM proposals`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		got[k] = v
	}
	_ = rows.Close()
	want := map[string]string{"a:cur": "11", "a:gone": "22", "a:nobody": "", "f:cur": "11", "p:gone": "22"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: zabbix_id %q, want %q", k, got[k], v)
		}
	}
}
