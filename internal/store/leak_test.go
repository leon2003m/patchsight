package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

// histCheck asserts the dimension invariants: every host and every known digest
// has a row, a row without a host is marked gone, the tenant is a copy of
// hosts.tenant_id, and a name appears once.
func histCheck(t *testing.T, s *Store, step string) {
	t.Helper()
	ctx := context.Background()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hosts h LEFT JOIN hist_hosts d ON d.name=h.name WHERE d.id IS NULL OR d.gone_at IS NOT NULL
	  OR d.tenant_id<>COALESCE(h.tenant_id,'') OR d.zabbix_id<>h.zabbix_id`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%s: %d hosts without a matching live hist_hosts row (%v)", step, n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_hosts d WHERE d.gone_at IS NULL AND d.name NOT IN (SELECT name FROM hosts)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%s: %d hist_hosts rows of missing hosts not marked gone (%v)", step, n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM (SELECT digest FROM image_scans UNION SELECT image_digest FROM containers WHERE image_digest<>'')
	  WHERE digest NOT IN (SELECT digest FROM hist_digests)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%s: %d digests without a hist_digests row (%v)", step, n, err)
	}
	if bad, err := s.VerifyHistory(ctx); err != nil || len(bad) > 0 {
		t.Errorf("%s: VerifyHistory: %v %v", step, bad, err)
	}
}

func histHostRow(t *testing.T, s *Store, name string) (id int64, tenant string, gone bool) {
	t.Helper()
	var g *int64
	if err := s.db.QueryRow(`SELECT id, tenant_id, gone_at FROM hist_hosts WHERE name=?`, name).Scan(&id, &tenant, &g); err != nil {
		t.Fatalf("hist_hosts %s: %v", name, err)
	}
	return id, tenant, g != nil
}

func TestHistoryDimensions(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		s := open(t)
		s.SetHistory(HistoryOptions{Enabled: on})
		ctx := context.Background()
		dg := "sha256:aa"
		ctr := inventory.Container{Name: "c1", ImageRef: "reg.example/app:1.2", ImageDigest: dg, ScanRef: "reg.example/app@" + dg}
		snap := func(h ...HostSnapshot) {
			t.Helper()
			if err := s.ReplaceSnapshot(ctx, h); err != nil {
				t.Fatal(err)
			}
		}

		snap(HostSnapshot{Name: "a", ZabbixID: "1", TenantID: "t1", ContainersKnown: true, Containers: []inventory.Container{ctr}},
			HostSnapshot{Name: "b", ZabbixID: "2"})
		histCheck(t, s, "first")
		idA, ten, _ := histHostRow(t, s, "a")
		if ten != "t1" {
			t.Errorf("tenant %q", ten)
		}
		var repo string
		if err := s.db.QueryRow(`SELECT repo FROM hist_digests WHERE digest=?`, dg).Scan(&repo); err != nil || repo != "reg.example/app" {
			t.Errorf("repo %q %v", repo, err)
		}

		// unchanged snapshot: nothing changes, ids stay
		snap(HostSnapshot{Name: "a", ZabbixID: "1", TenantID: "t1", ContainersKnown: true, Containers: []inventory.Container{ctr}},
			HostSnapshot{Name: "b", ZabbixID: "2"})
		histCheck(t, s, "unchanged")

		// tenant move
		snap(HostSnapshot{Name: "a", ZabbixID: "1", TenantID: "t2"}, HostSnapshot{Name: "b", ZabbixID: "2"})
		histCheck(t, s, "tenant move")
		if id, ten, _ := histHostRow(t, s, "a"); id != idA || ten != "t2" {
			t.Errorf("after move id %d (want %d) tenant %q", id, idA, ten)
		}
		// tenant removed (unassigned) is copied too
		snap(HostSnapshot{Name: "a", ZabbixID: "1"}, HostSnapshot{Name: "b", ZabbixID: "2"})
		histCheck(t, s, "tenant cleared")

		// rename by zabbix_id keeps the id
		idB, _, _ := histHostRow(t, s, "b")
		snap(HostSnapshot{Name: "a", ZabbixID: "1"}, HostSnapshot{Name: "b-new", ZabbixID: "2", TenantID: "t3"})
		histCheck(t, s, "rename")
		if id, ten, _ := histHostRow(t, s, "b-new"); id != idB || ten != "t3" {
			t.Errorf("rename: id %d (want %d) tenant %q", id, idB, ten)
		}
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_hosts WHERE name='b'`).Scan(&n); err != nil || n != 0 {
			t.Errorf("old name still there: %d %v", n, err)
		}

		// host gone: row stays with gone_at and its tenant; back: gone_at cleared, same id
		snap(HostSnapshot{Name: "a", ZabbixID: "1"})
		histCheck(t, s, "gone")
		if id, ten, gone := histHostRow(t, s, "b-new"); id != idB || ten != "t3" || !gone {
			t.Errorf("gone: id %d tenant %q gone %v", id, ten, gone)
		}
		snap(HostSnapshot{Name: "a", ZabbixID: "1"}, HostSnapshot{Name: "b-new", ZabbixID: "2", TenantID: "t3"})
		histCheck(t, s, "returned")
		if id, _, gone := histHostRow(t, s, "b-new"); id != idB || gone {
			t.Errorf("returned: id %d gone %v", id, gone)
		}

		// image scans: a new digest gets a row, first scan flagged once; failure creates a row
		if err := s.SaveImageScan(ctx, "sha256:bb", "reg.example/x:1@sha256:bb", "db", 0, nil); err != nil {
			t.Fatal(err)
		}
		histCheck(t, s, "image scan")
		if err := s.SaveImageScanFailure(ctx, "sha256:cc", "reg.example/y:2", "boom"); err != nil {
			t.Fatal(err)
		}
		histCheck(t, s, "image failure")
		var first, ok *int64
		if err := s.db.QueryRow(`SELECT first_scan_at, scan_ok_at FROM hist_digests WHERE digest='sha256:cc'`).Scan(&first, &ok); err != nil || first != nil || ok != nil {
			t.Errorf("failed digest scan marks: %v %v %v", first, ok, err)
		}
		if err := s.SaveImageScan(ctx, "sha256:bb", "reg.example/x:1@sha256:bb", "db", 0, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveScan(ctx, "a", "h", "db", nil); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveScanFailure(ctx, "a", "boom"); err != nil {
			t.Fatal(err)
		}
		histCheck(t, s, "scans")
	}
}

func TestHistoryRepo(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"reg.example:5000/app:1.2":    "reg.example:5000/app",
		"reg.example/app@sha256:aa":   "reg.example/app",
		"reg.example:5000/app":        "reg.example:5000/app",
		"nginx:1":                     "nginx",
		"reg.example/app:1@sha256:aa": "reg.example/app",
		"":                            "",
	} {
		if got := histRepo(in); got != want {
			t.Errorf("histRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBumpActivity(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, f := range []string{"opened", "opened", "fixed"} {
		if err := bumpActivity(ctx, tx, histDay(1_700_000_000), 7, f, 2); err != nil {
			t.Fatal(err)
		}
	}
	var o, fx int
	if err := tx.QueryRow(`SELECT opened, fixed FROM daily_host_activity WHERE day=? AND host_id=7`, histDay(1_700_000_000)).Scan(&o, &fx); err != nil || o != 4 || fx != 2 {
		t.Errorf("activity %d %d %v", o, fx, err)
	}
	if err := bumpActivity(ctx, tx, 1, 1, "x; DROP TABLE hosts", 1); err == nil {
		t.Error("bad field accepted")
	}
}
