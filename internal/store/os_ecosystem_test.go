package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// The OS packages of a Debian, an rpm and an apk host are stored as "os" (never "deb"), go through
// findings, history, proposals and package hosts alike, and are named by the format of each host.
func TestOSEcosystemPerPackageFormat(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.s.SetHistory(HistoryOptions{Enabled: true})
	hosts := []struct{ name, osID, version, format string }{
		{"apk1", "alpine", "3.20", "apk"},
		{"deb1", "debian", "12", "deb"},
		{"rpm1", "alma", "9", "rpm"},
	}
	snap := func(bash string) []HostSnapshot {
		var out []HostSnapshot
		for i, h := range hosts {
			out = append(out, HostSnapshot{Name: h.name, ZabbixID: h.name, PackagesAt: e.clock.Add(time.Duration(i) * time.Second),
				OS: inventory.OS{ID: h.osID, Version: h.version}, Packages: []inventory.Package{pkg("bash", bash, "bash")}})
		}
		return out
	}
	if err := e.s.ReplaceSnapshot(ctx, snap("5")); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		e.scan(t, h.name, fnd("CVE-1", "HIGH", "6")) // no ecosystem: an OS package
	}

	formats, err := e.s.HostPackageFormatsScoped(ctx, AllScope, []string{"apk1", "deb1", "rpm1", "gone"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if formats[h.name] != h.format || DisplayEcosystem(EcoOS, formats[h.name]) != h.format {
			t.Errorf("%s: format %q, want %q", h.name, formats[h.name], h.format)
		}
		fs, _, err := e.s.ListFindings(ctx, h.name, "", 10)
		if err != nil || len(fs) != 1 || fs[0].Ecosystem != EcoOS {
			t.Errorf("%s: findings %+v %v", h.name, fs, err)
		}
	}
	if formats["gone"] != EcoOS {
		t.Errorf("unknown host: %q, want os", formats["gone"])
	}
	ps, err := e.s.ListProposals(ctx, 10)
	if err != nil || len(ps) != 3 {
		t.Fatalf("one proposal for each host: %+v %v", ps, err)
	}

	// old values of the package kind still work as input; "os" is what comes out
	for _, kind := range []string{PackageKindOS, "dpkg", "deb"} {
		pg, err := e.s.PackageHostsScoped(ctx, AllScope, kind, "bash", "", false, 10, 0)
		if err != nil || pg.Total != 3 {
			t.Errorf("package hosts, kind %q: %+v %v", kind, pg, err)
		}
	}
	inv, err := e.s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Limit: 10})
	if err != nil || !slices.Equal(inv.Kinds, []string{PackageKindOS}) {
		t.Errorf("kinds %v %v", inv.Kinds, err)
	}

	// the upgrade is in the change log and closes the life of each host
	e.advance(time.Hour)
	if err := e.s.ReplaceSnapshot(ctx, snap("6")); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		e.scan(t, h.name)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM pkg_changes WHERE kind='os'`,
		`SELECT COUNT(*) FROM finding_life WHERE ecosystem='os' AND closed_at IS NOT NULL AND pkg_change_id IS NOT NULL`,
	} {
		if n := histCount(t, e.s, q); n != 3 {
			t.Errorf("%s = %d, want 3", q, n)
		}
	}
	pg, err := e.s.PackageHostsScoped(ctx, AllScope, PackageKindOS, "bash", "", false, 10, 0)
	if err != nil || len(pg.Rows) != 3 || pg.Rows[0].UpdatedAt == 0 {
		t.Errorf("last change of the package hosts: %+v %v", pg, err)
	}
	assertNoDebValues(t, e.s.db, "after the scans")
	verifyAggregates(t, e.s, "three package formats")
}

func schemaObjects(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT type||' '||name||' '||sql FROM sqlite_master WHERE type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// rewriteTriggers is the SQL, without layout, of the triggers that 0207 drops and creates again.
func rewriteTriggers(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{"rowcols_g_upd", "mvh_finding_groups_upd", "mvh_finding_group_counts_upd", "mvh_funnel_units_upd"} {
		var body string
		if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?`, name).Scan(&body); err != nil {
			t.Fatalf("trigger %s: %v", name, err)
		}
		out[name] = strings.Join(strings.Fields(body), " ")
	}
	return out
}

type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// assertNoDebValues fails when a row still has one of the values that meant "OS package" before 0207.
func assertNoDebValues(t *testing.T, db *sql.DB, step string) {
	t.Helper()
	for table, cond := range map[string]string{
		"findings": "ecosystem='deb'", "image_findings": "ecosystem='deb'", "finding_groups": "ecosystem='deb'",
		"finding_group_counts": "ecosystem='deb'", "finding_group_status": "ecosystem='deb'", "funnel_units": "ecosystem='deb'",
		"finding_life": "ecosystem='deb'", "pkg_changes": "kind='deb'", "pkg_last_good": "kind='deb'", "host_events": "a='deb'",
		"package_vuln": "kind='dpkg'", "package_stats": "kind='dpkg'", "package_scope_stats": "kind='dpkg'",
		"package_stats_meta": `kinds LIKE '%"dpkg"%'`, "package_scope_meta": `kinds LIKE '%"dpkg"%'`,
	} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE ` + cond).Scan(&n); err != nil {
			t.Fatalf("%s: %s: %v", step, table, err)
		}
		if n != 0 {
			t.Errorf("%s: %s has %d rows with %s", step, table, n, cond)
		}
	}
}

// apply0207 runs migration 0207 on a database of 0206 and records it, as a start does.
func apply0207(t *testing.T, db *sql.DB) {
	t.Helper()
	body, err := migrationsFS.ReadFile("migrations/0207_os_ecosystem.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(body)); err != nil {
		t.Fatalf("0207 on a database of 0206: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES ('0207_os_ecosystem.sql','2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
}

// Migration 0207 renames the stored values in every table and leaves language rows alone.
func TestMigrate0207OSEcosystem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := oldSchema(t, "0206_match_coverage.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []struct{ name, os string }{{"deb1", "debian"}, {"rpm1", "alma"}, {"apk1", "alpine"}} {
		insertRow(t, db, "hosts", map[string]any{"name": h.name, "zabbix_id": h.name, "os_id": h.os, "updated_at": "2026-12-01T00:00:00Z"})
		for _, eco := range []string{"deb", "pypi"} {
			insertRow(t, db, "findings", map[string]any{"host": h.name, "ecosystem": eco, "pkg": "p", "installed": "1", "vuln_id": "CVE-1", "severity": "HIGH", "status": "affected"})
			insertRow(t, db, "finding_group_status", map[string]any{"host": h.name, "ecosystem": eco, "status": "affected", "n": 1})
		}
		insertRow(t, db, "finding_life", map[string]any{"host_id": len(h.os), "ecosystem": "deb", "vuln_id": "CVE-" + h.name, "gs": "p", "pkg": "p"})
	}
	insertRow(t, db, "pkg_changes", map[string]any{"host_id": 1, "kind": "deb", "name": "p"})
	insertRow(t, db, "pkg_changes", map[string]any{"host_id": 1, "kind": "npm", "name": "q"})
	insertRow(t, db, "pkg_last_good", map[string]any{"host_id": 1, "kind": "deb", "name": "p", "arch": "a"})
	insertRow(t, db, "host_events", map[string]any{"host_id": 1, "at": 1, "kind": "gap_inventory", "a": "deb"})
	insertRow(t, db, "host_events", map[string]any{"host_id": 1, "at": 1, "kind": "rollout", "a": "deb"}) // not a stream name
	insertRow(t, db, "image_findings", map[string]any{"digest": "d", "pkg": "p", "installed": "1", "vuln_id": "CVE-1", "ecosystem": "deb"})
	insertRow(t, db, "image_findings", map[string]any{"digest": "d", "pkg": "q", "installed": "1", "vuln_id": "CVE-1", "ecosystem": "npm"})
	insertRow(t, db, "package_stats", map[string]any{"kind": "dpkg", "name": "p"})
	insertRow(t, db, "package_stats_meta", map[string]any{"id": 1, "kinds": `["dpkg","npm"]`})
	insertRow(t, db, "package_scope_stats", map[string]any{"scope": "*", "kind": "dpkg", "name": "p"})
	insertRow(t, db, "package_scope_meta", map[string]any{"scope": "*", "kinds": `["dpkg","npm"]`})
	insertRow(t, db, "package_vuln", map[string]any{"scope": "*", "kind": "dpkg", "name": "p"})
	for _, eco := range []string{"deb", "pypi"} {
		insertRow(t, db, "finding_groups", map[string]any{"host": "deb1", "ecosystem": eco, "vuln_id": "CVE-1", "pkg": "p", "installed": "1"})
		insertRow(t, db, "finding_group_counts", map[string]any{"host": "deb1", "ecosystem": eco, "n": 1})
		insertRow(t, db, "funnel_units", map[string]any{"host": "deb1", "ecosystem": eco, "pkg": "p", "ver": "1"})
	}
	insertRow(t, db, "header_store", map[string]any{})
	for _, table := range []string{"finding_groups", "finding_group_counts", "funnel_units", "package_vuln", "package_scope_stats", "package_scope_meta", "header_store"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n == 0 {
			t.Fatalf("seed of %s: %d rows, %v", table, n, err)
		}
	}
	dirty := func(q queryer) (n [4]int) {
		if err := q.QueryRow(`SELECT COALESCE((SELECT ver FROM rowcols_dirty WHERE kind='g' AND key='deb1'),0),
 COALESCE((SELECT ver FROM memo_ver WHERE key='deb1' AND kind='finding_groups'),0),
 COALESCE((SELECT ver FROM memo_ver WHERE key='deb1' AND kind='finding_group_counts'),0),
 COALESCE((SELECT ver FROM memo_ver WHERE key='deb1' AND kind='funnel_units'),0)`).Scan(&n[0], &n[1], &n[2], &n[3]); err != nil {
			t.Fatal(err)
		}
		return n
	}
	verBefore := dirty(db)
	// the four triggers as the schema of 0206 defines them: 0207 drops them and must create the same ones
	triggersBefore := rewriteTriggers(t, db)
	count := func(q string) (n int) {
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	// The migration is checked before Open runs on the rows: a start builds some derived tables again,
	// which would hide a missing statement.
	apply0207(t, db)
	for i, n := range dirty(db) {
		if n <= verBefore[i] {
			t.Errorf("write counter %d of the rewritten host did not move: %d, before %d", i, n, verBefore[i])
		}
	}
	for name, got := range rewriteTriggers(t, db) {
		if got != triggersBefore[name] {
			t.Errorf("trigger %s after 0207:\n%s\nbefore:\n%s", name, got, triggersBefore[name])
		}
	}
	// host_events of kind rollout keeps its text
	if n := count(`SELECT COUNT(*) FROM host_events WHERE kind='rollout' AND a='deb'`); n != 1 {
		t.Errorf("rollout event changed: %d", n)
	}
	if _, err := db.Exec(`DELETE FROM host_events WHERE kind='rollout'`); err != nil {
		t.Fatal(err)
	}
	assertNoDebValues(t, db, "after 0207")
	if n := count(`SELECT COUNT(*) FROM header_store`); n != 0 {
		t.Errorf("header_store keeps %d rows", n)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM findings WHERE ecosystem='os'`:                 3,
		`SELECT COUNT(*) FROM finding_groups WHERE ecosystem='os'`:           1,
		`SELECT COUNT(*) FROM finding_groups WHERE ecosystem='pypi'`:         1,
		`SELECT COUNT(*) FROM finding_group_counts WHERE ecosystem='os'`:     1,
		`SELECT COUNT(*) FROM funnel_units WHERE ecosystem='os'`:             1,
		`SELECT COUNT(*) FROM package_vuln WHERE kind='os'`:                  1,
		`SELECT COUNT(*) FROM package_scope_stats WHERE kind='os'`:           1,
		`SELECT COUNT(*) FROM package_scope_meta WHERE kinds='["os","npm"]'`: 1,
		`SELECT COUNT(*) FROM findings WHERE ecosystem='pypi'`:               3,
		`SELECT COUNT(*) FROM finding_group_status WHERE ecosystem='pypi'`:   3,
		`SELECT COUNT(*) FROM pkg_changes WHERE kind='npm'`:                  1,
		`SELECT COUNT(*) FROM image_findings WHERE ecosystem='os'`:           1,
		`SELECT COUNT(*) FROM image_findings WHERE ecosystem='npm'`:          1,
		`SELECT COUNT(*) FROM package_stats_meta WHERE kinds='["os","npm"]'`: 1,
	} {
		if n := count(q); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("start after the upgrade: %v", err)
	}
	defer s.Close()
	// the triggers that were dropped for the rewrite are back, as in a new database
	fresh, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if got, want := schemaObjects(t, s.db), schemaObjects(t, fresh.db); !slices.Equal(got, want) {
		t.Errorf("indexes and triggers after the upgrade differ from a new database:\n%q\n%q", got, want)
	}
	if _, err := s.db.Exec(`INSERT INTO findings(host,vuln_id,pkg,installed,severity,status) VALUES('deb1','CVE-9','p','1','LOW','affected')`); err == nil {
		t.Error("a findings row without an ecosystem was accepted")
	}
	// a rescan of a migrated host replaces the migrated OS finding, it does not add a second one
	if err := s.SaveScan(ctx, "deb1", "h", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM findings WHERE host='deb1' AND ecosystem='os'`); n != 1 {
		t.Errorf("OS findings of deb1 after the rescan = %d, want 1", n)
	}
}

// A language result that an older version stored with the ecosystem "os" does not stop the migration and
// does not become an OS finding, also when an OS row has the same key.
func TestMigrate0207KeepsLanguageOSRows(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0206_match_coverage.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	insertRow(t, db, "hosts", map[string]any{"name": "a", "zabbix_id": "a", "os_id": "debian", "updated_at": "2026-12-01T00:00:00Z"})
	for _, eco := range []string{"deb", "os"} {
		insertRow(t, db, "findings", map[string]any{"host": "a", "ecosystem": eco, "pkg": "p", "installed": "1", "vuln_id": "CVE-1", "severity": "HIGH", "status": "affected"})
		insertRow(t, db, "finding_groups", map[string]any{"host": "a", "ecosystem": eco, "vuln_id": "CVE-1", "pkg": "p", "installed": "1"})
		insertRow(t, db, "finding_group_counts", map[string]any{"host": "a", "ecosystem": eco, "n": 1})
		insertRow(t, db, "finding_group_status", map[string]any{"host": "a", "ecosystem": eco, "status": "affected", "n": 1})
		insertRow(t, db, "funnel_units", map[string]any{"host": "a", "ecosystem": eco, "pkg": "p", "ver": "1"})
		insertRow(t, db, "finding_life", map[string]any{"host_id": 1, "ecosystem": eco, "vuln_id": "CVE-1", "gs": "p", "pkg": "p"})
	}
	insertRow(t, db, "image_findings", map[string]any{"digest": "d", "pkg": "q", "installed": "1", "vuln_id": "CVE-1", "ecosystem": "os"})
	for _, kind := range []string{"dpkg", "os"} {
		insertRow(t, db, "package_vuln", map[string]any{"scope": "*", "kind": kind, "name": "p"})
	}
	// checked before Open: a start builds derived tables such as funnel_units again
	apply0207(t, db)
	count := func(q string, args ...any) (n int) {
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	for _, table := range []string{"findings", "finding_groups", "finding_group_counts", "finding_group_status", "funnel_units", "finding_life"} {
		for _, eco := range []string{"os", "lang-os"} {
			if n := count(`SELECT COUNT(*) FROM `+table+` WHERE ecosystem=?`, eco); n != 1 {
				t.Errorf("%s: %d rows of ecosystem %s, want 1", table, n, eco)
			}
		}
	}
	if n := count(`SELECT COUNT(*) FROM image_findings WHERE ecosystem='lang-os'`); n != 1 {
		t.Errorf("image_findings lang-os = %d, want 1", n)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("start after the upgrade: %v", err)
	}
	_ = s.Close()
}

// The output names of the OS packages are accepted back as the package kind.
func TestCanonicalPackageKindTakesOutputNames(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"os", "dpkg", "deb", "rpm", "apk", "pacman"} {
		if got := CanonicalPackageKind(in); got != PackageKindOS {
			t.Errorf("%q -> %q, want os", in, got)
		}
	}
	for _, in := range []string{"", "npm", "pypi", "lang"} {
		if got := CanonicalPackageKind(in); got != in {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

// A vendor-repository finding (nvd-cpe) is a finding of an OS package: the history of the OS package lists it.
func TestHistoryPackageLivesIncludeThirdParty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.s.SetHistory(HistoryOptions{Enabled: true})
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "a", PackagesAt: *e.clock,
		OS: inventory.OS{ID: "debian", Version: "12"}, Packages: []inventory.Package{pkg("docker-ce", "1", "docker-ce")}}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a")
	if err := e.s.SaveThirdPartyFindings(ctx, []Finding{{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-3", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]int{PackageKindOS: 1, "": 1, "npm": 0} {
		ls, n, err := e.s.HistoryPackageLives(ctx, AllScope, "docker-ce", kind, e.clock.Unix(), "cve", false, 50, 0)
		if err != nil || n != want || len(ls) != want {
			t.Errorf("kind %q: %+v (total %d) %v, want %d lives", kind, ls, n, err, want)
		}
	}
}

// The CVE history of a package keeps to its kind: an OS package and an npm package of one name are
// two packages. Without a kind every life is listed.
func TestHistoryPackageLivesByKind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.s.SetHistory(HistoryOptions{Enabled: true})
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "a", PackagesAt: *e.clock,
		OS: inventory.OS{ID: "debian", Version: "12"}, Packages: []inventory.Package{pkg("x", "1", "x")}}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a", Finding{Pkg: "x", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}, langFnd("npm", "x", "CVE-2", ""))
	for kind, want := range map[string][]string{"os": {"CVE-1"}, "npm": {"CVE-2"}, "": {"CVE-1", "CVE-2"}} {
		ls, n, err := e.s.HistoryPackageLives(ctx, AllScope, "x", kind, e.clock.Unix(), "cve", false, 50, 0)
		var got []string
		for _, l := range ls {
			got = append(got, l.Vuln)
		}
		if err != nil || n != len(want) || !slices.Equal(got, want) {
			t.Errorf("kind %q: %v (total %d) %v, want %v", kind, got, n, err, want)
		}
	}
}

// A host whose last scan failed keeps findings that may be from before an OS change: their format is
// not named.
func TestHostPackageFormatUnknownAfterFailedScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "a", OS: inventory.OS{ID: "alma", Version: "9"}}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a", fnd("CVE-1", "HIGH", ""))
	if _, err := e.s.db.Exec(`UPDATE scan_state SET ok=0 WHERE host='a'`); err != nil {
		t.Fatal(err)
	}
	f, err := e.s.HostPackageFormatsScoped(ctx, AllScope, []string{"a"})
	if err != nil || f["a"] != EcoOS {
		t.Errorf("format %v %v, want os", f, err)
	}
}
