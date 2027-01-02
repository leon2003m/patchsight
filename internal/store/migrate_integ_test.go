package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// insertRow inserts a row into table: the columns in set get their value, every other
// column that is NOT NULL and has no default gets ” (text) or 0 (integer).
func insertRow(t *testing.T, db *sql.DB, table string, set map[string]any) {
	t.Helper()
	rows, err := db.Query(`SELECT name, type, "notnull", dflt_value, hidden FROM pragma_table_xinfo(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	var cols []string
	var args []any
	for rows.Next() {
		var name, typ string
		var nn, hidden int
		var dflt sql.NullString
		if err := rows.Scan(&name, &typ, &nn, &dflt, &hidden); err != nil {
			t.Fatal(err)
		}
		if hidden != 0 {
			continue
		}
		if v, ok := set[name]; ok {
			cols, args = append(cols, name), append(args, v)
		} else if nn == 1 && !dflt.Valid {
			cols = append(cols, name)
			if strings.EqualFold(typ, "INTEGER") {
				args = append(args, 0)
			} else {
				args = append(args, "")
			}
		}
	}
	_ = rows.Close()
	ph := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
	if _, err := db.Exec(`INSERT INTO `+table+`(`+strings.Join(cols, ",")+`) VALUES (`+ph+`)`, args...); err != nil {
		t.Fatalf("insert into %s: %v", table, err)
	}
}

func appliedMigrations(t *testing.T, s *Store, from string) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT name FROM schema_migrations WHERE name >= ? ORDER BY name`, from)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

var integMigrations = "0070_sort_side_data.sql 0071_container_seen.sql 0072_repair_container_deploy.sql 0073_tier_watch.sql 0074_rule_days_and_syscontainer_proposals.sql 0075_containers_stale.sql 0080_image_tier_stored.sql 0081_funnel_units.sql 0082_key_class_cells.sql 0090_funnel_act.sql 0100_repair_container_deploy_gap.sql 0110_funnel_images.sql 0120_rowcols_dirty.sql 0130_digest_state.sql 0131_out_of_distro_origin.sql 0133_sla_clock.sql 0134_sla_images.sql 0135_sla_sort_indexes.sql 0140_digest_act.sql 0141_hist_open_cache.sql 0142_memo_versions.sql 0143_il_sla_digest_first.sql 0145_image_life_run.sql 0147_pkg_last_good_orphans.sql 0148_harbor_missing_retry.sql 0149_crypto_inventory.sql 0150_crypto_libs_image_pkg_idx.sql 0151_crypto_source.sql 0152_firmware.sql 0153_asset_hardware.sql 0154_out_of_distro_source.sql 0155_digest_act_cve.sql 0160_arch_tracker.sql 0161_vendor_cve_not_found.sql 0162_local_image_pkgs.sql 0163_agent_bundle.sql 0164_unmanaged_confirmations.sql 0165_refresh_consecutive_failures.sql 0166_fix_inferred.sql 0167_image_finding_ecosystem.sql 0168_kmod.sql 0169_app_plugins.sql 0170_sandboxed_apps.sql 0171_unmanaged_kind_path.sql 0172_unreadable_paths.sql 0173_firmware_match.sql 0174_image_ref_scans.sql 0175_container_ref_ok.sql 0176_host_binding.sql 0177_vex_feed.sql 0178_item_cut_reasons.sql 0179_main_software.sql 0181_release_notes.sql 0182_package_vuln.sql 0184_list_orders.sql 0185_package_scope_stats.sql 0186_package_combo.sql 0187_header_store.sql 0188_list_sort_keys.sql 0189_list_paging_sql.sql 0190_no_agent_items.sql 0191_software_modules.sql 0193_unmanaged_class.sql 0194_module_asset_hosts.sql 0195_git_checkout_public_remote.sql 0196_llm_offline_retry.sql 0197_main_software_rejected.sql 0198_host_parks.sql 0199_container_image_version.sql 0200_third_party_matches.sql 0201_container_gap.sql 0202_upstream_wait.sql 0203_project_links.sql 0204_agent_bundle_wait.sql 0205_park_identity.sql 0206_match_coverage.sql 0207_os_ecosystem.sql 0208_root_helper.sql 0209_upstream_wait_index.sql 0210_third_party_suppressed.sql 0211_release_notes_truncated.sql"

// On an empty database the migrations 0070 to 0100 apply in order and the derived tables are consistent.
func TestIntegMigrationsOnEmptyDatabase(t *testing.T) {
	t.Parallel()
	s := open(t)
	if got := strings.Join(appliedMigrations(t, s, "0070"), " "); got != integMigrations {
		t.Fatalf("applied: %s", got)
	}
	verifyAggregates(t, s, "empty database")
	var v string
	if err := s.db.QueryRow(`SELECT v FROM summary_state WHERE k='vulns'`).Scan(&v); err != nil || v != "ok" {
		t.Fatalf("summary_state %q %v", v, err)
	}
}

// A database at schema 0069 with host findings (a normal host, a system container with kernel findings),
// image findings and a KEV entry: the four migrations apply in order, the summary is rebuilt once at
// start-up, every derived table is consistent, and a second start changes nothing.
func TestIntegMigrationsFrom0069(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0069_history_episode_fixed_tie.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []struct{ name, virt string }{{"host001.example.org", ""}, {"ct-07.example.org", "lxc"}} {
		insertRow(t, db, "hosts", map[string]any{"name": h.name, "zabbix_id": h.name, "virt_container": h.virt, "updated_at": "2026-11-01T00:00:00Z"})
		for _, f := range []struct{ pkg, src, id, fixed string }{
			{"openssl", "openssl", "CVE-2026-0001", ""},      // would be now, no fix, not KEV: watch
			{"openssl", "openssl", "CVE-2026-0002", ""},      // KEV, no fix: stays now
			{"openssl", "openssl", "CVE-2026-0003", "3.0.2"}, // now with a fix
			{"linux-image-6.1.0-18-amd64", "linux", "CVE-2026-9001", ""},
			{"linux-libc-dev", "linux", "CVE-2026-9002", "6.1.99"},
		} {
			insertRow(t, db, "findings", map[string]any{"host": h.name, "ecosystem": "deb", "vuln_id": f.id, "pkg": f.pkg, "installed": "1", "severity": "HIGH",
				"fixed_version": f.fixed, "status": "affected", "attack_vector": "network", "priv_required": "none", "impact": "code-exec", "remote_unauth": 1,
				"source_name": f.src, "source_version": "1", "first_seen": "2026-10-01T00:00:00Z", "last_seen": "2026-11-01T00:00:00Z", "gs": f.src, "gv": "1"})
		}
	}
	if _, err := db.Exec(`INSERT INTO kev(cve,date_added,ransomware) VALUES ('CVE-2026-0002','2026-01-01',0)`); err != nil {
		t.Fatal(err)
	}
	// the group rows that the release at 0069 wrote (kernel groups of the system container included)
	if _, err := db.Exec(`INSERT INTO finding_groups(` + findingGroupCols + `,sevrank,binaries,maxfix)
SELECT ` + findingGroupCols + `,1,pkg,fixed_version<>'' FROM findings GROUP BY host, ecosystem, vuln_id, gs, gv`); err != nil {
		t.Fatal(err)
	}
	// the search terms that the release at 0069 wrote when it saved the findings
	if _, err := db.Exec(`INSERT OR IGNORE INTO vuln_search_terms(vuln_id,term) SELECT vuln_id,vuln_id FROM findings UNION SELECT vuln_id,pkg FROM findings UNION SELECT vuln_id,source_name FROM findings WHERE source_name<>''`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE summary_state SET v='ok' WHERE k='vulns'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0069: %v", err)
	}
	if got := strings.Join(appliedMigrations(t, s, "0070"), " "); got != integMigrations {
		t.Fatalf("applied: %s", got)
	}
	verifyAggregates(t, s, "after the upgrade")
	var units int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM funnel_units`).Scan(&units); err != nil || units == 0 {
		t.Fatalf("funnel_units were not built at start-up: %d rows, %v", units, err)
	}
	groups := func(host, where string) int {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM finding_groups WHERE host=? AND `+where, host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range []struct {
		host, where string
		want        int
	}{
		{"host001.example.org", "tier_rank=3", 2}, {"host001.example.org", "tier_rank=0 AND kev=1", 1}, {"host001.example.org", "tier_rank=0 AND fixed_version<>''", 2},
		{"host001.example.org", "pkg GLOB 'linux-image-*'", 1},
		{"ct-07.example.org", "pkg GLOB 'linux-image-*'", 0}, {"ct-07.example.org", "tier_rank=3", 1}, {"ct-07.example.org", "1=1", 3},
	} {
		if n := groups(c.host, c.where); n != c.want {
			t.Errorf("%s with %s: %d groups, want %d", c.host, c.where, n, c.want)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM finding_groups WHERE vrank NOT BETWEEN 0 AND 5`).Scan(&n); err != nil || n != 0 {
		t.Errorf("vrank out of range: %d %v", n, err)
	}
	s.Close()

	// a second start applies nothing and rebuilds nothing
	db, err = sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	var before int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM cve_sort`); err != nil { // a rebuild would bring the rows back
		t.Fatal(err)
	}
	_ = db.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var after, sorts int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&after)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM cve_sort`).Scan(&sorts)
	if after != before || sorts != 0 {
		t.Errorf("second start: %d migrations (was %d), %d cve_sort rows (a rebuild ran)", after, before, sorts)
	}
}

// Migration 0072 is idempotent: running its text again inserts nothing.
func TestIntegMigration0072Idempotent(t *testing.T) {
	t.Parallel()
	s := open(t)
	body, err := migrationsFS.ReadFile("migrations/0072_repair_container_deploy.sql")
	if err != nil {
		t.Fatal(err)
	}
	count := func() string {
		var a, b, c int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM container_deploy`).Scan(&a)
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM hist_digests`).Scan(&b)
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM hist_digests WHERE retired_at IS NULL`).Scan(&c)
		return fmt.Sprint(a, b, c)
	}
	was := count()
	for i := 0; i < 2; i++ {
		if _, err := s.db.ExecContext(context.Background(), string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if count() != was {
		t.Errorf("rows changed: %s, was %s", count(), was)
	}
}

func TestIntegMigrationsPreserveParksAndRequireRematch(t *testing.T) {
	path := oldSchema(t, "0204_agent_bundle_wait.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// Before ID-based parking, a renamed host could have two park records.
	for _, row := range [][3]string{{"old", "1", "2026-01-01"}, {"new", "1", "2026-02-01"}, {"other", "2", "2026-03-01"}} {
		insertRow(t, db, "host_parks", map[string]any{"name": row[0], "zabbix_id": row[1], "parked_at": row[2] + "T00:00:00Z", "reason": "offline"})
	}
	// only a scan made since the history knows this Zabbix host behind the name gets its id
	for _, h := range [][3]any{{"same", "11", 1000}, {"reused", "12", 2000000000}} {
		insertRow(t, db, "hosts", map[string]any{"name": h[0], "zabbix_id": h[1]})
		insertRow(t, db, "hist_hosts", map[string]any{"name": h[0], "zabbix_id": h[1], "first_seen": h[2]})
	}
	for _, h := range []string{"same", "reused", "orphan"} {
		insertRow(t, db, "scan_state", map[string]any{"host": h, "last_ok_at": "2026-01-01T00:00:00Z", "ok": 1})
	}
	insertRow(t, db, "feed_state", map[string]any{"name": "nvd:a:acme:gate", "last_ok": "2026-12-25T00:00:00Z", "last_try": "2026-12-25T00:00:00Z", "ok": 1})
	insertRow(t, db, "third_party_matches", map[string]any{"host": "db", "name": "postgresql-17", "version": "17.4", "cpes": `["a:postgresql:postgresql"]`})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	parks, err := s.ParkedHostsScoped(context.Background(), AllScope)
	if err != nil || len(parks) != 2 || parks[0].Name != "new" || parks[0].Reason != "offline" || parks[1].ZabbixID != "2" {
		t.Fatalf("parks %+v %v", parks, err)
	}
	for host, want := range map[string]string{"same": "11", "reused": "", "orphan": ""} {
		var owner string
		if err := s.db.QueryRow(`SELECT zabbix_id FROM scan_state WHERE host=?`, host).Scan(&owner); err != nil || owner != want {
			t.Errorf("%s: scan owner %q %v, want %q", host, owner, err, want)
		}
	}
	var matched bool
	if err := s.db.QueryRow(`SELECT matched FROM third_party_matches WHERE host='db'`).Scan(&matched); err != nil || matched {
		t.Fatalf("legacy match certified: %v %v", matched, err)
	}
	var lastOK, lastTry string
	if err := s.db.QueryRow(`SELECT last_ok, last_try FROM feed_state WHERE name='nvd:a:acme:gate'`).Scan(&lastOK, &lastTry); err != nil ||
		!strings.HasPrefix(lastOK, "1970-") || lastTry != "" {
		t.Fatalf("legacy NVD cache trusted: %q %q %v", lastOK, lastTry, err)
	}
}
