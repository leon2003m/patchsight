package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// The read of the reviews for one host reaches that host in every arm of the links: it does not build the links of
// the whole fleet.
func TestHostReviewReadQueryPlan(t *testing.T) {
	t.Parallel()
	s, ctx := open(t), context.Background()
	bigHost(t, s, 500)
	s.Optimize(ctx)
	for name, sc := range map[string]Scope{"all": AllScope.only("big"), "tenant": TenantScope("t1").only("big")} {
		query := silencedSQL(hostLinksSQL(sc), linkedAssetsSQL)
		rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, append([]any{ReviewNotAffected, ReviewMitigated, sc.json()}, sc.with()...)...)
		if err != nil {
			t.Fatal(name, err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(plan, "\n")
		// l: language programs, m: held links, unmanaged and kmod_modules: the confirmed software
		for _, tb := range []string{"l", "m", "unmanaged", "kmod_modules"} {
			found := false
			for _, d := range plan {
				if strings.HasPrefix(d, "SCAN "+tb+" ") || d == "SCAN "+tb {
					t.Errorf("%s: full scan: %s\n%s", name, d, all)
				}
				found = found || strings.HasPrefix(d, "SEARCH "+tb+" ") && strings.Contains(d, "host=?")
			}
			if !found {
				t.Errorf("%s: the host condition does not reach %s\n%s", name, tb, all)
			}
		}
		if n := strings.Count(all, "MATERIALIZE links"); n > 1 {
			t.Errorf("%s: links built %d times\n%s", name, n, all)
		}
	}
}

// Migration 0211 withdraws the apt version that an older release wrote into vendor-repository findings, also in the
// derived counts. Inferred fixes of OS findings stay.
func TestMigrationClearsInferredFixOfNVDCPE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	bigHost(t, s, 10)
	for _, q := range []string{
		// what the old update left: a vendor-repository finding and an OS finding with an inferred fix
		`UPDATE findings SET ecosystem='nvd-cpe', fixed_version='9', fix_inferred=1 WHERE host='big' AND pkg='pkg00000'`,
		`UPDATE findings SET fixed_version='9', fix_inferred=1 WHERE host='big' AND pkg='pkg00002'`,
		`DELETE FROM schema_migrations WHERE name='0211_nvdcpe_fix_flags.sql'`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.refreshGroupsAndSummary(ctx, tx, `host='big'`); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshRollups(ctx, tx, []string{"big"}, partFind|partSplit|partPkg); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, c := range []struct {
		table, pkg, fixed string
	}{{"findings", "pkg00000", ""}, {"finding_groups", "pkg00000", ""}, {"findings", "pkg00002", "9"}, {"finding_groups", "pkg00002", "9"}} {
		var fixed string
		if err := s.db.QueryRow(`SELECT fixed_version FROM ` + c.table + ` WHERE host='big' AND pkg='` + c.pkg + `'`).Scan(&fixed); err != nil && err != sql.ErrNoRows {
			t.Fatal(err)
		} else if err != nil || fixed != c.fixed {
			t.Errorf("%s %s: fixed %q (%v), want %q", c.table, c.pkg, fixed, err, c.fixed)
		}
	}
	var flagged int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings WHERE ecosystem='nvd-cpe' AND fix_inferred>0`).Scan(&flagged); err != nil || flagged != 0 {
		t.Errorf("flags left: %d %v", flagged, err)
	}
	verifyAggregates(t, s, "after the repair")
}
