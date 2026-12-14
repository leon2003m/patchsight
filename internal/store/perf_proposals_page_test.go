package store

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestPerfProposalsPage times RankedProposalsPageScoped on a private copy of a database (PW_PERF_SCALE_DB)
// after it added PW_PERF_PROPOSALS open proposals with stored ranks (default 20000), for every sort and the
// default rank order, all hosts and one tenant. The copy is not valid afterwards.
func TestPerfProposalsPage(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	n := 20000
	if v := os.Getenv("PW_PERF_PROPOSALS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	if _, err := w.db.ExecContext(ctx, `UPDATE hosts SET tenant_id=CASE WHEN rowid%3=0 THEN 'b' ELSE 'a' END`); err != nil {
		t.Fatal(err)
	}
	var have int
	_ = w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_list`).Scan(&have)
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := have; i < n; i++ {
		ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Minute).Format(time.RFC3339Nano)
		host := fmt.Sprintf("h%d", i)
		res, err := tx.ExecContext(ctx, `INSERT INTO proposals(host,template,state,targets,target_hash,created_at,updated_at) VALUES (?,?,?,?,?,?,?)`,
			host, "t", "open", "[]", "h", ts, ts)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		if _, err := tx.ExecContext(ctx, `INSERT INTO proposal_rank(proposal_id,bucket,kev,kev_targets,tier_rank,exposure,tier_targets,remote_unauth,epss,sev,fix_clear,disruption,cve_count,keys_json,fix,tier)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'{}','fix','T1')`, id, i%3, i%2, i%5, i%4, i%3, i%7, i%2, i%100, i%5, i%2, i%3, i%9); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO hosts(name,tenant_id) VALUES (?,?)`, host, []string{"a", "b"}[i%2]); err != nil {
			t.Logf("host: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	st, err := OpenReadPool(w, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, sc := range map[string]Scope{"all": AllScope, "tenant a": TenantScope("a")} {
		for _, sort := range []string{"", RankSortState, RankSortHost, RankSortFix, RankSortCVEs, RankSortTier, RankSortUpdated} {
			var ds []time.Duration
			var total int
			for i := 0; i < 5; i++ {
				t0 := time.Now()
				_, tt, err := st.RankedProposalsPageScoped(ctx, sc, RankQuery{Sort: sort, Limit: 25})
				if err != nil {
					t.Fatal(err)
				}
				total = tt
				ds = append(ds, time.Since(t0))
			}
			slices.Sort(ds)
			t.Logf("scope all=%v sort=%-8q total=%d median=%s", sc.All, sort, total, ds[2].Round(time.Millisecond))
		}
	}
}
