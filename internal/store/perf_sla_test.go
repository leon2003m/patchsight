package store

import (
	"context"
	"database/sql"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPerfSLA times the SLA queries (counts, list pages, one host, one image) on a generated fleet that has
// a history (PW_PERF_SCALE_DB, a copy: opening it adds the 0134 index) and logs the query plans.
func TestPerfSLA(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen with a history")
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var lives int
	_ = st.db.QueryRow(`SELECT COUNT(*) FROM finding_life`).Scan(&lives)
	if lives == 0 { // a fleet without a history: build the lives from the findings, like the first start with [history] does
		st.SetHistory(HistoryOptions{Enabled: true})
		t0 := time.Now()
		if err := st.HistoryBackfillLives(ctx); err != nil {
			t.Fatal(err)
		}
		if err := st.HistoryBackfillImages(ctx); err != nil {
			t.Fatal(err)
		}
		t.Logf("backfill of the lives: %s", time.Since(t0).Round(time.Second))
	}
	var deploys int
	_ = st.db.QueryRow(`SELECT COUNT(*) FROM container_deploy`).Scan(&deploys)
	if deploys == 0 { // a fleet loaded without the history hooks: one open deployment per container
		if _, err := st.db.ExecContext(ctx, `INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after)
 SELECT h.id, c.name, d.id, c.image_ref, 1, 0 FROM containers c JOIN hist_hosts h ON h.name=c.host JOIN hist_digests d ON d.digest=c.image_digest WHERE c.image_digest<>''`); err != nil {
			t.Fatal(err)
		}
	}
	if a := os.Getenv("PW_PERF_SLA_AGE_DAYS"); a != "" { // age every life: the worst case, nearly all of them overdue
		n, err := strconv.Atoi(a)
		if err != nil {
			t.Fatal(err)
		}
		d := int64(n) * 86400
		for _, tbl := range []string{"finding_life", "image_life"} {
			if _, err := st.db.ExecContext(ctx, `UPDATE `+tbl+` SET opened_at=opened_at-?1, tier_at=tier_at-?1, fix_at=CASE WHEN fix_at IS NOT NULL THEN fix_at-?1 END`, d); err != nil { // #nosec G202 -- fixed table names
				t.Fatal(err)
			}
		}
	}
	var lo, hi int64
	_ = st.db.QueryRow(`SELECT MIN(fix_at), MAX(fix_at) FROM finding_life WHERE fix_at IS NOT NULL`).Scan(&lo, &hi)
	t.Logf("fix_at of the host lives: %s to %s", time.Unix(lo, 0).UTC().Format("2006-01-02"), time.Unix(hi, 0).UTC().Format("2006-01-02"))
	days := [SLATiers]int{7, 30, 90}
	med := func(name string, f func() error) {
		var ds []time.Duration
		for i := 0; i < 4; i++ {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(t0))
		}
		ds = ds[1:]
		for i := range ds {
			for j := i + 1; j < len(ds); j++ {
				if ds[j] < ds[i] {
					ds[i], ds[j] = ds[j], ds[i]
				}
			}
		}
		t.Logf("%-52s %s", name, ds[1].Round(time.Millisecond))
	}
	var host, digest string
	_ = st.db.QueryRow(`SELECT h.name FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id WHERE l.closed_at IS NULL GROUP BY h.name ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&host)
	_ = st.db.QueryRow(`SELECT d.digest FROM image_life l JOIN hist_digests d ON d.id=l.digest_id WHERE l.closed_at IS NULL AND d.retired_at IS NULL GROUP BY d.digest ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&digest)
	t.Logf("host %s image %s", host, digest)
	var o Overdue
	med("OverdueScoped hosts (counts)", func() (err error) { o, err = st.OverdueScoped(ctx, AllScope, days, 0); return })
	t.Logf("  host findings overdue: %+v", o)
	var oi Overdue
	med("OverdueImagesScoped (counts)", func() (err error) { oi, err = st.OverdueImagesScoped(ctx, AllScope, days); return })
	t.Logf("  image findings overdue: %+v", oi)
	med("HostOverdue (one host)", func() error { _, err := st.HostOverdue(ctx, AllScope, host, days); return err })
	med("HostOverdueImages (one host)", func() error { _, err := st.HostOverdueImages(ctx, AllScope, host, days); return err })
	if digest != "" {
		med("ImageOverdue (one image)", func() error { _, err := st.ImageOverdue(ctx, AllScope, digest, days); return err })
	}
	for _, src := range []string{OverdueHosts, OverdueImages} {
		for _, sort := range []string{"tier", "due", "cve", "where", "pkg", "fixed"} {
			for _, desc := range []bool{false, true} {
				f := OverdueFilter{Source: src, Tier: -1, Total: map[string]int{OverdueHosts: o.Total, OverdueImages: oi.Total}[src], Sort: sort, Desc: desc, Limit: 100, Offset: 200}
				med("list "+src+" sort="+sort+map[bool]string{false: " asc", true: " desc"}[desc]+" page 3", func() error {
					_, err := st.OverdueListScoped(ctx, AllScope, days, f)
					return err
				})
			}
		}
	}
	med("list hosts of one host, page 1", func() error {
		_, err := st.OverdueListScoped(ctx, AllScope, days, OverdueFilter{Source: OverdueHosts, Tier: -1, Host: host, Limit: 100})
		return err
	})
	if digest != "" {
		med("list images of one digest, page 1", func() error {
			_, err := st.OverdueListScoped(ctx, AllScope, days, OverdueFilter{Source: OverdueImages, Tier: -1, Digest: digest, Limit: 25})
			return err
		})
	}
	plan := func(name, q string, args []any) {
		rows, err := st.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			return
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			b.WriteString("\n    " + detail)
		}
		t.Logf("plan %s:%s", name, b.String())
	}
	args := st.slaArgs(AllScope, days)
	plan("host summary", slaSummarySQL(slaHostSrc(AllScope)), args)
	plan("image summary", slaSummarySQL(slaImageSrc(AllScope, "")), args)
	lf := OverdueFilter{Tier: -1, Sort: "due", Desc: true}
	la := st.slaArgs(AllScope, days, sql.Named("pwlimit", 100), sql.Named("pwoff", 0))
	plan("host list", slaListSQL(slaHostSrc(AllScope), lf, `l.vuln_id AS vuln, h.name AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed`, `JOIN hist_hosts h ON h.id=l.host_id`, `'', ''`), la)
	plan("image list", slaListSQL(slaImageSrc(AllScope, ""), lf, `l.vuln_id AS vuln, g.repo AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed, g.digest AS dg`, `JOIN hist_digests g ON g.id=l.digest_id`, `'', dg`), la)
	for _, key := range []string{"cve", "where", "pkg", "fixed"} {
		wf := OverdueFilter{walk: true, Tier: -1, Sort: key, Desc: true}
		plan("host list sort="+key, slaListSQL(slaHostSrc(AllScope), wf, `l.vuln_id AS vuln, h.name AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed`, `JOIN hist_hosts h ON h.id=l.host_id`, `'', ''`), la)
		plan("image list sort="+key, slaListSQL(slaImageSrc(AllScope, ""), wf, `l.vuln_id AS vuln, g.repo AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed, g.digest AS dg`, `JOIN hist_digests g ON g.id=l.digest_id`, `'', dg`), la)
	}
}
