package scalegen

// SeedHistory writes months of synthetic patch history straight into the
// history tables (docs/HISTORY-DESIGN.md), on top of a fleet that Build created
// with history enabled. It does not replay imports: closed lives, package
// changes, host events, retired image digests with their lives, container
// deployment chains and the daily snapshots are generated per table and made
// consistent with the current state, so VerifyHistory passes on the result.
//
// Shape (the assumptions of design section 1, scaled to the fleet): per host
// about 100 finding lives opened and closed per month (fewer on a small host)
// and 40 package changes per week; every image repository replaces its digest
// 6 to 18 times in 24 months (about every other month per digest... one in two
// per month at the design's rate), each retired digest keeps a copy of the
// findings of its successor; containers follow their repository's digest chain.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strconv"
	"time"

	"patchsight/internal/store"
)

type seedLifeKey struct {
	eco, vuln, gs, pkg, installed, fixedVersion string
	sev, tier                                   int
}

type seedHost struct {
	id        int64
	name      string
	firstSeen int64
	open      map[seedLifeKey]int64 // key -> opened_at of its open life
	pkgs      [][2]string           // name, source
}

type seedCtr struct {
	hostID, digestID int64
	container        string
}

func seedVer(r *rand.Rand, v int) string {
	return fmt.Sprintf("1.%d.%d-1+deb12u%d", r.Intn(9), r.Intn(31), v)
}

func expo(r *rand.Rand, mean float64) float64 { return -math.Log(1-r.Float64()) * mean }

// SeedHistory: see the file comment. months is the length of the history;
// the generator keeps 5 days inside the retention window.
func SeedHistory(ctx context.Context, st *store.Store, m *Meta, months int, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	r := rand.New(rand.NewSource(m.Spec.Seed + 77)) // #nosec G404 -- reproducible fixture
	now := time.Now().Unix()
	days := int64(months*30 - 5)
	start := now - days*86400
	today := now / 86400
	phase := func(name string, f func() error) error {
		t := time.Now()
		if err := f(); err != nil {
			return fmt.Errorf("history seed %s: %w", name, err)
		}
		d := time.Since(t)
		m.Timings["history: "+name] = d
		logf("history seed: %-34s %v", name, d.Round(time.Millisecond))
		return nil
	}

	// The snapshot of today (the real current state) comes from the store; the
	// past days are derived from it below.
	if err := phase("today's daily snapshot", func() error { _, err := st.SnapshotDaily(ctx); return err }); err != nil {
		return err
	}

	var hosts []*seedHost
	byID := map[int64]*seedHost{}
	if err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, name FROM hist_hosts ORDER BY id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			h := &seedHost{open: map[seedLifeKey]int64{}}
			if err := rows.Scan(&h.id, &h.name); err != nil {
				return err
			}
			hosts = append(hosts, h)
			byID[h.id] = h
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	if len(hosts) == 0 {
		return errors.New("history seed: no hosts (was the fleet built with history enabled?)")
	}

	// 1. Host dimension: first_seen, first scan, baseline event, recording start;
	// the open lives move back in time.
	if err := phase("hosts: first_seen, open lives back in time", func() error {
		return st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
			for _, h := range hosts {
				h.firstSeen = start
				if r.Float64() < 0.15 {
					h.firstSeen = start + int64(r.Float64()*float64(days)*86400*0.6)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE hist_hosts SET first_seen=?, first_scan_at=? WHERE id=?`, h.firstSeen, h.firstSeen+1800, h.id); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE host_events SET at=? WHERE host_id=? AND kind='baseline'`, h.firstSeen, h.id); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO history_state(k, v) VALUES ('recording_since', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(start, 10)); err != nil {
				return err
			}
			// The open lives were opened when the build ran; spread them over the past
			// (recent ones are more common), after the host's first scan.
			if _, err := tx.ExecContext(ctx, `UPDATE finding_life SET opened_at = ?1 - CAST(
 ((finding_life.id * 2654435761) % 10007) / 10007.0 * ((finding_life.id * 40503) % 9973) / 9973.0 * (?1 - h.first_scan_at - 7200) AS INTEGER)
 FROM hist_hosts h WHERE h.id = finding_life.host_id AND finding_life.closed_at IS NULL`, now); err != nil {
				return err
			}
			// A fix is often not there when the life opens: for 40% of the fixable lives it
			// appears later (the age of the fix is then smaller than the age of the life, biased to
			// recent fixes), and for 20% the tier changes after the fix (the SLA clock restarts).
			// So the fix ages range from minutes to the whole recording, around the 7/30/90-day limits.
			if _, err := tx.ExecContext(ctx, `UPDATE finding_life SET opened_after = opened_at - 1800, present_since = opened_at - 600 * (id % 100), tier_at = opened_at,
 fix_at = CASE WHEN fix_at IS NULL THEN NULL WHEN id % 10 < 4 THEN opened_at + CAST(((id * 7919) % 1000) / 1000.0 * ((id * 104729) % 1000) / 1000.0 * MAX(0, ?1 - opened_at - 3600) AS INTEGER) ELSE opened_at END
 WHERE closed_at IS NULL`, now); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE finding_life SET tier_at = fix_at + CAST(((id * 15485863) % 1000) / 1000.0 * MAX(0, ?1 - fix_at - 3600) AS INTEGER)
 WHERE closed_at IS NULL AND fix_at IS NOT NULL AND id % 5 = 0 AND ?1 - fix_at > 7200`, now)
			return err
		})
	}); err != nil {
		return err
	}

	// Read what the generators need (after the open lives moved).
	var pool []seedLifeKey
	var ctrs []seedCtr
	digRepo := map[int64]string{}
	var digIDs []int64
	if err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, fixed_version, id, opened_at FROM finding_life WHERE closed_at IS NULL`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hid, id, op int64
			var k seedLifeKey
			if err := rows.Scan(&hid, &k.eco, &k.vuln, &k.gs, &k.pkg, &k.installed, &k.sev, &k.tier, &k.fixedVersion, &id, &op); err != nil {
				return err
			}
			if h := byID[hid]; h != nil {
				h.open[k] = op
			}
			if id%6 == 0 && len(pool) < 250000 {
				pool = append(pool, k)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, `SELECT h.id, p.name, p.source_name FROM packages p JOIN hist_hosts h ON h.name = p.host`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hid int64
			var n, s string
			if err := rows.Scan(&hid, &n, &s); err != nil {
				return err
			}
			if h := byID[hid]; h != nil {
				h.pkgs = append(h.pkgs, [2]string{n, s})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, `SELECT h.id, c.name, d.id, d.repo FROM containers c JOIN hist_hosts h ON h.name = c.host JOIN hist_digests d ON d.digest = c.image_digest
 WHERE c.image_digest <> '' ORDER BY h.id, c.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c seedCtr
			var repo string
			if err := rows.Scan(&c.hostID, &c.container, &c.digestID, &repo); err != nil {
				return err
			}
			ctrs = append(ctrs, c)
			if _, ok := digRepo[c.digestID]; !ok {
				digRepo[c.digestID] = repo
				digIDs = append(digIDs, c.digestID)
			}
		}
		return rows.Err()
	}); err != nil {
		return err
	}

	// 2. Closed finding lives and the package changes that fixed them, plus the
	// background package changes (about 40 per host and week) and host events.
	var lives, changes, events int
	nextChange := int64(0)
	if err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM pkg_changes`).Scan(&nextChange)
	}); err != nil {
		return err
	}
	if err := phase("closed lives, package changes, events", func() error {
		const batch = 100
		for i := 0; i < len(hosts); i += batch {
			end := min(i+batch, len(hosts))
			if err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
				lifeIns, err := tx.PrepareContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at,
 opened_at, opened_after, present_since, closed_at, closed_after, reason, pkg_change_id, approval_id, fixed_to, flags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?)`)
				if err != nil {
					return err
				}
				defer func() { _ = lifeIns.Close() }()
				chgIns, err := tx.PrepareContext(ctx, `INSERT INTO pkg_changes(id, host_id, kind, name, arch, source_name, old_version, new_version, observed_at, window_from, window_to,
 approval_id, link, after_gap, fixed_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,0,0,0,?)`)
				if err != nil {
					return err
				}
				defer func() { _ = chgIns.Close() }()
				evIns, err := tx.PrepareContext(ctx, `INSERT INTO host_events(host_id, at, until_at, kind, a, b) VALUES (?,?,?,?,?,?)`)
				if err != nil {
					return err
				}
				defer func() { _ = evIns.Close() }()
				for _, h := range hosts[i:end] {
					nl, nc, ne, err := seedHostHistory(ctx, r, h, pool, now, days, lifeIns, chgIns, evIns, &nextChange)
					if err != nil {
						return err
					}
					lives, changes, events = lives+nl, changes+nc, events+ne
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	logf("history seed: %d closed lives, %d package changes, %d host events", lives, changes, events)

	// 3. Image digests: a chain per repository, deployments along the chain, the
	// lives of each retired digest copied from its successor.
	if err := phase("image digests, lives, deployments", func() error { return seedImages(ctx, st, r, hosts, ctrs, digRepo, digIDs, start, now, logf) }); err != nil {
		return err
	}

	// 4. Daily snapshots for the past days, derived from today's.
	if err := phase("daily_host_counts, daily_counts", func() error {
		return st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
			thin := today - 395
			dayCTE := `WITH RECURSIVE d(day) AS (SELECT ?1 UNION ALL SELECT day + 1 FROM d WHERE day < ?2 - 1)
 , dd(day) AS (SELECT day FROM d WHERE day >= ?3 OR (day + 3) % 7 = 0) `
			if _, err := tx.ExecContext(ctx, dayCTE+`INSERT INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n)
 SELECT dd.day, h.host_id, h.loc, h.tier_rank, h.sevrank, h.hasfix,
  MAX(1, CAST(h.n * (0.55 + 0.45 * (dd.day - ?1) * 1.0 / (?2 - ?1)) * (0.9 + 0.2 * ((h.host_id * 131 + dd.day * 17 + h.sevrank * 7 + h.tier_rank) % 100) / 100.0) AS INTEGER))
 FROM daily_host_counts h JOIN dd ON 1 = 1 JOIN hist_hosts x ON x.id = h.host_id AND dd.day >= x.first_seen / 86400
 WHERE h.day = ?2`, start/86400, today, thin); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO daily_counts(day, sc, loc, tier_rank, sevrank, hasfix, n)
 SELECT day, '*', loc, tier_rank, sevrank, hasfix, SUM(n) FROM daily_host_counts WHERE day < ?1 GROUP BY day, loc, tier_rank, sevrank, hasfix`, today); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO daily_counts(day, sc, loc, tier_rank, sevrank, hasfix, n)
 SELECT c.day, x.tenant_id, c.loc, c.tier_rank, c.sevrank, c.hasfix, SUM(c.n) FROM daily_host_counts c JOIN hist_hosts x ON x.id = c.host_id
 WHERE c.day < ?1 AND x.tenant_id <> '' GROUP BY c.day, x.tenant_id, c.loc, c.tier_rank, c.sevrank, c.hasfix`, today)
			return err
		})
	}); err != nil {
		return err
	}
	if err := phase("daily_host_activity recount", func() error { return st.HistoryRecountActivity(ctx) }); err != nil {
		return err
	}
	return nil
}

// seedHostHistory writes the closed lives, package changes and events of one host.
func seedHostHistory(ctx context.Context, r *rand.Rand, h *seedHost, pool []seedLifeKey, now, days int64,
	lifeIns, chgIns, evIns *sql.Stmt, nextChange *int64) (lives, changes, events int, err error) {
	from := h.firstSeen + 3600
	span := float64(now - 2*86400 - from)
	if span < 86400 {
		return lives, changes, events, err
	}
	// Key pool: the host's open keys plus about half as many keys of other hosts.
	type pk struct {
		k     seedLifeKey
		limit int64 // closed lives must end before this
	}
	var keys []pk
	seen := map[[3]string]bool{}
	for k, op := range h.open {
		keys = append(keys, pk{k, op})
		seen[[3]string{k.eco, k.vuln, k.gs}] = true
	}
	sort.Slice(keys, func(i, j int) bool { // map order is random: keep the fixture reproducible
		a, b := keys[i].k, keys[j].k
		if a.vuln != b.vuln {
			return a.vuln < b.vuln
		}
		return a.gs < b.gs
	})
	for n := len(h.open) / 2; n > 0 && len(pool) > 0; n-- {
		k := pool[r.Intn(len(pool))]
		if seen[[3]string{k.eco, k.vuln, k.gs}] {
			continue
		}
		seen[[3]string{k.eco, k.vuln, k.gs}] = true
		keys = append(keys, pk{k, now - 2*86400})
	}
	perMonth := math.Max(5, math.Min(100, float64(len(h.open))/8))
	target := perMonth * float64(days) / 30 * span / float64(days*86400)
	const durMean = 27 * 86400.0
	gapMean := math.Max(86400, span*float64(len(keys))/math.Max(target, 1)-durMean)
	for _, e := range keys {
		t := float64(from) + expo(r, gapMean/2)
		prevClosed := int64(0)
		for {
			opened := int64(t)
			closed := opened + int64(expo(r, durMean)) + 3600
			if closed > e.limit-3600 {
				break
			}
			reason, chg, fixedTo := 3, sql.NullInt64{}, sql.NullInt64{}
			switch x := r.Float64(); {
			case x < 0.62:
				reason = 1
			case x < 0.70:
				reason = 2
			}
			if reason != 3 {
				*nextChange++
				id := *nextChange
				newV, fc := seedVer(r, 2+r.Intn(4)), 0
				if reason == 1 {
					fc = 1
				} else {
					newV = ""
				}
				if _, err = chgIns.ExecContext(ctx, id, h.id, store.EcoOS, e.k.pkg, "amd64", e.k.gs, e.k.installed+"~", newV, closed, closed-3600, closed, fc); err != nil {
					return lives, changes, events, err
				}
				changes++
				chg, fixedTo = sql.NullInt64{Int64: id, Valid: true}, sql.NullInt64{Int64: closed, Valid: true}
			}
			var fixAt sql.NullInt64
			if e.k.fixedVersion != "" {
				fixAt = sql.NullInt64{Int64: opened, Valid: true}
			}
			// A life that opens less than a week after the last close of the same key is a reopened life.
			flags := 0
			if prevClosed != 0 && opened-prevClosed < 7*86400 {
				flags = 2 // lifeFlagReopened (internal/store)
			}
			if _, err = lifeIns.ExecContext(ctx, h.id, e.k.eco, e.k.vuln, e.k.gs, e.k.pkg, e.k.installed, e.k.sev, e.k.tier, opened, e.k.fixedVersion, fixAt,
				opened, opened-1800, opened-600*int64(r.Intn(100)), closed, closed-3600, reason, chg, fixedTo, flags); err != nil {
				return lives, changes, events, err
			}
			lives++
			prevClosed = closed
			if r.Float64() < 0.06 { // some keys come back within days
				t = float64(closed) + 86400 + r.Float64()*5*86400
			} else {
				t = float64(closed) + expo(r, gapMean)
			}
		}
	}
	// Background package changes: about 40 per week, minus the fixes written above.
	weeks := span / (7 * 86400)
	for n := int(40*weeks) - changes; n > 0; n-- {
		name, src := "libx"+strconv.Itoa(r.Intn(500)), ""
		if len(h.pkgs) > 0 {
			p := h.pkgs[r.Intn(len(h.pkgs))]
			name, src = p[0], p[1]
		}
		kind := store.EcoOS
		if x := r.Intn(20); x == 0 {
			kind = "pypi"
		} else if x == 1 {
			kind = "npm"
		}
		at := from + int64(r.Float64()*span)
		oldV, newV := seedVer(r, r.Intn(5)), seedVer(r, 5+r.Intn(5))
		switch x := r.Intn(40); {
		case x == 0:
			oldV = ""
		case x == 1:
			newV = ""
		}
		*nextChange++
		if _, err = chgIns.ExecContext(ctx, *nextChange, h.id, kind, name, "amd64", src, oldV, newV, at, at-3600, at, 0); err != nil {
			return lives, changes, events, err
		}
		changes++
	}
	// Events: closed inventory and scan gaps, reboots, one OS change.
	ev := func(kind, a, b string, at, until int64) error {
		var u sql.NullInt64
		if until > 0 {
			u = sql.NullInt64{Int64: until, Valid: true}
		}
		_, e := evIns.ExecContext(ctx, h.id, at, u, kind, a, b)
		events++
		return e
	}
	for i := 0; i < int(6*float64(days)/720)+1; i++ {
		at := from + int64(r.Float64()*span*0.98)
		if err = ev("gap_inventory", store.EcoOS, strconv.FormatInt(at-3600, 10), at, at+3*3600+int64(r.Intn(40*3600))); err != nil {
			return lives, changes, events, err
		}
	}
	for i := 0; i < int(4*float64(days)/720)+1; i++ {
		at := from + int64(r.Float64()*span*0.98)
		if err = ev("gap_scan", "scan failed", "", at, at+3600+int64(r.Intn(20*3600))); err != nil {
			return lives, changes, events, err
		}
	}
	for i := 0; i < int(10*float64(days)/720)+1; i++ {
		at := from + int64(r.Float64()*span*0.98)
		if err = ev("reboot_on", "", "", at, 0); err != nil {
			return lives, changes, events, err
		}
		if err = ev("reboot_off", "", "", at+3600*int64(1+r.Intn(30)), 0); err != nil {
			return lives, changes, events, err
		}
	}
	err = ev("os", "Debian GNU/Linux 11", "Debian GNU/Linux 12", from+int64(r.Float64()*span), 0)
	return lives, changes, events, err
}
