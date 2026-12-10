package scalegen

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"

	"patchsight/internal/store"
)

// seedChain is the digest history of one image repository: Retired[j] ran from
// Times[j] to Times[j+1], the current digest from Times[len(Retired)] on.
type seedChain struct {
	cur     int64
	repo    string
	retired []int64
	times   []int64
}

// seedImages builds the digest chain of every current digest, the deployments
// along it (container_deploy is rebuilt for every container) and the lives of
// the retired digests, which are copies of their successor's lives with a few
// advisory changes. Retired digests keep open lives (retirement is hist_digests.retired_at).
func seedImages(ctx context.Context, st *store.Store, r *rand.Rand, hosts []*seedHost, ctrs []seedCtr, digRepo map[int64]string,
	digIDs []int64, start, now int64, logf func(string, ...any)) error {
	span := now - start - 5*86400
	hostFirst := map[int64]int64{}
	for _, h := range hosts {
		hostFirst[h.id] = h.firstSeen
	}
	chains := map[int64]*seedChain{}
	var firstRet, lastRet int64
	nRet := 0
	err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS seed_ret`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE seed_ret(digest_id INTEGER PRIMARY KEY, src INTEGER NOT NULL, first_scan INTEGER NOT NULL, retired_at INTEGER NOT NULL)`); err != nil {
			return err
		}
		digIns, err := tx.PrepareContext(ctx, `INSERT INTO hist_digests(digest, repo, first_seen, first_scan_at, scan_ok_at, retired_at) VALUES (?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer func() { _ = digIns.Close() }()
		retIns, err := tx.PrepareContext(ctx, `INSERT INTO seed_ret(digest_id, src, first_scan, retired_at) VALUES (?,?,?,?)`)
		if err != nil {
			return err
		}
		defer func() { _ = retIns.Close() }()
		trIns, err := tx.PrepareContext(ctx, `INSERT INTO image_transitions(from_digest_id, to_digest_id, fixed, introduced, computed_at) VALUES (?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer func() { _ = trIns.Close() }()
		counter := int64(0)
		for _, cur := range digIDs {
			k := 6 + r.Intn(13)
			ch := &seedChain{cur: cur, repo: digRepo[cur], times: make([]int64, k+1)}
			for j := 0; j <= k; j++ {
				ch.times[j] = start + int64((float64(j)+0.3+0.4*r.Float64())*float64(span)/float64(k+1))
			}
			prev := int64(0)
			for j := 0; j < k; j++ {
				counter++
				d := fmt.Sprintf("sha256:%064x", 0xdead00000000+counter)
				first := ch.times[j] + 3600
				retired := ch.times[j+1] + 3*86400
				res, err := digIns.ExecContext(ctx, d, ch.repo, ch.times[j], first, ch.times[j+1], retired)
				if err != nil {
					return err
				}
				id, _ := res.LastInsertId()
				ch.retired = append(ch.retired, id)
				if firstRet == 0 {
					firstRet = id
				}
				lastRet = id
				nRet++
				if _, err := retIns.ExecContext(ctx, id, cur, first, retired); err != nil {
					return err
				}
				if prev != 0 {
					if _, err := trIns.ExecContext(ctx, prev, id, r.Intn(60), r.Intn(15), ch.times[j]+3600); err != nil {
						return err
					}
				}
				prev = id
			}
			if prev != 0 {
				if _, err := trIns.ExecContext(ctx, prev, cur, r.Intn(60), r.Intn(15), ch.times[k]+3600); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET first_seen=?, first_scan_at=? WHERE id=?`, ch.times[k], ch.times[k]+3600, cur); err != nil {
				return err
			}
			chains[cur] = ch
		}
		// The current digests' initial lives were written when the build ran.
		_, err = tx.ExecContext(ctx, `UPDATE image_life SET opened_at = h.first_scan_at, tier_at = h.first_scan_at,
 fix_at = CASE WHEN image_life.fix_at IS NULL THEN NULL ELSE h.first_scan_at END
 FROM hist_digests h WHERE h.id = image_life.digest_id AND image_life.closed_at IS NULL AND image_life.initial = 1`)
		return err
	})
	if err != nil {
		return err
	}
	logf("history seed: %d retired digests", nRet)

	// Lives of the retired digests, set-based, in chunks of digests.
	const chunk = 4000
	rows := int64(0)
	for lo := firstRet; lo > 0 && lo <= lastRet; lo += chunk {
		hi := lo + chunk - 1
		err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `INSERT INTO image_life(digest_id, vuln_id, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at, opened_at, initial, closed_at, reason)
 SELECT r.digest_id, l.vuln_id, l.pkg, l.installed, l.sevrank, l.tier_rank, r.first_scan, l.fixed_version,
  CASE WHEN l.fixed_version = '' THEN NULL ELSE r.first_scan END, r.first_scan, 1,
  CASE WHEN (l.id * 7919 + r.digest_id * 104729) % 100 < 3 THEN MAX(r.first_scan, MIN(r.first_scan + 86400 * (1 + l.id % 20), r.retired_at)) END,
  CASE WHEN (l.id * 7919 + r.digest_id * 104729) % 100 < 3 THEN 3 END
 FROM seed_ret r JOIN image_life l ON l.digest_id = r.src AND l.closed_at IS NULL AND l.initial = 1
 WHERE r.digest_id BETWEEN ?1 AND ?2 AND (l.id * 2654435761 + r.digest_id * 40503) % 100 < 94`, lo, hi)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			rows += n
			// findings a later scan of the retired digest showed
			res, err = tx.ExecContext(ctx, `INSERT INTO image_life(digest_id, vuln_id, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at, opened_at, initial)
 SELECT r.digest_id, l.vuln_id, l.pkg, l.installed, l.sevrank, l.tier_rank, r.first_scan + 3 * 86400, l.fixed_version,
  CASE WHEN l.fixed_version = '' THEN NULL ELSE r.first_scan + 3 * 86400 END, r.first_scan + 3 * 86400, 0
 FROM seed_ret r JOIN image_life l ON l.digest_id = r.src AND l.closed_at IS NULL AND l.initial = 1
 WHERE r.digest_id BETWEEN ?1 AND ?2 AND (l.id * 2654435761 + r.digest_id * 40503) % 100 >= 97`, lo, hi)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			rows += n
			return nil
		})
		if err != nil {
			return err
		}
		logf("history seed: image lives %d (digest %d/%d)", rows, min(hi, lastRet)-firstRet+1, lastRet-firstRet+1)
	}

	// Container deployments along the chains.
	return st.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM container_deploy`); err != nil {
			return err
		}
		// The generated images are scanned through the reference of each host, so
		// every deployment is proven (as migration 0175 sets it for old data).
		ins, err := tx.PrepareContext(ctx, `INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after, to_at, to_after, prev_digest_id, proven) VALUES (?,?,?,?,?,?,?,?,?,1)`)
		if err != nil {
			return err
		}
		defer func() { _ = ins.Close() }()
		for _, c := range ctrs {
			ch := chains[c.digestID]
			if ch == nil {
				continue
			}
			k := len(ch.retired)
			digestAt := func(j int) int64 {
				if j < k {
					return ch.retired[j]
				}
				return ch.cur
			}
			o := int64(r.Intn(2 * 86400))
			hf := hostFirst[c.hostID]
			s0 := 0 // the version the container ran when the host was first seen
			for s0 < k && ch.times[s0+1]+o <= hf {
				s0++
			}
			s := 0
			if r.Float64() < 0.2 {
				s = r.Intn(k + 1)
			}
			baseline := s <= s0
			first := max(s, s0)
			ref := ch.repo + ":latest"
			prev := int64(0)
			for j := first; j <= k; j++ {
				var from, after int64
				switch {
				case j == first && baseline:
					from, after = hf, 0
				case j == first:
					from = max(ch.times[j]+o, hf+3600)
					after = from - 3600
				default:
					from = ch.times[j] + o
					after = from - 3600
				}
				var to, toAfter sql.NullInt64
				if j < k {
					to = sql.NullInt64{Int64: ch.times[j+1] + o, Valid: true}
					toAfter = sql.NullInt64{Int64: to.Int64 - 3600, Valid: true}
				}
				if to.Valid && to.Int64 < from {
					continue // started later than this version lasted
				}
				if _, err := ins.ExecContext(ctx, c.hostID, c.container, digestAt(j), ref, from, after, to, toAfter, prev); err != nil {
					return err
				}
				prev = digestAt(j)
			}
		}
		_, err = tx.ExecContext(ctx, `DROP TABLE seed_ret`)
		return err
	})
}
