package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Reads and state of the weekly digest mail (internal/digest).

// DigestCVE is one CVE in the digest.
type DigestCVE struct {
	VulnID, Title string
	Hosts         int
	KEV           bool
}

// digestNewSQL selects the CVEs that first showed up on a host since ?1 and are critical or on KEV
// (a current not_affected assessment takes a host group out, as in the act-now count).
const digestNewSQL = ` FROM finding_groups g
 WHERE g.first_seen>=?1 AND (g.sevrank=0 OR g.vuln_id IN (SELECT cve FROM kev))
 AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.image='' AND a.vuln_id=g.vuln_id AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`

// DigestNewCritical returns the number of distinct critical or KEV CVEs that first appeared on a host
// since the given time, and the first limit of them (KEV first, then most hosts).
func (s *Store) DigestNewCritical(ctx context.Context, since time.Time, limit int) (int, []DigestCVE, error) {
	cut := since.UTC().Format(time.RFC3339Nano)
	var total int
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(DISTINCT g.vuln_id)`+digestNewSQL, cut, s.nowStr()).Scan(&total); err != nil {
		return 0, nil, err
	}
	items, err := queryAll(ctx, s.q(), `SELECT g.vuln_id, MAX(g.title), COUNT(DISTINCT g.host), MAX(g.vuln_id IN (SELECT cve FROM kev)) AS k`+digestNewSQL+
		` GROUP BY g.vuln_id ORDER BY k DESC, 3 DESC, g.vuln_id LIMIT ?3`,
		func(r *sql.Rows, c *DigestCVE) error { return r.Scan(&c.VulnID, &c.Title, &c.Hosts, &c.KEV) }, cut, s.nowStr(), limit)
	return total, items, err
}

// DigestFixed sums the findings that were fixed from the day of from up to the day of to (exclusive),
// from the patch history. ok is false when the history has no data (history off).
func (s *Store) DigestFixed(ctx context.Context, from, to time.Time) (n int, ok bool, err error) {
	rec, err := s.histRecordingSince(ctx)
	if err != nil || rec == 0 {
		return 0, false, err
	}
	err = s.q().QueryRowContext(ctx, `SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity WHERE day>=?1 AND day<?2`,
		from.UTC().Unix()/86400, to.UTC().Unix()/86400).Scan(&n)
	return n, err == nil, err
}

// DigestState returns the saved digest state: the UTC week of the last digest (0 = none was sent)
// and the act-now total it reported (-1 = unknown).
func (s *Store) DigestState(ctx context.Context) (week int64, actNow int, err error) {
	week, actNow = 0, -1
	rows, err := s.q().QueryContext(ctx, `SELECT k,v FROM digest_state`)
	if err != nil {
		return 0, -1, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return 0, -1, err
		}
		n, perr := strconv.ParseInt(v, 10, 64)
		if perr != nil {
			continue
		}
		switch k {
		case "last_week":
			week = n
		case "last_act_now":
			actNow = int(n)
		}
	}
	return week, actNow, rows.Err()
}

// SetDigestState records a sent digest in one transaction.
func (s *Store) SetDigestState(ctx context.Context, week int64, actNow int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for k, v := range map[string]int64{"last_week": week, "last_act_now": int64(actNow)} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO digest_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, strconv.FormatInt(v, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DigestChannelWeek returns the UTC week of the last digest sent to a channel other than
// email (0 = none). Email keeps its week in DigestState.
func (s *Store) DigestChannelWeek(ctx context.Context, channel string) (int64, error) {
	var v string
	err := s.q().QueryRowContext(ctx, `SELECT v FROM digest_state WHERE k=?`, "last_week_"+channel).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n, nil
}

// SetDigestChannelWeek records a digest sent to a channel other than email. actNow >= 0 saves
// the act-now total too (used when no mail channel saves it).
func (s *Store) SetDigestChannelWeek(ctx context.Context, channel string, week int64, actNow int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	kv := map[string]int64{"last_week_" + channel: week}
	if actNow >= 0 {
		kv["last_act_now"] = int64(actNow)
	}
	for k, v := range kv {
		if _, err := tx.ExecContext(ctx, `INSERT INTO digest_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, strconv.FormatInt(v, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DigestTry is the saved retry state of one digest channel: the UTC week it belongs to, how many
// sends failed in that week and when the last one was.
type DigestTry struct {
	Week  int64
	Tries int
	Last  time.Time
}

func (s *Store) digestKV(ctx context.Context, k string) (string, error) {
	var v string
	err := s.q().QueryRowContext(ctx, `SELECT v FROM digest_state WHERE k=?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) setDigestKV(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO digest_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// DigestTry returns the retry state of a channel (zero value = none).
func (s *Store) DigestTry(ctx context.Context, channel string) (DigestTry, error) {
	v, err := s.digestKV(ctx, "try_"+channel)
	if err != nil || v == "" {
		return DigestTry{}, err
	}
	var t DigestTry
	var unix int64
	if _, err := fmt.Sscanf(v, "%d,%d,%d", &t.Week, &t.Tries, &unix); err != nil {
		// Best effort on purpose: a corrupt retry state must not stop the digest, it counts as no retry state.
		softErr("digest-try", "stored digest retry state is unreadable; treated as none", err, "channel", channel)
		return DigestTry{}, nil
	}
	t.Last = time.Unix(unix, 0).UTC()
	return t, nil
}

// SetDigestTry saves the retry state of a channel.
func (s *Store) SetDigestTry(ctx context.Context, channel string, t DigestTry) error {
	return s.setDigestKV(ctx, "try_"+channel, fmt.Sprintf("%d,%d,%d", t.Week, t.Tries, t.Last.UTC().Unix()))
}

// SetDigestLost records that the digest of a week was never sent to a channel (the week ended).
func (s *Store) SetDigestLost(ctx context.Context, channel string, week int64) error {
	return s.setDigestKV(ctx, "lost_"+channel, strconv.FormatInt(week, 10))
}

// DigestLost returns the last week whose digest was lost on a channel (0 = none).
func (s *Store) DigestLost(ctx context.Context, channel string) (int64, error) {
	v, err := s.digestKV(ctx, "lost_"+channel)
	if err != nil || v == "" {
		return 0, err
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n, nil
}
