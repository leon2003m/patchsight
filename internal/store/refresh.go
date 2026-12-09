package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Fixed reason codes of a failed inventory refresh. Never error text.
const (
	ReasonZabbix    = "zabbix_error" // the Zabbix API or an item read failed
	ReasonZeroHosts = "zero_hosts"   // zero hosts returned: snapshot kept, never wiped
	ReasonStore     = "store_error"  // the snapshot could not be stored
)

// RefreshState is the persisted outcome of the inventory refresh.
type RefreshState struct {
	LastOK      time.Time // zero = never succeeded
	LastAttempt time.Time // zero = never attempted
	Failed      bool      // the last attempt failed
	Reason      string    // one of the Reason* codes, "" when not failed
	// ConsecutiveFailures is the number of failed attempts in a row (0 after a success).
	ConsecutiveFailures int
	// SkippedCount is the number of hosts of the last refresh that were skipped
	// because their Zabbix name is not a valid host name (their packages are
	// not collected). SkippedIDs are the Zabbix host ids of the first
	// MaxSkippedIDs of them (digits only, never a name).
	SkippedCount int
	SkippedIDs   []string
	// UnassignedCount / AmbiguousCount: hosts of the last stored snapshot that
	// matched no tenant / more than one tenant. They are scanned, but belong to
	// no tenant (docs/TENANTS.md).
	UnassignedCount int
	AmbiguousCount  int
	// UninventoriedCount: Zabbix hosts of the last refresh that have none of PatchSight's items.
	// They are not in the inventory and not counted as uncovered machines (see
	// ReplaceUninventoried).
	UninventoriedCount int
}

// MaxSkippedIDs bounds the stored list of skipped Zabbix host ids.
const MaxSkippedIDs = 20

var reZabbixID = regexp.MustCompile(`^[0-9]{1,20}$`)

// RecordSkippedHosts stores which hosts the last refresh skipped for an
// invalid name: the count and the Zabbix ids (an id that is not plain digits
// is stored as "?"). It does not touch the refresh outcome.
func (s *Store) RecordSkippedHosts(ctx context.Context, ids []string) error {
	var keep []string
	for _, id := range ids[:min(len(ids), MaxSkippedIDs)] {
		if !reZabbixID.MatchString(id) {
			id = "?"
		}
		keep = append(keep, id)
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO refresh_state(id, skipped_count, skipped_ids) VALUES (1,?,?)
ON CONFLICT(id) DO UPDATE SET skipped_count=excluded.skipped_count, skipped_ids=excluded.skipped_ids`,
		len(ids), strings.Join(keep, ","))
	return err
}

// RefreshMaxAge is how old the last successful refresh may be before the API
// and the UI call the inventory stale: three poll intervals, at least 30 minutes.
func RefreshMaxAge(poll time.Duration) time.Duration {
	return max(3*poll, 30*time.Minute)
}

// StaleAfterFailures is the number of failed refreshes in a row after which the
// inventory counts as stale. One failure (for example one Zabbix API timeout)
// is not a problem: the next poll usually succeeds. Zero hosts is the exception:
// it is a problem at once.
const StaleAfterFailures = 2

// Problem reports whether the inventory should be treated as not current:
// StaleAfterFailures refreshes failed in a row, or the last attempt returned
// zero hosts, or the last success is older than maxAge, or no refresh has
// ever succeeded and the process (started) has been up longer than maxAge. A
// database that was never refreshed within the first maxAge of a fresh process
// is not yet a problem (the first attempt is still due). A zero started never
// reports the never-succeeded case.
func (r RefreshState) Problem(now time.Time, maxAge time.Duration, started time.Time) bool {
	if r.Failed && (r.Reason == ReasonZeroHosts || r.ConsecutiveFailures >= StaleAfterFailures) {
		return true
	}
	if r.LastOK.IsZero() {
		return !started.IsZero() && now.Sub(started) > maxAge
	}
	return now.Sub(r.LastOK) > maxAge
}

// RecordRefresh stores the outcome of one refresh attempt: reason "" is a
// success, anything else one of the Reason* codes.
func (s *Store) RecordRefresh(ctx context.Context, reason string) error {
	cur, err := s.RefreshState(ctx)
	if err != nil {
		return err
	}
	now := s.ts()
	lastOK := ""
	if !cur.LastOK.IsZero() {
		lastOK = cur.LastOK.UTC().Format(time.RFC3339Nano)
	}
	if reason == "" {
		lastOK = now
	}
	failed, streak := 0, 0
	if reason != "" {
		failed, streak = 1, cur.ConsecutiveFailures+1
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO refresh_state(id, last_ok_at, last_attempt_at, failed, reason, consecutive_failures) VALUES (1,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET last_ok_at=excluded.last_ok_at, last_attempt_at=excluded.last_attempt_at,
  failed=excluded.failed, reason=excluded.reason, consecutive_failures=excluded.consecutive_failures`,
		lastOK, now, failed, reason, streak)
	return err
}

// RefreshState returns the persisted refresh state (all zero before the first attempt).
func (s *Store) RefreshState(ctx context.Context) (RefreshState, error) {
	var rs RefreshState
	var ok, attempt, skipped string
	var failed int
	err := s.db.QueryRowContext(ctx,
		`SELECT last_ok_at, last_attempt_at, failed, reason, skipped_count, skipped_ids, unassigned_count, ambiguous_count, uninventoried_count, consecutive_failures FROM refresh_state WHERE id=1`).
		Scan(&ok, &attempt, &failed, &rs.Reason, &rs.SkippedCount, &skipped, &rs.UnassignedCount, &rs.AmbiguousCount, &rs.UninventoriedCount, &rs.ConsecutiveFailures)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshState{}, nil
	}
	if err != nil {
		return RefreshState{}, err
	}
	rs.Failed = failed == 1
	rs.SkippedIDs = splitItems(skipped)
	rs.LastOK, _ = time.Parse(time.RFC3339Nano, ok)
	rs.LastAttempt, _ = time.Parse(time.RFC3339Nano, attempt)
	return rs, nil
}

// HostCount is the number of hosts in the stored inventory.
func (s *Store) HostCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts`).Scan(&n)
	return n, err
}

// HostTenant is the tenant assignment of one host ("" tenant = unassigned or ambiguous).
type HostTenant struct {
	TenantID string
	SourceID string
}

// HostTenants returns every host's tenant assignment by host name.
func (s *Store) HostTenants(ctx context.Context) (map[string]HostTenant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, COALESCE(tenant_id,''), source_id FROM hosts`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]HostTenant{}
	for rows.Next() {
		var n string
		var h HostTenant
		if err := rows.Scan(&n, &h.TenantID, &h.SourceID); err != nil {
			return nil, err
		}
		out[n] = h
	}
	return out, rows.Err()
}
