package store

// Parked hosts (docs/REFERENCE.md, "Parking a host"). Not the "parked findings"
// of park.go: those are findings without a fix.
//
// An admin parks a host that is off on purpose but stays in Zabbix. One rule
// for the data: the collector skips a parked host completely (it matches the
// Zabbix host id). So at the next inventory update the host leaves the current
// inventory like a host that is disabled in Zabbix, and totals, lists,
// proposals and warnings do not see it. History, assessments, facts and
// confirmations stay. Unpark: the next update reads the host again. A purge of
// a parked host deletes its data; the park row stays, so no data comes back.
//
// Until that update the rows are still in hosts. The host lists, the doctor,
// the fix actions and the overdue reads therefore also filter them out.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxParkReason is the longest park reason, in characters.
const MaxParkReason = 200

// ParkedHost is a host an admin parked.
type ParkedHost struct {
	Name, ZabbixID, Tenant, Reason, Actor string
	ParkedAt                              time.Time
}

// notParkedSQL is the condition "this row of hosts (alias h) is not parked".
func notParkedSQL(h string) string {
	return `NOT EXISTS (SELECT 1 FROM host_parks pk WHERE pk.name=` + h + `.name AND pk.zabbix_id=` + h + `.zabbix_id)`
}

// parkedSelect reads the park rows in the scope bound as ?1. A row whose name a
// different Zabbix host now has is left out: that host is a normal host.
const parkedSelect = `SELECT p.name, p.zabbix_id, p.tenant_id, p.reason, p.actor, p.parked_at FROM host_parks p
 WHERE (?1='` + allJSON + `' OR p.tenant_id IN (SELECT value FROM json_each(?1)))
 AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.name=p.name AND h.zabbix_id<>p.zabbix_id)`

func scanParked(r *sql.Rows, p *ParkedHost) error {
	var at string
	if err := r.Scan(&p.Name, &p.ZabbixID, &p.Tenant, &p.Reason, &p.Actor, &at); err != nil {
		return err
	}
	p.ParkedAt, _ = time.Parse(time.RFC3339Nano, at)
	return nil
}

// ParkedHostsScoped returns the parked hosts in sc, by name.
func (s *Store) ParkedHostsScoped(ctx context.Context, sc Scope) ([]ParkedHost, error) {
	return queryAll(ctx, s.q(), parkedSelect+` ORDER BY p.name`, scanParked, sc.json())
}

// ParkedHostScoped returns the park row of a host name in sc.
func (s *Store) ParkedHostScoped(ctx context.Context, sc Scope, name string) (ParkedHost, bool, error) {
	ps, err := queryAll(ctx, s.q(), parkedSelect+` AND p.name=?2`, scanParked, sc.json(), name)
	if err != nil || len(ps) == 0 {
		return ParkedHost{}, false, err
	}
	return ps[0], true, nil
}

// parkReason checks and trims the reason text.
func parkReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || utf8.RuneCountInString(reason) > MaxParkReason || strings.ContainsFunc(reason, unicode.IsControl) {
		return "", fmt.Errorf("%w: give a reason of 1 to %d characters on one line", ErrInvalid, MaxParkReason)
	}
	return reason, nil
}

// ParkHost parks an inventory host of sc and writes the audit entry "host_parked".
func (s *Store) ParkHost(ctx context.Context, sc Scope, actor, name, reason string) error {
	reason, err := parkReason(reason)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var zid, tenant string
	err = tx.QueryRowContext(ctx, `SELECT zabbix_id, COALESCE(tenant_id,'') FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), name, sc.json()).Scan(&zid, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHostNotVisible
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO host_parks(name, zabbix_id, tenant_id, reason, actor, parked_at) VALUES (?,?,?,?,?,?)`,
		name, zid, tenant, reason, actor, s.ts()); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "host_parked", name, fmt.Sprintf("zabbix_id=%s reason=%q", zid, reason)); err != nil {
		return err
	}
	return tx.Commit()
}

// UnparkHost removes the park row of a host of sc and writes the audit entry "host_unparked".
func (s *Store) UnparkHost(ctx context.Context, sc Scope, actor, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var zid, tenant string
	err = tx.QueryRowContext(ctx, `DELETE FROM host_parks WHERE name=?2 AND (?1='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?1))) RETURNING zabbix_id, tenant_id`,
		sc.json(), name).Scan(&zid, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHostNotVisible
	}
	if err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "host_unparked", name, fmt.Sprintf("zabbix_id=%s parked_tenant=%s", zid, tenant)); err != nil {
		return err
	}
	return tx.Commit()
}

// SetParkedTenant follows a tenant change of a parked host in Zabbix.
func (s *Store) SetParkedTenant(ctx context.Context, zabbixID, tenant string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE host_parks SET tenant_id=?2 WHERE zabbix_id=?1 AND tenant_id<>?2`, zabbixID, tenant)
	return err
}

// skipParked makes an overdue read leave the parked hosts out: their finding
// lives stay open until the gone sweeper closes them. The filter is added only
// when a host is parked, so the query plans stay as they are without one.
func (s *Store) skipParked(ctx context.Context, sc Scope) (Scope, error) {
	err := s.q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM host_parks)`).Scan(&sc.noParked)
	return sc, err
}
