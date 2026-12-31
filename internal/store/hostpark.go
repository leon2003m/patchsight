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
	return `NOT EXISTS (SELECT 1 FROM host_parks pk WHERE pk.zabbix_id=` + h + `.zabbix_id)`
}

// ParkedIDs includes parks hidden from name-based pages by a replacement host.
func (s *Store) ParkedIDs(ctx context.Context) (map[string]bool, error) {
	ids, err := queryAllStrings(ctx, s.q(), "SELECT zabbix_id FROM host_parks")
	if err != nil {
		return nil, err
	}
	parked := make(map[string]bool, len(ids))
	for _, id := range ids {
		parked[id] = true
	}
	return parked, nil
}

// parkedSelect reads the park rows in the scope bound as ?1. A row whose name a
// different Zabbix host now has is left out: that host is a normal host.
// With no current host, the name resolves to the most recent park only.
const parkByName = ` FROM host_parks p
 WHERE (?1='` + allJSON + `' OR p.tenant_id IN (SELECT value FROM json_each(?1)))
 AND p.zabbix_id=COALESCE((SELECT h.zabbix_id FROM hosts h WHERE h.name=p.name),
   (SELECT x.zabbix_id FROM host_parks x WHERE x.name=p.name ORDER BY x.parked_at DESC, x.zabbix_id LIMIT 1))`

const parkedSelect = `SELECT p.name, p.zabbix_id, p.tenant_id, p.reason, p.actor, p.parked_at` + parkByName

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

// ParkedByIDScoped returns the park row of a Zabbix host id in sc. Actions use it
// and never a name: a name can move to another host.
func (s *Store) ParkedByIDScoped(ctx context.Context, sc Scope, zabbixID string) (ParkedHost, bool, error) {
	ps, err := queryAll(ctx, s.q(), `SELECT name, zabbix_id, tenant_id, reason, actor, parked_at FROM host_parks
 WHERE (?1='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?1))) AND zabbix_id=?2`, scanParked, sc.json(), zabbixID)
	if err != nil || len(ps) == 0 {
		return ParkedHost{}, false, err
	}
	return ps[0], true, nil
}

// UnparkHost removes the park of the Zabbix host id in sc and writes the audit entry "host_unparked".
func (s *Store) UnparkHost(ctx context.Context, sc Scope, actor, zabbixID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var name, tenant string
	err = tx.QueryRowContext(ctx, `DELETE FROM host_parks WHERE (?1='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?1))) AND zabbix_id=?2 RETURNING name, tenant_id`,
		sc.json(), zabbixID).Scan(&name, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHostNotVisible
	}
	if err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "host_unparked", name, fmt.Sprintf("zabbix_id=%s parked_tenant=%s", zabbixID, tenant)); err != nil {
		return err
	}
	return tx.Commit()
}

// SyncParkedHost follows name and tenant changes without changing the park identity.
func (s *Store) SyncParkedHost(ctx context.Context, zabbixID, name, tenant string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE host_parks SET name=?2, tenant_id=?3 WHERE zabbix_id=?1 AND (name<>?2 OR tenant_id<>?3)`, zabbixID, name, tenant)
	return err
}

// skipParked makes an overdue read leave the parked hosts out: their finding
// lives stay open until the gone sweeper closes them. The filter is added only
// when a host is parked, so the query plans stay as they are without one.
func (s *Store) skipParked(ctx context.Context, sc Scope) (Scope, error) {
	err := s.q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM host_parks)`).Scan(&sc.noParked)
	return sc, err
}

// HasActiveHosts reports whether an empty refresh would remove an unparked host,
// from the inventory or from the list of hosts without PatchSight items.
func (s *Store) HasActiveHosts(ctx context.Context) (bool, error) {
	return s.queryPositive(ctx, `SELECT EXISTS (SELECT 1 FROM hosts h WHERE `+notParkedSQL("h")+`) OR EXISTS (SELECT 1 FROM uninventoried_hosts u WHERE `+notParkedSQL("u")+`)`)
}
