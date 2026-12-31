package store

import (
	"context"
	"database/sql"
	"fmt"

	"patchsight/internal/inventory"
)

// The picked versions of the units of funnel_units (migration 0188, docs/SCALE.md, section 39).
//
// The list of /fix shows one installed and one fixed version for each unit: the lowest installed and the
// highest fixed version of its groups, by the version order of the host (dpkg, rpm, apk or pacman). The
// order depends on the OS of the host, so the SQL cannot pick the version. The pick is made when the unit is
// written, and stored with the name of the order (ordk). The page sorts by the stored columns inst and fixd.
//
// A unit is written again whenever the groups of its host change (refreshFunnelUnits) and for all hosts
// when the feeds change (rebuildFunnelUnitsAt): both insert the picks with the unit (insertFunnelUnits). A snapshot can change the OS of a
// host without a change of its groups: refreshFunnelPickOrders finds the hosts whose stored order name differs
// from the name for their OS and picks again for them. VerifyAggregates compares the stored picks with the picks
// made from the members of the units.

// versionOrderName is the name of VersionOrderForOS(osID).
func versionOrderName(osID string) string {
	switch {
	case osID == inventory.OSArch:
		return "pacman"
	case osID == "":
		return "dpkg"
	}
	switch managerOf(osID) {
	case ManagerApk:
		return "apk"
	case ManagerDnf, ManagerZypper:
		return "rpm"
	}
	return "dpkg"
}

// hostOSIDsTx reads the OS id of every host (the hosts table is small).
func hostOSIDsTx(ctx context.Context, tx *sql.Tx) (map[string]string, error) {
	rs, err := queryAllTx(ctx, tx, `SELECT name, os_id FROM hosts`, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rs))
	for _, r := range rs {
		out[r[0]] = r[1]
	}
	return out, nil
}

// funnelPicksOff switches the upkeep of the picks off (the write benchmark compares both).
var funnelPicksOff bool

// insertFunnelUnits writes the units of the groups that match where (a condition on host and ecosystem) with their picks in one insert.
func (s *Store) insertFunnelUnits(ctx context.Context, tx *sql.Tx, where string, floor float64, args ...any) error {
	if funnelPicksOff {
		_, err := tx.ExecContext(ctx, `INSERT INTO funnel_units(`+funnelUnitCols+`) `+funnelUnitRowsSQL(where, floor), args...) // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	oss, err := hostOSIDsTx(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := queryAllTx(ctx, tx, funnelUnitRowsSQL(where, floor), scanFunnelUnit, args...)
	if err != nil || len(rows) == 0 {
		return err
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO funnel_units(`+funnelUnitCols+`,inst,fixd,ordk) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for _, u := range rows {
		os := oss[u.host]
		fu := funnelUnitUpdate(u, VersionOrderForOS(os))
		if _, err := st.ExecContext(ctx, u.host, u.eco, u.pkg, u.ver, b2i(u.kernel), u.ncve, u.worst, u.members, fu.Installed, fu.FixedIn, versionOrderName(os)); err != nil {
			return err
		}
	}
	return nil
}

// fillFunnelPicks writes inst, fixd and ordk of the units that match where (a condition on the columns of funnel_units).
func (s *Store) fillFunnelPicks(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	if funnelPicksOff {
		return nil
	}
	oss, err := hostOSIDsTx(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := queryAllTx(ctx, tx, funnelUnitSelect+` WHERE `+where, scanFunnelUnit, args...)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	st, err := tx.PrepareContext(ctx, `UPDATE funnel_units SET inst=?1, fixd=?2, ordk=?3 WHERE host=?4 AND ecosystem=?5 AND pkg=?6 AND ver=?7`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for _, u := range rows {
		os := oss[u.host]
		fu := funnelUnitUpdate(u, VersionOrderForOS(os))
		if _, err := st.ExecContext(ctx, fu.Installed, fu.FixedIn, versionOrderName(os), u.host, u.eco, u.pkg, u.ver); err != nil {
			return err
		}
	}
	return nil
}

// refreshFunnelPickOrders picks again for the hosts whose OS changed the version order since their units were written.
func (s *Store) refreshFunnelPickOrders(ctx context.Context, tx *sql.Tx) error {
	rs, err := queryAllTx(ctx, tx, `SELECT h.name, h.os_id, (SELECT f.ordk FROM funnel_units f WHERE f.host=h.name LIMIT 1) FROM hosts h
 WHERE EXISTS (SELECT 1 FROM funnel_units f WHERE f.host=h.name)`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) })
	if err != nil {
		return err
	}
	for _, r := range rs {
		if r[2] != versionOrderName(r[1]) {
			if err := s.fillFunnelPicks(ctx, tx, `host=?1`, r[0]); err != nil {
				return err
			}
		}
	}
	return nil
}

// verifyFunnelPicks compares the stored picks of every unit with the picks made from its members.
func (s *Store) verifyFunnelPicks(ctx context.Context, tx *sql.Tx, bad *[]string) error {
	oss, err := hostOSIDsTx(ctx, tx)
	if err != nil {
		return err
	}
	type row struct {
		u               funnelUnitRow
		inst, fixd, ord string
	}
	rows, err := queryAllTx(ctx, tx, `SELECT f.host,f.ecosystem,f.pkg,f.ver,f.kernel,f.ncve,f.worst,f.members,f.inst,f.fixd,f.ordk FROM funnel_units f`,
		func(r *sql.Rows, x *row) error {
			var k int
			if err := r.Scan(&x.u.host, &x.u.eco, &x.u.pkg, &x.u.ver, &k, &x.u.ncve, &x.u.worst, &x.u.members, &x.inst, &x.fixd, &x.ord); err != nil {
				return err
			}
			x.u.kernel = k == 1
			return nil
		})
	if err != nil {
		return err
	}
	n := 0
	for _, x := range rows {
		os := oss[x.u.host]
		fu := funnelUnitUpdate(x.u, VersionOrderForOS(os))
		if fu.Installed != x.inst || fu.FixedIn != x.fixd || x.ord != versionOrderName(os) {
			n++
		}
	}
	if n > 0 {
		*bad = append(*bad, fmt.Sprintf("funnel_units picks: %d units have a stored installed or fixed version that differs from the recomputed one", n))
	}
	return nil
}
