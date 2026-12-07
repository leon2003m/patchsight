package store

import (
	"context"
	"database/sql"
	"time"
)

// DoctorFacts are the numbers `patchsight doctor` reports. They come from plain reads, so a
// store opened with OpenReadOnly can serve them.
type DoctorFacts struct {
	MigrationsApplied  int    // applied migrations (not counting the hold marker)
	MigrationsKnown    int    // migrations this binary knows
	MigrationLast      string // name of the newest applied migration, "" = none
	Hosts              int    // hosts of the inventory
	HostsWithInventory int    // of these, hosts that sent a package list
	NewestInventory    time.Time
	Findings           int
	LastScan           time.Time // newest successful scan, zero = none
	// Crypto inventory (docs/CRYPTO-EXPOSURE.md): end of the last finished run (zero = none) and the
	// owners per verdict.
	CryptoRunEnd                                                     time.Time
	CryptoRunError                                                   string
	CryptoOwners, CryptoHigh, CryptoMedium, CryptoLow, CryptoUnknown int
	// CryptoNotCovered names the first UNKNOWN owners (at most DoctorNotCoveredMax, by name).
	CryptoNotCovered []CryptoNotCovered
}

// DoctorNotCoveredMax caps CryptoNotCovered.
const DoctorNotCoveredMax = 10

// CryptoNotCovered is one UNKNOWN crypto owner with what the store keeps about it: connections
// tried (0 = none were made), the status and the probe note.
type CryptoNotCovered struct {
	OwnerKind, Owner, Status, Note string
	Probed                         int
}

// DoctorFacts reads the numbers for `patchsight doctor`. It never writes.
func (s *Store) DoctorFacts(ctx context.Context) (DoctorFacts, error) {
	var f DoctorFacts
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return f, err
	}
	f.MigrationsKnown = len(entries)
	q := s.q()
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(MAX(name), '') FROM schema_migrations WHERE name NOT LIKE '~%'`).Scan(&f.MigrationsApplied, &f.MigrationLast); err != nil {
		return f, err
	}
	var newest, scan string
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(packages_at <> ''), 0), COALESCE(MAX(packages_at), '') FROM hosts`).Scan(&f.Hosts, &f.HostsWithInventory, &newest); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&f.Findings); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(scanned_at), '') FROM scan_state WHERE ok = 1`).Scan(&scan); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(verdict='HIGH'),0), COALESCE(SUM(verdict='MEDIUM'),0), COALESCE(SUM(verdict='LOW'),0), COALESCE(SUM(verdict='UNKNOWN'),0) FROM crypto_hosts`).
		Scan(&f.CryptoOwners, &f.CryptoHigh, &f.CryptoMedium, &f.CryptoLow, &f.CryptoUnknown); err != nil {
		return f, err
	}
	if f.CryptoNotCovered, err = queryAll(ctx, q, `SELECT owner_kind, owner, status, note, probed FROM crypto_hosts WHERE verdict='UNKNOWN' ORDER BY owner, owner_kind LIMIT ?1`,
		func(r *sql.Rows, n *CryptoNotCovered) error {
			return r.Scan(&n.OwnerKind, &n.Owner, &n.Status, &n.Note, &n.Probed)
		}, DoctorNotCoveredMax); err != nil {
		return f, err
	}
	run, err := s.CryptoLastRun(ctx)
	if err != nil {
		return f, err
	}
	f.CryptoRunEnd, _ = time.Parse(time.RFC3339, run.End)
	f.CryptoRunError = run.Error
	f.NewestInventory, _ = time.Parse(time.RFC3339, newest)
	f.LastScan, _ = time.Parse(time.RFC3339, scan)
	return f, nil
}
