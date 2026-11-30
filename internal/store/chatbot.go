package store

import (
	"context"
	"database/sql"
	"errors"
)

// ScanDBVersionScoped returns the vulnerability DB version of the newest
// successful scan of a host in sc ("" if none).
func (s *Store) ScanDBVersionScoped(ctx context.Context, sc Scope) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT db_version FROM scan_state WHERE ok=1 AND `+hostScopeSQL("host", "?1")+
		` ORDER BY scanned_at DESC LIMIT 1`, sc.json()).Scan(&v) // #nosec G202 -- constant fragment, the value is bound
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}
