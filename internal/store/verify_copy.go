package store

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// VerifyAggregatesOnCopy runs VerifyAggregates on a private copy of the database. VerifyAggregates
// rebuilds the derived tables inside a write transaction and rolls it back; on the live writer
// that blocks every other write for the whole run (18 s at 60,000 findings). The copy is
// a consistent snapshot made with VACUUM INTO from this handle, which may be the read pool or a
// read-only open: the writer is not blocked and the live database is not touched. dir holds
// the copy (about the size of the database); "" uses the directory of the database file. The copy is
// removed before the call returns.
func (s *Store) VerifyAggregatesOnCopy(ctx context.Context, dir string) ([]string, error) {
	if dir == "" {
		dir = filepath.Dir(s.path)
	}
	f, err := os.CreateTemp(dir, "pw-verify-*.db")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path) // VACUUM INTO needs a file that does not exist
	defer func() {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			_ = os.Remove(path + suffix)
		}
	}()
	// a plain read-only connection: VACUUM INTO is allowed there, but not on a query_only handle
	src, err := sql.Open("sqlite", "file:"+s.path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	src.SetMaxOpenConns(1)
	_, err = src.ExecContext(ctx, `VACUUM INTO ?`, path)
	_ = src.Close()
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(MEMORY)")
	q.Add("_pragma", "synchronous(OFF)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	cp := &Store{db: db, now: time.Now, path: path}
	return cp.VerifyAggregates(ctx)
}
