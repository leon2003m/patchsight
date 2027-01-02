package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"patchsight/internal/runutil"
)

// freeSpaceFn is runutil.FreeSpace; tests replace it.
var freeSpaceFn = runutil.FreeSpace

// Name prefixes of the copy directories. The service removes VerifyCopyPrefix leftovers at its start;
// the command line uses its own prefix.
const (
	VerifyCopyPrefix    = "pw-verify-"
	CLIVerifyCopyPrefix = "pw-cliverify-"
)

// ErrNotEnoughSpace means the copy directory has too little free disk space for the copy.
var ErrNotEnoughSpace = errors.New("not enough free disk space for the verification copy")

// checkCopySpace refuses the copy when the free space of dir is below the size of the
// database file plus its WAL. If the free space cannot be read, the check is skipped.
func (s *Store) checkCopySpace(dir string) error {
	var need int64
	for _, suffix := range []string{"", "-wal"} {
		if fi, err := os.Stat(s.path + suffix); err == nil {
			need += fi.Size()
		}
	}
	free, err := freeSpaceFn(dir)
	if err != nil {
		// Best effort on purpose (see the comment above): no free-space reading, no refusal.
		softErr("copy-space", "cannot read the free space for the database copy; space check skipped", err, "dir", dir)
		return nil
	}
	if uint64(need) > free {
		return fmt.Errorf("%w: need %d MiB, %d MiB free in %s", ErrNotEnoughSpace, need>>20, free>>20, dir)
	}
	return nil
}

// VerifyAggregatesOnCopy runs VerifyAggregates on a private copy of the database. VerifyAggregates
// rebuilds the derived tables inside a write transaction and rolls it back; on the live writer
// that blocks every other write for the whole run (18 s at 60,000 findings). The copy is
// a consistent snapshot made with VACUUM INTO from this handle, which may be the read pool or a
// read-only open: the writer is not blocked and the live database is not touched. dir holds
// the copy (about the size of the database); "" uses the directory of the database file. The copy is
// removed before the call returns.
func (s *Store) VerifyAggregatesOnCopy(ctx context.Context, dir string) ([]string, error) {
	return s.VerifyAggregatesOnCopyAs(ctx, dir, VerifyCopyPrefix)
}

// VerifyAggregatesOnCopyAs is VerifyAggregatesOnCopy with its own name prefix for the copy directory.
// The command line (patchsight -verify) uses CLIVerifyCopyPrefix, so the clean-up of the service at
// its start (pw-verify-*) cannot remove the live copy of a command run.
func (s *Store) VerifyAggregatesOnCopyAs(ctx context.Context, dir, prefix string) ([]string, error) {
	path, cleanup, err := s.vacuumCopy(ctx, dir, prefix)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(MEMORY)")
	q.Add("_pragma", "synchronous(OFF)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	defer closeQuiet(db)
	db.SetMaxOpenConns(1)
	cp := &Store{db: db, now: time.Now, path: path, upstream: newUpstreamState()}
	return cp.VerifyAggregates(ctx)
}

// vacuumCopy writes a consistent copy of the database with VACUUM INTO. The copy holds all
// data of all tenants, so it lives in a new directory with mode 0700 below dir, and the file
// gets mode 0600 at once: there is no moment when another user can open it, whatever the
// umask is. cleanup removes the directory with the copy.
func (s *Store) vacuumCopy(ctx context.Context, dir, prefix string) (path string, cleanup func(), err error) {
	if dir == "" {
		dir = filepath.Dir(s.path)
	}
	if err := s.checkCopySpace(dir); err != nil {
		return "", nil, err
	}
	priv, err := os.MkdirTemp(dir, prefix+"*") // mode 0700
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(priv) }
	if err := os.Chmod(priv, 0o700); err != nil { // #nosec G302 -- a directory needs x; private to the service user
		cleanup()
		return "", nil, err
	}
	path = filepath.Join(priv, "copy.db") // VACUUM INTO needs a file that does not exist
	// a plain read-only connection: VACUUM INTO is allowed there, but not on a query_only handle
	src, err := sql.Open("sqlite", "file:"+s.path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		cleanup()
		return "", nil, err
	}
	src.SetMaxOpenConns(1)
	_, err = src.ExecContext(ctx, `VACUUM INTO ?`, path)
	_ = src.Close()
	if err == nil {
		err = os.Chmod(path, 0o600)
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}
