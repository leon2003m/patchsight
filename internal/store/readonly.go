package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strconv"
	"time"
)

// OpenReadOnly opens an existing database for reading only: mode=ro and
// PRAGMA query_only, no migrations, no journal_mode change and no write
// handle. It is for processes that must be physically unable to change
// anything (the chat bot). The main app's -wal and -shm files must exist
// already (the writer keeps them while it runs); the process then needs no
// write access to the directory. A missing database is not created.
func OpenReadOnly(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, errors.New("database not found or not readable")
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(1)")
	// Sorts and temporary indexes stay in memory: the bot's /tmp is a small
	// tmpfs, and a spill there failed as "database or disk is full" (prod
	// 2026-11-16) on large finding lists.
	q.Add("_pragma", "temp_store(2)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, errors.New("open database read-only failed")
	}
	// A read-only WAL open can fail late: prove that a read works.
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master`).Scan(&n); err != nil {
		_ = db.Close()
		return nil, errors.New("read database read-only failed")
	}
	s := &Store{db: db, now: time.Now, path: path, histCheck: new(histCheckState), upstream: newUpstreamState()}
	s.SetHistory(HistoryOptions{}) // the default retention windows (a zero window flags every older daily row)
	return s, nil
}

// OpenReadPool opens a second handle on the writer's database for the web UI:
// several connections, PRAGMA query_only, so page reads neither wait for the
// writer's long transactions (WAL allows concurrent readers) nor for each
// other. The writer w must be open already (it created the file and WAL); the
// pool takes over its policy settings (assessment expiry, advisory policy,
// analysis-only), so call it after those are set. Anything that writes through
// this handle fails with "attempt to write a readonly database".
func OpenReadPool(w *Store, conns int) (*Store, error) {
	if conns < 1 {
		conns = 1
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "temp_store(2)")
	q.Add("_pragma", "cache_size(-"+strconv.Itoa(readerCacheKiB(dbFileSize(w.path)))+")")
	q.Add("_pragma", "mmap_size("+strconv.Itoa(mmapBytes(dbFileSize(w.path)))+")")
	db, err := sql.Open("sqlite", "file:"+w.path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(conns)
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, errors.New("open read pool failed")
	}
	r := &Store{
		db: db, stmts: &stmtCache{}, now: w.now, path: w.path, analysisOnly: w.analysisOnly, advisories: w.advisories, upstream: w.upstream,
		auditKey: w.auditKey, auditFailed: w.auditFailed, histCheck: w.histCheck, assessExpiry: w.assessExpiry, vexOn: w.vexOn, vexEPSS: w.vexEPSS, parkDays: w.parkDays, fakeClock: w.fakeClock, thirdOn: w.thirdOn, hist: w.hist, funnelWait: w.funnelWait, owner: w, hdr: w.hdr, hdrOn: w.hdrOn, hdrW: w,
	}
	w.reader = r
	return r, nil
}

// PoolWait is the total time that callers have waited for a free connection of this handle since
// it was opened. A caller that takes the value before and after a request knows how much of the
// request time went into waiting for a connection (the pool is shared, so it is an upper bound).
func (s *Store) PoolWait() time.Duration { return s.db.Stats().WaitDuration }
