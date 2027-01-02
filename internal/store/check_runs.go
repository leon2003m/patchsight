package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The outcome of the last run of a consistency check family, kept in the database
// (history_state, key "check_run:<family>") so it survives a restart and a restore from backup.
const (
	CheckOutcomeOK         = "ok"            // ran, nothing differs
	CheckOutcomeViolations = "violations"    // ran, something differs
	CheckOutcomeNoSpace    = "skipped_space" // not run: not enough free disk space for the copy
	CheckOutcomeError      = "error"         // not run: another error
	CheckOutcomeRunning    = "running"       // stored before the copy starts; still there after a crash
)

// CheckRun is the stored last run of one family.
type CheckRun struct {
	At      time.Time
	Outcome string
}

func checkRunKey(family string) string { return "check_run:" + family }

// RecordCheckRun stores the time and the outcome of a check run. Call it on the writer.
func (s *Store) RecordCheckRun(ctx context.Context, family, outcome string) error {
	v := strconv.FormatInt(s.now().Unix(), 10) + "|" + outcome
	_, err := s.db.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, checkRunKey(family), v)
	return err
}

// LastCheckRun returns the stored last run of a family. ok is false when none is stored.
func (s *Store) LastCheckRun(ctx context.Context, family string) (run CheckRun, ok bool, err error) {
	var v string
	err = s.q().QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, checkRunKey(family)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return CheckRun{}, false, nil
	}
	if err != nil {
		return CheckRun{}, false, err
	}
	ts, outcome, _ := strings.Cut(v, "|")
	n, perr := strconv.ParseInt(ts, 10, 64)
	if perr != nil {
		// Best effort on purpose: a corrupt marker must not block the check itself, so it counts as "never run"
		// (the check then runs and overwrites the marker).
		softErr("check-run", "stored check-run marker is unreadable; treated as never run", perr, "family", family)
		return CheckRun{}, false, nil
	}
	return CheckRun{At: time.Unix(n, 0).UTC(), Outcome: outcome}, true, nil
}
