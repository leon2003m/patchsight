package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// The families of the consistency checks. Each one recomputes derived data from the rows it
// comes from and counts what differs. They run at start and once a day (cmd/patchsight)
// and on demand (patchsight -verify); the last result of each is shown in the
// configuration warnings and in the status API.
const (
	CheckHistory    = "history"    // the history tables (VerifyHistory)
	CheckAggregates = "aggregates" // the derived tables of /vulns (VerifyAggregates)
	CheckRollups    = "rollups"    // the host summaries (VerifyRollups)
)

// CheckFamilies lists the families in the order they run.
var CheckFamilies = []string{CheckHistory, CheckAggregates, CheckRollups}

// checkEntry is the state of one family.
type checkEntry struct {
	violations []string
	firstSeen  time.Time // when the current run of failing checks began (zero = ok)
	lastRun    time.Time
}

// histCheckState is the result of the last consistency check of every family, shared
// by the writer and the read pool so the UI and the status API can show it.
type histCheckState struct {
	mu sync.Mutex
	by map[string]*checkEntry
}

// HistoryCheckResult is what the last run of one family found.
type HistoryCheckResult struct {
	// Violations has one line per violated check (names and row counts, no data).
	Violations []string
	// FirstSeen is when the check began to fail without a clean run in between (zero = ok).
	FirstSeen time.Time
	// LastRun is the time of the last check (zero = never ran in this process).
	LastRun time.Time
}

// RecordCheck stores the result of one family (nil or empty = consistent). The
// first-seen time stays while the family keeps failing.
func (s *Store) RecordCheck(family string, bad []string) {
	c := s.histCheck
	if c == nil {
		return
	}
	now := s.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil {
		c.by = map[string]*checkEntry{}
	}
	e := c.by[family]
	if e == nil {
		e = &checkEntry{}
		c.by[family] = e
	}
	e.lastRun = now
	e.violations = append([]string(nil), bad...)
	switch {
	case len(bad) == 0:
		e.firstSeen = time.Time{}
	case e.firstSeen.IsZero():
		e.firstSeen = now
	}
}

// CouldNotRunLine is the line a check that could not run (an error, no disk space) shows in the
// banner and in the status API. A check that cannot run is not a clean check.
func CouldNotRunLine(err error) string {
	if errors.Is(err, ErrNotEnoughSpace) {
		return "the check could not run: not enough free disk space for the database copy"
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if r := []rune(msg); len(r) > 120 {
		msg = string(r[:120]) + "..."
	}
	return "the check could not run: " + msg
}

// CheckResult returns the last recorded result of a family. The zero value (nothing
// recorded) counts as ok.
func (s *Store) CheckResult(family string) HistoryCheckResult {
	c := s.histCheck
	if c == nil {
		return HistoryCheckResult{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.by[family]
	if e == nil {
		return HistoryCheckResult{}
	}
	return HistoryCheckResult{Violations: append([]string(nil), e.violations...), FirstSeen: e.firstSeen, LastRun: e.lastRun}
}

// RecordHistoryCheck is RecordCheck for the history family.
func (s *Store) RecordHistoryCheck(bad []string) { s.RecordCheck(CheckHistory, bad) }

// HistoryCheck is CheckResult for the history family.
func (s *Store) HistoryCheck() HistoryCheckResult { return s.CheckResult(CheckHistory) }

// CheckProblem is a family whose last check found something.
type CheckProblem struct {
	Family string
	Count  int
	Since  time.Time
}

// CheckProblems lists the families that fail now, in the order they run.
func (s *Store) CheckProblems() []CheckProblem {
	var out []CheckProblem
	for _, f := range CheckFamilies {
		if r := s.CheckResult(f); len(r.Violations) > 0 {
			out = append(out, CheckProblem{Family: f, Count: len(r.Violations), Since: r.FirstSeen})
		}
	}
	return out
}

// CheckOverview sums the last results of the consistency checks: the failing families, the families that have no
// finished run, and the time of the oldest of the other runs. A stored run counts when this process has none.
func (s *Store) CheckOverview(ctx context.Context) (failing, notRun int, last time.Time, err error) {
	for _, f := range CheckFamilies {
		r := s.CheckResult(f)
		at := r.LastRun
		switch {
		case len(r.Violations) > 0:
			failing++
			continue
		case at.IsZero():
			if f == CheckHistory && !s.hist.Enabled {
				continue // there is no history to check
			}
			run, ok, err := s.LastCheckRun(ctx, f)
			if err != nil {
				return 0, 0, time.Time{}, err
			}
			switch {
			case !ok || run.Outcome == CheckOutcomeRunning:
				notRun++
				continue
			case run.Outcome != CheckOutcomeOK:
				failing++
				continue
			}
			at = run.At
		}
		if last.IsZero() || at.Before(last) {
			last = at
		}
	}
	return failing, notRun, last, nil
}

// VerifyFamily runs the check of one family and returns its violations.
func (s *Store) VerifyFamily(ctx context.Context, family string) ([]string, error) {
	switch family {
	case CheckHistory:
		return s.VerifyHistory(ctx)
	case CheckAggregates:
		return s.VerifyAggregates(ctx)
	case CheckRollups:
		return s.VerifyRollups(ctx)
	}
	return nil, fmt.Errorf("unknown check family %q", family)
}
