package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"patchsight/internal/store"
)

// The consistency checks of the derived data. The history check runs in the history job
// (history.go). The two checks here run in the background and show their result in the
// configuration warnings and in the status API (store.CheckProblems):
//
//   - rollups: the host summaries, read-only on the read pool; once a day.
//   - aggregates: the derived tables of /vulns. The check rebuilds them inside a write
//     transaction and rolls it back (18 s at 60,000 findings: too long for the writer), so it
//     runs on a private copy of the database made from the read side. Once a week, because
//     the copy takes the disk space of the database.
//
// Both also run once, ten minutes after the start (a migration may have rebuilt data).
const (
	integrityStartDelay = 10 * time.Minute
	integrityInterval   = time.Hour
	maxViolationLines   = 20
)

type integrityStore interface {
	VerifyFamily(ctx context.Context, family string) ([]string, error)
	VerifyAggregatesOnCopy(ctx context.Context, dir string) ([]string, error)
	RecordCheck(family string, bad []string)
}

type integrityJob struct {
	r       integrityStore // reads: the read pool
	w       integrityStore // records the result (shared with the pool)
	dir     string         // where the private copy of the aggregates check lives
	log     *slog.Logger
	now     func() time.Time
	lastDay int64 // UTC day of the last rollups run (0 = never)
	lastWk  int64 // UTC week of the last aggregates run (0 = never)
}

// utcWeek is the number of the UTC week (Monday to Sunday) of t.
func utcWeek(t time.Time) int64 { return (t.UTC().Unix()/86400 + 3) / 7 }

// tick runs the checks that are due.
func (j *integrityJob) tick(ctx context.Context) {
	now := j.now().UTC()
	if day := now.Unix()/86400 + 1; day != j.lastDay {
		j.lastDay = day
		j.run(ctx, store.CheckRollups)
	}
	// aggregates: the first tick of a UTC week, from 03:00 on (the maintenance of the day is done)
	if wk := utcWeek(now) + 1; wk != j.lastWk && now.Hour() >= 3 {
		j.lastWk = wk
		j.run(ctx, store.CheckAggregates)
	}
}

// startup runs both families once after the start and records the day and the week, so the
// first tick does not run them again.
func (j *integrityJob) startup(ctx context.Context) {
	now := j.now().UTC()
	j.lastDay = now.Unix()/86400 + 1
	j.lastWk = utcWeek(now) + 1
	j.run(ctx, store.CheckRollups)
	j.run(ctx, store.CheckAggregates)
}

// run checks one family and records the result.
func (j *integrityJob) run(ctx context.Context, family string) {
	t := time.Now()
	var bad []string
	var err error
	if family == store.CheckAggregates {
		bad, err = j.r.VerifyAggregatesOnCopy(ctx, j.dir)
	} else {
		bad, err = j.r.VerifyFamily(ctx, family)
	}
	switch {
	case err != nil:
		j.log.Error("consistency check could not run", "family", family, "err", err)
	case len(bad) > 0:
		j.w.RecordCheck(family, bad)
		j.log.Error("CONSISTENCY CHECK FAILED", "family", family, "violations", capLines(bad), "took", time.Since(t).Round(time.Second))
	default:
		j.w.RecordCheck(family, nil)
		j.log.Info("consistency check passed", "family", family, "took", time.Since(t).Round(time.Second))
	}
}

func capLines(bad []string) []string {
	if len(bad) <= maxViolationLines {
		return bad
	}
	return append(append([]string(nil), bad[:maxViolationLines]...), fmt.Sprintf("... and %d more", len(bad)-maxViolationLines))
}

// startIntegrityJobs starts the background checks (see above).
func startIntegrityJobs(ctx context.Context, w, r *store.Store, dbPath string, log *slog.Logger) {
	j := &integrityJob{r: r, w: w, dir: filepath.Dir(dbPath), log: log, now: time.Now}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(integrityStartDelay):
		}
		j.startup(ctx)
		t := time.NewTicker(integrityInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				j.tick(ctx)
			}
		}
	}()
}

// runVerify is "patchsight -verify": it opens the database read-only, runs every check family
// (history, derived tables of /vulns, host summaries), prints what differs and returns the exit
// code: 0 all consistent, 1 a check found a violation, 2 a check could not run. It writes nothing
// to the live database. With dbPath the database is named directly and no config file is read (the default
// history windows apply); the aggregates check works on a private copy in tmpDir (default: the
// directory of the database; the copy has the size of the database and is removed at the end).
func runVerify(configPath, dbPath, tmpDir string, out, errw io.Writer) int {
	opts := store.HistoryOptions{Enabled: true} // the default windows
	if dbPath == "" {
		cfg, err := loadConfig(configPath)
		if err != nil {
			fmt.Fprintln(errw, "verify:", err)
			return 2
		}
		dbPath = cfg.DBPath
		opts = store.HistoryOptions{
			Enabled: true, GoneGrace: cfg.History.GoneGraceOrDefault(), RetainFindings: cfg.History.RetainFindingsOrDefault(),
			RetainDailyHostCounts: cfg.History.RetainDailyHostCountsOrDefault(), PruneBatch: cfg.History.PruneBatchOrDefault(),
		}
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		fmt.Fprintln(errw, "verify:", err)
		return 2
	}
	defer st.Close()
	st.SetHistory(opts)
	return verifyAll(context.Background(), st, tmpDir, out, errw)
}

// verifyAll runs the families on st and prints the result.
func verifyAll(ctx context.Context, st *store.Store, tmpDir string, out, errw io.Writer) int {
	code := 0
	for _, f := range store.CheckFamilies {
		t := time.Now()
		var bad []string
		var err error
		if f == store.CheckAggregates {
			bad, err = st.VerifyAggregatesOnCopy(ctx, tmpDir)
		} else {
			bad, err = st.VerifyFamily(ctx, f)
		}
		switch {
		case err != nil:
			fmt.Fprintf(errw, "%s: could not run: %v\n", f, err)
			code = 2
		case len(bad) > 0:
			fmt.Fprintf(out, "%s: %d violation(s)\n  %s\n", f, len(bad), strings.Join(bad, "\n  "))
			if code == 0 {
				code = 1
			}
		default:
			fmt.Fprintf(out, "%s: ok (%s)\n", f, time.Since(t).Round(time.Millisecond))
		}
	}
	return code
}
