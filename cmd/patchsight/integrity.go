package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/metrics"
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
// The rollups check also runs once, ten minutes after the start. The aggregates check runs at the
// start only when that start applied a migration (it may have rebuilt data); otherwise it waits
// for its weekly slot, and then it runs only in the 03:xx UTC hour (the copy of the whole database
// is heavy on a small VM, so it must not run in working hours).
const (
	integrityStartDelay = 10 * time.Minute
	integrityInterval   = time.Hour
	maxViolationLines   = 20
)

type integrityStore interface {
	VerifyFamily(ctx context.Context, family string) ([]string, error)
	VerifyAggregatesOnCopy(ctx context.Context, dir string) ([]string, error)
	RecordCheck(family string, bad []string)
	RecordCheckRun(ctx context.Context, family, outcome string) error
	LastCheckRun(ctx context.Context, family string) (store.CheckRun, bool, error)
}

type integrityJob struct {
	r         integrityStore // reads: the read pool
	w         integrityStore // records the result (shared with the pool)
	dir       string         // where the private copy of the aggregates check lives
	log       *slog.Logger
	now       func() time.Time
	lastDay   int64 // UTC day of the last rollups run (0 = never)
	lastWk    int64 // UTC week in which the aggregates check finished (0 = not in this process)
	lastAggDy int64 // UTC day of the last try of the aggregates check (0 = none): at most one try a day
	migrated  bool  // this start applied at least one migration
}

// utcWeek is the number of the UTC week (Monday to Sunday) of t.
func utcWeek(t time.Time) int64 { return (t.UTC().Unix()/86400 + 3) / 7 }

// tick runs the checks that are due.
func (j *integrityJob) tick(ctx context.Context) {
	now := j.now().UTC()
	day := now.Unix()/86400 + 1
	if day != j.lastDay {
		j.lastDay = day
		j.run(ctx, store.CheckRollups)
	}
	// aggregates: only in the 03:xx UTC hour (the hourly ticker gives one tick in it), and only
	// when the week is not done. A run that did not finish (no disk space, an error) is tried
	// again at 03:xx on the next day.
	if wk := utcWeek(now) + 1; wk != j.lastWk && now.Hour() == 3 && day != j.lastAggDy {
		j.runAggregates(ctx, wk, day)
	}
}

// runAggregates runs the aggregates check and keeps the week as done only when it finished.
func (j *integrityJob) runAggregates(ctx context.Context, wk, day int64) {
	j.lastAggDy = day
	if j.run(ctx, store.CheckAggregates) {
		j.lastWk = wk
	}
}

// startup runs the rollups once after the start and records the day, so the first tick does not
// run them again. The aggregates check (a copy of the whole database) runs at the start only after a
// migration. Otherwise it keeps its weekly slot, and the stored last run decides. A run in this UTC
// week that passed counts as done. A run that found differences counts as done too, and its result
// is shown again at once (the memory of the result is empty after a restart). A run that is still
// "running" in this week did not finish (crash or OOM): it does not run again this week, and it
// shows as not ok. No run, an older run (also a restored backup), a skipped run or a run that
// could not finish leave the check due, and the 03:xx UTC tick runs it.
func (j *integrityJob) startup(ctx context.Context) {
	now := j.now().UTC()
	day := now.Unix()/86400 + 1
	wk := utcWeek(now) + 1
	j.lastDay = day
	j.run(ctx, store.CheckRollups)
	if j.migrated {
		j.runAggregates(ctx, wk, day)
		return
	}
	last, ok, err := j.r.LastCheckRun(ctx, store.CheckAggregates)
	switch {
	case err != nil:
		j.log.Warn("aggregates check: the last run is not readable; it runs in the next 03:xx UTC hour", "err", err)
	case ok && utcWeek(last.At)+1 == wk && last.Outcome == store.CheckOutcomeOK:
		j.lastWk = wk
		j.log.Info("aggregates check waits for its weekly slot (no migration at this start)", "last_run", last.At.Format(time.RFC3339))
	case ok && utcWeek(last.At)+1 == wk && (last.Outcome == store.CheckOutcomeViolations || last.Outcome == store.CheckOutcomeRunning):
		j.lastWk = wk
		at := last.At.Format(time.RFC3339)
		line, msg := "differences were found at "+at+"; the details are in the log of that run (not run again this week)", "aggregates check found differences in this week; shown again, not run again"
		if last.Outcome == store.CheckOutcomeRunning {
			line, msg = "the run of "+at+" did not finish (crash or OOM?); it is not run again this week", "aggregates check: the last run did not finish (crash or OOM?); not run again this week"
		}
		j.w.RecordCheck(store.CheckAggregates, []string{line})
		j.log.Warn(msg, "last_run", at)
	default:
		if ok && (last.Outcome == store.CheckOutcomeNoSpace || last.Outcome == store.CheckOutcomeError) {
			// the memory of the result is empty after a restart; the check is still not clean
			j.w.RecordCheck(store.CheckAggregates, []string{"the last check run could not run (" + last.Outcome + ") at " + last.At.Format(time.RFC3339) + "; it tries again in the 03:xx UTC hour"})
		}
		j.log.Info("aggregates check is due: it runs in the next 03:xx UTC hour", "last_run_ok", ok, "last_run", last.At.Format(time.RFC3339), "outcome", last.Outcome)
	}
}

// A copy that a running process still writes must stay. The service removes only entries that have
// not changed for verifyLeftoverAge (a copy of a dead process stops changing). The copy of the
// command line has its own prefix and a longer age, because a copy of a large database takes time.
const (
	verifyLeftoverAge    = 30 * time.Minute
	cliVerifyLeftoverAge = 24 * time.Hour
)

// newestMod is the newest modification time of path and of what is directly below it.
func newestMod(path string) time.Time {
	var newest time.Time
	if fi, err := os.Lstat(path); err == nil {
		newest = fi.ModTime()
	}
	if es, err := os.ReadDir(path); err == nil {
		for _, e := range es {
			if fi, err := e.Info(); err == nil && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
	}
	return newest
}

// removeVerifyLeftovers deletes the copies that dead processes left in dir: pw-verify-* (service;
// directories, and files of the old form) older than 30 minutes, and pw-cliverify-* (command line)
// older than 24 hours. The service calls it at the start and before each aggregates run. A newer entry may belong to a live process, for example the old service during
// a restart or a running "patchsight -verify", so it stays.
func removeVerifyLeftovers(dir string, log *slog.Logger, now time.Time) {
	for _, c := range []struct {
		prefix string
		age    time.Duration
	}{{store.VerifyCopyPrefix, verifyLeftoverAge}, {store.CLIVerifyCopyPrefix, cliVerifyLeftoverAge}} {
		matches, err := filepath.Glob(filepath.Join(dir, c.prefix+"*"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if now.Sub(newestMod(m)) < c.age {
				log.Info("kept a recent verification copy; it may belong to a running process", "path", m)
				continue
			}
			if err := os.RemoveAll(m); err != nil {
				log.Warn("could not remove a leftover verification copy", "path", m, "err", err)
				continue
			}
			log.Warn("removed a leftover verification copy of a dead process", "path", m)
		}
	}
}

// run checks one family and records the result (in memory for the banner, and for the aggregates
// check also in the database for the schedule and for doctor). It reports whether the check finished.
func (j *integrityJob) run(ctx context.Context, family string) (finished bool) {
	t := time.Now()
	var bad []string
	var err error
	var heap []any // start_heap_mib and max_heap_mib; only the aggregates run samples the Go heap
	// The stored result outlives the context: a stop during the run must not leave "running".
	rctx := context.WithoutCancel(ctx)
	if family == store.CheckAggregates {
		// A copy of a crashed process is old enough now. "running" stays in the database when the
		// process dies during the copy, so the next start can see the crash.
		if j.dir != "" {
			removeVerifyLeftovers(j.dir, j.log, j.now())
		}
		if rerr := j.w.RecordCheckRun(rctx, family, store.CheckOutcomeRunning); rerr != nil {
			j.log.Warn("could not store the start of the check run", "family", family, "err", rerr)
		}
		hs := startHeapSampler(ctx)
		bad, err = j.r.VerifyAggregatesOnCopy(ctx, j.dir)
		hs0, hs1 := hs.stop()
		heap = []any{"start_heap_mib", int(hs0), "max_heap_mib", int(hs1)}
	} else {
		bad, err = j.r.VerifyFamily(ctx, family)
	}
	outcome := store.CheckOutcomeOK
	switch {
	case errors.Is(err, store.ErrNotEnoughSpace):
		outcome = store.CheckOutcomeNoSpace
		j.w.RecordCheck(family, []string{store.CouldNotRunLine(err)})
		j.log.Warn("consistency check skipped: not enough free disk space; tries again in the 03:xx UTC hour of the next day", append([]any{"family", family, "err", err}, heap...)...)
	case err != nil:
		outcome = store.CheckOutcomeError
		if ctx.Err() == nil { // a stop of the service is not a failed check
			j.w.RecordCheck(family, []string{store.CouldNotRunLine(err)})
		}
		j.log.Error("consistency check could not run", append([]any{"family", family, "err", err}, heap...)...)
	case len(bad) > 0:
		outcome = store.CheckOutcomeViolations
		j.w.RecordCheck(family, bad)
		j.log.Error("CONSISTENCY CHECK FAILED", append([]any{"family", family, "violations", capLines(bad), "took", time.Since(t).Round(time.Second)}, heap...)...)
	default:
		j.w.RecordCheck(family, nil)
		j.log.Info("consistency check passed", append([]any{"family", family, "took", time.Since(t).Round(time.Second)}, heap...)...)
	}
	// The outcome is stored so that a restart restores it. A stop of the service is not a result of the rollups.
	if family == store.CheckAggregates || ctx.Err() == nil {
		if rerr := j.w.RecordCheckRun(rctx, family, outcome); rerr != nil {
			j.log.Warn("could not store the check run", "family", family, "err", rerr)
		}
	}
	// A run that found differences is finished for the week: the result stays visible (log, banner,
	// doctor), and a full copy every day would only add load. Only a skipped or failed run is retried.
	return outcome == store.CheckOutcomeOK || outcome == store.CheckOutcomeViolations
}

// heapSampler reads the Go heap (live and not yet freed objects) every few seconds while a check
// runs, to learn how much of the memory peak of the copy is Go heap.
type heapSampler struct {
	done   chan struct{}
	result chan [2]float64
}

const heapSampleEvery = 3 * time.Second

func heapMiB() float64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return float64(s[0].Value.Uint64()) / (1 << 20)
}

func startHeapSampler(ctx context.Context) *heapSampler {
	h := &heapSampler{done: make(chan struct{}), result: make(chan [2]float64, 1)}
	start := heapMiB()
	go func() {
		max := start
		t := time.NewTicker(heapSampleEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				<-h.done
				h.result <- [2]float64{start, max}
				return
			case <-h.done:
				if v := heapMiB(); v > max {
					max = v
				}
				h.result <- [2]float64{start, max}
				return
			case <-t.C:
				if v := heapMiB(); v > max {
					max = v
				}
			}
		}
	}()
	return h
}

// stop ends the sampling and returns the heap at the start and the highest sample, in MiB.
func (h *heapSampler) stop() (start, max float64) {
	close(h.done)
	r := <-h.result
	return r[0], r[1]
}

func capLines(bad []string) []string {
	if len(bad) <= maxViolationLines {
		return bad
	}
	return append(append([]string(nil), bad[:maxViolationLines]...), fmt.Sprintf("... and %d more", len(bad)-maxViolationLines))
}

// startIntegrityJobs starts the background checks (see above).
func startIntegrityJobs(ctx context.Context, w, r *store.Store, dbPath string, log *slog.Logger) {
	j := &integrityJob{r: r, w: w, dir: filepath.Dir(dbPath), log: log, now: time.Now, migrated: w.MigrationsApplied() > 0}
	removeVerifyLeftovers(j.dir, log, j.now())
	// before the status page serves and before the first run: the results of before the restart
	if err := w.RestoreChecks(ctx); err != nil {
		log.Warn("consistency checks: the stored last runs are not readable; they show as not passed until they run", "err", err)
	}
	goJob(ctx, "integrity", func(ctx context.Context) {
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
	})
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
			if _, writeErr := fmt.Fprintln(errw, "verify:", err); writeErr != nil {
				return 2
			}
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
		if _, writeErr := fmt.Fprintln(errw, "verify:", err); writeErr != nil {
			return 2
		}
		return 2
	}
	defer func() {
		// Verification uses a read-only store; close failures cannot affect its result.
		_ = st.Close()
	}()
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
			bad, err = st.VerifyAggregatesOnCopyAs(ctx, tmpDir, store.CLIVerifyCopyPrefix)
		} else {
			bad, err = st.VerifyFamily(ctx, f)
		}
		switch {
		case err != nil:
			if _, writeErr := fmt.Fprintf(errw, "%s: could not run: %v\n", f, err); writeErr != nil {
				code = 2
				continue
			}
			code = 2
		case len(bad) > 0:
			if _, writeErr := fmt.Fprintf(out, "%s: %d violation(s)\n  %s\n", f, len(bad), strings.Join(bad, "\n  ")); writeErr != nil {
				code = 2
				continue
			}
			if code == 0 {
				code = 1
			}
		default:
			if _, writeErr := fmt.Fprintf(out, "%s: ok (%s)\n", f, time.Since(t).Round(time.Millisecond)); writeErr != nil {
				code = 2
			}
		}
	}
	return code
}
