package main

import (
	"context"
	"log/slog"
	"time"

	"patchsight/internal/store"
)

// historyInterval is how often the history job looks at the clock. The daily
// snapshot runs on the first tick of a UTC day; prune and verify run once per day.
const historyInterval = time.Hour

// historyJobs is the part of the store the history job uses.
type historyJobs interface {
	SnapshotDaily(ctx context.Context) (bool, error)
	PruneHistory(ctx context.Context) (store.HistoryPruned, error)
	VerifyHistory(ctx context.Context) ([]string, error)
	HistoryBackfillLives(ctx context.Context) error
	HistoryBackfillImages(ctx context.Context) error
	HistoryBackfillPastFixes(ctx context.Context) error
	HistorySweepGone(ctx context.Context) (int, error)
	HistoryHealDeploys(ctx context.Context) (int, error)
}

// historyStore runs the consistency check on the read pool (it writes nothing,
// and its scans must not hold the single writer connection); every other job
// uses the writer.
type historyStore struct {
	*store.Store
	r *store.Store
}

func (h historyStore) VerifyHistory(ctx context.Context) ([]string, error) {
	bad, err := h.r.VerifyHistory(ctx)
	outcome := store.CheckOutcomeOK
	switch {
	case err == nil:
		h.Store.RecordHistoryCheck(bad) // shown in the UI banner and the status API
		if len(bad) > 0 {
			outcome = store.CheckOutcomeViolations
		}
	case ctx.Err() == nil:
		h.Store.RecordHistoryCheck([]string{store.CouldNotRunLine(err)}) // a check that cannot run is not clean
		outcome = store.CheckOutcomeError
	default:
		return bad, err // a stop of the service is not a result
	}
	// stored so that a restart restores it (store.RestoreChecks)
	if rerr := h.Store.RecordCheckRun(context.WithoutCancel(ctx), store.CheckHistory, outcome); rerr != nil {
		slog.Warn("could not store the check run", "family", store.CheckHistory, "err", rerr)
	}
	return bad, err
}

// historyJob is the state of the history job between ticks.
type historyJob struct {
	st  historyJobs
	log *slog.Logger
	now func() time.Time
	// maintDay is the UTC day (unix day number + 1; 0 = never) of the last
	// prune and verify run.
	maintDay int64
}

// tick runs one round: the daily snapshot (a no-op when today's exists), and,
// once per UTC day, the gone-host sweep, the retention prune and the consistency check. The check
// runs after the snapshot, so the snapshot is covered. Errors are logged and
// never stop the job; a violated invariant is logged at error level.
func (j *historyJob) tick(ctx context.Context) { j.run(ctx, false) }

// run is tick; with asyncVerify the consistency check runs in its own goroutine
// (the start-up round: the check scans the whole history and must not delay the
// listeners). Its result is logged the same way.
func (j *historyJob) run(ctx context.Context, asyncVerify bool) {
	if wrote, err := j.st.SnapshotDaily(ctx); err != nil {
		j.log.Error("history daily snapshot", "err", err)
	} else if wrote {
		j.log.Info("history daily snapshot written")
	}
	day := j.now().UTC().Unix()/86400 + 1
	if day == j.maintDay {
		return
	}
	j.maintDay = day
	if n, err := j.st.HistorySweepGone(ctx); err != nil {
		j.log.Error("history gone sweep", "err", err)
	} else if n > 0 {
		j.log.Info("history lives of gone hosts closed", "lives", n)
	}
	if p, err := j.st.PruneHistory(ctx); err != nil {
		j.log.Error("history prune", "err", err)
	} else if p != (store.HistoryPruned{}) {
		j.log.Info("history pruned", "finding_lives", p.FindingLives, "image_lives", p.ImageLives, "daily_host_rows", p.DailyHostRows)
	}
	// Self-heal of the container deployments before the check (a container and its
	// open deployment may drift apart; the repair is idempotent and writes no event).
	if n, err := j.st.HistoryHealDeploys(ctx); err != nil {
		j.log.Error("history container deployment heal", "err", err)
	} else if n > 0 {
		j.log.Warn("history container deployments healed", "rows", n)
	}
	if asyncVerify {
		goJob(ctx, "history-verify", j.verify)
		return
	}
	j.verify(ctx)
}

func (j *historyJob) verify(ctx context.Context) {
	bad, err := j.st.VerifyHistory(ctx)
	switch {
	case err != nil:
		j.log.Error("history verify", "err", err)
	case len(bad) > 0:
		j.log.Error("HISTORY CONSISTENCY CHECK FAILED", "violations", bad)
	}
}

// startHistoryJobs starts the daily snapshot, retention prune and consistency
// check. With history disabled it starts nothing.
func startHistoryJobs(ctx context.Context, enabled bool, st historyJobs, log *slog.Logger) {
	if !enabled {
		return
	}
	j := &historyJob{st: st, log: log, now: time.Now}
	// The open-life backfill is resumable and idempotent; a failure is logged and
	// the next start resumes (a scanned host is backfilled by its own scan).
	goJob(ctx, "history-backfill", func(ctx context.Context) {
		if err := st.HistoryBackfillLives(ctx); err != nil {
			log.Error("history open-life backfill", "err", err)
		}
		if err := st.HistoryBackfillImages(ctx); err != nil {
			log.Error("history image-life backfill", "err", err)
		}
		// Past fixes (verified_fixed proposals) and rollouts; waits for the open-life
		// backfill above and is idempotent (docs/HISTORY-DESIGN.md H10).
		if err := st.HistoryBackfillPastFixes(ctx); err != nil {
			log.Error("history past-fix backfill", "err", err)
		}
	})
	goJob(ctx, "history", func(ctx context.Context) {
		// The first run (the daily snapshot of the counts, the sweep and the prune) takes seconds
		// on a big fleet and the first start of a day does it: it must not delay serving.
		j.run(ctx, true)
		t := time.NewTicker(historyInterval)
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
