package main

import (
	"context"
	"log/slog"
	"time"

	"patchsight/internal/store"
)

// assessmentSweepInterval is how often expired facts are swept. A fact that
// expires reopens the assessments that rely on it at the next sweep, so this is
// the delay of that alert.
const assessmentSweepInterval = time.Minute

// assessmentSweeper is the part of the store the sweep needs.
type assessmentSweeper interface {
	SweepAssessments(ctx context.Context) (int, error)
}

var _ assessmentSweeper = (*store.Store)(nil)

// startAssessmentSweep runs the expiry sweep of the contextual assessment
// (docs/ASSESSMENT.md) once now and then every minute until ctx is done. A
// failed sweep is logged and tried again at the next tick.
func startAssessmentSweep(ctx context.Context, st assessmentSweeper, every time.Duration, log *slog.Logger) {
	sweep := func() {
		n, err := st.SweepAssessments(ctx)
		if err != nil {
			log.Error("assessment sweep", "err", err)
		} else if n > 0 {
			log.Warn("assessments reopened because a fact expired", "count", n)
		}
	}
	sweep()
	goJob(ctx, "assessment-sweep", func(ctx context.Context) {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sweep()
			}
		}
	})
}
