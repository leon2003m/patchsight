package rollout

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

// StatusSource reads Semaphore task status (read-only token).
type StatusSource interface {
	TaskStatus(ctx context.Context, id int) (string, error)
}

// ApprovalStore is the part of the store the poller needs.
type ApprovalStore interface {
	ListStartedApprovals(ctx context.Context) ([]store.Approval, error)
	FinishApproval(ctx context.Context, actor string, id int64, status string, taskID int, detail string) error
}

// Poller moves approvals from "started" to the final Semaphore task status
// (success, error, stopped) and writes an audit entry for each.
type Poller struct {
	Sem   StatusSource
	Store ApprovalStore
	Log   *slog.Logger
	// MaxAge: a started approval whose status still cannot be read after
	// this long is marked "unknown" so it is visible and polling stops.
	// Zero means 24h.
	MaxAge time.Duration
	Now    func() time.Time // optional, for tests
}

// Run polls until ctx is done.
func (p *Poller) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once checks every started approval one time.
func (p *Poller) Once(ctx context.Context) {
	as, err := p.Store.ListStartedApprovals(ctx)
	if err != nil {
		p.Log.Error("poll: list approvals", "err", err)
		return
	}
	for _, a := range as {
		st, err := p.Sem.TaskStatus(ctx, a.TaskID)
		switch {
		case errors.Is(err, semaphore.ErrTaskNotFound):
			st = "lost" // task vanished in Semaphore: stop polling it
		case err != nil:
			p.Log.Warn("poll: task status", "approval", a.ID, "task", a.TaskID, "err", err)
			if !p.expired(a) {
				continue
			}
			st = "unknown" // status unreadable for too long: check Semaphore by hand
		case !semaphore.IsFinal(st):
			continue
		}
		if err := p.Store.FinishApproval(ctx, "system", a.ID, st, a.TaskID, ""); err != nil {
			p.Log.Error("poll: finish approval", "approval", a.ID, "err", err)
		}
	}
}

func (p *Poller) expired(a store.Approval) bool {
	maxAge, now := p.MaxAge, p.Now
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if now == nil {
		now = time.Now
	}
	created, err := time.Parse(time.RFC3339Nano, a.CreatedAt)
	return err == nil && now().Sub(created) > maxAge
}
