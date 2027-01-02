// Package rollout guards task starts: kill switch, rate limit, and the
// Semaphore allowlist. Everything that starts an Ansible task goes through
// Runner.Start.
package rollout

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"patchsight/internal/semaphore"
)

// Errors returned by Start.
var (
	ErrDisabled   = errors.New("rollout: task starting is disabled")
	ErrKillSwitch = errors.New("rollout: kill switch is active")
	ErrRateLimit  = errors.New("rollout: hourly task limit reached")
)

// Options configures a Runner.
type Options struct {
	Sem            *semaphore.Client
	Enabled        bool
	KillSwitchPath string
	MaxPerHour     int
	// MaxPerTenantPerHour caps the starts of one tenant (hosts without a tenant
	// share one bucket) next to MaxPerHour, so one tenant's admin cannot use up
	// the whole install's budget. 0 = no per-tenant cap.
	MaxPerTenantPerHour int
	RecentStarts        []time.Time // start attempts before this process began, for the rate limit
	// RecentTenantStarts are the start attempts per tenant before this process
	// began ("" = shared bucket), so the per-tenant cap survives a restart.
	RecentTenantStarts map[string][]time.Time
	// Attempt records a start attempt durably (the audit log) before the call
	// to Semaphore; a failure stops the start. It is what RecentStarts is read from.
	Attempt func(ctx context.Context, tenant string) error
	Now     func() time.Time // optional, for tests
}

// Runner starts tasks if all guards allow it.
type Runner struct {
	sem        *semaphore.Client
	enabled    bool
	killPath   string
	maxPerHour int
	perTenant  int
	attempt    func(ctx context.Context, tenant string) error
	now        func() time.Time

	mu     sync.Mutex
	starts []time.Time
	tstart map[string][]time.Time
}

// New returns a Runner.
func New(o Options) *Runner {
	r := &Runner{sem: o.Sem, enabled: o.Enabled, killPath: o.KillSwitchPath,
		maxPerHour: o.MaxPerHour, perTenant: o.MaxPerTenantPerHour, tstart: map[string][]time.Time{}, attempt: o.Attempt, now: o.Now, starts: append([]time.Time(nil), o.RecentStarts...)}
	for t, ts := range o.RecentTenantStarts {
		r.tstart[t] = append([]time.Time(nil), ts...)
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Enabled reports whether Start can ever start a task.
func (r *Runner) Enabled() bool { return r.enabled }

// KillSwitchActive reports whether the kill switch file exists. Any stat
// result other than "does not exist" counts as active (fail closed).
func (r *Runner) KillSwitchActive() bool {
	_, err := os.Stat(r.killPath)
	return !errors.Is(err, os.ErrNotExist)
}

// Validate checks a request without starting anything.
func (r *Runner) Validate(ctx context.Context, template string, vars map[string]string) error {
	return r.sem.Validate(ctx, template, vars)
}

// TaskURL is the Semaphore page of a task ("" = no link known).
func (r *Runner) TaskURL(template string, id int) string { return r.sem.TaskURL(template, id) }

// Templates and Stacks expose the allowlists for display.
func (r *Runner) Templates() []semaphore.TemplateInfo { return r.sem.Templates() }
func (r *Runner) Stacks() []string                    { return r.sem.Stacks() }

// StartForTenant is Start with the tenant the start is accounted to ("" = the
// shared bucket of hosts without a tenant).
func (r *Runner) StartForTenant(ctx context.Context, tenant, template string, vars map[string]string) (int, error) {
	if !r.enabled {
		return 0, ErrDisabled
	}
	if r.KillSwitchActive() {
		return 0, ErrKillSwitch
	}
	if err := r.sem.Validate(ctx, template, vars); err != nil {
		return 0, err
	}
	// The lock covers the counting only, not the HTTP call: the start is counted before the
	// call (below), so concurrent requests still cannot exceed the limit, and a Semaphore that
	// answers slowly (up to its client timeout) does not make every other start wait for it.
	r.mu.Lock()
	now := r.now()
	cutoff := now.Add(-time.Hour)
	kept := r.starts[:0]
	for _, t := range r.starts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	r.starts = kept
	if len(r.starts) >= r.maxPerHour {
		r.mu.Unlock()
		return 0, ErrRateLimit
	}
	tk := r.tstart[tenant][:0]
	for _, t := range r.tstart[tenant] {
		if t.After(cutoff) {
			tk = append(tk, t)
		}
	}
	if len(tk) == 0 {
		delete(r.tstart, tenant)
	} else {
		r.tstart[tenant] = tk
	}
	if r.perTenant > 0 && len(tk) >= r.perTenant {
		r.mu.Unlock()
		return 0, ErrRateLimit
	}
	// Count the attempt before the call, and keep it across a restart: a failed
	// call may still have reached Semaphore.
	if r.attempt != nil {
		if err := r.attempt(ctx, tenant); err != nil {
			r.mu.Unlock()
			return 0, fmt.Errorf("rollout: record start attempt: %w", err)
		}
	}
	r.starts = append(r.starts, now)
	r.tstart[tenant] = append(r.tstart[tenant], now)
	r.mu.Unlock()
	return r.sem.StartTask(ctx, template, vars)
}
