package main

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

// Background jobs (feeds, scanners, rankers, history writers) start through
// goJob. It does two things for every job:
//
//   - the job is tracked, so shutdown waits for it (bounded) before the
//     database closes. A job that is cut off mid-transaction by "database is
//     closed" is the failure this prevents.
//   - a panic in the job is recovered and logged with its stack instead of
//     killing the whole process (web UI and status API included). A job that
//     panicked is started again after jobRestartDelay, so a data-driven panic
//     costs one tick, never a crash loop and never a tight restart loop.
//
// HTTP handlers are not wrapped: net/http recovers those itself.

// jobRestartDelay is the pause before a job that panicked starts again.
const jobRestartDelay = time.Minute

// jobStopTimeout bounds how long shutdown waits for background jobs.
const jobStopTimeout = 25 * time.Second

type jobGroup struct {
	log          *slog.Logger
	restartDelay time.Duration
	wg           sync.WaitGroup
	mu           sync.Mutex
	running      map[string]int
}

func newJobGroup(log *slog.Logger) *jobGroup {
	return &jobGroup{log: log, restartDelay: jobRestartDelay, running: map[string]int{}}
}

type jobsKey struct{}

// withJobs returns a context that carries the group to goJob.
func withJobs(ctx context.Context, g *jobGroup) context.Context {
	return context.WithValue(ctx, jobsKey{}, g)
}

// goJob runs fn in a tracked goroutine with panic recovery. The group comes
// from ctx; without one (tests of a single start function) the job is still
// recovered but nothing waits for it.
func goJob(ctx context.Context, name string, fn func(context.Context)) {
	g, _ := ctx.Value(jobsKey{}).(*jobGroup)
	if g == nil {
		g = newJobGroup(slog.Default())
	}
	g.Go(ctx, name, fn)
}

// Go runs fn until it returns without a panic. After a panic it logs the
// stack, waits restartDelay (or until ctx ends) and runs fn again.
func (g *jobGroup) Go(ctx context.Context, name string, fn func(context.Context)) {
	g.wg.Add(1)
	g.mu.Lock()
	g.running[name]++
	g.mu.Unlock()
	go func() {
		defer func() {
			g.mu.Lock()
			if g.running[name]--; g.running[name] <= 0 {
				delete(g.running, name)
			}
			g.mu.Unlock()
			g.wg.Done()
		}()
		for ctx.Err() == nil {
			if !g.runOnce(ctx, name, fn) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(g.restartDelay):
			}
		}
	}()
}

// runOnce reports whether fn panicked (and so should run again).
func (g *jobGroup) runOnce(ctx context.Context, name string, fn func(context.Context)) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			g.log.Error("background job panicked; it runs again after a pause", "job", name, "panic", r, "restart_in", g.restartDelay, "stack", string(debug.Stack()))
		}
	}()
	fn(ctx)
	return false
}

// Wait blocks until every job has returned or timeout passes. It returns the
// names of the jobs that did not stop (nil when all did) and never hangs.
func (g *jobGroup) Wait(timeout time.Duration) []string {
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var left []string
	for n := range g.running {
		left = append(left, n)
	}
	return left
}
