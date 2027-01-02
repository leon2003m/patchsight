package rollout

import "context"

// Start starts a task. Order of checks: disabled, kill switch,
// validation (inside the Semaphore client), rate limit.
func (r *Runner) Start(ctx context.Context, template string, vars map[string]string) (int, error) {
	return r.StartForTenant(ctx, "", template, vars)
}
