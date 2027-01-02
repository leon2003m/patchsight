package web

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

func TestStartErrTextHidesTransportDetail(t *testing.T) {
	raw := errors.New(`semaphore: start: Post "https://semaphore.internal:3000/api/project/1/tasks": dial tcp 10.0.0.5:3000: connection refused`)
	for _, c := range []struct {
		err  error
		want string
	}{
		{raw, "Semaphore did not accept the task. See the PatchSight log for the reason."},
		{fmt.Errorf("wrap: %w", rollout.ErrKillSwitch), "The kill switch is active: no task is started."},
		{rollout.ErrRateLimit, "The hourly limit of tasks is reached. Try again later."},
		{rollout.ErrDisabled, "Starting tasks is disabled."},
	} {
		got := startErrText(c.err)
		if got != c.want {
			t.Errorf("startErrText(%v) = %q, want %q", c.err, got, c.want)
		}
		if strings.Contains(got, "semaphore.internal") || strings.Contains(got, "10.0.0.5") {
			t.Errorf("transport detail leaks: %q", got)
		}
	}
}

func TestValidateAndInvalidText(t *testing.T) {
	if got := validateText(errors.New(`semaphore: host: invalid host name`)); got != "host: invalid host name" {
		t.Errorf("validateText = %q", got)
	}
	got := validateText(errors.New("semaphore: host: inventory lookup: database is locked"))
	if strings.Contains(got, "database") || strings.Contains(got, "semaphore") {
		t.Errorf("lookup error leaks: %q", got)
	}
	if got := invalidText(fmt.Errorf("%w: bad ref", store.ErrInvalid)); got != "bad ref" {
		t.Errorf("invalidText = %q", got)
	}
	if _, err := parseSubnet(strings.Repeat("1", maxSubnetBytes+1)); err == nil || !strings.Contains(err.Error(), "CIDR") {
		t.Errorf("long subnet error: %v", err)
	}
}
