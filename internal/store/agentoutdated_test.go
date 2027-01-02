package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/agentbundle"
)

// Agent drift needs a bundle that is not current AND fresh data from the host.
func TestAgentOutdatedRule(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	fresh, old := at(-time.Hour), at(-MaxItemAge-time.Hour)
	for _, c := range []struct {
		name, bundle, pkgs, clocks string
		want                       bool
	}{
		{"current and fresh", agentbundle.Expected, fresh, "", false},
		{"offline: all items old, no bundle", "", old, "patchsight.reboot=" + old, false},
		{"offline: nothing at all", "", "", "", false},
		{"fresh packages, no bundle item (old agent)", "", fresh, "", true},
		{"fresh packages, stale bundle value (stored as none)", "", fresh, "patchsight.agent.bundle=" + old, true},
		{"fresh packages, other fingerprint", agentbundle.Prefix + "x", fresh, "", true},
		{"old packages, fresh other item (rpm host), no bundle", "", old, "patchsight.rpm=" + fresh, true},
		{"old packages, current bundle", agentbundle.Expected, old, "", false},
	} {
		if got := agentOutdated(c.bundle, c.pkgs, c.clocks, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// After a new expected fingerprint, a report from before the change is awaited for bundleWait.
func TestRolloutStateBundleWait(t *testing.T) {
	t.Parallel()
	changed := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return changed.Add(d).Format(time.RFC3339Nano) }
	old := agentbundle.Prefix + "x"
	for _, c := range []struct {
		name, bundle, bundleAt string
		changed                time.Time
		now                    time.Duration
		want                   string
	}{
		{"just changed", old, at(-time.Minute), changed, 0, RolloutScriptsWaiting},
		{"inside the window", old, at(-time.Hour), changed, bundleWait, RolloutScriptsWaiting},
		{"after the window", old, at(-time.Minute), changed, bundleWait + time.Second, RolloutScriptsOutdated},
		{"report newer than the change", old, at(time.Minute), changed, time.Hour, RolloutScriptsOutdated},
		{"report at the change", old, at(0), changed, time.Hour, RolloutScriptsOutdated},
		{"no bundle report", "", "", changed, time.Minute, RolloutScriptsOutdated},
		{"no report time", old, "", changed, time.Minute, RolloutScriptsOutdated},
		{"no recorded change", old, at(-time.Minute), time.Time{}, time.Minute, RolloutScriptsOutdated},
		{"change in the future", old, at(-3 * time.Hour), changed, -2 * time.Hour, RolloutScriptsOutdated},
		{"current", agentbundle.Expected, at(-time.Minute), changed, time.Minute, RolloutOK},
	} {
		now := changed.Add(c.now)
		pkgs := now.Add(-time.Minute).Format(time.RFC3339Nano)
		if got := rolloutState(false, c.bundle, c.bundleAt, pkgs, "", c.changed, now); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// The recorded time survives a restart, moves with a new fingerprint, and every reader of the store agrees.
func TestBundleWaitInStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	first, err := s.bundleChangedAt(ctx)
	if err != nil || first.IsZero() {
		t.Fatalf("no recorded time: %v %v", first, err)
	}
	s.SetClock(func() time.Time { return first.Add(24 * time.Hour) })
	if err := s.noteExpectedBundle(ctx); err != nil {
		t.Fatal(err)
	}
	if again, err := s.bundleChangedAt(ctx); err != nil || !again.Equal(first) {
		t.Fatalf("same fingerprint moved the time: %v, want %v (%v)", again, first, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE agent_bundle_expected SET fingerprint='pwb1:previous'`); err != nil {
		t.Fatal(err)
	}
	changed := first.Add(24 * time.Hour)
	if err := s.noteExpectedBundle(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := s.bundleChangedAt(ctx); err != nil || !got.Equal(changed) {
		t.Fatalf("new fingerprint: %v, want %v (%v)", got, changed, err)
	}

	now := changed.Add(time.Hour)
	s.SetClock(func() time.Time { return now })
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", PackagesAt: now.Add(-time.Minute),
		AgentBundle: agentbundle.Prefix + "x", AgentBundleAt: changed.Add(-time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	check := func(want string, outdated int) {
		t.Helper()
		hosts, err := s.ListHosts(ctx)
		if err != nil || len(hosts) != 1 {
			t.Fatalf("hosts: %v %v", hosts, err)
		}
		st, err := s.HostStatus(ctx)
		if err != nil || len(st) != 1 {
			t.Fatalf("status: %v %v", st, err)
		}
		c, err := s.RolloutCountsAll(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if hosts[0].Rollout != want || st[0].Rollout != want || st[0].AgentOutdated != (outdated == 1) || hosts[0].AgentOutdated != (outdated == 1) {
			t.Errorf("list %q, status %q/%v, want %q", hosts[0].Rollout, st[0].Rollout, st[0].AgentOutdated, want)
		}
		if c.ScriptsOutdated != outdated || c.Total() != outdated || CountRollout(hosts, 0).Total() != outdated {
			t.Errorf("counts %+v, want %d outdated", c, outdated)
		}
	}
	check(RolloutScriptsWaiting, 0)
	now = changed.Add(bundleWait + time.Minute)
	check(RolloutScriptsOutdated, 1)
}
