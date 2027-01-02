package config

import (
	"errors"
	"time"
)

// History is the [history] section: the patch history (docs/HISTORY-DESIGN.md).
// Off by default in code; a production install turns it on. Durations are Go
// duration strings ("168h"); zero means the default.
type History struct {
	// Enabled switches the capture hooks on. The dimension tables (hist_hosts,
	// hist_digests) are kept either way.
	Enabled bool `toml:"enabled"`
	// RetainFindings is how long closed host finding lives and the image lives of
	// retired digests are kept. Default 17520h (24 months).
	RetainFindings Duration `toml:"retain_findings"`
	// GoneGrace is how long a host may be missing from the snapshot before the
	// nightly sweeper closes its lives with reason host_gone. Default 168h (7 days).
	GoneGrace Duration `toml:"gone_grace"`
	// RetainDailyHostCounts is how long daily_host_counts keep one row per day;
	// older rows are thinned to Mondays. Default 9480h (395 days, 13 months).
	RetainDailyHostCounts Duration `toml:"retain_daily_host_counts"`
	// PruneBatch is the maximum number of rows the nightly prune deletes per
	// transaction. Default 5000.
	PruneBatch int `toml:"prune_batch"`
	// MaxPkgChangesPerHostDay is the churn limit of the package change log: a
	// host with this many change rows on one day (UTC) gets an inventory gap for
	// the rest of the day instead of more rows; the next day closes the gap with
	// the net changes. A diff that starts below the limit is written in full.
	// Default 10000.
	MaxPkgChangesPerHostDay int `toml:"max_pkg_changes_per_host_day"`
	// MaxStateEventsPerHostDay is the churn limit of the reboot and OS events of
	// a host per day; further flips replace the last event of the day. Default 50.
	MaxStateEventsPerHostDay int `toml:"max_state_events_per_host_day"`
}

// Defaults of [history].
const (
	DefaultHistoryRetainFindings       = 24 * 30 * 24 * time.Hour
	DefaultHistoryGoneGrace            = 7 * 24 * time.Hour
	DefaultHistoryRetainDailyHostCount = 395 * 24 * time.Hour
	DefaultHistoryPruneBatch           = 5000
	DefaultHistoryMaxPkgChanges        = 10000
	DefaultHistoryMaxStateEvents       = 50
)

// RetainFindingsOrDefault is the effective retention of closed finding lives.
func (h History) RetainFindingsOrDefault() time.Duration {
	if h.RetainFindings.Duration <= 0 {
		return DefaultHistoryRetainFindings
	}
	return h.RetainFindings.Duration
}

// GoneGraceOrDefault is the effective grace period of a missing host.
func (h History) GoneGraceOrDefault() time.Duration {
	if h.GoneGrace.Duration <= 0 {
		return DefaultHistoryGoneGrace
	}
	return h.GoneGrace.Duration
}

// RetainDailyHostCountsOrDefault is the effective daily-resolution window of daily_host_counts.
func (h History) RetainDailyHostCountsOrDefault() time.Duration {
	if h.RetainDailyHostCounts.Duration <= 0 {
		return DefaultHistoryRetainDailyHostCount
	}
	return h.RetainDailyHostCounts.Duration
}

// PruneBatchOrDefault is the effective prune batch size.
func (h History) PruneBatchOrDefault() int {
	if h.PruneBatch <= 0 {
		return DefaultHistoryPruneBatch
	}
	return h.PruneBatch
}

// MaxPkgChangesPerHostDayOrDefault is the effective daily change-row limit per host.
func (h History) MaxPkgChangesPerHostDayOrDefault() int {
	if h.MaxPkgChangesPerHostDay <= 0 {
		return DefaultHistoryMaxPkgChanges
	}
	return h.MaxPkgChangesPerHostDay
}

// MaxStateEventsPerHostDayOrDefault is the effective daily reboot and OS event limit per host.
func (h History) MaxStateEventsPerHostDayOrDefault() int {
	if h.MaxStateEventsPerHostDay <= 0 {
		return DefaultHistoryMaxStateEvents
	}
	return h.MaxStateEventsPerHostDay
}

func (h History) validate() error {
	if h.RetainFindings.Duration < 0 || h.GoneGrace.Duration < 0 || h.RetainDailyHostCounts.Duration < 0 {
		return errors.New("config: history durations must not be negative")
	}
	if h.PruneBatch < 0 || h.PruneBatch > 1_000_000 {
		return errors.New("config: history.prune_batch must be between 0 (default) and 1000000")
	}
	if h.MaxPkgChangesPerHostDay < 0 || h.MaxPkgChangesPerHostDay > 10_000_000 {
		return errors.New("config: history.max_pkg_changes_per_host_day must be between 0 (default) and 10000000")
	}
	if h.MaxStateEventsPerHostDay < 0 || h.MaxStateEventsPerHostDay > 100_000 {
		return errors.New("config: history.max_state_events_per_host_day must be between 0 (default) and 100000")
	}
	return nil
}
