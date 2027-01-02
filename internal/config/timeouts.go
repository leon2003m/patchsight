package config

import (
	"fmt"
	"time"
)

// Timeouts is the [timeouts] section: the time limits of the long background builds. A build that
// hits its limit is cancelled and tried again, so on a very large database (about 1.5 million
// findings) a limit that is too short makes the build loop without ever finishing.
// Durations are Go duration strings ("5m"); zero means the default.
type Timeouts struct {
	// StatusSnapshotBuild is the limit of one background build of a status API answer. Default 2m.
	StatusSnapshotBuild Duration `toml:"status_snapshot_build"`
	// DBJob is the limit of one background database job that builds a stored table (the package
	// combination table and the stored header of /vulns and /fix). Default 5m.
	DBJob Duration `toml:"db_job"`
}

// Defaults of [timeouts].
const (
	DefaultStatusSnapshotBuildTimeout = 2 * time.Minute
	DefaultDBJobTimeout               = 5 * time.Minute
	maxTimeout                        = 24 * time.Hour
)

// StatusSnapshotBuildOrDefault is the effective limit of one status snapshot build.
func (t Timeouts) StatusSnapshotBuildOrDefault() time.Duration {
	if t.StatusSnapshotBuild.Duration <= 0 {
		return DefaultStatusSnapshotBuildTimeout
	}
	return t.StatusSnapshotBuild.Duration
}

// DBJobOrDefault is the effective limit of one background database job.
func (t Timeouts) DBJobOrDefault() time.Duration {
	if t.DBJob.Duration <= 0 {
		return DefaultDBJobTimeout
	}
	return t.DBJob.Duration
}

func (t Timeouts) validate() error {
	if d := t.StatusSnapshotBuild.Duration; d < 0 || d > maxTimeout {
		return fmt.Errorf("config: timeouts.status_snapshot_build must be between 0 (default) and %s", maxTimeout)
	}
	if d := t.DBJob.Duration; d < 0 || d > maxTimeout {
		return fmt.Errorf("config: timeouts.db_job must be between 0 (default) and %s", maxTimeout)
	}
	return nil
}
