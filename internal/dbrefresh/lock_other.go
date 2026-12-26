//go:build !unix

package dbrefresh

import "errors"

const lockName = ".db-refresh.lock"

// ErrLocked is returned when another refresh run holds the lock.
var ErrLocked = errors.New("another trivy-db-refresh run is in progress (lock held)")

// lock is a no-op where flock does not exist (the refresh runs on Linux in production).
func lock(string) (func(), error) { return func() {}, nil }
