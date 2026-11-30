//go:build unix

package dbrefresh

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// lockName is the lock file in the cache dir. It is never removed: the lock is the
// flock on it, not its existence. It does not match tmpPrefix.
const lockName = ".db-refresh.lock"

// ErrLocked is returned when another refresh run holds the lock.
var ErrLocked = errors.New("another trivy-db-refresh run is in progress (lock held)")

// lock takes the exclusive, non-blocking flock of the cache dir; the returned func
// releases it. The kernel drops the lock when the process dies, so a killed run never
// blocks the next one.
func lock(cache string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(cache, lockName), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- our cache dir
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- fd fits int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil // closing the file releases the flock
}
