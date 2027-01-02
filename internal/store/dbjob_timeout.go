package store

import (
	"sync/atomic"
	"time"
)

// DefaultDBJobTimeout is the limit of one background database job (the package combination table and
// the stored header) when none is set.
const DefaultDBJobTimeout = 5 * time.Minute

var dbJobTimeout atomic.Int64 // nanoseconds, 0 = default

// SetDBJobTimeout sets the limit of one background database job (<= 0 = the default). The program calls
// it once at start. It is process-wide because the jobs run on copies of the store.
func SetDBJobTimeout(d time.Duration) { dbJobTimeout.Store(int64(d)) }

// DBJobTimeout is the limit of one background database job.
func DBJobTimeout() time.Duration {
	if d := time.Duration(dbJobTimeout.Load()); d > 0 {
		return d
	}
	return DefaultDBJobTimeout
}
