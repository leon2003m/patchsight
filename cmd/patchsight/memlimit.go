package main

import (
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// Part of the container memory that the Go heap may use. The rest is for the SQLite page caches,
// the memory map of the database and the other processes of the container.
const (
	memLimitNum = 70
	memLimitDen = 100
)

// defaultMemLimit sets a soft Go memory limit from the cgroup limit of the container when
// GOMEMLIMIT is not set. Without a limit the Go runtime lets the heap grow to the container limit
// and the kernel kills the process (docs/SCALE.md, section 30). The collector works harder near
// the soft limit instead. cgroup2 file first, then cgroup1; no limit or no file: nothing is set.
func defaultMemLimit(log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(p) // #nosec G304 -- fixed cgroup paths from the list above
		if err != nil {
			continue
		}
		if lim := memLimitFrom(string(b)); lim > 0 {
			debug.SetMemoryLimit(lim)
			log.Info("memory limit set", "gomemlimit_bytes", lim, "source", p)
		}
		return
	}
}

// memLimitFrom turns the text of a cgroup memory limit file into the Go limit, 0 for "no limit".
func memLimitFrom(s string) int64 {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n >= 1<<50 { // "max" or the cgroup1 "unlimited" number
		return 0
	}
	return n / memLimitDen * memLimitNum
}
