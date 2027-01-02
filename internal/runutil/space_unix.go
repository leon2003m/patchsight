//go:build unix

package runutil

import "golang.org/x/sys/unix"

// FreeSpace returns the bytes an unprivileged process can still write on the filesystem of dir.
func FreeSpace(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	// Kept on purpose: Bavail is uint64 on Linux but int64 on other unix systems, so the
	// conversion is needed for the BSDs and only redundant on Linux (unconvert).
	// #nosec G115 -- both are non-negative
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:unconvert
}
