//go:build linux

package dbrefresh

import "golang.org/x/sys/unix"

// exchange atomically swaps two paths (renameat2), so the live path never disappears.
func exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
