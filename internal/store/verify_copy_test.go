package store

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The VACUUM INTO copy holds the data of all tenants: it must be private (file 0600 in a
// 0700 directory) even with an open umask, and nothing stays behind.
func TestVerifyCopyIsPrivate(t *testing.T) {
	t.Parallel()
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o777))
	s, err := Open(filepath.Join(dir, "v.db"))
	must(t, err)
	defer s.Close()
	path, cleanup, err := s.vacuumCopy(context.Background(), dir, VerifyCopyPrefix)
	must(t, err)
	fi, err := os.Stat(path)
	must(t, err)
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("copy mode %o, want 600", m)
	}
	di, err := os.Stat(filepath.Dir(path))
	must(t, err)
	if filepath.Dir(path) == dir {
		t.Errorf("copy is not in a private directory: %s", path)
	} else if m := di.Mode().Perm(); m != 0o700 {
		t.Errorf("copy directory mode %o, want 700", m)
	}
	cleanup()
	if left, _ := filepath.Glob(filepath.Join(dir, "pw-verify-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
