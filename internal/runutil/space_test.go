//go:build unix

package runutil

import (
	"path/filepath"
	"testing"
)

func TestFreeSpace(t *testing.T) {
	n, err := FreeSpace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("a writable temp dir reports no free space")
	}
	if _, err := FreeSpace(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("a missing directory must be an error, not zero bytes")
	}
}
