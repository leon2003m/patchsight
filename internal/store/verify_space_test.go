package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestVerifyCopySkipsWithoutSpace(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := freeSpaceFn
	freeSpaceFn = func(string) (uint64, error) { return 1, nil }
	defer func() { freeSpaceFn = old }()
	if _, err := st.VerifyAggregatesOnCopy(context.Background(), ""); !errors.Is(err, ErrNotEnoughSpace) {
		t.Fatalf("got %v, want ErrNotEnoughSpace", err)
	}
}
