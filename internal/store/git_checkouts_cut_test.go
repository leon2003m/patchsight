package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// A checkout that a cut list does not name stays; a complete list removes it.
func TestRecordCutGitCheckoutsKeepsRows(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	co := func(path string) inventory.GitCheckout {
		return inventory.GitCheckout{Path: path, Remote: "https://github.com/acme/tool", Head: "abcdef0", Describe: "v1.0.0"}
	}
	count := func() int {
		cs, err := s.GitCheckouts(ctx, "srv")
		if err != nil {
			t.Fatal(err)
		}
		return len(cs)
	}
	if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{co("/opt/a"), co("/opt/b")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCutGitCheckouts(ctx, "srv", []inventory.GitCheckout{co("/opt/a")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("cut list: %d checkouts, want 2", n)
	}
	if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{co("/opt/a")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("complete list: %d checkouts, want 1", n)
	}
}
