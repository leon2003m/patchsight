package store

import (
	"context"
	"testing"
)

func TestSetBulkLoadRoundTrip(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	mode := func() (string, int) {
		var j string
		var sy int
		if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&j); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRow(`PRAGMA synchronous`).Scan(&sy); err != nil {
			t.Fatal(err)
		}
		return j, sy
	}
	if err := s.SetBulkLoad(ctx, true); err != nil {
		t.Fatal(err)
	}
	if j, sy := mode(); j != "memory" || sy != 0 {
		t.Fatalf("bulk: %s %d", j, sy)
	}
	if err := s.SetBulkLoad(ctx, false); err != nil {
		t.Fatal(err)
	}
	if j, sy := mode(); j != "wal" || sy != 2 {
		t.Fatalf("prod: %s %d", j, sy)
	}
}
