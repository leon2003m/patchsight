package store

import (
	"context"
	"testing"
)

// The three event cursors (notify, assessment, asset) share one contract: a target seen for the
// first time starts at the current maximum, a cursor only moves forward, targets are independent
// and the three tables do not touch each other.
func TestEventCursorsShareOneContract(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		get     func(string) (int64, error)
		advance func(string, int64) error
	}{
		{"notify", func(t string) (int64, error) { return s.NotifyCursor(ctx, t) }, func(t string, id int64) error { return s.AdvanceNotifyCursor(ctx, t, id) }},
		{"assessment", func(t string) (int64, error) { return s.AssessmentCursor(ctx, t) }, func(t string, id int64) error { return s.AdvanceAssessmentCursor(ctx, t, id) }},
		{"asset", func(t string) (int64, error) { return s.AssetCursor(ctx, t) }, func(t string, id int64) error { return s.AdvanceAssetCursor(ctx, t, id) }},
	} {
		want := func(target string, n int64) {
			t.Helper()
			if got, err := c.get(target); err != nil || got != n {
				t.Fatalf("%s/%s: cursor %d, %v; want %d", c.name, target, got, err, n)
			}
		}
		want("a", 0)
		for _, step := range []struct{ to, expect int64 }{{5, 5}, {3, 5}, {5, 5}, {9, 9}} {
			if err := c.advance("a", step.to); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			want("a", step.expect)
		}
		want("b", 0)
		// a target that was never read first can be advanced and then starts there
		if err := c.advance("c", 4); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want("c", 4)
	}
}
