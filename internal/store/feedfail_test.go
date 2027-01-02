package store

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

// The three feed failure writers store the same message: empty becomes "failed", a long text is cut
// at 300 bytes, and a rune cut in the middle becomes "?" (the stored text is always valid UTF-8).
func TestFeedFailureMessageNormalized(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	write := map[string]func(msg string) error{
		"exploit": func(m string) error { return s.SaveFeedFailure(ctx, FeedKEV, m) },
		"vendor":  func(m string) error { return s.SaveVendorFailure(ctx, VendorUbuntu, m) },
		"asset":   func(m string) error { return s.SaveAssetFeedFailure(ctx, "nvd:x", m) },
	}
	read := map[string]string{
		"exploit": `SELECT error FROM exploit_feeds WHERE feed='` + FeedKEV + `'`,
		"vendor":  `SELECT error FROM vendor_feeds WHERE source='` + VendorUbuntu + `'`,
		"asset":   `SELECT error FROM feed_state WHERE name='nvd:x'`,
	}
	long := strings.Repeat("a", 299) + "é" + "tail" // the 2-byte rune straddles byte 300
	for name, w := range write {
		for _, c := range []struct{ in, want string }{
			{"", "failed"},
			{"boom", "boom"},
			{strings.Repeat("x", 400), strings.Repeat("x", 300)},
			{long, strings.Repeat("a", 299) + "?"},
		} {
			if err := w(c.in); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var got string
			if err := s.db.QueryRowContext(ctx, read[name]).Scan(&got); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got != c.want || !utf8.ValidString(got) {
				t.Errorf("%s: %q stored as %q, want %q", name, c.in, got, c.want)
			}
		}
	}
}
