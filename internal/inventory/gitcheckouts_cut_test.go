package inventory

import "testing"

// "@truncated" marks the list as cut: it is no unreadable row.
func TestParseGitCheckoutsCut(t *testing.T) {
	r, err := ParseGitCheckouts("#pw-v1 git\n/opt/a\thttps://github.com/o/a\tabcdef0\tv1\t2026-11-20\n@truncated\n")
	if err != nil || !r.Truncated || r.Rejected != 0 || len(r.Items) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
}
