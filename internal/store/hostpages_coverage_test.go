package store

import "testing"

func TestSoftwareRowCoverage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		r    SoftwareRow
		want string
	}{
		{SoftwareRow{Kind: "file", Scanned: false}, CoverNotScanned},
		{SoftwareRow{Kind: "file", Scanned: false, Open: 3}, CoverNotScanned}, // Open is meaningless when not scanned
		{SoftwareRow{Kind: "dist", Scanned: true}, CoverClean},
		{SoftwareRow{Kind: "dist", Scanned: true, Open: 2}, CoverFindings},
	} {
		if got := c.r.Coverage(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}
