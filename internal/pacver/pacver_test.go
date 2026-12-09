package pacver

import "testing"

// The table is the vercmp test of libalpm (test/util/vercmptest.sh) plus a few
// cases of our own at the end.
var cases = []struct {
	a, b string
	want int
}{
	// all similar length, no pkgrel
	{"1.5.0", "1.5.0", 0},
	{"1.5.1", "1.5.0", 1},
	// mixed length
	{"1.5.1", "1.5", 1},
	// with pkgrel, simple
	{"1.5.0-1", "1.5.0-1", 0},
	{"1.5.0-1", "1.5.0-2", -1},
	{"1.5.0-1", "1.5.1-1", -1},
	{"1.5.0-2", "1.5.1-1", -1},
	// with pkgrel, mixed lengths
	{"1.5-1", "1.5.1-1", -1},
	{"1.5-2", "1.5.1-1", -1},
	{"1.5-2", "1.5.1-2", -1},
	// mixed pkgrel inclusion
	{"1.5", "1.5-1", 0},
	{"1.5-1", "1.5", 0},
	{"1.1-1", "1.1", 0},
	{"1.0-1", "1.1", -1},
	{"1.1-1", "1.0", 1},
	// alphanumeric versions
	{"1.5b-1", "1.5-1", -1},
	{"1.5b", "1.5", -1},
	{"1.5b-1", "1.5", -1},
	{"1.5b", "1.5.1", -1},
	// from the manpage
	{"1.0a", "1.0alpha", -1},
	{"1.0alpha", "1.0b", -1},
	{"1.0b", "1.0beta", -1},
	{"1.0beta", "1.0rc", -1},
	{"1.0rc", "1.0", -1},
	// alpha-dotted versions
	{"1.5.a", "1.5", 1},
	{"1.5.b", "1.5.a", 1},
	{"1.5.1", "1.5.b", 1},
	// alpha dots and dashes
	{"1.5.b-1", "1.5.b", 0},
	{"1.5-1", "1.5.b", -1},
	// same or similar content, different separators
	{"2.0", "2_0", 0},
	{"2.0_a", "2_0.a", 0},
	{"2.0a", "2.0.a", -1},
	{"2___a", "2_a", 1},
	// epoch included version comparisons
	{"0:1.0", "0:1.0", 0},
	{"0:1.0", "0:1.1", -1},
	{"1:1.0", "0:1.0", 1},
	{"1:1.0", "0:1.1", 1},
	{"1:1.0", "2:1.1", -1},
	// epoch plus sometimes present pkgrel
	{"1:1.0", "0:1.0-1", 1},
	{"1:1.0-1", "0:1.1-1", 1},
	// epoch on one version
	{"0:1.0", "1.0", 0},
	{"0:1.0", "1.1", -1},
	{"0:1.1", "1.0", 1},
	{"1:1.0", "1.0", 1},
	{"1:1.0", "1.1", 1},
	{"1:1.1", "1.1", 1},

	// our own: leading zeros, long numbers, git-style versions, trailing separators
	{"1.05", "1.5", 0},
	{"1.10", "1.9", 1},
	{"20240101", "2024010", 1},
	{"99999999999999999999999", "100000000000000000000000", -1},
	{"r1234.gabcdef0-1", "r1235.g1234567-1", -1},
	{"6.12.1.arch1-1", "6.12.1.arch1-2", -1},
	{"6.12.1.arch1-1", "6.12.2.arch1-1", -1},
	{"1.0.", "1.0", 1},
	{"1.0", "1.0.", -1},
	{"", "", 0},
	{"", "1", -1},
	{"1", "", 1},
	{"3.0.14-1", "3.0.14-1.1", -1},
	{"2:1.0-1", "1:9.9-9", 1},
	{"1.0-1-1", "1.0-1-2", -1}, // the release is what follows the LAST dash
	{":1.0", "0:1.0", 0},
	{"x:1.0", "x:1.1", -1}, // a non-digit "epoch" is no epoch: "x:1.0" is just text
}

func TestCompare(t *testing.T) {
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d (swapped)", c.b, c.a, got, -c.want)
		}
	}
}

// Edge input never panics, and Compare is reflexive and antisymmetric.
func FuzzCompare(f *testing.F) {
	for _, c := range cases {
		f.Add(c.a, c.b)
	}
	f.Add("\x00:\xff-", "::--..")
	f.Fuzz(func(t *testing.T, a, b string) {
		if Compare(a, a) != 0 || Compare(b, b) != 0 {
			t.Fatalf("not reflexive: %q %q", a, b)
		}
		if Compare(a, b) != -Compare(b, a) {
			t.Fatalf("not antisymmetric: %q %q", a, b)
		}
	})
}

func TestCompareEdgeInput(t *testing.T) {
	odd := []string{"", ":", "-", "::", "--", ":-", "-:", "\x00", "\xff\xfe", "0:", "0:-", "9999999999:1", "..", "ä.ö", "1.0\n"}
	for _, a := range odd {
		for _, b := range odd {
			if Compare(a, b) != -Compare(b, a) {
				t.Errorf("not antisymmetric: %q %q", a, b)
			}
		}
	}
}
