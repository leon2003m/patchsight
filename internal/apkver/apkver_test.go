package apkver

import "testing"

func TestCompare(t *testing.T) {
	// a < b in every row
	less := [][2]string{
		{"3.0.15-r0", "3.0.15-r1"},
		{"3.0.15-r1", "3.0.16-r0"},
		{"1.2.9-r0", "1.2.10-r0"},
		{"1.2-r0", "1.2.1-r0"},
		{"1.2.3", "1.2.3a"},
		{"1.2.3a-r0", "1.2.3b-r0"},
		{"1.0_rc1-r0", "1.0-r0"},
		{"1.0_alpha1", "1.0_beta1"},
		{"1.0_beta2", "1.0_rc1"},
		{"1.0_rc1", "1.0_rc2"},
		{"1.0-r0", "1.0_p1-r0"},
		{"1.0_p1-r0", "1.0_p2-r0"},
		{"1.0_git20240101-r0", "1.0_git20240201-r0"},
		{"1.0_p1", "1.0_p1_p1"},
		{"1.0_rc1_p1", "1.0_rc1_p2"},
		{"1.01", "1.1"}, // leading zero: fraction, text order
		{"2.4.58-r0", "2.4.62-r1"},
		{"20240101-r0", "20241231-r0"},
	}
	for _, c := range less {
		if Compare(c[0], c[1]) != -1 || Compare(c[1], c[0]) != 1 {
			t.Errorf("want %s < %s: got %d / %d", c[0], c[1], Compare(c[0], c[1]), Compare(c[1], c[0]))
		}
	}
	for _, c := range [][2]string{{"1.2.3-r0", "1.2.3-r0"}, {"1.2.3", "1.2.3-r0"}, {"1.2.3-r00", "1.2.3-r0"}} {
		if Compare(c[0], c[1]) != 0 {
			t.Errorf("want %s == %s", c[0], c[1])
		}
	}
	if Compare("", "1") != -1 {
		t.Error("empty version must not panic and sorts first")
	}
}
