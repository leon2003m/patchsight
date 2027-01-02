package rpmver

import "testing"

func TestCompare(t *testing.T) {
	less := [][2]string{
		{"1.0", "1.1"}, {"1.0-9", "1.0-10"}, {"3.0.7-27.el9", "3.0.7-27.el9_4"},
		{"3.0.7-24.el9", "1:1.0-1"}, {"1.0~rc1-1", "1.0-1"}, {"1.0^20240101", "1.0.1"}, {"1.0", "1.0^1"},
	}
	for _, c := range less {
		if Compare(c[0], c[1]) != -1 || Compare(c[1], c[0]) != 1 {
			t.Errorf("%q < %q: got %d, %d", c[0], c[1], Compare(c[0], c[1]), Compare(c[1], c[0]))
		}
	}
	for _, c := range [][2]string{{"0:1.0-1", "1.0-1"}, {"1.0", "1_0"}, {"001", "1"}, {"", ""}} {
		if Compare(c[0], c[1]) != 0 {
			t.Errorf("%q = %q: got %d", c[0], c[1], Compare(c[0], c[1]))
		}
	}
}
