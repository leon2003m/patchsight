package main

import "testing"

func TestMemLimitFrom(t *testing.T) {
	for in, want := range map[string]int64{
		"max\n":                 0,
		"":                      0,
		"junk":                  0,
		"9223372036854771712\n": 0,
		"4294967296\n":          4294967296 / 100 * 70,
	} {
		if got := memLimitFrom(in); got != want {
			t.Errorf("memLimitFrom(%q) = %d, want %d", in, got, want)
		}
	}
}
