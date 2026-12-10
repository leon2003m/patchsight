// Package rpmver compares RPM package versions the way rpm does (rpmvercmp):
// "[epoch:]version-release". It is pure and never fails.
package rpmver

import "strings"

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// compareNum compares digit strings of any length.
func compareNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// Compare compares two RPM versions "[epoch:]version-release" and returns
// -1, 0 or 1. It follows rpmvercmp: the epoch counts first (a missing epoch is
// 0), then version and release are compared in runs of digits (as numbers) and
// letters (as text, a number is always newer than letters); every other
// character is only a separator; "~" sorts before everything (also before the
// end of the string) and "^" after the end of the string but before any other
// character. Input that is not a valid version still compares the same way
// every time; callers validate first.
func Compare(a, b string) int {
	ea, va := splitRpmEpoch(a)
	eb, vb := splitRpmEpoch(b)
	if c := compareNum(ea, eb); c != 0 {
		return c
	}
	va, ra := splitRpmRelease(va)
	vb, rb := splitRpmRelease(vb)
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	return rpmvercmp(ra, rb)
}

func splitRpmEpoch(v string) (epoch, rest string) {
	if i := strings.IndexByte(v, ':'); i >= 0 && allDigits(v[:i]) {
		if e := strings.TrimLeft(v[:i], "0"); e != "" {
			return e, v[i+1:]
		}
		return "0", v[i+1:]
	}
	return "0", v
}

func splitRpmRelease(v string) (version, release string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// rpmvercmp is the segment comparison of RPM (rpmio/rpmvercmp.c).
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		// "~" sorts before everything
		at, bt := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if at || bt {
			if !at {
				return 1
			}
			if !bt {
				return -1
			}
			i++
			j++
			continue
		}
		// "^" sorts after the end of the string, before anything else
		ac, bc := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if ac || bc {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if !ac {
				return 1
			}
			if !bc {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		num := isDigit(a[i])
		i, j = runEnd(a, i, num), runEnd(b, j, num)
		sa, sb := a[si:i], b[sj:j]
		if sb == "" { // the segments are of different kinds: the number is newer
			if num {
				return 1
			}
			return -1
		}
		if num {
			if c := compareNum(sa, sb); c != 0 {
				return c
			}
		} else if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	}
	return 1
}

// runEnd returns the end of the run of digits (num) or letters that starts at s[i].
func runEnd(s string, i int, num bool) int {
	for i < len(s) && (num && isDigit(s[i]) || !num && isAlpha(s[i])) {
		i++
	}
	return i
}
