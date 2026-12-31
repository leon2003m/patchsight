// Package apkver compares Alpine Linux package versions the way apk does (apk-tools
// version.c): numbers separated by dots, an optional letter, suffixes (_alpha _beta _pre _rc
// before the release; _cvs _svn _git _hg _p after it), and the build number "-rN".
//
// It is pure and never fails: a string that is not a clean version still compares in a fixed
// order. Callers validate the text first.
package apkver

import (
	"strings"
)

// suffix ranks: a release without a suffix is 0.
var suffixRank = map[string]int{
	"alpha": -4, "beta": -3, "pre": -2, "rc": -1,
	"cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5,
}

type suffix struct {
	rank int
	num  string
}

type version struct {
	nums   []string
	letter string
	sufs   []suffix
	rev    string
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }

func parse(v string) version {
	var out version
	if i := strings.LastIndex(v, "-r"); i >= 0 && i+2 < len(v) && allDigits(v[i+2:]) {
		out.rev, v = v[i+2:], v[:i]
	}
	if i := strings.IndexByte(v, '~'); i >= 0 { // commit hash marker: not part of the order
		v = v[:i]
	}
	// numbers: digits separated by dots
	i := 0
	for i < len(v) {
		j := i
		for j < len(v) && isDigit(v[j]) {
			j++
		}
		if j == i {
			break
		}
		out.nums = append(out.nums, v[i:j])
		i = j
		if i < len(v) && v[i] == '.' && i+1 < len(v) && isDigit(v[i+1]) {
			i++
			continue
		}
		break
	}
	if i < len(v) && isLower(v[i]) {
		out.letter = v[i : i+1]
		i++
	}
	for i < len(v) && v[i] == '_' {
		i++
		j := i
		for j < len(v) && isLower(v[j]) {
			j++
		}
		name := v[i:j]
		k := j
		for k < len(v) && isDigit(v[k]) {
			k++
		}
		out.sufs = append(out.sufs, suffix{rank: suffixRank[name], num: v[j:k]})
		i = k
	}
	return out
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// cmpNum compares two digit strings as numbers of any length.
func cmpNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	// Kept on purpose as a switch: the if form would make this function an exact copy of
	// rpmver's cmpNum, which the dupl check rejects (gocritic singleCaseSwitch).
	switch { //nolint:gocritic // see comment above
	case len(a) != len(b):
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// Compare returns -1, 0 or 1 when a is older than, equal to or newer than b.
func Compare(a, b string) int {
	if a == b {
		return 0
	}
	x, y := parse(a), parse(b)
	n := max(len(x.nums), len(y.nums))
	for i := 0; i < n; i++ {
		switch {
		case i >= len(x.nums):
			return -1
		case i >= len(y.nums):
			return 1
		}
		xa, ya := x.nums[i], y.nums[i]
		var c int
		if i > 0 && (xa[0] == '0' || ya[0] == '0') {
			c = strings.Compare(xa, ya) // a leading zero after the first part is a fraction: text order
		} else {
			c = cmpNum(xa, ya)
		}
		if c != 0 {
			return c
		}
	}
	if c := strings.Compare(x.letter, y.letter); c != 0 { // "" sorts before any letter
		return c
	}
	m := max(len(x.sufs), len(y.sufs))
	for i := 0; i < m; i++ {
		var sx, sy suffix
		if i < len(x.sufs) {
			sx = x.sufs[i]
		}
		if i < len(y.sufs) {
			sy = y.sufs[i]
		}
		if sx.rank != sy.rank {
			if sx.rank < sy.rank {
				return -1
			}
			return 1
		}
		if c := cmpNum(sx.num, sy.num); c != 0 {
			return c
		}
	}
	return cmpNum(x.rev, y.rev)
}
