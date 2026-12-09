// Package pacver compares Arch Linux package versions the way pacman does
// (libalpm alpm_pkg_vercmp and rpmvercmp): [epoch:]pkgver[-pkgrel].
//
// It is pure and never fails: a string that is not a clean version still
// compares in a fixed order. Callers validate the text first.
package pacver

// Compare returns -1, 0 or 1 when a is older than, equal to or newer than b.
//
// Rules (same as libalpm):
//   - Epoch is the digits before the first ":". Without it the epoch is 0.
//   - The release (pkgrel) is the text after the last "-". It counts only when
//     both versions have one: "1.5" and "1.5-1" are equal.
//   - Epoch, version and release are each compared segment by segment. A
//     segment is a run of digits or a run of letters. Other characters only
//     separate segments.
func Compare(a, b string) int {
	if a == b {
		return 0
	}
	ea, va, ra, hasRa := parse(a)
	eb, vb, rb, hasRb := parse(b)
	if c := segCompare(ea, eb); c != 0 {
		return c
	}
	if c := segCompare(va, vb); c != 0 {
		return c
	}
	if hasRa && hasRb {
		return segCompare(ra, rb)
	}
	return 0
}

// parse splits [epoch:]version[-release]. It follows libalpm parseEVR.
func parse(evr string) (epoch, version, release string, hasRelease bool) {
	i := 0
	for i < len(evr) && isDigit(evr[i]) {
		i++
	}
	rest := evr
	if i < len(evr) && evr[i] == ':' {
		epoch, rest = evr[:i], evr[i+1:]
		if epoch == "" {
			epoch = "0"
		}
	} else {
		epoch = "0"
	}
	for j := len(rest) - 1; j >= 0; j-- {
		if rest[j] == '-' {
			return epoch, rest[:j], rest[j+1:], true
		}
	}
	return epoch, rest, "", false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// segCompare is rpmvercmp.
func segCompare(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		si, sj := i, j // where the last segment ended
		for i < len(a) && !isAlnum(a[i]) {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) {
			j++
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		// Different separator lengths decide: the longer one is newer.
		if i-si != j-sj {
			if i-si < j-sj {
				return -1
			}
			return 1
		}
		ei, ej := i, j
		num := isDigit(a[i])
		if num {
			for ei < len(a) && isDigit(a[ei]) {
				ei++
			}
			for ej < len(b) && isDigit(b[ej]) {
				ej++
			}
		} else {
			for ei < len(a) && isAlpha(a[ei]) {
				ei++
			}
			for ej < len(b) && isAlpha(b[ej]) {
				ej++
			}
		}
		// The segment of b is empty: it has the other type. A number is
		// always newer than letters.
		if ej == j {
			if num {
				return 1
			}
			return -1
		}
		sa, sb := a[i:ei], b[j:ej]
		if num {
			sa, sb = trimZeros(sa), trimZeros(sb)
			if len(sa) != len(sb) {
				if len(sa) > len(sb) {
					return 1
				}
				return -1
			}
		}
		if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
		i, j = ei, ej
	}
	if i >= len(a) && j >= len(b) {
		return 0
	}
	// Letters left over never beat the end of the string.
	if (i >= len(a) && !isAlpha(b[j])) || (i < len(a) && isAlpha(a[i])) {
		return -1
	}
	return 1
}

func trimZeros(s string) string {
	for len(s) > 0 && s[0] == '0' {
		s = s[1:]
	}
	return s
}
