package advisory

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// A Version is a dotted numeric version with an optional pre-release, for
// example 10.0.11 or 11.0.0-rc2. Build metadata (after "+") is ignored.
type Version struct {
	nums []uint64
	pre  []string // dot-separated pre-release identifiers; nil = a release
}

var (
	reVersion = regexp.MustCompile(`^v?([0-9]{1,9}(?:\.[0-9]{1,9}){0,7})(?:-([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?(?:\+[0-9A-Za-z.-]+)?$`)
	// ErrVersion: the text is not a version this package can compare.
	ErrVersion = errors.New("version cannot be compared")
)

// ParseVersion parses a version. Anything outside the strict grammar is an
// error, never a guess.
func ParseVersion(s string) (Version, error) {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		return Version{}, ErrVersion
	}
	m := reVersion.FindStringSubmatch(s)
	if m == nil {
		return Version{}, ErrVersion
	}
	var v Version
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return Version{}, ErrVersion
		}
		v.nums = append(v.nums, n)
	}
	if m[2] != "" {
		v.pre = strings.FieldsFunc(m[2], func(r rune) bool { return r == '.' || r == '-' })
	}
	return v, nil
}

// ParseInstalledVersion parses the version of an installed asset or application.
// A suffix that is not a known pre-release tag (alpha, beta, rc, pre, dev, also
// numbered, such as rc2) is a patch or packaging level like "2.4.6-p3" or
// "1.24.0-2": its order against a release is unknown, so it is an error and the
// caller must send the case to review instead of reading it as a pre-release.
func ParseInstalledVersion(s string) (Version, error) {
	v, err := ParseVersion(s)
	if err != nil || !v.unknownSuffix() {
		return v, err
	}
	return Version{}, ErrVersion
}

// unknownSuffix reports a suffix that is not a known pre-release tag.
func (v Version) unknownSuffix() bool {
	if v.pre == nil {
		return false
	}
	switch strings.TrimRight(strings.ToLower(v.pre[0]), "0123456789") {
	case "alpha", "beta", "rc", "pre", "dev":
		return false
	}
	return true
}

// undecidedAgainst reports that the order of v against a version named by an
// advisory is unknown: that version has a suffix such as "-p3" or "-2" and the
// numbers are equal. With different numbers the numbers decide.
func (v Version) undecidedAgainst(bound Version) bool {
	return bound.unknownSuffix() && v.compareNums(bound) == 0
}

// compareNums compares the numeric parts only. Missing segments count as 0.
func (v Version) compareNums(o Version) int {
	for i := 0; i < max(len(v.nums), len(o.nums)); i++ {
		var a, b uint64
		if i < len(v.nums) {
			a = v.nums[i]
		}
		if i < len(o.nums) {
			b = o.nums[i]
		}
		if a != b {
			if a < b {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Compare returns -1, 0 or 1. Missing numeric segments count as 0 (10.0 ==
// 10.0.0); a pre-release sorts before its release (11.0.0-rc1 < 11.0.0).
func (v Version) Compare(o Version) int {
	if c := v.compareNums(o); c != 0 {
		return c
	}
	switch {
	case v.pre == nil && o.pre == nil:
		return 0
	case v.pre == nil:
		return 1
	case o.pre == nil:
		return -1
	}
	for i := 0; i < min(len(v.pre), len(o.pre)); i++ {
		if c := comparePre(v.pre[i], o.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) < len(o.pre):
		return -1
	case len(v.pre) > len(o.pre):
		return 1
	}
	return 0
}

// sameBranch reports whether both versions share major and minor.
func (v Version) sameBranch(o Version) bool {
	for i := range 2 {
		var a, b uint64
		if i < len(v.nums) {
			a = v.nums[i]
		}
		if i < len(o.nums) {
			b = o.nums[i]
		}
		if a != b {
			return false
		}
	}
	return true
}

// comparePre orders two pre-release identifiers as semver does: numbers
// numerically and before words, words by text.
func comparePre(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	switch {
	case aerr == nil && berr == nil:
		if an < bn {
			return -1
		} else if an > bn {
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// InRange reports whether v lies in a GitHub vulnerable_version_range: comma
// or "&" separated comparators (>=, >, <=, <, = or a bare version) that must all hold,
// for example ">= 9.2.0, < 11.0.0". Any part that cannot be parsed, or an
// empty range, is an error: the caller must treat that as "needs review" and
// never as "not affected". The same holds for a bound with a suffix that is not
// a pre-release tag when the numbers are equal (2.4.6 against "< 2.4.6-p3"),
// unless another part already excludes v.
func InRange(rng string, v Version) (bool, error) {
	if len(rng) > maxRange || strings.TrimSpace(rng) == "" {
		return false, ErrVersion
	}
	type cmp struct {
		op  string
		ver Version
	}
	var cs []cmp
	for _, part := range strings.Split(strings.ReplaceAll(rng, "&", ","), ",") {
		part = strings.TrimSpace(part)
		op := "="
		for _, o := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(part, o) {
				op, part = o, strings.TrimSpace(part[len(o):])
				break
			}
		}
		pv, err := ParseVersion(part)
		if err != nil {
			return false, ErrVersion
		}
		cs = append(cs, cmp{op, pv})
	}
	undecided := false
	for _, c := range cs {
		if v.undecidedAgainst(c.ver) {
			undecided = true
			continue
		}
		r := v.Compare(c.ver)
		ok := false
		switch c.op {
		case ">=":
			ok = r >= 0
		case ">":
			ok = r > 0
		case "<=":
			ok = r <= 0
		case "<":
			ok = r < 0
		case "=":
			ok = r == 0
		}
		if !ok {
			return false, nil
		}
	}
	if undecided {
		return false, ErrVersion
	}
	return true, nil
}
