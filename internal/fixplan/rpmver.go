package fixplan

import (
	"strings"

	"patchsight/internal/apkver"
	"patchsight/internal/store"
)

// CompareRpm compares two RPM versions "[epoch:]version-release" and returns
// -1, 0 or 1. It follows rpmvercmp: the epoch counts first (a missing epoch is
// 0), then version and release are compared in runs of digits (as numbers) and
// letters (as text, a number is always newer than letters); every other
// character is only a separator; "~" sorts before everything (also before the
// end of the string) and "^" after the end of the string but before any other
// character. Input that is not a valid version still compares the same way
// every time; callers validate first.
func CompareRpm(a, b string) int {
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
		if num {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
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

// versionCompare returns the version comparison of the package manager of a
// host: RPM for dnf and zypper hosts, dpkg's otherwise (also without host data).
func versionCompare(apt *store.HostApt) func(a, b string) int {
	if apt != nil && apt.Manager == store.ManagerApk {
		return apkver.Compare
	}
	if apt != nil && apt.Manager != "" {
		return CompareRpm
	}
	return CompareDeb
}

// installCommand is the copyable command that upgrades the packages with the
// package manager of the host. dnf upgrade and zypper update only touch
// packages that are installed, like apt-get install --only-upgrade.
func installCommand(apt *store.HostApt, pkgs []string) string {
	list := strings.Join(pkgs, " ")
	switch {
	case apt != nil && apt.Manager == store.ManagerApk:
		return "apk update && apk upgrade " + list
	case apt != nil && apt.Manager == store.ManagerZypper:
		return "zypper refresh && zypper update " + list
	case apt != nil && apt.Manager == store.ManagerDnf:
		return "dnf upgrade --refresh " + list
	}
	return "apt-get update && apt-get install --only-upgrade " + list
}
