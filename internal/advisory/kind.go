package advisory

import (
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// UpdateKind is the category of an update of an application: what kind of
// release lies between the installed version and the latest stable release.
type UpdateKind string

const (
	// KindNone: no update, or the versions cannot be compared.
	KindNone UpdateKind = ""
	// KindSecurity: a release in (installed, latest] fixes a known advisory.
	KindSecurity UpdateKind = "security"
	// KindFeature: the major or minor part goes up.
	KindFeature UpdateKind = "feature"
	// KindBugfix: only the patch part (third or later part) goes up.
	KindBugfix UpdateKind = "bugfix"
)

// Label is the short text of the category for the UI and chat.
func (k UpdateKind) Label() string {
	switch k {
	case KindSecurity:
		return "Security release"
	case KindFeature:
		return "Feature release"
	case KindBugfix:
		return "Bug-fix release"
	default:
		// KindNone: no label
	}
	return ""
}

// Notable reports whether the category is worth a notice: a security or a
// feature release. A bug-fix release is not.
func (k UpdateKind) Notable() bool { return k == KindSecurity || k == KindFeature }

// ClassifyUpdate puts the update from installed to latest into exactly one
// category. fixed holds the versions that fix an advisory which affects the
// installed version (the "fixed in" versions of its findings). Anything that
// cannot be compared, or a latest version that is not a stable release, is
// KindNone. Major and minor are the first two numeric parts, so calendar
// versions such as 2024.10 work the same way. A missing part counts as 0.
func ClassifyUpdate(installed, latest string, fixed []string) UpdateKind {
	a, err := ParseInstalledVersion(installed)
	if err != nil {
		return KindNone
	}
	b, err := ParseVersion(latest)
	if err != nil || b.pre != nil || a.Compare(b) >= 0 {
		return KindNone
	}
	for _, f := range fixed {
		fv, err := ParseVersion(f)
		if err == nil && a.Compare(fv) < 0 && fv.Compare(b) <= 0 {
			return KindSecurity
		}
	}
	if !a.sameBranch(b) {
		return KindFeature
	}
	// Same major and minor. Only a higher later part is a bug-fix release; a
	// pre-release of the same version (2.0.0-rc1 to 2.0.0) is no category.
	for i := 2; i < max(len(a.nums), len(b.nums)); i++ {
		var x, y uint64
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if x != y {
			return KindBugfix
		}
	}
	return KindNone
}

// MainUpdate labels the update of one entry of the main software of a host. latest is the version it is
// measured against (the latest release of the repository, or for a package without a repository the candidate
// of the package manager). byVersion is true in the second case: there are no release notes, so the labels
// come from the version number only. Update false: no update, the item is gone from the host, or the versions
// cannot be compared.
func MainUpdate(m store.MainSoftware) (a Assessment, latest string, byVersion bool) {
	latest, byVersion = m.Latest()
	if latest == "" || m.Compare == "" || !m.Present {
		return Assessment{}, latest, byVersion
	}
	fixed := make([]string, 0, len(m.Fixed))
	for _, f := range m.Fixed {
		fixed = append(fixed, inventory.PackageVersion(f))
	}
	var notes []store.ReleaseNote
	if m.Release != nil && !byVersion {
		notes = m.Release.Notes
	}
	return Assess(m.Compare, latest, fixed, notes), latest, byVersion
}
