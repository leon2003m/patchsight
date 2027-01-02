package advisory

import "patchsight/internal/store"

// Reasons shown for advisories that cannot be decided.
const (
	reasonNoRange   = "no version range"
	reasonRange     = "version range not comparable"
	reasonInstalled = "installed version not comparable"
)

// MatchApp matches the advisories of the app's mapped repository against its
// installed version. The mapping is the confirmation, so the advisory's own
// package name and ecosystem are not looked at.
//
// An advisory is a finding if any of its ranges contains the version. If it
// is not, but a range (or the installed version) cannot be parsed, or there
// is no range at all, it goes to review: undecidable is never "not affected".
// The one exception to both is alreadyPatched.
// An application without a usable version ("unknown") gets neither.
func MatchApp(app store.AppInstance, advs []store.Advisory) ([]store.Finding, []store.ReviewItem) {
	if app.Version == "unknown" {
		return nil, nil
	}
	review := func(a store.Advisory, reason string) store.ReviewItem {
		return store.ReviewItem{Host: app.Host, App: app.Name, Version: app.Version, GHSA: a.GHSA,
			Reason: reason, Title: a.Summary, URL: a.URL}
	}
	v, err := ParseInstalledVersion(app.Version)
	if err != nil {
		if len(advs) == 0 {
			return nil, []store.ReviewItem{review(store.Advisory{}, reasonInstalled)}
		}
		var rs []store.ReviewItem
		for _, a := range advs {
			rs = append(rs, review(a, reasonInstalled))
		}
		return nil, rs
	}
	var fs []store.Finding
	var rs []store.ReviewItem
	for _, a := range advs {
		if len(a.Vulns) == 0 {
			rs = append(rs, review(a, reasonNoRange))
			continue
		}
		affected, undecided, fixed := false, false, ""
		for _, vu := range a.Vulns {
			in, err := InRange(vu.Range, v)
			switch {
			case err != nil:
				undecided = true
			case in && !affected:
				affected, fixed = true, vu.Patched
			}
		}
		if (affected || undecided) && alreadyPatched(a, v) {
			continue
		}
		switch {
		case affected:
			fs = append(fs, finding(app, a, fixed))
		case undecided:
			rs = append(rs, review(a, reasonRange))
		}
	}
	return fs, rs
}

// alreadyPatched reports whether the advisory's patched version settles it:
// exactly one range entry with exactly one patched version, at or below v.
// Published ranges are often wider than their fix, but a patched version of
// an older branch says nothing about a newer one (range "< 10.0.3" with fix
// 9.5.13 still hits 10.0.1), and a missed finding is worse than a false one.
// So a range that does contain v, or one that cannot be read, is only
// overruled on the fix's own branch. A fix such as "2.4.6-p3" settles nothing
// for 2.4.6: their order is unknown.
func alreadyPatched(a store.Advisory, v Version) bool {
	if len(a.Vulns) != 1 {
		return false
	}
	p, err := ParseVersion(a.Vulns[0].Patched)
	if err != nil || v.undecidedAgainst(p) || v.Compare(p) < 0 {
		return false
	}
	return v.sameBranch(p)
}

func finding(app store.AppInstance, a store.Advisory, fixed string) store.Finding {
	id := a.CVE
	if id == "" {
		id = a.GHSA
	}
	title := a.Summary
	if title == "" {
		title = a.GHSA
	}
	return store.Finding{Host: app.Host, Ecosystem: store.EcoGitHubRepo, Pkg: app.Name, Installed: app.Version, Path: app.Path,
		VulnID: id, Severity: a.Severity, FixedVersion: fixed, Status: "affected", Title: title, URL: a.URL}
}
