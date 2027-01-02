package vuln

import (
	"context"
	"regexp"
	"strings"

	"patchsight/internal/inventory"
)

// canarySources are source packages that every Debian and Ubuntu release has
// advisories for. The canary installs one of them at an impossibly old
// version: a DB with data for the release then reports findings, a DB without
// it reports none (and says nothing about it: exit 0, no warning that
// survives --quiet). Tried in order, the first with a finding wins; a release
// is unknown only if none of them yields one.
var canarySources = []string{"glibc", "openssl", "bash"}

const canaryVersion = "0~0"

var (
	reCanaryDebian = regexp.MustCompile(`^[0-9]{1,2}$`)
	reCanaryUbuntu = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)
	reCanaryAlpine = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2})(?:\.[0-9]{1,3})?$`)
)

// ReleaseKnown reports whether the Trivy DB has advisory data for an OS
// release, asked with a tiny canary SBOM (see canarySources). It is needed
// because Trivy treats a release it does not know exactly like a clean host:
// zero findings, exit 0, no EOSL flag. The answer is cached per (family,
// release, DB version); the check costs about 35 ms per canary scan and runs
// once per release and DB update, and only for a host without any OS finding.
//
// family is "debian", "ubuntu" or one of the RPM families (inventory.OSRocky ...; Trivy's
// own family names are the same, so image reports work too); version is what Trivy reports, so a Debian
// point release such as "12.5" (image reports) is reduced to its major
// version, as Trivy does, and an Alpine "3.21.3" to "3.21" (the Alpine data is
// kept per major.minor; a suffixed edge version stays unknown). Other families cannot be asked (PatchSight only
// builds canaries for the families above) and count as unknown: no confirmed
// source means not covered.
func (t *Trivy) ReleaseKnown(ctx context.Context, family, version string) (bool, error) {
	switch family {
	case "debian":
		version, _, _ = strings.Cut(version, ".")
		if !reCanaryDebian.MatchString(version) {
			return false, nil
		}
	case "ubuntu":
		if !reCanaryUbuntu.MatchString(version) {
			return false, nil
		}
	case inventory.OSAlpine:
		m := reCanaryAlpine.FindStringSubmatch(version)
		if m == nil {
			return false, nil
		}
		version = m[1]
	default:
		if _, ok := rpmTargets[family]; !ok {
			return false, nil
		}
		version = rpmReleaseKey(family, version)
		if version == "" {
			return false, nil
		}
	}
	db := t.DBStatus().Version()
	key := family + " " + version
	t.canaryMu.Lock()
	defer t.canaryMu.Unlock()
	if t.canaryDB != db || t.canary == nil {
		t.canary, t.canaryDB = map[string]bool{}, db
	}
	if known, ok := t.canary[key]; ok {
		return known, nil
	}
	known := false
	sources, cver, arch := canarySources, canaryVersion, "amd64"
	if _, ok := rpmTargets[family]; ok {
		sources, cver, arch = rpmCanarySources, "0-0", "x86_64"
	}
	if family == inventory.OSAlpine {
		sources, cver, arch = apkCanarySources, "0-r0", "x86_64"
	}
	for _, src := range sources {
		sbom, err := BuildSBOM(inventory.OS{ID: family, Version: version}, []inventory.Package{
			{Name: src, Version: cver, Arch: arch, SourceName: src, SourceVersion: cver},
		}, nil)
		if err != nil {
			return false, err
		}
		rep, err := t.Scan(ctx, sbom)
		if err != nil {
			return false, err // not cached: asked again next time
		}
		if len(rep.Findings) > 0 {
			known = true
			break
		}
	}
	t.canary[key] = known
	return known, nil
}

var (
	reCanaryMajor = regexp.MustCompile(`^[0-9]{1,3}$`)
	reCanarySUSE  = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,2})?$`)
)

// rpmReleaseKey normalises the release of an RPM family the way the inventory
// does: the major version for the Red Hat family and Fedora, "15.5" or "15" for
// SUSE. "" = not a usable release.
func rpmReleaseKey(family, version string) string {
	if family == inventory.OSSLES || family == inventory.OSOpenSUSELeap {
		if reCanarySUSE.MatchString(version) {
			return version
		}
		return ""
	}
	version, _, _ = strings.Cut(version, ".")
	if reCanaryMajor.MatchString(version) {
		return version
	}
	return ""
}
