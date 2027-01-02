package inventory

import (
	"regexp"
	"slices"
	"strings"
)

// RPM hosts (Red Hat family and SUSE). The three items patchsight.rpm,
// patchsight.rpm.updates and patchsight.rpm.origin carry the same data as the
// dpkg items and fill the same structures (Package, Upgradable, Origins). The
// wire formats are in docs/ZABBIX-KEYS.md.

var (
	// reRpmName: an RPM package name starts with a letter or digit and may hold
	// letters, digits and + . _ - (libstdc++, perl-Foo, openssl-1_1). Upper case is allowed.
	// The start is limited on purpose: the CVE matcher rejects other names.
	reRpmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	// reRpmPart is the version or the release of one package: no "-" and no ":".
	// "~" (pre-release) and "^" (post-release snapshot) are RPM version characters.
	reRpmPart = regexp.MustCompile(`^[A-Za-z0-9.+_~^]+$`)
	// reRpmVersion is a full "[epoch:]version-release" string.
	reRpmVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~_^-]+$`)
	reRpmEpoch   = regexp.MustCompile(`^[0-9]{1,9}$`)
	reRpmArch    = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	reRpmRepo    = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{0,64}$`)
)

// rpmNone is what rpm prints for a tag that is not set ("(none)").
const rpmNone = "(none)"

// Package families of a host (OS.PackageFormat).
const (
	FormatDeb = "deb"
	FormatRPM = "rpm"
)

// The OS ids PatchSight gives to RPM distributions. They are the family names
// of Trivy (see internal/vuln/sbom_rpm.go for the rest of the mapping).
const (
	OSRedHat       = "redhat"
	OSCentOS       = "centos"
	OSRocky        = "rocky"
	OSAlma         = "alma"
	OSOracle       = "oracle"
	OSFedora       = "fedora"
	OSSLES         = "sles"
	OSOpenSUSELeap = "opensuse-leap"
)

// PackageFormat is "deb" for Debian and Ubuntu, "rpm" for the RPM distributions
// above, "apk" for Alpine Linux and "" for an OS that is not supported (Arch Linux has
// its own item set and tracker, see IsArch).
func (o OS) PackageFormat() string {
	switch o.ID {
	case "debian", "ubuntu":
		return FormatDeb
	case OSAlpine:
		return FormatAPK
	case OSRedHat, OSCentOS, OSRocky, OSAlma, OSOracle, OSFedora, OSSLES, OSOpenSUSELeap:
		return FormatRPM
	}
	return ""
}

// EcosystemName is the name users and API clients see for the OS packages of the host: "deb", "rpm",
// "apk" or "pacman", and "os" for an OS that is unknown or not supported.
func (o OS) EcosystemName() string {
	if o.IsArch() {
		return "pacman"
	}
	if f := o.PackageFormat(); f != "" {
		return f
	}
	return "os"
}

// Zypper tells whether the host uses zypper (SUSE) and not dnf.
func (o OS) Zypper() bool { return o.ID == OSSLES || o.ID == OSOpenSUSELeap }

var rpmOSPatterns = []struct {
	id string
	re *regexp.Regexp
}{
	{OSRedHat, regexp.MustCompile(`^Red Hat Enterprise Linux (?:Server |Workstation |release )?([0-9]{1,2})(?:[. ]|$)`)},
	{OSRocky, regexp.MustCompile(`^Rocky Linux ([0-9]{1,2})(?:[. ]|$)`)},
	{OSAlma, regexp.MustCompile(`^AlmaLinux ([0-9]{1,2})(?:[. ]|$)`)},
	{OSCentOS, regexp.MustCompile(`^CentOS (?:Stream|Linux) ([0-9]{1,2})(?:[. ]|$)`)},
	{OSOracle, regexp.MustCompile(`^Oracle Linux Server ([0-9]{1,2})(?:[. ]|$)`)},
	{OSFedora, regexp.MustCompile(`^Fedora(?: Linux)? ([0-9]{1,3})(?: |$)`)},
}

var (
	reSLES = regexp.MustCompile(`^SUSE Linux Enterprise Server ([0-9]{1,2})(?:\.([0-9]{1,2})| SP([0-9]{1,2}))?(?: |$)`)
	reLeap = regexp.MustCompile(`^openSUSE Leap ([0-9]{1,2}\.[0-9]{1,2})(?: |$)`)
)

// rpmOS reads the PRETTY_NAME of an RPM distribution. The version is what the
// Trivy advisories are keyed by: the major version for the Red Hat family and
// Fedora (Trivy matches those by major version), "15.5" for SLES 15 SP5 and
// Leap 15.5, "15" for SLES 15 without a service pack. ok is false for any
// other name (openSUSE Tumbleweed has no release number and is not matched).
func rpmOS(pretty string) (id, version string, ok bool) {
	for _, p := range rpmOSPatterns {
		if m := p.re.FindStringSubmatch(pretty); m != nil {
			return p.id, m[1], true
		}
	}
	if m := reSLES.FindStringSubmatch(pretty); m != nil {
		switch {
		case m[2] != "":
			return OSSLES, m[1] + "." + m[2], true
		case m[3] != "":
			return OSSLES, m[1] + "." + m[3], true
		}
		return OSSLES, m[1], true
	}
	if m := reLeap.FindStringSubmatch(pretty); m != nil {
		return OSOpenSUSELeap, m[1], true
	}
	return "", "", false
}

// ParseRpm parses the patchsight.rpm item. A row is
// name, epoch, version, release, arch and the source RPM file name; the last
// field may be missing. The result has the same shape as ParseDpkg: Version is
// "[epoch:]version-release" (no epoch when it is empty, "(none)" or 0),
// SourceName and SourceVersion come from the source RPM ("" = the package is
// its own source). The public key pseudo packages (gpg-pubkey) are not
// packages and are left out without being counted.
func ParseRpm(wire string) (Result[Package], error) {
	s, err := decode(wire)
	if err != nil {
		return Result[Package]{}, err
	}
	return parseRpmText(s)
}

// parseRpmText is ParseRpm for a value that is already decoded.
func parseRpmText(s string) (Result[Package], error) {
	if strings.Contains(s, "\ngpg-pubkey\t") {
		lines := strings.Split(s, "\n")
		lines = slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "gpg-pubkey\t") })
		s = strings.Join(lines, "\n")
	}
	return parse(s, "rpm", 6, func(f []string) (Package, bool) {
		if len(f) == 5 {
			f = append(f, "")
		}
		epoch := rpmEpoch(f[1])
		ok := match(reRpmName, f[0]) && (epoch == "" || match(reRpmEpoch, epoch)) &&
			match(reRpmPart, f[2]) && match(reRpmPart, f[3]) && match(reRpmArch, f[4])
		ver := f[2] + "-" + f[3]
		if epoch != "" {
			ver = epoch + ":" + ver
		}
		p := Package{Name: f[0], Version: ver, Arch: f[4]}
		sn, sv, sok := rpmSource(f[5])
		if !sok {
			return p, false
		}
		if sn != "" {
			p.SourceName, p.SourceVersion = sn, sv
			if epoch != "" {
				p.SourceVersion = epoch + ":" + sv
			}
		}
		return p, ok && len(ver) <= MaxFieldBytes
	})
}

// rpmEpoch returns the epoch that counts: "" for none, "(none)" and 0.
func rpmEpoch(e string) string {
	if e == rpmNone || e == "" {
		return ""
	}
	if t := strings.TrimLeft(e, "0"); t == "" && len(e) <= 9 {
		return ""
	}
	return e
}

// rpmSource splits "openssl-3.0.7-24.el9.src.rpm" into name "openssl" and
// version "3.0.7-24.el9". An empty value and "(none)" give no source (ok). A
// value that is not a source RPM file name gives ok=false.
func rpmSource(f string) (name, version string, ok bool) {
	if f == "" || f == rpmNone {
		return "", "", true
	}
	base, found := strings.CutSuffix(f, ".src.rpm")
	if !found {
		base, found = strings.CutSuffix(f, ".nosrc.rpm")
	}
	if !found || len(f) > MaxFieldBytes {
		return "", "", false
	}
	i := strings.LastIndexByte(base, '-')
	if i <= 0 {
		return "", "", false
	}
	j := strings.LastIndexByte(base[:i], '-')
	if j <= 0 {
		return "", "", false
	}
	name, version = base[:j], base[j+1:]
	if !reRpmName.MatchString(name) || !reRpmVersion.MatchString(version) {
		return "", "", false
	}
	return name, version, true
}

// ParseRpmUpdates parses the patchsight.rpm.updates item: the packages that
// dnf, yum or zypper would upgrade. A row is name, installed version,
// candidate version and repository id (may be empty); versions are
// "[epoch:]version-release". The result has the shape of ParseUpgradable.
func ParseRpmUpdates(s string) (Result[Upgradable], error) {
	return parseUpgradable(s, "rpm-updates", reRpmName, reRpmVersion, reRpmRepo)
}

// ParseRpmOrigin parses the patchsight.rpm.origin item: the packages that do
// not come from the vendor of the distribution (third-party repositories,
// local packages). The format is the one of patchsight.dpkg.origin: a
// "@distro\tknown|unknown" line, then name, version, origin (the sanitised RPM
// vendor), label and repository (both may be empty).
func ParseRpmOrigin(s string) (Origins, error) {
	return parseOrigins(s, "rpm-origin", reRpmName, reRpmVersion)
}
