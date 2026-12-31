package fixplan

import (
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// Actions of an upgrade line.
const (
	ActionUpgrade = "upgrade" // apt-get install --only-upgrade
	ActionKernel  = "kernel"  // kernel ABI package: new kernel, reboot, autoremove the old one
	ActionRemove  = "remove"  // other release line than the fix: remove, --only-upgrade does not reach it
	// ActionContainerKernel: kernel package of a host that is a container; it runs the
	// host's kernel, so nothing is installed or rebooted here (store.ContainerKernelFixText).
	ActionContainerKernel = "container_kernel"
)

// reKernelABI matches the kernel packages whose name carries the ABI
// ("linux-image-6.8.0-139-generic", "linux-headers-6.8.0-139", "linux-tools-6.8.0-139-generic",
// "linux-modules-extra-6.8.0-139-generic", "linux-image-6.12.48+deb13-amd64",
// "proxmox-kernel-6.8.12-4-pve-signed", "pve-headers-6.2.16-3-pve"). Another ABI is another package
// name, so a fixed version of the new ABI can never be installed with --only-upgrade of the old one.
// Metapackages (linux-image-generic, linux-headers-generic, proxmox-kernel-6.8) have no ABI number
// after the version and do not match: they are upgraded normally.
var reKernelABI = regexp.MustCompile(`^(?:linux-(?:image|image-unsigned|headers|modules|modules-extra|modules-iwlwifi|tools|cloud-tools|buildinfo|source)|proxmox-kernel|proxmox-headers|pve-kernel|pve-headers)-[0-9]+\.[0-9]+[^-]*-[0-9A-Za-z.+~]+(?:-.*)?$`)

// IsKernelABI reports whether pkg is an ABI-named kernel package.
func IsKernelABI(pkg string) bool { return reKernelABI.MatchString(pkg) }

var (
	reNameVersion = regexp.MustCompile(`(?:^|[^0-9.])([0-9]+(?:\.[0-9]+)*)(?:-[a-z][a-z0-9+.-]*)?$`)
	reDebRelease  = regexp.MustCompile(`[+~]deb([0-9]+)u?`)
)

// upstream returns the upstream version without epoch and revision.
func upstream(v string) string {
	_, u, _ := splitDeb(v)
	return u
}

// startsWithToken reports whether v is token or token followed by a non-digit
// ("5.36.0" for "5.36", "1.1.1w" for "1.1", but not "5.360" for "5.36").
func startsWithToken(v, token string) bool {
	if !strings.HasPrefix(v, token) {
		return false
	}
	rest := v[len(token):]
	return rest == "" || rest[0] < '0' || rest[0] > '9'
}

// OtherReleaseLine is the name heuristic that supports (never replaces) the
// apt data: the fixed version belongs to another release or library line than
// the installed package, so no version of this package can ever be it.
//
//   - the package name carries a version (libperl5.36, perl-modules-5.36,
//     libssl1.1, libicu67, libpython3.11-stdlib), the installed upstream
//     version has that prefix and the fixed one has not: the fix lives in a
//     differently named package (libperl5.40, libssl3, libicu72);
//   - or both versions carry a Debian release marker (+deb12u3, +deb13u1) and
//     the numbers differ: a bookworm package matched against a trixie fix.
func OtherReleaseLine(pkg, installed, fixed string) bool {
	if m := reNameVersion.FindStringSubmatch(pkg); m != nil {
		if startsWithToken(upstream(installed), m[1]) && !startsWithToken(upstream(fixed), m[1]) {
			return true
		}
	}
	ri, rf := reDebRelease.FindStringSubmatch(installed), reDebRelease.FindStringSubmatch(fixed)
	return ri != nil && rf != nil && ri[1] != rf[1]
}

// Assessment is the verdict on one package line of the fix.
type Assessment struct {
	Action string // Action*
	// Clear is true when the fix is exactly "upgrade to Target" and we know
	// apt can do that. False for kernel ABI and obsolete packages, a fixed
	// version apt does not offer, and unverifiable hosts.
	Clear bool
	Note  string
}

// UnreadableApt is the apt data to pass when the lookup failed: present but not
// Usable, so no line of the plan counts as verified (never Clear). nil would
// mean "no data supplied" and let every plain upgrade through as clear.
func UnreadableApt() *store.HostApt {
	return &store.HostApt{Candidates: map[string]string{}}
}

// Assess decides how the fix of one package can be applied. target is the
// version ChooseTarget picked. apt is the host's apt data; nil means "not
// supplied" (no judgement beyond the name rules), a non-nil value with
// Usable=false means the host's data is missing or stale: conservative, the
// fix is then never Clear.
//
// Order: kernel ABI by name (needs no data) first; then the data: a candidate
// >= target means a plain upgrade works. Without one the package cannot be
// fixed with --only-upgrade: if the name heuristic says it is from another
// release line, the advice is to remove it, else the fix is flagged unreachable
// (apt may just not know the new version yet: run apt-get update).
func Assess(pkg, installed, target string, apt *store.HostApt) Assessment {
	cmp := versionCompare(apt)
	// The name heuristics are for Debian names and version markers; on an RPM host they could only
	// advise to remove a package by mistake.
	other := func() bool { return (apt == nil || apt.Manager == "") && OtherReleaseLine(pkg, installed, target) }
	if IsKernelABI(pkg) {
		return Assessment{Action: ActionKernel, Note: "kernel ABI package: --only-upgrade cannot reach another ABI; install the current kernel, reboot, then remove this old ABI"}
	}
	if apt == nil {
		// no host data supplied: only the name rules can say something
		if other() {
			return Assessment{Action: ActionRemove, Note: removeNote(target)}
		}
		return Assessment{Action: ActionUpgrade, Clear: true}
	}
	if apt.Usable {
		if c := apt.Candidates[pkg]; c != "" && cmp(c, target) >= 0 {
			return Assessment{Action: ActionUpgrade, Clear: true}
		}
	}
	if other() {
		return Assessment{Action: ActionRemove, Note: removeNote(target)}
	}
	name, refresh := "apt", "apt-get update"
	switch apt.Manager {
	case store.ManagerDnf:
		name, refresh = "dnf", "dnf upgrade --refresh"
	case store.ManagerZypper:
		name, refresh = "zypper", "zypper refresh"
	case store.ManagerApk:
		name, refresh = "apk", "apk update"
	}
	if !apt.Usable {
		return Assessment{Action: ActionUpgrade, Note: name + " candidate data of this host is missing or stale: not verified that " + name + " offers " + target}
	}
	cand := "none"
	if c := apt.Candidates[pkg]; c != "" {
		cand = c
	}
	return Assessment{Action: ActionUpgrade, Note: name + " offers no version >= " + target + " (candidate: " + cand + "); run " + refresh + " first, if still none the configured repositories offer no fixed version of this package"}
}

func removeNote(target string) string {
	return "other release line: no version of this package line reaches " + target + "; remove it if nothing needs it"
}
