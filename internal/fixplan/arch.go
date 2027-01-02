package fixplan

import (
	"strings"

	"patchsight/internal/pacver"
	"patchsight/internal/store"
)

// An Arch Linux fix is not an apt fix: versions follow the pacman rules (package pacver), and the
// command is a full system upgrade, because Arch is a rolling release and does not support partial
// upgrades (installing only some packages from newer repositories can break the system).
const (
	archCommand     = "pacman -Syu"
	archRollingText = "Arch Linux is a rolling release and does not support partial upgrades: this command upgrades the whole system, not only the listed packages. Reboot after a kernel or library upgrade."
)

// IsArch reports whether a proposal target comes from the Arch Linux Security Tracker (its
// finding links to the tracker). All targets of one proposal belong to one host.
func IsArch(t store.ProposalTarget) bool { return strings.HasPrefix(t.URL, store.ArchTrackerPrefix) }

// compareFor is the version order of the package manager that owns the target: pacman for an
// Arch Linux target, else the one of the host (RPM for dnf and zypper hosts, dpkg otherwise).
func compareFor(apt *store.HostApt, t store.ProposalTarget) func(a, b string) int {
	if IsArch(t) {
		return pacver.Compare
	}
	return versionCompare(apt)
}

// ChooseTargetForTarget is ChooseTargetFor for one proposal target: Arch Linux targets compare
// with the pacman rules.
func ChooseTargetForTarget(apt *store.HostApt, t store.ProposalTarget) (version, note string) {
	return chooseTarget(compareFor(apt, t), t.Installed, t.FixedVersion)
}

// AssessFor is Assess for one proposal target. For an Arch Linux target the data in apt is the
// result of checkupdates (the pending upgrades of the host); the apt rules (kernel ABI packages,
// other release lines) do not apply.
func AssessFor(t store.ProposalTarget, pkg, installed, target string, apt *store.HostApt) Assessment {
	if !IsArch(t) {
		return Assess(pkg, installed, target, apt)
	}
	switch {
	case apt == nil: // no host data supplied: a plain upgrade
		return Assessment{Action: ActionUpgrade, Clear: true}
	case !apt.Usable:
		return Assessment{Action: ActionUpgrade, Note: "the pending upgrades of this host (checkupdates) are missing or stale: not verified that the mirrors offer " + target}
	}
	c := apt.Candidates[pkg]
	if c != "" && pacver.Compare(c, target) >= 0 {
		return Assessment{Action: ActionUpgrade, Clear: true}
	}
	if c == "" {
		c = "none"
	}
	return Assessment{Action: ActionUpgrade, Note: "checkupdates offers no version >= " + target + " (candidate: " + c + "); the mirrors of the host may not carry the fix yet"}
}
