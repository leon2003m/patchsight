package fixplan

import (
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// ChooseTarget is chooseTarget with the dpkg version order.
func ChooseTarget(installed, fixed string) (version, note string) {
	return chooseTarget(CompareDeb, installed, fixed)
}

// Build derives the plan from the proposal's CVE targets. pkgs is the host's
// dpkg inventory (may be nil: no source grouping then).
func Build(targets []store.ProposalTarget, pkgs []inventory.Package) Plan {
	return BuildWith(targets, pkgs, Opts{})
}

// ChooseTargetFor is chooseTarget with the version order of the package manager of the host (see
// versionCompare); apt may be nil (dpkg's rules).
func ChooseTargetFor(apt *store.HostApt, installed, fixed string) (version, note string) {
	return chooseTarget(versionCompare(apt), installed, fixed)
}
