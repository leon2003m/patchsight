package fixplan

import (
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Build derives the plan from the proposal's CVE targets. pkgs is the host's
// dpkg inventory (may be nil: no source grouping then).
func Build(targets []store.ProposalTarget, pkgs []inventory.Package) Plan {
	return BuildWith(targets, pkgs, Opts{})
}
