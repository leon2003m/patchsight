package web

import (
	"strings"

	"patchsight/internal/store"
)

// vulnsDrill reports whether /vulns is a drill-down by its filters: any narrowing filter is set. The
// view and page-size parameters only shape the list and do not count (an explicit sort and a page
// after the first do: the handler adds them). A host
// the user may not see (echoHost) still counts: the result is empty, but it is the
// answer to the question that was asked, not the overview.
func vulnsDrill(d *pageData, echoHost string) bool {
	return echoHost != "" || d.FilterSev != "" || d.FilterVector != "" || d.FilterImpact != "" ||
		d.FilterRemote || d.FilterQuery != "" || d.FilterCVE != "" || d.FilterSubnet != "" ||
		d.HideUnknown || d.FilterLoc != "" || d.FilterType != "" || d.FilterPrio != "" ||
		d.FilterKernel != "" || d.FilterOrphan != "" || d.FilterThird != "" || d.FilterFix != ""
}

// drillTitle says in plain words what a drill-down lists, built from the active filters.
func drillTitle(d *pageData, echoHost string) string {
	var b strings.Builder
	if d.FilterSev != "" {
		b.WriteString(strings.ToUpper(d.FilterSev[:1]) + strings.ToLower(d.FilterSev[1:]) + " ")
	}
	noun := "CVEs"
	if !d.CVEView {
		noun = "findings"
	}
	if d.FilterCVE != "" {
		b.WriteString("Findings of " + d.FilterCVE)
	} else {
		if d.FilterPrio != "" {
			b.WriteString(store.TierLabel(d.FilterPrio) + "-priority ")
		}
		b.WriteString(noun)
	}
	var parts []string
	switch d.FilterFix {
	case store.FixAvailable:
		parts = append(parts, "with a fix")
	case store.FixNone:
		parts = append(parts, "with no fix yet")
	case store.FixParked:
		parts = append(parts, "parked (no fix for a long time)")
	}
	switch d.FilterKernel {
	case store.KernelOnlyActive:
		parts = append(parts, "without old or inactive kernels")
	case store.KernelOnlyInactive:
		parts = append(parts, "in old or inactive kernels")
	case store.KernelOnlyReboot:
		parts = append(parts, "fixed but waiting for a reboot")
	}
	switch d.FilterOrphan {
	case store.OrphanOnly:
		parts = append(parts, "in orphaned packages")
	case store.OrphanNone:
		parts = append(parts, "without orphaned packages")
	}
	switch d.FilterThird {
	case store.ThirdOnly:
		parts = append(parts, "in third-party packages")
	case store.ThirdNone:
		parts = append(parts, "without third-party packages")
	}
	if d.FilterRemote {
		parts = append(parts, "reachable remotely without login")
	}
	if d.FilterVector != "" {
		parts = append(parts, "with attack vector "+d.FilterVector)
	}
	if d.FilterImpact != "" {
		parts = append(parts, "with impact "+store.ImpactLabel(d.FilterImpact))
	}
	if d.FilterLoc == store.LocContainer {
		parts = append(parts, "in containers")
	} else if d.FilterLoc == store.LocHost {
		parts = append(parts, "on hosts")
	}
	if d.FilterType != "" {
		parts = append(parts, "of type "+d.FilterType)
	}
	if echoHost != "" {
		parts = append(parts, "on "+echoHost)
	}
	if d.FilterSubnet != "" {
		parts = append(parts, "in the chosen subnet")
	}
	if d.FilterQuery != "" && d.FilterQuery != d.FilterCVE {
		parts = append(parts, "matching \""+d.FilterQuery+"\"")
	}
	if d.HideUnknown {
		parts = append(parts, "(unknown vector, impact or IP hidden)")
	}
	if len(parts) > 0 {
		b.WriteString(" " + strings.Join(parts, " "))
	}
	if b.String() == noun { // sorted or on a later page, no filter
		return "All " + noun
	}
	return b.String()
}
