package store

import (
	"fmt"
	"slices"
	"strings"

	"patchsight/internal/inventory"
)

// Machine types: what kind of machine a finding sits on (the Type filter of /vulns
// and the Type column of the host lists).
const (
	MachDocker   = "docker"   // a finding in a scanned container image (Docker/OCI)
	MachLXC      = "lxc"      // a host whose agent reports a container type (LXC, system container)
	MachVM       = "vm"       // a host that is not a container and reports a VM type
	MachPhysical = "physical" // a host that is not a container and reports none (bare metal)
	MachUnknown  = "unknown"  // a host we cannot classify yet
)

// MachineTypes lists the Type filter values in display order.
var MachineTypes = []string{MachDocker, MachLXC, MachVM, MachPhysical, MachUnknown}

// MachineTypeLabel is the text of a machine type in the UI.
func MachineTypeLabel(t string) string {
	switch t {
	case MachDocker:
		return "Container image (Docker/OCI)"
	case MachLXC:
		return "Container host / system container (LXC, agent in a container)"
	case MachVM:
		return "VM"
	case MachPhysical:
		return "physical"
	case MachUnknown:
		return "unknown"
	}
	return ""
}

// MachineTypeOf classifies a host from the two agent reports (hosts.virt_container
// and hosts.virt_machine; "" = not reported). A container type wins over the
// machine type (a CT on a VM host is a container). Only a positive "not a
// container" plus a machine report gives VM or physical: anything missing is unknown.
// Image findings (MachDocker) are not hosts and never come from here.
func MachineTypeOf(virtContainer, virtMachine string) string {
	switch {
	case slices.Contains(inventory.ContainerTypes, virtContainer):
		return MachLXC
	case virtContainer != inventory.VirtNone:
		return MachUnknown
	case virtMachine == inventory.VirtNone:
		return MachPhysical
	case slices.Contains(inventory.MachineTypes, virtMachine):
		return MachVM
	}
	return MachUnknown
}

// Type is the machine type of the host (never MachDocker).
func (h HostSummary) Type() string { return MachineTypeOf(h.VirtContainer, h.VirtMachine) }

// TypeLabel is Type as shown in the UI.
func (h HostSummary) TypeLabel() string { return MachineTypeLabel(h.Type()) }

// TypeShort is Type as shown in a table cell: the long label of a system container
// takes six lines there (the full text is the tooltip).
func (h HostSummary) TypeShort() string {
	if h.Type() == MachLXC {
		return "LXC container"
	}
	return MachineTypeLabel(h.Type())
}

// HostsOfMachineType returns the names of the hosts of machine type t (non-nil,
// possibly empty, so it can be used as FindingFilter.Hosts) and the location the
// type implies: MachDocker means image findings only (no host restriction, nil
// names), every other type means host findings of those hosts.
func HostsOfMachineType(hosts []HostSummary, t string) (names []string, loc string) {
	if t == MachDocker {
		return nil, LocContainer
	}
	names = []string{}
	for _, h := range hosts {
		if h.Type() == t {
			names = append(names, h.Name)
		}
	}
	return names, LocHost
}

// DataState is how far the inventory and the scan of a host can be trusted, for one
// column of the host list: "incomplete" (an item is cut off, outdated or missing, or the
// scan could not judge everything), "unknown" (a source of the coverage could not be
// evaluated) or "fresh". Reason is the text for the tooltip and the phone card.
func (h HostSummary) dataState() (state, reason string) {
	if h.UnsupportedOS() {
		return "unsupported OS", "PatchSight has no package or advisory support for " + h.OS.Pretty + ". The host is not scanned. This is unknown, not clean."
	}
	var why []string
	if h.ScanFailed {
		if h.Scanned {
			why = append(why, "the last scan failed: the numbers are from an earlier scan")
		} else {
			why = append(why, "the last scan failed: there are no numbers")
		}
	}
	if len(h.TruncatedItems) > 0 {
		why = append(why, "cut off: "+strings.Join(h.TruncatedItems, ", "))
	}
	if len(h.StaleItems) > 0 {
		why = append(why, "older than 24 hours, missing or unsupported: "+strings.Join(h.StaleItems, ", "))
	}
	if h.StaleContainers > 0 {
		why = append(why, "container list not reported since "+StaleSinceLabel(h.ContainersStaleSince)+": the last known containers and their findings are still counted")
	}
	if len(h.ScanLimits) > 0 {
		why = append(why, "the scan could not judge everything: "+strings.Join(h.ScanLimits, ", "))
	}
	if h.AptNotReported {
		why = append(why, "not reported by the host: the apt update data is missing, stale or incomplete (this is not \"no updates\")")
	}
	if len(why) > 0 {
		return "incomplete", strings.Join(why, "; ")
	}
	if h.CoverageUnknown() {
		return "unknown", "a source of the coverage could not be evaluated"
	}
	if n := h.NotCovered(); n > 0 {
		return "fresh", fmt.Sprintf("%d item(s) are outside the CVE scan (see the Software tab)", n)
	}
	return "fresh", "inventory and scan are current"
}

// UnsupportedOS reports a host that sent its OS name, but whose OS family PatchSight cannot read or
// scan (not Debian, Ubuntu, the RPM family or Arch Linux). A host with no OS item is not this case.
func (h HostSummary) UnsupportedOS() bool {
	return h.OS.ID == "" && h.OS.Pretty != ""
}

// DataRank orders the states for a sort: fresh 0, unknown 1, incomplete 2, unsupported OS 3.
func (h HostSummary) DataRank() int {
	switch s, _ := h.dataState(); s {
	case "unsupported OS":
		return 3
	case "incomplete":
		return 2
	case "unknown":
		return 1
	}
	return 0
}

// DataState is the state of dataState (one value, for templates).
func (h HostSummary) DataState() string { s, _ := h.dataState(); return s }

// DataReason is the reason of dataState.
func (h HostSummary) DataReason() string { _, r := h.dataState(); return r }
