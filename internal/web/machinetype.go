package web

import "patchsight/internal/store"

// typeOpt is one option of the machine type select on /vulns.
type typeOpt struct{ Value, Label string }

// typeOpts are the Type filter options in display order.
func typeOpts() []typeOpt {
	out := make([]typeOpt, 0, len(store.MachineTypes))
	for _, t := range store.MachineTypes {
		out = append(out, typeOpt{t, store.MachineTypeLabel(t)})
	}
	return out
}

// intersectHosts narrows a host restriction by another: nil means no restriction
// (an empty non-nil set matches no host).
func intersectHosts(cur, names []string) []string {
	switch {
	case names == nil:
		return cur
	case cur == nil:
		return names
	}
	keep := map[string]bool{}
	for _, n := range cur {
		keep[n] = true
	}
	out := []string{}
	for _, n := range names {
		if keep[n] {
			out = append(out, n)
		}
	}
	return out
}
