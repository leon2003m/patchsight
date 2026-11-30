package proprank

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// ProposalSignals asks src once for the KEV and EPSS data of the CVEs of one
// proposal (a nil src gives the zero Signals: every feed off).
func ProposalSignals(ctx context.Context, src Source, p store.Proposal) (Signals, error) {
	return signalsOf(ctx, nil, src, []store.Proposal{p})
}

// TargetKEV reports whether the CVE of the target is in the KEV catalog.
func (s Signals) TargetKEV(t store.ProposalTarget) bool { return s.KEV[strings.ToUpper(t.VulnID)] }

// TargetEPSS returns the EPSS score of the target's CVE (nil = no data).
func (s Signals) TargetEPSS(t store.ProposalTarget) *float64 {
	if e, ok := s.EPSS[strings.ToUpper(t.VulnID)]; ok {
		return &e
	}
	return nil
}

// OrderTargets returns a copy of ts, most important first, by the signals the
// proposal ranking uses: KEV, then tier (now, soon, plan), then EPSS (rounded to
// 2 decimals, higher first, no data counts as 0), worst severity, remote
// unauthenticated first; ties by CVE id and package so the order is stable.
func OrderTargets(ts []store.ProposalTarget, sig Signals) []store.ProposalTarget {
	return OrderTargetsOn(ts, sig, "")
}

// OrderTargetsOn is OrderTargets for a host with the given container type
// ("" = not a container or not known to be one). On a container host the
// kernel packages have no effect (the host runs the hypervisor's kernel): their
// targets come last, after every other target.
func OrderTargetsOn(ts []store.ProposalTarget, sig Signals, container string) []store.ProposalTarget {
	out := slices.Clone(ts)
	noEffect := func(t store.ProposalTarget) bool { return container != "" && store.IsContainerNoEffectPackage(t.Pkg) }
	epss := func(t store.ProposalTarget) int {
		if e := sig.TargetEPSS(t); e != nil {
			return int(*e*100 + 0.5)
		}
		return 0
	}
	slices.SortStableFunc(out, func(a, b store.ProposalTarget) int {
		return cmp.Or(
			boolFirst(!noEffect(a), !noEffect(b)),
			boolFirst(sig.TargetKEV(a), sig.TargetKEV(b)),
			cmp.Compare(store.TierRank(a.Priority()), store.TierRank(b.Priority())),
			cmp.Compare(epss(b), epss(a)),
			cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)),
			boolFirst(a.RemoteUnauth, b.RemoteUnauth),
			cmp.Compare(a.VulnID, b.VulnID),
			cmp.Compare(a.Pkg, b.Pkg),
		)
	})
	return out
}
