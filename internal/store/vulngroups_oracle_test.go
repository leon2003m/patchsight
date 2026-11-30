package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// oracleScan bounds how many findings the straightforward grouping reads.
const oracleScan = 1 << 30

// listCVEGroupsOracle is the CVE view by the book: it reads every matching
// finding, groups them in Go and counts everything in memory (the code the CVE
// view used before the summary tables). The tests compare ListCVEPage with it.
// ListCVEGroupsScoped groups the combined list (same filters, same scope) by
// CVE. Only findings the scope may see are read, so every count is scoped.
// The act-now counts ignore the priority filter, so that choosing "Soon" does
// not make the headline read zero.
func (s *Store) listCVEGroupsOracle(ctx context.Context, sc Scope, f CombinedFilter, limit int) (CVEGroupList, error) {
	l, err := s.ListCombinedScoped(ctx, sc, f, oracleScan)
	if err != nil {
		return CVEGroupList{}, err
	}
	combined := l
	combined.Findings = nil
	out := CVEGroupList{Findings: l.Total, Partial: l.Total > len(l.Findings), EPSSFloor: s.thirdEPSSFloor()}
	all := l
	if f.Priority != "" {
		g := f
		g.Priority = ""
		if all, err = s.ListCombinedScoped(ctx, sc, g, oracleScan); err != nil {
			return CVEGroupList{}, err
		}
		out.Partial = out.Partial || all.Total > len(all.Findings)
	}
	ids := map[string]bool{}
	for _, r := range all.Findings {
		ids[r.VulnID] = true
	}
	for _, r := range l.Findings {
		ids[r.VulnID] = true
	}
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	kev, err := s.KEVOf(ctx, list)
	if err != nil {
		return CVEGroupList{}, err
	}
	epss, err := s.EPSSOf(ctx, list)
	if err != nil {
		return CVEGroupList{}, err
	}
	out.KEVData, out.EPSSData = len(kev) > 0, len(epss) > 0

	// the headline: every CVE with a reason to act, counted on every host that has it
	actHosts, actCVEs := map[string]bool{}, map[string]string{} // CVE -> worst severity
	var act ActNowCounts
	for _, r := range all.Findings {
		_, k := kev[r.VulnID]
		if ActNowCVE(r.Priority(), k, epss[r.VulnID].Score, out.EPSSFloor) {
			actHosts[r.Host] = true
			if w, ok := actCVEs[r.VulnID]; !ok || rankOf(severityRank, r.Severity) < rankOf(severityRank, w) {
				actCVEs[r.VulnID] = r.Severity
			}
			act.Findings++
			switch {
			case r.FixedVersion == "":
				act.NoFix++
			case r.Container != "":
				act.Image++
			case r.FixNote() == "":
				act.OSUpdate++
			default:
				act.Manual++
			}
		}
	}
	act.CVEs, act.Hosts, act.Severity = len(actCVEs), len(actHosts), map[string]int{}
	for _, w := range actCVEs {
		if _, ok := severityRank[w]; !ok {
			w = "UNKNOWN"
		}
		act.Severity[w]++
	}
	out.ActNow = act

	m := map[string]*CVEGroup{}
	vexN := map[string]map[string]int{}
	hostFindings := map[string][]Finding{} // findings a distro verdict can apply to
	hosts, pkgs := map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, r := range l.Findings {
		g := m[r.VulnID]
		if g == nil {
			g = &CVEGroup{VulnID: r.VulnID, Worst: r.Priority(), WorstSeverity: r.Severity}
			if k, ok := kev[r.VulnID]; ok {
				g.KEV, g.Ransomware = true, k.Ransomware
			}
			if e, ok := epss[r.VulnID]; ok {
				g.EPSS, g.HasEPSS = e.Score, true
			}
			m[r.VulnID] = g
			hosts[r.VulnID], pkgs[r.VulnID] = map[string]bool{}, map[string]bool{}
		}
		g.Findings++
		hosts[r.VulnID][r.Host] = true
		pkgs[r.VulnID][r.DisplayPkg()] = true
		if t := r.Priority(); TierRank(t) < TierRank(g.Worst) {
			g.Worst = t
		}
		if rankOf(severityRank, r.Severity) < rankOf(severityRank, g.WorstSeverity) {
			g.WorstSeverity = r.Severity
		}
		if g.Title == "" {
			g.Title = r.Title
		}
		if g.URL == "" {
			g.URL = r.URL
		}
		if r.FixedVersion == "" {
			g.NoFix++
		} else {
			g.WithFix++
		}
		g.RemoteUnauth = g.RemoteUnauth || r.RemoteUnauth
		if r.Vex != nil {
			if vexN[r.VulnID] == nil {
				vexN[r.VulnID] = map[string]int{}
			}
			vexN[r.VulnID][r.Vex.Status]++
		}
		if r.Container == "" && !r.ThirdParty { // the distro verdict is about the distro build
			hostFindings[r.VulnID] = append(hostFindings[r.VulnID], r.Finding)
		}
	}
	out.CVEs = len(m)
	out.Combined = combined
	for id, g := range m {
		g.Hosts = len(hosts[id])
		for p := range pkgs[id] {
			g.Packages = append(g.Packages, p)
		}
		slices.Sort(g.Packages)
		g.ActNow = ActNowCVE(g.Worst, g.KEV, g.EPSS, out.EPSSFloor)
		for st, n := range vexN[id] {
			g.Vex = append(g.Vex, VexSummary{Status: st, Count: n})
		}
		slices.SortFunc(g.Vex, func(a, b VexSummary) int {
			return cmp.Or(b.Count-a.Count, strings.Compare(a.Status, b.Status))
		})
		out.Groups = append(out.Groups, *g)
	}
	slices.SortFunc(out.Groups, compareCVEGroup)
	if len(out.Groups) > limit {
		out.Groups = out.Groups[:limit]
	}
	// one scoped lookup for the listed groups (not one per row)
	var fs []Finding
	for _, g := range out.Groups {
		fs = append(fs, hostFindings[g.VulnID]...)
	}
	vs, err := s.VerdictsOfScoped(ctx, sc, fs)
	if err != nil {
		return CVEGroupList{}, err
	}
	for i := range out.Groups {
		g := &out.Groups[i]
		type key struct{ src, verdict, raw string }
		n, first := map[key]int{}, map[key]VendorVerdict{}
		total := 0
		for _, f := range hostFindings[g.VulnID] {
			if v, ok := vs[VerdictKeyOf(f)]; ok {
				k := key{v.Source, v.Verdict, v.RawState}
				if n[k] == 0 {
					first[k] = v
				}
				n[k]++
				total++
			}
		}
		for k, c := range n {
			g.Vendor = append(g.Vendor, VendorSummary{Source: k.src, Verdict: k.verdict, RawState: k.raw, URL: first[k].URL, Count: c})
		}
		slices.SortFunc(g.Vendor, func(a, b VendorSummary) int {
			return cmp.Or(b.Count-a.Count, strings.Compare(a.Source, b.Source), strings.Compare(a.Verdict, b.Verdict), strings.Compare(a.RawState, b.RawState))
		})
		g.VendorNone = g.Findings - total
	}
	return out, nil
}
