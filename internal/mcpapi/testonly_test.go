package mcpapi

import (
	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

func (s *server) containerRow(a *fixAcc, cand store.FixCandidates, sig proprank.Signals) FixAction {
	tier, bucket, worst, cves, kev, epss := rowFacts(a.fs, sig, nil)
	if cand.DoNowCtr[[2]string{a.host, a.name}] {
		bucket = BucketDoNow
	}
	ct := cand.Containers[[2]string{a.host, a.name}]
	fixable := map[[2]string]bool{}
	for _, l := range a.fs {
		fixable[[2]string{l.VulnID, l.Pkg}] = true
	}
	r := FixAction{Location: LocContainer, Tier: tier, Bucket: bucket, WorstSeverity: worst, CVECount: len(cves), KEV: kev, MaxEPSS: epss,
		Container: a.name, ImageRef: plain(orString(ct.ImageRef, a.fs[0].ImageRef), 300), ImageDigest: ct.ImageDigest,
		ComposeProject: plain(orString(ct.ComposeProject, a.fs[0].ComposeProject), 100), State: plain(ct.State, 32),
		ComposeWorkingDir: inventory.CleanComposePath(ct.ComposeWorkingDir), ComposeConfigFiles: inventory.CleanComposeFiles(ct.ComposeConfigFiles),
		FixableInImage: len(fixable), Note: containerNote}
	r.CVEs, r.CVEsTotal = capCVEs(cves)
	s.common(&r, a.host, cand)
	r.ActionID = actionID(a.host, r.Location, a.name+"@"+r.ImageDigest, "", "")
	return r
}

// packageRows builds the rows of one host: fixplan decides action, target and
// whether the fix is clear, like the fix of a proposal.
func (s *server) packageRows(host string, as []*fixAcc, cand store.FixCandidates, sig proprank.Signals) []FixAction {
	return s.packageRowsInto(nil, host, as, cand, sig)
}

func rowName(r FixAction) string {
	return rowNameP(&r)
}
