package web

import "patchsight/internal/store"

// CheckProblemView is one failing consistency check as the configuration warnings show it.
// It carries counts and a time, never table names or row data.
type CheckProblemView struct {
	Label string
	Count int
	Since string
	Hint  string
}

// checkProblemView names the family and tells the admin what is affected and where the details are.
func checkProblemView(p store.CheckProblem) CheckProblemView {
	v := CheckProblemView{Count: p.Count, Since: p.Since.UTC().Format("2006-01-02 15:04 UTC")}
	switch p.Family {
	case store.CheckHistory:
		v.Label = "history consistency check"
		v.Hint = "The history pages may show wrong numbers. The PatchSight log lists the checks (message HISTORY CONSISTENCY CHECK FAILED); patchsight -verify prints them."
	case store.CheckAggregates:
		v.Label = "check of the derived tables of the vulnerability lists"
		v.Hint = "The numbers and the sort order of /vulns may be wrong. The PatchSight log lists the checks (message CONSISTENCY CHECK FAILED); patchsight -verify prints them."
	case store.CheckRollups:
		v.Label = "check of the host summaries"
		v.Hint = "The counts in the host list may be wrong. The PatchSight log lists the hosts (message CONSISTENCY CHECK FAILED); patchsight -verify prints them."
	default:
		v.Label = p.Family + " check"
		v.Hint = "The PatchSight log has the details."
	}
	return v
}
