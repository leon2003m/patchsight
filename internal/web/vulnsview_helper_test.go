package web

import "strings"

// findingsPath adds view=findings: the per-finding table, not the default CVE view.
func findingsPath(p string) string {
	if strings.Contains(p, "?") {
		return p + "&view=findings"
	}
	return p + "?view=findings"
}
