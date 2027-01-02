package web

import "strings"

// uiLabels maps the stored enum values of assessments, justifications, asset
// verdicts and asset finding states and sources to the text the pages show.
// The stored value (the form value, the sort key) never changes.
var uiLabels = map[string]string{
	// assessment states and asset review verdicts
	"affected":            "affected",
	"not_affected":        "not affected",
	"under_investigation": "under investigation",
	"mitigated":           "mitigated",
	"ack":                 "asset review",
	// approval statuses
	"approved":    "approved, task not started yet",
	"started":     "task running",
	"success":     "task succeeded",
	"error":       "task failed",
	"stopped":     "task stopped",
	"failed":      "task could not be started",
	"refused":     "refused",
	"interrupted": "interrupted, check Semaphore",
	"unknown":     "unknown, check Semaphore",
	// asset finding states
	"assess": "needs assessment",
	"info":   "information only",
	// asset finding sources
	"nvd": "NVD",
	"kev": "CISA KEV",
	// justifications (CISA VEX)
	"component_not_present":                             "the component is not present",
	"vulnerable_code_not_present":                       "the vulnerable code is not present",
	"vulnerable_code_not_in_execute_path":               "the vulnerable code is never executed",
	"vulnerable_code_cannot_be_controlled_by_adversary": "an attacker cannot control the vulnerable code",
	"inline_mitigations_already_exist":                  "mitigations already exist",
}

// uiLabel returns the readable text of a stored enum value. An unknown value
// still reads as words: underscores become spaces.
func uiLabel(v string) string {
	if t, ok := uiLabels[v]; ok {
		return t
	}
	return strings.ReplaceAll(v, "_", " ")
}
