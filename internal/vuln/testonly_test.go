package vuln

import (
	"bytes"
	"errors"
	"io"
	"patchsight/internal/store"
	"regexp"
)

// ParseResults parses the JSON report of `trivy ... --format json`. Entries
// failing validation are dropped and counted. The first and last seen
// timestamps are left for the store.
func ParseResults(raw []byte) ([]store.Finding, int, error) {
	r, err := parseReport(raw, rePkgName)
	return r.Findings, r.Rejected, err
}

// parseReport is ParseResults with the allowed package name syntax (image
// reports also list language packages: "github.com/x/y", "@scope/pkg") and
// the report facts besides the findings.
func parseReport(raw []byte, rePkg *regexp.Regexp) (Report, error) {
	if len(raw) > MaxOutputBytes {
		return Report{}, errors.New("vuln: report too large")
	}
	return parseReportStream(bytes.NewReader(raw), rePkg)
}

// parseReportStream decodes the report while it is read, entry by entry:
// memory is the validated findings plus one entry, whatever the report size.
// Findings beyond MaxFindings are dropped and flagged (Report.Capped).
func parseReportStream(r io.Reader, rePkg *regexp.Regexp) (Report, error) {
	return parseReportStreamVEX(r, rePkg, false)
}
