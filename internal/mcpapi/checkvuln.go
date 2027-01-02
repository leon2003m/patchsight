package mcpapi

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"patchsight/internal/vulncheck"
)

// ---- check_vuln ----

const (
	maxCheckCVEs    = 20
	maxPackageRunes = 100
)

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type checkVulnIn struct {
	CVEs    []string `json:"cves,omitempty"`
	Package string   `json:"package,omitempty"`
}

// The result types live in vulncheck (shared with the chat bot); the JSON
// shape of the tool is unchanged.
type (
	AffectedHost = vulncheck.AffectedHost
	InstalledPkg = vulncheck.InstalledPkg
	CheckResult  = vulncheck.CheckResult
	GapHost      = vulncheck.GapHost
	GapApp       = vulncheck.GapApp
	CoverageGaps = vulncheck.CoverageGaps
)

// CheckVulnOut is the answer of check_vuln.
type CheckVulnOut struct {
	Results  []CheckResult `json:"results"`
	Coverage CoverageGaps  `json:"coverage"`
	Notice   string        `json:"notice"`
}

func normalizeCVEs(in []string) ([]string, error) {
	if len(in) > maxCheckCVEs {
		return nil, fmt.Errorf("at most %d cves", maxCheckCVEs)
	}
	var out []string
	for _, c := range in {
		u := strings.ToUpper(c)
		if !cveRe.MatchString(u) || len(u) > 40 {
			return nil, errors.New("invalid CVE id: expected CVE-YYYY-NNNN")
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *server) checkVuln(c Caller) func(context.Context, *mcp.CallToolRequest, checkVulnIn) (*mcp.CallToolResult, CheckVulnOut, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in checkVulnIn) (*mcp.CallToolResult, CheckVulnOut, error) {
		const op = "check_vuln"
		var zero CheckVulnOut
		cves, err := normalizeCVEs(in.CVEs)
		if err != nil {
			return nil, zero, err
		}
		pkg := in.Package
		if n := len([]rune(pkg)); pkg != "" && (n > maxPackageRunes || strings.ContainsFunc(pkg, unicode.IsControl)) {
			return nil, zero, errors.New("invalid package: 1..100 characters, no control characters")
		}
		if len(cves) == 0 && pkg == "" {
			return nil, zero, errors.New("give at least one of cves and package")
		}

		vc := &vulncheck.Checker{Store: s.o.Store, Scope: c.Scope}
		if err := vc.Prepare(ctx); err != nil {
			return nil, zero, s.internal(op, c, err)
		}
		gaps, _ := vc.Coverage(ctx)
		out := CheckVulnOut{Results: []CheckResult{}, Coverage: gaps, Notice: untrustedNote + " " + notFoundNote}
		for _, id := range cves {
			r, err := vc.CVE(ctx, id)
			if err != nil {
				return nil, zero, s.internal(op, c, err)
			}
			out.Results = append(out.Results, r)
		}
		if pkg != "" {
			r, err := vc.Package(ctx, pkg)
			if err != nil {
				return nil, zero, s.internal(op, c, err)
			}
			out.Results = append(out.Results, r)
		}
		return nil, out, nil
	}
}

const notFoundNote = "not_found means: not in PatchSight's findings. It does NOT mean safe. Compare installed versions with the advisory yourself when coverage has gaps."

func checkVulnSchema() map[string]any {
	return obj(map[string]any{
		"cves": map[string]any{"type": "array", "description": "CVE ids, case-insensitive", "maxItems": maxCheckCVEs,
			"items": map[string]any{"type": "string", "pattern": `^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,}$`, "maxLength": 40}},
		"package": map[string]any{"type": "string", "description": "package, library or application name (case-insensitive, exact name)", "minLength": 1, "maxLength": maxPackageRunes},
	})
}
