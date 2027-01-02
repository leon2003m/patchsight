package vuln

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// VEX source names (vex.sources in the config).
const (
	VEXOCI  = "oci"  // VEX attestations attached to the image in its registry
	VEXRepo = "repo" // VEX repositories (VEX Hub), downloaded by vexrefresh
)

// DefaultVEXRepoURL is the public VEX repository Trivy itself defaults to.
const DefaultVEXRepoURL = "https://" + "github.com/aquasecurity/vexhub"

// VEXOptions makes Trivy apply maintainer VEX statements to image scans. The
// zero value (off) adds nothing to any trivy call.
type VEXOptions struct {
	Enabled  bool
	OCI      bool     // --vex oci
	Repo     bool     // --vex repo (read from the cache, never downloaded during a scan)
	RepoURLs []string // repositories of the Trivy VEX repository config
}

// Args are the extra trivy flags of an image scan. --show-suppressed makes
// Trivy list the findings a statement suppressed (instead of dropping them), so
// PatchSight can keep them visible with the maintainer's label.
func (o VEXOptions) Args() []string {
	if !o.Enabled || (!o.OCI && !o.Repo) {
		return nil
	}
	var a []string
	if o.OCI {
		a = append(a, "--vex", "oci")
	}
	if o.Repo {
		a = append(a, "--vex", "repo", "--skip-vex-repo-update")
	}
	return append(a, "--show-suppressed")
}

// RepoConfig is the content of Trivy's VEX repository config
// (HOME/.trivy/vex/repository.yaml), written from the configured URLs.
func (o VEXOptions) RepoConfig() []byte {
	urls := o.RepoURLs
	if len(urls) == 0 {
		urls = []string{DefaultVEXRepoURL}
	}
	var b strings.Builder
	b.WriteString("repositories:\n")
	for i, u := range urls {
		fmt.Fprintf(&b, "  - name: repo%d\n    url: %s\n    enabled: true\n", i+1, jsonString(u))
	}
	return []byte(b.String())
}

// jsonString quotes s as a double-quoted scalar (valid YAML).
func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""` // cannot happen for a string
	}
	return string(b)
}

// WriteRepoConfig puts the repository config into the private HOME of a trivy run.
func (o VEXOptions) WriteRepoConfig(home string) error {
	dir := filepath.Join(home, ".trivy", "vex")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "repository.yaml"), o.RepoConfig(), 0o600)
}

// trivyModified is one entry of a result's suppressed findings
// (ExperimentalModifiedFindings, or ModifiedFindings in later releases).
// Finding has the shape of an ordinary vulnerability entry.
type trivyModified struct {
	Type      string    `json:"Type"`
	Status    string    `json:"Status"`
	Statement string    `json:"Statement"`
	Source    string    `json:"Source"`
	Finding   trivyVuln `json:"Finding"`
}

var errNotArray = errors.New("modified findings are not an array")

// addModified validates one suppressed finding and adds it to rep with the
// maintainer's statement. Entries of other kinds (misconfigurations, ignore
// files) and statuses PatchSight does not keep are skipped. The finding is
// added by add (addVuln), so it is validated exactly like any other.
func addModified(rep *Report, m *trivyModified, add func(*trivyVuln)) {
	if (m.Type != "" && m.Type != "vulnerability") || !store.VexStatusKnown(m.Status) {
		return
	}
	before := len(rep.Findings)
	v := m.Finding
	if v.Status == "" {
		v.Status = "unknown"
	}
	add(&v)
	if len(rep.Findings) == before {
		return
	}
	f := &rep.Findings[before]
	f.VexStatus = m.Status
	f.VexStatement = store.CleanVexStatement(m.Statement)
	f.VexSource = store.CleanVexSource(m.Source)
	f.VexURL = store.CleanVexURL(strings.TrimSpace(m.Source))
}

// parseModified reads the suppressed findings of one result (an array or null).
func parseModified(dec *json.Decoder, rePkg *regexp.Regexp, rep *Report, res resultInfo) error {
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errNotArray
	}
	for dec.More() {
		var m trivyModified
		if err := dec.Decode(&m); err != nil {
			return err
		}
		addModified(rep, &m, func(v *trivyVuln) { addVuln(rep, v, rePkg, res) })
	}
	return expectDelim(dec, ']')
}
