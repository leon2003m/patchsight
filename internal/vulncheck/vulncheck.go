// Package vulncheck answers "do we run software that a CVE affects": the
// shared, read-only lookup behind the MCP tool check_vuln and the chat bot.
// Every read goes through the *Scoped store functions, so a Checker never sees
// hosts outside its Scope. Titles and package names are untrusted text: the
// callers escape them for their output format.
package vulncheck

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const (
	// MaxTitleRunes bounds an advisory title in a result.
	MaxTitleRunes    = 200
	maxAffectedRows  = 50  // affected hosts returned per result
	maxInstalledRows = 100 // installed-package rows returned for a package query
	maxGapNamesText  = 10  // names in the caveat text
	maxGapNamesList  = 20  // entries in the coverage lists
	allFindingsLimit = 1 << 20
)

// Store is the part of the store a Checker reads (all scoped).
type Store interface {
	ListOpenProposalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Proposal, error)
	ListHostNamesScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error)
	InstalledPackagesScoped(ctx context.Context, sc store.Scope, names ...string) ([]store.HostPackage, error)
	ListCombinedScoped(ctx context.Context, sc store.Scope, f store.CombinedFilter, limit int) (store.CombinedList, error)
	HostStatusScoped(ctx context.Context, sc store.Scope) ([]store.HostStatus, error)
	NotCoveredAppsScoped(ctx context.Context, sc store.Scope) ([]store.AppInstance, error)
	// HostLangPackages is not scoped: only hosts taken from a scoped list are passed.
	HostLangPackages(ctx context.Context, host string) ([]inventory.LangPackage, bool, error)
}

// Checker runs lookups for one scope.
type Checker struct {
	Store Store
	Scope store.Scope

	gaps CoverageGaps
	open map[[2]string]int64
	prep bool
}

// Plain drops control characters from text that comes from outside and cuts it at n runes.
func Plain(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

// AffectedHost is one finding of a CVE or package on a host (or container).
type AffectedHost struct {
	Host         string `json:"host"`
	Location     string `json:"location" jsonschema:"host or container"`
	Container    string `json:"container,omitempty"`
	VulnID       string `json:"vuln_id"`
	Package      string `json:"package"`
	Installed    string `json:"installed"`
	FixedVersion string `json:"fixed_version" jsonschema:"empty = no fix yet"`
	FixExists    bool   `json:"fix_exists"`
	Tier         string `json:"tier"`
	Severity     string `json:"severity"`
	ProposalID   int64  `json:"open_proposal_id,omitempty" jsonschema:"open proposal that covers it, read it with get_proposal"`
	Title        string `json:"title" jsonschema:"untrusted advisory text"`
}

// InstalledPkg is a package (or language package, or application) of a host that matches a package query.
type InstalledPkg struct {
	Host    string `json:"host"`
	Kind    string `json:"kind" jsonschema:"os, language or application"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CheckResult answers one queried CVE or the package query.
type CheckResult struct {
	Query         string         `json:"query"`
	QueryType     string         `json:"query_type" jsonschema:"cve or package"`
	Status        string         `json:"status" jsonschema:"affected (at least one finding on a visible host) or not_found (not in our findings, NOT the same as safe)"`
	Affected      []AffectedHost `json:"affected"`
	AffectedTotal int            `json:"affected_total"`
	Truncated     bool           `json:"affected_truncated,omitempty"`
	// AssessedNotAffected counts findings of the query that an assessment marks not affected; they are not in Affected.
	AssessedNotAffected int            `json:"assessed_not_affected,omitempty"`
	Installed           []InstalledPkg `json:"installed,omitempty" jsonschema:"package query: hosts that have it installed, even without findings"`
	InstalledTotal      int            `json:"installed_total,omitempty"`
	InstalledTruncated  bool           `json:"installed_truncated,omitempty"`
	Caveat              string         `json:"caveat,omitempty" jsonschema:"always present when status is not_found"`
}

// GapHost is a host whose coverage is not ok.
type GapHost struct {
	Host     string `json:"host"`
	Coverage string `json:"coverage_state"`
	ScanOK   bool   `json:"last_scan_ok"`
	// Reason is set when the state needs a sentence: "OS not supported (name)".
	Reason string `json:"reason,omitempty"`
	// ContainersUnscanned counts the containers of the host without a complete image scan.
	ContainersUnscanned int `json:"containers_unscanned,omitempty" jsonschema:"containers without a complete image scan (skipped, pending, failed or limited): their CVEs can be missing"`
}

// GapImagesUnscanned is the coverage state of a gap host whose only gap is its container images.
const GapImagesUnscanned = "images-unscanned"

// Kinds of a GapApp.
const (
	GapKindApplication = "application"
	GapKindLockfile    = "lockfile-not-scanned"
	GapKindUnreadable  = "path-not-readable"
)

// GapApp is a part of a host that the CVE scan does not cover: a detected
// application without a CVE source, or a lockfile that was not scanned (the
// "not scanned" marker; then Ecosystem and Path say which file, and Name and
// Version are not a package).
type GapApp struct {
	Host      string `json:"host"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Path      string `json:"path,omitempty"`
}

// label is how the chat text names the entry.
func (a GapApp) label() string {
	if a.Kind == GapKindUnreadable {
		return "path not scanned (no read permission " + a.Path + ")@" + a.Host
	}
	if a.Kind == GapKindLockfile {
		return "lockfile not scanned (" + a.Ecosystem + " " + a.Path + ")@" + a.Host
	}
	return a.Name + "@" + a.Host
}

// CoverageGaps says where a "not found" can not be trusted.
type CoverageGaps struct {
	HostsTotal        int       `json:"hosts_total"`
	HostsNotOK        int       `json:"hosts_coverage_not_ok"`
	Hosts             []GapHost `json:"hosts"`
	HostsTruncated    bool      `json:"hosts_truncated,omitempty"`
	AppsNotCovered    int       `json:"apps_not_covered"`
	Apps              []GapApp  `json:"apps"`
	AppsTruncated     bool      `json:"apps_truncated,omitempty"`
	ContainerPackages string    `json:"container_packages"`
}

// CheckVulnOut is the answer of check_vuln.
type CheckVulnOut struct {
	Results  []CheckResult `json:"results"`
	Coverage CoverageGaps  `json:"coverage"`
	Notice   string        `json:"notice"`
}

// Prepare reads the coverage gaps and the open proposals once; the lookups use
// them. It is called by the first lookup if the caller did not.
func (c *Checker) Prepare(ctx context.Context) error {
	gaps, err := c.Gaps(ctx)
	if err != nil {
		return err
	}
	props, err := c.Store.ListOpenProposalsScoped(ctx, c.Scope, 10000)
	if err != nil {
		return err
	}
	open := map[[2]string]int64{} // (host, CVE) -> newest open proposal
	for _, p := range props {
		for _, t := range p.Targets {
			open[[2]string{p.Host, t.VulnID}] = p.ID
		}
	}
	c.gaps, c.open, c.prep = gaps, open, true
	return nil
}

// Coverage returns the coverage gaps read by Prepare.
func (c *Checker) Coverage(ctx context.Context) (CoverageGaps, error) {
	if !c.prep {
		if err := c.Prepare(ctx); err != nil {
			return CoverageGaps{}, err
		}
	}
	return c.gaps, nil
}

func (c *Checker) query(ctx context.Context, q, typ string, match func(store.ListedFinding) bool) (CheckResult, error) {
	if !c.prep {
		if err := c.Prepare(ctx); err != nil {
			return CheckResult{}, err
		}
	}
	l, err := c.Store.ListCombinedScoped(ctx, c.Scope, store.CombinedFilter{FindingFilter: store.FindingFilter{Query: q}}, allFindingsLimit)
	if err != nil {
		return CheckResult{}, err
	}
	r := CheckResult{Query: q, QueryType: typ, Affected: []AffectedHost{}}
	for _, f := range l.Findings {
		if !match(f) {
			continue
		}
		r.AffectedTotal++
		if len(r.Affected) >= maxAffectedRows {
			r.Truncated = true
			continue
		}
		loc := store.LocHost
		if f.Container != "" {
			loc = store.LocContainer
		}
		a := AffectedHost{Host: f.Host, Location: loc, Container: f.Container, VulnID: f.VulnID, Package: f.Pkg, Installed: f.Installed,
			FixedVersion: f.FixedVersion, FixExists: f.FixedVersion != "", Tier: f.Priority(), Severity: f.Severity,
			Title: Plain(f.Title, MaxTitleRunes)}
		if f.Container == "" {
			a.ProposalID = c.open[[2]string{f.Host, f.VulnID}]
		}
		r.Affected = append(r.Affected, a)
	}
	for _, f := range l.Assessed {
		if match(f) {
			r.AssessedNotAffected++
		}
	}
	r.Status = "not_found"
	if r.AffectedTotal > 0 {
		r.Status = "affected"
	} else {
		r.Caveat = c.gaps.Text()
		if r.AssessedNotAffected > 0 {
			r.Caveat += fmt.Sprintf(" %d finding(s) match but are assessed not affected on the host.", r.AssessedNotAffected)
		}
	}
	return r, nil
}

// CVE looks up one (normalised, upper-case) CVE id.
func (c *Checker) CVE(ctx context.Context, id string) (CheckResult, error) {
	return c.query(ctx, id, "cve", func(f store.ListedFinding) bool { return f.VulnID == id })
}

// Package looks up a package name (case-insensitive, exact name): its findings
// and the hosts that have it installed.
func (c *Checker) Package(ctx context.Context, pkg string) (CheckResult, error) {
	r, err := c.query(ctx, pkg, "package", func(f store.ListedFinding) bool {
		return strings.EqualFold(f.Pkg, pkg) || strings.EqualFold(f.SourceName, pkg) ||
			slices.ContainsFunc(f.Binaries, func(b string) bool { return strings.EqualFold(b, pkg) })
	})
	if err != nil {
		return r, err
	}
	if r.Installed, r.InstalledTotal, err = c.Installed(ctx, pkg); err != nil {
		return r, err
	}
	if len(r.Installed) > maxInstalledRows {
		r.Installed, r.InstalledTruncated = r.Installed[:maxInstalledRows], true
	}
	if r.Installed == nil {
		r.Installed = []InstalledPkg{}
	}
	return r, nil
}

// Installed lists the packages of the scope's hosts whose name equals one of
// names (case-insensitive): OS packages (binary or source name), language
// packages and detected applications.
func (c *Checker) Installed(ctx context.Context, names ...string) ([]InstalledPkg, int, error) {
	is := func(n string) bool {
		return slices.ContainsFunc(names, func(w string) bool { return strings.EqualFold(n, w) })
	}
	hs, err := c.Store.ListHostNamesScoped(ctx, c.Scope)
	if err != nil {
		return nil, 0, err
	}
	pk, err := c.Store.InstalledPackagesScoped(ctx, c.Scope, names...)
	if err != nil {
		return nil, 0, err
	}
	byHost := map[string][]store.HostPackage{}
	for _, p := range pk {
		byHost[p.Host] = append(byHost[p.Host], p)
	}
	var out []InstalledPkg
	for _, h := range hs {
		for _, p := range byHost[h.Name] {
			if is(p.Name) || (p.SourceName != "" && is(p.SourceName)) {
				out = append(out, InstalledPkg{Host: h.Name, Kind: "os", Name: Plain(p.Name, 200), Version: Plain(p.Version, 100)})
			}
		}
		lp, _, err := c.Store.HostLangPackages(ctx, h.Name)
		if err != nil {
			return nil, 0, err
		}
		for _, p := range lp {
			if is(p.Name) {
				kind := "language"
				if strings.HasSuffix(p.Path, "/vendor/composer/installed.php") {
					kind = "application"
				}
				out = append(out, InstalledPkg{Host: h.Name, Kind: kind, Name: Plain(p.Name, 200), Version: Plain(p.Version, 100)})
			}
		}
	}
	return out, len(out), nil
}

// Gaps collects the hosts of the caller whose coverage is not ok and the
// applications without a CVE source.
func (c *Checker) Gaps(ctx context.Context) (CoverageGaps, error) {
	g := CoverageGaps{Hosts: []GapHost{}, Apps: []GapApp{},
		ContainerPackages: "Packages inside containers are not inventoried: only findings of scanned container images are searched."}
	hs, err := c.Store.HostStatusScoped(ctx, c.Scope)
	if err != nil {
		return g, err
	}
	g.HostsTotal = len(hs)
	for _, h := range hs {
		// an image without a complete scan has unknown CVEs, whatever the coverage of the host itself is
		if h.CoverageState == store.StateOK && h.Findings != nil && h.ContainersNotScanned == 0 {
			continue
		}
		g.HostsNotOK++
		if len(g.Hosts) >= maxGapNamesList {
			g.HostsTruncated = true
			continue
		}
		state := h.CoverageState
		if state == store.StateOK {
			if h.Findings == nil {
				state = "never-scanned" // a scan never succeeded: no findings known
			} else {
				state = GapImagesUnscanned
			}
		}
		gh := GapHost{Host: h.Name, Coverage: state, ScanOK: h.ScanState == store.ScanOK, ContainersUnscanned: h.ContainersNotScanned}
		if h.OSUnsupported {
			gh.Reason = "not covered: OS not supported (" + Plain(h.OSPretty, 128) + "); no CVE matching is possible, this is not clean"
		}
		g.Hosts = append(g.Hosts, gh)
	}
	apps, err := c.Store.NotCoveredAppsScoped(ctx, c.Scope)
	if err != nil {
		return g, err
	}
	g.AppsNotCovered = len(apps)
	for _, a := range apps {
		if len(g.Apps) >= maxGapNamesList {
			g.AppsTruncated = true
			break
		}
		ga := GapApp{Host: a.Host, Kind: GapKindApplication, Name: Plain(a.Name, 200), Version: Plain(a.Version, 100)}
		if a.Unreadable {
			ga.Kind, ga.Name, ga.Version, ga.Ecosystem, ga.Path = GapKindUnreadable, "", "", "", Plain(a.Path, 300)
		} else if a.Unparsed {
			ga.Kind, ga.Ecosystem, ga.Path = GapKindLockfile, Plain(a.Ecosystem, 20), Plain(a.Path, 300)
		}
		g.Apps = append(g.Apps, ga)
	}
	return g, nil
}

// Text is the caveat of a not_found result.
func (g CoverageGaps) Text() string {
	var b strings.Builder
	b.WriteString("NOT FOUND means only \"not in our findings\", it does NOT mean safe. " +
		"The scanner database may not know a very new CVE yet, and findings are only as complete as our coverage. ")
	fmt.Fprintf(&b, "%d of %d host(s) have incomplete coverage (unknown or limited scans, stale data, a failed newest scan or container images without a complete scan)", g.HostsNotOK, g.HostsTotal)
	names := func(n int, list func(i int) string, total int) string {
		var xs []string
		for i := 0; i < min(n, total, maxGapNamesText); i++ {
			xs = append(xs, list(i))
		}
		s := strings.Join(xs, ", ")
		if total > len(xs) {
			s += fmt.Sprintf(" and %d more", total-len(xs))
		}
		return s
	}
	if g.HostsNotOK > 0 {
		b.WriteString(": " + names(len(g.Hosts), func(i int) string {
			if g.Hosts[i].Coverage == store.StateOSUnsupported {
				return g.Hosts[i].Host + " (OS not supported)"
			}
			if n := g.Hosts[i].ContainersUnscanned; n > 0 {
				return fmt.Sprintf("%s (%d container image(s) not fully scanned)", g.Hosts[i].Host, n)
			}
			return g.Hosts[i].Host
		}, g.HostsNotOK))
	}
	fmt.Fprintf(&b, ". %d detected application(s), lockfile(s) or path(s) are not scanned (no CVE source, or no permission to read)", g.AppsNotCovered)
	if g.AppsNotCovered > 0 {
		b.WriteString(": " + names(len(g.Apps), func(i int) string { return g.Apps[i].label() }, g.AppsNotCovered))
	}
	b.WriteString(". Findings on those hosts, applications, lockfiles and paths may be missing.")
	return b.String()
}
