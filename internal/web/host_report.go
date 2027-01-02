package web

// Host report download (GET /hosts/{name}/report?format=json|csv): one file with
// what the host pages show, for a ticket, an audit or a spreadsheet.
//
//   - json is the whole report in the style of the status API: snake_case keys,
//     nested sections, ISO 8601 times. It is the default.
//   - csv is the findings table only: one flat table opens in a spreadsheet, while
//     the other sections (facts, packages, changes) have other columns.
//
// It reads the same scoped store calls as the host pages, so a viewer gets the
// same host (404 outside the scope). It holds no token, no key and no Zabbix id:
// only fields that the host pages show to a viewer. Cells of the CSV that start
// with a formula character are quoted with a leading apostrophe.

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Bounds of one report. A section that reaches its bound says so in "limits".
const (
	reportMaxFindings = 20000
	reportMaxPackages = 20000
	reportMaxChanges  = 500
	reportChangeDays  = 90
)

type reportHost struct {
	Name           string   `json:"name"`
	OS             string   `json:"os"`
	IPs            []string `json:"ips"`
	Type           string   `json:"type"`
	RebootRequired *bool    `json:"reboot_required"`
	LastReport     string   `json:"last_report"` // newest Zabbix clock of the host data; "" = unknown
	LastScan       string   `json:"last_scan"`
	Scanned        bool     `json:"scanned"`
	ScanFailed     bool     `json:"scan_failed"`
	TruncatedItems []string `json:"truncated_items"`
	StaleItems     []string `json:"stale_items"`
	ScanLimits     []string `json:"scan_limits"`
	// ContainerGap: the containers are not covered on purpose. ContainerGapStep: what the operator does.
	ContainerGap     string `json:"container_gap"`
	ContainerGapStep string `json:"container_gap_step"`
	// UnreadablePaths: paths the agent could not read (no permission). Not scanned, never clean.
	UnreadablePaths []string `json:"unreadable_paths"`
}

type reportSummary struct {
	Open    int `json:"open"`
	WithFix int `json:"with_fix"`
	// ActNow counts the findings below with act_now true.
	ActNow    int            `json:"act_now"`
	Tiers     map[string]int `json:"tiers"`
	Severity  map[string]int `json:"severity"`
	Assessed  int            `json:"assessed"`
	Parked    int            `json:"parked"`
	NeedBoot  int            `json:"reboot_pending"`
	NoFixOpen int            `json:"without_fix"`
}

type reportFinding struct {
	CVE          string `json:"cve"`
	Severity     string `json:"severity"`
	Tier         string `json:"tier"`
	ActNow       bool   `json:"act_now"`
	Source       string `json:"source"`
	Container    string `json:"container,omitempty"`
	Package      string `json:"package"`
	Installed    string `json:"installed"`
	FixedVersion string `json:"fixed_version"`
	FirstSeen    string `json:"first_seen"`
	Assessed     bool   `json:"assessed"`
	Title        string `json:"title"`
}

type reportPackage struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Arch            string `json:"arch,omitempty"`
	Kind            string `json:"kind"`
	Origin          string `json:"origin"`
	KnownSource     string `json:"known_source,omitempty"` // label only: the package is still not scanned
	Coverage        string `json:"coverage"`               // "not scanned", "covered, no findings" or "findings"
	UpdateAvailable string `json:"update_available"`
	LastUpdated     string `json:"last_updated"`
}

type reportAssessment struct {
	CVE           string `json:"cve"`
	Image         string `json:"image,omitempty"`
	Package       string `json:"package"`
	Severity      string `json:"severity"`
	Justification string `json:"justification"`
	Note          string `json:"note"`
	By            string `json:"by"`
	At            string `json:"at"`
	ExpiresAt     string `json:"expires_at"`
}

type reportFact struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Source      string `json:"source"`
	ConfirmedBy string `json:"confirmed_by"`
	ConfirmedAt string `json:"confirmed_at"`
	ExpiresAt   string `json:"expires_at"`
}

type reportChange struct {
	Package    string `json:"package"`
	Kind       string `json:"kind"`
	Arch       string `json:"arch,omitempty"`
	OldVersion string `json:"old_version"`
	NewVersion string `json:"new_version"`
	ObservedAt string `json:"observed_at"`
	WindowFrom string `json:"window_from"`
	WindowTo   string `json:"window_to"`
	FixedCVEs  int    `json:"fixed_cves"`
}

type hostReport struct {
	GeneratedAt    string             `json:"generated_at"`
	Host           reportHost         `json:"host"`
	Summary        reportSummary      `json:"summary"`
	Findings       []reportFinding    `json:"findings"`
	Packages       []reportPackage    `json:"packages"`
	Assessments    []reportAssessment `json:"assessments"`
	Facts          []reportFact       `json:"facts"`
	PackageChanges []reportChange     `json:"package_changes"`
	// Limits names every section that is cut or not available. A missing section is unknown, not empty.
	Limits []string `json:"limits"`
}

// reportNow is the clock of the report (tests replace it).
var reportNow = time.Now

func reportTime(u int64) string {
	if u <= 0 {
		return ""
	}
	return time.Unix(u, 0).UTC().Format(time.RFC3339)
}

// reportName makes the host name safe for a file name.
var reportNameRE = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) handleHostReport(w http.ResponseWriter, r *http.Request, sess Session) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		s.fail(w, sess, http.StatusBadRequest, "Unknown report format.")
		return
	}
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity).Store()
	host, found, err := s.store.HostHeaderScoped(ctx, sc, r.PathValue("name"))
	if err == nil && !found {
		s.notFound(w, sess)
		return
	}
	var rep *hostReport
	if err == nil {
		rep, err = s.buildHostReport(ctx, sc, host)
	}
	if err != nil {
		s.log.Error("host report", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="patchsight-`+reportNameRE.ReplaceAllString(host.Name, "_")+`-report.`+format+`"`)
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		writeReportCSV(w, rep)
		return
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		s.log.Error("host report write", "err", err)
	}
}

func (s *Server) buildHostReport(ctx context.Context, sc store.Scope, host store.HostDetail) (*hostReport, error) {
	now := reportNow().UTC()
	rep := &hostReport{GeneratedAt: now.Format(time.RFC3339),
		Findings: []reportFinding{}, Packages: []reportPackage{}, Assessments: []reportAssessment{}, Facts: []reportFact{}, PackageChanges: []reportChange{}, Limits: []string{}}
	rep.Host = reportHost{Name: host.Name, OS: host.OS.Pretty, IPs: nonNil(host.IPs), Type: host.TypeLabel(), RebootRequired: host.RebootRequired,
		LastReport: host.ReportedAt, LastScan: host.ScannedAt, Scanned: host.Scanned, ScanFailed: host.ScanFailed,
		TruncatedItems: nonNil(host.TruncatedItems), StaleItems: nonNil(host.StaleItems), ScanLimits: nonNil(host.ScanLimits), UnreadablePaths: []string{}}
	rep.Host.ContainerGap, rep.Host.ContainerGapStep = host.DockerGap, inventory.ContainerGapStep(host.DockerGap, host.DockerGapUsers)
	for _, u := range host.Unreadable {
		rep.Host.UnreadablePaths = append(rep.Host.UnreadablePaths, u.Path)
	}
	if !host.Scanned {
		rep.Limits = append(rep.Limits, "findings: the host has no scan yet, so no findings do not mean clean")
	}

	aiVulns, inactive := s.aiVulnIDs(ctx, sc, host.Name), s.hostInactiveKernels(ctx, sc, host.Name)
	sum, err := s.store.HostFindingSummaryScoped(ctx, sc, host.Name, aiVulns, inactive)
	if err != nil {
		return nil, err
	}
	rep.Summary = reportSummary{Open: sum.Open, WithFix: sum.FixAvail, Assessed: sum.Assessed, Parked: sum.Parked, NeedBoot: sum.Reboot, NoFixOpen: sum.FixNone,
		Tiers:    map[string]int{store.TierNow: sum.Now, store.TierSoon: sum.Soon, store.TierPlan: sum.PlanOnly, store.TierWatch: sum.Watch},
		Severity: map[string]int{"critical": sum.Sev[0], "high": sum.Sev[1], "medium": sum.Sev[2], "low": sum.Sev[3], "unknown": sum.Sev[4]}}

	fp, err := s.store.HostFindingsPageScoped(ctx, sc, host.Name, store.HostFindFilter{Status: store.HostStatusAll, AIVulns: aiVulns, Inactive: inactive}, 0, reportMaxFindings)
	if err != nil {
		return nil, err
	}
	actSet, err := s.store.HostActNowVulnsScoped(ctx, sc, host.Name)
	if err != nil {
		return nil, err
	}
	actNow := 0
	for _, f := range fp.Rows {
		// act_now as in the status API: a fix exists, the finding is not assessed away, and it is
		// critical, in the "now" tier, or (host findings) on KEV or at the EPSS floor
		act := f.Fixed != "" && !f.Assessed && (f.Severity == "CRITICAL" || f.Tier == store.TierNow || (f.Source != store.SrcContainer && actSet[f.VulnID]))
		if act {
			actNow++
		}
		rep.Findings = append(rep.Findings, reportFinding{CVE: f.VulnID, Severity: f.Severity, Tier: f.Tier, ActNow: act,
			Source: sourceLabel(f.Source), Container: f.Container, Package: f.Pkg, Installed: f.Installed, FixedVersion: f.Fixed, FirstSeen: f.FirstSeen,
			Assessed: f.Assessed, Title: f.Title})
	}
	rep.Summary.ActNow = actNow
	programs, err := s.store.HostProgramFindingsScoped(ctx, sc, host.Name)
	if err != nil {
		return nil, err
	}
	for _, f := range programs {
		// Product matches have no fixed version or attack details. Keep them out of act_now.
		tier := store.PriorityFix(f.Severity, "", "", "", false, f.KEV)
		rep.Summary.Open++
		rep.Summary.NoFixOpen++
		rep.Summary.Tiers[tier]++
		rep.Summary.Severity[strings.ToLower(f.Severity)]++
		if len(rep.Findings) < reportMaxFindings {
			rep.Findings = append(rep.Findings, reportFinding{CVE: f.VulnID, Severity: f.Severity, Tier: tier,
				Source: "Detected program", Package: f.Product, Installed: f.Version, FirstSeen: f.FirstSeen, Title: "NVD product match"})
		}
	}
	if fp.Total+len(programs) > len(rep.Findings) {
		rep.Limits = append(rep.Limits, "findings: cut at the limit of the report")
	}

	apps, err := s.store.HostAppsScoped(ctx, sc, host.Name)
	if err != nil {
		return nil, err
	}
	var covered []string
	for _, a := range apps {
		if a.Covered {
			covered = append(covered, store.CoveredAppKey(a.Name, a.Version))
		}
	}
	sp, err := s.store.HostSoftwarePageScoped(ctx, sc, host.Name, store.HostSoftwareFilter{CoveredApps: covered}, 0, reportMaxPackages)
	if err != nil {
		return nil, err
	}
	s.markKnownSoftware(ctx, sc, host.Name, sp.Rows)
	for _, p := range sp.Rows {
		rep.Packages = append(rep.Packages, reportPackage{Name: p.Name, Version: p.Version, Arch: p.Arch, Kind: p.Kind, Origin: p.Origin, KnownSource: p.Known, Coverage: p.Coverage(), UpdateAvailable: p.Update, LastUpdated: reportTime(p.ChangedAt)})
	}
	if sp.Total > len(sp.Rows) {
		rep.Limits = append(rep.Limits, "packages: cut at the limit of the report")
	}

	as, err := s.store.HostAssessmentsScoped(ctx, sc, host.Name)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		rep.Assessments = append(rep.Assessments, reportAssessment{CVE: a.VulnID, Image: a.Image, Package: a.Pkg, Severity: a.Severity, Justification: a.Justification,
			Note: a.Note, By: a.Actor, At: a.CreatedAt, ExpiresAt: a.ExpiresAt})
	}
	fs, err := s.store.HostFactsScoped(ctx, sc, host.Name)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		rep.Facts = append(rep.Facts, reportFact{Key: f.Key, Value: f.Value, Source: f.Source, ConfirmedBy: f.ConfirmedBy, ConfirmedAt: f.ConfirmedAt, ExpiresAt: f.ExpiresAt})
	}

	// the recent package changes come from the patch history; a host the history does not know has none
	pc, err := s.store.HistoryPkgChanges(ctx, sc, host.Name, now.AddDate(0, 0, -reportChangeDays), now.Add(time.Hour), store.HistList{Sort: store.HistSortWhen, Desc: true, Limit: reportMaxChanges})
	switch {
	case errors.Is(err, store.ErrHostNotVisible):
		rep.Limits = append(rep.Limits, "package_changes: the patch history has no record of this host")
	case err != nil:
		return nil, err
	default:
		for _, c := range pc.Rows {
			rep.PackageChanges = append(rep.PackageChanges, reportChange{Package: c.Name, Kind: c.Kind, Arch: c.Arch, OldVersion: c.Old, NewVersion: c.New,
				ObservedAt: reportTime(c.ObservedAt), WindowFrom: reportTime(c.WindowFrom), WindowTo: reportTime(c.WindowTo), FixedCVEs: c.FixedCount})
		}
		if pc.Total > len(pc.Rows) {
			rep.Limits = append(rep.Limits, "package_changes: only the newest ones of the last 90 days")
		}
	}
	return rep, nil
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// csvCell neutralises a spreadsheet formula: a cell that starts with = + - @ tab or CR gets a leading apostrophe.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func writeReportCSV(w http.ResponseWriter, rep *hostReport) {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"host", "cve", "severity", "tier", "act_now", "source", "container", "package", "installed", "fixed_version", "first_seen", "assessed", "title"})
	for _, f := range rep.Findings {
		_ = cw.Write([]string{csvCell(rep.Host.Name), csvCell(f.CVE), f.Severity, f.Tier, boolText(f.ActNow), f.Source, csvCell(f.Container), csvCell(f.Package),
			csvCell(f.Installed), csvCell(f.FixedVersion), f.FirstSeen, boolText(f.Assessed), csvCell(f.Title)})
	}
	cw.Flush()
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
