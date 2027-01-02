// Package diag writes the optional diagnostics snapshot to the log, for
// development and evaluation installs whose developers can read the container
// logs but have no shell. It is read-only (no database writes), off by
// default, and never touches secrets: it only reads the store, which holds
// inventory, findings and proposals, and never the config, the audit log or
// anything about logged-in users. Do not enable it on installs whose host
// names, package lists and CVE ids must not reach the log system. Config validation refuses it when any
// [[tenant]] block exists, because it logs every tenant's data to one log.
//
// Every record is one slog line with the message "diag.<kind>" and the
// attribute diag_kind=<kind>, kept well under MaxRecordBytes (the GELF limit
// of Graylog is 8 KB): long values are truncated, long lists are cut or split
// into parts.
package diag

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"patchsight/internal/exploit"
	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// Limits of the records.
const (
	MaxRecordBytes = 7000 // hard bound per record, below the 8 KB GELF limit
	MaxErrorLen    = 300  // scan error text
	MaxTitleLen    = 120  // finding title
	maxFieldLen    = 200  // any other single value from the inventory
	maxListItems   = 40   // items of a short list (containers, stale items)
	partBudget     = 3000 // bytes of a proposal package list per record
)

// Snapshotter builds the snapshot from the store and writes it to Log.
type Snapshotter struct {
	Store       *store.Store
	Log         *slog.Logger
	Version     string               // application version, "" = unknown
	DB          func() vuln.DBStatus // nil = Trivy off
	MaxFindings int                  // findings logged per host
	Now         func() time.Time     // nil = time.Now
	// Playbook returns the playbook check state (nil = not listed).
	Playbook func() playbook.Snapshot
	// PlaybookRepo returns the state of the playbook repository reading
	// (nil = feature off, not listed).
	PlaybookRepo func() playbookrepo.Status
	// Extraction adds one record with the counters of the AI precondition
	// extraction (never CVE text).
	Extraction bool
	// Exploit returns the state of the ranking data (KEV, EPSS, exposure file);
	// nil = not listed.
	Exploit func(context.Context) (exploit.Status, error)
}

// Run writes a snapshot after firstDelay, then every interval, until ctx ends.
// The first one is delayed so the first inventory refresh and scan can land.
func (s *Snapshotter) Run(ctx context.Context, interval, firstDelay time.Duration) {
	t := time.NewTimer(firstDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.Snapshot(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("diag.snapshot failed", "diag_kind", "error", "err", clean(err.Error(), MaxErrorLen))
		}
		t.Reset(interval)
	}
}

type finding struct {
	vulnID, pkg, ecosystem, installed, fixed, severity, status, title string
	container, imageRef                                               string // "" = host package
}

type record struct {
	kind  string
	attrs []slog.Attr
}

// Snapshot reads everything first and logs only if the reading succeeded, so a
// database error never produces a partial, misleading snapshot.
func (s *Snapshotter) Snapshot(ctx context.Context) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	maxF := s.MaxFindings
	st := s.Store
	hosts, err := st.ListHosts(ctx)
	if err != nil {
		return fmt.Errorf("list hosts: %w", err)
	}
	status, err := st.HostStatus(ctx)
	if err != nil {
		return fmt.Errorf("host status: %w", err)
	}
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	formats, err := st.HostPackageFormatsScoped(ctx, store.AllScope, names)
	if err != nil {
		return fmt.Errorf("package formats: %w", err)
	}
	statusBy := map[string]store.HostStatus{}
	for _, h := range status {
		statusBy[h.Name] = h
	}
	counts, err := st.FindingCounts(ctx)
	if err != nil {
		return fmt.Errorf("finding counts: %w", err)
	}
	proposals, err := st.ListProposals(ctx, 2000)
	if err != nil {
		return fmt.Errorf("proposals: %w", err)
	}
	refresh, err := st.RefreshState(ctx)
	if err != nil {
		return fmt.Errorf("refresh state: %w", err)
	}
	containerHosts, err := st.ContainerHostCount(ctx)
	if err != nil {
		return fmt.Errorf("container hosts: %w", err)
	}

	sum := summary{coverage: map[string]int{}, refresh: refresh, containerHosts: containerHosts}
	var hostRecs, findRecs, cutRecs, propRecs []record
	open := map[string][]store.Proposal{}
	for _, p := range proposals {
		if p.Active() {
			sum.open++
			open[p.Host] = append(open[p.Host], p)
			for _, r := range proposalRecords(p) {
				propRecs = append(propRecs, record{"proposal", r})
			}
		}
	}
	for _, h := range hosts {
		hs := statusBy[h.Name]
		sum.hosts++
		sum.coverage[hs.CoverageState]++
		var sev store.Severities
		eco := map[string]int{}
		for _, c := range counts {
			if c.Host == h.Name {
				sev.Add(c.Severity, c.N)
				eco[store.DisplayEcosystem(c.Ecosystem, formats[h.Name])] += c.N
			}
		}
		hostFs, all, err := st.ListFindings(ctx, h.Name, "", maxF)
		if err != nil {
			return fmt.Errorf("findings of %s: %w", h.Name, err)
		}
		var fs []finding
		for _, f := range hostFs {
			fs = append(fs, finding{f.VulnID, f.DisplayPkg(), store.DisplayEcosystem(f.Ecosystem, formats[h.Name]), f.Installed, f.FixedVersion, f.Severity, f.Status, f.Title, "", ""})
		}
		views, err := st.HostContainers(ctx, h.Name)
		if err != nil {
			return fmt.Errorf("containers of %s: %w", h.Name, err)
		}
		var cdesc []string
		for _, v := range views {
			sum.containers++
			switch v.Scan {
			case store.ImageScanned:
				sum.imgScanned++
			case store.ImageLimited:
				sum.imgScanned++
				sum.imgLimited++
			case store.ImageFailed:
				sum.imgFailed++
			case store.ImageMissing:
				sum.imgMissing++
			default:
				sum.imgNotScanned++
			}
			if v.Scan == store.ImageScanned || v.Scan == store.ImageLimited {
				addSev(&sev, v.Severities)
				all += v.Total
				for _, f := range v.Findings {
					fs = append(fs, finding{f.VulnID, f.Pkg, "image", f.Installed, f.FixedVersion, f.Severity, f.Status, f.Title, v.Name, v.ImageRef})
				}
			}
			cdesc = append(cdesc, clean(v.Name, 60)+"="+v.Scan+"("+strconv.Itoa(v.Total)+")")
		}
		sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i].severity) < rank(fs[j].severity) })
		logged := min(len(fs), maxF)
		cut := max(all-logged, 0)
		addSev(&sum.sev, sev)
		for _, f := range fs[:logged] {
			findRecs = append(findRecs, record{"finding", findingRecord(h.Name, f)})
		}
		if cut > 0 {
			cutRecs = append(cutRecs, record{"findings_cut", []slog.Attr{slog.String("diag_kind", "findings_cut"), slog.String("host", clean(h.Name, maxFieldLen)),
				slog.Int("findings_total", all), slog.Int("findings_logged", logged), slog.Int("findings_cut", cut)}})
		}
		var ps []string
		for _, p := range open[h.Name] {
			ps = append(ps, strconv.FormatInt(p.ID, 10)+":"+p.State+":"+strconv.Itoa(len(p.Targets)))
		}
		scan, scanKnown, err := st.GetScanState(ctx, h.Name)
		if err != nil {
			return fmt.Errorf("scan state of %s: %w", h.Name, err)
		}
		hostRecs = append(hostRecs, record{"host", hostRecord(h, hs, sev, eco, cdesc, ps, scan, scanKnown, all, cut)})
	}

	// Everything was read: now log.
	s.emit(ctx, record{"summary", sum.attrs(s.Version, s.DB, now())})
	if s.Playbook != nil {
		for _, r := range playbookRecords(s.Playbook()) {
			s.emit(ctx, record{"playbook", r})
		}
	}
	if s.PlaybookRepo != nil {
		for _, r := range playbookRepoRecords(s.PlaybookRepo()) {
			s.emit(ctx, record{"playbook_repo", r})
		}
	}
	if s.Exploit != nil {
		if es, err := s.Exploit(ctx); err != nil {
			s.Log.WarnContext(ctx, "diag: exploit status", "err", err)
		} else {
			for _, r := range exploitRecords(es) {
				s.emit(ctx, r)
			}
		}
	}
	if s.Extraction {
		if es, err := st.ExtractionStats(ctx); err != nil {
			s.Log.WarnContext(ctx, "diag: extraction stats", "err", err)
		} else {
			s.emit(ctx, record{"extraction", []slog.Attr{slog.String("diag_kind", "extraction"), slog.Int("cached", es.Cached),
				slog.Int("failed", es.Failed), slog.Int("pending", es.Pending),
				slog.String("last_error", clean(es.LastError, maxFieldLen)), slog.String("last_error_at", es.LastErrorAt)}})
		}
	}
	// Feedback on proposals (MCP, docs/MCP.md): numbers only, never the text.
	if fc, err := st.FeedbackCounts(ctx); err != nil {
		s.Log.WarnContext(ctx, "diag: feedback counts", "err", err)
	} else if n := fc[store.VerdictWrongRank] + fc[store.VerdictNotApplicable] + fc[store.VerdictOK]; n > 0 {
		s.emit(ctx, record{"feedback", []slog.Attr{slog.String("diag_kind", "feedback"), slog.Int("total", n),
			slog.Int("wrong_rank", fc[store.VerdictWrongRank]), slog.Int("not_applicable", fc[store.VerdictNotApplicable]), slog.Int("ok", fc[store.VerdictOK])}})
	}
	for _, group := range [][]record{hostRecs, findRecs, cutRecs, propRecs} {
		for _, r := range group {
			s.emit(ctx, r)
		}
	}
	return nil
}

func (s *Snapshotter) emit(ctx context.Context, r record) {
	s.Log.LogAttrs(ctx, slog.LevelInfo, "diag."+r.kind, fit(r.attrs, MaxRecordBytes)...)
}

type summary struct {
	hosts, containers                                            int
	coverage                                                     map[string]int
	sev                                                          store.Severities
	imgScanned, imgLimited, imgFailed, imgMissing, imgNotScanned int
	open                                                         int
	containerHosts                                               int // hosts that reported a container type: their kernel packages have no effect
	refresh                                                      store.RefreshState
}

func (s *summary) attrs(version string, db func() vuln.DBStatus, now time.Time) []slog.Attr {
	if version == "" {
		version = "unknown"
	}
	a := []slog.Attr{slog.String("diag_kind", "summary"), slog.String("app_version", clean(version, 80))}
	if db == nil {
		a = append(a, slog.String("trivy_db", "off"))
	} else {
		d := db()
		a = append(a, slog.Bool("trivy_db_present", d.Present), slog.String("trivy_db_version", d.Version()), slog.Bool("trivy_db_stale", d.Stale))
		if d.Present {
			a = append(a, slog.String("trivy_db_age", now.Sub(d.UpdatedAt).Round(time.Minute).String()))
		}
	}
	r := s.refresh
	return append(a, slog.String("inventory_last_ok", tsOrNever(r.LastOK)), slog.String("inventory_last_attempt", tsOrNever(r.LastAttempt)),
		slog.Bool("inventory_failed", r.Failed), slog.String("inventory_reason", r.Reason),
		slog.Int("unassigned_hosts", r.UnassignedCount), slog.Int("ambiguous_hosts", r.AmbiguousCount),
		slog.Int("hosts", s.hosts), slog.Int("hosts_container", s.containerHosts), slog.Int("hosts_coverage_ok", s.coverage[store.StateOK]),
		slog.Int("hosts_coverage_unknown", s.coverage[store.StateUnknown]), slog.Int("hosts_coverage_no_distro", s.coverage[store.StateNoDistro]),
		slog.Int("findings_total", total(s.sev)), slog.Int("findings_critical", s.sev.Critical), slog.Int("findings_high", s.sev.High),
		slog.Int("findings_medium", s.sev.Medium), slog.Int("findings_low", s.sev.Low), slog.Int("findings_unknown", s.sev.Unknown),
		slog.Int("containers", s.containers), slog.Int("images_scanned", s.imgScanned), slog.Int("images_limited", s.imgLimited),
		slog.Int("images_failed", s.imgFailed), slog.Int("images_not_in_registry", s.imgMissing), slog.Int("images_not_scanned", s.imgNotScanned),
		slog.Int("open_proposals", s.open))
}

func hostRecord(h store.HostSummary, hs store.HostStatus, sev store.Severities, eco map[string]int, containers, proposals []string,
	scan store.ScanState, scanKnown bool, findingsAll, cut int) []slog.Attr {
	ecos := make([]string, 0, len(eco))
	for k, n := range eco {
		ecos = append(ecos, k+"="+strconv.Itoa(n))
	}
	sort.Strings(ecos)
	a := []slog.Attr{
		slog.String("diag_kind", "host"), slog.String("host", clean(h.Name, maxFieldLen)),
		slog.String("os", clean(h.OS.ID+" "+h.OS.Version, 60)),
		slog.String("coverage_state", hs.CoverageState),
		slog.String("origin_state", h.OriginState), slog.String("files_state", h.FilesState), slog.String("procs_state", h.ProcsState),
		slog.String("docker_state", h.DockerState), slog.String("docker_gap", h.DockerGap), slog.String("lang_state", h.LangState),
		slog.String("stale_items", list(h.StaleItems)), slog.String("truncated_items", list(h.TruncatedItems)),
		slog.String("scan_limits", list(h.ScanLimits)),
		slog.Int("packages", h.Packages), slog.Int("containers", h.Containers), slog.Int("containers_not_scanned", h.ContainersNotScanned),
		slog.Int("apps_not_covered", h.Apps), slog.Int("out_of_distro", h.OutOfDistro),
		slog.Int("findings_total", findingsAll), slog.Int("findings_cut", cut),
		slog.Int("findings_critical", sev.Critical), slog.Int("findings_high", sev.High), slog.Int("findings_medium", sev.Medium),
		slog.Int("findings_low", sev.Low), slog.Int("findings_unknown", sev.Unknown),
		slog.String("findings_by_ecosystem", list(ecos)),
		slog.String("container_scans", list(containers)), // name=state(findings)
		slog.String("open_proposals", list(proposals)),   // id:state:targets
		slog.String("scan_state", hs.ScanState),
	}
	if scanKnown {
		a = append(a, slog.String("scan_at", scan.ScannedAt), slog.String("scan_db_version", clean(scan.DBVersion, 40)))
		if scan.Error != "" {
			a = append(a, slog.String("scan_error", clean(scan.Error, MaxErrorLen)))
		}
	}
	return a
}

func findingRecord(host string, f finding) []slog.Attr {
	loc := "host"
	if f.container != "" {
		loc = "container"
	}
	a := []slog.Attr{slog.String("diag_kind", "finding"), slog.String("host", clean(host, maxFieldLen)),
		slog.String("vuln_id", clean(f.vulnID, maxFieldLen)), slog.String("pkg", clean(f.pkg, maxFieldLen)),
		slog.String("ecosystem", clean(f.ecosystem, 20)), slog.String("installed", clean(f.installed, maxFieldLen)),
		slog.String("fixed", clean(f.fixed, maxFieldLen)), slog.String("severity", clean(f.severity, 20)),
		slog.String("status", clean(f.status, 40)), slog.String("title", clean(f.title, MaxTitleLen)),
		slog.String("location", loc)}
	if f.container != "" {
		a = append(a, slog.String("container", clean(f.container, maxFieldLen)), slog.String("image_ref", clean(f.imageRef, maxFieldLen)))
	}
	return a
}

// playbookRecords lists the playbook check: one record per configured
// template. Every value is config data or passed validation.
func playbookRecords(sn playbook.Snapshot) [][]slog.Attr {
	out := make([][]slog.Attr, 0, len(sn.Results))
	for _, r := range sn.Results {
		a := []slog.Attr{slog.String("diag_kind", "playbook"), slog.String("template", clean(r.Name, maxFieldLen)),
			slog.String("fixes", clean(r.Fixes, 20)), slog.Int("template_id", r.TemplateID),
			slog.String("playbook", clean(r.Playbook, maxFieldLen)), slog.String("verdict", string(r.Verdict)),
			slog.String("last_ok", tsOrNever(sn.LastOK))}
		if r.Actual != "" {
			a = append(a, slog.String("actual_playbook", clean(r.Actual, maxFieldLen)))
		}
		if sn.Err != "" {
			a = append(a, slog.String("error", clean(sn.Err, MaxErrorLen)))
		}
		out = append(out, a)
	}
	return out
}

// playbookRepoRecords lists the playbook repository reading: one record with
// the counts, then one per invalid header or unreadable file. Every text is
// generated by PatchSight (never copied from the repository), except the file
// name, which passed the name validation.
func playbookRepoRecords(st playbookrepo.Status) [][]slog.Attr {
	a := []slog.Attr{slog.String("diag_kind", "playbook_repo"), slog.String("last_ok", tsOrNever(st.LastOK)),
		slog.Int("files", st.Files), slog.Int("with_header", st.WithHeader), slog.Int("invalid_header", st.InvalidHeader),
		slog.Int("ai_described", st.AIDescribed), slog.Int("no_description", st.NoMeta), slog.Int("errors", st.Errors),
		slog.Bool("ai_on", st.AIOn), slog.Bool("truncated", st.Truncated), slog.Bool("templates_known", st.TemplatesKnown)}
	if st.Err != "" {
		a = append(a, slog.String("error", clean(st.Err, MaxErrorLen)))
	}
	out := make([][]slog.Attr, 1, 1+len(st.Problems))
	out[0] = a
	for _, p := range st.Problems {
		out = append(out, []slog.Attr{slog.String("diag_kind", "playbook_repo_problem"), slog.String("problem", clean(p, MaxErrorLen))})
	}
	return out
}

// proposalRecords returns one record, or several parts when the package list
// does not fit one record.
func proposalRecords(p store.Proposal) [][]slog.Attr {
	seen := map[string]bool{}
	var pk []string
	for _, t := range p.Targets {
		e := clean(t.Pkg, 100) + " " + clean(t.Installed, 80) + " -> " + clean(t.FixedVersion, 80)
		if !seen[e] {
			seen[e] = true
			pk = append(pk, e)
		}
	}
	sort.Strings(pk)
	var parts []string
	// Kept on purpose: cur is reset to nil for every part, so a capacity of len(pk) would be
	// wasted after the first part (prealloc).
	var cur []string //nolint:prealloc // reset per part, see comment above
	size := 0
	for _, e := range pk {
		if size+len(e)+2 > partBudget && len(cur) > 0 {
			parts = append(parts, strings.Join(cur, "; "))
			cur, size = nil, 0
		}
		cur, size = append(cur, e), size+len(e)+2
	}
	parts = append(parts, strings.Join(cur, "; "))
	out := make([][]slog.Attr, 0, len(parts))
	for i, pl := range parts {
		out = append(out, []slog.Attr{slog.String("diag_kind", "proposal"), slog.Int64("proposal_id", p.ID),
			slog.String("host", clean(p.Host, maxFieldLen)), slog.String("state", p.State),
			slog.Int("targets", len(p.Targets)), slog.Int("packages", len(pk)),
			slog.String("created_at", p.CreatedAt), slog.String("updated_at", p.UpdatedAt),
			slog.String("reason", clean(p.Reason, MaxErrorLen)),
			slog.Int("part", i+1), slog.Int("parts", len(parts)), slog.String("package_list", pl)})
	}
	return out
}

// fit shrinks the longest string values until the record is small enough. It
// is a backstop: the builders already bound every value. The text handler
// escapes quotes and control characters (at most doubling a value), so the raw
// size is held to half the limit.
func fit(attrs []slog.Attr, limit int) []slog.Attr {
	size := func() int {
		n := 0
		for _, a := range attrs {
			n += len(a.Key) + len(a.Value.String()) + 4
		}
		return n
	}
	for size() > limit/2 {
		li, ll := -1, 0
		for i, a := range attrs {
			if a.Value.Kind() == slog.KindString && len(a.Value.String()) > ll {
				li, ll = i, len(a.Value.String())
			}
		}
		if li < 0 || ll < 40 {
			break
		}
		attrs[li] = slog.String(attrs[li].Key, cut(attrs[li].Value.String(), ll/2))
	}
	return attrs
}

var (
	reURLUser = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	reSecret  = regexp.MustCompile(`(?i)(password|passwd|token|secret|authorization|api[_-]?key|cookie)(["']?\s*[=:]\s*)\S+`)
	reBearer  = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
)

// clean redacts credential-looking text and truncates to n runes. Error texts
// of registries or tools could echo a URL with a password.
func clean(s string, n int) string {
	s = reURLUser.ReplaceAllString(s, "${1}***@")
	s = reSecret.ReplaceAllString(s, "${1}=***")
	s = reBearer.ReplaceAllString(s, "${1} ***")
	return cut(strings.TrimSpace(s), n)
}

// cut truncates to n runes (never inside one), marking the cut with "...".
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:max(n-3, 0)]) + "..."
}

func list(items []string) string {
	if len(items) > maxListItems {
		items = append(append([]string{}, items[:maxListItems]...), "+"+strconv.Itoa(len(items)-maxListItems)+" more")
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = clean(it, 120)
	}
	return strings.Join(out, ",")
}

func rank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}

func addSev(dst *store.Severities, v store.Severities) {
	dst.Critical += v.Critical
	dst.High += v.High
	dst.Medium += v.Medium
	dst.Low += v.Low
	dst.Unknown += v.Unknown
}

func total(v store.Severities) int { return v.Critical + v.High + v.Medium + v.Low + v.Unknown }

func tsOrNever(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}
