package vuln

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/logonce"
	"patchsight/internal/store"
)

const (
	// checkEvery is how often the loop looks for hosts whose package set or
	// the DB changed. Interval is only the upper bound between two scans.
	checkEvery = time.Minute
	// retryAfter delays the next attempt for a host whose scan failed.
	retryAfter = 15 * time.Minute
	// rescanWait is how long a proposal may wait, after its task succeeded,
	// for a package list recorded after the task before it is flagged stale.
	rescanWait = 6 * time.Hour
)

// Engine is what the scanner needs from Trivy (fakeable in tests).
type Engine interface {
	Scan(ctx context.Context, sbom []byte) (Report, error)
	// ReleaseKnown reports whether the Trivy DB has advisory data for the OS
	// release (see Trivy.ReleaseKnown).
	ReleaseKnown(ctx context.Context, family, version string) (bool, error)
	DBStatus() DBStatus
}

// Scanner keeps the stored findings of all hosts current.
type Scanner struct {
	Engine   Engine
	Store    *store.Store
	Interval time.Duration // rescan at least this often
	// StartDelay holds back the first pass so it does not overlap the startup work (0 = no delay).
	StartDelay time.Duration
	Log        *slog.Logger
	now        func() time.Time
	// DebugDir, if set, keeps the last scanner input (CycloneDX) and a status summary of every host there
	// (<host>.<n>.cdx.json, <host>.summary.json; 0600, package names and versions only). Off by default.
	DebugDir string

	textPrunedAt time.Time // last PruneCVEText (daily)
	// warned keeps a skipped host from warning on every pass.
	warned logonce.Tracker
}

// sleepCtx waits d and reports false when ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run waits StartDelay, scans, and then keeps checking until ctx is done.
func (s *Scanner) Run(ctx context.Context) {
	if !sleepCtx(ctx, s.StartDelay) {
		return
	}
	tick := min(s.Interval, checkEvery)
	for {
		s.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(tick):
		}
	}
}

// Once scans every host that is due, one after the other. A failure for one
// host is recorded and logged and does not stop the others.
func (s *Scanner) Once(ctx context.Context) {
	db := s.Engine.DBStatus()
	if !db.Present {
		s.Log.Warn("trivy DB missing or unreadable: no scans (update it outside PatchSight)")
		return
	}
	defer s.Store.Checkpoint(ctx) // fold the pass's WAL back (non-blocking)
	if err := s.Store.PruneScans(ctx); err != nil {
		s.Log.Error("prune findings", "err", err)
	}
	s.pruneCVEText(ctx)
	if err := s.Store.CloseOrphanProposals(ctx); err != nil {
		s.Log.Error("close proposals of removed hosts", "err", err)
	}
	if err := s.Store.FlagStaleProposals(ctx, rescanWait); err != nil {
		s.Log.Error("flag stale proposals", "err", err)
	}
	targets, err := s.Store.ScanTargets(ctx)
	if err != nil {
		s.Log.Error("list scan targets", "err", err)
		return
	}
	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		if t.OS.IsArch() {
			continue // Trivy has no Arch Linux data: package archsec scans these hosts
		}
		if t.OS.ID == "" && t.OS.Pretty != "" {
			// The host reports an OS that PatchSight has no package list or advisory data for.
			s.warned.Warn(s.Log, "os-unsupported\x00"+t.Name, "vulnerability scan skipped: OS not supported", "host", t.Name, "os", t.OS.Pretty)
			if ferr := s.Store.SaveScanFailure(ctx, t.Name, "OS not supported ("+t.OS.Pretty+"): PatchSight cannot match CVEs for this OS; the host is not covered, which is not clean"); ferr != nil {
				s.Log.Error("save scan failure", "host", t.Name, "err", ferr)
			}
			continue
		}
		if t.OS.ID == "" {
			// No OS data from the host (agent off or items not delivered): not a scan
			// error, but the host stays "not covered", so the reason is still saved.
			s.warned.Warn(s.Log, "no-os\x00"+t.Name, "vulnerability scan skipped: host reports no OS data", "host", t.Name)
			if ferr := s.Store.SaveScanFailure(ctx, t.Name, "the host reports no OS data; not scanned"); ferr != nil {
				s.Log.Error("save scan failure", "host", t.Name, "err", ferr)
			}
			continue
		}
		if err := s.scanHost(ctx, t, db.Version()); err != nil {
			s.Log.Error("vulnerability scan failed", "host", t.Name, "err", err)
			if ferr := s.Store.SaveScanFailure(ctx, t.Name, err.Error()); ferr != nil {
				s.Log.Error("save scan failure", "host", t.Name, "err", ferr)
			}
		}
	}
	s.warned.EndCycle(s.Log) // hosts that are not skipped any more are forgotten
}

func (s *Scanner) scanHost(ctx context.Context, t store.ScanTarget, dbVersion string) error {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	// Read the package timestamp first: if the snapshot is replaced in between,
	// the packages are newer than the timestamp, which only delays verification.
	base, err := s.Store.ScanBaseOf(ctx, t.Name) // first: a later change makes the save fail
	if err != nil {
		return err
	}
	pkgsAt, err := s.Store.PackagesAt(ctx, t.Name)
	if err != nil {
		return err
	}
	pkgs, err := s.Store.HostPackages(ctx, t.Name)
	if err != nil {
		return err
	}
	if len(pkgs) == 0 {
		return nil // inventory not collected yet
	}
	lang, langKnown, err := s.Store.HostLangPackages(ctx, t.Name)
	if err != nil {
		return err
	}
	// The dependencies of own projects ([project_repos]) are matched with the language packages of the host. They
	// need a current language inventory: without it the language findings are kept as they are.
	var marks []store.ProjectMark
	if langKnown && t.OS.ID != inventory.OSAlpine {
		var deps []inventory.LangPackage
		if deps, marks, err = s.Store.ProjectDeps(ctx, t.Name); err != nil {
			return err
		}
		lang = addProjectDeps(lang, deps)
	}
	hash := InputHash(t.OS, pkgs, lang)
	st, known, err := s.Store.GetScanState(ctx, t.Name)
	if err != nil {
		return err
	}
	if known {
		scanned, _ := time.Parse(time.RFC3339Nano, st.ScannedAt)
		age := now().Sub(scanned)
		switch {
		case !st.OK && age < retryAfter:
			return nil
		case st.OK && st.ScanBase == base && st.InputHash == hash && st.DBVersion == dbVersion && age < s.Interval:
			// The stored findings are current for these packages; a proposal
			// waiting for a re-scan can be verified against them.
			s.syncProposals(ctx, t.Name, pkgsAt)
			return s.Store.MarkProjectsScanned(ctx, t.Name, marks)
		}
	}
	sboms, err := BuildSBOMs(t.OS, pkgs, lang)
	if err != nil {
		return fmt.Errorf("%w (%q %q)", err, t.OS.ID, t.OS.Version)
	}
	start := now()
	s.keepDebug(t, sboms, nil)
	rep, err := s.scanBatches(ctx, sboms)
	if err != nil {
		return err
	}
	fs := rep.Findings
	s.keepDebug(t, nil, fs)
	limits, err := s.scanLimits(ctx, t.OS, rep)
	if err != nil {
		return err
	}
	setLangPaths(fs, lang)
	setSources(fs, pkgs)
	// Findings that were found are stored whatever the limits are. If the
	// language inventory is unknown right now, the last known language
	// findings are kept.
	if err := s.Store.SaveScanAt(ctx, base, t.Name, hash, dbVersion, fs, langKnown, limits); err != nil {
		if errors.Is(err, store.ErrScanOutdated) {
			s.Log.Info("scan result dropped: the host changed while it ran, the next round scans it", "host", t.Name)
			return nil
		}
		return err
	}
	if err := s.Store.MarkProjectsScanned(ctx, t.Name, marks); err != nil {
		return err
	}
	s.syncProposals(ctx, t.Name, pkgsAt)
	s.Log.Info("vulnerability scan done", "host", t.Name, "packages", len(pkgs), "lang_packages", len(lang), "findings", len(fs),
		"rejected", rep.Rejected, "limits", limits, "took", now().Sub(start).Round(time.Millisecond))
	return nil
}

// scanBatches scans the batches one after the other (bounded trivy memory) and
// merges the reports. One failed batch fails the whole scan: a partial result
// would look like a clean host.
func (s *Scanner) scanBatches(ctx context.Context, sboms [][]byte) (Report, error) {
	var all Report
	for i, sbom := range sboms {
		rep, err := s.Engine.Scan(ctx, sbom)
		if err != nil {
			if len(sboms) > 1 {
				return Report{}, fmt.Errorf("batch %d of %d: %w", i+1, len(sboms), err)
			}
			return Report{}, err
		}
		all.merge(rep)
	}
	all.capFindings()
	return all, nil
}

// merge adds the report of another batch of the same host.
func (r *Report) merge(o Report) {
	r.Findings = append(r.Findings, o.Findings...)
	r.Rejected += o.Rejected
	r.Capped = r.Capped || o.Capped
	r.EOSL = r.EOSL || o.EOSL
	r.Sections += o.Sections
	if r.OSFamily == "" {
		r.OSFamily, r.OSName = o.OSFamily, o.OSName
	}
}

var severityRank = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

// capFindings enforces MaxFindings over the merged batches: the lowest
// severities go first, and the report says it was cut (Capped).
func (r *Report) capFindings() {
	if len(r.Findings) <= MaxFindings {
		return
	}
	r.Capped = true
	slices.SortStableFunc(r.Findings, func(a, b store.Finding) int { return severityRank[b.Severity] - severityRank[a.Severity] })
	r.Findings = slices.Clip(r.Findings[:MaxFindings])
}

// hasOSFinding reports whether a finding is an OS package finding (ecosystem
// deb; for images also the packages of other distributions).
func hasOSFinding(fs []store.Finding) bool {
	return slices.ContainsFunc(fs, func(f store.Finding) bool { return f.Ecosystem == store.EcoDeb || f.Ecosystem == "" })
}

// scanLimits lists why a scan that succeeded could not judge the host
// completely (store.Limit*): an end-of-life release, a release the Trivy DB
// has no data for, findings dropped by validation. Each of them turns the
// host's coverage to unknown; the findings found are kept.
func (s *Scanner) scanLimits(ctx context.Context, os inventory.OS, rep Report) ([]string, error) {
	var limits []string
	if rep.EOSL {
		limits = append(limits, store.LimitOSEOL)
	}
	// An OS finding proves the DB knows the release. Without one, ask the
	// canary: zero findings alone may mean "the DB knows nothing about it".
	if !hasOSFinding(rep.Findings) {
		known, err := s.Engine.ReleaseKnown(ctx, os.ID, os.Version)
		if err != nil {
			return nil, fmt.Errorf("release check: %w", err)
		}
		if !known {
			limits = append(limits, store.LimitOSUnknown)
		}
	}
	if rep.Rejected > 0 {
		limits = append(limits, store.LimitFindingsRejected)
	}
	if rep.Capped {
		limits = append(limits, store.LimitFindingsCapped)
	}
	return limits, nil
}

// syncProposals never fails the scan: the findings are already saved.
//
// It does nothing while the host's newest scan has the limit os-unknown,
// os-eol, findings-rejected or findings-capped: then a finding may be missing
// because Trivy could not judge (every finding disappears for a release the DB
// does not know, the advisories of an end-of-life release stop, a dropped
// entry may be the targeted CVE), and a proposal must not be verified as fixed
// by an absence that proves nothing. The proposals wait (and are flagged stale
// after rescanWait) until a scan without these limits.
func (s *Scanner) syncProposals(ctx context.Context, host, pkgsAt string) {
	gate := []string{store.LimitOSUnknown, store.LimitOSEOL, store.LimitFindingsRejected, store.LimitFindingsCapped}
	if st, ok, err := s.Store.GetScanState(ctx, host); err == nil && ok &&
		slices.ContainsFunc(st.Limits, func(l string) bool { return slices.Contains(gate, l) }) {
		s.Log.Warn("proposals not synced: the scan could not judge the host", "host", host, "limits", st.Limits)
		return
	}
	if err := s.Store.SyncProposals(ctx, host, pkgsAt); err != nil {
		s.Log.Error("sync proposals", "host", host, "err", err)
	}
}

// addProjectDeps adds the dependencies that the host list does not already have. The host's own entry (and its path)
// wins.
func addProjectDeps(lang, deps []inventory.LangPackage) []inventory.LangPackage {
	key := func(l inventory.LangPackage) [3]string { return [3]string{l.Ecosystem, l.Name, l.Version} }
	seen := make(map[[3]string]bool, len(lang)+len(deps))
	for _, l := range lang {
		seen[key(l)] = true
	}
	for _, d := range deps {
		if !seen[key(d)] {
			seen[key(d)] = true
			lang = append(lang, d)
		}
	}
	return lang
}

// setLangPaths adds the example path to the language-package findings, from the
// inventory entry with the same ecosystem, name and version.
func setLangPaths(fs []store.Finding, lang []inventory.LangPackage) {
	type key struct{ eco, name, ver string }
	norm := func(eco, name string) string {
		if eco == inventory.EcoPyPI {
			return pypiName(name)
		}
		return strings.ToLower(name)
	}
	paths := make(map[key]string, len(lang))
	for _, l := range lang {
		paths[key{l.Ecosystem, norm(l.Ecosystem, l.Name), l.Version}] = l.Path
	}
	for i := range fs {
		if fs[i].Ecosystem != store.EcoDeb {
			fs[i].Path = paths[key{fs[i].Ecosystem, norm(fs[i].Ecosystem, fs[i].Pkg), fs[i].Installed}]
		}
	}
}

// setSources adds the source package to the deb findings, from the inventory
// package Trivy matched (the SBOM component carries the same source). Trivy
// reports the binary package name and installed version; the epoch is
// ignored on both sides. A binary installed for several architectures has one
// source. Findings without a matching package keep an empty source (their own
// group, never merged).
func setSources(fs []store.Finding, pkgs []inventory.Package) {
	type key struct{ name, ver string }
	src := make(map[key][2]string, len(pkgs))
	for _, p := range pkgs {
		sn, sv := p.SourceName, p.SourceVersion
		if sn == "" {
			sn, sv = p.Name, p.Version
		}
		_, v := splitEpoch(p.Version)
		src[key{p.Name, v}] = [2]string{sn, sv}
	}
	for i := range fs {
		if fs[i].Ecosystem != store.EcoDeb {
			continue
		}
		_, v := splitEpoch(fs[i].Installed)
		if s, ok := src[key{fs[i].Pkg, v}]; ok {
			fs[i].SourceName, fs[i].SourceVersion = s[0], s[1]
		}
	}
}

// pruneCVEText drops cached CVE descriptions and precondition results that no
// finding names any more, once a day (a full probe, so not every pass).
func (s *Scanner) pruneCVEText(ctx context.Context) {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	if t := now(); t.Sub(s.textPrunedAt) >= 24*time.Hour {
		if err := s.Store.PruneCVEText(ctx); err != nil {
			s.Log.Error("prune cve text", "err", err)
			return
		}
		s.textPrunedAt = t
	}
}
