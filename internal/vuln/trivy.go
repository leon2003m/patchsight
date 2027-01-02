package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Limits for what we accept from the trivy process. Its output is derived from
// a vulnerability DB we do not control, so it is treated as untrusted.
const (
	// MaxOutputBytes is the hard guard on the stdout of ONE trivy run. The
	// report is stream-decoded, so this does not size a buffer: it only stops a
	// runaway process (and bounds the one JSON value the decoder holds at a
	// time). Trivy repeats description, references and CVSS for every finding
	// (~6 KB each; an old kernel package alone matches ~8000 CVEs, ~50 MB), so
	// the old 32 MiB cap rejected ordinary Debian hosts with an old kernel.
	MaxOutputBytes = 512 << 20
	// MaxFindings bounds the findings kept per scan (host or image). A host with
	// several old kernels legitimately has ~100000. Beyond the cap the rest is
	// dropped and the scan carries the limit store.LimitFindingsCapped: the
	// host is then not covered, never silently clean.
	MaxFindings    = 250000
	maxStderrBytes = 4 << 10
	maxTitleRunes  = 200
	maxURLBytes    = 300
	maxFieldBytes  = 256
	// MaxMetadataBytes bounds metadata.json for every reader (DBStatus and dbrefresh).
	MaxMetadataBytes = 64 << 10
	// StaleAfter is the DB age after which the UI warns.
	StaleAfter = 48 * time.Hour
)

var (
	reVulnID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	rePkgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:-]*$`)
	reVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~_^-]+$`)
	reStatus  = regexp.MustCompile(`^[a-z_]{1,32}$`)
	// Language packages (pypi, npm, composer): scoped npm names carry '@' and '/', pypi
	// versions may carry an epoch '!'.
	// Composer packages are vendor/name.
	reLangPkg = regexp.MustCompile(`^(@?[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	reLangVer = regexp.MustCompile(`^[A-Za-z0-9.+_~!-]+$`)
	// Other language ecosystems in images (maven group:artifact, go modules, cargo, nuget, gem ...).
	reLangPkgAny = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._~:/@+-]*$`)
	reEcoName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,31}$`)
	// Go module paths (many "/" segments) and Maven group:artifact
	reGoPkg    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/-]*$`)
	reMavenPkg = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*:[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// Trivy runs the trivy binary against an SBOM. Fields are set once.
type Trivy struct {
	Binary   string        // path or name of the trivy executable
	CacheDir string        // contains db/trivy.db, maintained outside PatchSight
	Timeout  time.Duration // per trivy run (a big host is scanned in several)
	// VEX makes image scans apply maintainer VEX statements (off by default).
	VEX    VEXOptions
	maxOut int64 // stdout guard; 0 = MaxOutputBytes (tests)
	now    func() time.Time

	// Release canary results (see ReleaseKnown), valid for one DB version.
	canaryMu sync.Mutex
	canaryDB string
	canary   map[string]bool

	// gate lets one trivy process run at a time. The host scanner and the image scanner share one
	// *Trivy, so together they never start two (~0.6 GB each) inside the container limit.
	gateOnce sync.Once
	gate     chan struct{}
}

// acquire waits for the one trivy slot. It returns a release func, or the context error.
func (t *Trivy) acquire(ctx context.Context) (func(), error) {
	t.gateOnce.Do(func() { t.gate = make(chan struct{}, 1) })
	select {
	case t.gate <- struct{}{}:
		return func() { <-t.gate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// DBStatus describes the local vulnerability DB.
type DBStatus struct {
	Present   bool
	UpdatedAt time.Time
	Stale     bool // older than StaleAfter (also true when missing)
}

// Version identifies the DB contents for change detection ("" if missing).
func (d DBStatus) Version() string {
	if !d.Present {
		return ""
	}
	return d.UpdatedAt.UTC().Format(time.RFC3339)
}

// DBStatus reads <cache_dir>/db/metadata.json. Anything unreadable counts as missing.
func (t *Trivy) DBStatus() DBStatus {
	now := time.Now
	if t.now != nil {
		now = t.now
	}
	dir := filepath.Join(t.CacheDir, "db")
	if _, err := os.Stat(filepath.Join(dir, "trivy.db")); err != nil {
		return DBStatus{Stale: true}
	}
	f, err := os.Open(filepath.Join(dir, "metadata.json")) // #nosec G304 -- operator-configured cache dir
	if err != nil {
		return DBStatus{Stale: true}
	}
	defer func() {
		// metadata.json is read-only; the status is already determined.
		_ = f.Close()
	}()
	var m struct {
		UpdatedAt time.Time `json:"UpdatedAt"`
	}
	if err := json.NewDecoder(io.LimitReader(f, MaxMetadataBytes)).Decode(&m); err != nil || m.UpdatedAt.IsZero() {
		return DBStatus{Stale: true}
	}
	return DBStatus{Present: true, UpdatedAt: m.UpdatedAt, Stale: now().Sub(m.UpdatedAt) > StaleAfter}
}

// Report is what PatchSight takes from one Trivy JSON report: the validated
// findings and the facts that say whether Trivy could judge the target at all.
// Nothing in it is free text from Trivy except the bounded description of a CVE
// (untrusted, for the local AI only).
type Report struct {
	Findings []store.Finding // Host is not set
	Rejected int             // entries dropped by validation: CVEs the user never sees
	// Capped: the report had more than MaxFindings findings, the rest was dropped.
	Capped bool
	// Note: a Harbor report of a multi-arch index (it can include findings of other
	// platforms). It is shown with the source of the scan.
	Note string
	// StaleAt is the generated_at of a Harbor report older than harborMaxAge
	// (zero = recent). HarborDigest is the artifact the report is of (it can be
	// the child or the index of the scanned digest). Rescan is the outcome of the
	// request to Harbor to scan it again ("" = none made).
	StaleAt      time.Time
	HarborDigest string
	Rescan       string
	// OSFamily and OSName are Metadata.OS ("" = Trivy detected no OS). They are
	// only used to pick a release canary, never stored or shown.
	OSFamily, OSName string
	// EOSL: Trivy flags the OS release as end of life. Its advisory data stops
	// at the end of support, so few or no findings do not mean clean.
	EOSL bool
	// Sections is the number of result sections (OS packages, language files,
	// binaries). 0 together with no OS means Trivy found nothing it can judge.
	Sections int
	// desc bounds the descriptions the findings carry (see keepDescription).
	desc *descLimit
}

// maxReportDescBytes bounds the descriptions of one report: only the first
// finding of a CVE id carries its description, and no more than this many bytes
// in total, so a report of many findings does not hold them all in memory.
const maxReportDescBytes = 8 << 20

type descLimit struct {
	seen  map[string]struct{}
	bytes int
}

// keepDescription returns the cleaned description for the first finding of id
// and "" for every later one or once the budget is used up.
func (r *Report) keepDescription(id, raw string) string {
	if raw == "" {
		return ""
	}
	if r.desc == nil {
		r.desc = &descLimit{seen: map[string]struct{}{}}
	}
	if _, ok := r.desc.seen[id]; ok || r.desc.bytes >= maxReportDescBytes {
		return ""
	}
	r.desc.seen[id] = struct{}{}
	d := cleanDescription(raw)
	r.desc.bytes += len(d)
	return d
}

// Scan runs `trivy sbom` offline on the SBOM and returns the parsed report.
func (t *Trivy) Scan(ctx context.Context, sbom []byte) (Report, error) {
	release, err := t.acquire(ctx) // wait outside the timeout: waiting must not use up the scan's time
	if err != nil {
		return Report{}, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	// Private directory (0700) holds the SBOM (0600); it is also the working
	// directory so a stray trivy.yaml elsewhere is never picked up.
	dir, err := os.MkdirTemp("", "patchsight-trivy-")
	if err != nil {
		return Report{}, err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("trivy: remove temporary scan directory", "path", dir, "err", err)
		}
	}()
	path := filepath.Join(dir, "sbom.cdx.json")
	if err := os.WriteFile(path, sbom, 0o600); err != nil {
		return Report{}, err
	}
	return t.runReport(ctx, cancel, dir, nil, rePkgName, "sbom", "--cache-dir", t.CacheDir, path)
}

// commonFlags are passed to every trivy call. They keep Trivy from fetching
// the vulnerability DB, the Java DB, dependency metadata or a version check.
// An SBOM scan (`trivy sbom`) needs no network at all with these; an image
// scan still has to reach the registry for the image itself (and only that).
// This is a promise of the flags, not enforcement: see docs/REFERENCE.md, "CVE matching".
var commonFlags = []string{
	"--config", "", "--quiet", "--format", "json", "--scanners", "vuln",
	"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check",
}

// scanEnv is the complete environment of a trivy process: a private HOME and
// TMPDIR plus the extra variables of the caller (registry credentials for
// image scans). Only the trust store is inherited (SSL_CERT_FILE and
// SSL_CERT_DIR, so a registry with an internal CA verifies); nothing else, so
// no proxy variable of the PatchSight process reaches trivy, and extra
// variables that configure a proxy are dropped as well.
func scanEnv(dir string, extra []string) []string {
	env := []string{"HOME=" + dir, "TMPDIR=" + dir}
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v := os.Getenv(name); v != "" && !hasEnv(extra, name) {
			env = append(env, name+"="+v)
		}
	}
	for _, kv := range extra {
		name, _, _ := strings.Cut(kv, "=")
		if isProxyVar(name) {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// hasEnv reports whether kv holds a variable called name.
func hasEnv(kv []string, name string) bool {
	for _, e := range kv {
		if n, _, _ := strings.Cut(e, "="); n == name {
			return true
		}
	}
	return false
}

func isProxyVar(name string) bool {
	switch strings.ToUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "REQUEST_METHOD":
		return true
	}
	return false
}

// runReport runs trivy and stream-decodes its JSON report from stdout while
// the process writes it: only the validated findings are kept in memory, not
// the report. Errors say why the scan failed: output guard, timeout, killed
// by a signal (usually the kernel's OOM killer), a bad report, or trivy's own
// error text.
func (t *Trivy) runReport(ctx context.Context, cancel context.CancelFunc, dir string, env []string, rePkg *regexp.Regexp, sub string, args ...string) (Report, error) {
	var rep Report
	over, err := t.run(ctx, cancel, dir, env, func(r io.Reader) error {
		var err error
		rep, err = parseReportStreamVEX(r, rePkg, sub == "image" && t.VEX.Enabled)
		return err
	}, sub, args...)
	if over {
		return Report{}, fmt.Errorf("trivy output exceeds the guard of %d bytes (runaway output)", t.outGuard())
	}
	if err != nil {
		return Report{}, err
	}
	return rep, nil
}

// run executes `trivy <sub> <flags common to all scans> <args...>` in dir with
// a minimal environment plus env and hands stdout to consume. argv only, no
// shell. Offline: the DB is never downloaded or checked (--skip-db-update), no
// dependency lookups (--offline-scan), no version check. Stdout is limited to
// MaxOutputBytes (over=true when exceeded; the process is stopped) and stderr
// is only reported in the error (never environment, so no credentials).
func (t *Trivy) run(ctx context.Context, cancel context.CancelFunc, dir string, env []string, consume func(io.Reader) error, sub string, args ...string) (over bool, err error) {
	argv := append([]string{sub}, commonFlags...)
	argv = append(argv, "--timeout", t.Timeout.String())
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, t.Binary, argv...) // #nosec G204 -- binary from operator config, fixed args
	cmd.Dir = dir
	cmd.Env = scanEnv(dir, env)
	errOut := &capWriter{max: maxStderrBytes}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, errOut
	cmd.WaitDelay = 5 * time.Second
	lim := &limitReader{r: pr, left: t.outGuard()}
	done := make(chan error, 1)
	var exited atomic.Bool // trivy is gone: later reader errors are its truncated output, not our doing
	ours := false          // we stopped trivy (report error or output guard), written before done is sent
	go func() {
		err := consume(lim)
		if err == nil && !lim.over {
			// consume may stop before the end: whatever follows is still output.
			_, err = io.Copy(io.Discard, lim)
		}
		if (err != nil || lim.over) && !exited.Load() {
			ours = true
			cancel() // stop trivy, it has nothing more to say
		}
		_ = pr.CloseWithError(errors.New("report reader stopped"))
		done <- err
	}()
	runErr := cmd.Run()
	exited.Store(true)
	_ = pw.Close()
	parseErr := <-done
	var ee *exec.ExitError
	exitedOK := errors.As(runErr, &ee)
	signaled := false
	var ws syscall.WaitStatus
	if exitedOK {
		var ok bool
		ws, ok = ee.Sys().(syscall.WaitStatus)
		signaled = ok && ws.Signaled()
	}
	switch {
	case lim.over:
		return true, nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded),
		runErr != nil && strings.Contains(errOut.buf.String(), "context deadline exceeded"):
		return false, fmt.Errorf("trivy timed out after %s (raise trivy.timeout)", t.Timeout)
	case ours && (runErr == nil || !exitedOK || signaled):
		// Trivy was only stopped (or its pipe closed) because its report is bad.
		return false, parseErr
	case exitedOK && signaled:
		return false, fmt.Errorf("trivy was killed by signal %q (out of memory? check the memory limit)%s", ws.Signal(), stderrSuffix(errOut))
	case runErr != nil:
		return false, fmt.Errorf("trivy: %w%s", runErr, stderrSuffix(errOut))
	}
	return false, parseErr
}

func (t *Trivy) outGuard() int64 {
	if t.maxOut > 0 {
		return t.maxOut
	}
	return MaxOutputBytes
}

func stderrSuffix(w *capWriter) string {
	if s := strings.TrimSpace(w.buf.String()); s != "" {
		return ": " + s
	}
	return ""
}

// limitReader reads at most left bytes; reading past that sets over and fails.
type limitReader struct {
	r    io.Reader
	left int64
	over bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.over {
		return 0, errors.New("output limit exceeded")
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if l.left < 0 {
		l.over = true
		return 0, errors.New("output limit exceeded")
	}
	return n, err
}

// capWriter keeps at most max bytes and drops the excess (pretending to have
// written it, so the process is not blocked).
type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.buf.Write(p[:min(n, max(0, w.max-w.buf.Len()))])
	return n, nil
}

var severities = map[string]bool{"UNKNOWN": true, "LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}

// trivyVuln is the part of a Trivy vulnerability entry PatchSight reads;
// everything else (references, dates, CVSS scores) is skipped by
// the decoder and never held. The description is kept (cut to
// store.MaxDescriptionBytes, untrusted) for the local AI's precondition extraction.
type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Status           string `json:"Status"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
	PrimaryURL       string `json:"PrimaryURL"`
	PkgIdentifier    struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
	CweIDs []string `json:"CweIDs"`
	// CVSS is keyed by data source (nvd, redhat, ghsa, ...).
	CVSS map[string]struct {
		V2Vector  string `json:"V2Vector"`
		V3Vector  string `json:"V3Vector"`
		V40Vector string `json:"V40Vector"`
	} `json:"CVSS"`
}

// parseReportStreamVEX is parseReportStream that, with vex set, also reads the
// findings Trivy suppressed because of a VEX statement.
func parseReportStreamVEX(r io.Reader, rePkg *regexp.Regexp, vex bool) (Report, error) {
	dec := json.NewDecoder(r)
	bad := func(err error) (Report, error) { return Report{}, fmt.Errorf("vuln: report json: %w", err) }
	if err := expectDelim(dec, '{'); err != nil {
		return bad(err)
	}
	var rep Report
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		switch key {
		case "Metadata":
			var m struct {
				OS struct {
					Family string `json:"Family"`
					Name   string `json:"Name"`
					EOSL   bool   `json:"EOSL"`
				} `json:"OS"`
			}
			if err := dec.Decode(&m); err != nil {
				return bad(err)
			}
			rep.OSFamily, rep.OSName, rep.EOSL = m.OS.Family, m.OS.Name, m.OS.EOSL
		case "Results":
			if err := parseResults(dec, rePkg, &rep, vex); err != nil {
				return bad(err)
			}
		default:
			if err := skipValue(dec); err != nil {
				return bad(err)
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return bad(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad(errors.New("data after the report"))
	}
	return rep, nil
}

// parseResults reads the Results array (or null) into rep.
func parseResults(dec *json.Decoder, rePkg *regexp.Regexp, rep *Report, vex bool) error {
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errors.New("field Results is not an array")
	}
	for dec.More() {
		rep.Sections++
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		var res resultInfo
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if vex && (key == "ExperimentalModifiedFindings" || key == "ModifiedFindings") {
				if err := parseModified(dec, rePkg, rep, res); err != nil {
					return err
				}
				continue
			}
			if k, _ := key.(string); k == "Target" || k == "Class" || k == "Type" {
				var v string
				if err := dec.Decode(&v); err != nil {
					return err
				}
				switch k {
				case "Target":
					res.target = cleanTarget(v)
				case "Class":
					res.class = v
				default:
					res.typ = v
				}
				continue
			}
			if key != "Vulnerabilities" {
				if err := skipValue(dec); err != nil {
					return err
				}
				continue
			}
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if tok == nil {
				continue
			}
			if d, ok := tok.(json.Delim); !ok || d != '[' {
				return errors.New("field Vulnerabilities is not an array")
			}
			for dec.More() {
				var v trivyVuln
				if err := dec.Decode(&v); err != nil {
					return err
				}
				addVuln(rep, &v, rePkg, res)
			}
			if err := expectDelim(dec, ']'); err != nil {
				return err
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}
	}
	return expectDelim(dec, ']')
}

// addVuln validates one entry and appends the finding to rep.
func addVuln(rep *Report, v *trivyVuln, rePkg *regexp.Regexp, res resultInfo) {
	if len(rep.Findings) >= MaxFindings {
		rep.Capped = true
		return
	}
	eco := ecosystemOf(v.PkgIdentifier.PURL, res)
	nameRe, verRe := rePkg, reVersion
	if eco != store.EcoOS {
		nameRe, verRe = reLangPkg, reLangVer
		switch eco {
		case store.EcoGolang:
			nameRe = reGoPkg
		case store.EcoMaven:
			nameRe = reMavenPkg
		case store.EcoPyPI, store.EcoNPM, store.EcoComposer, store.EcoCargo, store.EcoGem:
			// keep reLangPkg
		default:
			nameRe = reLangPkgAny
		}
	}
	if !reVulnID.MatchString(v.VulnerabilityID) || !field(nameRe, v.PkgName) || !field(verRe, v.InstalledVersion) ||
		(v.FixedVersion != "" && !fixedVersions(v.FixedVersion, verRe)) || !reStatus.MatchString(v.Status) {
		rep.Rejected++
		return
	}
	sev := strings.ToUpper(v.Severity)
	if !severities[sev] {
		sev = "UNKNOWN"
	}
	title := cleanTitle(v.Title)
	vectors := map[string][]string{}
	for src, c := range v.CVSS {
		vectors[src] = []string{c.V40Vector, c.V3Vector, c.V2Vector}
	}
	axes, remote := attackSurface(vectors)
	rep.Findings = append(rep.Findings, store.Finding{
		Ecosystem: eco, Path: pathOf(eco, res.target), VulnID: v.VulnerabilityID, Pkg: v.PkgName, Installed: v.InstalledVersion, FixedVersion: v.FixedVersion,
		Severity: sev, Status: v.Status, Title: title, Description: rep.keepDescription(v.VulnerabilityID, v.Description), URL: cleanURL(v.PrimaryURL),
		AttackVector: axes.av, PrivRequired: axes.pr, UserInteraction: axes.ui,
		Impact: classifyImpact(cleanCWEs(v.CweIDs), title), RemoteUnauth: remote,
	})
}

// expectDelim consumes the next token, which must be the delimiter d.
func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if got, ok := tok.(json.Delim); !ok || got != d {
		return fmt.Errorf("expected %q, got %v", rune(d), tok)
	}
	return nil
}

// skipValue consumes one JSON value without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '[' || d == '{' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

func field(re *regexp.Regexp, s string) bool { return len(s) <= maxFieldBytes && re.MatchString(s) }

// fixedVersions accepts trivy's FixedVersion, which may list several versions
// separated by ", " (one per fixed branch).
func fixedVersions(s string, re *regexp.Regexp) bool {
	if len(s) > maxFieldBytes {
		return false
	}
	for _, v := range strings.Split(s, ", ") {
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

// resultInfo is what a Trivy result section says about its findings.
type resultInfo struct{ target, class, typ string }

// ecosystemOf maps a finding to its ecosystem. The purl Trivy echoes back names
// pypi, npm, composer, cargo, gem, golang and maven. A finding of a language result (class lang-pkgs: jar,
// gobinary, rust-binary, nuget, gemspec ...) gets the purl type (or the result type)
// as its ecosystem, so it is never taken for an OS package. Everything else is an
// OS package.
func ecosystemOf(purl string, res resultInfo) string {
	switch {
	case strings.HasPrefix(purl, "pkg:pypi/"):
		return store.EcoPyPI
	case strings.HasPrefix(purl, "pkg:npm/"):
		return store.EcoNPM
	case strings.HasPrefix(purl, "pkg:composer/"):
		return store.EcoComposer
	case strings.HasPrefix(purl, "pkg:cargo/"):
		return store.EcoCargo
	case strings.HasPrefix(purl, "pkg:gem/"):
		return store.EcoGem
	case strings.HasPrefix(purl, "pkg:golang/"):
		return store.EcoGolang
	case strings.HasPrefix(purl, "pkg:maven/"):
		return store.EcoMaven
	}
	if res.class != "lang-pkgs" {
		return store.EcoOS
	}
	eco := ""
	if t, ok := strings.CutPrefix(purl, "pkg:"); ok {
		eco, _, _ = strings.Cut(t, "/")
	}
	if eco == "" {
		eco = strings.ToLower(res.typ)
	}
	if eco == inventory.FormatDeb {
		return store.EcoOS // a deb purl keeps the strict OS name checks, whatever the section says
	}
	// EcoOS is reserved for OS packages: a language result that says "os" must not count as an OS
	// finding (it would skip the release canary and lose its path).
	if eco == store.EcoOS || !reEcoName.MatchString(eco) {
		eco = "lang"
	}
	return eco
}

// cleanTarget bounds a result target (the file or location Trivy found packages in).
func cleanTarget(s string) string {
	s = strings.ToValidUTF8(s, " ")
	if len(s) > maxPathBytes {
		s = strings.ToValidUTF8(s[:maxPathBytes], "")
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

const maxPathBytes = 300

// pathOf is the location shown for a language finding ("" for OS packages).
func pathOf(eco, target string) string {
	if eco == store.EcoOS {
		return ""
	}
	return target
}

// cleanTitle drops control characters and invalid UTF-8 and truncates.
func cleanTitle(s string) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			r = ' '
		}
		if n++; n > maxTitleRunes {
			break
		}
		sb.WriteRune(r)
	}
	return strings.TrimSpace(sb.String())
}

// cleanDescription bounds the advisory text (store.MaxDescriptionBytes bytes, on a rune
// boundary) and replaces control characters and invalid UTF-8 by spaces.
func cleanDescription(s string) string { return store.CleanDescription(s) }

// cleanURL keeps only plain http(s) URLs of sane length and charset.
func cleanURL(s string) string {
	if len(s) > maxURLBytes || (!strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://")) {
		return ""
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f || c == '"' || c == '<' || c == '>' || c == '\\' {
			return ""
		}
	}
	return s
}
