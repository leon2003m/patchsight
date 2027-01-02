package vuln

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"patchsight/internal/images"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

// maxImagesPerPass bounds the image scans of one pass (one per minute at
// most), so a registry full of new images cannot keep trivy busy forever.
// Images are scanned one after the other, never in parallel.
const maxImagesPerPass = 5

// Image reports also list language packages such as "github.com/x/y" or "@scope/pkg".
var reImagePkg = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9+._:@/-]*$`)

// RegistryCredential is the pull account of one registry.
type RegistryCredential struct {
	Registry string // host or host:port; the account is sent only there
	Username string
	Password secret.Secret // handed over in the environment, never in argv or logs
	CAPEM    []byte        // optional extra CA (PEM) for this registry only
}

// ImageAuth is how trivy talks to the allowlisted registries.
type ImageAuth struct {
	// Credentials holds one account per registry. Every registry without an
	// entry is contacted anonymously.
	Credentials []RegistryCredential
	AllowHTTP   bool // lab only: plain-http registry (also skips TLS verification)

	// Single-account form (kept for callers that build it by hand): the
	// account belongs to CredentialRegistry only. Empty = never sent.
	Username           string
	Password           secret.Secret
	CredentialRegistry string
}

// entry returns the account of registry reg (case-insensitive), if any.
func (a ImageAuth) entry(reg string) (RegistryCredential, bool) {
	for _, c := range a.Credentials {
		if c.Username != "" && c.Password.IsSet() && c.Registry != "" && strings.EqualFold(reg, c.Registry) {
			return c, true
		}
	}
	if a.Username != "" && a.Password.IsSet() && a.CredentialRegistry != "" && strings.EqualFold(reg, a.CredentialRegistry) {
		return RegistryCredential{Registry: a.CredentialRegistry, Username: a.Username, Password: a.Password}, true
	}
	return RegistryCredential{}, false
}

// credentialsFor returns the account for registry reg, or ok=false when it
// must not be offered there (no account for that registry). For an image that
// is scanned through a pull-through proxy, reg is the proxy registry.
func (a ImageAuth) credentialsFor(reg string) (user, pass string, ok bool) {
	c, ok := a.entry(reg)
	if !ok {
		return "", "", false
	}
	return c.Username, c.Password.Reveal(), true
}

// caFor returns the extra CA (PEM) of registry reg, or nil.
func (a ImageAuth) caFor(reg string) []byte {
	if c, ok := a.entry(reg); ok {
		return c.CAPEM
	}
	return nil
}

// ScanImage runs `trivy image` against the registry (remote image source: no
// Docker socket) offline with respect to the vulnerability DB. ref must be the
// "registry/repo@sha256:hex" reference built by images.Policy; anything else
// is refused here again. Findings have no Host set.
func (t *Trivy) ScanImage(ctx context.Context, ref string, auth ImageAuth) (Report, error) {
	if !images.ValidScanRef(ref) {
		return Report{}, errors.New("refusing image reference of unexpected shape")
	}
	release, err := t.acquire(ctx) // wait outside the timeout: waiting must not use up the scan's time
	if err != nil {
		return Report{}, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	dir, err := os.MkdirTemp("", "patchsight-trivy-")
	if err != nil {
		return Report{}, err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("image scan: remove temporary directory", "path", dir, "err", err)
		}
	}()
	// The layer cache lives in memory: nothing is written to the shared cache
	// dir, so image scans neither grow it nor lock it against host scans.
	args := []string{"--image-src", "remote", "--cache-backend", "memory", "--cache-dir", t.CacheDir}
	var env []string
	if auth.AllowHTTP {
		args = append(args, "--insecure")
	}
	if t.VEX.Enabled {
		if t.VEX.Repo {
			if err := t.VEX.WriteRepoConfig(dir); err != nil {
				return Report{}, err
			}
		}
		args = append(args, t.VEX.Args()...)
	}
	reg, _, _ := strings.Cut(ref, "/")
	if u, p, ok := auth.credentialsFor(reg); ok {
		env = append(env, "TRIVY_USERNAME="+u, "TRIVY_PASSWORD="+p)
	}
	if ca := auth.caFor(reg); len(ca) > 0 {
		path, err := writeCABundle(dir, ca)
		if err != nil {
			return Report{}, err
		}
		env = append(env, "SSL_CERT_FILE="+path)
	}
	return t.runReport(ctx, cancel, dir, env, reImagePkg, "image", append(args, ref)...)
}

// ImageEngine is what the image scanner needs from Trivy (fakeable in tests).
type ImageEngine interface {
	ScanImage(ctx context.Context, ref string) (Report, error)
	ReleaseKnown(ctx context.Context, family, version string) (bool, error)
	DBStatus() DBStatus
}

// ImageScanner keeps the findings of the container images current. A digest
// is scanned once per Trivy DB version; a failure is recorded and retried
// later and never affects the host scans (separate loop).
type ImageScanner struct {
	Engine ImageEngine
	Store  *store.Store
	Log    *slog.Logger
	now    func() time.Time
	// StartDelay holds back the first pass so it does not overlap the startup work (0 = no delay).
	StartDelay time.Duration
}

// Run waits StartDelay, scans, and then once per minute until ctx is done.
func (s *ImageScanner) Run(ctx context.Context) {
	if !sleepCtx(ctx, s.StartDelay) {
		return
	}
	for {
		s.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// Once scans the images that are due, at most maxImagesPerPass.
func (s *ImageScanner) Once(ctx context.Context) {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	db := s.Engine.DBStatus()
	if !db.Present {
		s.Log.Warn("trivy DB missing or unreadable: no image scans (update it outside PatchSight)")
		return
	}
	if err := s.Store.PruneImages(ctx); err != nil {
		s.Log.Error("prune image scans", "err", err)
	}
	queue, err := s.Store.ImageQueue(ctx)
	if err != nil {
		s.Log.Error("list image targets", "err", err)
		return
	}
	multi, merr := s.Store.MultiRepoDigests(ctx)
	if merr != nil {
		s.Log.Error("list multi-repository digests", "err", merr)
		multi = nil
	}
	todo, terr := s.Store.ImageTodoDigests(ctx, now().Unix())
	if terr != nil {
		s.Log.Error("list untried image references", "err", terr)
	}
	// A refresh of the VEX repositories may have withdrawn a statement: images that carry one
	// are scanned again after it.
	var vexAt time.Time
	if st, ok, verr := s.Store.VEXFeedState(ctx); verr != nil {
		s.Log.Error("read vex repository state", "err", verr)
	} else if ok {
		vexAt, _ = time.Parse(time.RFC3339Nano, st.LastOK)
	}
	due := func(t store.ImageTarget) bool {
		if !t.Known {
			return true
		}
		if !t.OK && todo[t.Digest] {
			// A reference that no attempt has tried yet (or whose wait is over): try it
			// now, not at the digest-wide retry time of an earlier failure.
			return true
		}
		at, _ := time.Parse(time.RFC3339Nano, t.ScannedAt)
		switch {
		case !t.OK && (strings.HasPrefix(t.Error, NotFoundPrefix) || strings.HasPrefix(t.Error, store.NotInRegistryPrefix)) && now().Sub(at) < notFoundRetryAfter:
			return false
		case !t.OK && now().Sub(at) < retryAfter:
			return false
		case t.OK && t.DBVersion == db.Version():
			// A digest that hosts now reach through several repositories must not
			// keep repository-bound VEX statements: scan it again without them.
			if multi[t.Digest] || vexAt.After(at) {
				if has, _ := s.Store.ImageHasVEX(ctx, t.Digest); has {
					return true
				}
			}
			return false
		}
		return true
	}
	for _, t := range pickFair(queue, due, maxImagesPerPass) {
		if ctx.Err() != nil {
			return
		}
		start := now()
		// The repository of a scan reference is chosen by the host. Try one reference
		// of every host before a second one of any host (bounded per pass). A
		// reference that failed waits for its retry time and is skipped meanwhile.
		refs, more := []string{t.Ref}, false
		if others, oerr := s.Store.ImageScanRefs(ctx, t.Digest, maxRefsPerDigest+1, now().Unix()); oerr == nil {
			refs, more = others, len(others) > maxRefsPerDigest
			if more {
				refs = refs[:maxRefsPerDigest]
			}
		}
		if len(refs) == 0 {
			continue // every reference of the digest waits for its retry time
		}
		var rep Report
		var limits []string
		var source string
		var err error
		var lastMsg string
		for i, ref := range refs {
			if i > 0 && ctx.Err() != nil {
				break
			}
			rep, limits, source, err = s.scanRef(ctx, ref, t, multi)
			if err == nil {
				t.Ref = ref
				break
			}
			if ctx.Err() != nil {
				return // shutdown: not a failure of the reference
			}
			t.Ref = ref
			msg := s.failureMessage(err, ref)
			lastMsg = msg
			wait := retryAfter
			if strings.HasPrefix(msg, NotFoundPrefix) || strings.HasPrefix(msg, store.NotInRegistryPrefix) {
				wait = notFoundRetryAfter
			}
			if ferr := s.Store.SaveImageRefFailure(ctx, t.Digest, ref, msg, now().Add(wait).Unix()); ferr != nil {
				s.Log.Error("save image reference failure", "ref", ref, "err", ferr)
			}
			if i+1 < len(refs) {
				s.Log.Warn("image scan failed, trying another reference of the digest", "ref", ref, "err", err)
			}
		}
		if err == nil {
			if serr := s.Store.SaveImageScanSource(ctx, t.Digest, t.Ref, db.Version(), source, rep.Rejected, rep.Findings, limits); serr != nil {
				s.Log.Error("save image scan", "ref", t.Ref, "err", serr)
				continue
			}
		} else {
			if more && ctx.Err() == nil {
				// A reference of the digest is still untried (beyond the bound of this
				// pass): no digest-wide failure. The digest stays due, the next pass
				// tries the rest.
				continue
			}
			if ferr := s.Store.SaveImageScanFailure(ctx, t.Digest, t.Ref, lastMsg); ferr != nil {
				s.Log.Error("save image scan failure", "ref", t.Ref, "err", ferr)
			}
			continue
		}
		if strings.HasPrefix(source, store.SourceHarbor) {
			s.Log.Info("image scan from harbor report", "ref", t.Ref, "findings", len(rep.Findings), "rejected", rep.Rejected, "limits", limits)
			continue
		}
		s.Log.Info("image scan done", "ref", t.Ref, "findings", len(rep.Findings), "rejected", rep.Rejected, "limits", limits,
			"took", now().Sub(start).Round(time.Millisecond))
	}
}

// failureMessage is the error text stored for a failed scan, and it logs the failure
// at the level of its kind.
func (s *ImageScanner) failureMessage(err error, ref string) string {
	msg := err.Error()
	switch {
	case IsNotFound(err):
		// The digest is not at the registry (or the pull-through proxy's
		// upstream): not scanned, retried rarely. Not a scanner fault.
		msg = NotFoundPrefix + ": " + msg
		s.Log.Warn("image digest not found at the registry: not scanned", "ref", ref, "err", err)
	case strings.HasPrefix(msg, store.NotInRegistryPrefix):
		// Harbor has no artifact (and no usable index) for the digest: a
		// known state shown as "not in the registry", retried rarely.
		s.Log.Warn("image digest not in Harbor: not scanned", "ref", ref, "err", err)
	case errors.Is(err, ErrHarborScanFailed):
		// Already logged at WARN, with the rescan result.
	default:
		s.Log.Error("image scan failed", "ref", ref, "err", err)
	}
	return msg
}

// maxRefsPerDigest bounds the scan references tried for one digest in a pass.
const maxRefsPerDigest = 3

// scanRef scans one reference (with the Harbor fallback) and returns the report,
// the limits and the source. For a digest that hosts reach through more than one
// repository the VEX statements are dropped: an OCI VEX attestation belongs to
// a repository, and the repository was chosen by a host.
func (s *ImageScanner) scanRef(ctx context.Context, ref string, t store.ImageTarget, multi map[string]bool) (Report, []string, string, error) {
	rep, err := s.Engine.ScanImage(ctx, ref)
	source := ""
	if he, ok := s.Engine.(HarborEngine); ok && IsPolicyViolation(err) {
		// Harbor refuses the pull of this (very vulnerable) image: use
		// Harbor's own report of the digest. Never a policy bypass.
		orig := err
		hrep, herr := he.HarborReport(ctx, ref)
		if herr == nil {
			rep, err, source = hrep, nil, store.SourceHarbor
			if hrep.Note != "" {
				source += " (" + hrep.Note + ")"
			}
			if !hrep.StaleAt.IsZero() {
				// Real findings, but old: shown as not fully covered.
				s.Log.Warn("image scan uses a stale Harbor report: findings may be out of date", "ref", ref, "report", hrep.HarborDigest, "generated", hrep.StaleAt.UTC().Format(time.RFC3339))
				if hrep.Rescan != "" {
					s.Log.Info("harbor rescan of the stale report", "ref", ref, "report", hrep.HarborDigest, "result", hrep.Rescan)
				}
			} else if hrep.Note != "" {
				s.Log.Info("image scan uses the Harbor report of a multi-arch index", "ref", ref, "note", hrep.Note)
			}
		} else {
			var se *harborScanError
			if errors.As(herr, &se) {
				// Harbor's own scanner failed on the artifact: external state,
				// not scanned (never clean). The artifact exists, so not "missing".
				s.Log.Warn("harbor's own scan of the artifact failed: not scanned", "ref", ref, "report", se.Digest, "status", se.Status)
				if se.Rescan != "" {
					s.Log.Info("harbor rescan of the failed scan", "ref", ref, "report", se.Digest, "result", se.Rescan)
				}
				err = fmt.Errorf("%w; pull blocked by the Harbor project policy (%w)", se, orig)
			} else {
				s.Log.Warn("harbor report fallback failed", "ref", ref, "err", herr)
			}
			switch {
			case se != nil:
				// handled above
			case errors.Is(herr, errHarborStale):
				// Only an old, empty report: no evidence, never clean.
				err = fmt.Errorf("%s: Harbor blocked the pull by policy and its only report is old and empty (%w); original error: %w", store.NotInRegistryPrefix, herr, orig)
			case errors.Is(herr, ErrHarborArtifactGone):
				// The digest left the registry: no report can ever exist. A
				// distinct, stored reason (store.ImageMissing).
				err = fmt.Errorf("%s: Harbor blocked the pull by policy and has no artifact for this digest (%w); original error: %w", store.NotInRegistryPrefix, herr, orig)
			default:
				err = fmt.Errorf("pull blocked by the Harbor project policy and the Harbor report is not usable (%w); original error: %w", herr, orig)
			}
		}
	}
	var limits []string
	if err == nil && strings.HasPrefix(source, store.SourceHarbor) {
		limits = harborLimits(rep)
	} else if err == nil {
		limits, err = s.imageLimits(ctx, rep)
	}
	if err == nil && multi[t.Digest] {
		rep.Findings = append([]store.Finding(nil), rep.Findings...) // never mutate the engine's slice
		for i := range rep.Findings {
			f := &rep.Findings[i]
			f.VexStatus, f.VexStatement, f.VexSource, f.VexURL = "", "", "", ""
		}
	}
	return rep, limits, source, err
}

// imageLimits lists why a successful image scan could not judge the image
// completely (store.Limit*). The findings are stored anyway; with a limit the
// container counts as not covered.
func (s *ImageScanner) imageLimits(ctx context.Context, rep Report) ([]string, error) {
	var limits []string
	if rep.EOSL {
		limits = append(limits, store.LimitOSEOL)
	}
	// Trivy listed no OS and no result section of any kind: it found nothing
	// it can judge. (No OS but language or binary results stays covered.)
	if rep.OSFamily == "" && rep.Sections == 0 {
		limits = append(limits, store.LimitNoOS)
	}
	// Without an OS finding the DB might simply not know the release.
	if rep.OSFamily != "" && !rep.EOSL && !hasOSFinding(rep.Findings) {
		known, err := s.Engine.ReleaseKnown(ctx, rep.OSFamily, rep.OSName)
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

// pickFair chooses up to n distinct digests that are due, fairly across hosts.
//
// The image list of a host is untrusted: one host can announce thousands of
// digests that never scan successfully. A single global queue would let them
// occupy the head for days. So every host has its own queue (never-scanned
// digests first, then the least recently attempted, then by digest) and the
// slots of a pass are dealt round-robin, one digest per host and round. The
// host served longest ago goes first (the newest attempt over its digests;
// never served = first), so with more hosts than slots every host still comes
// up in turn. A digest used by several hosts is scanned once, for whichever
// host reaches it first. A host with nothing due leaves its slots to the
// others, so an idle fleet is not slowed down.
func pickFair(queue []store.HostImageTarget, due func(store.ImageTarget) bool, n int) []store.ImageTarget {
	type hostQueue struct {
		name   string
		last   time.Time // newest attempt over all digests of the host
		items  []store.ImageTarget
		times  map[string]time.Time
		cursor int
	}
	hosts := map[string]*hostQueue{}
	for _, it := range queue {
		h := hosts[it.Host]
		if h == nil {
			h = &hostQueue{name: it.Host, times: map[string]time.Time{}}
			hosts[it.Host] = h
		}
		at, _ := time.Parse(time.RFC3339Nano, it.ScannedAt)
		if it.Known && at.After(h.last) {
			h.last = at
		}
		if due(it.ImageTarget) {
			h.items = append(h.items, it.ImageTarget)
			h.times[it.Digest] = at
		}
	}
	var order []*hostQueue
	for _, h := range hosts {
		if len(h.items) == 0 {
			continue
		}
		sort.Slice(h.items, func(i, j int) bool {
			a, b := h.items[i], h.items[j]
			if a.Known != b.Known {
				return !a.Known // never attempted first
			}
			if ta, tb := h.times[a.Digest], h.times[b.Digest]; !ta.Equal(tb) {
				return ta.Before(tb)
			}
			return a.Digest < b.Digest
		})
		order = append(order, h)
	}
	sort.Slice(order, func(i, j int) bool {
		if !order[i].last.Equal(order[j].last) {
			return order[i].last.Before(order[j].last)
		}
		return order[i].name < order[j].name
	})
	var out []store.ImageTarget
	picked := map[string]bool{}
	for progress := true; progress && len(out) < n; {
		progress = false
		for _, h := range order {
			for h.cursor < len(h.items) && picked[h.items[h.cursor].Digest] {
				h.cursor++ // already taken for another host
			}
			if h.cursor == len(h.items) || len(out) == n {
				continue
			}
			it := h.items[h.cursor]
			h.cursor++
			picked[it.Digest] = true
			out = append(out, it)
			progress = true
		}
	}
	return out
}

// AuthedEngine binds a Trivy to its registry credentials.
type AuthedEngine struct {
	*Trivy
	Auth ImageAuth
}

// ScanImage implements ImageEngine.
func (e AuthedEngine) ScanImage(ctx context.Context, ref string) (Report, error) {
	return e.Trivy.ScanImage(ctx, ref, e.Auth)
}

// NotFoundPrefix starts the stored error of an image whose digest the registry
// does not have (typical through a pull-through proxy: the local digest is a
// platform manifest or the upstream tag was removed). Such an image counts as
// not scanned and is retried only after notFoundRetryAfter.
const NotFoundPrefix = "digest not found at the registry (not scanned)"

// notFoundRetryAfter is the retry gap for NotFoundPrefix failures.
const notFoundRetryAfter = 24 * time.Hour

// IsNotFound reports whether a scan error says the registry has no such
// manifest. Policy violations are never "not found".
func IsNotFound(err error) bool {
	if err == nil || IsPolicyViolation(err) {
		return false
	}
	e := err.Error()
	return strings.Contains(e, "MANIFEST_UNKNOWN") || strings.Contains(e, "NOT_FOUND") ||
		strings.Contains(strings.ToLower(e), "manifest unknown")
}

// systemCABundles are the places Go looks for the system bundle on Linux.
var systemCABundles = []string{
	"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cacert.pem", "/etc/ssl/cert.pem",
}

// writeCABundle writes the system CA bundle plus extra (PEM) to a file in dir
// and returns its path. Trivy reads it through SSL_CERT_FILE for this one scan,
// so the global trust store never changes and the extra CA trusts nothing else.
func writeCABundle(dir string, extra []byte) (string, error) {
	var base []byte
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		base, _ = os.ReadFile(f) // #nosec G304 G703 -- SSL_CERT_FILE of our own process
	}
	for _, f := range systemCABundles {
		if len(base) > 0 {
			break
		}
		base, _ = os.ReadFile(f) // #nosec G304 -- fixed system paths
	}
	if len(base) == 0 {
		return "", errors.New("ca_file: the system CA bundle was not found, so the extra CA cannot be added")
	}
	out := append(append(append([]byte{}, base...), '\n'), extra...)
	path := filepath.Join(dir, "ca-bundle.pem")
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil { // #nosec G703 G306 -- file in our own temp dir
		return "", err
	}
	return path, nil
}
