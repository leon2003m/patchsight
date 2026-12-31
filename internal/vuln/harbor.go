package vuln

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/images"
	"patchsight/internal/store"
)

// Harbor fallback. A Harbor project can carry the policy "prevent images with
// vulnerability severity X or higher from running": the pull of exactly the
// most vulnerable images then fails with PROJECTPOLICYVIOLATION and Trivy never
// sees them. Harbor has already scanned such an image itself (with Trivy), so
// PatchSight reads Harbor's own report for that digest instead. It never asks
// Harbor to relax the policy and needs no pull exemption: the report is read
// through the API with the [images] account (read access to the project's
// artifacts and their vulnerability additions).
//
// Maintainer VEX does not apply to such a report (Trivy applies VEX, and the
// report is not ours); KEV/EPSS ranking applies as for every image finding.
const (
	// HarborPolicyViolation is the marker in the pull error of a blocked image.
	HarborPolicyViolation = "PROJECTPOLICYVIOLATION"

	harborReportMime = "application/vnd.security.vulnerability.report"
	// maxHarborBytes caps what is read from Harbor for one report. The report
	// is stream-decoded, so it does not size a buffer. A very vulnerable image
	// (8000+ CVEs, each with description, links and CVSS) is ~25 MiB.
	maxHarborBytes = 64 << 20
	// maxHarborSmall caps the small artifact request.
	maxHarborSmall = 1 << 20
	harborTimeout  = 2 * time.Minute
	// harborMaxAge: a report older than this is stale (Harbor scans regularly);
	// stale is not clean.
	harborMaxAge = 7 * 24 * time.Hour
	// harborMaxFuture tolerates clock skew between Harbor and PatchSight.
	harborMaxFuture = time.Hour
)

var errHarborNotFound = errors.New("harbor has no report for this digest (not scanned yet?)")

// errHarborStale: the report is older than harborMaxAge AND lists no finding.
// Such a report is no evidence at all: the image is "not in the registry"
// (missing, never clean). A stale report that lists findings is used, but
// marked (Report.StaleAt, store.LimitHarborStale).
var errHarborStale = errors.New("harbor report: stale and empty")

// ErrHarborScanFailed: Harbor's own scanner ended with a failure status
// (e.g. "Error") on the artifact. An external, known state, not a PatchSight
// fault: the image stays not scanned, and a rescan is requested.
var ErrHarborScanFailed = errors.New("harbor scan failed")

// harborScanError carries the failed artifact and the rescan result.
type harborScanError struct {
	Digest, Status, Rescan string
}

func (e *harborScanError) Error() string {
	return fmt.Sprintf("Harbor's own scan of %s failed (status %s): not scanned", e.Digest, e.Status)
}

func (e *harborScanError) Is(target error) bool { return target == ErrHarborScanFailed }

// errNotIndex: the digest is a plain image manifest, not an index.
var errNotIndex = errors.New("the digest is not a multi-arch index")

// ErrHarborArtifactGone: Harbor answers 404 for the artifact itself, so the
// digest is not in the registry (any more). Harbor can never scan it. It wraps
// errHarborNotFound, so the multi-arch index fallback still runs first. A 404
// for the report of an artifact that exists is NOT this error.
var ErrHarborArtifactGone = fmt.Errorf("harbor has no artifact for this digest: %w", errHarborNotFound)

// errIndexAbsent: the artifact list of the repository does not have the digest.
var errIndexAbsent = errors.New("the index is not in the artifact list")

// HarborEngine is the optional second source of an ImageEngine.
type HarborEngine interface {
	HarborReport(ctx context.Context, ref string) (Report, error)
}

// IsPolicyViolation reports whether a pull error is Harbor's project policy.
func IsPolicyViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), HarborPolicyViolation)
}

// Harbor reads vulnerability reports from a Harbor registry (API v2.0).
type Harbor struct {
	Auth ImageAuth
	// Platform picks the child of a multi-arch index ("os/arch"); "" = linux/amd64.
	Platform string
	// Client overrides the HTTP client (tests). nil = the hardened default.
	Client *http.Client
	Now    func() time.Time
}

// client returns the HTTP client for registry host. A registry with a ca_file
// trusts that CA in addition to the system roots, for this host only.
func (h *Harbor) client(host string) *http.Client {
	if h.Client != nil {
		return h.Client
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 30 * time.Second}
	if pem := h.Auth.caFor(host); len(pem) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout: harborTimeout,
		// Plain client: the system trust store (Go honours SSL_CERT_FILE and
		// SSL_CERT_DIR), no proxy from the environment.
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
				return errors.New("redirect to another host or scheme refused")
			}
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// harborRef is a validated scan reference "registry/project/repo...@digest".
type harborRef struct {
	scheme, reg, project, repo, digest string
}

func (h *Harbor) parseRef(ref string) (harborRef, error) {
	if !images.ValidScanRef(ref) {
		return harborRef{}, errors.New("refusing image reference of unexpected shape")
	}
	name, digest, _ := strings.Cut(ref, "@")
	reg, path, _ := strings.Cut(name, "/")
	project, repo, ok := strings.Cut(path, "/")
	if !ok || project == "" || repo == "" {
		return harborRef{}, errors.New("image repository has no Harbor project component")
	}
	scheme := "https"
	if h.Auth.AllowHTTP {
		scheme = "http"
	}
	return harborRef{scheme, reg, project, repo, digest}, nil
}

// apiURL builds the API URL below the repository. The repository name below
// the project may contain slashes; the API wants them URL-encoded twice (%252F).
// tail is "/artifacts" plus an optional "/<digest>...".
func (r harborRef) apiURL(tail string) *url.URL {
	base := "/api/v2.0/projects/" + r.project + "/repositories/"
	return &url.URL{Scheme: r.scheme, Host: r.reg,
		Path:    base + strings.ReplaceAll(r.repo, "/", "%2F") + tail,
		RawPath: base + strings.ReplaceAll(r.repo, "/", "%252F") + tail}
}

// manifestURL is the registry (OCI distribution) URL of a manifest.
func (r harborRef) manifestURL(digest string) *url.URL {
	return &url.URL{Scheme: r.scheme, Host: r.reg, Path: "/v2/" + r.project + "/" + r.repo + "/manifests/" + digest}
}

// get fetches u (never following a redirect off the host) and hands the body,
// capped at limit bytes, to consume.
func (h *Harbor) get(ctx context.Context, u *url.URL, limit int64, consume func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "patchsight")
	if user, pass, ok := h.Auth.credentialsFor(u.Host); ok {
		req.SetBasicAuth(user, pass)
	}
	resp, err := h.client(req.URL.Host).Do(req)
	if err != nil {
		return fmt.Errorf("harbor request failed: %s", cleanErr(err))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return errHarborNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("harbor refused access (HTTP %d): the [images] account needs read access to the project's artifacts", resp.StatusCode)
	default:
		return fmt.Errorf("harbor answered HTTP %d", resp.StatusCode)
	}
	lr := &limitReader{r: resp.Body, left: limit}
	if err := consume(lr); err != nil {
		if lr.over {
			return fmt.Errorf("harbor response exceeds %d bytes", limit)
		}
		return err
	}
	return nil
}

// cleanErr keeps a failed request's error text free of the URL and control characters.
func cleanErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return cleanTitle(err.Error())
}

// harborOverview is the part of the artifact (with_scan_overview) that says
// whether Harbor's scan has finished.
type harborOverview struct {
	Digest       string `json:"digest"`
	ScanOverview map[string]struct {
		ScanStatus string `json:"scan_status"`
	} `json:"scan_overview"`
}

// HarborReport returns Harbor's report for the digest of ref. It fails (so the
// image stays not covered) unless Harbor's scan of exactly this digest is
// finished, recent and not empty. The scanned digest is often a multi-arch
// index; Harbor (a proxy cache especially) stores only the platform manifest as
// an artifact, so a 404 for the index digest makes PatchSight resolve the index
// to its child for the host platform (resolveChild) and read that child's report.
func (h *Harbor) HarborReport(ctx context.Context, ref string) (Report, error) {
	ctx, cancel := context.WithTimeout(ctx, harborTimeout)
	defer cancel()
	hr, err := h.parseRef(ref)
	if err != nil {
		return Report{}, err
	}
	rep, err := h.report(ctx, hr)
	var se *harborScanError
	if errors.As(err, &se) {
		se.Rescan = h.rescan(ctx, hr, se.Digest)
		return rep, err
	}
	if err != nil || rep.StaleAt.IsZero() {
		return rep, err
	}
	// A stale report is still used (a false alarm beats a missed
	// vulnerability), but marked, and Harbor is asked to scan again.
	age := fmt.Sprintf("stale Harbor report of %s from %s", rep.HarborDigest, rep.StaleAt.UTC().Format("2006-01-02"))
	if rep.Note != "" {
		age = rep.Note + "; " + age
	}
	rep.Note = age
	rep.Rescan = h.rescan(ctx, hr, rep.HarborDigest)
	return rep, nil
}

// rescan asks Harbor to scan the artifact again. It never fails the scan: the
// result is a short text for the log.
func (h *Harbor) rescan(ctx context.Context, hr harborRef, digest string) string {
	u := hr.apiURL("/artifacts/" + digest + "/scan")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return "rescan not requested: " + cleanErr(err)
	}
	req.Header.Set("User-Agent", "patchsight")
	if user, pass, ok := h.Auth.credentialsFor(u.Host); ok {
		req.SetBasicAuth(user, pass)
	}
	resp, err := h.client(req.URL.Host).Do(req)
	if err != nil {
		return "rescan not requested: " + cleanErr(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return "rescan requested"
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "rescan not allowed for this account"
	}
	return fmt.Sprintf("rescan not requested (HTTP %d)", resp.StatusCode)
}

// report finds the report: of the digest itself, of its platform child (when
// the digest is an index) or of the index that lists it (when it is a child).
func (h *Harbor) report(ctx context.Context, hr harborRef) (Report, error) {
	rep, err := h.reportFor(ctx, hr, hr.digest)
	if !errors.Is(err, errHarborNotFound) {
		return rep, err
	}
	// The scanned digest may be a multi-arch index: read its platform child.
	child, cerr := h.resolveChild(ctx, hr)
	if cerr == nil {
		return h.reportFor(ctx, hr, child)
	}
	if !errors.Is(cerr, errIndexAbsent) && !errors.Is(cerr, errHarborNotFound) && !errors.Is(cerr, errNotIndex) {
		// Not proven gone (e.g. a network error): keep the generic error.
		return Report{}, fmt.Errorf("%w; resolving the multi-arch index failed: %w", errHarborNotFound, cerr)
	}
	note := "; resolving the multi-arch index failed: " + cerr.Error()
	// The scanned digest may be the platform child of an index that Harbor
	// stores and scans instead: use the report of that index, but only when
	// the index has no other platform (its report would mix in other platforms).
	index, platforms, perr := h.parentIndex(ctx, hr)
	switch {
	case perr == nil && platforms == 1:
		return h.reportFor(ctx, hr, index)
	case perr == nil:
		// Harbor reports the platforms of an index together. A false alarm
		// beats a missed vulnerability, so the report is used, but marked.
		irep, ierr := h.reportFor(ctx, hr, index)
		if ierr != nil {
			if errors.Is(ierr, errHarborNotFound) {
				return Report{}, fmt.Errorf("%w%s; the multi-arch index %s has no usable report: %w", err, note, index, ierr)
			}
			return Report{}, ierr
		}
		irep.Note = fmt.Sprintf("report of the multi-arch index %s: can include findings of other platforms", index)
		return irep, nil
	case errors.Is(perr, errIndexAbsent) || errors.Is(perr, errHarborNotFound):
		return Report{}, fmt.Errorf("%w%s; no index with this child in Harbor", err, note)
	}
	// Not proven: keep the generic (failure) error, not the missing state.
	return Report{}, fmt.Errorf("%w; looking for the index failed: %w", errHarborNotFound, perr)
}

// reportFor reads the artifact `digest` (scan status) and its vulnerability report.
func (h *Harbor) reportFor(ctx context.Context, hr harborRef, digest string) (Report, error) {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	au := hr.apiURL("/artifacts/" + digest)
	au.RawQuery = "with_scan_overview=true"
	var ov harborOverview
	if err := h.get(ctx, au, maxHarborSmall, func(r io.Reader) error { return json.NewDecoder(r).Decode(&ov) }); err != nil {
		if errors.Is(err, errHarborNotFound) {
			err = ErrHarborArtifactGone
		}
		return Report{}, err
	}
	if ov.Digest != "" && ov.Digest != digest {
		return Report{}, errors.New("harbor returned another artifact than the scanned digest")
	}
	status := ""
	for mime, o := range ov.ScanOverview {
		if strings.HasPrefix(mime, harborReportMime) {
			status = o.ScanStatus
		}
	}
	switch status {
	case "Error", "Failed", "Stopped":
		return Report{}, &harborScanError{Digest: digest, Status: cleanTitle(status)}
	}
	if status != "Success" {
		return Report{}, fmt.Errorf("harbor scan of this digest is not finished (status %q)", cleanTitle(status))
	}
	var rep Report
	err := h.get(ctx, hr.apiURL("/artifacts/"+digest+"/additions/vulnerabilities"), maxHarborBytes, func(r io.Reader) error {
		var perr error
		rep, perr = parseHarborReport(r, digest, now())
		return perr
	})
	if err != nil {
		return Report{}, err
	}
	rep.HarborDigest = digest
	return rep, nil
}

func (h *Harbor) platform() (osName, arch string) {
	p := h.Platform
	if p == "" {
		p = "linux/amd64"
	}
	osName, arch, _ = strings.Cut(p, "/")
	return
}

// indexChildren is what is read of an OCI index / Docker manifest list.
type indexChildren struct {
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
}

// resolveChild maps the scanned index digest to its child manifest for the
// platform. First from the manifest in the registry; if that cannot be read
// (e.g. the pull is blocked by the project policy too), from the artifact list
// of Harbor, where an index artifact lists its children. A child is only
// accepted if the index itself lists it.
func (h *Harbor) resolveChild(ctx context.Context, hr harborRef) (string, error) {
	osName, arch := h.platform()
	var ic indexChildren
	merr := h.manifest(ctx, hr.manifestURL(hr.digest), func(r io.Reader) error { return json.NewDecoder(r).Decode(&ic) })
	if merr == nil {
		if len(ic.Manifests) == 0 {
			return "", errNotIndex
		}
		for _, m := range ic.Manifests {
			if m.Platform.OS == osName && m.Platform.Architecture == arch && images.ValidDigest(m.Digest) {
				return m.Digest, nil
			}
		}
		return "", fmt.Errorf("the index has no %s/%s manifest", osName, arch)
	}
	child, lerr := h.childFromList(ctx, hr, osName, arch)
	if lerr != nil {
		return "", fmt.Errorf("manifest: %w; artifact list: %w", merr, lerr)
	}
	return child, nil
}

// harborArtifact is the part of a Harbor artifact list entry that is read: an
// index artifact lists its platform children as references.
type harborArtifact struct {
	Digest     string `json:"digest"`
	References []struct {
		ChildDigest string `json:"child_digest"`
		Platform    struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"references"`
}

// listArtifacts walks the artifact list of the repository (bounded) and calls
// visit for every entry until visit returns true. It returns whether that
// happened.
func (h *Harbor) listArtifacts(ctx context.Context, hr harborRef, visit func(harborArtifact) bool) (bool, error) {
	const pageSize, maxPages = 100, 10
	for page := 1; page <= maxPages; page++ {
		u := hr.apiURL("/artifacts")
		u.RawQuery = fmt.Sprintf("page=%d&page_size=%d", page, pageSize)
		var list []harborArtifact
		if err := h.get(ctx, u, maxHarborSmall*8, func(r io.Reader) error { return json.NewDecoder(r).Decode(&list) }); err != nil {
			return false, err
		}
		for _, a := range list {
			if visit(a) {
				return true, nil
			}
		}
		if len(list) < pageSize {
			break
		}
	}
	return false, nil
}

// parentIndex finds the index artifact that lists hr.digest as a platform
// child. It returns the index digest and the number of platform children the
// index has (build attestations, platform unknown/unknown, do not count).
func (h *Harbor) parentIndex(ctx context.Context, hr harborRef) (string, int, error) {
	var index string
	var platforms int
	found, err := h.listArtifacts(ctx, hr, func(a harborArtifact) bool {
		listed, n := false, 0
		for _, c := range a.References {
			if c.Platform.OS == "unknown" && c.Platform.Architecture == "unknown" {
				continue
			}
			n++
			if c.ChildDigest == hr.digest {
				listed = true
			}
		}
		if listed {
			index, platforms = a.Digest, n
		}
		return listed
	})
	if err != nil {
		return "", 0, err
	}
	if !found || !images.ValidDigest(index) {
		return "", 0, errIndexAbsent
	}
	return index, platforms, nil
}

// childFromList looks the index up in the artifact list of the repository.
func (h *Harbor) childFromList(ctx context.Context, hr harborRef, osName, arch string) (string, error) {
	var child string
	var perr error
	found, err := h.listArtifacts(ctx, hr, func(a harborArtifact) bool {
		if a.Digest != hr.digest {
			return false
		}
		for _, c := range a.References {
			if c.Platform.OS == osName && c.Platform.Architecture == arch && images.ValidDigest(c.ChildDigest) {
				child = c.ChildDigest
				return true
			}
		}
		perr = fmt.Errorf("the index lists no %s/%s child", osName, arch)
		return true
	})
	switch {
	case err != nil:
		return "", err
	case perr != nil:
		return "", perr
	case found:
		return child, nil
	}
	return "", errIndexAbsent
}

var reChallenge = regexp.MustCompile(`(\w+)="([^"]*)"`)

// manifest GETs a manifest, answering a Bearer challenge with a token fetched
// from the challenge's realm (same host only; Basic credentials if configured,
// else anonymous). The token is handed on as received; nothing about it is checked.
func (h *Harbor) manifest(ctx context.Context, u *url.URL, consume func(io.Reader) error) error {
	do := func(bearer string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json")
		req.Header.Set("User-Agent", "patchsight")
		switch {
		case bearer != "":
			req.Header.Set("Authorization", "Bearer "+bearer)
		default:
			if user, pass, ok := h.Auth.credentialsFor(u.Host); ok {
				req.SetBasicAuth(user, pass)
			}
		}
		return h.client(req.URL.Host).Do(req)
	}
	resp, err := do("")
	if err != nil {
		return fmt.Errorf("request failed: %s", cleanErr(err))
	}
	if resp.StatusCode == http.StatusUnauthorized {
		ch := resp.Header.Get("Www-Authenticate")
		_ = resp.Body.Close()
		tok, terr := h.token(ctx, u, ch)
		if terr != nil {
			return terr
		}
		if resp, err = do(tok); err != nil {
			return fmt.Errorf("request failed: %s", cleanErr(err))
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("manifest request answered HTTP %d", resp.StatusCode)
	}
	lr := &limitReader{r: resp.Body, left: maxHarborSmall}
	if err := consume(lr); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	return nil
}

func (h *Harbor) token(ctx context.Context, from *url.URL, challenge string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return "", errors.New("registry asked for a login that is not a Bearer token")
	}
	params := map[string]string{}
	for _, m := range reChallenge.FindAllStringSubmatch(challenge, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host != from.Host || realm.Scheme != from.Scheme {
		return "", errors.New("token realm is not on the registry host")
	}
	q := url.Values{}
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	realm.RawQuery = q.Encode()
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := h.get(ctx, realm, maxHarborSmall, func(r io.Reader) error { return json.NewDecoder(r).Decode(&tr) }); err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	if tr.Token == "" {
		tr.Token = tr.AccessToken
	}
	if tr.Token == "" || len(tr.Token) > 8192 || strings.ContainsAny(tr.Token, " \r\n") {
		return "", errors.New("registry returned no usable token")
	}
	return tr.Token, nil
}

// harborVuln is the part of a Harbor vulnerability item PatchSight reads
// (Harbor's scanner API v1.1 model).
type harborVuln struct {
	ID          string   `json:"id"`
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	FixVersion  string   `json:"fix_version"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Links       []string `json:"links"`
	CweIDs      []string `json:"cwe_ids"`
	Preferred   struct {
		V3 string `json:"vector_v3"`
		V2 string `json:"vector_v2"`
	} `json:"preferred_cvss"`
	// Vendor attributes carry Trivy's CVSS per data source, if Harbor passes them on.
	Vendor struct {
		CVSS map[string]struct {
			V2Vector  string `json:"V2Vector"`
			V3Vector  string `json:"V3Vector"`
			V40Vector string `json:"V40Vector"`
		} `json:"CVSS"`
	} `json:"vendor_attributes"`
}

var harborSev = map[string]string{"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "LOW"}

var (
	reHarborPkg = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9+._:@/~-]*$`)
	reHarborVer = regexp.MustCompile(`^[A-Za-z0-9.+:~_!-]+$`)
)

// parseHarborReport decodes Harbor's additions/vulnerabilities response while
// it is read: {"<mime>": {generated_at, artifact{digest}, vulnerabilities[]}}.
// Every field is validated like a Trivy entry; a failing entry is dropped and
// counted (Report.Rejected). The report must name the wanted digest (when it
// names one), be recent and list at least one finding: Harbor only blocks an
// image that has findings, so an empty report is a broken one, not "clean".
func parseHarborReport(r io.Reader, digest string, now time.Time) (Report, error) {
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return Report{}, fmt.Errorf("harbor report: %w", err)
	}
	var rep Report
	found := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return Report{}, fmt.Errorf("harbor report: %w", err)
		}
		key, _ := tok.(string)
		if found || !strings.HasPrefix(key, harborReportMime) {
			if err := skipValue(dec); err != nil {
				return Report{}, fmt.Errorf("harbor report: %w", err)
			}
			continue
		}
		found = true
		if err := parseHarborBody(dec, &rep, digest, now); err != nil {
			return Report{}, err
		}
	}
	if !found {
		return Report{}, errors.New("harbor report: no vulnerability report in the response")
	}
	if len(rep.Findings) == 0 && !rep.StaleAt.IsZero() {
		return Report{}, fmt.Errorf("%w (generated %s): not treated as clean", errHarborStale, rep.StaleAt.UTC().Format(time.RFC3339))
	}
	if len(rep.Findings) == 0 {
		return Report{}, errors.New("harbor report: lists no usable finding (empty or still running); not treated as clean")
	}
	return rep, nil
}

func parseHarborBody(dec *json.Decoder, rep *Report, digest string, now time.Time) error {
	wrap := func(err error) error { return fmt.Errorf("harbor report: %w", err) }
	if err := expectDelim(dec, '{'); err != nil {
		return wrap(err)
	}
	var generated time.Time
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return wrap(err)
		}
		switch key, _ := tok.(string); key {
		case "generated_at":
			var s string
			if err := dec.Decode(&s); err != nil {
				return wrap(err)
			}
			generated, _ = time.Parse(time.RFC3339Nano, s)
		case "artifact":
			var a struct {
				Digest string `json:"digest"`
			}
			if err := dec.Decode(&a); err != nil {
				return wrap(err)
			}
			if a.Digest != "" && a.Digest != digest {
				return errors.New("harbor report: the report is for another digest than the scanned image")
			}
		case "vulnerabilities":
			// generated_at must come first (as Harbor writes it): no finding
			// is accepted from a report whose age is unknown.
			if generated.IsZero() {
				return errors.New("harbor report: no valid generated_at before the findings: refused")
			}
			if generated.Sub(now) > harborMaxFuture {
				return errors.New("harbor report: generated_at is in the future: refused")
			}
			// An old report is read anyway: its findings are real known CVEs.
			// The caller marks the image as not fully covered (StaleAt).
			if now.Sub(generated) > harborMaxAge {
				rep.StaleAt = generated
			}
			if err := parseHarborVulns(dec, rep); err != nil {
				return wrap(err)
			}
		default:
			if err := skipValue(dec); err != nil {
				return wrap(err)
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return wrap(err)
	}
	return nil
}

func parseHarborVulns(dec *json.Decoder, rep *Report) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil // null list
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("vulnerabilities: expected a list, got %v", tok)
	}
	for dec.More() {
		var v harborVuln
		if err := dec.Decode(&v); err != nil {
			return err
		}
		addHarborVuln(rep, &v)
	}
	return expectDelim(dec, ']')
}

func addHarborVuln(rep *Report, v *harborVuln) {
	if len(rep.Findings) >= MaxFindings {
		rep.Capped = true
		return
	}
	if !reVulnID.MatchString(v.ID) || !field(reHarborPkg, v.Package) || !field(reHarborVer, v.Version) ||
		(v.FixVersion != "" && !fixedVersions(v.FixVersion, reHarborVer)) {
		rep.Rejected++
		return
	}
	sev := harborSev[strings.ToUpper(v.Severity)]
	if sev == "" {
		sev = "UNKNOWN"
	}
	status := "affected"
	if v.FixVersion != "" {
		status = "fixed"
	}
	link := ""
	for _, l := range v.Links {
		if link = cleanURL(l); link != "" {
			break
		}
	}
	vectors := map[string][]string{}
	for src, c := range v.Vendor.CVSS {
		vectors[src] = []string{c.V40Vector, c.V3Vector, c.V2Vector}
	}
	if v.Preferred.V3 != "" || v.Preferred.V2 != "" {
		vectors["harbor"] = []string{"", v.Preferred.V3, v.Preferred.V2}
	}
	axes, remote := attackSurface(vectors)
	rep.Findings = append(rep.Findings, store.Finding{
		Ecosystem: store.EcoDeb, VulnID: v.ID, Pkg: v.Package, Installed: v.Version, FixedVersion: v.FixVersion,
		Severity: sev, Status: status, Description: rep.keepDescription(v.ID, v.Description), URL: link,
		AttackVector: axes.av, PrivRequired: axes.pr, UserInteraction: axes.ui,
		Impact: classifyImpact(cleanCWEs(v.CweIDs), ""), RemoteUnauth: remote,
	})
}

// harborLimits are the limits of a Harbor-sourced scan. Harbor's report has no
// OS facts, so only validation and the cap can limit it.
func harborLimits(rep Report) []string {
	var limits []string
	if rep.Rejected > 0 {
		limits = append(limits, store.LimitFindingsRejected)
	}
	if rep.Capped {
		limits = append(limits, store.LimitFindingsCapped)
	}
	if !rep.StaleAt.IsZero() {
		limits = append(limits, store.LimitHarborStalePrefix+rep.StaleAt.UTC().Format("2006-01-02"))
	}
	return limits
}

// HarborReport implements HarborEngine for the bound credentials.
func (e AuthedEngine) HarborReport(ctx context.Context, ref string) (Report, error) {
	h := &Harbor{Auth: e.Auth}
	return h.HarborReport(ctx, ref)
}
