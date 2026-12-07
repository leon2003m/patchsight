package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

const (
	hbDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hbMime   = "application/vnd.security.vulnerability.report; version=1.1"
	hbNow    = "2026-11-17T12:00:00Z"
)

var hbClock = time.Date(2026, 11, 17, 12, 30, 0, 0, time.UTC)

// hbVuln is a realistic Harbor (scanner API v1.1) item.
func hbVuln(id, pkg, ver, fix, sev string) map[string]any {
	return map[string]any{
		"id": id, "package": pkg, "version": ver, "fix_version": fix, "severity": sev,
		"description": "An issue in " + pkg, "links": []string{"https://avd.aquasec.com/nvd/" + strings.ToLower(id)},
		"cwe_ids":        []string{"CWE-79"},
		"preferred_cvss": map[string]any{"score_v3": 9.8, "vector_v3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		"vendor_attributes": map[string]any{"CVSS": map[string]any{
			"nvd": map[string]any{"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}}},
	}
}

func hbReport(generated, digest string, vulns ...map[string]any) map[string]any {
	return map[string]any{hbMime: map[string]any{
		"generated_at": generated,
		"artifact":     map[string]any{"repository": "dockerhub/clusterzx/paperless-ai", "digest": digest, "mime_type": "application/vnd.docker.distribution.manifest.v2+json"},
		"scanner":      map[string]any{"name": "Trivy", "vendor": "Aqua Security", "version": "0.50.0"},
		"severity":     "Critical", "vulnerabilities": vulns,
	}}
}

type hbServer struct {
	status   string // scan_status in the overview, "" = no overview entry
	report   any    // body of additions/vulnerabilities; nil = 404
	reqs     []string
	auths    []string
	overview map[string]any
	gone     bool // every artifact lookup answers 404 (the digest left the registry)
	fail     int  // every request answers this HTTP status (0 = normal)
}

func (h *hbServer) start(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.reqs = append(h.reqs, r.RequestURI)
		u, p, _ := r.BasicAuth()
		h.auths = append(h.auths, u+":"+p)
		switch {
		case h.fail != 0:
			http.Error(w, "boom", h.fail)
		case strings.HasSuffix(r.URL.Path, "/additions/vulnerabilities"):
			if h.report == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(h.report)
		case h.gone:
			http.NotFound(w, r)
		default:
			ov := h.overview
			if ov == nil {
				ov = map[string]any{"digest": hbDigest}
				if h.status != "" {
					ov["scan_overview"] = map[string]any{hbMime: map[string]any{"scan_status": h.status}}
				}
			}
			_ = json.NewEncoder(w).Encode(ov)
		}
	}))
	t.Cleanup(srv.Close)
	hbCredReg = strings.TrimPrefix(srv.URL, "http://")
	return srv, strings.TrimPrefix(srv.URL, "http://") + "/dockerhub/clusterzx/paperless-ai@" + hbDigest
}

var hbCredReg string // host of the most recent test server

func hbClient() *Harbor {
	return &Harbor{Auth: ImageAuth{Username: "robot$pw", Password: secret.New("s3cret"), AllowHTTP: true, CredentialRegistry: hbCredReg}, Now: func() time.Time { return hbClock }}
}

func TestHarborReportMapsFindings(t *testing.T) {
	hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest,
		hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "Critical"),
		hbVuln("CVE-2024-2", "zlib1g", "1:1.2.13", "", "Negligible"),
		hbVuln("GHSA-xxxx-yyyy-zzzz", "@scope/pkg", "1.0.0", "1.0.1", "High"))}
	_, ref := hs.start(t)
	rep, err := hbClient().HarborReport(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 3 || rep.Rejected != 0 {
		t.Fatalf("%+v", rep)
	}
	f := rep.Findings[0]
	if f.VulnID != "CVE-2024-1" || f.Severity != "CRITICAL" || f.Status != "fixed" || f.FixedVersion != "3.0.2-1" || f.AttackVector != "network" ||
		!f.RemoteUnauth || !strings.HasPrefix(f.URL, "https://avd.aquasec.com/") || f.Description == "" {
		t.Errorf("%+v", f)
	}
	if g := rep.Findings[1]; g.Severity != "LOW" || g.Status != "affected" || g.FixedVersion != "" {
		t.Errorf("%+v", g)
	}
	// The slash of the repository is encoded twice, credentials are sent, both calls were made.
	if len(hs.reqs) != 2 || !strings.HasPrefix(hs.reqs[1], "/api/v2.0/projects/dockerhub/repositories/clusterzx%252Fpaperless-ai/artifacts/"+hbDigest+"/additions/vulnerabilities") {
		t.Errorf("requests: %v", hs.reqs)
	}
	if hs.auths[0] != "robot$pw:s3cret" {
		t.Errorf("auth: %v", hs.auths)
	}
}

func TestHarborReportNotCovered(t *testing.T) {
	old := "2026-11-01T12:00:00Z"
	for name, c := range map[string]struct {
		hs   *hbServer
		want string
	}{
		"no report (404)":     {&hbServer{status: "Success"}, "no report"},
		"scan running":        {&hbServer{status: "Running", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}, "not finished"},
		"no overview entry":   {&hbServer{report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}, "not finished"},
		"empty report":        {&hbServer{status: "Success", report: hbReport(hbNow, hbDigest)}, "no usable finding"},
		"stale empty report":  {&hbServer{status: "Success", report: hbReport(old, hbDigest)}, "stale and empty"},
		"future report":       {&hbServer{status: "Success", report: hbReport("2027-01-01T00:00:00Z", hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}, "future"},
		"no generated_at":     {&hbServer{status: "Success", report: hbReport("", hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}, "generated_at"},
		"digest mismatch":     {&hbServer{status: "Success", report: hbReport(hbNow, "sha256:"+strings.Repeat("b", 64), hbVuln("CVE-2024-1", "a", "1", "", "High"))}, "another digest"},
		"overview other":      {&hbServer{overview: map[string]any{"digest": "sha256:" + strings.Repeat("c", 64)}}, "another artifact"},
		"wrong mime only":     {&hbServer{status: "Success", report: map[string]any{"text/plain": map[string]any{}}}, "no vulnerability report"},
		"report not an array": {&hbServer{status: "Success", report: map[string]any{hbMime: map[string]any{"generated_at": hbNow, "vulnerabilities": 5}}}, "expected a list"},
	} {
		t.Run(name, func(t *testing.T) {
			_, ref := c.hs.start(t)
			_, err := hbClient().HarborReport(context.Background(), ref)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestHarborInvalidFieldsRejected(t *testing.T) {
	long := strings.Repeat("a", maxFieldBytes+1)
	hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest,
		hbVuln("CVE-2024-1", "good", "1.0", "", "High"),
		hbVuln("bad id with spaces", "x", "1", "", "High"),
		hbVuln("CVE-2024-3", "bad pkg;rm", "1", "", "High"),
		hbVuln("CVE-2024-4", "x", "1 0", "", "High"),
		hbVuln("CVE-2024-5", long, "1", "", "High"),
		hbVuln("CVE-2024-6", "x", "1", "fix;1", "High"))}
	_, ref := hs.start(t)
	rep, err := hbClient().HarborReport(context.Background(), ref)
	if err != nil || len(rep.Findings) != 1 || rep.Rejected != 5 {
		t.Fatalf("%v %+v", err, rep)
	}
	if got := harborLimits(rep); len(got) != 1 || got[0] != store.LimitFindingsRejected {
		t.Errorf("limits %v", got)
	}
	// Odd severity text and a hostile link never reach the finding.
	v := hbVuln("CVE-2024-7", "x", "1", "", "Weird")
	v["links"] = []string{"javascript:alert(1)"}
	v["description"] = "ctrl\x00char"
	hs2 := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, v)}
	_, ref2 := hs2.start(t)
	rep, err = hbClient().HarborReport(context.Background(), ref2)
	if err != nil || rep.Findings[0].Severity != "UNKNOWN" || rep.Findings[0].URL != "" || strings.ContainsRune(rep.Findings[0].Description, 0) {
		t.Fatalf("%v %+v", err, rep.Findings)
	}
}

func TestHarborOversizedResponse(t *testing.T) {
	r := bytes.NewReader([]byte(strings.Repeat(" ", 2048)))
	lr := &limitReader{r: r, left: 1024}
	_, err := parseHarborReport(lr, hbDigest, hbClock)
	if err == nil {
		t.Fatal("accepted oversized body")
	}
	// Through the HTTP path: a body over the cap says so.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/additions/vulnerabilities") {
			w.Write(bytes.Repeat([]byte(" "), 2<<20))
			return
		}
		fmt.Fprintf(w, `{"digest":%q,"scan_overview":{%q:{"scan_status":"Success"}}}`, hbDigest, hbMime)
	}))
	defer srv.Close()
	h := hbClient()
	err = h.get(context.Background(), mustURL(t, srv.URL+"/x/additions/vulnerabilities"), 1<<20, func(r io.Reader) error {
		_, err := io.Copy(io.Discard, r)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("%v", err)
	}
}

func TestHarborHTTPRules(t *testing.T) {
	hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}
	_, ref := hs.start(t)
	// https only unless allow_http: a plain-http server fails the https request.
	h := &Harbor{Auth: ImageAuth{}, Now: func() time.Time { return hbClock }}
	if _, err := h.HarborReport(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "request failed") {
		t.Fatalf("https-only: %v", err)
	}
	// Anonymous: no Authorization header.
	h = &Harbor{Auth: ImageAuth{AllowHTTP: true}, Now: func() time.Time { return hbClock }}
	if _, err := h.HarborReport(context.Background(), ref); err != nil || hs.auths[0] != ":" {
		t.Fatalf("anonymous: %v %v", err, hs.auths)
	}
	// A redirect to another host is refused.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed redirect") }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusFound)
	}))
	defer redir.Close()
	rref := strings.TrimPrefix(redir.URL, "http://") + "/dockerhub/a/b@" + hbDigest
	if _, err := hbClient().HarborReport(context.Background(), rref); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect: %v", err)
	}
	// Access errors name the permission, other statuses are plain failures.
	for code, want := range map[int]string{401: "read access", 403: "read access", 500: "HTTP 500"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		_, err := hbClient().HarborReport(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/p/r@"+hbDigest)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v", code, err)
		}
	}
	// A repository without a project component is refused before any request.
	if _, err := hbClient().HarborReport(context.Background(), "127.0.0.1:1/onlyone@"+hbDigest); err == nil || !strings.Contains(err.Error(), "project") {
		t.Errorf("no project: %v", err)
	}
	if _, err := hbClient().HarborReport(context.Background(), "127.0.0.1:1/p/r:tag"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("bad ref: %v", err)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// harborEngine is a fake ImageEngine that fails the pull with a policy error
// (or another error) and reads the report from a real Harbor client.
type harborEngine struct {
	*fakeImages
	pullErr string
	h       *Harbor
	asked   int
}

func (e *harborEngine) ScanImage(_ context.Context, ref string) (Report, error) {
	e.calls = append(e.calls, ref)
	return Report{}, errors.New(e.pullErr)
}
func (e *harborEngine) HarborReport(ctx context.Context, ref string) (Report, error) {
	e.asked++
	return e.h.HarborReport(ctx, ref)
}

const policyErr = `trivy: GET https://harbor.example/v2/dockerhub/x/manifests/` + hbDigest + `: PROJECTPOLICYVIOLATION: current image with 8261 vulnerabilities cannot be pulled due to configured policy in 'Prevent images with vulnerability severity of "High" or higher from running.'`

func harborScanner(t *testing.T, hs *hbServer, pullErr string) (*store.Store, *harborEngine, *ImageScanner, *bytes.Buffer) {
	t.Helper()
	_, ref := hs.start(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	snap := store.HostSnapshot{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "paperless", ImageRef: strings.SplitN(ref, "@", 2)[0] + ":1", ImageDigest: hbDigest, State: "running", ScanRef: ref}}}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	eng := &harborEngine{fakeImages: &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now().Add(-time.Hour)}}, pullErr: pullErr, h: hbClient()}
	eng.h.Now = nil
	var logs bytes.Buffer
	sc := &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	return st, eng, sc, &logs
}

func TestImageScannerHarborFallback(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	hs := &hbServer{status: "Success", report: hbReport(now, hbDigest,
		hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "Critical"), hbVuln("CVE-2024-2", "zlib1g", "1", "", "High"))}
	st, eng, sc, logs := harborScanner(t, hs, policyErr)
	sc.Once(context.Background())
	if eng.asked != 1 {
		t.Fatalf("fallback not used")
	}
	d, _, _ := st.GetHost(context.Background(), "h")
	v := d.ContainerViews[0]
	if v.Scan != store.ImageScanned || v.Total != 2 || v.Source != store.SourceHarbor || v.Severities.Critical != 1 {
		t.Fatalf("%+v", v)
	}
	if v.Findings[0].Vex != nil {
		t.Errorf("VEX must not apply to a harbor report")
	}
	if !strings.Contains(logs.String(), `msg="image scan from harbor report"`) || !strings.Contains(logs.String(), "findings=2") {
		t.Errorf("log: %s", logs)
	}
}

func TestImageScannerHarborFallbackFailureKeepsOriginalError(t *testing.T) {
	for name, hs := range map[string]*hbServer{
		"missing": {status: "Success"},
		"running": {status: "Running"},
	} {
		t.Run(name, func(t *testing.T) {
			st, eng, sc, logs := harborScanner(t, hs, policyErr)
			sc.Once(context.Background())
			if eng.asked != 1 {
				t.Fatal("fallback not tried")
			}
			d, _, _ := st.GetHost(context.Background(), "h")
			v := d.ContainerViews[0]
			if v.Scan != store.ImageFailed || v.Total != 0 || v.Source != "" ||
				!strings.Contains(v.Reason, "Harbor report is not usable") || !strings.Contains(v.Reason, "original error") {
				t.Fatalf("%+v", v)
			}
			if !strings.Contains(logs.String(), PolicyMarker()) || strings.Contains(logs.String(), "image scan from harbor report") {
				t.Errorf("log: %s", logs)
			}
		})
	}
}

func TestImageScannerHarborArtifactGone(t *testing.T) {
	hs := &hbServer{gone: true}
	st, eng, sc, logs := harborScanner(t, hs, policyErr)
	sc.Once(context.Background())
	if strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "not in Harbor") {
		t.Errorf("a missing digest must log at WARN, not ERROR: %s", logs)
	}
	if eng.asked != 1 {
		t.Fatal("fallback not tried")
	}
	d, _, _ := st.GetHost(context.Background(), "h")
	v := d.ContainerViews[0]
	if v.Scan != store.ImageMissing || !strings.HasPrefix(v.Reason, store.NotInRegistryPrefix) {
		t.Fatalf("%+v", v)
	}
	// retried rarely, like a not-found digest
	before := eng.asked
	sc.Once(context.Background())
	if eng.asked != before {
		t.Errorf("scanned again at once")
	}
}

// A 404 for the report of an artifact that exists is not "gone".
func TestImageScannerHarborReport404IsNotGone(t *testing.T) {
	hs := &hbServer{status: "Success"} // artifact answers 200, report 404
	st, _, sc, _ := harborScanner(t, hs, policyErr)
	sc.Once(context.Background())
	d, _, _ := st.GetHost(context.Background(), "h")
	if v := d.ContainerViews[0]; v.Scan != store.ImageFailed || strings.HasPrefix(v.Reason, store.NotInRegistryPrefix) {
		t.Fatalf("%+v", v)
	}
}

func TestHarborArtifactGoneError(t *testing.T) {
	hs := &hbServer{gone: true}
	_, ref := hs.start(t)
	if _, err := hbClient().HarborReport(context.Background(), ref); !errors.Is(err, ErrHarborArtifactGone) {
		t.Fatalf("%v", err)
	}
}

// PolicyMarker is the text that must stay visible from the original error.
func PolicyMarker() string { return HarborPolicyViolation }

func TestImageScannerOtherErrorsDoNotFallBack(t *testing.T) {
	for _, e := range []string{"manifest unknown", "unauthorized: authentication required", "context deadline exceeded", "policy violation"} {
		hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))}
		st, eng, sc, _ := harborScanner(t, hs, e)
		sc.Once(context.Background())
		if eng.asked != 0 || len(hs.reqs) != 0 {
			t.Errorf("%q: fell back", e)
		}
		d, _, _ := st.GetHost(context.Background(), "h")
		if d.ContainerViews[0].Scan != store.ImageFailed || !strings.Contains(d.ContainerViews[0].Reason, e) {
			t.Errorf("%q: %+v", e, d.ContainerViews[0])
		}
	}
	if IsPolicyViolation(nil) || !IsPolicyViolation(errors.New(policyErr)) {
		t.Error("IsPolicyViolation")
	}
}
