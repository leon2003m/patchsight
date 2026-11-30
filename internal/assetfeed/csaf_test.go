package assetfeed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"patchsight/internal/store"
)

// csafDocJSON is a CSAF 2.0 document for acme gate: the affected product has a
// version range in its branch path, a fixed product carries the fix version in
// its CPE (that must never become a vulnerable range), and a second CVE is about
// another vendor.
const csafDocJSON = `{
 "document": {"csaf_version": "2.0", "category": "csaf_security_advisory", "title": "<script>alert(1)</script>",
   "tracking": {"id": "ACME-SA-2026-001", "current_release_date": "2026-11-01T00:00:00Z"}},
 "product_tree": {"branches": [
  {"category": "vendor", "name": "Acme", "branches": [
   {"category": "product_name", "name": "Gate", "branches": [
     {"category": "product_version_range", "name": "vers:semver/>=2.0.0|<3.0.0", "product":
        {"product_id": "ACME-1", "name": "Gate 2.x", "product_identification_helper": {"cpe": "cpe:2.3:a:acme:gate:*:*:*:*:*:*:*:*"}}},
     {"category": "product_version", "name": "3.0.1", "product":
        {"product_id": "ACME-2", "name": "Gate 3.0.1", "product_identification_helper": {"cpe": "cpe:2.3:a:acme:gate:3.0.1:*:*:*:*:*:*:*"}}}
   ]}]},
  {"category": "vendor", "name": "Other", "branches": [
   {"category": "product_version", "name": "1.0", "product":
        {"product_id": "OTHER-1", "name": "Thing 1.0", "product_identification_helper": {"cpe": "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*"}}}]}
 ]},
 "vulnerabilities": [
  {"cve": "CVE-2026-5555", "product_status": {"known_affected": ["ACME-1"], "fixed": ["ACME-2"]},
   "scores": [{"products": ["ACME-1"], "cvss_v3": {"baseScore": 9.8}}]},
  {"cve": "CVE-2026-6666", "product_status": {"known_affected": ["OTHER-1"]}, "scores": [{"cvss_v3": {"baseScore": 9.9}}]},
  {"cve": "CVE-2026-7777", "product_status": {"known_not_affected": ["ACME-1"]}}
 ]}`

func TestParseCSAFDocCPEMatchAndRange(t *testing.T) {
	ms, err := parseCSAFDoc([]byte(csafDocJSON), map[string]bool{"cpe:acme:gate": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 {
		t.Fatalf("matches: %+v", ms)
	}
	m := ms[0]
	if m.CVE != "CVE-2026-5555" || m.Key != "cpe:acme:gate" || m.CVSS != 9.8 || m.DocID != "ACME-SA-2026-001" {
		t.Errorf("match: %+v", m)
	}
	if len(m.Ranges) != 1 || m.Ranges[0].StartIncl != "2.0.0" || m.Ranges[0].EndExcl != "3.0.0" {
		t.Errorf("range: %+v", m.Ranges)
	}
	// nothing for an asset of another product, and a bad document is an error
	if ms, err := parseCSAFDoc([]byte(csafDocJSON), map[string]bool{"cpe:acme:nothing": true}); err != nil || len(ms) != 0 {
		t.Errorf("other product: %+v %v", ms, err)
	}
	if _, err := parseCSAFDoc([]byte(`{"document":{"csaf_version":"1.2"}}`), nil); err == nil {
		t.Error("a non-2.0 document was accepted")
	}
	if _, err := parseCSAFDoc([]byte(`not json`), nil); err == nil {
		t.Error("garbage was accepted")
	}
}

func TestParseCSAFDocProductIDAndRelationship(t *testing.T) {
	doc := `{"document":{"csaf_version":"2.0","tracking":{"id":"X"}},
 "product_tree":{"full_product_names":[{"product_id":"FW","name":"fw"}],
  "relationships":[{"category":"installed_on","product_reference":"FW","relates_to_product_reference":"HW",
     "full_product_name":{"product_id":"FW-ON-HW","name":"fw on hw"}}]},
 "vulnerabilities":[{"cve":"CVE-2026-1000","product_status":{"known_affected":["FW-ON-HW"]}}]}`
	ms, err := parseCSAFDoc([]byte(doc), map[string]bool{"pid:FW": true})
	if err != nil || len(ms) != 1 || ms[0].CVE != "CVE-2026-1000" || ms[0].CVSS != -1 || len(ms[0].Ranges) != 0 {
		t.Fatalf("%+v %v", ms, err)
	}
}

func TestParseRangeName(t *testing.T) {
	for in, want := range map[string]Range{
		"<2.5.0":                      {EndExcl: "2.5.0"},
		">=1.0 <2.0":                  {StartIncl: "1.0", EndExcl: "2.0"},
		"vers:semver/>=1.0.0|<=2.0.0": {StartIncl: "1.0.0", EndIncl: "2.0.0"},
		"=4.1":                        {Exact: "4.1"},
		"all versions":                {Bad: true},
		"<1 <2":                       {Bad: true},
		"vers:semver/<1|>2|<3":        {Bad: true},
		"!=1.0":                       {Bad: true},
		"vers:semver":                 {Bad: true},
		"":                            {Bad: true},
	} {
		if got := parseRangeName(in); got != want {
			t.Errorf("%q: got %+v, want %+v", in, got, want)
		}
	}
}

func TestParseProviderMetadataAndChanges(t *testing.T) {
	base, _ := url.Parse("https://psirt.example/.well-known/csaf/provider-metadata.json")
	meta := `{"metadata_version":"2.0","distributions":[{"directory_url":"https://psirt.example/csaf/white/"}]}`
	d, err := ParseProviderMetadata([]byte(meta), base, false, false)
	if err != nil || d.String() != "https://psirt.example/csaf/white" {
		t.Fatalf("%v %v", d, err)
	}
	for name, bad := range map[string]string{
		"other host": `{"metadata_version":"2.0","distributions":[{"directory_url":"https://evil.example/csaf/"}]}`,
		"http":       `{"metadata_version":"2.0","distributions":[{"directory_url":"http://psirt.example/csaf/"}]}`,
		"version":    `{"metadata_version":"1.0","distributions":[{"directory_url":"https://psirt.example/csaf/"}]}`,
		"no dir":     `{"metadata_version":"2.0","distributions":[{}]}`,
		"creds":      `{"metadata_version":"2.0","distributions":[{"directory_url":"https://u:p@psirt.example/csaf/"}]}`,
	} {
		if _, err := ParseProviderMetadata([]byte(bad), base, false, false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// a mirror re-bases the vendor's URL onto the mirror host
	mb, _ := url.Parse("https://mirror.internal/csaf/psirt/provider-metadata.json")
	md := `{"metadata_version":"2.0","distributions":[{"directory_url":"https://psirt.example/csaf/white/"}]}`
	d, err = ParseProviderMetadata([]byte(md), mb, true, false)
	if err != nil || d.String() != "https://mirror.internal/csaf/white" {
		t.Errorf("mirror: %v %v", d, err)
	}

	since := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	csv := `"2026/a.json","2026-11-02T10:00:00Z"
"2026/b.json","2026-11-05T10:00:00Z"
"2020/old.json","2020-01-01T00:00:00Z"
"../etc/passwd.json","2026-11-05T10:00:00Z"
"/abs.json","2026-11-05T10:00:00Z"
"2026/not-json.txt","2026-11-05T10:00:00Z"
"2026/bad-time.json","yesterday"
`
	es, err := ParseChanges([]byte(csv), since)
	if err != nil || len(es) != 2 || es[0].Path != "2026/b.json" || es[1].Path != "2026/a.json" {
		t.Errorf("changes: %+v %v", es, err)
	}
}

// csafServer serves a provider. Every request is counted; fail makes any
// request a test failure (the "CSAF off" case).
type csafServer struct {
	t     *testing.T
	mu    sync.Mutex
	hits  []string
	fail  bool
	doc   string
	meta  func(host string) string
	times string
}

func (c *csafServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.hits = append(c.hits, r.URL.Path)
	c.mu.Unlock()
	if c.fail {
		c.t.Errorf("unexpected HTTP request %s", r.URL.Path)
		http.Error(w, "no", 500)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "provider-metadata.json"):
		_, _ = fmt.Fprint(w, c.meta(r.Host))
	case strings.HasSuffix(r.URL.Path, "changes.csv"):
		_, _ = fmt.Fprintf(w, "\"2026/acme-sa-2026-001.json\",\"%s\"\n", c.times)
	case strings.HasSuffix(r.URL.Path, "acme-sa-2026-001.json"):
		_, _ = fmt.Fprint(w, c.doc)
	default:
		http.NotFound(w, r)
	}
}

func newCSAFEnv(t *testing.T, a store.AssetRow) (*env, *csafServer) {
	t.Helper()
	cs := &csafServer{t: t, doc: csafDocJSON, times: time.Now().UTC().Format(time.RFC3339),
		meta: func(host string) string {
			return `{"metadata_version":"2.0","distributions":[{"directory_url":"http://` + host + `/csaf/"}]}`
		}}
	srv := httptest.NewServer(cs)
	t.Cleanup(srv.Close)
	e := newEnv(t, a)
	e.r.NVDURL = ""
	e.r.CSAFAllowHTTP = true
	e.r.CSAF = []CSAFProvider{{Name: "acme", URL: srv.URL + "/.well-known/csaf/provider-metadata.json", WindowDays: 365}}
	return e, cs
}

func csafAsset(id, version string) store.AssetRow {
	a := gate(id, version)
	a.CSAF = []string{"acme"}
	return a
}

func TestCSAFRunnerFindsRangeAndSkipsFixedVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		version string
		state   string // "" = not listed
	}{
		"inside the range": {"2.5.0", store.AssetAffected},
		"fixed version":    {"3.0.1", ""},
		"before the range": {"1.9.0", ""},
		"version unknown":  {"", store.AssetAssess}, // critical
		"unparseable":      {"weird-build", store.AssetAssess},
	} {
		e, _ := newCSAFEnv(t, csafAsset("a", tc.version))
		e.r.Once(context.Background())
		f, ok := findings(t, e)["a/CVE-2026-5555/csaf:acme"]
		if tc.state == "" {
			if ok {
				t.Errorf("%s: listed as %q", name, f.State)
			}
			continue
		}
		if !ok || f.State != tc.state || f.Severity != "CRITICAL" {
			t.Errorf("%s: %+v", name, f)
		}
		if _, other := findings(t, e)["a/CVE-2026-6666/csaf:acme"]; other {
			t.Errorf("%s: a CVE about another vendor is listed", name)
		}
	}
	// the feed is recorded and fresh
	e, cs := newCSAFEnv(t, csafAsset("a", "2.5.0"))
	e.r.Once(context.Background())
	st, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
	if st["csaf:acme"].LastOK == "" || st["csaf:acme"].Error != "" {
		t.Errorf("feed state: %+v", st["csaf:acme"])
	}
	// the document is not read again while it is unchanged (second round, past the refresh gate)
	docReads := func() (n int) {
		for _, h := range cs.hits {
			if strings.HasSuffix(h, "acme-sa-2026-001.json") {
				n++
			}
		}
		return n
	}
	if docReads() != 1 {
		t.Fatalf("first round read the document %d times", docReads())
	}
	*e.clock = e.clock.Add(25 * time.Hour)
	e.r.Once(context.Background())
	if docReads() != 1 {
		t.Errorf("unchanged document read again: %d", docReads())
	}
}

func TestCSAFOffMakesNoHTTPCall(t *testing.T) {
	cs := &csafServer{t: t, fail: true}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	// an asset names a provider, but no [[csaf_provider]] is configured
	e := newEnv(t, csafAsset("a", "2.5.0"))
	e.r.NVDURL = ""
	e.r.CSAFAllowHTTP = true
	e.r.CSAF = nil
	e.r.Once(context.Background())
	// providers configured, but no asset names them
	e2 := newEnv(t, gate("b", "1.0"))
	e2.r.NVDURL = ""
	e2.r.CSAFAllowHTTP = true
	e2.r.CSAF = []CSAFProvider{{Name: "acme", URL: srv.URL + "/m/provider-metadata.json", WindowDays: 365}}
	e2.r.Once(context.Background())
	if len(cs.hits) != 0 {
		t.Errorf("requests made: %v", cs.hits)
	}
	// the asset that names an unconfigured provider is never shown current
	as, _ := e.st.ListAssetsScoped(context.Background(), store.AllScope)
	views, _ := SummarizeWith(as, nil, nil, false, nil, time.Now())
	var found bool
	for _, f := range views[0].Feeds {
		if f.Name == "csaf acme" {
			found = true
			if !f.Stale || !f.Never {
				t.Errorf("unconfigured csaf feed: %+v", f)
			}
		}
	}
	if !found || !views[0].Stale {
		t.Error("asset with an unconfigured CSAF provider is not stale")
	}
}

func TestCSAFMirrorIsTheOnlyHostContacted(t *testing.T) {
	e, cs := newCSAFEnv(t, csafAsset("a", "2.5.0"))
	// the vendor's metadata names the vendor host; the mirror serves it
	cs.meta = func(string) string {
		return `{"metadata_version":"2.0","distributions":[{"directory_url":"https://vendor.invalid/csaf/"}]}`
	}
	p := e.r.CSAF[0]
	p.MirrorURL, p.URL = p.URL, "https://vendor.invalid/.well-known/csaf/provider-metadata.json"
	e.r.CSAF = []CSAFProvider{p}
	e.r.Once(context.Background())
	if f := findings(t, e)["a/CVE-2026-5555/csaf:acme"]; f.State != store.AssetAffected {
		t.Errorf("via mirror: %+v", f)
	}
	for _, h := range cs.hits {
		if strings.Contains(h, "vendor.invalid") {
			t.Errorf("vendor contacted: %s", h)
		}
	}
	// without a mirror a metadata file that names another host is refused
	e2, cs2 := newCSAFEnv(t, csafAsset("a", "2.5.0"))
	cs2.meta = func(string) string {
		return `{"metadata_version":"2.0","distributions":[{"directory_url":"http://127.0.0.2:1/csaf/"}]}`
	}
	e2.r.Once(context.Background())
	st, _ := e2.st.AssetFeedStates(context.Background(), store.AllScope)
	if st["csaf:acme"].Error == "" || st["csaf:acme"].LastOK != "" {
		t.Errorf("other host accepted: %+v", st["csaf:acme"])
	}
}

func TestCSAFFailureKeepsOldDataAndBadDocIsNotClean(t *testing.T) {
	e, cs := newCSAFEnv(t, csafAsset("a", "2.5.0"))
	e.r.Once(context.Background())
	if findings(t, e)["a/CVE-2026-5555/csaf:acme"].State != store.AssetAffected {
		t.Fatal("setup: no finding")
	}
	// the provider breaks: the old finding stays, the failure is recorded
	cs.meta = func(string) string { return "garbage" }
	*e.clock = e.clock.Add(25 * time.Hour)
	e.r.Once(context.Background())
	if findings(t, e)["a/CVE-2026-5555/csaf:acme"].State != store.AssetAffected {
		t.Error("the last good data was dropped after a failed fetch")
	}
	st, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
	if st["csaf:acme"].Error == "" {
		t.Error("failure not recorded")
	}
	// a document that is not CSAF makes the feed not current, never "nothing affected"
	e2, cs2 := newCSAFEnv(t, csafAsset("a", "2.5.0"))
	cs2.doc = `{"document":{"csaf_version":"1.0"}}`
	e2.r.Once(context.Background())
	st2, _ := e2.st.AssetFeedStates(context.Background(), store.AllScope)
	if st2["csaf:acme"].LastOK != "" || !strings.Contains(st2["csaf:acme"].Error, "could not be read") {
		t.Errorf("bad document: %+v", st2["csaf:acme"])
	}
}

func TestCSAFProductIDMatchesAsset(t *testing.T) {
	a := csafAsset("a", "")
	a.CPEVendor, a.CPEProduct = "nomatch", "nomatch"
	a.CSAFProducts = []string{"ACME-1"}
	e, _ := newCSAFEnv(t, a)
	e.r.Once(context.Background())
	if f := findings(t, e)["a/CVE-2026-5555/csaf:acme"]; f.State != store.AssetAssess {
		t.Errorf("by product id: %+v", f)
	}
}

func TestSaaSStaysAssessWithoutReview(t *testing.T) {
	a := csafAsset("s", "")
	a.Kind = "saas"
	// a doc whose only CVE is medium and not in KEV: for a host asset with an
	// unknown version that is "info"; for a SaaS asset it must be assess
	doc := strings.Replace(csafDocJSON, `"baseScore": 9.8`, `"baseScore": 5.0`, 1)
	e, cs := newCSAFEnv(t, a)
	cs.doc = doc
	e.r.Once(context.Background())
	f := findings(t, e)["s/CVE-2026-5555/csaf:acme"]
	if f.State != store.AssetAssess || !strings.Contains(f.Reason, "SaaS") {
		t.Errorf("saas: %+v", f)
	}
	// the same document on a manual asset with unknown version is only info
	e2, cs2 := newCSAFEnv(t, csafAsset("m", ""))
	cs2.doc = doc
	e2.r.Once(context.Background())
	if f := findings(t, e2)["m/CVE-2026-5555/csaf:acme"]; f.State != store.AssetInfo {
		t.Errorf("manual: %+v", f)
	}
	// SaaS never asks NVD
	if len(e.fake.queries) != 0 {
		t.Error("a SaaS asset caused an NVD query")
	}
}
