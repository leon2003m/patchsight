package assetfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

// Bounds of the NVD fetch.
const (
	maxPageBytes   = 32 << 20 // one response, compressed and decompressed
	pageSize       = 2000     // NVD maximum resultsPerPage
	maxPages       = 50
	maxCVEsPerKey  = 50_000
	maxRangesPerCV = 2000
	maxIncremental = 100 * 24 * time.Hour // NVD allows a lastMod window of 120 days
	nvdTimeLayout  = "2006-01-02T15:04:05.000Z"
)

var errNVDTooMany = errors.New("nvd: too many results for one product")

type nvdPage struct {
	ResultsPerPage  *int `json:"resultsPerPage"`
	StartIndex      *int `json:"startIndex"`
	TotalResults    *int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	VulnStatus   string `json:"vulnStatus"`
	LastModified string `json:"lastModified"`
	Metrics      struct {
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Operator string `json:"operator"`
		Nodes    []struct {
			Operator string     `json:"operator"`
			CPEMatch []nvdMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
	incomplete            bool   // the vulnerable flag or the criteria are missing
}

// UnmarshalJSON notes an entry without a vulnerable flag or criteria: the zero values would read as "not vulnerable".
func (m *nvdMatch) UnmarshalJSON(b []byte) error {
	type plain nvdMatch
	var v struct {
		plain
		Vulnerable *bool `json:"vulnerable"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*m = nvdMatch(v.plain)
	m.Vulnerable = v.Vulnerable != nil && *v.Vulnerable
	m.incomplete = v.Vulnerable == nil || v.Criteria == ""
	return nil
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore *float64 `json:"baseScore"`
	} `json:"cvssData"`
}

// nvdClient fetches the CVEs of one CPE from an NVD 2.0 API (or a mirror).
type nvdClient struct {
	base      string
	key       secret.Secret
	http      *http.Client
	allowHTTP bool
	pace      func(context.Context) error // called before every request
}

// fetch returns the CVEs of part:vendor:product. since is the zero time for a
// full fetch, else only CVEs modified since then are returned.
func (c *nvdClient) fetch(ctx context.Context, part, vendor, product string, since, now time.Time) ([]store.NVDRow, error) {
	var out []store.NVDRow
	seen := map[string]bool{}
	total := -1
	for page, start := 0, 0; ; page++ {
		if page >= maxPages {
			return nil, errNVDTooMany
		}
		p, err := c.get(ctx, part, vendor, product, start, since, now)
		if err != nil {
			return nil, err
		}
		if page == 0 {
			total = *p.TotalResults
		}
		if *p.TotalResults != total || *p.StartIndex != start || len(p.Vulnerabilities) > total-start ||
			(len(p.Vulnerabilities) == 0 && start < total) {
			return nil, errors.New("nvd: incomplete or inconsistent page")
		}
		for _, v := range p.Vulnerabilities {
			row, err := toRow(v.CVE, part, vendor, product)
			if err != nil {
				return nil, err
			}
			if seen[row.CVE] {
				return nil, errors.New("nvd: repeated CVE in result")
			}
			seen[row.CVE] = true
			out = append(out, row)
			if len(out) > maxCVEsPerKey {
				return nil, errNVDTooMany
			}
		}
		start += len(p.Vulnerabilities)
		if start == total {
			return out, nil
		}
	}
}

func (c *nvdClient) get(ctx context.Context, part, vendor, product string, start int, since, now time.Time) (*nvdPage, error) {
	q := url.Values{}
	q.Set("virtualMatchString", "cpe:2.3:"+part+":"+vendor+":"+product+":*:*:*:*:*:*:*:*")
	q.Set("resultsPerPage", strconv.Itoa(pageSize))
	q.Set("startIndex", strconv.Itoa(start))
	if !since.IsZero() {
		q.Set("lastModStartDate", since.UTC().Format(nvdTimeLayout))
		q.Set("lastModEndDate", now.UTC().Format(nvdTimeLayout))
	}
	return c.do(ctx, q)
}

// getCVE asks for one CVE by id (?cveId=).
func (c *nvdClient) getCVE(ctx context.Context, id string) (*nvdPage, error) {
	q := url.Values{}
	q.Set("cveId", id)
	return c.do(ctx, q)
}

// client returns c.http. With an API key it returns a copy whose redirect policy
// also removes the apiKey header when a redirect goes to another host: net/http
// removes only the standard credential headers (Authorization, Cookie), not a
// custom one, so the key would go to the redirect target.
func (c *nvdClient) client() *http.Client {
	if !c.key.IsSet() {
		return c.http
	}
	hc := *c.http
	next := c.http.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if next != nil {
			if err := next(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 { // the net/http default
			return errors.New("stopped after 10 redirects")
		}
		if req.URL.Host != via[0].URL.Host {
			req.Header.Del("apiKey")
		}
		return nil
	}
	return &hc
}

func (c *nvdClient) do(ctx context.Context, q url.Values) (*nvdPage, error) {
	u, err := url.Parse(c.base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && c.allowHTTP)) {
		return nil, errors.New("nvd: URL is not https")
	}
	u.RawQuery = q.Encode()
	if c.pace != nil {
		if err := c.pace(ctx); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "patchsight")
	req.Header.Set("Accept", "application/json")
	if c.key.IsSet() {
		req.Header.Set("apiKey", c.key.Reveal())
	}
	resp, err := c.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return nil, fmt.Errorf("nvd download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd download: HTTP %d", resp.StatusCode)
	}
	body, err := exploit.OpenFeed(resp.Body, maxPageBytes)
	if err != nil {
		return nil, fmt.Errorf("nvd: %w", err)
	}
	var p nvdPage
	dec := json.NewDecoder(body)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("nvd: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF { // also read through the size limit
		return nil, errors.New("nvd: invalid trailing data")
	}
	if p.TotalResults == nil || p.StartIndex == nil || p.ResultsPerPage == nil || p.Vulnerabilities == nil ||
		*p.TotalResults < 0 || *p.StartIndex < 0 || *p.ResultsPerPage < len(p.Vulnerabilities) ||
		len(p.Vulnerabilities) > pageSize || len(p.Vulnerabilities) > *p.TotalResults {
		return nil, errors.New("nvd: missing or invalid page fields")
	}
	return &p, nil
}

// toRow validates one CVE and reduces it to the cached form: the CVSS score and
// the vulnerable ranges of the asked product only.
func toRow(v nvdCVE, part, vendor, product string) (store.NVDRow, error) {
	id := v.ID
	if !exploit.ValidCVE(id) {
		return store.NVDRow{}, errors.New("nvd: an entry has an invalid CVE id")
	}
	cvss := -1.0
	for _, ms := range [][]nvdMetric{v.Metrics.V31, v.Metrics.V30, v.Metrics.V2} {
		for _, m := range ms {
			if s := m.CVSSData.BaseScore; s != nil && *s >= 0 && *s <= 10 && *s > cvss {
				cvss = *s
			}
		}
		if cvss >= 0 {
			break
		}
	}
	var rs []Range
	entries, incomplete := 0, false
	for _, cfg := range v.Configurations {
		var ms []nvdMatch
		for _, n := range cfg.Nodes {
			ms = append(ms, n.CPEMatch...)
		}
		entries += len(ms)
		incomplete = incomplete || slices.ContainsFunc(ms, func(m nvdMatch) bool { return m.incomplete })
		got, err := configRanges(ms, part, vendor, product)
		if err != nil {
			return store.NVDRow{}, err
		}
		rs = append(rs, got...)
		if len(rs) > maxRangesPerCV {
			return store.NVDRow{}, errors.New("nvd: too many ranges in one CVE")
		}
	}
	// The query asked for a product, so an entry without any CPE is incomplete, not "not affected": it is
	// stored as unreadable ("assess"). Only a rejected CVE really has none.
	// The same holds for an entry without a vulnerable flag or criteria.
	noConfig := (entries == 0 || incomplete) && v.VulnStatus != "Rejected"
	if noConfig {
		rs = append(rs, Range{Bad: true})
	}
	js, err := json.Marshal(rs)
	if err != nil {
		return store.NVDRow{}, err
	}
	if rs == nil {
		js = []byte("[]")
	}
	return store.NVDRow{CVE: id, CVSS: cvss, Configs: string(js), Modified: oneLineShort(v.LastModified), NoConfig: noConfig}, nil
}

func oneLineShort(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return exploit.OneLine(s)
}

// nvdCPEParts reads a CPE 2.3 formatted string; ok is false when it is not one.
func nvdCPEParts(c string) (parts []string, ok bool) {
	parts = strings.Split(c, ":")
	return parts, len(parts) == 13 && parts[0] == "cpe" && parts[1] == "2.3"
}

func (m nvdMatch) rng(parts []string) Range {
	rg := Range{StartIncl: m.VersionStartIncluding, StartExcl: m.VersionStartExcluding,
		EndIncl: m.VersionEndIncluding, EndExcl: m.VersionEndExcluding}
	if ver := parts[5]; ver != "*" && ver != "" {
		rg.Exact, rg.Update = ver, parts[6]
	}
	return rg
}

// configRanges returns the vulnerable ranges of one NVD configuration (all
// its nodes) for the asked product.
//
// NVD models hardware as an AND configuration: one node holds the vulnerable
// firmware (cpe:2.3:o:...) with version ranges, another holds the hardware
// (cpe:2.3:h:...) with vulnerable=false ("running on"). For a hardware asset
// (part h) that "running on" entry is the match: the ranges are those of the
// vulnerable entries of the same configuration, named in Via. Ranges of other
// parts that cannot be read give a Bad range, which is "assess", never clean.
// For a firmware or software asset the ranges stay as they were, and HW lists
// the hardware models of the configuration, so an asset that names its
// hardware can tell the configuration apart.
func configRanges(ms []nvdMatch, part, vendor, product string) ([]Range, error) {
	var hw []string // hardware products, "vendor:product", of the configuration
	hwWild := false // a hardware entry without a specific model
	onHW := false   // the asked hardware is a "running on" entry
	for _, m := range ms {
		parts, ok := nvdCPEParts(m.Criteria)
		if !ok || parts[2] != "h" {
			continue
		}
		name := parts[3] + ":" + parts[4]
		if parts[3] == "*" || parts[4] == "*" || parts[3] == "-" || parts[4] == "-" {
			hwWild = true
		} else if !slices.Contains(hw, name) {
			hw = append(hw, name)
		}
		if !m.Vulnerable && part == "h" && parts[3] == vendor && parts[4] == product {
			onHW = true
		}
	}
	if hwWild {
		hw = nil
	}
	var rs []Range
	for _, m := range ms {
		if !m.Vulnerable {
			continue
		}
		parts, ok := nvdCPEParts(m.Criteria)
		if !ok {
			low := strings.ToLower(m.Criteria)
			// not readable: only matters if it looks like our product, or if
			// our hardware is the platform of this configuration
			if onHW || strings.Contains(low, vendor+":") && strings.Contains(low, product) {
				rs = append(rs, Range{Bad: true, Via: viaOf(onHW, nil)})
			}
			continue
		}
		var rg Range
		switch {
		case parts[3] == vendor && parts[4] == product:
			rg = m.rng(parts)
		case onHW && parts[2] != "h":
			rg = m.rng(parts)
			rg.Via = viaOf(true, parts)
		default:
			continue
		}
		if part != "h" {
			rg.HW = strings.Join(hw, ",")
		}
		rs = append(rs, rg)
		if len(rs) > maxRangesPerCV {
			return nil, errors.New("nvd: too many ranges in one CVE")
		}
	}
	return rs, nil
}

func viaOf(on bool, parts []string) string {
	if !on {
		return ""
	}
	if parts == nil {
		return "an unreadable firmware entry"
	}
	return parts[2] + ":" + parts[3] + ":" + parts[4]
}
