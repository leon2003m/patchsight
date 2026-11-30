package assetfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	LastModified string `json:"lastModified"`
	Metrics      struct {
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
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
	for page, start := 0, 0; ; page++ {
		if page >= maxPages {
			return nil, errNVDTooMany
		}
		p, err := c.get(ctx, part, vendor, product, start, since, now)
		if err != nil {
			return nil, err
		}
		for _, v := range p.Vulnerabilities {
			row, err := toRow(v.CVE, vendor, product)
			if err != nil {
				return nil, err
			}
			if seen[row.CVE] {
				continue
			}
			seen[row.CVE] = true
			out = append(out, row)
			if len(out) > maxCVEsPerKey {
				return nil, errNVDTooMany
			}
		}
		start += len(p.Vulnerabilities)
		if len(p.Vulnerabilities) == 0 || start >= p.TotalResults {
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
	resp, err := c.http.Do(req)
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
	if err := json.NewDecoder(body).Decode(&p); err != nil {
		return nil, fmt.Errorf("nvd: %w", err)
	}
	if _, err := io.Copy(io.Discard, body); err != nil { // trailing data counts against the cap
		return nil, fmt.Errorf("nvd: %w", err)
	}
	if p.TotalResults < 0 || len(p.Vulnerabilities) > pageSize {
		return nil, errors.New("nvd: unexpected page size")
	}
	return &p, nil
}

// toRow validates one CVE and reduces it to the cached form: the CVSS score and
// the vulnerable ranges of the asked product only.
func toRow(v nvdCVE, vendor, product string) (store.NVDRow, error) {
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
	for _, cfg := range v.Configurations {
		for _, n := range cfg.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				parts := strings.Split(m.Criteria, ":")
				if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" {
					// not readable: only matters if it looks like our product
					if strings.Contains(strings.ToLower(m.Criteria), vendor+":") && strings.Contains(strings.ToLower(m.Criteria), product) {
						rs = append(rs, Range{Bad: true})
					}
					continue
				}
				if parts[3] != vendor || parts[4] != product {
					continue
				}
				rg := Range{StartIncl: m.VersionStartIncluding, StartExcl: m.VersionStartExcluding,
					EndIncl: m.VersionEndIncluding, EndExcl: m.VersionEndExcluding}
				if ver := parts[5]; ver != "*" && ver != "" {
					rg.Exact, rg.Update = ver, parts[6]
				}
				rs = append(rs, rg)
				if len(rs) > maxRangesPerCV {
					return store.NVDRow{}, errors.New("nvd: too many ranges in one CVE")
				}
			}
		}
	}
	js, err := json.Marshal(rs)
	if err != nil {
		return store.NVDRow{}, err
	}
	if rs == nil {
		js = []byte("[]")
	}
	return store.NVDRow{CVE: id, CVSS: cvss, Configs: string(js), Modified: oneLineShort(v.LastModified)}, nil
}

func oneLineShort(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return exploit.OneLine(s)
}
