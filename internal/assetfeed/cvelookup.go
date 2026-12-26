package assetfeed

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/secret"
)

// Bounds and timings of the by-CVE lookup (the chat bot).
const (
	cveCacheTTL     = 24 * time.Hour
	cveFailBackoff  = 30 * time.Minute
	maxCVEProducts  = 100
	maxProductRange = 5
	maxRangeRunes   = 80
	maxNameRunes    = 100
)

// CVECacheEntry is the cached NVD answer for one CVE.
type CVECacheEntry struct {
	Found     bool // an entry exists
	FetchedAt time.Time
	Known     bool   // NVD knows the CVE
	Products  string // JSON
	FailedAt  time.Time
}

// CVECache stores NVD answers (the chat bot keeps them in its own state file,
// never in the main database).
type CVECache interface {
	GetCVECache(ctx context.Context, cve string) (CVECacheEntry, error)
	PutCVECache(ctx context.Context, cve string, known bool, productsJSON string) error
	FailCVECache(ctx context.Context, cve string) error
}

// CVEProduct is one product NVD names as vulnerable in a CVE. All text is
// untrusted (it comes from NVD); Ranges are short readable version limits,
// empty when the CVE names the product without a range.
type CVEProduct struct {
	Vendor  string   `json:"Vendor"`
	Product string   `json:"Product"`
	Ranges  []string `json:"Ranges"`
}

// CVEInfo is what NVD says about the software of one CVE.
type CVEInfo struct {
	// Known: NVD has the CVE. Products may still be empty (not analysed yet).
	Known    bool
	Products []CVEProduct
}

// CVELookup fetches the vulnerable products of single CVEs from NVD (the
// [nvd] URL) and caches them in the database: 24h for an answer, 30 minutes
// after a failure, and one request at a time.
type CVELookup struct {
	Cache     CVECache
	URL       string // "" = NVD off
	APIKey    secret.Secret
	AllowHTTP bool
	HTTP      *http.Client
	Now       func() time.Time // nil = time.Now
	// Gap is the pause between two NVD requests (0 = 6s without API key, 700ms with).
	Gap time.Duration

	mu   sync.Mutex
	last time.Time
}

// ErrNVDOff is returned when no NVD URL is configured.
var ErrNVDOff = errors.New("nvd is not configured")

func (l *CVELookup) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Enabled reports whether an NVD URL is configured.
func (l *CVELookup) Enabled() bool { return l != nil && l.URL != "" }

// Lookup returns the products of cve (upper-case id). A fresh cache entry is
// used without a request; after a failure no request is made for 30 minutes.
// When a refresh fails, an older cached answer is still returned.
func (l *CVELookup) Lookup(ctx context.Context, cve string) (CVEInfo, error) {
	if !l.Enabled() {
		return CVEInfo{}, ErrNVDOff
	}
	if !exploit.ValidCVE(cve) {
		return CVEInfo{}, errors.New("nvd: invalid CVE id")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	c, err := l.Cache.GetCVECache(ctx, cve)
	if err != nil {
		return CVEInfo{}, err
	}
	now := l.now()
	hasData := c.Found && !c.FetchedAt.IsZero()
	if hasData && now.Sub(c.FetchedAt) < cveCacheTTL {
		return decodeInfo(c)
	}
	if !c.FailedAt.IsZero() && now.Sub(c.FailedAt) < cveFailBackoff {
		if hasData {
			return decodeInfo(c)
		}
		return CVEInfo{}, errors.New("nvd: recent lookup failed, not retried yet")
	}
	info, err := l.fetch(ctx, cve)
	if err != nil {
		if ctx.Err() != nil {
			return CVEInfo{}, ctx.Err()
		}
		if ferr := l.Cache.FailCVECache(ctx, cve); ferr != nil {
			return CVEInfo{}, ferr
		}
		if hasData {
			return decodeInfo(c)
		}
		return CVEInfo{}, err
	}
	js, err := json.Marshal(info.Products)
	if err != nil {
		return CVEInfo{}, err
	}
	if err := l.Cache.PutCVECache(ctx, cve, info.Known, string(js)); err != nil {
		return CVEInfo{}, err
	}
	return info, nil
}

func decodeInfo(c CVECacheEntry) (CVEInfo, error) {
	info := CVEInfo{Known: c.Known}
	if err := json.Unmarshal([]byte(c.Products), &info.Products); err != nil {
		return CVEInfo{}, errors.New("nvd: unreadable cache entry")
	}
	return info, nil
}

func (l *CVELookup) fetch(ctx context.Context, cve string) (CVEInfo, error) {
	gap := l.Gap
	if gap == 0 {
		gap = paceNoKey
		if l.APIKey.IsSet() {
			gap = paceWithKey
		}
	}
	if !l.last.IsZero() {
		if wait := gap - time.Since(l.last); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return CVEInfo{}, ctx.Err()
			case <-t.C:
			}
		}
	}
	l.last = time.Now()
	hc := l.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c := &nvdClient{base: l.URL, key: l.APIKey, http: hc, allowHTTP: l.AllowHTTP}
	p, err := c.getCVE(ctx, cve)
	if err != nil {
		return CVEInfo{}, err
	}
	for _, v := range p.Vulnerabilities {
		if !strings.EqualFold(v.CVE.ID, cve) {
			continue
		}
		return CVEInfo{Known: true, Products: productsOf(v.CVE)}, nil
	}
	return CVEInfo{}, nil
}

// productsOf lists the distinct vulnerable products of a CVE (application and
// OS CPEs; hardware is kept too, matching is by name only).
func productsOf(v nvdCVE) []CVEProduct {
	type key struct{ vendor, product string }
	by := map[key]*CVEProduct{}
	for _, cfg := range v.Configurations {
		for _, n := range cfg.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				parts := strings.Split(m.Criteria, ":")
				if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" || parts[4] == "" || parts[4] == "*" {
					continue
				}
				k := key{cpeText(parts[3]), cpeText(parts[4])}
				p := by[k]
				if p == nil {
					if len(by) >= maxCVEProducts {
						continue
					}
					p = &CVEProduct{Vendor: k.vendor, Product: k.product}
					by[k] = p
				}
				if r := rangeText(parts[5], m.VersionStartIncluding, m.VersionStartExcluding, m.VersionEndIncluding, m.VersionEndExcluding); r != "" &&
					len(p.Ranges) < maxProductRange {
					dup := false
					for _, e := range p.Ranges {
						dup = dup || e == r
					}
					if !dup {
						p.Ranges = append(p.Ranges, r)
					}
				}
			}
		}
	}
	out := make([]CVEProduct, 0, len(by))
	for _, p := range by {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(x, y CVEProduct) int {
		return cmp.Or(cmp.Compare(x.Product, y.Product), cmp.Compare(x.Vendor, y.Vendor))
	})
	return out
}

// cpeText undoes the CPE escaping of a name and bounds it.
func cpeText(s string) string {
	s = strings.ReplaceAll(s, `\`, "")
	return plainShort(s, maxNameRunes)
}

func rangeText(exact, si, se, ei, ee string) string {
	var parts []string
	if si != "" {
		parts = append(parts, ">= "+si)
	}
	if se != "" {
		parts = append(parts, "> "+se)
	}
	if ei != "" {
		parts = append(parts, "<= "+ei)
	}
	if ee != "" {
		parts = append(parts, "< "+ee)
	}
	if len(parts) == 0 && exact != "*" && exact != "-" && exact != "" {
		parts = append(parts, "= "+exact)
	}
	return plainShort(strings.Join(parts, " "), maxRangeRunes)
}

func plainShort(s string, n int) string {
	s = exploit.OneLine(strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}
