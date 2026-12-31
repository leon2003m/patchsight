package assetfeed

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/feedhttp"
	"patchsight/internal/store"
)

// Bounds of the CSAF fetch.
const (
	maxMetadataBytes = 1 << 20
	maxIndexBytes    = 16 << 20
	maxDocBytes      = 16 << 20
	maxIndexEntries  = 100_000
	maxDocsPerRound  = 400 // new or changed documents read per round; the rest next round
	paceCSAF         = 200 * time.Millisecond
)

// CSAFProvider is one vendor feed (see config.CSAFProvider).
type CSAFProvider struct {
	Name       string
	URL        string // provider-metadata.json
	MirrorURL  string // fetched instead of URL when set
	WindowDays int    // only documents changed within this many days
}

var csafPathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\.json$`)

// AssetKeys returns the CSAF match keys of an asset: its CPE vendor:product and
// the product ids it names.
func AssetKeys(a store.AssetRow) []string {
	ks := make([]string, 1, 1+len(a.CSAFProducts))
	ks[0] = "cpe:" + strings.ToLower(a.CPEVendor) + ":" + strings.ToLower(a.CPEProduct)
	for _, id := range a.CSAFProducts {
		ks = append(ks, "pid:"+id)
	}
	return ks
}

// csafScope identifies the set of keys documents were reduced for.
func csafScope(keys map[string]bool) string {
	l := make([]string, 0, len(keys))
	for k := range keys {
		l = append(l, k)
	}
	sort.Strings(l)
	h := sha256.Sum256([]byte(strings.Join(l, "\n")))
	return hex.EncodeToString(h[:8])
}

func (r *Runner) csafClient() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return feedhttp.Client(downloadTimeout, r.CSAFAllowHTTP, true)
}

func (r *Runner) csafGet(ctx context.Context, u string, max int64) ([]byte, error) {
	pu, err := url.Parse(u)
	if err != nil || pu.Host == "" || pu.User != nil || (pu.Scheme != "https" && !(pu.Scheme == "http" && r.CSAFAllowHTTP)) {
		return nil, errors.New("URL is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pu.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "patchsight")
	resp, err := r.csafClient().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	body, err := exploit.OpenFeed(resp.Body, max)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(body)
}

// fetchCSAF refreshes the providers that are due and that at least one asset
// names. With no provider configured it makes no request at all.
func (r *Runner) fetchCSAF(ctx context.Context) {
	if len(r.CSAF) == 0 {
		return
	}
	assets, err := r.Store.ListAssetsScoped(ctx, store.AllScope)
	if err != nil {
		r.Log.Error("list assets for the CSAF feeds", "err", err)
		return
	}
	states, err := r.Store.AssetFeedStates(ctx, store.AllScope)
	if err != nil {
		r.Log.Error("read asset feed state", "err", err)
		return
	}
	refresh := r.CSAFRefresh
	if refresh <= 0 {
		refresh = r.Refresh
	}
	for _, p := range r.CSAF {
		keys := map[string]bool{}
		for _, a := range assets {
			if slices.Contains(a.CSAF, p.Name) {
				for _, k := range AssetKeys(a) {
					keys[k] = true
				}
			}
		}
		if len(keys) == 0 {
			continue // no asset uses this provider
		}
		if ctx.Err() != nil {
			return
		}
		name := store.FeedPrefixCSAF + p.Name
		if st, known := states[name]; known {
			wait := refresh
			if st.Error != "" {
				wait = min(wait, retryAfter)
			}
			if t, err := time.Parse(time.RFC3339Nano, st.LastTry); err == nil && r.now().Sub(t) < wait {
				continue
			}
		}
		r.refreshCSAF(ctx, p, keys)
	}
}

func (r *Runner) refreshCSAF(ctx context.Context, p CSAFProvider, keys map[string]bool) {
	docs, keep, complete, err := r.readCSAF(ctx, p, keys)
	if ctx.Err() != nil {
		return
	}
	msg := ""
	if err != nil {
		msg = exploit.OneLine(err.Error())
		r.Log.Warn("CSAF refresh failed, keeping the last good data", "provider", p.Name, "err", msg)
		if len(docs) == 0 {
			if ferr := r.Store.SaveAssetFeedFailure(ctx, store.FeedPrefixCSAF+p.Name, msg); ferr != nil {
				r.Log.Error("save CSAF feed failure", "provider", p.Name, "err", ferr)
			}
			return
		}
	} else if !complete {
		msg = "catching up: more documents are due than one round reads"
	}
	if serr := r.Store.SaveCSAF(ctx, p.Name, docs, keep, complete && err == nil, msg); serr != nil {
		r.Log.Error("save CSAF documents", "provider", p.Name, "err", serr)
		return
	}
	if err == nil {
		r.Log.Info("CSAF refreshed", "provider", p.Name, "read", len(docs), "complete", complete)
	}
}

// rebase makes a URL the metadata names usable: https only, and on the host of
// the metadata that was actually fetched (the mirror's host when a mirror is
// set: the document path is kept, scheme and host are the mirror's).
func rebase(raw string, base *url.URL, mirror bool, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("metadata names an unusable URL")
	}
	if mirror {
		u.Scheme, u.Host = base.Scheme, base.Host
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP) {
		return nil, errors.New("metadata names a non-https URL")
	}
	if u.Host != base.Host {
		return nil, errors.New("metadata names another host than the provider URL (use mirror_url)")
	}
	return u, nil
}

type csafMetadata struct {
	MetadataVersion string `json:"metadata_version"`
	Distributions   []struct {
		DirectoryURL string `json:"directory_url"`
	} `json:"distributions"`
}

// ParseProviderMetadata reads provider-metadata.json and returns the directory
// URL of the first distribution, checked against the host of the fetched URL.
func ParseProviderMetadata(data []byte, base *url.URL, mirror, allowHTTP bool) (*url.URL, error) {
	var m csafMetadata
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("provider metadata: %w", err)
	}
	if m.MetadataVersion != "2.0" {
		return nil, errors.New("provider metadata: not metadata_version 2.0")
	}
	var lastErr error = errors.New("provider metadata: no directory_url")
	for _, d := range m.Distributions {
		if d.DirectoryURL == "" {
			continue
		}
		u, err := rebase(d.DirectoryURL, base, mirror, allowHTTP)
		if err != nil {
			lastErr = fmt.Errorf("provider metadata: %w", err)
			continue
		}
		u.Path = strings.TrimRight(u.Path, "/")
		return u, nil
	}
	return nil, lastErr
}

type csafIndexEntry struct {
	Path string
	Time time.Time
}

// ParseChanges reads changes.csv ("path","timestamp" per line), drops entries
// older than since and unsafe paths, and returns the rest newest first.
func ParseChanges(data []byte, since time.Time) ([]csafIndexEntry, error) {
	cr := csv.NewReader(strings.NewReader(string(data)))
	cr.FieldsPerRecord = -1
	var out []csafIndexEntry
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("changes.csv: %w", err)
		}
		if len(rec) < 2 {
			continue
		}
		path, ts := strings.TrimSpace(rec[0]), strings.TrimSpace(rec[1])
		t, terr := time.Parse(time.RFC3339, ts)
		if terr != nil || !csafPathRe.MatchString(path) || strings.Contains(path, "..") || strings.Contains(path, "//") {
			continue // a bad line is skipped; a missing document is caught by the next full read
		}
		if t.Before(since) {
			continue
		}
		out = append(out, csafIndexEntry{path, t})
		if len(out) > maxIndexEntries {
			return nil, errors.New("changes.csv: too many entries")
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// readCSAF reads what is due from one provider. docs are the documents read
// (also on a partial failure), keep the paths the provider lists, complete says
// that every listed document is cached for the current key scope.
func (r *Runner) readCSAF(ctx context.Context, p CSAFProvider, keys map[string]bool) (docs []store.CSAFDoc, keep []string, complete bool, err error) {
	metaURL := p.URL
	if p.MirrorURL != "" {
		metaURL = p.MirrorURL
	}
	base, perr := url.Parse(metaURL)
	if perr != nil {
		return nil, nil, false, errors.New("provider URL is invalid")
	}
	raw, err := r.csafGet(ctx, metaURL, maxMetadataBytes)
	if err != nil {
		return nil, nil, false, fmt.Errorf("provider metadata: %w", err)
	}
	dir, err := ParseProviderMetadata(raw, base, p.MirrorURL != "", r.CSAFAllowHTTP)
	if err != nil {
		return nil, nil, false, err
	}
	idx, err := r.csafGet(ctx, dir.String()+"/changes.csv", maxIndexBytes)
	if err != nil {
		return nil, nil, false, fmt.Errorf("changes.csv: %w", err)
	}
	window := time.Duration(p.WindowDays) * 24 * time.Hour
	entries, err := ParseChanges(idx, r.now().Add(-window))
	if err != nil {
		return nil, nil, false, err
	}
	cached, err := r.Store.ListCSAFDocs(ctx, p.Name)
	if err != nil {
		return nil, nil, false, err
	}
	have := map[string]store.CSAFDoc{}
	for _, d := range cached {
		have[d.Path] = d
	}
	scope := csafScope(keys)
	for _, e := range entries {
		keep = append(keep, e.Path)
	}
	if keep == nil {
		keep = []string{}
	}
	read, failed := 0, 0
	firstErr := ""
	pending := 0
	for _, e := range entries {
		mod := e.Time.UTC().Format(time.RFC3339)
		if c, ok := have[e.Path]; ok && c.Modified == mod && c.Scope == scope {
			continue
		}
		if read >= maxDocsPerRound {
			pending++
			continue
		}
		if ctx.Err() != nil {
			return docs, keep, false, ctx.Err()
		}
		if read > 0 {
			if err := r.sleep(ctx, paceCSAF); err != nil {
				return docs, keep, false, err
			}
		}
		read++
		body, gerr := r.csafGet(ctx, dir.String()+"/"+e.Path, maxDocBytes)
		var ms []CSAFMatch
		if gerr == nil {
			ms, gerr = parseCSAFDoc(body, keys)
		}
		if gerr != nil {
			failed++
			if firstErr == "" {
				firstErr = e.Path + ": " + exploit.OneLine(gerr.Error())
			}
			continue // not stored: it is read again next round, and the feed does not count as current
		}
		data := ""
		if len(ms) > 0 {
			b, merr := json.Marshal(ms)
			if merr != nil {
				failed++
				if firstErr == "" {
					firstErr = e.Path + ": " + exploit.OneLine(merr.Error())
				}
				continue // not stored, like an unreadable document: read again next round
			}
			data = string(b)
		}
		docs = append(docs, store.CSAFDoc{Provider: p.Name, Path: e.Path, Modified: mod, Scope: scope, Data: data})
	}
	if failed > 0 {
		return docs, keep, false, fmt.Errorf("%d document(s) could not be read, first: %s", failed, firstErr)
	}
	return docs, keep, pending == 0, nil
}

// CSAFCandidates returns, for one asset, the CSAF candidates per CVE from the
// cached documents of the providers it names. docs maps provider name to its
// cached documents.
func CSAFCandidates(a store.AssetRow, docs map[string][]store.CSAFDoc, kevSet map[string]bool) []Candidate {
	keys := map[string]bool{}
	for _, k := range AssetKeys(a) {
		keys[k] = true
	}
	// Kept on purpose: the candidates per provider (order) are only known inside the loop, so
	// there is no size to reserve here (prealloc).
	var out []Candidate //nolint:prealloc // size unknown, see comment above
	for _, prov := range a.CSAF {
		byCVE := map[string]*Candidate{}
		noRange := map[string]bool{}
		var order []string
		for _, d := range docs[prov] {
			if d.Data == "" {
				continue
			}
			var ms []CSAFMatch
			if err := json.Unmarshal([]byte(d.Data), &ms); err != nil {
				continue // our own cache entry is corrupt: it is rewritten when the scope changes or the document changes
			}
			for _, m := range ms {
				if !keys[m.Key] || !exploit.ValidCVE(m.CVE) {
					continue
				}
				c, ok := byCVE[m.CVE]
				if !ok {
					c = &Candidate{VulnID: m.CVE, Source: "csaf:" + prov, KEV: kevSet[m.CVE], CVSS: -1}
					byCVE[m.CVE] = c
					order = append(order, m.CVE)
				}
				c.CVSS = max(c.CVSS, m.CVSS)
				c.Ranges = append(c.Ranges, m.Ranges...)
				if len(m.Ranges) == 0 {
					noRange[m.CVE] = true
				}
			}
		}
		sort.Strings(order)
		for _, id := range order {
			c := *byCVE[id]
			if noRange[id] && len(c.Ranges) > 0 {
				c.Ranges = append(c.Ranges, Range{Bad: true}) // one document gave no version data: cannot decide
			}
			out = append(out, c)
		}
	}
	return out
}
