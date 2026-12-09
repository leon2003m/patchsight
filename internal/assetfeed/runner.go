package assetfeed

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/feedhttp"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

const (
	downloadTimeout = 2 * time.Minute
	checkEvery      = time.Minute
	retryAfter      = time.Hour // after a failure, at most this long (or Refresh if shorter)
	overlap         = time.Hour // an incremental fetch starts this long before the last success
	paceNoKey       = 6 * time.Second
	paceWithKey     = 700 * time.Millisecond
)

// Runner is the background loop of the external assets. The KEV catalogue is
// downloaded by internal/exploit (one home); this loop adds the NVD data per
// CPE and recomputes the findings of every asset after each round.
type Runner struct {
	Store     *store.Store
	NVDURL    string // "" = NVD off
	APIKey    secret.Secret
	Refresh   time.Duration
	AllowHTTP bool // lab/test only
	Log       *slog.Logger
	HTTP      *http.Client     // nil = a default client
	Now       func() time.Time // nil = time.Now
	// Sleep waits between NVD requests (nil = a context-aware timer).
	Sleep func(context.Context, time.Duration) error
	// Versions reads the version of Zabbix assets from their items, at most
	// every VersionEvery (nil = no Zabbix assets).
	// CSAF are the vendor CSAF providers; empty = no CSAF request is ever made.
	CSAF          []CSAFProvider
	CSAFRefresh   time.Duration // 0 = Refresh
	CSAFAllowHTTP bool          // lab/test only
	Versions      *VersionReader
	VersionEvery  time.Duration
	lastVersions  time.Time
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return feedhttp.Client(downloadTimeout, r.AllowHTTP, false)
}

func (r *Runner) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run does one round at once and then one every minute (a round fetches only
// what is due).
func (r *Runner) Run(ctx context.Context) {
	for {
		r.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// CPEKey is the key of an asset's NVD data: part:vendor:product.
func CPEKey(a store.AssetRow) string {
	part := a.CPEPart
	if part == "" {
		part = "a"
	}
	return part + ":" + a.CPEVendor + ":" + a.CPEProduct
}

// UsesNVD reports whether the asset is matched against NVD (SaaS: KEV only).
func UsesNVD(a store.AssetRow) bool { return a.Kind != "saas" }

// Once fetches the NVD data that is due, then recomputes all findings. A failed
// fetch keeps the cached data; the findings are recomputed from what is stored.
func (r *Runner) Once(ctx context.Context) {
	if r.Versions != nil && (r.lastVersions.IsZero() || r.now().Sub(r.lastVersions) >= r.VersionEvery) {
		r.lastVersions = r.now()
		r.Versions.Poll(ctx)
	}
	if r.NVDURL != "" {
		r.fetchDue(ctx)
	}
	r.fetchCSAF(ctx)
	if ctx.Err() != nil {
		return
	}
	if err := r.Recompute(ctx); err != nil && ctx.Err() == nil {
		r.Log.Error("recompute asset findings", "err", err)
	}
	// A review that fell due is queued for the chat (once per review).
	if _, err := r.Store.QueueReviewDue(ctx); err != nil && ctx.Err() == nil {
		r.Log.Error("queue asset review due", "err", err)
	}
}

func (r *Runner) fetchDue(ctx context.Context) {
	assets, err := r.Store.ListAssetsScoped(ctx, store.AllScope)
	if err != nil {
		r.Log.Error("list assets for the NVD feed", "err", err)
		return
	}
	states, err := r.Store.AssetFeedStates(ctx, store.AllScope)
	if err != nil {
		r.Log.Error("read asset feed state", "err", err)
		return
	}
	byKey := map[string]store.AssetRow{}
	for _, a := range assets {
		if UsesNVD(a) {
			byKey[CPEKey(a)] = a
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pace := paceNoKey
	if r.APIKey.IsSet() {
		pace = paceWithKey
	}
	requests := 0
	c := &nvdClient{base: r.NVDURL, key: r.APIKey, http: r.client(), allowHTTP: r.AllowHTTP,
		pace: func(ctx context.Context) error {
			requests++
			if requests == 1 {
				return nil
			}
			return r.sleep(ctx, pace)
		}}
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		name := store.FeedPrefixNVD + key
		st, known := states[name]
		if known {
			wait := r.Refresh
			if st.Error != "" {
				wait = min(wait, retryAfter)
			}
			if t, err := time.Parse(time.RFC3339Nano, st.LastTry); err == nil && r.now().Sub(t) < wait {
				continue
			}
		}
		a := byKey[key]
		now := r.now()
		var since time.Time
		if t, err := time.Parse(time.RFC3339Nano, st.LastOK); err == nil && now.Sub(t) < maxIncremental {
			since = t.Add(-overlap)
		}
		rows, err := c.fetch(ctx, a.CPEPart, a.CPEVendor, a.CPEProduct, since, now)
		if err == nil {
			err = r.Store.SaveNVD(ctx, key, rows, since.IsZero())
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.Log.Warn("NVD refresh failed, keeping the last good data", "cpe", key, "err", err)
			if ferr := r.Store.SaveAssetFeedFailure(ctx, name, exploit.OneLine(err.Error())); ferr != nil {
				r.Log.Error("save NVD feed failure", "cpe", key, "err", ferr)
			}
			continue
		}
		r.Log.Info("NVD refreshed", "cpe", key, "cves", len(rows), "incremental", !since.IsZero())
	}
}

// Recompute rewrites the findings of every asset from the stored KEV and NVD data.
func (r *Runner) Recompute(ctx context.Context) error {
	assets, err := r.Store.ListAssetsScoped(ctx, store.AllScope)
	if err != nil {
		return err
	}
	kev, err := r.Store.ListKEV(ctx)
	if err != nil {
		return err
	}
	stale, err := r.Store.StaleUnmanagedAssets(ctx)
	if err != nil {
		return err
	}
	nvdByKey := map[string][]store.NVDRow{}
	csafDocs := map[string][]store.CSAFDoc{}
	now := r.now()
	for _, a := range assets {
		if stale[a.ID] {
			// The path is gone from the hosts: the software is no longer there,
			// so its findings close. The confirmation itself stays.
			if err := r.Store.ReplaceAssetFindings(ctx, a.ID, nil); err != nil {
				return err
			}
			continue
		}
		if a.VersionSource == "zabbix" {
			// The matcher sees only a current, readable item value; anything
			// else is "version unknown" with the reason attached.
			a.VersionSeen, a.VersionNote = EffectiveVersion(a, now)
		}
		var nvd []store.NVDRow
		if UsesNVD(a) {
			k := CPEKey(a)
			rows, ok := nvdByKey[k]
			if !ok {
				if rows, err = r.Store.ListNVD(ctx, k); err != nil {
					return err
				}
				nvdByKey[k] = rows
			}
			nvd = rows
		}
		for _, prov := range a.CSAF {
			if _, ok := csafDocs[prov]; !ok {
				ds, err := r.Store.ListCSAFDocs(ctx, prov)
				if err != nil {
					return err
				}
				csafDocs[prov] = ds
			}
		}
		if err := r.Store.ReplaceAssetFindings(ctx, a.ID, findingsAll(a, kev, nvd, csafDocs)); err != nil {
			return err
		}
	}
	return nil
}

// AssetVersion is the version the matcher uses for an asset ("" = unknown).
func AssetVersion(a store.AssetRow) string {
	switch a.VersionSource {
	case "config":
		return a.Version
	case "zabbix":
		return a.VersionSeen
	}
	return ""
}

// findingsAll is Findings with the cached CSAF documents (by provider name).
func findingsAll(a store.AssetRow, kev []store.KEVRow, nvd []store.NVDRow, csaf map[string][]store.CSAFDoc) []store.AssetFinding {
	version := AssetVersion(a)
	kevSet := make(map[string]bool, len(kev))
	for _, k := range kev {
		kevSet[k.CVE] = true
	}
	var out []store.AssetFinding
	hardware := ""
	if a.HWVendor != "" && a.HWProduct != "" {
		hardware = a.HWVendor + ":" + a.HWProduct
	}
	add := func(c Candidate) {
		c.Hardware = hardware
		res, listed := Decide(version, c)
		if !listed {
			return
		}
		reason := res.Reason
		if version == "" && a.VersionNote != "" {
			reason += " (" + a.VersionNote + ")"
		}
		if a.Kind == "saas" && res.State != store.AssetAssess {
			// The vendor, not us, applies the fix: a SaaS asset is assess until a
			// review says otherwise (a review is the only thing that silences it).
			res.State = store.AssetAssess
			reason += "; SaaS: the vendor applies the fix, review needed"
		}
		if a.CPEPart == "h" {
			reason += hardwareNote(c.Ranges, version)
		}
		out = append(out, store.AssetFinding{AssetID: a.ID, VulnID: c.VulnID, Source: c.Source,
			State: res.State, Severity: res.Severity, KEV: c.KEV, Reason: reason, FeedHash: entryHash(version, c)})
	}
	inNVD := make(map[string]bool, len(nvd))
	for _, n := range nvd {
		rs, err := ParseRanges(n.Configs)
		if err != nil {
			rs = []Range{{Bad: true}} // unreadable cache entry: cannot decide
		}
		if a.CPEPart == "h" && len(rs) == 0 {
			continue // the hardware is in no configuration with a vulnerable entry
		}
		inNVD[n.CVE] = true
		add(Candidate{VulnID: n.CVE, Source: "nvd", KEV: kevSet[n.CVE], CVSS: n.CVSS, Ranges: rs})
	}
	for _, c := range CSAFCandidates(a, csaf, kevSet) {
		inNVD[c.VulnID] = true // the vendor's own statement for this product decides
		add(c)
	}
	for _, k := range kev {
		if inNVD[k.CVE] {
			continue // the NVD entry for this exact CPE decides
		}
		exact, fuzzy := KEVMatch(a, k.Vendor, k.Product)
		if exact || fuzzy {
			add(Candidate{VulnID: k.CVE, Source: "kev", KEV: true, CVSS: -1, Fuzzy: fuzzy})
		}
	}
	slices.SortFunc(out, func(x, y store.AssetFinding) int {
		if x.VulnID != y.VulnID {
			if x.VulnID < y.VulnID {
				return -1
			}
			return 1
		}
		if x.Source < y.Source {
			return -1
		}
		return 1
	})
	return out
}

// hardwareNote tells, for a hardware asset, which firmware entries of the NVD
// configurations the CVE matched through, and when the firmware version is not
// known that the match is not verified.
func hardwareNote(rs []Range, version string) string {
	var via []string
	for _, rg := range rs {
		if rg.Via != "" && !slices.Contains(via, rg.Via) {
			via = append(via, rg.Via)
		}
	}
	note := ""
	if len(via) > 0 {
		note = "; hardware match through the firmware entry " + strings.Join(via, ", ")
	}
	if version == "" {
		note += "; firmware version unknown, so this is not verified"
	}
	return note
}
