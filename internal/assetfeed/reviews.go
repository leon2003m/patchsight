package assetfeed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"patchsight/internal/store"
)

// entryHash is the feed hash of one finding: a hash of everything the decision
// was made from (source, KEV flag, score, the version ranges, the fuzzy flag)
// and of the version of the asset. When any of it changes, a review made on the
// old data no longer silences the CVE, so a new KEV listing, a new range, or a
// version change brings the CVE back. A change of the asset's version also
// counts: the reasoning of a review ("we run 2.1") may no longer hold.
func entryHash(version string, c Candidate) string {
	b, err := json.Marshal(struct {
		V      string  `json:"V"`
		Source string  `json:"Source"`
		KEV    bool    `json:"KEV"`
		CVSS   float64 `json:"CVSS"`
		Ranges []Range `json:"Ranges"`
		Fuzzy  bool    `json:"Fuzzy"`
	}{version, c.Source, c.KEV, c.CVSS, c.Ranges, c.Fuzzy})
	if err != nil {
		return "" // cannot happen for finite scores; an empty hash never matches a stored review, so the CVE shows again
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// FindingView is a finding together with its latest review.
type FindingView struct {
	store.AssetFinding
	// Review is the newest review of this CVE on the asset (nil = none).
	Review *store.AssetReview
	// Silenced: the review says not_affected or mitigated and the feed entry is
	// the one the reviewer saw. A silenced finding raises no alert and is not
	// counted in Affected or Assess.
	Silenced bool
	// Outdated: there is a review, but the feed entry (or the version) changed
	// since, so it no longer counts. The state is the matcher's again.
	Outdated bool
}

// silencing verdicts: the others (affected, ack) never quiet a finding.
func silences(verdict string) bool {
	return verdict == store.ReviewNotAffected || verdict == store.ReviewMitigated
}

// ApplyReviews adds the reviews to views made by SummarizeWith: per finding
// whether it is silenced or outdated, the review_due and version_unknown flags,
// and the counts, which leave out silenced findings. A CVE with several
// finding rows (sources) counts once, at its worst state.
func ApplyReviews(views []AssetView, ov Overview, reviews []store.AssetReview, now time.Time) ([]AssetView, Overview) {
	by := map[string]map[string]*store.AssetReview{}
	for i := range reviews {
		r := &reviews[i]
		if by[r.AssetID] == nil {
			by[r.AssetID] = map[string]*store.AssetReview{}
		}
		by[r.AssetID][r.VulnID] = r // the list holds the newest per (asset, CVE)
	}
	ov.Affected, ov.Assess, ov.ReviewDue, ov.VersionUnknown = 0, 0, 0, 0
	for i := range views {
		v := &views[i]
		mine := by[v.Asset.ID]
		v.LastReview = mine[""]
		last := ""
		if v.LastReview != nil {
			last = v.LastReview.At
		}
		// A confirmation of unmanaged software has no review timer: the admin
		// who confirmed it is the review. A firmware mirror asset has none either: the host's own firmware version moves it.
		v.ReviewDue = v.Asset.Kind != store.UnmanagedAssetKind && v.Asset.Kind != store.FirmwareAssetKind && v.Asset.Kind != store.ModuleAssetKind && store.ReviewDue(last, v.Asset.ReviewDays, now)
		// A SaaS asset has no version by design (the vendor patches it). Every other asset
		// without a usable version, set or not, counts: the matcher then lists CVEs to assess.
		v.VersionUnknown = v.Asset.Kind != "saas" && !VersionUsable(v.Version)
		// the hash of a CVE covers all its source rows, in source order
		rows := map[string][]store.AssetFinding{}
		for _, f := range v.Findings {
			rows[f.VulnID] = append(rows[f.VulnID], f)
		}
		hash := map[string]string{}
		for id, fs := range rows {
			slices.SortFunc(fs, func(a, b store.AssetFinding) int {
				switch {
				case a.Source < b.Source:
					return -1
				case a.Source > b.Source:
					return 1
				}
				return 0
			})
			hash[id] = store.CombineFeedHash(fs)
		}
		v.Items = v.Items[:0]
		v.Affected, v.Assess, v.Info, v.Silenced = 0, 0, 0, 0
		worst := map[string]string{} // CVE -> worst unsilenced state
		silenced := map[string]bool{}
		for _, f := range v.Findings {
			it := FindingView{AssetFinding: f}
			if r := mine[f.VulnID]; r != nil && f.VulnID != "" {
				it.Review = r
				it.Outdated = r.FeedHash != hash[f.VulnID]
				it.Silenced = !it.Outdated && silences(r.Verdict)
			}
			v.Items = append(v.Items, it)
			if it.Silenced {
				silenced[f.VulnID] = true
				continue
			}
			if rank(f.State) > rank(worst[f.VulnID]) {
				worst[f.VulnID] = f.State
			}
		}
		for id, st := range worst {
			if silenced[id] {
				continue
			}
			switch st {
			case store.AssetAffected:
				v.Affected++
			case store.AssetAssess:
				v.Assess++
			default:
				v.Info++
			}
		}
		v.Silenced = len(silenced)
		ov.Affected += v.Affected
		ov.Assess += v.Assess
		if v.ReviewDue {
			ov.ReviewDue++
		}
		if v.VersionUnknown {
			ov.VersionUnknown++
		}
	}
	return views, ov
}

func rank(state string) int {
	switch state {
	case store.AssetAffected:
		return 3
	case store.AssetAssess:
		return 2
	case store.AssetInfo:
		return 1
	}
	return 0
}

// SummarizeReviewed is SummarizeWith plus ApplyReviews.
func SummarizeReviewed(assets []store.AssetRow, findings []store.AssetFinding, reviews []store.AssetReview,
	feeds map[string]store.FeedState, nvdOn bool, csafOn map[string]bool, now time.Time) ([]AssetView, Overview) {
	views, ov := SummarizeWith(assets, findings, feeds, nvdOn, csafOn, now)
	return ApplyReviews(views, ov, reviews, now)
}

// Counts are the numbers the status API and the front page show.
type Counts struct {
	Affected, Assess, ReviewDue, VersionUnknown int
	// FeedsStale counts the distinct stale (or never fetched) feeds of the assets.
	FeedsStale int
	// Assets is the number of assets counted.
	Assets int
}

// CountSource is the part of the store that Overview needs; every read is
// scoped.
type CountSource interface {
	ListAssetsScoped(ctx context.Context, sc store.Scope) ([]store.AssetRow, error)
	ListAssetFindingsScoped(ctx context.Context, sc store.Scope) ([]store.AssetFinding, error)
	LatestAssetReviewsScoped(ctx context.Context, sc store.Scope) ([]store.AssetReview, error)
	AssetFeedStates(ctx context.Context, sc store.Scope) (map[string]store.FeedState, error)
}

// CountsFor reads the assets in sc and counts what needs attention.
func CountsFor(ctx context.Context, src CountSource, sc store.Scope, nvdOn bool, csafOn map[string]bool, now time.Time) (Counts, error) {
	assets, err := src.ListAssetsScoped(ctx, sc)
	if err != nil {
		return Counts{}, err
	}
	findings, err := src.ListAssetFindingsScoped(ctx, sc)
	if err != nil {
		return Counts{}, err
	}
	reviews, err := src.LatestAssetReviewsScoped(ctx, sc)
	if err != nil {
		return Counts{}, err
	}
	feeds, err := src.AssetFeedStates(ctx, sc)
	if err != nil {
		return Counts{}, err
	}
	_, ov := SummarizeReviewed(assets, findings, reviews, feeds, nvdOn, csafOn, now)
	return Counts{Affected: ov.Affected, Assess: ov.Assess, ReviewDue: ov.ReviewDue, VersionUnknown: ov.VersionUnknown,
		FeedsStale: len(ov.StaleFeeds), Assets: len(assets)}, nil
}
