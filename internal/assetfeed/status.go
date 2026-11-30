package assetfeed

import (
	"sort"
	"strings"
	"time"

	"patchsight/internal/store"
)

// StaleAfter: a feed whose last success is older than this makes every asset
// that uses it show "feed stale".
const StaleAfter = 48 * time.Hour

// FeedInfo is one feed an asset depends on.
type FeedInfo struct {
	Name   string // "kev", "nvd <cpe key>" or "csaf <provider>"
	LastOK string // RFC3339, "" = never succeeded
	Date   string // date of the data (KEV release, NVD last success)
	Error  string // of the last attempt
	Stale  bool   // older than StaleAfter, or never fetched
	Never  bool   // never fetched
}

// AssetView is one asset with its findings and feed state, ready to show.
type AssetView struct {
	Asset    store.AssetRow
	Findings []store.AssetFinding
	Feeds    []FeedInfo
	// Stale: at least one feed the asset uses is stale or was never fetched.
	Stale bool
	// NotChecked: none of its feeds was ever fetched.
	NotChecked bool
	// AsOf is the date of the oldest feed data used ("" = not checked).
	AsOf string
	// Version is the version the matcher uses ("" = unknown). For a Zabbix
	// asset VersionNote says why it is unknown (stale item, regex miss, ...)
	// and ItemAge how old the item value is.
	Version, VersionNote, ItemAge string
	Affected, Assess, Info        int
	// Filled by ApplyReviews. Items are the findings with their latest review;
	// Silenced counts CVEs a valid review quiets (not in Affected/Assess/Info).
	Items    []FindingView
	Silenced int
	// ReviewDue: the last asset-level review is older than review_days, or
	// there is none. LastReview is that review (nil = never).
	ReviewDue  bool
	LastReview *store.AssetReview
	// VersionUnknown: a Zabbix asset with no usable current version.
	VersionUnknown bool
}

// Overview counts what the page and the status show next to the assets.
type Overview struct {
	StaleFeeds []FeedInfo // distinct stale feeds of the listed assets
	Affected   int
	Assess     int
	Stale      int // assets with a stale or missing feed
	// Filled by ApplyReviews.
	ReviewDue      int // assets whose review is due
	VersionUnknown int // Zabbix assets without a usable version
}

// Summarize joins assets, findings and feed states. nvdOn tells whether an NVD
// URL is configured: without it the NVD feed of a non-SaaS asset is missing
// (never fetched), so the asset is never shown as current.
func Summarize(assets []store.AssetRow, findings []store.AssetFinding, feeds map[string]store.FeedState, nvdOn bool, now time.Time) ([]AssetView, Overview) {
	return SummarizeWith(assets, findings, feeds, nvdOn, nil, now)
}

// SummarizeWith is Summarize that also knows which CSAF providers are
// configured (by name). A provider an asset names but that is not configured
// shows as a feed that was never fetched, so the asset is never shown current.
func SummarizeWith(assets []store.AssetRow, findings []store.AssetFinding, feeds map[string]store.FeedState, nvdOn bool, csafOn map[string]bool, now time.Time) ([]AssetView, Overview) {
	by := map[string][]store.AssetFinding{}
	for _, f := range findings {
		by[f.AssetID] = append(by[f.AssetID], f)
	}
	var ov Overview
	seenStale := map[string]bool{}
	views := make([]AssetView, 0, len(assets))
	for _, a := range assets {
		v := AssetView{Asset: a, Findings: by[a.ID]}
		v.Version, v.VersionNote = EffectiveVersion(a, now)
		if a.VersionSource == "zabbix" {
			v.ItemAge = ItemAge(a, now)
		}
		v.Feeds = append(v.Feeds, feedInfo("kev", feeds, true, now))
		if UsesNVD(a) {
			v.Feeds = append(v.Feeds, feedInfo("nvd "+CPEKey(a), feeds, nvdOn, now))
		}
		v.NotChecked = true
		for _, n := range a.CSAF {
			v.Feeds = append(v.Feeds, feedInfo("csaf "+n, feeds, csafOn[n], now))
		}
		for _, f := range v.Feeds {
			if f.Stale {
				v.Stale = true
				if !seenStale[f.Name] {
					seenStale[f.Name] = true
					ov.StaleFeeds = append(ov.StaleFeeds, f)
				}
			}
			if !f.Never {
				v.NotChecked = false
				if v.AsOf == "" || f.Date < v.AsOf {
					v.AsOf = f.Date
				}
			}
		}
		for _, f := range v.Findings {
			switch f.State {
			case store.AssetAffected:
				v.Affected++
			case store.AssetAssess:
				v.Assess++
			default:
				v.Info++
			}
		}
		ov.Affected += v.Affected
		ov.Assess += v.Assess
		if v.Stale {
			ov.Stale++
		}
		views = append(views, v)
	}
	sort.Slice(ov.StaleFeeds, func(i, j int) bool { return ov.StaleFeeds[i].Name < ov.StaleFeeds[j].Name })
	return views, ov
}

// feedInfo reads one feed. key is the feed name in the state map: "kev" or
// "nvd:<cpe key>" (the display name has a space instead of the colon).
func feedInfo(display string, feeds map[string]store.FeedState, configured bool, now time.Time) FeedInfo {
	key := display
	switch {
	case strings.HasPrefix(display, "nvd "):
		key = store.FeedPrefixNVD + display[4:]
	case strings.HasPrefix(display, "csaf "):
		key = store.FeedPrefixCSAF + display[5:]
	}
	fi := FeedInfo{Name: display}
	st, ok := feeds[key]
	if ok {
		fi.Error = st.Error
	}
	if !configured {
		fi.Never, fi.Stale = true, true
		fi.Error = "not configured"
		return fi
	}
	if !ok || st.LastOK == "" {
		fi.Never, fi.Stale = true, true
		return fi
	}
	fi.LastOK, fi.Date = st.LastOK, st.DataDate
	if fi.Date == "" && len(st.LastOK) >= 10 {
		fi.Date = st.LastOK[:10]
	}
	if t, err := time.Parse(time.RFC3339Nano, st.LastOK); err != nil || now.Sub(t) > StaleAfter {
		fi.Stale = true
	}
	return fi
}
