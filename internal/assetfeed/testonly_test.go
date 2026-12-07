package assetfeed

import (
	"patchsight/internal/store"
	"time"
)

// Findings computes the findings of one asset from the KEV catalogue and the
// NVD rows of its CPE (nil for a SaaS asset). Pure: no database, no clock.
func Findings(a store.AssetRow, kev []store.KEVRow, nvd []store.NVDRow) []store.AssetFinding {
	return findingsAll(a, kev, nvd, nil)
}

// Summarize joins assets, findings and feed states. nvdOn tells whether an NVD
// URL is configured: without it the NVD feed of a non-SaaS asset is missing
// (never fetched), so the asset is never shown as current.
func Summarize(assets []store.AssetRow, findings []store.AssetFinding, feeds map[string]store.FeedState, nvdOn bool, now time.Time) ([]AssetView, Overview) {
	return SummarizeWith(assets, findings, feeds, nvdOn, nil, now)
}
