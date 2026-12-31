package scalegen

import (
	"context"
	"fmt"
	"time"

	"patchsight/internal/store"
)

// estimateMB is the size estimate of docs/HISTORY-DESIGN.md section 1 for a table
// after months of history: its base size plus MB per month.
func estimateMB(table string, months int) (float64, bool) {
	m := float64(months)
	switch table {
	case "finding_life":
		return 130 + 15*m, true
	case "image_life":
		return 130 + 65*m, true
	case "pkg_changes":
		return 17 * m, true
	case "daily_host_counts":
		return 6 * min(m, 13), true // daily for 13 months, then Mondays only
	}
	return 0, false
}

// ReportHistory runs VerifyHistory and logs the size of every history table
// against the estimate of design section 1. It returns an error when
// VerifyHistory reports a violation.
func ReportHistory(ctx context.Context, st *store.Store, months int, logf func(string, ...any)) error {
	sizes, err := st.HistoryTableSizes(ctx)
	if err != nil {
		return err
	}
	var total, small int64
	logf("history tables after %d months (rows, MB with indexes, design estimate):", months)
	for _, s := range sizes {
		mb := float64(s.Bytes) / (1 << 20)
		est := "-"
		if e, ok := estimateMB(s.Name, months); ok {
			est = fmt.Sprintf("%.0f", e)
		}
		logf("  %-22s %12d rows %9.1f MB   est %s", s.Name, s.Rows, mb, est)
		total += s.Bytes
		switch s.Name {
		case "container_deploy", "host_events", "daily_host_activity", "daily_counts", "image_transitions":
			small += s.Bytes
		}
	}
	logf("  history total %.1f MB; small tables (deploys, events, activity, daily_counts, transitions) %.1f MB, estimate %d MB",
		float64(total)/(1<<20), float64(small)/(1<<20), 2*months)
	t := time.Now()
	bad, err := st.VerifyHistory(ctx)
	if err != nil {
		return err
	}
	logf("VerifyHistory: %d violations in %v", len(bad), time.Since(t).Round(time.Millisecond))
	for _, b := range bad {
		logf("  VIOLATION %s", b)
	}
	if len(bad) > 0 {
		return fmt.Errorf("VerifyHistory: %d violations", len(bad))
	}
	return nil
}
