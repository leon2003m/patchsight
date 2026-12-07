package web

import (
	"html/template"
	"patchsight/internal/store"
)

// buildSevChart draws one line per severity: the findings of that severity that
// were open at the same time (not stacked; the y axis ends at the largest count
// of one severity). Days must be ascending. Snapshots more than a week apart are
// not joined; a lone snapshot between gaps is a marker. Every snapshot day is a
// link (href may be nil): the hit areas are invisible columns over the plot, and
// the data table below the chart holds the same links for keyboard and touch use.
func buildSevChart(days []store.HistSevDay, what string, href func(day string) template.URL) (fleetChart, []sevLegend) {
	return buildSevChartIn(newFleetChart(), -1, histSevNames, days, what, href)
}
