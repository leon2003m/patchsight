package web

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The charts mark the day a counting rule changed, and say so in a note line.
func TestSevChartMarksRuleChangeDay(t *testing.T) {
	t.Parallel()
	days := []store.HistSevDay{{Day: 1000 * 86400}, {Day: 1001 * 86400}, {Day: 1002 * 86400}, {Day: 1003 * 86400}}
	for i := range days {
		days[i].Sev[0] = 10 + i
	}
	b := &histSevBlock{}
	for k := 0; k < 2; k++ {
		c, _ := buildSevChartIn(newPanelChart(), k, histSevNames, days, "the fleet", nil)
		b.Panels = append(b.Panels, histPanel{Chart: c})
	}
	b.markRules([]store.RuleDay{{Day: 1002, Rule: "x", Note: "a rule changed"}, {Day: 900, Rule: "old", Note: "before the range"}})
	if len(b.Panels[0].Chart.Rules) != 1 || len(b.RuleNotes) != 1 || !strings.Contains(b.RuleNotes[0], "1972-09-29") || strings.Contains(b.RuleNotes[0], "before the range") {
		t.Fatalf("rules %v notes %v", b.Panels[0].Chart.Rules, b.RuleNotes)
	}
}

// The x axis of the CVE timeline ends at the end of the last day and must not be labelled with the next day.
func TestHistChartLastTickIsTheLastDay(t *testing.T) {
	t.Parallel()
	last := int64(1002 * 86400)
	days := []store.HistCVEDay{{Day: 1000 * 86400, Hosts: 1}, {Day: 1001 * 86400, Hosts: 2}, {Day: last, Hosts: 3}}
	c := buildHistChart(days, 1, 0)
	if len(c.XTicks) == 0 {
		t.Fatal("no ticks")
	}
	want := shortDay(last)
	if got := c.XTicks[len(c.XTicks)-1].Label; got != want {
		t.Errorf("last tick %q, want the last day %q", got, want)
	}
}
