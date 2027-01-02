package web

import (
	"strings"
	"testing"
)

// The host list leads with the actionable criticals and shows the others as
// separate, linked counts; the column sorts by the actionable count.
func TestHostsCriticalSplitRendering(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	body := do(e.env, "GET", "/hosts", uGViewer, nil).Body.String()
	// bravo-web: one critical with a fix (leak env), so it is actionable
	for _, want := range []string{
		`class="chip chip-crit crit-act" href="/vulns?host=bravo-web&amp;location=host&amp;severity=CRITICAL&amp;fix=available&amp;kernel=active&amp;orphan=none"`,
		`<b>1</b> critical, fixable`,
		`data-sort="1000004"`, // 1 actionable critical, 2 open groups (the third, a no-fix LOW 60 days old, is parked) and 2 findings in images
	} {
		if !strings.Contains(body, want) {
			t.Errorf("hosts page lacks %q", want)
		}
	}
	// alpha hosts have no critical: no critical wording in their row
	i := strings.Index(body, `href="/hosts/alpha-web"`)
	row := body[i : i+strings.Index(body[i:], "</tr>")]
	if strings.Contains(row, "critical") {
		t.Errorf("alpha-web row mentions critical: %s", row)
	}
	// the overview pie splits Critical and links to the filtered lists
	for _, want := range []string{"Critical, fix available", "fix=available"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	if strings.Contains(body, "<strong>0</strong></li>") {
		t.Error("a legend row with a count of zero is shown")
	}
}
