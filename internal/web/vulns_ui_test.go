package web

import (
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The "assess on several hosts" link only makes sense for a CVE on more than one host.
func TestVulnsAssessSeveralHostsOnlyWhenManyHosts(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	host := regexp.MustCompile(`href="/hosts/([^"/]+)"`).FindStringSubmatch(vulnsBody(e, "/vulns?view=findings"))
	if host == nil {
		t.Fatal("no host in the findings view")
	}
	for _, path := range []string{"/vulns", "/vulns?host=" + host[1]} {
		checkAssessLink(t, vulnsBody(e, path))
	}
}

func checkAssessLink(t *testing.T, b string) {
	t.Helper()
	rows := regexp.MustCompile(`(?s)<tr>\s*<td class="mono vid">.*?</tr>`).FindAllString(b, -1)
	if len(rows) == 0 {
		t.Fatal("no CVE rows")
	}
	hostsRE := regexp.MustCompile(`(?s)<td class="why">.*?</td>\s*<td>(\d+)</td>`)
	var many, one int
	for _, r := range rows {
		m := hostsRE.FindStringSubmatch(r)
		if m == nil {
			t.Fatalf("no hosts cell: %s", r)
		}
		has := strings.Contains(r, "assess on several hosts")
		if m[1] == "1" {
			one++
			if has {
				t.Errorf("link shown for a CVE on one host: %s", r)
			}
		} else {
			many++
			if !has {
				t.Errorf("link missing for a CVE on %s hosts: %s", m[1], r)
			}
		}
	}
	t.Logf("%d rows with many hosts, %d with one", many, one)
	_ = one
}

// Every CVE id of the findings view is a link, the why-now chips are plain words and
// the display labels of the tiers are one English word each (stored values are unchanged).
func TestVulnsFindingsViewLinksAndChips(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	b := vulnsBody(e, "/vulns?view=findings")
	for _, r := range regexp.MustCompile(`(?s)<tr>\s*<td class="mono vid">(.*?)</td>`).FindAllStringSubmatch(b, -1) {
		if !regexp.MustCompile(`^<a href="[^"]+"[^>]*>CVE-[^<]+</a>`).MatchString(r[1]) {
			t.Errorf("the CVE id is not a link: %.120s", r[1])
		}
	}
	if !strings.Contains(b, `<ul class="whychips"><li>`) || !strings.Contains(b, "sort=whynow") {
		t.Error("no why-now chips")
	}
	for _, bad := range []string{"Sofort", "Bald /", "Planen", "Immediate", "Level 1", "P1 "} {
		if strings.Contains(b, bad) {
			t.Errorf("old vocabulary %q on the page", bad)
		}
	}
	if store.TierLabel(store.TierNow) != "Now" || store.TierLabel(store.TierSoon) != "Soon" || store.TierLabel(store.TierPlan) != "Plan" {
		t.Error("tier labels")
	}
	if strings.Contains(b, "One row per cve") {
		t.Error("lowercase cve")
	}
}
