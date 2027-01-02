package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The sidebar has the groups Act now, Inventory, Coverage and History. To fix is one entry; its page has
// the tabs Fix now, Overdue and KEV, which are views of the same list.
func TestSidebarGroups(t *testing.T) {
	e, _ := slaEnv(t, true)
	e.srv.history, e.srv.crypto, e.srv.firmware, e.srv.assets, e.srv.approvals = true, true, true, true, true
	e.h = e.srv.Handler()
	b := getBody(t, e, viewer, "/")
	var got []string
	for _, m := range regexp.MustCompile(`<span class="navgrp">([^<]+)</span>`).FindAllStringSubmatch(b, -1) {
		got = append(got, m[1])
	}
	if strings.Join(got, ",") != "Act now,Inventory,Coverage,History" {
		t.Errorf("groups: %v", got)
	}
	act := b[strings.Index(b, `<span class="navgrp">Act now</span>`):]
	act = act[:strings.Index(act, `<span class="navgrp">Inventory</span>`)]
	for _, want := range []string{`href="/fix">To fix</a>`, `href="/proposals">Proposals</a>`} {
		if !strings.Contains(act, want) {
			t.Errorf("the group Act now lacks %q", want)
		}
	}
	fix := getBody(t, e, viewer, "/fix")
	for _, want := range []string{`href="/fix"`, `href="/fix/overdue"`} {
		if !strings.Contains(fix, want) {
			t.Errorf("/fix lacks the tab link %q", want)
		}
	}
	// the old overdue URL still leads there
	if w := do(e, "GET", "/overdue?tier=0", viewer, nil); w.Code != http.StatusFound || w.Header().Get("Location") != "/fix/overdue?tier=0" {
		t.Errorf("/overdue: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Approvals stay reachable when the feature is on (a tab of Proposals) and nothing breaks when it is off.
func TestApprovalsTabWithFlag(t *testing.T) {
	e, _ := slaEnv(t, true)
	e.srv.approvals = true
	e.h = e.srv.Handler()
	if b := getBody(t, e, admin, "/proposals"); !strings.Contains(b, `href="/approvals"`) {
		t.Error("proposals: no link to the approvals")
	}
	e.srv.approvals = false
	e.h = e.srv.Handler()
	if b := getBody(t, e, admin, "/proposals"); strings.Contains(b, `href="/approvals"`) {
		t.Error("proposals offers approvals with the feature off")
	}
}

// The filter form of /vulns has the fields of the finding list.
func TestVulnsFilterFields(t *testing.T) {
	e, _ := slaEnv(t, true)
	b := getBody(t, e, viewer, "/vulns")
	for _, want := range []string{`name="type"`, `name="host"`, `name="priority"`, `name="fix"`, `name="q"`, `name="location"`, `name="kernel"`, `name="orphan"`, `name="thirdparty"`, `name="vector"`, `name="impact"`, `name="remote"`} {
		if !strings.Contains(b, want) {
			t.Errorf("/vulns lacks the filter field %s", want)
		}
	}
}

// The host history shows a count on every section chip; a wide screen shows all sections folded.
func TestHostHistoryChipsHaveCounts(t *testing.T) {
	e := newHistEnv(t)
	b := e.get(t, histG, "/hosts/alpha-1/history", 200)
	if !regexp.MustCompile(`(?s)class="seg subnav l2 hchips".*?Packages <span class="tb">\d+</span>.*?Findings <span class="tb">\d+</span>`).MatchString(b) {
		t.Error("the section chips lack counts")
	}
	for _, id := range []string{`id="open-days"`, `id="pkg-changes"`, `id="findings"`, `id="events"`} {
		if !strings.Contains(b, id) {
			t.Errorf("the host history lacks the section %s", id)
		}
	}
}

// /history/day shows both lists on a wide screen and a chip row with the counts "Hosts N" and "CVEs N" for a
// phone; ?view=cves marks the CVE list as the one a phone shows.
func TestHistoryDayChipsHaveCounts(t *testing.T) {
	e := newHistEnv(t)
	d3 := e.day(3)
	b := e.get(t, histG, "/history/day?date="+d3, 200)
	if !regexp.MustCompile(`(?s)class="seg subnav l2 hchips".*?Hosts <span class="tb">\d+</span>.*?CVEs <span class="tb">\d+</span>`).MatchString(b) {
		t.Error("the chips lack counts")
	}
	for _, want := range []string{`CVEs open on `, `data-serversort`, `class="hsec cur"`} {
		if !strings.Contains(b, want) {
			t.Errorf("/history/day lacks %q", want)
		}
	}
	cb := e.get(t, histG, "/history/day?date="+d3+"&view=cves", 200)
	if !strings.Contains(cb, `hsec cur"><h2 id="cves">`) {
		t.Error("view=cves does not mark the CVE list as current")
	}
}
