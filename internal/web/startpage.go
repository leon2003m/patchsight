package web

import (
	"cmp"
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"patchsight/internal/store"
)

// The start page ("/"): the overview of the fleet, from the data the host list and /vulns
// already compute (host rollups, status counts, the CVE aggregates). It starts no scan.
// The host list moved to /hosts; every tile links to the /hosts list that has exactly the
// number of the tile (the state= filter, store.HostSummary.MatchesState).

const (
	startPatchRows = 8 // rows of the "Patch now" table
	startPatchRead = 60
	startOSBars    = 8 // bars of the OS chart before the rest is joined as "Other"
)

// startTile is one number of the fleet row with the link to the list that has these hosts.
type startTile struct {
	Label string
	N     int
	Href  template.URL
	Hint  string
}

// startOSBar is one bar of the OS chart.
type startOSBar struct {
	Label, Pct string
	N          int
	Class      string
}

// startPatchRow is one act-now CVE of the "Patch now" card.
type startPatchRow struct {
	ID, Title, Severity, Why string
	SevRank, Hosts           int
	Packages                 string
}

// startView is the data of the start page template.
type startView struct {
	Hosts           int
	Tiles           []startTile
	Online, Offline int
	OnPct, OffPct   string
	// Patch now: the three tiers of the top view (see /vulns).
	Patch                                  []startPatchRow
	ActNowCVEs, ActNowHosts                int
	Updates, UpdateHosts, Images           int
	MattersFix, MattersNoFix               int
	BackgroundFix, BackgroundNoFix         int
	HasPatch                               bool
	OS                                     []startOSBar
	OpenProposals, Awaiting, RolloutFailed int
	Upgradable, UpgradableHosts            int
	CheckProblems, ChecksNotRun            int
	CheckedAt                              string // oldest last run of the passing checks ("" = none)
	UpdatesUnknown                         int    // hosts whose update data is missing, stale or cut off
	Programs                               int    // open CVEs of detected programs, not in the other numbers
	Crypto                                 *cryptoStartView
	OfflineHours                           int
}

// notFullHosts counts the hosts in sc that are not fully covered, for the note above the fix lists. After an
// error (logged) unknown is true: the pages stay usable, and the note says that the coverage is not known.
func (s *Server) notFullHosts(ctx context.Context, sc store.Scope) (n int, unknown bool) {
	page, err := s.store.StartPageScoped(ctx, sc)
	if err != nil {
		s.log.Error("hosts not fully covered", "err", err)
		return 0, true
	}
	for _, h := range page.Hosts {
		if h.MatchesState(store.StateFilterNotFull) {
			n++
		}
	}
	return n, false
}

// stateLink is the /hosts URL of a fleet group.
func stateLink(state string) template.URL {
	return template.URL("/hosts?" + url.Values{"state": {state}}.Encode()) // #nosec G203 -- fixed local path, query values encoded
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request, sess Session) {
	ss := s.scopeOf(sess.Identity).Store()
	page, err := s.store.StartPageScoped(r.Context(), ss)
	if err != nil {
		s.log.Error("start page", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	v := &startView{Hosts: len(page.Hosts), OfflineHours: int(store.MaxItemAge.Hours()),
		OpenProposals: page.OpenProposals, Awaiting: page.AwaitingApproval, RolloutFailed: page.RolloutFailed}
	failing, notRun, checked, err := s.store.CheckOverview(r.Context())
	if err != nil {
		s.log.Error("start page checks", "err", err)
		notRun = 1 // unknown is not "all ok"
	}
	v.CheckProblems, v.ChecksNotRun = failing, notRun
	if !checked.IsZero() {
		v.CheckedAt = checked.UTC().Format(time.RFC3339)
	}
	notScanned, actNow, notFull := 0, 0, 0
	for _, h := range page.Hosts {
		if h.Online() {
			v.Online++
		} else {
			v.Offline++
		}
		if !h.Scanned {
			notScanned++
		}
		v.Programs += h.Programs.Total()
		if h.ActNow > 0 {
			actNow++
		}
		if h.MatchesState(store.StateFilterNotFull) {
			notFull++
		}
		if !h.UpdatesKnown() {
			v.UpdatesUnknown++
		} else if h.Upgradable > 0 {
			v.UpgradableHosts++
			v.Upgradable += h.Upgradable
		}
	}
	v.OnPct, v.OffPct = pctOf(v.Online, v.Hosts), pctOf(v.Offline, v.Hosts)
	v.Tiles = []startTile{
		{"Hosts", v.Hosts, "/hosts", "All hosts in the inventory."},
		{"Online", v.Online, stateLink(store.StateFilterOnline), fmt.Sprintf("The host reported its package list in the last %d hours.", v.OfflineHours)},
		{"Offline", v.Offline, stateLink(store.StateFilterOffline), fmt.Sprintf("The package list of the host is older than %d hours or missing. Its numbers are not current.", v.OfflineHours)},
		{"Not scanned yet", notScanned, stateLink(store.StateFilterNotScanned), "No vulnerability scan of the host has succeeded yet. This is unknown, not clean."},
		{"With patch-now findings", actNow, stateLink(store.StateFilterActNow), "A fix exists and the CVE is critical, on the CISA KEV list or has a high EPSS score."},
		{"Not fully covered", notFull, stateLink(store.StateFilterNotFull), "No scan yet, inventory or scan incomplete, or agent rollout not complete. The numbers of these hosts are missing or partial: not clean."},
	}
	v.OS = osBars(page.Hosts)

	gl, err := s.store.ListCVEPageStart(r.Context(), ss, store.CombinedFilter{Park: true}, store.CVESpec{Limit: startPatchRead})
	if err != nil {
		s.log.Error("start page patch now", "err", err) // the page stays usable without the card
	} else {
		v.HasPatch = true
		v.ActNowCVEs, v.ActNowHosts = gl.ActNow.CVEs, gl.ActNow.Hosts
		v.Updates, v.UpdateHosts, v.Images = gl.Funnel.UpdateCount, gl.Funnel.UpdateHosts, gl.Funnel.ImageCount
		for _, sev := range []string{"CRITICAL", "HIGH"} {
			v.MattersFix += gl.Funnel.Sev[sev].Fixable
			v.MattersNoFix += gl.Funnel.Sev[sev].NoFix
		}
		for _, sev := range []string{"MEDIUM", "LOW"} {
			v.BackgroundFix += gl.Funnel.Sev[sev].Fixable
			v.BackgroundNoFix += gl.Funnel.Sev[sev].NoFix
		}
		for _, g := range gl.Groups {
			if len(v.Patch) == startPatchRows {
				break
			}
			if g.WithFix > 0 && (g.ActNow || g.WorstSeverity == "CRITICAL") { // the rule of the per-host act-now count
				v.Patch = append(v.Patch, patchRow(g))
			}
		}
	}
	v.Crypto = s.startCrypto(r.Context(), ss)
	d := s.base(sess, "Overview")
	d.Start = v
	if s.sla != nil && len(page.Hosts) > 0 {
		if hosts, images, err := s.slaTotals(r, ss, ""); err != nil {
			s.log.Error("start page overdue", "err", err) // the page stays usable without the card
		} else {
			d.SLA = s.newSLAView(hosts, images, "", "")
		}
	}
	s.render(w, http.StatusOK, "start", d)
}

// patchRow turns a CVE group into a row: the reason the CVE is act-now, most specific first.
func patchRow(g store.CVEGroup) startPatchRow {
	var why []string
	if g.KEV {
		why = append(why, "CISA KEV")
	}
	if g.HasEPSS {
		why = append(why, "EPSS "+pctOfFloat(g.EPSS))
	}
	if g.RemoteUnauth {
		why = append(why, "remote, no login")
	}
	pk := g.Packages
	if len(pk) > 3 {
		pk = append(slices.Clone(pk[:3]), fmt.Sprintf("+%d", len(g.Packages)-3))
	}
	return startPatchRow{ID: g.VulnID, Title: g.Title, Severity: g.WorstSeverity, SevRank: sevRank(g.WorstSeverity), Hosts: g.Hosts,
		Why: strings.Join(why, ", "), Packages: strings.Join(pk, ", ")}
}

func sevRank(s string) int {
	if i := slices.Index(severityNames, s); i >= 0 {
		return i
	}
	return len(severityNames)
}

func pctOfFloat(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }

func pctOf(n, total int) string {
	if total == 0 {
		return "0"
	}
	return fmt.Sprintf("%.2f", float64(n)*100/float64(total))
}

// osBars counts the hosts by OS name: the largest groups, the rest as "Other", hosts that
// report no OS as "Unknown". One colour: the bar length carries the number.
func osBars(hosts []store.HostSummary) []startOSBar {
	count := map[string]int{}
	unknown := 0
	for _, h := range hosts {
		if h.OS.Pretty == "" {
			unknown++
			continue
		}
		count[h.OS.Pretty]++
	}
	type kv struct {
		k string
		n int
	}
	var all []kv
	for k, n := range count {
		all = append(all, kv{k, n})
	}
	slices.SortFunc(all, func(a, b kv) int { return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.k, b.k)) })
	other := 0
	if len(all) > startOSBars {
		for _, e := range all[startOSBars:] {
			other += e.n
		}
		all = all[:startOSBars]
	}
	mx := 0
	for _, e := range all {
		mx = max(mx, e.n)
	}
	mx = max(mx, other, unknown)
	var out []startOSBar
	add := func(label string, n int, class string) {
		if n > 0 {
			out = append(out, startOSBar{Label: label, N: n, Pct: pctOf(n, mx), Class: class})
		}
	}
	for _, e := range all {
		add(e.k, e.n, "osb")
	}
	add("Other", other, "osb osb-na")
	add("Unknown", unknown, "osb osb-na")
	return out
}
