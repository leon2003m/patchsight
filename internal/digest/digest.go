// Package digest builds and sends the weekly digest mail: a short plain text summary of the
// week with links into the web UI. It is off by default ([notify.digest]) and sends through the
// one email notifier of [notify.email], so it keeps its verified TLS.
//
// The job sends at most one digest per UTC week. The last sent week is saved in the database,
// so a restart does not send a week twice. After a long downtime it sends one digest, never one
// per missed week.
package digest

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

// Source is what the digest reads and saves. *store.Store implements it.
type Source interface {
	ListCVEGroupsScoped(ctx context.Context, sc store.Scope, f store.CombinedFilter, limit int) (store.CVEGroupList, error)
	DigestNewCritical(ctx context.Context, since time.Time, limit int) (int, []store.DigestCVE, error)
	DigestFixed(ctx context.Context, from, to time.Time) (int, bool, error)
	HostStatusScoped(ctx context.Context, sc store.Scope) ([]store.HostStatus, error)
	DigestState(ctx context.Context) (week int64, actNow int, err error)
	SetDigestState(ctx context.Context, week int64, actNow int) error
}

// OverdueSource is the extra read of the SLA section. *store.Store implements it. The section is
// built only when the job has SLA limits.
type OverdueSource interface {
	OverdueScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, limit int) (store.Overdue, error)
	OverdueImagesScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int) (store.Overdue, error)
	OverdueListScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, f store.OverdueFilter) ([]store.OverdueRow, error)
}

// Sender delivers the finished mail. *notify.Email implements it.
type Sender interface {
	SendText(ctx context.Context, subject, body string) error
}

var _ Sender = (*notify.Email)(nil)

// staleScan is how old the last good scan of a host may be before the digest lists the host.
const staleScan = 3 * 24 * time.Hour

// Host is a host that is not scanned or has not been scanned for a while.
type Host struct {
	Name  string
	State string // store.ScanNever, store.ScanFailed or "stale"
	Last  time.Time
}

// Data is the content of one digest.
type Data struct {
	From, To time.Time // the 7 days the digest covers
	ActNow   int       // distinct CVEs that ask for action now
	Prev     int       // the total of the last digest; -1 = there was none
	TopHosts int       // hosts with an act-now CVE
	Top      []store.CVEGroup

	NewCritical      int // distinct critical or KEV CVEs first seen in the span
	NewCriticalItems []store.DigestCVE

	Fixed      int
	FixedKnown bool // false: the patch history is off

	Unscanned      int
	UnscannedHosts []Host

	AwaitingApproval, OpenProposals int

	SLAOn   bool // the SLA clock is on: the mail has the overdue section
	SLADays [store.SLATiers]int
	Overdue store.Overdue // the host findings
	// ImageOverdue and ImageItems are the container image findings (one per image digest, CVE and package).
	ImageOverdue store.Overdue
	ImageItems   []store.OverdueRow
}

// AddOverdue reads the overdue findings of all hosts and images and turns the overdue section on.
// days are the SLA limits.
func (d *Data) AddOverdue(ctx context.Context, src OverdueSource, days [store.SLATiers]int, top int) error {
	return d.AddOverdueScoped(ctx, src, store.AllScope, days, top)
}

// AddOverdueScoped is AddOverdue for the hosts and images of one scope.
func (d *Data) AddOverdueScoped(ctx context.Context, src OverdueSource, sc store.Scope, days [store.SLATiers]int, top int) error {
	o, err := src.OverdueScoped(ctx, sc, days, top)
	if err != nil {
		return fmt.Errorf("overdue: %w", err)
	}
	io, err := src.OverdueImagesScoped(ctx, sc, days)
	if err != nil {
		return fmt.Errorf("overdue images: %w", err)
	}
	var rows []store.OverdueRow
	if io.Total > 0 && top > 0 {
		rows, err = src.OverdueListScoped(ctx, sc, days, store.OverdueFilter{Source: store.OverdueImages, Tier: -1,
			Sort: "due", Desc: true, Total: io.Total, Limit: top})
		if err != nil {
			return fmt.Errorf("overdue images: %w", err)
		}
	}
	d.SLAOn, d.SLADays, d.Overdue, d.ImageOverdue, d.ImageItems = true, days, o, io, rows
	return nil
}

// Build reads the data for the 7 days that end at now. top caps every list.
func Build(ctx context.Context, src Source, now time.Time, prev, top int) (Data, error) {
	d := Data{From: now.AddDate(0, 0, -7), To: now, Prev: prev}
	// The act-now groups come first in the ranking, so the first groups hold the top list.
	l, err := src.ListCVEGroupsScoped(ctx, store.AllScope, store.CombinedFilter{Park: true}, top)
	if err != nil {
		return d, fmt.Errorf("act now: %w", err)
	}
	d.ActNow, d.TopHosts = l.ActNow.CVEs, l.ActNow.Hosts
	for _, g := range l.Groups {
		if g.ActNow && len(d.Top) < top {
			d.Top = append(d.Top, g)
		}
	}
	if d.NewCritical, d.NewCriticalItems, err = src.DigestNewCritical(ctx, d.From, top); err != nil {
		return d, fmt.Errorf("new critical: %w", err)
	}
	if d.Fixed, d.FixedKnown, err = src.DigestFixed(ctx, d.From, d.To); err != nil {
		return d, fmt.Errorf("fixed: %w", err)
	}
	hosts, err := src.HostStatusScoped(ctx, store.AllScope)
	if err != nil {
		return d, fmt.Errorf("hosts: %w", err)
	}
	var bad []Host
	for _, h := range hosts {
		d.AwaitingApproval += h.AwaitingApproval
		d.OpenProposals += h.OpenProposals
		switch {
		case h.ScanState != store.ScanOK:
			bad = append(bad, Host{Name: h.Name, State: h.ScanState, Last: h.LastScanOK})
		case !h.LastScanOK.IsZero() && now.Sub(h.LastScanOK) > staleScan:
			bad = append(bad, Host{Name: h.Name, State: "stale", Last: h.LastScanOK})
		}
	}
	sort.Slice(bad, func(i, k int) bool { return bad[i].Name < bad[k].Name })
	d.Unscanned = len(bad)
	d.UnscannedHosts = bad[:min(len(bad), top)]
	return d, nil
}

// oneLine makes untrusted text safe for a line of a plain text mail.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

func cveLink(base, id string) string { return notify.JoinLink(base, "/cves/"+url.PathEscape(id)) }

// Subject is "[PatchSight] Weekly digest 2026-11-25 to 2026-12-01" (UTC dates, the last day is the
// day before the send).
func (d Data) Subject() string {
	return "[PatchSight] Weekly digest " + d.From.UTC().Format("2006-01-02") + " to " + d.To.AddDate(0, 0, -1).UTC().Format("2006-01-02")
}

// Render returns the subject and the plain text body. base is the public URL of the UI.
func (d Data) Render(base string) (subject, body string) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }

	p("PatchSight weekly digest, %s to %s (UTC).", d.From.UTC().Format("2006-01-02"), d.To.UTC().Format("2006-01-02"))
	p("")
	p("ACT NOW")
	p("%d CVEs ask for action now%s, on %d hosts.", d.ActNow, d.change(), d.TopHosts)
	for _, g := range d.Top {
		tag := ""
		if g.KEV {
			tag = " KEV"
		}
		p("  - %s (%s%s, %d hosts) %s", g.VulnID, strings.ToLower(g.WorstSeverity), tag, g.Hosts, cveLink(base, g.VulnID))
		if t := oneLine(g.Title, 100); t != "" {
			p("    %s", t)
		}
	}
	if d.ActNow > len(d.Top) {
		p("  All of them: %s", notify.JoinLink(base, "/vulns"))
	}

	p("")
	p("NEW THIS WEEK")
	if d.NewCritical == 0 {
		p("No new critical or KEV CVEs.")
	} else {
		p("%d new critical or KEV CVEs.", d.NewCritical)
	}
	for _, c := range d.NewCriticalItems {
		tag := "critical"
		if c.KEV {
			tag = "KEV"
		}
		p("  - %s (%s, %d hosts) %s", c.VulnID, tag, c.Hosts, cveLink(base, c.VulnID))
	}

	p("")
	p("FIXED THIS WEEK")
	if d.FixedKnown {
		p("%d findings were fixed.", d.Fixed)
	} else {
		p("Not known: the patch history is off.")
	}

	p("")
	p("HOSTS NOT SCANNED")
	if d.Unscanned == 0 {
		p("Every host has a recent scan.")
	} else {
		p("%d hosts have no scan, a failed scan or an old scan.", d.Unscanned)
	}
	for _, h := range d.UnscannedHosts {
		last := "never scanned"
		if !h.Last.IsZero() {
			last = "last good scan " + h.Last.UTC().Format("2006-01-02")
		}
		p("  - %s (%s, %s) %s", oneLine(h.Name, 80), h.State, last, notify.JoinLink(base, "/hosts/"+url.PathEscape(h.Name)))
	}
	if d.Unscanned > len(d.UnscannedHosts) {
		p("  ... and %d more: %s", d.Unscanned-len(d.UnscannedHosts), notify.JoinLink(base, "/hosts"))
	}

	if d.SLAOn {
		d.renderOverdue(p, base)
	}

	p("")
	p("OPEN APPROVALS")
	p("%d proposals wait for approval, %d are open in all: %s", d.AwaitingApproval, d.OpenProposals, notify.JoinLink(base, "/proposals"))

	p("")
	p("Open PatchSight (login required): %s", base)
	return d.Subject(), b.String()
}

// slaTierNames name the SLA tiers in the mail.
var slaTierNames = [store.SLATiers]string{"act-now", "high", "rest"}

// renderOverdue writes the overdue section: the host findings and the container image findings, each with
// the count, the count per tier and the most overdue findings.
func (d Data) renderOverdue(p func(string, ...any), base string) {
	p("")
	p("OVERDUE")
	o := d.Overdue
	p("Host findings:")
	if o.Total == 0 {
		p("No fixable finding is past its SLA limit (act-now %d, high %d, rest %d days).", d.SLADays[0], d.SLADays[1], d.SLADays[2])
	} else {
		p("%d findings with a fix are past their SLA limit: %d act-now (%d days), %d high (%d days), %d rest (%d days).",
			o.Total, o.ByTier[0], d.SLADays[0], o.ByTier[1], d.SLADays[1], o.ByTier[2], d.SLADays[2])
		for _, c := range o.Items {
			p("  - %s on %s (%s, %d days over) %s", c.VulnID, oneLine(c.Host, 80), slaTierNames[c.Tier], c.Days, cveLink(base, c.VulnID))
			if t := oneLine(c.Title, 100); t != "" {
				p("    %s", t)
			}
		}
		if o.Total > len(o.Items) {
			p("  ... and %d more findings: %s", o.Total-len(o.Items), notify.JoinLink(base, "/overdue"))
		}
	}
	p("")
	p("Container image findings (counted once per image digest, CVE and package):")
	io := d.ImageOverdue
	if io.Total == 0 {
		p("No fixable image finding is past its SLA limit (act-now %d, high %d, rest %d days).", d.SLADays[0], d.SLADays[1], d.SLADays[2])
		return
	}
	p("%d image findings with a fix are past their SLA limit: %d act-now (%d days), %d high (%d days), %d rest (%d days).",
		io.Total, io.ByTier[0], d.SLADays[0], io.ByTier[1], d.SLADays[1], io.ByTier[2], d.SLADays[2])
	for _, c := range d.ImageItems {
		p("  - %s in %s, package %s (%s, %d days over) %s", c.VulnID, oneLine(c.Where, 80), oneLine(c.Pkg, 80),
			slaTierNames[c.Tier], c.Days, cveLink(base, c.VulnID))
		if t := oneLine(c.Title, 100); t != "" {
			p("    %s", t)
		}
	}
	if io.Total > len(d.ImageItems) {
		p("  ... and %d more image findings: %s", io.Total-len(d.ImageItems), notify.JoinLink(base, "/overdue?source=images"))
	}
}

// change is " (up 3 since the last digest)" or "".
func (d Data) change() string {
	switch {
	case d.Prev < 0:
		return ""
	case d.ActNow > d.Prev:
		return fmt.Sprintf(" (up %d since the last digest)", d.ActNow-d.Prev)
	case d.ActNow < d.Prev:
		return fmt.Sprintf(" (down %d since the last digest)", d.Prev-d.ActNow)
	}
	return " (no change since the last digest)"
}

// Job sends the digest once per UTC week.
type Job struct {
	Src       Source
	Send      Sender
	PublicURL string
	Weekday   time.Weekday
	Hour      int // UTC
	Top       int
	// SLA are the limits of the SLA clock in days (act-now, high, rest). Nil = the clock is off and
	// the mail has no overdue section. Src must implement OverdueSource then.
	SLA *[store.SLATiers]int
	Log *slog.Logger
	Now func() time.Time // injectable clock

	tries     int // failed sends in week
	triesWeek int64
}

// maxTries is how often a failing send is repeated in one week.
const maxTries = 4

// Week is the number of the UTC week (Monday to Sunday) of t, as in the integrity job.
func Week(t time.Time) int64 { return (t.UTC().Unix()/86400+3)/7 + 1 }

// due reports whether the send time of the week of now has come.
func (j *Job) due(now time.Time) bool {
	now = now.UTC()
	dayInWeek := (int(now.Weekday()) + 6) % 7 // Monday = 0
	target := (int(j.Weekday)+6)%7*24 + j.Hour
	return dayInWeek*24+now.Hour() >= target
}

// Tick sends the digest when it is due and the week has none yet. It reports whether it sent.
func (j *Job) Tick(ctx context.Context) bool {
	now := j.Now().UTC()
	wk := Week(now)
	if !j.due(now) {
		return false
	}
	last, prev, err := j.Src.DigestState(ctx)
	if err != nil {
		j.Log.Error("digest: cannot read the state", "err", err)
		return false
	}
	if last >= wk {
		return false
	}
	if j.triesWeek != wk {
		j.tries, j.triesWeek = 0, wk
	}
	if j.tries >= maxTries {
		return false
	}
	d, err := Build(ctx, j.Src, now, prev, j.Top)
	if err != nil {
		j.tries++
		j.Log.Error("digest: cannot build", "err", err)
		return false
	}
	if j.SLA != nil {
		osrc, ok := j.Src.(OverdueSource)
		if !ok {
			j.tries = maxTries
			j.Log.Error("digest: the source cannot read overdue findings")
			return false
		}
		if err := d.AddOverdue(ctx, osrc, *j.SLA, j.Top); err != nil {
			j.tries++
			j.Log.Error("digest: cannot build", "err", err)
			return false
		}
	}
	subject, body := d.Render(j.PublicURL)
	if err := j.Send.SendText(ctx, subject, body); err != nil {
		j.tries++
		j.Log.Error("digest: send failed", "err", err, "attempt", j.tries)
		return false
	}
	if err := j.Src.SetDigestState(ctx, wk, d.ActNow); err != nil {
		// The mail is out. Do not send it again in this process.
		j.tries = maxTries
		j.Log.Error("digest: sent, but the state could not be saved", "err", err)
		return true
	}
	j.Log.Info("weekly digest sent", "week", wk, "act_now", d.ActNow)
	return true
}

// Run ticks every interval until ctx ends. The first tick is after one minute.
func (j *Job) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			j.Tick(ctx)
			t.Reset(interval)
		}
	}
}
