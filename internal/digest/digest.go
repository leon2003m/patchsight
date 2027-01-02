// Package digest builds and sends the weekly digest: a plain text summary of the
// week with links into the web UI. It is off by default ([notify.digest]). The mail goes through
// the one email notifier of [notify.email], so it keeps its verified TLS. A short version can
// go to the Matrix room of [notify.matrix].
//
// The job sends at most one digest per UTC week to each channel. The last sent week of each
// channel is saved in the database, so a restart does not send a week twice. After a long
// downtime it sends one digest, never one per missed week. A failing channel does not block
// the other channel, and a channel that was sent is not sent again.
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

// ChatSender delivers the short digest to the chat target. notify.Fanout implements it (it
// checks the link and cleans the text).
type ChatSender interface {
	Send(ctx context.Context, m notify.Message) error
}

var _ ChatSender = notify.Fanout{}

// ChannelState is the saved week of the chat channel. *store.Store implements it. The Source
// must implement it when the job has a Chat sender.
type ChannelState interface {
	DigestChannelWeek(ctx context.Context, channel string) (int64, error)
	// SetDigestChannelWeek saves the week. actNow >= 0 saves the act-now total too.
	SetDigestChannelWeek(ctx context.Context, channel string, week int64, actNow int) error
}

// chatChannel is the key of the Matrix channel in the saved state.
const chatChannel = "matrix"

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

// oneLine makes untrusted text safe for a line of a plain text mail: control
// characters and bidi controls dropped, whitespace collapsed, cut at max runes.
func oneLine(s string) string { return notify.PlainLine(s, 80, false) }

// titleLine is oneLine for feed text (advisory titles): addresses in it are
// defanged as in the chat path, so a feed cannot put a clickable link into the mail.
func titleLine(s string, max int) string { return notify.PlainLine(s, max, true) }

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
		if t := titleLine(g.Title, 100); t != "" {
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
		p("  - %s (%s, %s) %s", oneLine(h.Name), h.State, last, notify.JoinLink(base, "/hosts/"+url.PathEscape(h.Name)))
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

// RenderChat returns the title, the text and the link of the short digest for chat. The
// text has only counts and a few top CVEs; the mail has the full lists.
func (d Data) RenderChat(base string) (title, text, link string) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	title = "PatchSight weekly digest " + d.From.UTC().Format("2006-01-02") + " to " + d.To.AddDate(0, 0, -1).UTC().Format("2006-01-02")
	p("Act now: %d CVEs%s, on %d hosts.", d.ActNow, d.change(), d.TopHosts)
	for i, g := range d.Top {
		if i == chatTop {
			break
		}
		tag := strings.ToLower(g.WorstSeverity)
		if g.KEV {
			tag += " KEV"
		}
		p("- %s (%s, %d hosts)", g.VulnID, tag, g.Hosts)
	}
	p("New critical or KEV CVEs: %d.", d.NewCritical)
	if d.FixedKnown {
		p("Fixed: %d findings.", d.Fixed)
	}
	p("Hosts not scanned: %d.", d.Unscanned)
	if d.SLAOn {
		p("Overdue: %d host findings, %d image findings.", d.Overdue.Total, d.ImageOverdue.Total)
	}
	p("Proposals: %d wait for approval, %d open.", d.AwaitingApproval, d.OpenProposals)
	return title, strings.TrimRight(b.String(), "\n"), notify.JoinLink(base, "/vulns")
}

// chatTop is how many CVEs the chat digest lists.
const chatTop = 5

// slaTierNames name the SLA tiers in the mail.
var slaTierNames = [store.SLATiers]string{"Now", "Soon", "Plan"}

// renderOverdue writes the overdue section: the host findings and the container image findings, each with
// the count, the count per tier and the most overdue findings.
func (d Data) renderOverdue(p func(string, ...any), base string) {
	p("")
	p("OVERDUE")
	o := d.Overdue
	p("Host findings:")
	if o.Total == 0 {
		p("No fixable finding is past its SLA limit (Now (and KEV) %d, Soon %d, Plan %d days).", d.SLADays[0], d.SLADays[1], d.SLADays[2])
	} else {
		p("%d findings with a fix are past their SLA limit: %d Now (and KEV) (%d days), %d Soon (%d days), %d Plan (%d days).",
			o.Total, o.ByTier[0], d.SLADays[0], o.ByTier[1], d.SLADays[1], o.ByTier[2], d.SLADays[2])
		for _, c := range o.Items {
			p("  - %s on %s (%s, %d days over) %s", c.VulnID, oneLine(c.Host), slaTierNames[c.Tier], c.Days, cveLink(base, c.VulnID))
			if t := titleLine(c.Title, 100); t != "" {
				p("    %s", t)
			}
		}
		if o.Total > len(o.Items) {
			p("  ... and %d more findings: %s", o.Total-len(o.Items), notify.JoinLink(base, "/fix/overdue"))
		}
	}
	p("")
	p("Container image findings (counted once per image digest, CVE and package):")
	io := d.ImageOverdue
	if io.Total == 0 {
		p("No fixable image finding is past its SLA limit (Now %d, Soon %d, Plan %d days).", d.SLADays[0], d.SLADays[1], d.SLADays[2])
		return
	}
	p("%d image findings with a fix are past their SLA limit: %d Now (%d days), %d Soon (%d days), %d Plan (%d days).",
		io.Total, io.ByTier[0], d.SLADays[0], io.ByTier[1], d.SLADays[1], io.ByTier[2], d.SLADays[2])
	for _, c := range d.ImageItems {
		p("  - %s in %s, package %s (%s, %d days over) %s", c.VulnID, oneLine(c.Where), oneLine(c.Pkg),
			slaTierNames[c.Tier], c.Days, cveLink(base, c.VulnID))
		if t := titleLine(c.Title, 100); t != "" {
			p("    %s", t)
		}
	}
	if io.Total > len(d.ImageItems) {
		p("  ... and %d more image findings: %s", io.Total-len(d.ImageItems), notify.JoinLink(base, "/fix/overdue?source=images"))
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

// Job sends the digest once per UTC week to each channel.
type Job struct {
	Src       Source
	Send      Sender     // the mail channel; nil = no mail
	Chat      ChatSender // the Matrix channel; nil = no chat digest. Src must implement ChannelState then.
	PublicURL string
	Weekday   time.Weekday
	Hour      int // UTC
	Top       int
	// SLA are the limits of the SLA clock in days (act-now, high, rest). Nil = the clock is off and
	// the mail has no overdue section. Src must implement OverdueSource then.
	SLA *[store.SLATiers]int
	Log *slog.Logger
	Now func() time.Time // injectable clock

	mem      map[string]store.DigestTry // retry state per channel, when the source cannot keep it
	pending  map[string]pendingSave     // sent, but the state save failed
	lost     map[string]int64           // last week reported as lost, per channel
	prev     int                        // the total of the last digest, kept for the week so that a retry shows the same change
	prevWeek int64
}

// pendingSave is a sent digest whose state is not saved yet.
type pendingSave struct {
	week int64
	act  int
}

// TryState keeps the retry state across a restart. *store.Store implements it (through the
// Source). Without it the state lives in memory only.
type TryState interface {
	DigestTry(ctx context.Context, channel string) (store.DigestTry, error)
	SetDigestTry(ctx context.Context, channel string, t store.DigestTry) error
	SetDigestLost(ctx context.Context, channel string, week int64) error
}

// mailChannel is the name of the mail channel in the retry state.
const mailChannel = "email"

// The wait after a failed send doubles from retryBase up to retryMax. It gives about 6 tries in
// the first 10 hours and one try every 6 hours after that, until the week ends.
const (
	retryBase = 10 * time.Minute
	retryMax  = 6 * time.Hour
)

// retryDelay is the wait after the given number of failed sends.
func retryDelay(tries int) time.Duration {
	d := retryBase
	for i := 1; i < tries && d < retryMax; i++ {
		d *= 2
	}
	return min(d, retryMax)
}

// Week is the number of the UTC week (Monday to Sunday) of t, as in the integrity job.
func Week(t time.Time) int64 { return (t.UTC().Unix()/86400+3)/7 + 1 }

// WeekStart is the Monday 00:00 UTC of a week number (see Week).
func WeekStart(w int64) time.Time { return time.Unix(((w-1)*7-3)*86400, 0).UTC() }

// due reports whether the send time of the week of now has come.
func (j *Job) due(now time.Time) bool {
	now = now.UTC()
	dayInWeek := (int(now.Weekday()) + 6) % 7 // Monday = 0
	target := (int(j.Weekday)+6)%7*24 + j.Hour
	return dayInWeek*24+now.Hour() >= target
}

// Tick sends the digest to every channel that is due and has none yet in this week. It
// reports whether it sent to at least one channel.
//
// A failed send is repeated with a growing wait (retryDelay) until the week ends. The failure
// count is saved (TryState), so a restart does not start again at once. When the week ends with
// no digest sent, the channel is marked as lost: an error in the log and in the doctor.
func (j *Job) Tick(ctx context.Context) bool {
	now := j.Now().UTC()
	wk := Week(now)
	j.retrySaves(ctx)
	mailLast, prev, err := j.Src.DigestState(ctx)
	if err != nil {
		j.Log.Error("digest: cannot read the state", "err", err)
		return false
	}
	var chatLast int64
	if j.Chat != nil {
		cs, ok := j.Src.(ChannelState)
		if !ok {
			j.Log.Error("digest: the source cannot keep the chat state")
			return false
		}
		if chatLast, err = cs.DigestChannelWeek(ctx, chatChannel); err != nil {
			j.Log.Error("digest: cannot read the state", "err", err)
			return false
		}
	}
	if j.Send != nil {
		j.expire(ctx, mailChannel, mailLast, wk)
	}
	if j.Chat != nil {
		j.expire(ctx, chatChannel, chatLast, wk)
	}
	if !j.due(now) {
		return false
	}
	if j.prevWeek != wk {
		j.prev, j.prevWeek = prev, wk
	}
	prev = j.prev
	mailDue := j.Send != nil && mailLast < wk && j.retryDue(ctx, mailChannel, wk, now)
	chatDue := j.Chat != nil && chatLast < wk && j.retryDue(ctx, chatChannel, wk, now)
	if !mailDue && !chatDue {
		return false
	}
	failAll := func() {
		if mailDue {
			j.failed(ctx, mailChannel, wk, now)
		}
		if chatDue {
			j.failed(ctx, chatChannel, wk, now)
		}
	}
	d, err := Build(ctx, j.Src, now, prev, j.Top)
	if err != nil {
		failAll()
		j.Log.Error("digest: cannot build", "err", err)
		return false
	}
	if j.SLA != nil {
		osrc, ok := j.Src.(OverdueSource)
		if !ok {
			j.Log.Error("digest: the source cannot read overdue findings")
			failAll()
			return false
		}
		if err := d.AddOverdue(ctx, osrc, *j.SLA, j.Top); err != nil {
			failAll()
			j.Log.Error("digest: cannot build", "err", err)
			return false
		}
	}
	sent := false
	if mailDue {
		subject, body := d.Render(j.PublicURL)
		if err := j.Send.SendText(ctx, subject, body); err != nil {
			j.failed(ctx, mailChannel, wk, now)
			j.Log.Error("digest: send failed", "channel", "email", "err", err, "attempt", j.tries(ctx, mailChannel).Tries)
		} else {
			sent = true
			j.saved(ctx, mailChannel, wk, d.ActNow, d.ActNow)
		}
	}
	if chatDue {
		title, text, link := d.RenderChat(j.PublicURL)
		if err := j.Chat.Send(ctx, notify.Message{Title: title, Text: text, Link: link, Severity: notify.SevInfo}); err != nil {
			j.failed(ctx, chatChannel, wk, now)
			j.Log.Error("digest: send failed", "channel", "matrix", "err", err, "attempt", j.tries(ctx, chatChannel).Tries)
		} else {
			sent = true
			// The mail channel saves the act-now total. Without it the chat channel does.
			act := -1
			if j.Send == nil {
				act = d.ActNow
			}
			j.saved(ctx, chatChannel, wk, act, d.ActNow)
		}
	}
	return sent
}

// saved records a sent digest. The message is out, so a failed save must never lead to a second
// send in this process: the save is kept as pending and repeated at every tick (retrySaves).
// Only a restart before the save works can send the week again; that duplicate is accepted
// because a lost digest is worse.
func (j *Job) saved(ctx context.Context, ch string, wk int64, act, shown int) {
	if j.tries(ctx, ch).Tries > 0 {
		j.setTries(ctx, ch, store.DigestTry{}) // the failures are over
	}
	if err := j.saveState(ctx, ch, wk, act); err != nil {
		if j.pending == nil {
			j.pending = map[string]pendingSave{}
		}
		j.pending[ch] = pendingSave{week: wk, act: act}
		j.Log.Error("digest: sent, but the state could not be saved; the save is repeated", "channel", ch, "err", err)
		return
	}
	j.Log.Info("weekly digest sent", "channel", ch, "week", wk, "act_now", shown)
}

// saveState writes the sent week of one channel.
func (j *Job) saveState(ctx context.Context, ch string, wk int64, act int) error {
	if ch == mailChannel {
		return j.Src.SetDigestState(ctx, wk, act)
	}
	channelState, ok := j.Src.(ChannelState)
	if !ok {
		return fmt.Errorf("digest: source does not support channel state")
	}
	return channelState.SetDigestChannelWeek(ctx, chatChannel, wk, act)
}

// retrySaves repeats the state saves that failed after a successful send.
func (j *Job) retrySaves(ctx context.Context) {
	for ch, p := range j.pending {
		if err := j.saveState(ctx, ch, p.week, p.act); err != nil {
			j.Log.Warn("digest: the state save is still failing", "channel", ch, "err", err)
			continue
		}
		delete(j.pending, ch)
		j.Log.Info("digest: the state was saved after a retry", "channel", ch, "week", p.week)
	}
}

// tries returns the retry state of a channel: the saved one, or the one in memory when it is
// newer (a save may have failed).
func (j *Job) tries(ctx context.Context, ch string) store.DigestTry {
	t := j.mem[ch]
	if ts, ok := j.Src.(TryState); ok {
		p, err := ts.DigestTry(ctx, ch)
		if err != nil {
			j.Log.Warn("digest: cannot read the retry state", "channel", ch, "err", err)
		} else if p.Week > t.Week || p.Week == t.Week && p.Tries >= t.Tries {
			t = p
		}
	}
	return t
}

func (j *Job) setTries(ctx context.Context, ch string, t store.DigestTry) {
	if j.mem == nil {
		j.mem = map[string]store.DigestTry{}
	}
	j.mem[ch] = t
	if ts, ok := j.Src.(TryState); ok {
		if err := ts.SetDigestTry(ctx, ch, t); err != nil {
			j.Log.Warn("digest: cannot save the retry state", "channel", ch, "err", err)
		}
	}
}

// retryDue reports whether a send to the channel may be tried now: it never failed in this week,
// or the wait after the last failure is over.
func (j *Job) retryDue(ctx context.Context, ch string, wk int64, now time.Time) bool {
	if _, waiting := j.pending[ch]; waiting {
		return false // sent already, only the save is open
	}
	t := j.tries(ctx, ch)
	return t.Week != wk || t.Tries == 0 || !now.Before(t.Last.Add(retryDelay(t.Tries)))
}

// failed counts one failed send of the week and saves it.
func (j *Job) failed(ctx context.Context, ch string, wk int64, now time.Time) {
	t := j.tries(ctx, ch)
	if t.Week != wk {
		t = store.DigestTry{Week: wk}
	}
	t.Tries++
	t.Last = now
	j.setTries(ctx, ch, t)
}

// expire marks the digest of an earlier week as lost when it failed to the end of that week
// and was never sent. It logs this once.
func (j *Job) expire(ctx context.Context, ch string, sentWeek, wk int64) {
	t := j.tries(ctx, ch)
	if t.Week == 0 || t.Week >= wk || sentWeek >= t.Week || j.lost[ch] >= t.Week {
		return
	}
	if j.lost == nil {
		j.lost = map[string]int64{}
	}
	j.lost[ch] = t.Week
	j.Log.Error("digest: gave up, the digest of the week was never sent", "channel", ch, "week", t.Week, "failed_tries", t.Tries)
	if ts, ok := j.Src.(TryState); ok {
		if err := ts.SetDigestLost(ctx, ch, t.Week); err != nil {
			j.Log.Warn("digest: cannot save the lost week", "channel", ch, "err", err)
		}
	}
	j.setTries(ctx, ch, store.DigestTry{})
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
