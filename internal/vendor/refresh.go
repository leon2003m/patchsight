package vendor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/feedhttp"
	"patchsight/internal/store"
)

const (
	// A download fails when no byte arrives for idleTimeout (the answer, or the next part of the body), and at the
	// latest after maxDownload. The size of the file therefore does not matter: a slow link that keeps delivering
	// finishes, a dead one fails fast. The Debian tracker file is the large one; the per-CVE documents are small.
	idleTimeout  = time.Minute
	maxDownload  = time.Hour
	queryIdle    = 90 * time.Second // ubuntu.com answers some CVE documents only after 40 s and more
	maxQuery     = 3 * time.Minute
	checkEvery   = time.Minute
	retryAfter   = time.Hour       // after a failure, at most this long (or Refresh if shorter)
	backoffFirst = 5 * time.Minute // wait after the first failed round of a per-CVE source; doubles up to retryAfter
	// DefaultRedHatPerMinute is the default rate limit of the Red Hat adapter.
	DefaultRedHatPerMinute = 20
)

// Refresher keeps the vendor verdicts up to date. Debian: one download of the
// tracker JSON per Refresh, only the releases the hosts run (or the config
// lists). Red Hat and Ubuntu: one small query per CVE that currently has a finding on a
// host of that family, at most PerMinute per minute and each CVE at most once per
// Refresh; never a bulk crawl. A failure keeps the last good data.
type Refresher struct {
	Store           *store.Store
	DebianURL       string // "" = off
	DebianReleases  []string
	RedHatURL       string // "" = off; the base of <CVE>.json
	PerMinute       int    // Red Hat queries per minute (0 = DefaultRedHatPerMinute)
	UbuntuURL       string // "" = off; the base of <CVE>.json
	UbuntuPerMinute int    // Ubuntu queries per minute (0 = DefaultRedHatPerMinute)
	Refresh         time.Duration
	AllowHTTP       bool // lab/test only: plain http URLs and redirects
	Log             *slog.Logger
	HTTP            *http.Client
	Now             func() time.Time // nil = time.Now
	// Sleep waits between two Red Hat queries (nil = a context-aware timer).
	Sleep func(ctx context.Context, d time.Duration)
	// QueryIdle and MaxQuery are the limits of one per-CVE query (0 = queryIdle, maxQuery).
	QueryIdle, MaxQuery time.Duration

	// backoff is the failed-round state of each per-CVE source (name -> state). Run uses it from one goroutine only.
	backoff map[string]*roundBackoff
}

// roundBackoff holds how often the rounds of one per-CVE source failed in a row and when the next one may start.
// A round that stops because the service is down or rate limiting counts as failed. Without it every new
// round (each minute) asks the next CVE and waits for its timeout again, as long as the service stays down.
type roundBackoff struct {
	fails int
	until time.Time
}

func (r *Refresher) waiting(src string) (time.Duration, bool) {
	b := r.backoff[src]
	if b == nil {
		return 0, false
	}
	d := b.until.Sub(r.now())
	return d, d > 0
}

func (r *Refresher) roundFailed(src string) time.Duration {
	if r.backoff == nil {
		r.backoff = map[string]*roundBackoff{}
	}
	b := r.backoff[src]
	if b == nil {
		b = &roundBackoff{}
		r.backoff[src] = b
	}
	b.fails++
	d := backoffFirst
	for i := 1; i < b.fails && d < retryAfter; i++ {
		d *= 2
	}
	d = min(d, retryAfter)
	b.until = r.now().Add(d)
	return d
}

func (r *Refresher) roundOK(src string) { delete(r.backoff, src) }

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Refresher) perMinute() int {
	if r.PerMinute <= 0 {
		return DefaultRedHatPerMinute
	}
	return r.PerMinute
}

func (r *Refresher) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return feedhttp.Client(0, r.AllowHTTP, false) // the limits are set per request (get)
}

func (r *Refresher) sleep(ctx context.Context, d time.Duration) {
	if r.Sleep != nil {
		r.Sleep(ctx, d)
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// Run prunes what is switched off, then does one round immediately and checks
// every minute what is due.
func (r *Refresher) Run(ctx context.Context) {
	r.PruneOff(ctx)
	for {
		r.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// PruneOff removes the data and state of every source that is switched off.
func (r *Refresher) PruneOff(ctx context.Context) {
	for src, u := range map[string]string{store.VendorDebian: r.DebianURL, store.VendorRedHat: r.RedHatURL, store.VendorUbuntu: r.UbuntuURL} {
		if u == "" {
			if err := r.Store.ClearVendorSource(ctx, src); err != nil {
				r.Log.Error("clear vendor verdicts", "source", src, "err", err)
			}
		}
	}
}

// Once runs the adapters that are on and due.
func (r *Refresher) Once(ctx context.Context) {
	if r.DebianURL != "" && ctx.Err() == nil {
		r.debianOnce(ctx)
	}
	if r.RedHatURL != "" && ctx.Err() == nil {
		r.redhatOnce(ctx)
	}
	if r.UbuntuURL != "" && ctx.Err() == nil {
		r.ubuntuOnce(ctx)
	}
}

func (r *Refresher) due(lastTry, errText string) bool {
	wait := r.Refresh
	if errText != "" {
		wait = min(wait, retryAfter)
	}
	t, err := time.Parse(time.RFC3339Nano, lastTry)
	return err != nil || r.now().Sub(t) >= wait
}

// get starts a download. It fails when nothing arrives for idle, and after total at the latest.
func (r *Refresher) get(ctx context.Context, u string, idle, total time.Duration) (*http.Response, error) {
	pu, perr := url.Parse(u)
	if perr != nil || pu.Host == "" || (pu.Scheme != "https" && !(pu.Scheme == "http" && r.AllowHTTP)) {
		return nil, errors.New("URL is not https")
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	d := &deadline{idle: idle, cancel: cancel}
	d.timer = time.AfterFunc(idle, func() { d.idled.Store(true); cancel() })
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		d.stop()
		return nil, err
	}
	req.Header.Set("User-Agent", "patchsight")
	resp, err := r.client().Do(req)
	if err != nil {
		d.stop()
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return nil, fmt.Errorf("download: %w", d.explain(err))
	}
	d.timer.Reset(idle) // the answer started: the body gets its own idle time
	resp.Body = &idleBody{ReadCloser: resp.Body, d: d}
	return resp, nil
}

// deadline is the idle timer and the total limit of one download.
type deadline struct {
	idle   time.Duration
	timer  *time.Timer
	cancel context.CancelFunc
	idled  atomic.Bool
}

func (d *deadline) stop() { d.timer.Stop(); d.cancel() }

// explain names an idle timeout (the context was only cancelled by our timer) instead of "context canceled".
func (d *deadline) explain(err error) error {
	if err != nil && d.idled.Load() {
		return fmt.Errorf("no data for %s: %w", d.idle, context.DeadlineExceeded)
	}
	return err
}

// idleBody restarts the idle timer whenever data arrives.
type idleBody struct {
	io.ReadCloser
	d        *deadline
	timedOut bool // a read ran into the idle time or the total limit
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.d.timer.Reset(b.d.idle)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		err = b.d.explain(err)
		b.timedOut = b.timedOut || errors.Is(err, context.DeadlineExceeded)
	}
	return n, err
}

func (b *idleBody) Close() error { err := b.ReadCloser.Close(); b.d.stop(); return err }

// debianReleaseSet is the releases to keep: the configured ones plus those the
// hosts run (sorted, valid names only).
func (r *Refresher) debianReleaseSet(ctx context.Context) ([]string, error) {
	on, err := r.Store.DebianReleasesOnHosts(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range append(slices.Clone(r.DebianReleases), on...) {
		if ValidRelease(c) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (r *Refresher) debianOnce(ctx context.Context) {
	rels, err := r.debianReleaseSet(ctx)
	if err != nil {
		r.Log.Error("vendor verdicts: read releases", "err", err)
		return
	}
	if len(rels) == 0 {
		return // no Debian host and none configured: nothing to download
	}
	states, err := r.Store.VendorStates(ctx)
	if err != nil {
		r.Log.Error("vendor verdicts: read state", "err", err)
		return
	}
	want := strings.Join(rels, ",")
	if st, ok := states[store.VendorDebian]; ok {
		// a new release on the hosts is fetched at once, unless the last try failed
		if !r.due(st.LastTry, st.Error) && !(st.DataDate != want && st.Error == "") {
			return
		}
	}
	r.Log.Info("vendor verdict refresh started", "source", store.VendorDebian, "releases", want)
	start := time.Now()
	n, err := r.refreshDebian(ctx, rels, want)
	took := time.Since(start).Round(time.Millisecond).String()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Log.Warn("vendor verdict refresh failed, keeping the last good data", "source", store.VendorDebian, "duration", took, "err", err)
		if ferr := r.Store.SaveVendorFailure(ctx, store.VendorDebian, exploit.OneLine(err.Error())); ferr != nil {
			r.Log.Error("save vendor failure", "source", store.VendorDebian, "err", ferr)
		}
		return
	}
	r.Log.Info("vendor verdicts refreshed", "source", store.VendorDebian, "rows", n, "duration", took)
}

func (r *Refresher) refreshDebian(ctx context.Context, rels []string, dataDate string) (int, error) {
	resp, err := r.get(ctx, r.DebianURL, idleTimeout, maxDownload)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	body, err := exploit.OpenFeed(resp.Body, MaxDebianBytes)
	if err != nil {
		return 0, err
	}
	want := map[string]bool{}
	for _, c := range rels {
		want[c] = true
	}
	t0 := time.Now()
	res, err := ParseDebian(body, want)
	if err != nil {
		return 0, err
	}
	parse := time.Since(t0)
	t0 = time.Now()
	err = r.Store.ReplaceVendorSource(ctx, store.VendorDebian, res.Rows, dataDate)
	r.Log.Info("vendor verdicts stored", "source", store.VendorDebian, "rows", len(res.Rows), "skipped_entries", res.Skipped,
		"parse_duration", parse.Round(time.Millisecond).String(), "write_duration", time.Since(t0).Round(time.Millisecond).String())
	return len(res.Rows), err
}

// cveSource describes a per-CVE adapter.
type cveSource struct {
	name  string
	base  string
	osIDs []string
	rate  int
	max   int64
	parse func(io.Reader, string) ([]store.VendorVerdict, error)
	// unknown reports whether the body of a 404 says that the source does not know the CVE.
	unknown func(body io.Reader, cve string) bool
}

// maxNotFoundBytes bounds the body of a 404 answer; the real ones are below 100 bytes.
const maxNotFoundBytes = 4 << 10

type notFoundBody struct {
	Message string `json:"message"`
}

// redHatUnknown matches the 404 of the Red Hat Security Data API: a JSON string that holds
// {"message":"Not Found"}. A wrong path of the same host answers with an empty or an HTML body.
func redHatUnknown(r io.Reader, _ string) bool {
	var s string
	var b notFoundBody
	return json.NewDecoder(io.LimitReader(r, maxNotFoundBytes)).Decode(&s) == nil &&
		json.Unmarshal([]byte(s), &b) == nil && b.Message == "Not Found"
}

// ubuntuUnknown matches the 404 of the Ubuntu Security API, which names the CVE.
func ubuntuUnknown(r io.Reader, cve string) bool {
	var b notFoundBody
	return json.NewDecoder(io.LimitReader(r, maxNotFoundBytes)).Decode(&b) == nil &&
		b.Message == "CVE with id '"+cve+"' does not exist"
}

func (r *Refresher) perCVEOnce(ctx context.Context, src cveSource) {
	if wait, ok := r.waiting(src.name); ok {
		r.Log.Debug("vendor verdicts: waiting after failed rounds", "source", src.name, "wait", wait.Round(time.Second).String())
		return
	}
	cves, err := r.Store.FindingCVEs(ctx, src.osIDs...)
	if err != nil {
		r.Log.Error("vendor verdicts: read CVEs", "source", src.name, "err", err)
		return
	}
	if n, err := r.Store.PruneVendorCVE(ctx, src.name, cves); err != nil {
		r.Log.Error("vendor verdicts: prune", "source", src.name, "err", err)
	} else if n > 0 {
		r.Log.Info("vendor verdicts pruned", "source", src.name, "cves", n)
	}
	states, err := r.Store.VendorCVEStates(ctx, src.name)
	if err != nil {
		r.Log.Error("vendor verdicts: read state", "source", src.name, "err", err)
		return
	}
	todo := r.queue(cves, states, src.rate)
	if len(todo) == 0 {
		return
	}
	gap := time.Minute / time.Duration(src.rate)
	start := time.Now()
	ok, failed := 0, 0
	for i, c := range todo {
		if ctx.Err() != nil {
			return
		}
		if i > 0 {
			r.sleep(ctx, gap)
		}
		stop, err := r.queryCVE(ctx, src, c)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failed++
			r.Log.Warn("vendor verdict query failed, keeping the last data", "source", src.name, "cve", c, "err", err)
			if ferr := r.Store.SaveVendorCVEFailure(ctx, src.name, c, exploit.OneLine(err.Error())); ferr != nil {
				r.Log.Error("save vendor failure", "source", src.name, "err", ferr)
			}
			if stop {
				// Rate limited or the service is down: do not start a new round at once. A new round would ask
				// the next CVE and fail again, every minute, as long as this lasts.
				wait := r.roundFailed(src.name)
				r.Log.Warn("vendor verdicts: service not usable, next round later", "source", src.name, "wait", wait.String())
				return
			}
			continue
		}
		ok++
	}
	if ok > 0 {
		r.roundOK(src.name)
	}
	r.Log.Info("vendor verdicts refreshed", "source", src.name, "queried", ok+failed, "failed", failed,
		"cves_with_findings", len(cves), "duration", time.Since(start).Round(time.Millisecond).String())
}

// queue picks the CVEs of one round, at most rate: those never asked first, then the due ones by the age of
// their last try. So a CVE that failed (slow answer) goes to the back and cannot block the others.
func (r *Refresher) queue(cves []string, states map[string]store.CVEQueryState, rate int) []string {
	type item struct {
		cve   string
		tried time.Time // zero = never
	}
	var due []item
	for _, c := range cves {
		if !exploit.ValidCVE(c) {
			continue
		}
		st, ok := states[c]
		if ok && !r.due(st.LastTry, st.Error) {
			continue
		}
		t, _ := time.Parse(time.RFC3339Nano, st.LastTry)
		due = append(due, item{c, t})
	}
	slices.SortStableFunc(due, func(a, b item) int { return a.tried.Compare(b.tried) })
	due = due[:min(len(due), rate)] // the rest waits for the next round: that is the rate limit
	out := make([]string, len(due))
	for i, d := range due {
		out[i] = d.cve
	}
	return out
}

func (r *Refresher) redhatOnce(ctx context.Context) {
	r.perCVEOnce(ctx, cveSource{name: store.VendorRedHat, base: r.RedHatURL, osIDs: store.RedHatFamily,
		rate: r.perMinute(), max: MaxRedHatBytes, parse: ParseRedHat, unknown: redHatUnknown})
}

func (r *Refresher) ubuntuOnce(ctx context.Context) {
	rate := r.UbuntuPerMinute
	if rate <= 0 {
		rate = DefaultRedHatPerMinute
	}
	r.perCVEOnce(ctx, cveSource{name: store.VendorUbuntu, base: r.UbuntuURL, osIDs: []string{"ubuntu"},
		rate: rate, max: MaxUbuntuBytes, parse: ParseUbuntu, unknown: ubuntuUnknown})
}

// queryCVE asks for one CVE. stop=true: do not send more requests this round (the service is not usable:
// rate limit, server error, no connection). A connected service that answers this one CVE too slowly is no
// reason to stop: the error starts with store.SlowAnswerPrefix.
func (r *Refresher) queryCVE(ctx context.Context, src cveSource, cve string) (stop bool, err error) {
	u := strings.TrimRight(src.base, "/") + "/" + cve + ".json"
	idle, total := r.QueryIdle, r.MaxQuery
	if idle <= 0 {
		idle = queryIdle
	}
	if total <= 0 {
		total = maxQuery
	}
	// A timeout without a connection (dial, TLS) means the service is not reachable.
	var connected atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { connected.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	resp, err := r.get(traced, u, idle, total)
	if err != nil {
		if ctx.Err() == nil && connected.Load() && errors.Is(err, context.DeadlineExceeded) {
			return false, slowAnswer(err)
		}
		return true, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		// Only the service's own "unknown CVE" answer removes what is stored. Any other 404 (wrong base URL,
		// proxy) is a failure: the last good data stays.
		if !src.unknown(resp.Body, cve) {
			return false, errors.New("download: HTTP 404, not the CVE service's answer for an unknown CVE (check the URL)")
		}
		return false, r.Store.SaveVendorCVENotFound(ctx, src.name, cve)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	rows, err := readVerdicts(resp.Body, src, cve)
	if err != nil {
		if b, ok := resp.Body.(*idleBody); ok && b.timedOut {
			err = slowAnswer(err)
		}
		return false, err
	}
	return false, r.Store.SaveVendorCVE(ctx, src.name, cve, rows)
}

func readVerdicts(r io.Reader, src cveSource, cve string) ([]store.VendorVerdict, error) {
	body, err := exploit.OpenFeed(r, src.max)
	if err != nil {
		return nil, err
	}
	return src.parse(body, cve)
}

func slowAnswer(err error) error { return fmt.Errorf("%s%w", store.SlowAnswerPrefix, err) }
