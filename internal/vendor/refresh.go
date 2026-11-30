package vendor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/store"
)

const (
	downloadTimeout = 3 * time.Minute
	rhTimeout       = 30 * time.Second
	checkEvery      = time.Minute
	retryAfter      = time.Hour // after a failure, at most this long (or Refresh if shorter)
	maxRedirects    = 3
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
}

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
	return &http.Client{Timeout: downloadTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !r.AllowHTTP {
			return errors.New("redirect to a non-https URL")
		}
		return nil
	}}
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

func (r *Refresher) get(ctx context.Context, u string, timeout time.Duration) (*http.Response, error) {
	pu, perr := url.Parse(u)
	if perr != nil || pu.Host == "" || (pu.Scheme != "https" && !(pu.Scheme == "http" && r.AllowHTTP)) {
		return nil, errors.New("URL is not https")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", "patchsight")
	resp, err := r.client().Do(req)
	if err != nil {
		cancel()
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return nil, fmt.Errorf("download: %w", err)
	}
	resp.Body = &cancelBody{resp.Body, cancel}
	return resp, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelBody) Close() error { err := c.ReadCloser.Close(); c.cancel(); return err }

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
	resp, err := r.get(ctx, r.DebianURL, downloadTimeout)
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
}

func (r *Refresher) perCVEOnce(ctx context.Context, src cveSource) {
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
	var todo []string
	for _, c := range cves {
		if !exploit.ValidCVE(c) {
			continue
		}
		if st, ok := states[c]; ok && !r.due(st.LastTry, st.Error) {
			continue
		}
		todo = append(todo, c)
		if len(todo) >= src.rate {
			break // the rest waits for the next round: that is the rate limit
		}
	}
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
				break // rate limited or the service is down: wait for the next round
			}
			continue
		}
		ok++
	}
	r.Log.Info("vendor verdicts refreshed", "source", src.name, "queried", ok+failed, "failed", failed,
		"cves_with_findings", len(cves), "duration", time.Since(start).Round(time.Millisecond).String())
}

func (r *Refresher) redhatOnce(ctx context.Context) {
	r.perCVEOnce(ctx, cveSource{name: store.VendorRedHat, base: r.RedHatURL, osIDs: []string{"rhel", "rocky", "almalinux", "centos"},
		rate: r.perMinute(), max: MaxRedHatBytes, parse: ParseRedHat})
}

func (r *Refresher) ubuntuOnce(ctx context.Context) {
	rate := r.UbuntuPerMinute
	if rate <= 0 {
		rate = DefaultRedHatPerMinute
	}
	r.perCVEOnce(ctx, cveSource{name: store.VendorUbuntu, base: r.UbuntuURL, osIDs: []string{"ubuntu"},
		rate: rate, max: MaxUbuntuBytes, parse: ParseUbuntu})
}

// queryCVE asks for one CVE. stop=true: do not send more requests this round.
func (r *Refresher) queryCVE(ctx context.Context, src cveSource, cve string) (stop bool, err error) {
	u := strings.TrimRight(src.base, "/") + "/" + cve + ".json"
	resp, err := r.get(ctx, u, rhTimeout)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return false, r.Store.SaveVendorCVE(ctx, src.name, cve, nil) // nothing on this CVE
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	body, err := exploit.OpenFeed(resp.Body, src.max)
	if err != nil {
		return false, err
	}
	rows, err := src.parse(body, cve)
	if err != nil {
		return false, err
	}
	return false, r.Store.SaveVendorCVE(ctx, src.name, cve, rows)
}
