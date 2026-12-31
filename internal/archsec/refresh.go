package archsec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/feedhttp"
	"patchsight/internal/store"
)

const (
	downloadTimeout = 3 * time.Minute
	checkEvery      = time.Minute
	retryAfter      = time.Hour // after a failure, at most this long (or Refresh if shorter)
)

// Refresher downloads the Arch Linux Security Tracker and replaces the stored data. A download
// that fails any check keeps the last good data and is retried later. The data is never replaced
// in part.
type Refresher struct {
	Store     *store.Store
	URL       string // "" = off
	Refresh   time.Duration
	AllowHTTP bool // lab and test only: plain http URLs and redirects
	Log       *slog.Logger
	// HTTP is the client (nil = one with timeout and https-only redirects).
	HTTP *http.Client
	Now  func() time.Time // nil = time.Now
}

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run does one round immediately and then checks every minute whether a download is due.
func (r *Refresher) Run(ctx context.Context) {
	if r.URL == "" { // switched off: the data of an earlier run goes away
		if err := r.Store.ClearArchTracker(ctx); err != nil {
			r.Log.Error("clear arch tracker", "err", err)
		}
		return
	}
	for {
		r.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// Once downloads the tracker if it is due: the last attempt is older than Refresh, or older than
// an hour after a failure.
func (r *Refresher) Once(ctx context.Context) {
	st, ok, err := r.Store.ArchFeedState(ctx)
	if err != nil {
		r.Log.Error("read arch tracker state", "err", err)
		return
	}
	if ok {
		wait := r.Refresh
		if st.Error != "" {
			wait = min(wait, retryAfter)
		}
		if t, err := time.Parse(time.RFC3339Nano, st.LastTry); err == nil && r.now().Sub(t) < wait {
			return
		}
	}
	start := time.Now()
	n, err := r.refresh(ctx)
	took := time.Since(start).Round(time.Millisecond).String()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Log.Warn("arch tracker refresh failed, keeping the last good data", "duration", took, "err", err)
		if ferr := r.Store.SaveArchFailure(ctx, exploit.OneLine(err.Error())); ferr != nil {
			r.Log.Error("save arch tracker failure", "err", ferr)
		}
		return
	}
	r.Log.Info("arch tracker refreshed", "rows", n, "duration", took)
}

// refresh downloads, validates and stores the tracker. It returns the number of stored rows.
func (r *Refresher) refresh(ctx context.Context) (int, error) {
	pu, err := url.Parse(r.URL)
	if err != nil || pu.Host == "" || (pu.Scheme != "https" && !(pu.Scheme == "http" && r.AllowHTTP)) {
		return 0, errors.New("feed URL is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "patchsight")
	hc := r.HTTP
	if hc == nil {
		hc = feedhttp.Client(downloadTimeout, r.AllowHTTP, false)
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return 0, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	body, err := exploit.OpenFeed(resp.Body, MaxBytes)
	if err != nil {
		return 0, err
	}
	rows, err := ParseTracker(body)
	if err != nil {
		return 0, err
	}
	return len(rows), r.Store.ReplaceArchTracker(ctx, rows, r.now().UTC().Format("2006-01-02"))
}
