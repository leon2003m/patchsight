// Package vexrefresh downloads the VEX repositories (VEX Hub and the like) that
// Trivy reads with `--vex repo`, into the Trivy cache dir. Scans never download
// them (--skip-vex-repo-update): one periodic download, like dbrefresh does for
// the vulnerability DB. It downloads into a fresh temporary cache dir on the
// same volume, validates the result and swaps the vex/ directory in; on any
// failure the old copy stays.
package vexrefresh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/runutil"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

const (
	tmpPrefix      = ".vex-refresh-"
	defaultTimeout = 10 * time.Minute
)

// Options configures one download.
type Options struct {
	Binary   string // trivy executable
	CacheDir string // the scanner's cache dir (gets a vex/ directory)
	VEX      vuln.VEXOptions
	Timeout  time.Duration // 0 = 10 min
}

// Run downloads the repositories once and swaps them in. It returns an error
// (and keeps the old copy) when the download fails or yields nothing.
func Run(ctx context.Context, o Options) error {
	if o.Binary == "" {
		o.Binary = "trivy"
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.CacheDir == "" {
		return errors.New("cache dir is empty")
	}
	if err := os.MkdirAll(o.CacheDir, 0o750); err != nil {
		return err
	}
	cleanStale(o.CacheDir)
	tmp, err := os.MkdirTemp(o.CacheDir, tmpPrefix)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			slog.Warn("VEX refresh: remove temporary directory", "path", tmp, "err", err)
		}
	}()
	home := filepath.Join(tmp, "home")
	cache := filepath.Join(tmp, "cache")
	for _, d := range []string{home, cache} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := o.VEX.WriteRepoConfig(home); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, o.Binary, "vex", "repo", "download", "--quiet", "--cache-dir", cache) // #nosec G204 -- operator-configured binary, fixed args
	cmd.Env = append(cleanEnv(os.Environ()), "HOME="+home, "TMPDIR="+tmp)
	cmd.Dir = tmp
	out := &runutil.Tail{Max: 4 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("trivy vex repo download failed: %w: %s", err, out.String())
	}
	fresh := filepath.Join(cache, "vex")
	if !nonEmptyDir(fresh) {
		return errors.New("trivy downloaded no vex/ directory (check vex.repo_urls and the Trivy version)")
	}
	return swap(filepath.Join(o.CacheDir, "vex"), fresh)
}

// State is where the refresher keeps the state of the download. *store.Store implements it.
type State interface {
	VEXFeedState(ctx context.Context) (st store.FeedState, ok bool, err error)
	SaveVEXSuccess(ctx context.Context) error
	SaveVEXFailure(ctx context.Context, msg string) error
}

const (
	checkEvery = time.Minute
	retryBase  = 5 * time.Minute // wait after the first failure; it doubles at each failure
	retryMax   = time.Hour       // the longest wait after a failure (or Interval if shorter)
)

// retryDelay is the wait after the given number of failed downloads in a row: 5 minutes,
// doubling, at most one hour.
func retryDelay(fails int) time.Duration {
	d := retryBase
	for i := 1; i < fails && d < retryMax; i++ {
		d *= 2
	}
	return min(d, retryMax)
}

// Refresher downloads the repositories when the last try is older than Interval, or older than the
// retry wait after a failure (5 minutes, doubling, at most 1 hour), and keeps the state like the other feeds do (doctor reads it). A failed
// download keeps the previous copy; scans keep using it.
type Refresher struct {
	Opts     Options
	State    State
	Interval time.Duration
	Log      *slog.Logger
	Now      func() time.Time                     // nil = time.Now
	Download func(context.Context, Options) error // nil = Run
}

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Loop checks every minute whether a download is due, starting at once.
func (r *Refresher) Loop(ctx context.Context) {
	for {
		r.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// Once downloads the repositories if a download is due.
func (r *Refresher) Once(ctx context.Context) {
	st, ok, err := r.State.VEXFeedState(ctx)
	if err != nil {
		r.Log.Error("read vex repository state", "err", err)
		return
	}
	if ok {
		wait := r.Interval
		if st.Error != "" {
			wait = min(wait, retryDelay(max(st.Fails, 1)))
		}
		if t, err := time.Parse(time.RFC3339Nano, st.LastTry); err == nil && r.now().Sub(t) < wait {
			return
		}
	}
	dl := r.Download
	if dl == nil {
		dl = Run
	}
	if err := dl(ctx, r.Opts); err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Log.Error("vex repository download failed (the previous copy stays)", "err", err, "failed_in_a_row", st.Fails+1, "last_ok", st.LastOK, "next_try_in", min(r.Interval, retryDelay(st.Fails+1)).String())
		if ferr := r.State.SaveVEXFailure(ctx, exploit.OneLine(err.Error())); ferr != nil {
			r.Log.Error("save vex repository failure", "err", ferr)
		}
		return
	}
	r.Log.Info("vex repositories refreshed")
	if serr := r.State.SaveVEXSuccess(ctx); serr != nil {
		r.Log.Error("save vex repository state", "err", serr)
	}
}

func nonEmptyDir(d string) bool {
	ents, err := os.ReadDir(d)
	return err == nil && len(ents) > 0
}

// cleanEnv drops the variables that would redirect Trivy's config or cache.
func cleanEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name == "HOME" || name == "TMPDIR" || strings.HasPrefix(name, "XDG_") || strings.HasPrefix(name, "TRIVY_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// swap puts newDir at live: the old copy is moved aside, the new one renamed in.
func swap(live, newDir string) error {
	if _, err := os.Lstat(live); errors.Is(err, os.ErrNotExist) {
		return os.Rename(newDir, live)
	}
	aside := live + ".old"
	_ = os.RemoveAll(aside)
	if err := os.Rename(live, aside); err != nil {
		return err
	}
	if err := os.Rename(newDir, live); err != nil {
		_ = os.Rename(aside, live) // roll back
		return err
	}
	return os.RemoveAll(aside)
}

func cleanStale(cache string) {
	ents, _ := filepath.Glob(filepath.Join(cache, tmpPrefix+"*"))
	for _, e := range ents {
		_ = os.RemoveAll(e)
	}
}
