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
	defer os.RemoveAll(tmp)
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
	out := &tail{max: 4 << 10}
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

// Loop downloads at once and then every interval until ctx is done. Errors are
// logged and retried at the next tick; scans keep using the last good copy.
func Loop(ctx context.Context, o Options, interval time.Duration, log *slog.Logger) {
	for {
		if err := Run(ctx, o); err != nil {
			log.Error("vex repository download failed (the previous copy stays)", "err", err)
		} else {
			log.Info("vex repositories refreshed")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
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

type tail struct {
	max int
	b   []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}
func (t *tail) String() string { return string(t.b) }
