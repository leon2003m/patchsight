// Package dbrefresh updates the Trivy vulnerability DB without the skip logic of
// `trivy --download-db-only` (which keeps the old DB while its NextUpdate is in the
// future). It downloads into a fresh temporary cache dir on the same volume, validates
// the result and swaps the db/ directory in; on any failure the old DB stays. The Java DB
// (java-db/, needed to scan jars offline) is refreshed the same way, independently; its download
// is skipped when the remote manifest digest did not change, and refused early when the disk is
// too small (java.go).
package dbrefresh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"patchsight/internal/runutil"
	"patchsight/internal/vuln"
)

const (
	tmpPrefix      = ".db-refresh-"
	defaultTimeout = 30 * time.Minute
)

// Options configures one refresh run.
type Options struct {
	Binary    string        // trivy executable
	CacheDir  string        // the scanner's cache dir (contains db/ and java-db/)
	ExtraArgs []string      // passed to both trivy calls, e.g. --db-repository
	Timeout   time.Duration // 0 = 30 min (per download)
	// JavaDBRepository is passed as --java-db-repository to the Java DB download. Empty: derived
	// from a --db-repository in ExtraArgs (<prefix>/trivy-db:N -> <prefix>/trivy-java-db:1), else
	// Trivy's built-in default.
	JavaDBRepository string
	SkipJavaDB       bool // do not refresh the Java DB at all
	// HTTPClient reads the Java DB manifest from the registry before a download. nil = default.
	HTTPClient *http.Client
}

// Result describes what a run did.
type Result struct {
	Old, New string // vulnerability DB versions ("" = none)
	Changed  bool

	// Java DB (jar analysis). Its failure never changes the fields above or Run's error.
	JavaOld, JavaNew string
	JavaChanged      bool
	JavaSkipped      bool
	JavaErr          error
	// JavaUnchanged: the remote manifest digest is the one of the installed Java DB, so nothing
	// was downloaded. JavaDigest is the remote manifest digest ("" = not read), JavaProbeErr why
	// it could not be read (the run then downloads as if the remote had changed).
	JavaUnchanged bool
	JavaDigest    string
	JavaProbeErr  error
}

// dbKind describes one of the two DBs Trivy keeps in its cache dir.
type dbKind struct {
	name string // for messages
	dir  string // subdirectory of the cache dir
	file string // the DB file inside it
	flag string // trivy download flag
}

var (
	kindVuln = dbKind{name: "DB", dir: "db", file: "trivy.db", flag: "--download-db-only"}
	kindJava = dbKind{name: "Java DB", dir: "java-db", file: "trivy-java.db", flag: "--download-java-db-only"}
)

// Run refreshes the vulnerability DB and then the Java DB. It returns an error (and keeps the
// old vulnerability DB) when its download or validation fails, or when the downloaded DB is older
// than the current one. A Java DB failure is reported in Result.JavaErr only and keeps the old
// Java DB; the two refreshes do not depend on each other.
func Run(ctx context.Context, o Options) (Result, error) {
	if o.Binary == "" {
		o.Binary = "trivy"
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.CacheDir == "" {
		return Result{}, errors.New("cache dir is empty")
	}
	if err := os.MkdirAll(o.CacheDir, 0o750); err != nil {
		return Result{}, err
	}
	// One refresh at a time: a second run exits with ErrLocked and touches nothing of the
	// first one (its temp dir, its swap). Everything below runs under the lock, so every
	// .db-refresh-* dir found by cleanStale belongs to a dead run.
	unlock, err := lock(o.CacheDir)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	cleanStale(o.CacheDir)

	old, nw, changed, err := refreshOne(ctx, o, kindVuln, nil, nil)
	res := Result{Old: old, New: nw, Changed: changed}
	if o.SkipJavaDB {
		res.JavaSkipped = true
		return res, err
	}
	repo := o.JavaDBRepository
	if repo == "" {
		repo = DeriveJavaRepository(o.ExtraArgs)
	}
	refreshJava(ctx, o, repo, &res)
	return res, err
}

// refreshOne downloads one DB kind into a fresh temp dir, validates it and swaps it in. A non-nil
// src (Java DB only) is the remote artifact that was probed; it is recorded next to the DB.
func refreshOne(ctx context.Context, o Options, k dbKind, more []string, src *source) (oldV, newV string, changed bool, err error) {
	cur := currentVersion(o.CacheDir, k)
	oldV = cur.version()

	// Same directory tree, so the final rename never crosses a filesystem.
	tmp, err := os.MkdirTemp(o.CacheDir, tmpPrefix)
	if err != nil {
		return oldV, "", false, err
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			slog.Warn("db refresh: remove temporary directory", "path", tmp, "err", err)
		}
	}()

	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	args := append([]string{"image", k.flag, "--no-progress", "--cache-dir", tmp}, o.ExtraArgs...)
	args = append(args, more...)
	cmd := exec.CommandContext(cctx, o.Binary, args...) // #nosec G204 -- operator-configured binary and args
	cmd.Env = childEnv(os.Environ(), tmp)
	out := &runutil.Tail{Max: 4 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return oldV, "", false, fmt.Errorf("trivy %s download failed: %w: %s", k.name, err, out.String())
	}

	newDB := filepath.Join(tmp, k.dir)
	nv, err := validate(newDB, k.file)
	if err != nil {
		return oldV, "", false, fmt.Errorf("downloaded %s rejected: %w", k.name, err)
	}
	newV = nv.UTC().Format(time.RFC3339)
	// Re-read the live DB right before the swap: it may have been replaced during the
	// download (a manual trivy run, a lagging mirror). A newer live DB is never replaced.
	cur = currentVersion(o.CacheDir, k)
	oldV = cur.version()
	if cur.present && nv.Before(cur.updatedAt) {
		return oldV, newV, false, fmt.Errorf("downloaded %s (%s) is older than the current one (%s): kept the old one", k.name, newV, oldV)
	}
	if src != nil {
		src.UpdatedAt = nv
	}
	if cur.present && nv.Equal(cur.updatedAt) {
		if src != nil {
			// Same DB under a new or not yet recorded digest: remember it, so the next run
			// needs no download. A failure here only costs that download.
			_ = writeSource(filepath.Join(o.CacheDir, k.dir), *src)
		}
		return oldV, newV, false, nil // already current
	}
	if src != nil {
		if err := writeSource(newDB, *src); err != nil {
			return oldV, newV, false, fmt.Errorf("record source: %w", err)
		}
	}
	if err := swap(filepath.Join(o.CacheDir, k.dir), newDB); err != nil {
		return oldV, newV, false, fmt.Errorf("swap: %w", err)
	}
	return oldV, newV, true, nil
}

// childEnv builds the environment of the trivy download from an explicit list, not from
// the whole environment of the process: secrets of other parts (tokens, passwords) never
// reach trivy. It keeps what a download needs: PATH and HOME, the CA bundle, the proxy,
// DOCKER_CONFIG and the TRIVY_* variables (for example TRIVY_USERNAME and TRIVY_PASSWORD
// of a mirror). The command line (--cache-dir) has priority over TRIVY_* variables.
// TMPDIR is always the temp dir of the run.
func childEnv(environ []string, tmp string) []string {
	env := make([]string, 0, 16)
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(name) {
		case "PATH", "HOME", "DOCKER_CONFIG", "SSL_CERT_FILE", "SSL_CERT_DIR",
			"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY":
			env = append(env, kv)
			continue
		}
		if strings.HasPrefix(name, "TRIVY_") {
			env = append(env, kv)
		}
	}
	return append(env, "TMPDIR="+tmp)
}

type liveDB struct {
	present   bool
	updatedAt time.Time
}

func (l liveDB) version() string {
	if !l.present {
		return ""
	}
	return l.updatedAt.UTC().Format(time.RFC3339)
}

// currentVersion reads the live DB of kind k; anything unreadable counts as missing.
func currentVersion(cache string, k dbKind) liveDB {
	if k.dir == kindVuln.dir {
		s := (&vuln.Trivy{CacheDir: cache}).DBStatus()
		return liveDB{present: s.Present, updatedAt: s.UpdatedAt}
	}
	t, err := validate(filepath.Join(cache, k.dir), k.file)
	if err != nil {
		return liveDB{}
	}
	return liveDB{present: true, updatedAt: t}
}

// DeriveJavaRepository maps a "--db-repository <prefix>/trivy-db[:tag]" among args to the
// matching "<prefix>/trivy-java-db:1" mirror path. It returns "" when args name no such repository.
func DeriveJavaRepository(args []string) string {
	repo := ""
	for i, a := range args {
		switch {
		case a == "--db-repository" && i+1 < len(args):
			repo = args[i+1]
		case strings.HasPrefix(a, "--db-repository="):
			repo = strings.TrimPrefix(a, "--db-repository=")
		}
	}
	if repo == "" {
		return ""
	}
	name := repo
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	prefix, ok := strings.CutSuffix(name, "/trivy-db")
	if !ok {
		return ""
	}
	return prefix + "/trivy-java-db:1"
}

func validate(dir, file string) (time.Time, error) {
	fi, err := os.Stat(filepath.Join(dir, file))
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return time.Time{}, fmt.Errorf("%s missing or empty", file)
	}
	f, err := os.Open(filepath.Join(dir, "metadata.json")) // #nosec G304 -- our own temp dir
	if err != nil {
		return time.Time{}, fmt.Errorf("metadata.json: %w", err)
	}
	defer func() {
		// metadata.json is read-only; the download result is already determined.
		_ = f.Close()
	}()
	var m struct {
		UpdatedAt time.Time `json:"UpdatedAt"`
	}
	if err := json.NewDecoder(io.LimitReader(f, vuln.MaxMetadataBytes)).Decode(&m); err != nil {
		return time.Time{}, fmt.Errorf("metadata.json: %w", err)
	}
	if m.UpdatedAt.IsZero() {
		return time.Time{}, errors.New("metadata.json has no UpdatedAt")
	}
	if m.UpdatedAt.After(time.Now().Add(24 * time.Hour)) {
		return time.Time{}, errors.New("metadata.json UpdatedAt is in the future")
	}
	return m.UpdatedAt, nil
}

var exchangeFn = exchange

// swap puts newDir at live. With an atomic exchange the old DB ends up at newDir, which the
// caller's RemoveAll of the temp dir deletes. A scanner that already opened the old trivy.db
// keeps its inode.
func swap(live, newDir string) error {
	if _, err := os.Lstat(live); errors.Is(err, os.ErrNotExist) {
		return os.Rename(newDir, live)
	}
	if err := exchangeFn(live, newDir); err == nil {
		return nil
	}
	// No atomic exchange (old kernel, other OS): move aside, then in. Short gap.
	aside := newDir + ".old"
	if err := os.Rename(live, aside); err != nil {
		return err
	}
	if err := os.Rename(newDir, live); err != nil {
		_ = os.Rename(aside, live) // roll back
		return err
	}
	return os.RemoveAll(aside)
}

// cleanStale removes temp dirs left by a killed run. Only called under the lock.
func cleanStale(cache string) {
	ents, _ := filepath.Glob(filepath.Join(cache, tmpPrefix+"*"))
	for _, e := range ents {
		_ = os.RemoveAll(e)
	}
}
