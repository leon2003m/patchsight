package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/dbrefresh"
)

// runDBRefresh implements `patchsight trivy-db-refresh [-trivy BIN] [-cache-dir DIR] [-timeout D] [-java-db-repository REPO] [-skip-java-db] [-if-missing] [-- TRIVY-ARGS...]`.
// With -if-missing the command does nothing (exit 0) when the cache dir already holds a DB; the compose
// service trivy-db-init uses it to load the DB on the first start only. With -if-missing a failed
// download is logged and the exit code stays 0, so a missing network never blocks the start of the stack.
// The Java DB (needed to scan jars) is refreshed too, from -java-db-repository or, when that is
// unset, from the mirror derived out of --db-repository. Its download is skipped when the manifest
// digest in the registry is the one of the installed Java DB, and refused before it starts when
// the disk is too small. Everything after "--" goes to trivy, e.g. `-- --db-repository <mirror>`. The command is strict: a
// flag it does not know is an error, so a trivy option must come after "--" (it can never override
// -cache-dir by accident). Exit code 0 means the DB is current (updated or already current);
// non-zero means the old DB was kept.
func runDBRefresh(args []string, w io.Writer) int {
	bin, cache, timeout, extra, javaRepo, noJava, ifMissing, ok := parseDBRefreshArgs(args, w)
	if !ok {
		return 2
	}
	log := slog.New(slog.NewTextHandler(w, nil))
	if ifMissing {
		if _, err := os.Stat(filepath.Join(cache, "db", "trivy.db")); err == nil {
			log.Info("trivy db present, no download (-if-missing)", "cache_dir", cache)
			return 0
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res, err := dbrefresh.Run(ctx, dbrefresh.Options{Binary: bin, CacheDir: cache, ExtraArgs: extra, Timeout: timeout,
		JavaDBRepository: javaRepo, SkipJavaDB: noJava})
	code := 0
	if res.JavaProbeErr != nil {
		log.Warn("trivy java db: remote manifest not readable, downloading without the unchanged check", "err", res.JavaProbeErr)
	}
	switch {
	case res.JavaErr != nil:
		log.Error("trivy java db refresh failed, old Java DB kept", "old", res.JavaOld, "err", res.JavaErr)
		code = 1
	case res.JavaUnchanged:
		log.Info("trivy java db refresh: remote unchanged, no download", "version", res.JavaOld, "digest", res.JavaDigest)
	case !res.JavaSkipped:
		log.Info("trivy java db refresh", "old", res.JavaOld, "new", res.JavaNew, "changed", res.JavaChanged)
	}
	if err != nil {
		log.Error("trivy db refresh failed, old DB kept", "old", res.Old, "err", err)
		if ifMissing {
			// first-start load: a failed download must not block the stack, the UI banner shows the missing DB
			log.Warn("start goes on without a Trivy DB; run the trivy-db job by hand when the network is fixed (-if-missing)")
			return 0
		}
		return 1
	}
	if res.Changed {
		log.Info("trivy db refresh", "old", res.Old, "new", res.New, "changed", "yes")
	} else {
		log.Info("trivy db refresh: already current", "old", res.Old, "new", res.New, "changed", "no")
	}
	return code
}

// parseDBRefreshArgs parses the own flags; the rest after "--" is returned for trivy.
func parseDBRefreshArgs(args []string, w io.Writer) (bin, cache string, timeout time.Duration, extra []string, javaRepo string, noJava, ifMissing, ok bool) {
	fs := flag.NewFlagSet("trivy-db-refresh", flag.ContinueOnError)
	fs.SetOutput(w)
	b := fs.String("trivy", config.DefaultTrivyBinary, "trivy executable")
	c := fs.String("cache-dir", config.DefaultTrivyCacheDir, "Trivy cache dir PatchSight scans with")
	t := fs.Duration("timeout", 0, "download timeout (default 30m)")
	jr := fs.String("java-db-repository", "", "Java DB repository (default: derived from --db-repository <prefix>/trivy-db -> <prefix>/trivy-java-db:1)")
	nj := fs.Bool("skip-java-db", false, "do not refresh the Java DB")
	im := fs.Bool("if-missing", false, "do nothing when a Trivy DB is already in the cache dir")
	fs.Usage = func() {
		if _, err := fmt.Fprintln(w, "usage: patchsight trivy-db-refresh [-trivy BIN] [-cache-dir DIR] [-timeout D] [-java-db-repository REPO] [-skip-java-db] [-if-missing] [-- TRIVY-ARGS...]"); err != nil {
			return
		}
		if _, err := fmt.Fprintln(w, "  trivy options such as --db-repository go after \"--\", e.g. -- --db-repository <mirror>/trivy-db:2"); err != nil {
			return
		}
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return "", "", 0, nil, "", false, false, false
	}
	return *b, *c, *t, fs.Args(), *jr, *nj, *im, true
}
