package vuln

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"patchsight/internal/archsec"
	"patchsight/internal/images"
	"patchsight/internal/store"
)

// LocalImageScanner scans the images that were built on a host (no registry digest) from the OS
// package list the host reported (the item patchsight.docker.image.pkgs). PatchSight never pulls
// such an image and never connects to the host: it builds the same SBOM as for a host and runs
// Trivy offline on it (Arch Linux images go to the Arch Linux Security Tracker matcher, as the
// Arch Linux hosts do). The result is stored like the scan of a registry image (image_scans,
// image_findings; the key is the content key of the list), so every page and count that knows
// container findings shows it. It is a separate loop: a failure never affects the host scans or the
// registry image scans.
//
// Only OS packages are checked. The scan always has the limit LimitLocalOSOnly, so the image counts
// as partly not covered and is never shown as clean.
type LocalImageScanner struct {
	Engine Engine
	Store  *store.Store
	Log    *slog.Logger
	// ArchStaleAfter: Arch Linux tracker data older than this gives the limit feed-stale (0 = never).
	ArchStaleAfter time.Duration
	now            func() time.Time
}

// maxLocalImagesPerPass bounds the scans of one pass (Trivy runs one image after the other).
const maxLocalImagesPerPass = 5

// Run scans immediately and then once per minute until ctx is done.
func (s *LocalImageScanner) Run(ctx context.Context) {
	for {
		s.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

func (s *LocalImageScanner) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

var errNoArchData = errors.New("no Arch Linux Security Tracker data yet (the image is not scanned)")

// Once scans the locally built images that are due, at most maxLocalImagesPerPass.
func (s *LocalImageScanner) Once(ctx context.Context) {
	queue, err := s.Store.LocalImageQueue(ctx)
	if err != nil {
		s.Log.Error("list locally built images", "err", err)
		return
	}
	if len(queue) == 0 {
		return
	}
	db := s.Engine.DBStatus()
	byPkg, archVersion, aerr := s.Store.ArchTracker(ctx)
	if aerr != nil {
		s.Log.Error("read arch tracker data", "err", aerr)
	}
	scanned := 0
	for _, t := range queue {
		if ctx.Err() != nil || scanned >= maxLocalImagesPerPass {
			return
		}
		l, err := s.Store.LocalImagePackages(ctx, t.Digest)
		if err != nil {
			s.Log.Error("read the package list of a locally built image", "digest", t.Digest, "err", err)
			continue
		}
		arch := l.OS.IsArch()
		dbVersion := db.Version()
		stale := false
		if arch {
			dbVersion = "arch-tracker:" + archVersion
			if stale = archsec.Stale(archVersion, s.ArchStaleAfter, s.clock()); stale {
				dbVersion += ":stale"
			}
		} else if !db.Present {
			s.Log.Warn("trivy DB missing or unreadable: no scans of locally built images (update it outside PatchSight)")
			continue
		}
		if !s.due(t, dbVersion) {
			continue
		}
		scanned++
		start := s.clock()
		fs, limits, rejected, err := s.scan(ctx, l, byPkg, archVersion, stale)
		if err == nil {
			limits = append(limits, s.registryFailures(ctx, t.Digest)...)
		}
		if err == nil {
			err = s.Store.SaveImageScanSource(ctx, t.Digest, t.Ref, dbVersion, images.LocalSource, rejected, fs, limits)
		}
		if err != nil {
			s.Log.Error("locally built image scan failed", "digest", t.Digest, "err", err)
			if ferr := s.Store.SaveImageScanFailure(ctx, t.Digest, t.Ref, err.Error()); ferr != nil {
				s.Log.Error("save locally built image scan failure", "digest", t.Digest, "err", ferr)
			}
			continue
		}
		s.Log.Info("locally built image scan done", "image", l.ImageID, "os", l.OS.ID+" "+l.OS.Version, "packages", len(l.Packages),
			"findings", len(fs), "rejected", rejected, "limits", limits, "took", s.clock().Sub(start).Round(time.Millisecond))
	}
	if err := s.Store.PruneImages(ctx); err != nil {
		s.Log.Error("prune image scans", "err", err)
	}
}

// due: a list that was never scanned, whose last scan failed 15 minutes ago, or that was scanned with
// another data version (Trivy DB or tracker data).
func (s *LocalImageScanner) due(t store.LocalImageTarget, dbVersion string) bool {
	if !t.Known {
		return true
	}
	at, _ := time.Parse(time.RFC3339Nano, t.ScannedAt)
	switch {
	case !t.OK:
		return s.clock().Sub(at) >= retryAfter
	case t.DBVersion == dbVersion:
		return false
	}
	return true
}

// scan matches one package list. It returns the findings, the limits and the number of rejected rows.
func (s *LocalImageScanner) scan(ctx context.Context, l store.LocalImagePkgs, byPkg map[string][]store.ArchEntry, archVersion string, stale bool) ([]store.Finding, []string, int, error) {
	limits := []string{store.LimitLocalOSOnly}
	if l.OS.IsArch() {
		if archVersion == "" {
			return nil, nil, 0, errNoArchData
		}
		if stale {
			limits = append(limits, store.LimitFeedStale)
		}
		if l.Rejected > 0 {
			limits = append(limits, store.LimitFindingsRejected)
		}
		return archsec.Match(l.Packages, byPkg), limits, l.Rejected, nil
	}
	sboms, err := BuildSBOMs(l.OS, l.Packages, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w (%q %q)", err, l.OS.ID, l.OS.Version)
	}
	host := &Scanner{Engine: s.Engine, Store: s.Store, Log: s.Log} // the batch merge and the limit rules of the host scan
	rep, err := host.scanBatches(ctx, sboms)
	if err != nil {
		return nil, nil, 0, err
	}
	rep.Rejected += l.Rejected // a package row that was dropped is a package that is not matched
	more, err := host.scanLimits(ctx, l.OS, rep)
	if err != nil {
		return nil, nil, 0, err
	}
	fs := rep.Findings
	setSources(fs, l.Packages)
	return fs, append(limits, more...), rep.Rejected, nil
}

// registryFailures returns the limits for a container that runs this package list in place of a failed registry
// scan. A scan that failed because the registry does not have the image needs none (that is the normal case of an
// image built on the host). Another error (login, network) is kept visible: it is part of the limit text.
func (s *LocalImageScanner) registryFailures(ctx context.Context, key string) []string {
	digests, err := s.Store.LocalImageRegistryDigests(ctx, key)
	if err != nil || len(digests) == 0 {
		return nil
	}
	states, err := s.Store.RegistryScanStates(ctx, digests)
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range digests {
		if st, ok := states[d]; ok && !st.OK && !st.NotFound() && st.Error != "" {
			out = append(out, store.LimitRegistryFailedPrefix+cleanLimitText(st.Error))
		}
	}
	return out
}

// cleanLimitText shortens a registry error for a limit code: letters, digits and a few signs only (a limit is stored
// in a comma separated list), at most 100 characters.
func cleanLimitText(e string) string {
	var b strings.Builder
	space := false
	for _, r := range e {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == ':', r == '_', r == '/', r == '-':
			b.WriteRune(r)
			space = false
		case !space:
			b.WriteByte(' ')
			space = true
		}
		if b.Len() >= 100 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
