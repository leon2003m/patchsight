package archsec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const (
	// scanEvery is how often the loop looks for hosts whose package list or the tracker data changed.
	scanEvery = time.Minute
	// rescanAfter is the longest time between two scans of an unchanged host. The scan reads only the
	// database, so it is cheap; the repeat keeps the "feed-stale" limit current.
	rescanAfter = time.Hour
	// scanRetry delays the next attempt for a host whose scan failed.
	scanRetry = 15 * time.Minute
	// rescanWait is how long a proposal may wait for a package list recorded after its task before
	// it is flagged stale (same value as the Trivy scanner).
	rescanWait = 6 * time.Hour
)

// errNoData is the failure of a host scan when no tracker download ever succeeded: zero findings
// would look like a clean host, so the host is not covered.
var errNoData = errors.New("no Arch Linux Security Tracker data (the feed is off or has not been downloaded yet)")

// Scanner keeps the findings of the Arch Linux hosts current. It reads the tracker data that the
// Refresher stored. The Trivy scanner leaves these hosts alone.
type Scanner struct {
	Store *store.Store
	// StaleAfter is how old the tracker data may be before the hosts get the limit feed-stale
	// (three refresh intervals).
	StaleAfter time.Duration
	Log        *slog.Logger
	now        func() time.Time
}

func (s *Scanner) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Run scans immediately and then keeps looking until ctx is done.
func (s *Scanner) Run(ctx context.Context) {
	for {
		s.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(scanEvery):
		}
	}
}

// Once scans every Arch Linux host that is due. A failure for one host is recorded and logged
// and does not stop the others.
func (s *Scanner) Once(ctx context.Context) {
	targets, err := s.Store.ScanTargets(ctx)
	if err != nil {
		s.Log.Error("list scan targets", "err", err)
		return
	}
	targets = slices.DeleteFunc(targets, func(t store.ScanTarget) bool { return !t.OS.IsArch() })
	if len(targets) == 0 {
		return
	}
	byPkg, version, err := s.Store.ArchTracker(ctx)
	if err != nil {
		s.Log.Error("read arch tracker data", "err", err)
		return
	}
	stale := s.stale(version)
	if err := s.Store.FlagStaleProposals(ctx, rescanWait); err != nil {
		s.Log.Error("flag stale proposals", "err", err)
	}
	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		s.record(ctx, t.Name, s.scanHost(ctx, t, byPkg, version, stale))
	}
}

// record logs the failure of one host scan and stores it: the host is then not covered.
func (s *Scanner) record(ctx context.Context, host string, err error) {
	if err == nil {
		return
	}
	s.Log.Error("arch vulnerability scan failed", "host", host, "err", err)
	if serr := s.Store.SaveScanFailure(ctx, host, err.Error()); serr != nil {
		s.Log.Error("save scan failure", "host", host, "err", serr)
	}
}

// stale reports whether the tracker data is older than StaleAfter (0 = never stale).
func (s *Scanner) stale(version string) bool { return Stale(version, s.StaleAfter, s.clock()) }

// Stale reports whether the tracker data of the version (the time of the last good download) is older than
// after at time now. after <= 0 means never. Data that has no readable time is stale.
func Stale(version string, after time.Duration, now time.Time) bool {
	if after <= 0 || version == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, version)
	return err != nil || now.Sub(t) > after
}

func (s *Scanner) scanHost(ctx context.Context, t store.ScanTarget, byPkg map[string][]store.ArchEntry, version string, stale bool) error {
	// Read the package timestamp first: if the snapshot is replaced in between, the packages are
	// newer than the timestamp, which only delays the verification of a proposal.
	base, err := s.Store.ScanBaseOf(ctx, t.Name) // first: a later change makes the save fail
	if err != nil {
		return err
	}
	pkgsAt, err := s.Store.PackagesAt(ctx, t.Name)
	if err != nil {
		return err
	}
	pkgs, err := s.Store.HostPackages(ctx, t.Name)
	if err != nil {
		return err
	}
	if len(pkgs) == 0 {
		return nil // inventory not collected yet
	}
	hash := inputHash(pkgs)
	dbVersion := "arch-tracker:" + version
	if stale {
		dbVersion += ":stale"
	}
	st, known, err := s.Store.GetScanState(ctx, t.Name)
	if err != nil {
		return err
	}
	if known {
		scanned, _ := time.Parse(time.RFC3339Nano, st.ScannedAt)
		age := s.clock().Sub(scanned)
		switch {
		case !st.OK && age < scanRetry:
			return nil
		case st.OK && st.ScanBase == base && st.InputHash == hash && st.DBVersion == dbVersion && age < rescanAfter:
			s.syncProposals(ctx, t.Name, pkgsAt)
			return nil
		}
	}
	if version == "" {
		return errNoData
	}
	fs := Match(pkgs, byPkg)
	var limits []string
	if stale {
		limits = append(limits, store.LimitFeedStale)
	}
	// Language packages are not part of this scan: keep their last known findings.
	if err := s.Store.SaveScanAt(ctx, base, t.Name, hash, dbVersion, fs, false, limits); err != nil {
		if errors.Is(err, store.ErrScanOutdated) {
			s.Log.Info("arch scan result dropped: the host changed while it ran, the next round scans it", "host", t.Name)
			return nil
		}
		return err
	}
	s.syncProposals(ctx, t.Name, pkgsAt)
	s.Log.Info("arch vulnerability scan done", "host", t.Name, "packages", len(pkgs), "findings", len(fs), "limits", limits)
	return nil
}

// syncProposals never fails the scan: the findings are already saved. It does nothing while the
// scan has the limit feed-stale: then a finding may be missing because the data is old, and a
// proposal must not be verified as fixed by an absence that proves nothing.
func (s *Scanner) syncProposals(ctx context.Context, host, pkgsAt string) {
	if st, ok, err := s.Store.GetScanState(ctx, host); err == nil && ok && slices.Contains(st.Limits, store.LimitFeedStale) {
		s.Log.Warn("proposals not synced: the tracker data is stale", "host", host)
		return
	}
	if err := s.Store.SyncProposals(ctx, host, pkgsAt); err != nil {
		s.Log.Error("sync proposals", "host", host, "err", err)
	}
}

// inputHash identifies the scan input: the package set, independent of the order.
func inputHash(pkgs []inventory.Package) string {
	lines := make([]string, len(pkgs))
	for i, p := range pkgs {
		lines[i] = p.Name + "\t" + p.Version + "\t" + p.Arch
	}
	sort.Strings(lines)
	h := sha256.Sum256([]byte("arch\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:])
}
