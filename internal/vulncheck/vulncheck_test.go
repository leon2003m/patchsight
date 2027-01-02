package vulncheck

import (
	"context"
	"errors"
	"fmt"
	"patchsight/internal/inventory"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// gapStore answers the three calls Gaps and Prepare make; any other call panics (nil interface).
type gapStore struct {
	Store
	hosts []store.HostStatus
}

func (g gapStore) HostStatusScoped(context.Context, store.Scope) ([]store.HostStatus, error) {
	return g.hosts, nil
}
func (g gapStore) NotCoveredAppsScoped(context.Context, store.Scope) ([]store.AppInstance, error) {
	return nil, nil
}
func (g gapStore) ListOpenProposalsScoped(context.Context, store.Scope, int) ([]store.Proposal, error) {
	return nil, nil
}

// A host with an OS that PatchSight cannot match is a coverage gap with the reason "OS not supported",
// also when its (old) scan says ok and has no findings: a "not found" is never "safe" for it.
func TestGapsListUnsupportedOS(t *testing.T) {
	zero := &store.Severities{}
	c := &Checker{Store: gapStore{hosts: []store.HostStatus{
		{Name: "ok1", ScanState: store.ScanOK, Findings: zero, CoverageState: store.StateOK},
		{Name: "gentoo1", ScanState: store.ScanOK, Findings: zero, OSPretty: "Gentoo\x07 Linux", OSUnsupported: true, CoverageState: store.StateOSUnsupported},
		{Name: "bsd1", ScanState: store.ScanFailed, OSPretty: "FreeBSD 14.1-RELEASE", OSUnsupported: true, CoverageState: store.StateOSUnsupported},
	}}}
	g, err := c.Gaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g.HostsTotal != 3 || g.HostsNotOK != 2 || len(g.Hosts) != 2 {
		t.Fatalf("%+v", g)
	}
	for _, h := range g.Hosts {
		if h.Coverage != store.StateOSUnsupported || !strings.HasPrefix(h.Reason, "not covered: OS not supported (") || !strings.Contains(h.Reason, "not clean") {
			t.Errorf("%+v", h)
		}
	}
	if strings.ContainsRune(g.Hosts[0].Reason, '\x07') {
		t.Error("control character of the OS name reached the reason")
	}
	txt := g.Text()
	if !strings.Contains(txt, "gentoo1 (OS not supported)") || !strings.Contains(txt, "bsd1 (OS not supported)") || !strings.Contains(txt, "does NOT mean safe") {
		t.Errorf("caveat: %s", txt)
	}
	// a not_found answer carries the same caveat
	cov, err := c.Coverage(context.Background())
	if err != nil || cov.HostsNotOK != 2 {
		t.Fatalf("%+v %v", cov, err)
	}
}

// fakeStore is a complete in-memory Store for the lookups.
type fakeStore struct {
	hosts    []store.HostStatus
	apps     []store.AppInstance
	props    []store.Proposal
	combined store.CombinedList
	names    []store.HostSummary
	pkgs     []store.HostPackage
	lang     map[string][]inventory.LangPackage
	err      map[string]error
}

func (f fakeStore) ListOpenProposalsScoped(context.Context, store.Scope, int) ([]store.Proposal, error) {
	return f.props, f.err["props"]
}
func (f fakeStore) ListHostNamesScoped(context.Context, store.Scope) ([]store.HostSummary, error) {
	return f.names, f.err["names"]
}
func (f fakeStore) InstalledPackagesScoped(context.Context, store.Scope, ...string) ([]store.HostPackage, error) {
	return f.pkgs, f.err["pkgs"]
}
func (f fakeStore) ListCombinedScoped(context.Context, store.Scope, store.CombinedFilter, int) (store.CombinedList, error) {
	return f.combined, f.err["combined"]
}
func (f fakeStore) HostStatusScoped(context.Context, store.Scope) ([]store.HostStatus, error) {
	return f.hosts, f.err["hosts"]
}
func (f fakeStore) NotCoveredAppsScoped(context.Context, store.Scope) ([]store.AppInstance, error) {
	return f.apps, f.err["apps"]
}

// like the store: only the packages with one of the names
func (f fakeStore) InstalledLangPackagesScoped(_ context.Context, _ store.Scope, names ...string) ([]store.HostLangPackage, error) {
	var out []store.HostLangPackage
	for h, ps := range f.lang {
		for _, p := range ps {
			if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, p.Name) }) {
				out = append(out, store.HostLangPackage{Host: h, LangPackage: p})
			}
		}
	}
	return out, f.err["lang"]
}

func finding(host, pkg, vuln, fixed string) store.ListedFinding {
	return store.ListedFinding{Finding: store.Finding{Host: host, Pkg: pkg, VulnID: vuln, FixedVersion: fixed, Severity: "HIGH", Installed: "1.0", Title: "t\x07itle"}}
}

func TestPlain(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"", 5, ""},
		{"abc", 3, "abc"},
		{"abcd", 3, "abc..."},
		{"a\x00b\nc", 10, "a b c"},
		{"bad\xffutf", 10, "badutf"},
		{"äöüß", 2, "äö..."}, // cut at runes, never inside a rune
	} {
		if got := Plain(c.in, c.n); got != c.want {
			t.Errorf("Plain(%q,%d)=%q want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestGapAppLabel(t *testing.T) {
	for _, c := range []struct {
		a    GapApp
		want string
	}{
		{GapApp{Host: "h", Name: "wordpress", Kind: GapKindApplication}, "wordpress@h"},
		{GapApp{Host: "h", Kind: GapKindLockfile, Ecosystem: "npm", Path: "/a/package-lock.json"}, "lockfile not scanned (npm /a/package-lock.json)@h"},
		{GapApp{Host: "h", Kind: GapKindUnreadable, Path: "/root/x"}, "path not scanned (no read permission /root/x)@h"},
	} {
		if got := c.a.label(); got != c.want {
			t.Errorf("%q want %q", got, c.want)
		}
	}
}

func TestGapsAppsKindsAndTruncation(t *testing.T) {
	var apps []store.AppInstance
	apps = append(apps,
		store.AppInstance{Host: "h1", Name: "nextcloud\x07", Version: "28.0"},
		store.AppInstance{Host: "h1", Name: "x", Version: "1", Ecosystem: "npm", Path: "/srv/package-lock.json", Unparsed: true},
		store.AppInstance{Host: "h2", Name: "n", Version: "v", Path: "/root/secret", Unreadable: true},
	)
	for i := 0; i < 30; i++ {
		apps = append(apps, store.AppInstance{Host: "h3", Name: "app", Version: "1"})
	}
	c := &Checker{Store: fakeStore{apps: apps}}
	g, err := c.Gaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g.AppsNotCovered != 33 || len(g.Apps) != maxGapNamesList || !g.AppsTruncated {
		t.Fatalf("total=%d len=%d trunc=%v", g.AppsNotCovered, len(g.Apps), g.AppsTruncated)
	}
	if g.Apps[0].Kind != GapKindApplication || strings.ContainsRune(g.Apps[0].Name, '\x07') {
		t.Errorf("%+v", g.Apps[0])
	}
	if a := g.Apps[1]; a.Kind != GapKindLockfile || a.Ecosystem != "npm" || a.Path != "/srv/package-lock.json" {
		t.Errorf("%+v", a)
	}
	if a := g.Apps[2]; a.Kind != GapKindUnreadable || a.Name != "" || a.Version != "" || a.Path != "/root/secret" {
		t.Errorf("unreadable entry must not carry name/version: %+v", a)
	}
	if !strings.Contains(g.Text(), "and 23 more") {
		t.Errorf("text: %s", g.Text())
	}
}

func TestGapsHostStates(t *testing.T) {
	zero := &store.Severities{}
	var hs []store.HostStatus
	hs = append(hs,
		store.HostStatus{Name: "ok", ScanState: store.ScanOK, Findings: zero, CoverageState: store.StateOK},
		store.HostStatus{Name: "never", ScanState: store.ScanOK, CoverageState: store.StateOK}, // ok state but no findings: never scanned
	)
	for i := 0; i < 25; i++ {
		hs = append(hs, store.HostStatus{Name: "bad", ScanState: store.ScanFailed, Findings: zero, CoverageState: "stale"})
	}
	g, err := (&Checker{Store: fakeStore{hosts: hs}}).Gaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g.HostsTotal != 27 || g.HostsNotOK != 26 || len(g.Hosts) != maxGapNamesList || !g.HostsTruncated {
		t.Fatalf("%d %d %d %v", g.HostsTotal, g.HostsNotOK, len(g.Hosts), g.HostsTruncated)
	}
	if g.Hosts[0].Host != "never" || g.Hosts[0].Coverage != "never-scanned" || !g.Hosts[0].ScanOK {
		t.Errorf("%+v", g.Hosts[0])
	}
	if g.Hosts[1].ScanOK || g.Hosts[1].Coverage != "stale" {
		t.Errorf("%+v", g.Hosts[1])
	}
	// text names at most maxGapNamesText hosts and counts the rest
	if !strings.Contains(g.Text(), "26 of 27 host(s)") || !strings.Contains(g.Text(), "and 16 more") {
		t.Errorf("text: %s", g.Text())
	}
}

func TestGapsAndPrepareErrors(t *testing.T) {
	boom := errors.New("boom")
	for _, k := range []string{"hosts", "apps", "props"} {
		c := &Checker{Store: fakeStore{err: map[string]error{k: boom}}}
		if err := c.Prepare(context.Background()); !errors.Is(err, boom) {
			t.Errorf("Prepare with %s error: %v", k, err)
		}
		if _, err := c.Coverage(context.Background()); !errors.Is(err, boom) {
			t.Errorf("Coverage with %s error: %v", k, err)
		}
		if _, err := c.CVE(context.Background(), "CVE-2024-1"); !errors.Is(err, boom) {
			t.Errorf("CVE with %s error: %v", k, err)
		}
	}
	c := &Checker{Store: fakeStore{err: map[string]error{"combined": boom}}}
	if _, err := c.CVE(context.Background(), "CVE-2024-1"); !errors.Is(err, boom) {
		t.Errorf("combined error lost: %v", err)
	}
}

func TestCVELookup(t *testing.T) {
	var fs fakeStore
	fs.props = []store.Proposal{{ID: 7, Host: "h1", Targets: []store.ProposalTarget{{VulnID: "CVE-2024-1"}}}}
	hostF := finding("h1", "openssl", "CVE-2024-1", "1.1")
	ctrF := finding("h1", "openssl", "CVE-2024-1", "")
	ctrF.Container = "web"
	other := finding("h2", "curl", "CVE-2024-2", "")
	assessed := finding("h3", "openssl", "CVE-2024-1", "")
	fs.combined = store.CombinedList{Findings: []store.ListedFinding{hostF, ctrF, other}, Assessed: []store.ListedFinding{assessed, other}}
	r, err := (&Checker{Store: fs}).CVE(context.Background(), "CVE-2024-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "affected" || r.AffectedTotal != 2 || len(r.Affected) != 2 || r.Caveat != "" || r.AssessedNotAffected != 1 {
		t.Fatalf("%+v", r)
	}
	a := r.Affected[0]
	if a.Location != store.LocHost || a.ProposalID != 7 || !a.FixExists || strings.ContainsRune(a.Title, '\x07') {
		t.Errorf("%+v", a)
	}
	// a container finding never gets the host's open proposal
	if b := r.Affected[1]; b.Location != store.LocContainer || b.Container != "web" || b.ProposalID != 0 || b.FixExists {
		t.Errorf("%+v", b)
	}
	// not found: caveat with the assessed count, never "safe"
	r, err = (&Checker{Store: fs}).CVE(context.Background(), "CVE-2099-9")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "not_found" || r.AffectedTotal != 0 || r.Affected == nil || !strings.Contains(r.Caveat, "does NOT mean safe") {
		t.Fatalf("%+v", r)
	}
	r, _ = (&Checker{Store: fs}).CVE(context.Background(), "CVE-2024-2")
	if r.Status != "affected" {
		t.Fatalf("%+v", r)
	}
	fs.combined = store.CombinedList{Assessed: []store.ListedFinding{assessed}}
	r, _ = (&Checker{Store: fs}).CVE(context.Background(), "CVE-2024-1")
	if r.Status != "not_found" || r.AssessedNotAffected != 1 || !strings.Contains(r.Caveat, "1 finding(s) match but are assessed not affected") {
		t.Fatalf("%+v", r)
	}
}

func TestCVEAffectedTruncated(t *testing.T) {
	var fs fakeStore
	for i := 0; i < maxAffectedRows+5; i++ {
		fs.combined.Findings = append(fs.combined.Findings, finding("h", "p", "CVE-2024-1", ""))
	}
	r, err := (&Checker{Store: fs}).CVE(context.Background(), "CVE-2024-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.AffectedTotal != maxAffectedRows+5 || len(r.Affected) != maxAffectedRows || !r.Truncated {
		t.Fatalf("total=%d len=%d trunc=%v", r.AffectedTotal, len(r.Affected), r.Truncated)
	}
}

func TestPackageLookupMatchesNameSourceAndBinary(t *testing.T) {
	byName := finding("h1", "OpenSSL", "CVE-1", "")
	bySrc := finding("h2", "libssl3", "CVE-2", "")
	bySrc.SourceName = "openssl"
	byBin := finding("h3", "x", "CVE-3", "")
	byBin.Binaries = []string{"foo", "OPENSSL"}
	no := finding("h4", "opensslx", "CVE-4", "") // exact name only, no prefix match
	fs := fakeStore{
		combined: store.CombinedList{Findings: []store.ListedFinding{byName, bySrc, byBin, no}},
		names:    []store.HostSummary{{Name: "h1"}, {Name: "h2"}},
		pkgs: []store.HostPackage{
			{Host: "h1", Package: inventory.Package{Name: "openssl", Version: "3.0\x07"}},
			{Host: "h2", Package: inventory.Package{Name: "libssl3", SourceName: "OpenSSL", Version: "3.1"}},
			{Host: "h2", Package: inventory.Package{Name: "unrelated", Version: "1"}},
			{Host: "gone", Package: inventory.Package{Name: "openssl", Version: "1"}}, // host not in the scope list
		},
		lang: map[string][]inventory.LangPackage{
			"h1": {{Name: "OpenSSL", Version: "1", Path: "/x/y"}, {Name: "other"}},
			"h2": {{Name: "openssl", Version: "2", Path: "/srv/app/vendor/composer/installed.php"}},
		},
	}
	r, err := (&Checker{Store: fs}).Package(context.Background(), "openssl")
	if err != nil {
		t.Fatal(err)
	}
	if r.QueryType != "package" || r.AffectedTotal != 3 || r.Status != "affected" {
		t.Fatalf("%+v", r)
	}
	want := []InstalledPkg{
		{Host: "h1", Kind: "os", Name: "openssl", Version: "3.0 "},
		{Host: "h1", Kind: "language", Name: "OpenSSL", Version: "1"},
		{Host: "h2", Kind: "os", Name: "libssl3", Version: "3.1"},
		{Host: "h2", Kind: "application", Name: "openssl", Version: "2"},
	}
	if !slices.Equal(r.Installed, want) || r.InstalledTotal != 4 || r.InstalledTruncated {
		t.Fatalf("installed %+v", r.Installed)
	}
}

func TestPackageInstalledTruncatedAndEmpty(t *testing.T) {
	fs := fakeStore{names: []store.HostSummary{{Name: "h"}}}
	r, err := (&Checker{Store: fs}).Package(context.Background(), "nothing")
	if err != nil {
		t.Fatal(err)
	}
	if r.Installed == nil || len(r.Installed) != 0 || r.Status != "not_found" {
		t.Fatalf("%+v", r)
	}
	for i := 0; i < maxInstalledRows+3; i++ {
		fs.pkgs = append(fs.pkgs, store.HostPackage{Host: "h", Package: inventory.Package{Name: "p", Version: "1"}})
	}
	r, err = (&Checker{Store: fs}).Package(context.Background(), "p")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Installed) != maxInstalledRows || r.InstalledTotal != maxInstalledRows+3 || !r.InstalledTruncated {
		t.Fatalf("len=%d total=%d trunc=%v", len(r.Installed), r.InstalledTotal, r.InstalledTruncated)
	}
}

func TestInstalledErrors(t *testing.T) {
	boom := errors.New("boom")
	for _, k := range []string{"names", "pkgs", "lang"} {
		fs := fakeStore{names: []store.HostSummary{{Name: "h"}}, err: map[string]error{k: boom}}
		if _, _, err := (&Checker{Store: fs}).Installed(context.Background(), "p"); !errors.Is(err, boom) {
			t.Errorf("%s: %v", k, err)
		}
		if _, err := (&Checker{Store: fs}).Package(context.Background(), "p"); !errors.Is(err, boom) {
			// Package runs the combined query first, which succeeds; the Installed error must surface.
			t.Errorf("Package %s: %v", k, err)
		}
	}
}

func TestGapTextNoGaps(t *testing.T) {
	txt := CoverageGaps{HostsTotal: 4}.Text()
	if !strings.Contains(txt, "0 of 4 host(s)") || !strings.Contains(txt, "0 detected application(s)") || strings.Contains(txt, "and 0 more") {
		t.Errorf("%s", txt)
	}
}

// countStore counts the reads of Installed.
type countStore struct {
	fakeStore
	calls map[string]int
}

func (c countStore) ListHostNamesScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error) {
	c.calls["names"]++
	return c.fakeStore.ListHostNamesScoped(ctx, sc)
}
func (c countStore) InstalledPackagesScoped(ctx context.Context, sc store.Scope, n ...string) ([]store.HostPackage, error) {
	c.calls["os"]++
	return c.fakeStore.InstalledPackagesScoped(ctx, sc, n...)
}
func (c countStore) InstalledLangPackagesScoped(ctx context.Context, sc store.Scope, n ...string) ([]store.HostLangPackage, error) {
	c.calls["lang"]++
	return c.fakeStore.InstalledLangPackagesScoped(ctx, sc, n...)
}

// The number of reads does not grow with the number of hosts.
func TestInstalledReadsOncePerCall(t *testing.T) {
	fs := countStore{calls: map[string]int{}}
	for i := range 50 {
		fs.names = append(fs.names, store.HostSummary{Name: fmt.Sprintf("h%d", i)})
	}
	c := &Checker{Store: fs}
	for range 3 {
		if _, _, err := c.Installed(context.Background(), "p"); err != nil {
			t.Fatal(err)
		}
	}
	if fs.calls["names"] != 1 || fs.calls["os"] != 3 || fs.calls["lang"] != 3 {
		t.Errorf("reads: %v", fs.calls)
	}
}
