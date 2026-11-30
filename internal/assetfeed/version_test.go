package assetfeed

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

type fakeZabbix struct {
	hosts   []zabbix.Host
	items   []zabbix.Item
	value   string
	clock   time.Time
	has     bool
	hostErr error
}

func (f *fakeZabbix) Hosts(context.Context) ([]zabbix.Host, error) { return f.hosts, f.hostErr }
func (f *fakeZabbix) Items(context.Context, []string, []string) ([]zabbix.Item, error) {
	return f.items, nil
}
func (f *fakeZabbix) LatestValue(context.Context, zabbix.Item) (string, time.Time, bool, error) {
	return f.value, f.clock, f.has, nil
}

func newFakeZabbix(value string, clock time.Time) *fakeZabbix {
	return &fakeZabbix{
		hosts: []zabbix.Host{{ID: "10", Name: "fw-core"}},
		items: []zabbix.Item{{ID: "99", HostID: "10", Key: "sys.descr", ValueType: "4", State: "0"}},
		value: value, clock: clock, has: true,
	}
}

func zabbixAsset() store.AssetRow {
	a := gate("zx", "")
	a.Kind, a.VersionSource, a.VersionMaxAge = "zabbix", "zabbix", 24*time.Hour
	return a
}

var verRe = regexp.MustCompile(`v(\d+\.\d+\.\d+)`)

func zEnv(t *testing.T, z *fakeZabbix) *env {
	e := newEnv(t, zabbixAsset())
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Versions = &VersionReader{Src: z, Store: e.st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Specs: []ItemSpec{{AssetID: "zx", Host: "fw-core", Key: "sys.descr", Re: verRe}}}
	e.r.VersionEvery = time.Minute
	return e
}

func TestParseItemVersion(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		problem  bool
	}{
		{"FortiGate v7.2.3 build 1234", "7.2.3", false},
		{"no version here", "", true},
		{strings.Repeat("x", 70000), "", true}, // cut off
	} {
		got, problem := ParseItemVersion(verRe, tc.in)
		if got != tc.want || (problem != "") != tc.problem {
			t.Errorf("%.20q: got %q, %q", tc.in, got, problem)
		}
	}
	// a capture that is empty or has whitespace is no version
	re := regexp.MustCompile(`ver=(.*);`)
	for _, in := range []string{"ver=;", "ver=1 2;"} {
		if v, p := ParseItemVersion(re, in); v != "" || p == "" {
			t.Errorf("%q: got %q, %q", in, v, p)
		}
	}
	// the problem text is one line and short
	_, p := ParseItemVersion(verRe, "line1\nline2 "+strings.Repeat("y", 500))
	if strings.Contains(p, "\n") || len(p) > 200 {
		t.Errorf("problem text not tamed: %q", p)
	}
}

func TestZabbixItemVersionIsUsed(t *testing.T) {
	e := zEnv(t, newFakeZabbix("FortiOS v2.5.1", time.Now().Add(-time.Hour)))
	e.r.Once(context.Background())
	f := findings(t, e)["zx/CVE-2026-1111/nvd"]
	if f.State != store.AssetAffected {
		t.Fatalf("version 2.5.1 from the item: state %q (%s)", f.State, f.Reason)
	}
	as, _ := e.st.ListAssetsScoped(context.Background(), store.AllScope)
	if as[0].VersionSeen != "2.5.1" || as[0].VersionProblem != "" {
		t.Errorf("stored: %+v", as[0])
	}
	// a fixed version outside the range is not listed
	z := newFakeZabbix("FortiOS v9.0.0", time.Now().Add(-time.Hour))
	e2 := zEnv(t, z)
	e2.r.Once(context.Background())
	if _, ok := findings(t, e2)["zx/CVE-2026-1111/nvd"]; ok {
		t.Error("a fixed version is still listed")
	}
}

func TestZabbixStaleItemIsVersionUnknownAndAssess(t *testing.T) {
	e := zEnv(t, newFakeZabbix("FortiOS v9.0.0", time.Now().Add(-3*24*time.Hour)))
	e.r.Once(context.Background())
	f := findings(t, e)["zx/CVE-2026-1111/nvd"]
	if f.State != store.AssetAssess || !strings.Contains(f.Reason, "stale") || !strings.Contains(f.Reason, "3d old") {
		t.Errorf("stale item: %q (%s)", f.State, f.Reason)
	}
	// the page data shows the age and the reason, and no version
	as, _ := e.st.ListAssetsScoped(context.Background(), store.AllScope)
	views, _ := Summarize(as, nil, nil, true, time.Now())
	if views[0].Version != "" || !strings.Contains(views[0].VersionNote, "stale") || views[0].ItemAge != "3d" {
		t.Errorf("view: %+v", views[0])
	}
}

func TestZabbixValueAgesOutWhenZabbixIsDown(t *testing.T) {
	z := newFakeZabbix("FortiOS v2.5.1", time.Now().Add(-time.Hour))
	e := zEnv(t, z)
	e.r.Once(context.Background())
	z.hostErr = errors.New("connection refused")
	*e.clock = e.clock.Add(26 * time.Hour) // item value is now 27h old, limit 24h
	e.r.Once(context.Background())
	f := findings(t, e)["zx/CVE-2026-1111/nvd"]
	if f.State != store.AssetAssess || !strings.Contains(f.Reason, "stale") {
		t.Errorf("after the item aged out: %q (%s)", f.State, f.Reason)
	}
}

func TestZabbixRegexMissIsAssessWithReason(t *testing.T) {
	e := zEnv(t, newFakeZabbix("some other banner", time.Now()))
	e.r.Once(context.Background())
	f := findings(t, e)["zx/CVE-2026-1111/nvd"]
	if f.State != store.AssetAssess || !strings.Contains(f.Reason, "version_re does not match") || !strings.Contains(f.Reason, "some other banner") {
		t.Errorf("regex miss: %q (%s)", f.State, f.Reason)
	}
	// an old good version must not survive a regex miss
	z := newFakeZabbix("FortiOS v2.5.1", time.Now())
	e2 := zEnv(t, z)
	e2.r.Once(context.Background())
	z.value = "garbage"
	*e2.clock = e2.clock.Add(10 * time.Minute)
	e2.r.Once(context.Background())
	if f := findings(t, e2)["zx/CVE-2026-1111/nvd"]; f.State != store.AssetAssess {
		t.Errorf("after a regex miss the old version was kept: %q", f.State)
	}
}

func TestZabbixProblemsAllGiveUnknown(t *testing.T) {
	for name, mod := range map[string]func(z *fakeZabbix){
		"host missing":     func(z *fakeZabbix) { z.hosts = nil },
		"item missing":     func(z *fakeZabbix) { z.items = nil },
		"item unsupported": func(z *fakeZabbix) { z.items[0].State = "1" },
		"no history":       func(z *fakeZabbix) { z.has = false },
	} {
		z := newFakeZabbix("v2.5.1", time.Now())
		mod(z)
		e := zEnv(t, z)
		e.r.Once(context.Background())
		f := findings(t, e)["zx/CVE-2026-1111/nvd"]
		if f.State != store.AssetAssess || !strings.Contains(f.Reason, "(") {
			t.Errorf("%s: %q (%s)", name, f.State, f.Reason)
		}
	}
	// Zabbix not configured at all
	e := zEnv(t, nil)
	e.r.Versions.Src = nil
	e.r.Once(context.Background())
	if f := findings(t, e)["zx/CVE-2026-1111/nvd"]; f.State != store.AssetAssess || !strings.Contains(f.Reason, "not configured") {
		t.Errorf("no zabbix: %q (%s)", f.State, f.Reason)
	}
}

func TestEffectiveVersionNeverRead(t *testing.T) {
	a := zabbixAsset()
	if v, note := EffectiveVersion(a, time.Now()); v != "" || note == "" {
		t.Errorf("never read: %q %q", v, note)
	}
}
