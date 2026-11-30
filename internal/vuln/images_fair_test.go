package vuln

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// fairEnv is an image scanner over several hosts. Scans of refs in bad fail
// (fake digests do not exist in the registry).
type fairEnv struct {
	t     *testing.T
	st    *store.Store
	eng   *fakeImages
	sc    *ImageScanner
	clock time.Time
}

func newFairEnv(t *testing.T) *fairEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &fairEnv{t: t, st: st, clock: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)}
	st.SetClock(func() time.Time { return e.clock })
	e.eng = &fakeImages{db: DBStatus{Present: true, UpdatedAt: e.clock.Add(-time.Hour)}, fail: map[string]bool{}}
	e.sc = &ImageScanner{Engine: e.eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return e.clock }}
	return e
}

func hexDigest(prefix string, i int) string {
	return fmt.Sprintf("sha256:%s%0*d", prefix, 64-len(prefix), i)
}

func container(name, d string) inventory.Container {
	return inventory.Container{Name: name, ImageDigest: d, State: "running", ScanRef: "r.example/" + name + "@" + d}
}

// load replaces the inventory: hosts maps host name -> digests.
func (e *fairEnv) load(hosts map[string][]string, fake func(string) bool) {
	e.t.Helper()
	var snaps []store.HostSnapshot
	n := 0
	for h, ds := range hosts {
		n++
		var cs []inventory.Container
		for i, d := range ds {
			c := container(fmt.Sprintf("c%d", i), d)
			if fake != nil && fake(d) {
				e.eng.fail[c.ScanRef] = true
			}
			cs = append(cs, c)
		}
		snaps = append(snaps, store.HostSnapshot{Name: h, ZabbixID: fmt.Sprint(n), ContainersKnown: true, Containers: cs})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		e.t.Fatal(err)
	}
}

func (e *fairEnv) pass() []string {
	e.t.Helper()
	e.eng.calls = nil
	e.sc.Once(context.Background())
	e.clock = e.clock.Add(time.Minute)
	return e.eng.calls
}

func contains(calls []string, d string) bool {
	for _, c := range calls {
		if strings.HasSuffix(c, "@"+d) {
			return true
		}
	}
	return false
}

// One host announces many fake digests that sort ahead of everybody else's:
// the image of another host is still scanned in the very first pass.
func TestImageScannerOneHostCannotStarveOthers(t *testing.T) {
	e := newFairEnv(t)
	var fakes []string
	for i := 0; i < 2000; i++ {
		fakes = append(fakes, hexDigest("0", i)) // sorts before the real image
	}
	real := hexDigest("f", 1)
	e.load(map[string][]string{"evil": fakes, "web": {real}}, func(d string) bool { return d != real })

	calls := e.pass()
	if len(calls) > maxImagesPerPass {
		t.Fatalf("pass scanned %d", len(calls))
	}
	if !contains(calls, real) {
		t.Fatalf("the other host's image waits behind the fakes: %v", calls)
	}
	// And the fakes do not get more than their fair share per pass.
	if len(calls) < 2 {
		t.Fatalf("calls: %v", calls)
	}
	// The real image is a success and is not scanned again; the fakes keep their retry window.
	if again := e.pass(); contains(again, real) {
		t.Errorf("scanned again: %v", again)
	}
}

// With more hosts than slots, the host that was served longest ago goes first,
// so every host is reached within a few passes.
func TestImageScannerRotatesAcrossHosts(t *testing.T) {
	e := newFairEnv(t)
	hosts := map[string][]string{}
	owner := map[string]string{}
	for h := 0; h < 7; h++ {
		name := fmt.Sprintf("host%d", h)
		for i := 0; i < 4; i++ {
			d := hexDigest(fmt.Sprint(h), i)
			hosts[name] = append(hosts[name], d)
			owner[d] = name
		}
	}
	e.load(hosts, nil)
	served := map[string]bool{}
	for p := 0; p < 2; p++ {
		for _, c := range e.pass() {
			served[owner[c[strings.Index(c, "@")+1:]]] = true
		}
	}
	if len(served) != 7 {
		t.Fatalf("hosts served after 2 passes (5 slots, 7 hosts): %d %v", len(served), served)
	}
}

// A host alone gets all slots, and a digest shared by hosts is scanned once.
func TestImageScannerSharedDigestAndIdleFleet(t *testing.T) {
	e := newFairEnv(t)
	var own []string
	for i := 0; i < 8; i++ {
		own = append(own, hexDigest("a", i))
	}
	e.load(map[string][]string{"solo": own}, nil)
	if calls := e.pass(); len(calls) != maxImagesPerPass {
		t.Fatalf("a single host must use all slots: %v", calls)
	}

	e2 := newFairEnv(t)
	shared := hexDigest("b", 1)
	e2.load(map[string][]string{"x": {shared}, "y": {shared}}, nil)
	if calls := e2.pass(); len(calls) != 1 {
		t.Fatalf("shared digest scanned %d times: %v", len(calls), calls)
	}
}

// Honest rule kept: an image that was never scanned counts as not covered.
func TestImageScannerFakesStayNotCovered(t *testing.T) {
	e := newFairEnv(t)
	var fakes []string
	for i := 0; i < 50; i++ {
		fakes = append(fakes, hexDigest("0", i))
	}
	e.load(map[string][]string{"evil": fakes}, func(string) bool { return true })
	e.pass()
	d, _, err := e.st.GetHost(context.Background(), "evil")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range d.ContainerViews {
		if v.Scan == store.ImageScanned {
			t.Fatalf("%s reported as scanned: %+v", v.Name, v)
		}
	}
}
