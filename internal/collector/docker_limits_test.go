package collector

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// An unreadable container line is a container that is never scanned: the docker item is incomplete.
func TestDockerRejectedLineMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\napp\tregistry:5000/app:1\t\t\trunning\nBad Name\timg\t\t\trunning\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyDocker}) || h.Containers != 1 || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\napp\tregistry:5000/app:1\t\t\trunning\n"
	if h, s := e.run(); len(h.TruncatedItems) != 0 || s.CoverageState != "ok" {
		t.Errorf("recovered: %+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// An unmanaged-files list cut at the agent's cap is shown but not fully covered.
func TestUnmanagedFilesCutMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUnmanagedFiles] = "#pw-v1 unmanaged-files\n/opt/a\n@truncated\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyUnmanagedFiles}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// An unreadable lang row is a package that is never matched: the lang item is incomplete.
func TestLangRejectedRowMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0\n" +
		"pypi\trequests\t2.25.1\t/usr/lib/python3/dist-packages\t1\npypi\tBad Name!\t1\t/usr/lib/python3/dist-packages\t1\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyLang}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// A cut unmanaged-procs list is shown but not fully covered.
func TestUnmanagedProcsCutMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUnmanagedProcs] = "#pw-v1 unmanaged-procs\n/usr/bin/x\n@truncated\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyUnmanagedProcs}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// reasons returns the stored reasons of the item of the test host as "code:n".
func (e *staleEnv) reasons(key string) []string {
	e.t.Helper()
	cuts, err := e.st.CutsOf(context.Background(), "web1")
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, c := range cuts {
		if c.Item == key {
			out = append(out, fmt.Sprintf("%s:%d", c.Code, c.N))
		}
	}
	return out
}

// Each reason why an item is incomplete reaches the store with its own code and count.
func TestItemCutReasonsStored(t *testing.T) {
	gz := func(plain string) string { return gzWire(t, plain) }
	for name, tc := range map[string]struct {
		key, val string
		want     []string
	}{
		"agent cap":          {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n/opt/a\n@truncated cap 200\n", []string{"agent-cap:200"}},
		"old agent cap":      {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n/opt/a\n@truncated\n", []string{"agent-cap:0"}},
		"agent time":         {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n/opt/a\n@truncated time 12\n", []string{"agent-time:12"}},
		"unreadable lines":   {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n@unreadable /opt/x\n@unreadable /opt/y\n", []string{"unreadable:2"}},
		"unreadable cap":     {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n/opt/a\n@truncated unreadable 200\n", []string{"unreadable-cap:200"}},
		"bad lines":          {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n/opt/a\nrelative\nalso bad\n", []string{"bad-lines:2"}},
		"zabbix limit":       {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n" + strings.Repeat("x", inventory.TruncatedAtBytes), []string{fmt.Sprintf("zabbix-limit:%d", len("#pw-v1 unmanaged-files\n")+inventory.TruncatedAtBytes)}},
		"too large":          {KeyUnmanagedFiles, "#pw-v1 unmanaged-files\n" + strings.Repeat("x", inventory.MaxValueBytes), []string{fmt.Sprintf("too-large:%d", len("#pw-v1 unmanaged-files\n")+inventory.MaxValueBytes)}},
		"no header":          {KeyUnmanagedFiles, "something else\n/opt/a\n", []string{"no-header:0"}},
		"damaged gzip":       {KeyUnmanagedFiles, "#pw-gz1 ***", []string{"decode:0"}},
		"agent failed":       {KeyUnmanagedFiles, "boom\npw-unmanaged-files.sh failed with exit status 1", []string{"agent-failed:0"}},
		"compressed cap":     {KeyUnmanagedFiles, gz("#pw-v1 unmanaged-files\n/opt/a\n@truncated cap 7\n"), []string{"agent-cap:7"}},
		"empty package list": {KeyDpkg, "#pw-v1 dpkg\n", []string{"empty-list:0"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.values["1-"+tc.key] = tc.val
			h, _ := e.run()
			if !slices.Contains(h.TruncatedItems, tc.key) {
				t.Fatalf("item not incomplete: %v", h.TruncatedItems)
			}
			got := e.reasons(tc.key)
			if !slices.Equal(got, tc.want) {
				t.Errorf("reasons %v, want %v", got, tc.want)
			}
		})
	}
}

// An item that is complete again loses its reason on the next refresh.
func TestItemCutReasonGoesAway(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUnmanagedFiles] = "#pw-v1 unmanaged-files\n/opt/a\n@truncated cap 200\n"
	e.run()
	e.src.values["1-"+KeyUnmanagedFiles] = "#pw-v1 unmanaged-files\n/opt/a\n"
	if h, _ := e.run(); len(h.TruncatedItems) != 0 || len(e.reasons(KeyUnmanagedFiles)) != 0 {
		t.Errorf("%v %v", h.TruncatedItems, e.reasons(KeyUnmanagedFiles))
	}
}
