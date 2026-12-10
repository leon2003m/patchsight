package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// rejectedRowsHost runs one collection of a Debian host with the given
// unmanaged files, unmanaged procs and dpkg-origin values and returns its
// list entry and its status entry.
func rejectedRowsHost(t *testing.T, files, procs, origin string) (store.HostSummary, store.HostStatus) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	lang := "#pw-v1 lang\n@generated\t" + time.Now().UTC().Format(time.RFC3339) + "\n@truncated\t0\n"
	src := &fakeSrc{
		hosts: []zabbix.Host{{ID: "1", Name: "web1", Groups: []string{"Linux"}}},
		values: map[string]string{
			"1-" + KeyDpkg:           "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n",
			"1-" + KeyReboot:         "0",
			"1-" + KeyDocker:         "#pw-v1 docker\n",
			"1-" + KeyOS:             `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`,
			"1-" + KeyUpgradable:     "#pw-v1 apt-upgradable\n",
			"1-" + KeyOrigin:         origin,
			"1-" + KeyUnmanagedFiles: files,
			"1-" + KeyUnmanagedProcs: procs,
			"1-" + KeyLang:           lang,
		},
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%v %v", hs, err)
	}
	status, err := st.HostStatus(ctx)
	if err != nil || len(status) != 1 {
		t.Fatalf("%v %v", status, err)
	}
	return hs[0], status[0]
}

// A row of the unmanaged files, unmanaged procs or origin item that the server
// rejects is software that is never shown: the host is not fully covered, never
// "ok" (audit finding: rejected row dropped while coverage stays ok).
func TestOnceRejectedUnmanagedAndOriginRowsAreNotCovered(t *testing.T) {
	okOrigin := "#pw-v1 dpkg-origin\n@distro\tknown\n"
	_, base := rejectedRowsHost(t, "#pw-v1 unmanaged-files\n/tmp/evil\n", "#pw-v1 unmanaged-procs\n/tmp/evil\n", okOrigin)
	if base.CoverageState != store.StateOK || len(base.TruncatedItems) != 0 {
		t.Fatalf("baseline must be ok: %+v", base)
	}
	long := "/tmp/" + strings.Repeat("a", 250) + "/" + strings.Repeat("b", 100) + "/evil" // over the path limit of the grammar
	for _, tc := range []struct {
		name, files, procs, origin, key string
	}{
		{"files", "#pw-v1 unmanaged-files\n" + long + "\n", "#pw-v1 unmanaged-procs\n/tmp/evil\n", okOrigin, KeyUnmanagedFiles},
		{"procs", "#pw-v1 unmanaged-files\n/tmp/evil\n", "#pw-v1 unmanaged-procs\n" + long + "\n", okOrigin, KeyUnmanagedProcs},
		{"origin", "#pw-v1 unmanaged-files\n/tmp/evil\n", "#pw-v1 unmanaged-procs\n/tmp/evil\n", okOrigin + "foo\t1\tx\tl\tbad repo!\n", KeyOrigin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, st := rejectedRowsHost(t, tc.files, tc.procs, tc.origin)
			if h.Rejected == 0 {
				t.Fatalf("fixture must have a rejected row: %+v", h)
			}
			if !slices.Contains(h.TruncatedItems, tc.key) || !h.CoverageUnknown() {
				t.Errorf("host list: %s must be named as not covered: trunc=%v unknown=%v", tc.key, h.TruncatedItems, h.CoverageUnknown())
			}
			if st.CoverageState == store.StateOK || !slices.Contains(st.TruncatedItems, tc.key) {
				t.Errorf("status: coverage %q with items %v, want not ok with %s", st.CoverageState, st.TruncatedItems, tc.key)
			}
		})
	}
}
