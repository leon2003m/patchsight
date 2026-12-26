package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func gzWire(t *testing.T, plain string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return "#pw-gz1 " + base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestOnceCompressedValues(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var big strings.Builder
	big.WriteString("#pw-v1 dpkg\n")
	const rows = 3000 // about 240 KB plain
	for i := 0; i < rows; i++ {
		fmt.Fprintf(&big, "libexample%d-dev\t1.%d-1\tamd64\tlibexample%d\t1.%d-1\n", i, i, i, i)
	}
	if big.Len() < 2*65535 {
		t.Fatalf("test value too small: %d", big.Len())
	}
	good := gzWire(t, big.String())
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1", Groups: []string{"Linux"}}},
		values: map[string]string{"1-" + KeyDpkg: good},
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	check := func(wantTrunc bool, wantPkgs int) {
		t.Helper()
		if err := c.Once(ctx); err != nil {
			t.Fatal(err)
		}
		hs, _ := st.ListHosts(ctx)
		if got := len(hs[0].TruncatedItems) == 1 && hs[0].TruncatedItems[0] == KeyDpkg; got != wantTrunc || hs[0].Packages != wantPkgs {
			t.Fatalf("truncated=%v packages=%d, want %v/%d: %+v", got, hs[0].Packages, wantTrunc, wantPkgs, hs[0])
		}
		status, err := st.HostStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if wantTrunc && status[0].CoverageState != store.StateUnknown {
			t.Fatalf("status must be unknown: %+v", status[0])
		}
	}
	check(false, rows)
	// A cut-off compressed value, bad base64, nested and empty values and a
	// value without header are not covered and never an empty clean list.
	for name, v := range map[string]string{
		"cut":      good[:len(good)/2],
		"base64":   "#pw-gz1 ***",
		"nested":   gzWire(t, good),
		"empty":    gzWire(t, ""),
		"noheader": gzWire(t, "bash\t5\tamd64\tbash\t5\n"),
		"plain":    "",
		"failtext": "simulated failure\npw-dpkg.sh failed with exit status 1", // what Agent 2 stores when the wrapper fails
	} {
		src.values["1-"+KeyDpkg] = v
		t.Run(name, func(t *testing.T) { check(true, 0) })
	}
	src.values["1-"+KeyDpkg] = good
	check(false, rows)
}
