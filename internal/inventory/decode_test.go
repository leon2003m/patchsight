package inventory

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func gz(t testing.TB, plain string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func wrap(t testing.TB, plain string) string {
	return GzipPrefix + base64.StdEncoding.EncodeToString(gz(t, plain))
}

func TestCompressedRoundTripAllTypes(t *testing.T) {
	const lang = "#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t0\npypi\trequests\t2.25.1\t/home/u/x/requests-2.25.1.dist-info/METADATA\t1\n"
	wrong := errors.New("wrong result")
	cases := []struct {
		name, plain string
		check       func(string) error
	}{
		{"dpkg", "#pw-v1 dpkg\nbash\t5.2-1\tamd64\tbash\t5.2-1\n", func(s string) error {
			r, err := ParseDpkg(s)
			if err == nil && (len(r.Items) != 1 || r.Items[0].Name != "bash") {
				err = wrong
			}
			return err
		}},
		{"upgradable", "#pw-v1 apt-upgradable\nbash\t5.2-1\t5.2-2\tstable\n", func(s string) error {
			r, err := ParseUpgradable(s)
			if err == nil && len(r.Items) != 1 {
				err = wrong
			}
			return err
		}},
		{"docker", "#pw-v1 docker\nweb\tnginx:1\t\t\trunning\n", func(s string) error {
			r, err := ParseDocker(s)
			if err == nil && len(r.Items) != 1 {
				err = wrong
			}
			return err
		}},
		{"origin", "#pw-v1 dpkg-origin\n@distro\tknown\nfoo\t1.0\tdpkg-status\n", func(s string) error {
			o, err := ParseDpkgOrigin(s)
			if err == nil && (!o.Known || len(o.Packages) != 1) {
				err = wrong
			}
			return err
		}},
		{"files", "#pw-v1 unmanaged-files\n/opt/app/bin\n", func(s string) error {
			r, err := ParseUnmanagedFiles(s)
			if err == nil && len(r.Items) != 1 {
				err = wrong
			}
			return err
		}},
		{"procs", "#pw-v1 unmanaged-procs\n/opt/app/bin\n", func(s string) error {
			r, err := ParseUnmanagedProcs(s)
			if err == nil && len(r.Items) != 1 {
				err = wrong
			}
			return err
		}},
		{"lang", lang, func(s string) error {
			l, err := ParseLang(s)
			if err == nil && len(l.Packages) != 1 {
				err = wrong
			}
			return err
		}},
		{"os", `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`, func(s string) error {
			o, err := ParseOS(s)
			if err == nil && o.ID != "debian" {
				err = wrong
			}
			return err
		}},
		{"reboot", "1\n", func(s string) error {
			b, err := ParseReboot(s)
			if err == nil && !b {
				err = wrong
			}
			return err
		}},
	}
	for _, c := range cases {
		if err := c.check(c.plain); err != nil {
			t.Errorf("%s plain: %v", c.name, err)
		}
		w := wrap(t, c.plain)
		if err := c.check(w); err != nil {
			t.Errorf("%s compressed: %v", c.name, err)
		}
		if err := c.check(w + "\n \t"); err != nil {
			t.Errorf("%s compressed, trailing whitespace: %v", c.name, err)
		}
	}
}

// bigDpkg returns a plain dpkg value of at least n bytes of valid rows.
func bigDpkg(n int) (string, int) {
	var b strings.Builder
	b.WriteString("#pw-v1 dpkg\n")
	rows := 0
	for b.Len() < n {
		fmt.Fprintf(&b, "libexample%d-dev\t1.%d.%d-1+deb12u1\tamd64\tlibexample%d\t1.%d.%d-1+deb12u1\n", rows, rows%7, rows%13, rows, rows%7, rows%13)
		rows++
	}
	return b.String(), rows
}

func TestDecodedValueAboveWireLimitParses(t *testing.T) {
	plain, rows := bigDpkg(4 * TruncatedAtBytes)
	if rows > MaxLines {
		t.Fatal("test value has too many rows")
	}
	// Plain of that size is cut.
	if _, err := ParseDpkg(plain); !errors.Is(err, ErrTruncated) {
		t.Fatalf("plain large: %v", err)
	}
	w := wrap(t, plain)
	if len(w) >= TruncatedAtBytes {
		t.Fatalf("test value does not compress below the wire limit: %d", len(w))
	}
	r, err := ParseDpkg(w)
	if err != nil || len(r.Items) != rows || r.Rejected != 0 {
		t.Fatalf("compressed large: rows=%d/%d rejected=%d err=%v", len(r.Items), rows, r.Rejected, err)
	}
}

func TestWireSizeIsJudgedOnTheStoredValue(t *testing.T) {
	// Incompressible content, padded with trailing whitespace (tolerated) to
	// exact wire sizes around the limit.
	rng := rand.New(rand.NewSource(1))
	junk := make([]byte, 30000)
	rng.Read(junk)
	body := "#pw-v1 dpkg\n" + base64.StdEncoding.EncodeToString(junk)
	enc := base64.StdEncoding.EncodeToString(gz(t, body))
	if len(GzipPrefix)+len(enc) >= TruncatedAtBytes-1 {
		t.Fatalf("setup: %d too large", len(GzipPrefix)+len(enc))
	}
	for _, size := range []int{TruncatedAtBytes - 1, TruncatedAtBytes, 65535} {
		wire := GzipPrefix + enc + strings.Repeat(" ", size-len(GzipPrefix)-len(enc))
		_, err := ParseDpkg(wire)
		if got := errors.Is(err, ErrTruncated); got != (size >= TruncatedAtBytes) {
			t.Errorf("wire %d: ErrTruncated=%v err=%v", size, got, err)
		}
		if size < TruncatedAtBytes && errors.Is(err, ErrBadEncoding) {
			t.Errorf("wire %d: %v", size, err)
		}
	}
}

func TestCutCompressedValueIsNotCovered(t *testing.T) {
	plain, _ := bigDpkg(3 * TruncatedAtBytes)
	w := wrap(t, plain)
	for _, cut := range []int{len(w) / 2, len(w) - 2, len(GzipPrefix) + 8} {
		if _, err := ParseDpkg(w[:cut]); !errors.Is(err, ErrBadEncoding) {
			t.Errorf("cut at %d of %d: %v", cut, len(w), err)
		}
	}
}

func TestBadCompressedValues(t *testing.T) {
	good := gz(t, "#pw-v1 dpkg\nbash\t1\tamd64\tbash\t1\n")
	enc := func(b []byte) string { return GzipPrefix + base64.StdEncoding.EncodeToString(b) }
	corrupt := append([]byte(nil), good...)
	corrupt[len(corrupt)-12] ^= 0xff // inside the deflate data
	badCRC := append([]byte(nil), good...)
	badCRC[len(badCRC)-8] ^= 0xff // CRC32 field
	cases := map[string]string{
		"bad base64":         GzipPrefix + "!!!not base64!!!",
		"base64 padding":     GzipPrefix + base64.StdEncoding.EncodeToString(good)[1:],
		"not gzip":           GzipPrefix + base64.StdEncoding.EncodeToString([]byte("#pw-v1 dpkg\n")),
		"corrupt":            enc(corrupt),
		"bad crc":            enc(badCRC),
		"incomplete":         enc(good[:len(good)-4]),
		"trailing data":      enc(append(append([]byte(nil), good...), 0, 1, 2)),
		"second gzip stream": enc(append(append([]byte(nil), good...), good...)),
		"nested":             wrap(t, wrap(t, "#pw-v1 dpkg\nbash\t1\tamd64\tbash\t1\n")),
		"empty payload":      wrap(t, ""),
		"prefix only":        GzipPrefix,
		"no space":           "#pw-gz1" + base64.StdEncoding.EncodeToString(good),
		"newline":            "#pw-gz1\n" + base64.StdEncoding.EncodeToString(good),
	}
	for name, v := range cases {
		r, err := ParseDpkg(v)
		if !errors.Is(err, ErrBadEncoding) || len(r.Items) != 0 {
			t.Errorf("%s: want ErrBadEncoding, got %v (%d items)", name, err, len(r.Items))
		}
	}
	// Missing header inside a valid stream: never an empty clean list.
	for _, p := range []string{"bash\t1\tamd64\tbash\t1\n", "#pw-v1 docker\n", "\n"} {
		if _, err := ParseDpkg(wrap(t, p)); !errors.Is(err, ErrBadHeader) {
			t.Errorf("payload %q: %v", p, err)
		}
	}
	// Plain empty or headerless values stay rejected too.
	for _, p := range []string{"", "\n", "bash\t1\tamd64\tbash\t1\n"} {
		if _, err := ParseDpkg(p); !errors.Is(err, ErrBadHeader) {
			t.Errorf("plain %q: %v", p, err)
		}
	}
}

func TestGzipBombStopsAtTheBound(t *testing.T) {
	// 16 MiB of newlines compress to about 32 KiB: far more than MaxValueBytes.
	head := "#pw-v1 dpkg\n"
	w := wrap(t, head+strings.Repeat("\n", 16<<20))
	if len(w) >= TruncatedAtBytes {
		t.Fatalf("bomb too big for the wire limit: %d", len(w))
	}
	if _, err := ParseDpkg(w); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	ok := head + strings.Repeat("\n", MaxValueBytes-len(head))
	if s, err := decode(wrap(t, ok)); err != nil || len(s) != MaxValueBytes {
		t.Fatalf("at the bound: len=%d err=%v", len(s), err)
	}
	if _, err := decode(wrap(t, ok+"\n")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one byte over: %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(GzipPrefix + "H4sIAAAAAAAAA8tIzcnJVyjPL8pJAQCFEUoNCwAAAA==")
	f.Add("#pw-gz1")
	f.Fuzz(func(t *testing.T, s string) {
		out, err := decode(s)
		if err == nil && strings.HasPrefix(out, gzipTag) {
			t.Fatal("nested value accepted")
		}
	})
}

func TestAgentFailure(t *testing.T) {
	cases := []struct {
		in, script, status string
		ok                 bool
	}{
		{"find: '/opt/x': Permission denied\nfind failed (/opt)\npw-unmanaged-files.sh failed with exit status 1\n", "pw-unmanaged-files.sh", "1", true},
		{"pw-dpkg-origin.sh printed nothing\n", "pw-dpkg-origin.sh", "", true},
		{"pw-docker-containers.sh failed with exit status 126", "pw-docker-containers.sh", "126", true},
		{"#pw-v1 dpkg\npw-dpkg.sh failed with exit status 1\n", "", "", false},
		{"#pw-gz1 AAAA", "", "", false},
		{"something else\n", "", "", false},
		{"../x.sh failed with exit status 1", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		script, status, ok := AgentFailure(c.in)
		if script != c.script || status != c.status || ok != c.ok {
			t.Errorf("AgentFailure(%q) = %q, %q, %v; want %q, %q, %v", c.in, script, status, ok, c.script, c.status, c.ok)
		}
	}
}
