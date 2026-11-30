package inventory

import (
	"errors"
	"strings"
	"testing"
)

// pad extends head with junk (rejected, not fatal) lines to exactly n bytes.
func pad(head string, n int) string {
	return head + strings.Repeat("x", n-len(head))
}

func TestTruncatedValueBoundary(t *testing.T) {
	const lang = "#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t0\n"
	parsers := []struct {
		name string
		head string
		fn   func(string) error
	}{
		{"dpkg", "#pw-v1 dpkg\n", func(s string) error { _, err := ParseDpkg(s); return err }},
		{"upgradable", "#pw-v1 apt-upgradable\n", func(s string) error { _, err := ParseUpgradable(s); return err }},
		{"docker", "#pw-v1 docker\n", func(s string) error { _, err := ParseDocker(s); return err }},
		{"origin", "#pw-v1 dpkg-origin\n@distro\tknown\n", func(s string) error { _, err := ParseDpkgOrigin(s); return err }},
		{"files", "#pw-v1 unmanaged-files\n", func(s string) error { _, err := ParseUnmanagedFiles(s); return err }},
		{"procs", "#pw-v1 unmanaged-procs\n", func(s string) error { _, err := ParseUnmanagedProcs(s); return err }},
		{"lang", lang, func(s string) error { _, err := ParseLang(s); return err }},
	}
	for _, p := range parsers {
		for _, c := range []struct {
			size  int
			trunc bool
		}{
			{TruncatedAtBytes - 1, false}, {TruncatedAtBytes, true}, {65535, true}, {65536, true},
		} {
			err := p.fn(pad(p.head, c.size))
			if got := errors.Is(err, ErrTruncated); got != c.trunc {
				t.Errorf("%s %d bytes: ErrTruncated=%v, want %v (err %v)", p.name, c.size, got, c.trunc, err)
			}
			if !c.trunc && err != nil {
				t.Errorf("%s %d bytes: unexpected error %v", p.name, c.size, err)
			}
		}
	}
}

func TestTruncatedOSAndReboot(t *testing.T) {
	const osj = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	for _, c := range []struct {
		size  int
		trunc bool
	}{{TruncatedAtBytes - 1, false}, {TruncatedAtBytes, true}, {65535, true}} {
		_, err := ParseOS(osj + strings.Repeat(" ", c.size-len(osj)))
		if errors.Is(err, ErrTruncated) != c.trunc || (!c.trunc && err != nil) {
			t.Errorf("os %d bytes: %v", c.size, err)
		}
	}
	for _, size := range []int{TruncatedAtBytes, 65535} {
		if _, err := ParseReboot("1" + strings.Repeat(" ", size-1)); !errors.Is(err, ErrTruncated) {
			t.Errorf("reboot %d bytes: %v", size, err)
		}
	}
}
