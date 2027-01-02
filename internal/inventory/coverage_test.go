package inventory

import (
	"strings"
	"testing"
)

func TestParseDpkgOrigin(t *testing.T) {
	in := "#pw-v1 dpkg-origin\n@distro\tknown\n" +
		"docker-ce\t5:27.0.1-1\tDocker\n" +
		"glpi-agent\t1.21-1\tdpkg-status\n" +
		"Bad Name\t1\tDocker\n" + // bad name
		"x\t1\tbad origin;\n" + // bad origin
		"y\t1\n" // too few fields
	o, err := ParseDpkgOrigin(in)
	if err != nil || !o.Known || len(o.Packages) != 2 || o.Rejected != 3 {
		t.Fatalf("%+v %v", o, err)
	}
	if o.Packages[1] != (OutOfDistro{Name: "glpi-agent", Version: "1.21-1", Origin: "dpkg-status"}) {
		t.Errorf("got %+v", o.Packages[1])
	}
	// known distro, nothing out of distro: known and empty (not unknown)
	o, err = ParseDpkgOrigin("#pw-v1 dpkg-origin\n@distro\tknown\n")
	if err != nil || !o.Known || len(o.Packages) != 0 {
		t.Fatalf("empty known: %+v %v", o, err)
	}
	// no distro configured: host-level unknown; package rows are not accepted
	o, err = ParseDpkgOrigin("#pw-v1 dpkg-origin\n@distro\tunknown\nx\t1\tDocker\n")
	if err != nil || o.Known || len(o.Packages) != 0 || o.Rejected != 1 {
		t.Fatalf("unknown distro: %+v %v", o, err)
	}
}

func TestParseDpkgOriginBad(t *testing.T) {
	for _, in := range []string{
		"", "#pw-v1 dpkg-origin\n", "#pw-v1 dpkg-origin", // status line missing
		"#pw-v1 dpkg-origin\n@distro\tmaybe\n", "#pw-v1 dpkg-origin\nx\t1\tDocker\n",
		"#pw-v1 dpkg\n@distro\tknown\n", "@distro\tknown\n",
	} {
		if _, err := ParseDpkgOrigin(in); err != ErrBadHeader {
			t.Errorf("%q: err=%v", in, err)
		}
	}
	if _, err := ParseDpkgOrigin("#pw-v1 dpkg-origin\n@distro\tknown\n" + strings.Repeat("a", MaxValueBytes)); err != ErrTooLarge {
		t.Errorf("large: %v", err)
	}
}

func TestParseUnmanaged(t *testing.T) {
	in := "#pw-v1 unmanaged-files\n/opt/glpi\n/usr/local/bin/glpi-agent\nrelative/path\n/with space\n/tab\tx\n/etc/../x;rm\n\n"
	r, err := ParseUnmanagedFiles(in)
	if err != nil || len(r.Items) != 2 || r.Rejected != 5 {
		t.Fatalf("%+v %v", r, err)
	}
	// empty list is a valid "none found", distinct from an error
	r, err = ParseUnmanagedProcs("#pw-v1 unmanaged-procs")
	if err != nil || len(r.Items) != 0 || r.Rejected != 0 {
		t.Fatalf("empty: %+v %v", r, err)
	}
	// wrong header (also: files header on the procs parser)
	for _, in := range []string{"", "/opt/x\n", "#pw-v1 unmanaged-files\n/opt/x\n"} {
		if _, err := ParseUnmanagedProcs(in); err != ErrBadHeader {
			t.Errorf("%q: %v", in, err)
		}
	}
	// too many rows, long paths
	big := "#pw-v1 unmanaged-files\n" + strings.Repeat("/a\n", MaxPathRows+1)
	if _, err := ParseUnmanagedFiles(big); err != ErrTooManyRows {
		t.Errorf("rows: %v", err)
	}
	r, _ = ParseUnmanagedFiles("#pw-v1 unmanaged-files\n/" + strings.Repeat("a", 300) + "\n")
	if len(r.Items) != 0 || r.Rejected != 1 {
		t.Errorf("long path: %+v", r)
	}
}

func FuzzParseDpkgOrigin(f *testing.F) {
	f.Add("#pw-v1 dpkg-origin\n@distro\tknown\nx\t1\tDocker\n")
	f.Add("#pw-v1 dpkg-origin\n@distro\tunknown\n")
	f.Fuzz(func(t *testing.T, s string) {
		o, err := ParseDpkgOrigin(s)
		if err != nil {
			return
		}
		if !o.Known && len(o.Packages) != 0 {
			t.Fatal("packages without known distro")
		}
		for _, p := range o.Packages {
			if !match(reName, p.Name) || !match(reVersion, p.Version) || !match(reOrigin, p.Origin) {
				t.Fatalf("invalid item accepted: %+v", p)
			}
		}
	})
}

func FuzzParseUnmanagedFiles(f *testing.F) {
	f.Add("#pw-v1 unmanaged-files\n/opt/x\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseUnmanagedFiles(s)
		if err != nil {
			return
		}
		if len(r.Items)+r.Rejected > MaxPathRows {
			t.Fatal("too many rows")
		}
		for _, p := range r.Items {
			if !match(rePath, p) {
				t.Fatalf("invalid path accepted: %q", p)
			}
		}
	})
}

// A list cut at the agent's cap ends with "@truncated": it is flagged, and the marker is no rejected row.
func TestParseUnmanagedTruncatedMarker(t *testing.T) {
	r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n/opt/a\n/opt/b\n@truncated\n")
	if err != nil || len(r.Items) != 2 || r.Rejected != 0 || !r.Truncated {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = ParseUnmanagedProcs("#pw-v1 unmanaged-procs\n/opt/a\n")
	if err != nil || r.Truncated {
		t.Fatalf("%+v %v", r, err)
	}
}

// "@unreadable <path>" lines are kept apart: they are no rows, no rejected lines, and the list is
// marked as not complete only when the cap is hit.
func TestParseUnmanagedFilesUnreadable(t *testing.T) {
	r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n/opt/a\n@unreadable /opt/secret\n@unreadable /srv/private dir\n@unreadable relative\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 1 || r.Items[0] != "/opt/a" || len(r.Unreadable) != 1 || r.Unreadable[0] != "/opt/secret" || r.Rejected != 2 || r.Truncated {
		t.Errorf("%+v", r)
	}
	// the procs item has no such marker: the line is rejected
	p, _ := ParseUnmanagedProcs("#pw-v1 unmanaged-procs\n@unreadable /opt/x\n")
	if len(p.Unreadable) != 0 || p.Rejected != 1 {
		t.Errorf("procs: %+v", p)
	}
	big := "#pw-v1 unmanaged-files\n" + strings.Repeat("@unreadable /a\n", MaxUnreadable+1)
	b, err := ParseUnmanagedFiles(big)
	if err != nil || len(b.Unreadable) != MaxUnreadable || !b.Truncated {
		t.Errorf("cap: %d %v %v", len(b.Unreadable), b.Truncated, err)
	}
}

// The "@truncated" line says why and after how many paths. A bare line (old agent) means "cap, count unknown".
func TestParseUnmanagedTruncatedReason(t *testing.T) {
	for name, tc := range map[string]struct {
		line   string
		reason string
		listed int
		rej    int
	}{
		"old agent":    {"@truncated", CutCap, 0, 0},
		"cap":          {"@truncated cap 200", CutCap, 200, 0},
		"time":         {"@truncated time 37", CutTime, 37, 0},
		"unreadable":   {"@truncated unreadable 200", CutUnreadable, 200, 0},
		"unknown kind": {"@truncated bogus 5", "", 0, 1},
		"no count":     {"@truncated cap", "", 0, 1},
		"bad count":    {"@truncated cap x", "", 0, 1},
		"glued":        {"@truncatedcap 5", "", 0, 1},
	} {
		r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n/opt/a\n" + tc.line + "\n")
		if err != nil || r.CutReason != tc.reason || r.CutListed != tc.listed || r.Rejected != tc.rej || r.Truncated != (tc.reason != "") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	// the agent cap wins over a later or earlier softer reason
	r, _ := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n/opt/a\n@truncated time 9\n@truncated cap 100\n")
	if r.CutReason != CutCap || r.CutListed != 100 {
		t.Errorf("%+v", r)
	}
	// too many "@unreadable" lines of an old agent: reason unreadable
	b, _ := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n" + strings.Repeat("@unreadable /a\n", MaxUnreadable+1))
	if b.CutReason != CutUnreadable || b.CutListed != MaxUnreadable {
		t.Errorf("%+v", b)
	}
}
