package inventory

import (
	"strings"
	"testing"
)

// "@class" lines name what a listed path is. A bad line, an unknown class or a class on the programs item is dropped without
// making the list incomplete: the path stays unclassified, that is, unknown. The marker lines are no rejected rows.
func TestParseUnmanagedFilesClasses(t *testing.T) {
	in := "#pw-v1 unmanaged-files\n/usr/local/bin/mine\n/opt/stack\n/srv/data\n/opt/app\n" +
		"@class own-script /usr/local/bin/mine\n@class compose-stack /opt/stack\n@class data-dir /srv/data\n" +
		"@class tool /opt/app\n" + // a class this version does not know
		"@class own-script relative/path\n@class own-script\n@class  /opt/app\n"
	r, err := ParseUnmanagedFiles(in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"/usr/local/bin/mine": PathOwnScript, "/opt/stack": PathComposeStack, "/srv/data": PathDataDir}
	if len(r.Classes) != len(want) {
		t.Fatalf("classes %v", r.Classes)
	}
	for p, c := range want {
		if r.Classes[p] != c {
			t.Errorf("class of %s = %q, want %q", p, r.Classes[p], c)
		}
	}
	if len(r.Items) != 4 || r.Rejected != 0 || r.Truncated {
		t.Errorf("items %d rejected %d truncated %v", len(r.Items), r.Rejected, r.Truncated)
	}
	p, err := ParseUnmanagedProcs("#pw-v1 unmanaged-procs\n/opt/app\n@class own-script /opt/app\n")
	if err != nil || p.Classes != nil || len(p.Items) != 1 {
		t.Errorf("procs item: %+v %v", p, err)
	}
}

// At most MaxPathClasses class lines are kept; the rest of the paths stay unknown.
func TestParseUnmanagedFilesClassCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("#pw-v1 unmanaged-files\n")
	for i := 0; i < MaxPathClasses+50; i++ {
		b.WriteString("@class data-dir /srv/d" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)) + "\n")
	}
	r, err := ParseUnmanagedFiles(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Classes) != MaxPathClasses || r.Rejected != 0 {
		t.Errorf("classes %d rejected %d", len(r.Classes), r.Rejected)
	}
}
