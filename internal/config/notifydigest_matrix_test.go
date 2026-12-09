package config

import (
	"strings"
	"testing"
)

func TestNotifyDigestMatrix(t *testing.T) {
	const matrix = "[notify.matrix]\nhomeserver = \"https://m.example\"\nroom_id = \"!r:m.example\"\ntoken_file = \"/nonexistent-token\"\n"
	const dg = "[notify.digest]\nenabled = true\nmatrix = true\n"
	// matrix only, no [notify.email]
	c, err := Load(write(t, emailBase+matrix+dg))
	if err != nil {
		t.Fatal(err)
	}
	if em, err := c.DigestEmail(); em != nil || err != nil {
		t.Errorf("mail sender without [notify.email]: %v %v", em, err)
	}
	if !c.Notify.Digest.Matrix {
		t.Error("matrix flag lost")
	}
	// email opt-out: [notify.email] set, digest to Matrix only
	c, err = Load(write(t, emailSection(matrix+"[notify.digest]\nenabled = true\nmatrix = true\nemail = false\n")))
	if err != nil {
		t.Fatal(err)
	}
	if em, _ := c.DigestEmail(); em != nil {
		t.Error("mail sender with email = false")
	}
	// both
	if _, err := Load(write(t, emailSection(matrix+dg))); err != nil {
		t.Fatal(err)
	}
	// matrix off by default
	c, err = Load(write(t, emailSection("[notify.digest]\nenabled = true\n")))
	if err != nil {
		t.Fatal(err)
	}
	if mx, err := c.DigestMatrix(); mx != nil || err != nil {
		t.Errorf("matrix sender while off: %v %v", mx, err)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"no matrix target":    {emailSection(dg), "notify.digest.matrix needs a [notify.matrix]"},
		"incomplete target":   {emailSection("[notify.matrix]\nhomeserver = \"https://m.example\"\n" + dg), "notify.digest.matrix needs"},
		"no channel at all":   {emailSection(matrix + "[notify.digest]\nenabled = true\nemail = false\n"), "notify.digest.matrix = true"},
		"matrix without room": {emailBase + dg, "notify.digest.matrix needs a [notify.matrix]"},
	} {
		_, err := Load(write(t, tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
