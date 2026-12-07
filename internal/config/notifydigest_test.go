package config

import (
	"strings"
	"testing"
)

func TestNotifyDigest(t *testing.T) {
	// off by default: no sender, no checks
	c, err := Load(write(t, emailSection("")))
	if err != nil {
		t.Fatal(err)
	}
	if em, err := c.DigestEmail(); em != nil || err != nil {
		t.Fatalf("digest built while off: %v %v", em, err)
	}
	if c.Notify.Digest.DigestWeekday().String() != "Monday" || c.Notify.Digest.DigestHour() != 8 || c.Notify.Digest.TopOrDefault() != 10 {
		t.Error("wrong defaults")
	}
	// on
	c, err = Load(write(t, emailSection("[notify.digest]\nenabled = true\nweekday = \"Friday\"\nhour = 0\ntop = 5\n")))
	if err != nil {
		t.Fatal(err)
	}
	em, err := c.DigestEmail()
	if err != nil || em == nil {
		t.Fatalf("no digest sender: %v", err)
	}
	if d := c.Notify.Digest; d.DigestWeekday().String() != "Friday" || d.DigestHour() != 0 || d.TopOrDefault() != 5 {
		t.Errorf("values: %+v", d)
	}
}

func TestNotifyDigestErrors(t *testing.T) {
	const matrix = "[notify.matrix]\nhomeserver = \"https://m.example\"\nroom_id = \"!r:m.example\"\ntoken_file = \"/t\"\n"
	for name, tc := range map[string]struct{ in, want string }{
		"no email":    {emailBase + matrix + "[notify.digest]\nenabled = true\n", "needs notify.enabled and a [notify.email]"},
		"notify off":  {"kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n[notify.email]\nhost = \"h\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\n[notify.digest]\nenabled = true\n", "needs notify.enabled"},
		"bad weekday": {emailSection("[notify.digest]\nenabled = true\nweekday = \"funday\"\n"), "weekday"},
		"bad hour":    {emailSection("[notify.digest]\nenabled = true\nhour = 24\n"), "hour"},
		"bad top":     {emailSection("[notify.digest]\nenabled = true\ntop = 51\n"), "top"},
		"unknown key": {emailSection("[notify.digest]\nenabled = true\nzone = \"x\"\n"), ""},
	} {
		_, err := Load(write(t, tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
