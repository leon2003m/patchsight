package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const emailBase = "kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n[notify]\nenabled = true\n"

func emailSection(extra string) string {
	return emailBase + "[notify.email]\nhost = \"mail.example.org\"\nfrom = \"patchsight@example.org\"\nto = [\"ops@example.org\"]\n" + extra
}

func TestNotifyEmailLoadAndBuild(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, emailSection("tls = \"implicit\"\nusername = \"bot\"\npassword_file = \""+pw+"\"\n")))
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Notifier()
	if err != nil || len(f.Targets) != 1 || f.Targets[0].Name() != "email" {
		t.Fatalf("%v %v", f.Targets, err)
	}
	// off unless configured
	c, err = Load(write(t, emailBase+"[notify.matrix]\nhomeserver = \"https://m.example\"\nroom_id = \"!r:m.example\"\ntoken_file = \"/t\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notify.Email.isSet() {
		t.Error("email set by default")
	}
}

func TestNotifyEmailErrors(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"no host":       {emailBase + "[notify.email]\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]", "needs host, from and to"},
		"no from":       {emailBase + "[notify.email]\nhost = \"h\"\nto = [\"b@example.org\"]", "needs host, from and to"},
		"no to":         {emailBase + "[notify.email]\nhost = \"h\"\nfrom = \"a@example.org\"", "needs host, from and to"},
		"bad from":      {emailBase + "[notify.email]\nhost = \"h\"\nfrom = \"nope\"\nto = [\"b@example.org\"]", "from"},
		"bad to":        {emailBase + "[notify.email]\nhost = \"h\"\nfrom = \"a@example.org\"\nto = [\"nope\"]", "to"},
		"bad tls":       {emailSection("tls = \"none\"\n"), "starttls or implicit"},
		"user no pw":    {emailSection("username = \"u\"\n"), "go together"},
		"bad port":      {emailSection("port = 70000\n"), "port"},
		"unknown key":   {emailSection("verify = false\n"), ""},
		"target no to":  {emailBase + "[[notify.target]]\nname = \"mail:a\"\nkind = \"email\"\nhost = \"h\"\nfrom = \"a@example.org\"\n[[tenant]]\nid = \"a\"\nhost_groups = [\"A\"]\nnotify = [\"mail:a\"]", "needs host, from and to"},
		"target mixed":  {emailBase + "[[notify.target]]\nname = \"mail:a\"\nkind = \"email\"\nhost = \"h\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\ntoken_file = \"/t\"\n[[tenant]]\nid = \"a\"\nhost_groups = [\"A\"]\nnotify = [\"mail:a\"]", "kind email takes only"},
		"rc with email": {emailBase + "[[notify.target]]\nname = \"rc:a\"\nkind = \"rocketchat\"\nwebhook_file = \"/w\"\nhost = \"h\"\n[[tenant]]\nid = \"a\"\nhost_groups = [\"A\"]\nnotify = [\"rc:a\"]", "needs webhook_file and nothing else"},
		"reserved name": {emailBase + "[[notify.target]]\nname = \"email\"\nkind = \"email\"\nhost = \"h\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]", "reserved"},
	} {
		_, err := Load(write(t, tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestNotifyEmailSecretFilesChecked(t *testing.T) {
	c, err := Load(write(t, emailSection("username = \"u\"\npassword_file = \"/nonexistent/pw\"\n")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Notifier(); err == nil || !strings.Contains(err.Error(), "notify.email") {
		t.Errorf("unreadable password file: %v", err)
	}
	c, err = Load(write(t, emailSection("ca_file = \"/nonexistent/ca.pem\"\n")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Notifier(); err == nil || !strings.Contains(err.Error(), "ca_file") {
		t.Errorf("unreadable ca_file: %v", err)
	}
}

func TestNotifyEmailTenantTarget(t *testing.T) {
	c, err := Load(write(t, emailBase+"[[notify.target]]\nname = \"mail:acme\"\nkind = \"email\"\nhost = \"mail.example.org\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\n[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\nnotify = [\"mail:acme\"]"))
	if err != nil {
		t.Fatal(err)
	}
	tns, err := c.TenantNotifiers()
	if err != nil || len(tns) != 1 || tns[0].Notifier.Name() != "mail:acme" || tns[0].Tenant != "acme" {
		t.Fatalf("%+v %v", tns, err)
	}
}
