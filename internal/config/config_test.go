package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/tmp/k"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "unix:/run/patchsight/web.sock" || c.AdminGroup != "patchsight-admin" || c.MaxTasksPerHour != 5 ||
		c.Zabbix.Timeout.Seconds() != 15 || !c.CookieSecure {
		t.Errorf("%+v", c)
	}
}

func TestLoadRejects(t *testing.T) {
	for name, in := range map[string]string{
		"no kill switch":           `listen = "127.0.0.1:1"`,
		"status shares listener":   "kill_switch_path = \"/k\"\nstatus_listen = \"unix:/run/patchsight/web.sock\"",
		"unknown key":              "kill_switch_path = \"/k\"\nlisten_addr = \"x\"",
		"bad duration":             "kill_switch_path = \"/k\"\n[zabbix]\ntimeout = \"soon\"",
		"zabbix no token":          "kill_switch_path = \"/k\"\n[zabbix]\nurl = \"https://z\"",
		"semaphore no url":         "kill_switch_path = \"/k\"\n[semaphore]\nenabled = true",
		"semaphore url not http":   "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"javascript:alert(1)\"",
		"semaphore url creds":      "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"https://u:p@s\"",
		"semaphore enabled no tok": "kill_switch_path = \"/k\"\n[semaphore]\nenabled = true\nurl = \"https://s\"\nproject_id = 1",
		"semaphore http":           "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"http://s\"",
		"zabbix http":              "kill_switch_path = \"/k\"\n[zabbix]\nurl = \"http://z\"\ntoken_file = \"/t\"",
		"zabbix bad scheme":        "kill_switch_path = \"/k\"\n[zabbix]\nurl = \"ftp://z\"\ntoken_file = \"/t\"\nallow_http = true",
		"zabbix url creds":         "kill_switch_path = \"/k\"\n[zabbix]\nurl = \"https://u:p@z\"\ntoken_file = \"/t\"",
		"zabbix http creds":        "kill_switch_path = \"/k\"\n[zabbix]\nurl = \"http://u:p@z\"\ntoken_file = \"/t\"\nallow_http = true",
		"semaphore http creds":     "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"http://u:p@s\"\nallow_http = true",
		"old token_file":           "kill_switch_path = \"/k\"\n[semaphore]\ntoken_file = \"/t\"",
		"old template id":          "kill_switch_path = \"/k\"\n[semaphore.templates.a]\nid = 3",
		"bad alias":                "kill_switch_path = \"/k\"\n[semaphore.templates.a]\nalias = \"a/b\"\nhmac_secret_file = \"/s\"",
		"trivy unknown key":        "kill_switch_path = \"/k\"\n[trivy]\nenable = true",
		"trivy bad interval":       "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\nscan_interval = \"10s\"",
		"trivy interval > 24h":     "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\nscan_interval = \"25h\"",
		"trivy timeout > interval": "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\nscan_interval = \"1h\"\ntimeout = \"2h\"",
		"llm unknown key":          "kill_switch_path = \"/k\"\n[llm]\nenable = true",
		"llm no model":             "kill_switch_path = \"/k\"\n[llm]\nenabled = true",
		"llm bad url":              "kill_switch_path = \"/k\"\n[llm]\nenabled = true\nmodel = \"m\"\nurl = \"file:///x\"",
		"llm url credentials":      "kill_switch_path = \"/k\"\n[llm]\nenabled = true\nmodel = \"m\"\nurl = \"http://u:p@h\"",
		"llm bad timeout":          "kill_switch_path = \"/k\"\n[llm]\nenabled = true\nmodel = \"m\"\ntimeout = \"100ms\"",
		"notify unknown key":       "kill_switch_path = \"/k\"\n[notify]\nwebhook = \"x\"",
		"notify no public_url":     "kill_switch_path = \"/k\"\n[notify]\nenabled = true\n[notify.rocketchat]\nwebhook_file = \"/w\"",
		"notify http public_url":   "kill_switch_path = \"/k\"\npublic_url = \"http://pw\"\n[notify]\nenabled = true\n[notify.rocketchat]\nwebhook_file = \"/w\"",
		"notify no target set":     "kill_switch_path = \"/k\"\npublic_url = \"https://pw\"\n[notify]\nenabled = true",
		"notify matrix partial":    "kill_switch_path = \"/k\"\npublic_url = \"https://pw\"\n[notify]\nenabled = true\n[notify.matrix]\nhomeserver = \"https://m\"",
		"notify matrix http":       "kill_switch_path = \"/k\"\npublic_url = \"https://pw\"\n[notify]\nenabled = true\n[notify.matrix]\nhomeserver = \"http://m\"\nroom_id = \"!r:m\"\ntoken_file = \"/t\"",
		"notify matrix bad room":   "kill_switch_path = \"/k\"\npublic_url = \"https://pw\"\n[notify]\nenabled = true\n[notify.matrix]\nhomeserver = \"https://m\"\nroom_id = \"#a:m\"\ntoken_file = \"/t\"",
		"notify bad timeout":       "kill_switch_path = \"/k\"\npublic_url = \"https://pw\"\n[notify]\nenabled = true\ntimeout = \"1h\"\n[notify.rocketchat]\nwebhook_file = \"/w\"",
		"images without trivy":     "kill_switch_path = \"/k\"\n[images]\nregistries = [\"r.example\"]",
		"images bad registry":      "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"https://r.example\"]",
		"images uppercase":         "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"R.example\"]",
		"images user no password":  "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"r.example\"]\nusername = \"u\"",
		"images password no user":  "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"r.example\"]\npassword_file = \"/p\"",
		"images unknown key":       "kill_switch_path = \"/k\"\n[images]\nregistry = \"r.example\"",
		"no hmac file":             "kill_switch_path = \"/k\"\n[semaphore]\nenabled = true\nurl = \"https://s\"\nstatus_token_file = \"/t\"\nproject_id = 1\n[semaphore.templates.a]\nalias = \"abcdefgh\"",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadTemplates(t *testing.T) {
	sec := filepath.Join(t.TempDir(), "h")
	if err := os.WriteFile(sec, []byte("topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, "kill_switch_path = \"/k\"\n[semaphore]\nenabled = true\nurl = \"https://s\"\nstatus_token_file = \"/t\"\nproject_id = 1\n"+
		"[semaphore.templates.a]\nalias = \"abcdefgh\"\nhmac_secret_file = \""+sec+"\"\nallowed_vars = [\"target_host\"]"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.SemaphoreTemplates(true)
	if err != nil || m["a"].Alias != "abcdefgh" || m["a"].HMACSecret.Reveal() != "topsecret" {
		t.Fatalf("%+v %v", m, err)
	}
	m, err = c.SemaphoreTemplates(false)
	if err != nil || m["a"].HMACSecret.IsSet() {
		t.Fatalf("secrets must not load when disabled: %v", err)
	}
}

func TestLoadTrivy(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.Trivy.Enabled || c.Trivy.Binary != "trivy" || c.Trivy.ScanInterval.Hours() != 6 ||
		c.Trivy.Timeout.Minutes() != 2 || c.Trivy.CacheDir != DefaultTrivyCacheDir {
		t.Fatalf("defaults: %+v %v", c.Trivy, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\nbinary = \"/usr/bin/trivy\"\ncache_dir = \"/c\"\nscan_interval = \"1h\"\ntimeout = \"30s\""))
	if err != nil || !c.Trivy.Enabled || c.Trivy.Binary != "/usr/bin/trivy" || c.Trivy.CacheDir != "/c" ||
		c.Trivy.ScanInterval.Hours() != 1 || c.Trivy.Timeout.Seconds() != 30 {
		t.Fatalf("%+v %v", c.Trivy, err)
	}
}

func TestLoadDiagnostics(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	c, err := Load(write(t, base))
	if err != nil || c.Diagnostics.LogSnapshot || c.Diagnostics.Interval.Hours() != 6 || c.Diagnostics.MaxFindingsPerHost != 50 {
		t.Fatalf("defaults: %+v %v", c.Diagnostics, err)
	}
	c, err = Load(write(t, base+"[diagnostics]\nlog_snapshot = true\ninterval = \"10m\"\nmax_findings_per_host = 500"))
	if err != nil || !c.Diagnostics.LogSnapshot || c.Diagnostics.Interval.Minutes() != 10 || c.Diagnostics.MaxFindingsPerHost != 500 {
		t.Fatalf("%+v %v", c.Diagnostics, err)
	}
	for name, in := range map[string]string{
		"interval too short": "interval = \"9m59s\"",
		"interval negative":  "interval = \"-1h\"",
		"max too big":        "max_findings_per_host = 501",
		"max negative":       "max_findings_per_host = -1",
		"unknown key":        "snapshot = true",
	} {
		if _, err := Load(write(t, base+"[diagnostics]\n"+in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadAdvisories(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	c, err := Load(write(t, base))
	if err != nil || c.Advisories.Enabled || c.Advisories.Interval.Hours() != 6 {
		t.Fatalf("defaults: %+v %v", c.Advisories, err)
	}
	c, err = Load(write(t, base+"[advisories]\nenabled = true\ninterval = \"2h\"\ntoken_file = \"/t\"\n"+
		"[[advisories.app]]\nname = \"glpi/glpi\"\nrepo = \"glpi-project/glpi\"\n[[advisories.app]]\nname = \"a/b\"\nrepo = \"o/r.x_y-z\""))
	if err != nil || !c.Advisories.Enabled || len(c.Advisories.Apps) != 2 || c.Advisories.Interval.Hours() != 2 ||
		c.Advisories.Apps[0].Repo != "glpi-project/glpi" {
		t.Fatalf("%+v %v", c.Advisories, err)
	}
	app := func(n, r string) string { return "[[advisories.app]]\nname = \"" + n + "\"\nrepo = \"" + r + "\"\n" }
	on := base + "[advisories]\nenabled = true\n"
	for name, in := range map[string]string{
		"enabled, no apps":    on,
		"interval too short":  base + "[advisories]\nenabled = true\ninterval = \"10m\"\n" + app("a/b", "o/r"),
		"interval too long":   base + "[advisories]\nenabled = true\ninterval = \"9999h\"\n" + app("a/b", "o/r"),
		"unknown key":         on + "url = \"https://x\"\n" + app("a/b", "o/r"),
		"unknown app key":     on + "[[advisories.app]]\nname = \"a/b\"\nrepo = \"o/r\"\nurl = \"x\"\n",
		"duplicate name":      on + app("a/b", "o/r") + app("a/b", "o/s"),
		"name not composer":   on + app("GLPI", "o/r"),
		"name upper case":     on + app("Glpi/Glpi", "o/r"),
		"repo no owner":       on + app("a/b", "glpi"),
		"repo path traversal": on + app("a/b", "o/.."),
		"repo query":          on + app("a/b", "o/r?x=1"),
		"repo slash":          on + app("a/b", "o/r/s"),
		"repo url":            on + app("a/b", "https://github.com/o/r"),
		"repo .git":           on + app("a/b", "o/r.git"),
		"repo empty":          on + app("a/b", ""),
		"disabled bad app":    base + app("bad", "o/r"),
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadLLM(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.LLM.Enabled || c.LLM.URL != "http://127.0.0.1:8086" || c.LLM.Timeout.Seconds() != 60 {
		t.Fatalf("defaults: %+v %v", c.LLM, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[llm]\nenabled = true\nurl = \"https://ai.example.invalid:8443\"\nmodel = \"gemma\"\napi_key_file = \"/k/key\"\ntimeout = \"20s\""))
	if err != nil || !c.LLM.Enabled || c.LLM.Model != "gemma" || c.LLM.APIKeyFile != "/k/key" || c.LLM.Timeout.Seconds() != 20 {
		t.Fatalf("%+v %v", c.LLM, err)
	}
}

func TestNotifier(t *testing.T) {
	d := t.TempDir()
	hook, tok := filepath.Join(d, "hook"), filepath.Join(d, "tok")
	if err := os.WriteFile(hook, []byte("https://chat.example/hooks/A/B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tok, []byte("syt_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, "kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n[notify]\nenabled = true\n"+
		"[notify.rocketchat]\nwebhook_file = \""+hook+"\"\n"+
		"[notify.matrix]\nhomeserver = \"https://m.example\"\nroom_id = \"!r:m.example\"\ntoken_file = \""+tok+"\""))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notify.Timeout.Seconds() != 10 {
		t.Errorf("default timeout %v", c.Notify.Timeout)
	}
	f, err := c.Notifier()
	if err != nil || len(f.Targets) != 2 || f.Targets[0].Name() != "rocketchat" || f.Targets[1].Name() != "matrix" {
		t.Fatalf("%+v %v", f, err)
	}
	// missing secret file: error must name the problem, not contain secret content
	c.Notify.Matrix.TokenFile = filepath.Join(d, "missing")
	if _, err := c.Notifier(); err == nil {
		t.Error("missing token file accepted")
	}
	c.Notify.Enabled = false
	if f, err := c.Notifier(); err != nil || len(f.Targets) != 0 {
		t.Errorf("disabled: %+v %v", f, err)
	}
}

func TestLoadImages(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.ImagePolicy(); err != nil || p.Enabled() {
		t.Fatalf("container scanning must be off by default: %v", err)
	}
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"harbor.example:443\", \"registry:5000\"]\nusername = \"robot$pw\"\npassword_file = \""+pw+"\"\nallow_http = true"))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.ImagePolicy()
	if !p.Enabled() {
		t.Error("policy off")
	}
	a, err := c.ImageAuth()
	if err != nil || len(a.Credentials) != 1 || a.Credentials[0].Username != "robot$pw" || a.Credentials[0].Password.Reveal() != "s3cret" || !a.AllowHTTP {
		t.Errorf("%+v %v", a, err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", a, a), "s3cret") {
		t.Error("password leaks through formatting")
	}
	c.Images.PasswordFile = "/nonexistent"
	if _, err := c.ImageAuth(); err == nil {
		t.Error("missing password file accepted")
	}
}

// V1 default: semaphore.url alone (for the UI link) is valid; nothing else is needed.
func TestSemaphoreURLAlone(t *testing.T) {
	c, err := Load(write(t, "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"https://sem.example/project/1\""))
	if err != nil {
		t.Fatal(err)
	}
	if c.Semaphore.Enabled || c.Semaphore.URL == "" {
		t.Errorf("%+v", c.Semaphore)
	}
}

func TestLoadURLScheme(t *testing.T) {
	for name, tc := range map[string]struct {
		in string
		ok bool
	}{
		"zabbix https":               {"[zabbix]\nurl = \"https://z\"\ntoken_file = \"/t\"", true},
		"zabbix http no override":    {"[zabbix]\nurl = \"http://z\"\ntoken_file = \"/t\"", false},
		"zabbix http override":       {"[zabbix]\nurl = \"http://z\"\ntoken_file = \"/t\"\nallow_http = true", true},
		"semaphore https":            {"[semaphore]\nurl = \"https://s\"", true},
		"semaphore http no override": {"[semaphore]\nurl = \"http://s\"", false},
		"semaphore http override":    {"[semaphore]\nurl = \"http://s\"\nallow_http = true", true},
	} {
		_, err := Load(write(t, "kill_switch_path = \"/k\"\n"+tc.in))
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func notifyTargetConfig(t *testing.T, tenantBlocks, targetBlocks string) (*Config, error) {
	d := t.TempDir()
	hook, tok := filepath.Join(d, "hook"), filepath.Join(d, "tok")
	if err := os.WriteFile(hook, []byte("https://chat.example/hooks/A/B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tok, []byte("syt_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// THOOK and THOOK2: webhook files of tenant targets, each with its own URL; SAMEHOOK: another
	// file with the global URL in it
	// COPYHOOK: another file with the URL of THOOK
	thook, thook2, same, cp := filepath.Join(d, "thook"), filepath.Join(d, "thook2"), filepath.Join(d, "samehook"), filepath.Join(d, "copyhook")
	for f, u := range map[string]string{thook: "https://chat.example/hooks/T/1\n", thook2: "https://chat.example/hooks/T/2\n",
		same: "https://chat.example/hooks/A/B\n", cp: "https://chat.example/hooks/T/1\n"} {
		if err := os.WriteFile(f, []byte(u), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := strings.NewReplacer("THOOK2", thook2, "THOOK", thook, "SAMEHOOK", same, "COPYHOOK", cp, "HOOK", hook, "TOK", tok)
	return Load(write(t, r.Replace("kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n"+tenantBlocks+
		"[notify]\nenabled = true\n"+
		"[notify.rocketchat]\nwebhook_file = \"HOOK\"\n"+targetBlocks)))
}

const (
	twoTenants = "[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\nnotify = [\"rocketchat:acme\", \"matrix:acme\"]\n" +
		"[[tenant]]\nid = \"beta\"\nhost_groups = [\"B\"]\n"
	twoTargets = "[[notify.target]]\nname = \"rocketchat:acme\"\nkind = \"rocketchat\"\nwebhook_file = \"THOOK\"\n" +
		"[[notify.target]]\nname = \"matrix:acme\"\nkind = \"matrix\"\nhomeserver = \"https://m.example\"\nroom_id = \"!r:m.example\"\ntoken_file = \"TOK\"\n"
)

func TestNotifyTargets(t *testing.T) {
	c, err := notifyTargetConfig(t, twoTenants, twoTargets)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.Notifier()
	if err != nil || len(g.Targets) != 1 || g.Targets[0].Name() != "rocketchat" {
		t.Fatalf("global targets changed: %+v %v", g, err)
	}
	tns, err := c.TenantNotifiers()
	if err != nil || len(tns) != 2 || tns[0].Tenant != "acme" || tns[0].Notifier.Name() != "rocketchat:acme" ||
		tns[1].Tenant != "acme" || tns[1].Notifier.Name() != "matrix:acme" {
		t.Fatalf("%+v %v", tns, err)
	}
	r, err := c.TenantRouter()
	if err != nil || len(r.Tenant["acme"].Targets) != 2 || len(r.Tenant["beta"].Targets) != 0 || len(r.Global.Targets) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestNotifyTargetsOnlyTenant(t *testing.T) {
	// no global target at all: only tenant targets
	d := t.TempDir()
	hook := filepath.Join(d, "hook")
	if err := os.WriteFile(hook, []byte("https://chat.example/hooks/A/B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, "kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n"+
		"[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\nnotify = [\"rc\"]\n[notify]\nenabled = true\n"+
		"[[notify.target]]\nname = \"rc\"\nkind = \"rocketchat\"\nwebhook_file = \""+hook+"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := c.Notifier(); len(g.Targets) != 0 {
		t.Errorf("global targets: %+v", g)
	}
	if tns, err := c.TenantNotifiers(); err != nil || len(tns) != 1 {
		t.Errorf("%+v %v", tns, err)
	}
}

func TestNotifyTargetsRejects(t *testing.T) {
	rc := func(name string) string {
		return "[[notify.target]]\nname = \"" + name + "\"\nkind = \"rocketchat\"\nwebhook_file = \"THOOK\"\n"
	}
	rc2 := func(name string) string {
		return "[[notify.target]]\nname = \"" + name + "\"\nkind = \"rocketchat\"\nwebhook_file = \"THOOK2\"\n"
	}
	tenant := func(names string) string {
		return "[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\nnotify = [" + names + "]\n"
	}
	for name, in := range map[string][2]string{
		"unknown target name":        {tenant(`"nope"`), rc("x")},
		"duplicate target name":      {tenant(`"x"`), rc("x") + rc("x")},
		"unused target":              {tenant(`"x"`), rc("x") + rc2("y")},
		"target without any tenant":  {"", rc("x")},
		"bad name":                   {tenant(`"X"`), rc("X")},
		"reserved name":              {tenant(`"matrix"`), rc("matrix")},
		"target shared by 2 tenants": {tenant(`"x"`) + "[[tenant]]\nid = \"beta\"\nhost_groups = [\"B\"]\nnotify = [\"x\"]\n", rc("x")},
		"bad kind":                   {tenant(`"x"`), "[[notify.target]]\nname = \"x\"\nkind = \"mail\"\n"},
		"matrix missing room":        {tenant(`"x"`), "[[notify.target]]\nname = \"x\"\nkind = \"matrix\"\nhomeserver = \"https://m.example\"\ntoken_file = \"TOK\"\n"},
		"rocketchat plain http":      {tenant(`"x"`), "[[notify.target]]\nname = \"x\"\nkind = \"rocketchat\"\nwebhook_file = \"THOOK\"\nhomeserver = \"https://m\"\n"},
	} {
		if _, err := notifyTargetConfig(t, in[0], in[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A tenant target must not send to the global room or webhook, or to the one of
// another tenant: the findings of one tenant would reach other tenants.
func TestNotifyTargetsMustBeDistinct(t *testing.T) {
	tenant := func(names string) string {
		return "[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\nnotify = [" + names + "]\n"
	}
	two := func(a, b string) string {
		return tenant(`"`+a+`"`) + "[[tenant]]\nid = \"beta\"\nhost_groups = [\"B\"]\nnotify = [\"" + b + "\"]\n"
	}
	rcFile := func(name, file string) string {
		return "[[notify.target]]\nname = \"" + name + "\"\nkind = \"rocketchat\"\nwebhook_file = \"" + file + "\"\n"
	}
	mx := func(name, room string) string {
		return "[[notify.target]]\nname = \"" + name + "\"\nkind = \"matrix\"\nhomeserver = \"https://m.example\"\nroom_id = \"" + room + "\"\ntoken_file = \"TOK\"\n"
	}
	const globalMx = "[notify.matrix]\nhomeserver = \"https://m.example\"\nroom_id = \"!g:m.example\"\ntoken_file = \"TOK\"\n"
	for name, in := range map[string]struct{ tenants, targets, want string }{
		"room of the global matrix":  {tenant(`"x"`), globalMx + mx("x", "!g:m.example"), "global [notify.matrix]"},
		"room of another tenant":     {two("x", "y"), mx("x", "!r:m.example") + mx("y", "!r:m.example"), `notify.target "x"`},
		"webhook file of the global": {tenant(`"x"`), rcFile("x", "HOOK"), "global [notify.rocketchat]"},
		"webhook file of a tenant":   {two("x", "y"), rcFile("x", "THOOK") + rcFile("y", "THOOK"), `notify.target "x"`},
	} {
		_, err := notifyTargetConfig(t, in.tenants, in.targets)
		if err == nil || !strings.Contains(err.Error(), in.want) {
			t.Errorf("%s: err = %v, want it to name %s", name, err, in.want)
		}
	}
	// the same URL in two different files: refused when the files are read
	for name, in := range map[string]struct{ tenants, targets, want string }{
		"webhook URL of the global": {tenant(`"x"`), rcFile("x", "SAMEHOOK"), "global [notify.rocketchat]"},
		"webhook URL of a tenant":   {two("x", "y"), rcFile("x", "THOOK") + rcFile("y", "COPYHOOK"), `notify.target "x"`},
		"distinct webhook URLs":     {two("x", "y"), rcFile("x", "THOOK") + rcFile("y", "THOOK2"), ""},
	} {
		c, err := notifyTargetConfig(t, in.tenants, in.targets)
		if err != nil {
			t.Fatalf("%s: load: %v", name, err)
		}
		_, err = c.TenantNotifiers()
		if in.want == "" {
			if err != nil {
				t.Errorf("%s: distinct URLs refused: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), in.want) {
			t.Errorf("%s: err = %v, want it to name %s", name, err, in.want)
		}
		if _, err := c.TenantRouter(); err == nil {
			t.Errorf("%s: TenantRouter accepted the shared webhook", name)
		}
	}
}

func TestNoTenantNoTargetsUnchanged(t *testing.T) {
	c, err := notifyTargetConfig(t, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if tns, err := c.TenantNotifiers(); err != nil || len(tns) != 0 {
		t.Errorf("%+v %v", tns, err)
	}
	if g, err := c.Notifier(); err != nil || len(g.Targets) != 1 {
		t.Errorf("%+v %v", g, err)
	}
}

func TestLoadAdvisoryRepoDetection(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	c, err := Load(write(t, base))
	a := c.Advisories
	if err != nil || a.DetectRepos || a.Packagist || a.UpdateCheck || a.RepoInterval.Hours() != 24 || a.DetectBatch != 3 {
		t.Fatalf("defaults must be off: %+v %v", a, err)
	}
	// detection alone (no [[advisories.app]]) is valid: mappings come from the UI
	c, err = Load(write(t, base+"[advisories]\nenabled = true\ndetect_repos = true\npackagist = true\nupdate_check = true\nrepo_interval = \"12h\"\ndetect_batch = 5\n"))
	if err != nil || !c.Advisories.DetectRepos || !c.Advisories.Packagist || !c.Advisories.UpdateCheck ||
		c.Advisories.RepoInterval.Hours() != 12 || c.Advisories.DetectBatch != 5 {
		t.Fatalf("%+v %v", c.Advisories, err)
	}
	app := "[[advisories.app]]\nname = \"a/b\"\nrepo = \"o/r\"\n"
	on := base + "[advisories]\nenabled = true\n"
	for name, in := range map[string]string{
		"no apps, no detection":        on,
		"update_check without apps":    on + "update_check = true\n",
		"detect while disabled":        base + "[advisories]\ndetect_repos = true\n",
		"update_check while disabled":  base + "[advisories]\nupdate_check = true\n",
		"packagist without detection":  on + "packagist = true\n" + app,
		"repo_interval too short":      on + "detect_repos = true\nrepo_interval = \"10m\"\n",
		"repo_interval too long":       on + "detect_repos = true\nrepo_interval = \"9999h\"\n",
		"detect_batch too big":         on + "detect_repos = true\ndetect_batch = 21\n",
		"detect_batch negative":        on + "detect_repos = true\ndetect_batch = -1\n",
		"detection with a bad mapping": on + "detect_repos = true\n[[advisories.app]]\nname = \"bad\"\nrepo = \"o/r\"\n",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// update_check with a config mapping, no detection
	if _, err := Load(write(t, on+"update_check = true\n"+app)); err != nil {
		t.Errorf("update_check with a mapping: %v", err)
	}
}

func TestLoadLLMBudget(t *testing.T) {
	base := "kill_switch_path = \"/k\"\n[llm]\nenabled = true\nmodel = \"m\"\n"
	c, err := Load(write(t, base))
	if err != nil || c.LLM.MaxRequestsPerHour != 30 || c.LLM.QuietHours != "" || c.LLM.TimeZone != "UTC" {
		t.Fatalf("defaults: %+v %v", c.LLM, err)
	}
	c, err = Load(write(t, base+"max_requests_per_hour = 3600\nquiet_hours = \"22:00-07:30\"\ntime_zone = \"Europe/Berlin\""))
	if err != nil || c.LLM.MaxRequestsPerHour != 3600 || c.LLM.QuietHours != "22:00-07:30" || c.LLM.TimeZone != "Europe/Berlin" {
		t.Fatalf("%+v %v", c.LLM, err)
	}
	for name, extra := range map[string]string{
		"negative":      "max_requests_per_hour = -1",
		"too high":      "max_requests_per_hour = 3601",
		"quiet garbage": "quiet_hours = \"night\"",
		"quiet range":   "quiet_hours = \"25:00-07:00\"",
		"quiet empty":   "quiet_hours = \"07:00-07:00\"",
		"quiet seconds": "quiet_hours = \"22:00:00-07:00\"",
		"bad zone":      "quiet_hours = \"22:00-07:00\"\ntime_zone = \"Mars/Base\"",
	} {
		if _, err := Load(write(t, base+extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadRejectsLogSnapshotWithTenants(t *testing.T) {
	in := "kill_switch_path = \"/k\"\n[diagnostics]\nlog_snapshot = true\n[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\n"
	if _, err := Load(write(t, in)); err == nil || !strings.Contains(err.Error(), "log_snapshot") {
		t.Fatalf("want log_snapshot error, got %v", err)
	}
}

func TestImagesProxies(t *testing.T) {
	base := "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"harbor.example\"]\n"
	if _, err := Load(write(t, base+"[images.proxies]\n\"ghcr.io\" = \"harbor.example/ghcr-proxy\"\n\"docker.io\" = \"harbor.example/dh\"")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(write(t, base+"[images.proxies]\n\"ghcr.io\" = \"other.example/ghcr-proxy\"")); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Errorf("proxy host not allowlisted: %v", err)
	}
}

func TestImagesCredentialRegistry(t *testing.T) {
	im := Images{Registries: []string{"a.example:443", "b.example"}}
	if got := im.credentialRegistry(); got != "a.example:443" {
		t.Errorf("default = %q", got)
	}
	im.CredentialRegistry = "b.example"
	if got := im.credentialRegistry(); got != "b.example" {
		t.Errorf("explicit = %q", got)
	}
	c := &Config{Images: im}
	c.Trivy.Enabled = true
	if err := c.validateImages(); err != nil {
		t.Errorf("valid: %v", err)
	}
	c.Images.CredentialRegistry = "evil.example"
	if err := c.validateImages(); err == nil {
		t.Error("credential_registry outside registries accepted")
	}
}

func TestListenTCPNeedsOptIn(t *testing.T) {
	// TCP without the opt-in is refused, loopback included.
	for name, in := range map[string]string{
		"loopback tcp":           "kill_switch_path = \"/k\"\nlisten = \"127.0.0.1:8080\"",
		"wildcard tcp":           "kill_switch_path = \"/k\"\nlisten = \"0.0.0.0:8080\"\nallow_nonloopback = true",
		"mcp loopback tcp":       "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"127.0.0.1:8082\"",
		"opt-in is per listener": "kill_switch_path = \"/k\"\nallow_tcp_listen = true\n[mcp]\nenabled = true\nlisten = \"127.0.0.1:8082\"",
	} {
		_, err := Load(write(t, in))
		if err == nil || !strings.Contains(err.Error(), "allow_tcp_listen") {
			t.Errorf("%s: want allow_tcp_listen error, got %v", name, err)
		}
	}
	// Unix sockets and an explicit opt-in are accepted.
	for name, in := range map[string]string{
		"default unix":   "kill_switch_path = \"/k\"",
		"unix":           "kill_switch_path = \"/k\"\nlisten = \"unix:/run/pw/web.sock\"",
		"tcp opt-in":     "kill_switch_path = \"/k\"\nlisten = \"127.0.0.1:8080\"\nallow_tcp_listen = true",
		"mcp unix":       "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/run/pw/mcp.sock\"",
		"mcp tcp opt-in": "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"127.0.0.1:8082\"\nallow_tcp_listen = true",
	} {
		if _, err := Load(write(t, in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoadTrivyScanStartDelay(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.Trivy.StartDelay() != 3*time.Minute {
		t.Fatalf("default: %v %v", c.Trivy.StartDelay(), err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[trivy]\nscan_start_delay = \"0s\""))
	if err != nil || c.Trivy.StartDelay() != 0 {
		t.Fatalf("zero: %v %v", c.Trivy.StartDelay(), err)
	}
	if _, err = Load(write(t, "kill_switch_path = \"/k\"\n[trivy]\nscan_start_delay = \"2h\"")); err == nil {
		t.Fatal("2h accepted")
	}
}
