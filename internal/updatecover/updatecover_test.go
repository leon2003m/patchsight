package updatecover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
)

const iniText = `
standalone.example.org ansible_host=10.0.0.9
[pve]
pve0 ansible_host=10.0.0.10
pve1
pve2 # comment

[web]
web[01:03].example.org
[a:b]x
db-1:2222

[all_app:children]
web
pve

[web:vars]
foo=bar
`

func names(m map[string]bool) string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return strings.Join(l, ",")
}

func TestParseINI(t *testing.T) {
	inv, err := ParseINI(strings.Replace(iniText, "[a:b]x\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inv.Hosts(), ","); got != "db-1,pve0,pve1,pve2,standalone.example.org,web01.example.org,web02.example.org,web03.example.org" {
		t.Fatalf("hosts: %s", got)
	}
	g, ok := inv.groupHosts("all_app")
	if !ok || names(g) != "db-1,pve0,pve1,pve2,web01.example.org,web02.example.org,web03.example.org" {
		t.Fatalf("children: %v %s", ok, names(g))
	}
	if g, _ := inv.groupHosts("ungrouped"); names(g) != "standalone.example.org" {
		t.Fatalf("ungrouped: %s", names(g))
	}
	if _, ok := inv.groupHosts("nosuch"); ok {
		t.Fatal("unknown group reported as known")
	}
}

func TestParseINIAlphaRangeAndErrors(t *testing.T) {
	inv, err := ParseINI("[g]\nn[a:c]\nm[1:5:2]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inv.Hosts(), ","); got != "m1,m3,m5,na,nb,nc" {
		t.Fatal(got)
	}
	if _, err := ParseINI("[g]\nx[1:\n"); err == nil {
		t.Fatal("unbalanced range accepted")
	}
	if _, err := ParseINI("[g]\nx[1:99999999]\n"); err == nil {
		t.Fatal("huge range accepted")
	}
}

const yamlText = `
all:
  hosts:
    lone.example.org:
  children:
    pve:
      hosts:
        pve0:
          ansible_host: 10.0.0.10
        pve1:
    web:
      hosts:
        web[1:2]:
      children:
        edge:
          hosts:
            edge1:
      vars:
        x: 1
`

func TestParseYAML(t *testing.T) {
	inv, err := ParseYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inv.Hosts(), ","); got != "edge1,lone.example.org,pve0,pve1,web1,web2" {
		t.Fatal(got)
	}
	if g, _ := inv.groupHosts("web"); names(g) != "edge1,web1,web2" {
		t.Fatalf("web: %s", names(g))
	}
	if inv.hosts["pve0"].addrs[0] != "10.0.0.10" {
		t.Fatal("ansible_host lost")
	}
	if _, err := ParseYAML("all: [1, 2"); err == nil {
		t.Fatal("bad yaml accepted")
	}
}

func TestLimit(t *testing.T) {
	inv, _ := ParseINI("[pve]\npve0\npve1\n[web]\nweb1\nweb2\n[prod]\npve1\nweb1\n[prod2:children]\nprod\n")
	ok := map[string]string{
		"":                 "pve0,pve1,web1,web2",
		"all":              "pve0,pve1,web1,web2",
		"all:!pve0":        "pve1,web1,web2",
		"all,!pve":         "web1,web2",
		"pve:web":          "pve0,pve1,web1,web2",
		"web,pve1":         "pve1,web1,web2",
		"all:&prod":        "pve1,web1",
		"all:&prod:!web1":  "pve1",
		"prod2":            "pve1,web1",
		"nosuchgroup":      "",
		"PVE0":             "pve0",
		"all:!nosuchgroup": "pve0,pve1,web1,web2",
	}
	for lim, want := range ok {
		got, err := ApplyLimit(inv, lim)
		if err != nil || names(got) != want {
			t.Errorf("%q: got %q err %v, want %q", lim, names(got), err, want)
		}
	}
	for _, lim := range []string{"web*", "~web.*", "@hosts.txt", "pve[0:1]", "all:!web*", "!pve0", "web[0]", "2001:db8::1"} {
		if _, err := ApplyLimit(inv, lim); !errors.Is(err, ErrLimitNotUnderstood) {
			t.Errorf("%q: want not understood, got %v", lim, err)
		}
	}
}

func TestLimitFromArgs(t *testing.T) {
	cases := []struct {
		args  []string
		limit string
		found bool
		bad   bool
	}{
		{nil, "", false, false},
		{[]string{"--limit", "a,b"}, "a,b", true, false},
		{[]string{"--limit=a"}, "a", true, false},
		{[]string{"-l", "a"}, "a", true, false},
		{[]string{"-la"}, "a", true, false},
		{[]string{"--check", "-e", "x=1"}, "", false, false},
		{[]string{"-l", "a", "--limit", "b"}, "", false, true},
		{[]string{"-i", "other"}, "", false, true},
		{[]string{"--inventory=other"}, "", false, true},
		{[]string{"--limit"}, "", false, true},
	}
	for _, c := range cases {
		l, f, err := LimitFromArgs(c.args)
		if (err != nil) != c.bad || l != c.limit || f != c.found {
			t.Errorf("%v: got %q %v %v", c.args, l, f, err)
		}
	}
}

// fakeSource serves a fixed template and inventory.
type fakeSource struct {
	tpl    semaphore.TemplateDef
	tplErr error
	inv    semaphore.InventoryDef
	invErr error
}

func (f fakeSource) GetTemplate(context.Context, int) (semaphore.TemplateDef, error) {
	return f.tpl, f.tplErr
}
func (f fakeSource) GetInventory(context.Context, int) (semaphore.InventoryDef, error) {
	return f.inv, f.invErr
}

func newChecker(src Source, mod func(*Options)) *Checker {
	o := Options{Source: src, TemplateID: 7, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mod != nil {
		mod(&o)
	}
	c := New(o)
	c.Refresh(context.Background())
	return c
}

func staticSource(inv string, args ...string) fakeSource {
	return fakeSource{tpl: semaphore.TemplateDef{InventoryID: 3, Arguments: args}, inv: semaphore.InventoryDef{Type: "static", Inventory: inv}}
}

func TestVerdictMatching(t *testing.T) {
	c := newChecker(staticSource("[g]\npve0\nweb1.example.org\nshort2\n10.0.0.50\nvia-addr ansible_host=10.0.0.60\nleft\n", "--limit", "all:!left"), nil)
	cases := []struct {
		h    HostID
		want State
	}{
		{HostID{Name: "pve0"}, Covered},
		{HostID{Name: "PVE0"}, Covered},
		{HostID{Name: "web1"}, Covered},                                  // short vs FQDN
		{HostID{Name: "short2.example.org"}, Covered},                    // FQDN vs short
		{HostID{Name: "web1.other.net"}, NotCovered},                     // other FQDN, same first label
		{HostID{Name: "odd", ZabbixName: "pve0"}, Covered},               // Zabbix name
		{HostID{Name: "ipnamed", IPs: []string{"10.0.0.50"}}, Covered},   // by IP
		{HostID{Name: "other", IPs: []string{"10.0.0.60"}}, Covered},     // ansible_host
		{HostID{Name: "v6", IPs: []string{"::ffff:10.0.0.50"}}, Covered}, // mapped IPv4
		{HostID{Name: "left"}, NotCovered},                               // excluded by the limit
		{HostID{Name: "never-patched", IPs: []string{"10.9.9.9"}}, NotCovered},
		// both sides have a domain: the short-name rule needs the same domain
		{HostID{Name: "web1", ZabbixName: "web1.other.net"}, NotCovered},
		{HostID{Name: "web1", ZabbixName: "web1.EXAMPLE.org"}, Covered},
		{HostID{Name: "short2.other.net"}, Covered}, // the inventory side has no domain
		{HostID{Name: "web1", ZabbixName: "Web 1"}, Covered},
	}
	for _, tc := range cases {
		if got := c.Verdict(tc.h).State; got != tc.want {
			t.Errorf("%+v: %s, want %s (%s)", tc.h, got, tc.want, c.Verdict(tc.h).Reason)
		}
	}
	if r := c.Verdict(HostID{Name: "left"}).Reason; !strings.Contains(r, "limit") {
		t.Errorf("reason: %s", r)
	}
}

func TestIgnoreList(t *testing.T) {
	c := newChecker(staticSource("[g]\na\n"), func(o *Options) { o.Ignore = []string{"Special"} })
	if v := c.Verdict(HostID{Name: "special"}); v.State != Ignored {
		t.Fatal(v)
	}
	if v := c.Verdict(HostID{Name: "other"}); v.State != NotCovered {
		t.Fatal(v)
	}
}

func TestUnknownBeforeFirstRefreshAndOnErrors(t *testing.T) {
	c := New(Options{Source: staticSource("")})
	if c.Verdict(HostID{Name: "a"}).State != Unknown {
		t.Fatal("not checked yet must be unknown")
	}
	bad := []struct {
		name string
		src  fakeSource
		sub  string
	}{
		{"unsupported limit", staticSource("[g]\na\n", "--limit", "web*"), "limit not understood"},
		{"template fetch", fakeSource{tplErr: errors.New("boom")}, "boom"},
		{"inventory fetch", fakeSource{tpl: semaphore.TemplateDef{InventoryID: 1}, invErr: errors.New("nope")}, "nope"},
		{"unparsable", fakeSource{tpl: semaphore.TemplateDef{InventoryID: 1}, inv: semaphore.InventoryDef{Type: "static-yaml", Inventory: "a: [1"}}, "not understood"},
		{"unknown type", fakeSource{tpl: semaphore.TemplateDef{InventoryID: 1}, inv: semaphore.InventoryDef{Type: "terraform-workspace"}}, "not supported"},
		{"file without url", fakeSource{tpl: semaphore.TemplateDef{InventoryID: 1}, inv: semaphore.InventoryDef{Type: "file", Inventory: "inv/hosts.ini"}}, "file_url"},
	}
	for _, b := range bad {
		c := newChecker(b.src, nil)
		v := c.Verdict(HostID{Name: "a"})
		if v.State != Unknown || !strings.Contains(v.Reason, b.sub) {
			t.Errorf("%s: %+v", b.name, v)
		}
	}
}

func TestFileInventoryFetch(t *testing.T) {
	var gotAuth, gotPath string
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		if fail {
			http.Error(w, "x", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "[g]\nfilehost\n")
	}))
	defer srv.Close()
	src := fakeSource{tpl: semaphore.TemplateDef{InventoryID: 1}, inv: semaphore.InventoryDef{Type: "file", Inventory: "inv/hosts.ini"}}
	mod := func(o *Options) { o.FileURL = srv.URL + "/raw/{path}"; o.FileToken = secret.New("s3cr3t-token") }
	c := newChecker(src, mod)
	if v := c.Verdict(HostID{Name: "filehost"}); v.State != Covered {
		t.Fatalf("%+v", v)
	}
	if gotAuth != "token s3cr3t-token" || gotPath != "/raw/inv/hosts.ini" {
		t.Fatalf("request: %q %q", gotAuth, gotPath)
	}
	fail = true
	c = newChecker(src, mod)
	v := c.Verdict(HostID{Name: "filehost"})
	if v.State != Unknown || !strings.Contains(v.Reason, "HTTP status 500") || strings.Contains(v.Reason, "s3cr3t") || strings.Contains(v.Reason, srv.URL) {
		t.Fatalf("%+v", v)
	}
	// a path that escapes the repository is refused before any request
	src.inv.Inventory = "../etc/passwd"
	if v := newChecker(src, mod).Verdict(HostID{Name: "x"}); v.State != Unknown {
		t.Fatal(v)
	}
}

// A 403 from Semaphore (guest token cannot read templates) is unknown with a clear reason.
func TestSemaphore403IsUnknown(t *testing.T) {
	sem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer sem.Close()
	cl, err := semaphore.New(semaphore.Config{BaseURL: sem.URL, ProjectID: 1, StatusToken: secret.New("t"),
		HostExists: func(context.Context, string) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	c := newChecker(cl, nil)
	v := c.Verdict(HostID{Name: "a"})
	if v.State != Unknown || !strings.Contains(v.Reason, "denied the status token") {
		t.Fatalf("%+v", v)
	}
}

// End to end against a fake Semaphore API: template arguments are a JSON string array in a string.
func TestSemaphoreClientEndToEnd(t *testing.T) {
	sem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/project/1/templates/7":
			_, _ = io.WriteString(w, `{"id":7,"inventory_id":3,"arguments":"[\"--limit\",\"all:!pve0\"]"}`)
		case "/api/project/1/inventory/3":
			_, _ = io.WriteString(w, `{"id":3,"type":"static","inventory":"[pve]\npve0\npve1\n"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sem.Close()
	cl, err := semaphore.New(semaphore.Config{BaseURL: sem.URL, ProjectID: 1, StatusToken: secret.New("t"),
		HostExists: func(context.Context, string) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	c := newChecker(cl, nil)
	_ = logged
	if v := c.Verdict(HostID{Name: "pve0"}); v.State != NotCovered {
		t.Fatalf("pve0: %+v", v)
	}
	if v := c.Verdict(HostID{Name: "pve1"}); v.State != Covered {
		t.Fatalf("pve1: %+v", v)
	}
	// null / empty arguments
	for _, a := range []string{`null`, `""`, `"[]"`} {
		def := fmt.Sprintf(`{"inventory_id":3,"arguments":%s}`, a)
		s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, def) }))
		cl2, _ := semaphore.New(semaphore.Config{BaseURL: s2.URL, ProjectID: 1, StatusToken: secret.New("t"),
			HostExists: func(context.Context, string) (bool, error) { return true, nil }})
		d, err := cl2.GetTemplate(context.Background(), 7)
		s2.Close()
		if err != nil || len(d.Arguments) != 0 || d.InventoryID != 3 {
			t.Errorf("%s: %+v %v", a, d, err)
		}
	}
}

func TestRefreshLogsCountsWithoutSecrets(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))
	c := New(Options{Source: staticSource("[g]\na\n"), TemplateID: 1, Log: log, Now: time.Now,
		Hosts: func(context.Context) ([]HostID, error) {
			return []HostID{{Name: "a"}, {Name: "b"}}, nil
		}})
	c.Refresh(context.Background())
	if !strings.Contains(buf.String(), "covered=1") || !strings.Contains(buf.String(), "not_covered=1") ||
		!strings.Contains(buf.String(), "not_covered_hosts=b") {
		t.Fatal(buf.String())
	}
}

func TestParseINIHostileLine(t *testing.T) {
	line := "h" + strings.Repeat("[1:1]", 200000) + "\n"
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	_, err := ParseINI("[web]\n" + line)
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("too slow: %v", d)
	}
	runtime.ReadMemStats(&m1)
	if grew := m1.TotalAlloc - m0.TotalAlloc; grew > 64<<20 {
		t.Fatalf("allocated %d bytes", grew)
	}
	if !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "[1:1]") {
		t.Fatalf("error should carry the line number but no input: %v", err)
	}
	if _, err := ParseINI("[web]\n" + strings.Repeat("a", 300) + "\n"); err == nil {
		t.Fatal("overlong pattern must be rejected")
	}
}
