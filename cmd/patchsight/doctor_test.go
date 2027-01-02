package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
	"patchsight/internal/zabbix"
)

type fakeDocStore struct {
	f   store.DoctorFacts
	err error
}

func (s fakeDocStore) DoctorFacts(context.Context) (store.DoctorFacts, error) { return s.f, s.err }
func (fakeDocStore) Close() error                                             { return nil }

type fakeDocZabbix struct {
	hosts []zabbix.Host
	err   error
	hang  bool
}

func (z fakeDocZabbix) Hosts(ctx context.Context) ([]zabbix.Host, error) {
	if z.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return z.hosts, z.err
}

var docNow = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

// docCase builds an env. Zero values give an all-OK install.
type docCase struct {
	name       string
	cfgErr     error
	mutate     func(*config.Config)
	openErr    error
	facts      *store.DoctorFacts
	factsErr   error
	zabbixErr  error
	zabbixTok  error
	zabbixHang bool
	zHosts     int
	trivy      *vuln.DBStatus
	want       map[string]string // check name -> status
	wantExit   int
}

func (c docCase) env() doctorEnv {
	facts := store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, MigrationLast: "0005_x.sql", Hosts: 2, HostsWithInventory: 2,
		NewestInventory: docNow.Add(-2 * time.Minute), Findings: 10, LastScan: docNow.Add(-time.Hour)}
	if c.facts != nil {
		facts = *c.facts
	}
	z := 2
	if c.zHosts != 0 {
		z = c.zHosts
	}
	if c.zHosts < 0 {
		z = 0
	}
	hosts := make([]zabbix.Host, z)
	for i := range hosts {
		hosts[i] = zabbix.Host{ID: string(rune('1' + i)), Name: []string{"host-a", "host-b"}[i%2]}
	}
	tr := vuln.DBStatus{Present: true, UpdatedAt: docNow.Add(-3 * time.Hour)}
	if c.trivy != nil {
		tr = *c.trivy
	}
	return doctorEnv{
		load: func(string) (*config.Config, error) {
			if c.cfgErr != nil {
				return nil, c.cfgErr
			}
			cfg := &config.Config{DBPath: "/x/db", StatusListen: "unix:/run/s.sock"}
			cfg.Zabbix.URL = "https://zbx.example/api_jsonrpc.php"
			cfg.Trivy.Enabled = true
			cfg.Trivy.CacheDir = "/x/trivy"
			if c.mutate != nil {
				c.mutate(cfg)
			}
			return cfg, nil
		},
		openStore: func(string) (doctorStore, error) {
			if c.openErr != nil {
				return nil, c.openErr
			}
			return fakeDocStore{f: facts, err: c.factsErr}, nil
		},
		newZabbix: func(*config.Config) (doctorZabbix, error) {
			if c.zabbixTok != nil {
				return nil, c.zabbixTok
			}
			return fakeDocZabbix{hosts: hosts, err: c.zabbixErr, hang: c.zabbixHang}, nil
		},
		trivyStatus: func(string) vuln.DBStatus { return tr },
		now:         func() time.Time { return docNow },
		timeout:     200 * time.Millisecond,
	}
}

func TestDoctorChecks(t *testing.T) {
	old := vuln.DBStatus{Present: true, UpdatedAt: docNow.Add(-13 * time.Hour)}
	cases := []docCase{
		{name: "all ok", wantExit: 0, want: map[string]string{"config": "OK", "database": "OK", "zabbix": "OK", "hosts": "OK", "scan": "OK", "trivy-db": "OK", "status-api": "OK", "llm": "OK", "chat": "OK", "mail": "OK"}},
		{name: "config fails", cfgErr: errors.New("bad toml"), wantExit: 2, want: map[string]string{"config": "FAIL", "database": "FAIL", "trivy-db": "FAIL"}},
		{name: "db open fails", openErr: errors.New("nope"), wantExit: 2, want: map[string]string{"database": "FAIL", "zabbix": "OK", "scan": "WARN", "hosts": "WARN"}},
		{name: "db read fails", factsErr: errors.New("boom"), wantExit: 2, want: map[string]string{"database": "FAIL"}},
		{name: "migration behind", facts: &store.DoctorFacts{MigrationsApplied: 3, MigrationsKnown: 5, MigrationLast: "0003_x.sql", HostsWithInventory: 1, Hosts: 1, LastScan: docNow}, wantExit: 1, want: map[string]string{"database": "WARN", "hosts": "OK"}},
		{name: "zabbix api error", zabbixErr: errors.New("401 unauthorized"), wantExit: 2, want: map[string]string{"zabbix": "FAIL", "hosts": "OK", "database": "OK"}},
		{name: "zabbix token unreadable", zabbixTok: errors.New("no such file"), wantExit: 2, want: map[string]string{"zabbix": "FAIL"}},
		{name: "zabbix hangs", zabbixHang: true, wantExit: 2, want: map[string]string{"zabbix": "FAIL", "scan": "OK", "trivy-db": "OK"}},
		{name: "zabbix url empty", mutate: func(c *config.Config) { c.Zabbix.URL = "" }, wantExit: 2, want: map[string]string{"zabbix": "FAIL"}},
		{name: "zero zabbix hosts", zHosts: -1, wantExit: 2, want: map[string]string{"zabbix": "OK", "hosts": "FAIL"}},
		{name: "no inventory yet", facts: &store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, Hosts: 2}, wantExit: 1, want: map[string]string{"hosts": "WARN", "scan": "WARN"}},
		{name: "no scan yet", facts: &store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, Hosts: 2, HostsWithInventory: 2, NewestInventory: docNow}, wantExit: 1, want: map[string]string{"hosts": "OK", "scan": "WARN"}},
		{name: "trivy off", mutate: func(c *config.Config) { c.Trivy.Enabled = false }, wantExit: 1, want: map[string]string{"scan": "WARN"}},
		{name: "trivy db old", trivy: &old, wantExit: 1, want: map[string]string{"trivy-db": "WARN"}},
		{name: "trivy db missing", trivy: &vuln.DBStatus{}, wantExit: 2, want: map[string]string{"trivy-db": "FAIL"}},
		{name: "status listener off", mutate: func(c *config.Config) { c.StatusListen = "" }, wantExit: 1, want: map[string]string{"status-api": "WARN"}},
		{name: "optional on", mutate: func(c *config.Config) {
			c.LLM.Enabled, c.LLM.URL = true, "http://llm"
			c.Notify.Enabled = true
			c.Notify.Matrix.Homeserver = "https://m.example"
			c.Notify.Email.Host = "mail.example"
		}, wantExit: 0, want: map[string]string{"llm": "OK", "chat": "OK", "mail": "OK"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checks := doctorRun(context.Background(), c.env(), "cfg.toml")
			got := map[string]docCheck{}
			for _, ch := range checks {
				got[ch.Name] = ch
				if ch.Status != docOK && ch.Next == "" {
					t.Errorf("%s: %s without a next step", ch.Name, ch.Status)
				}
			}
			for name, st := range c.want {
				if got[name].Status != st {
					t.Errorf("%s: status %q, want %q (%s)", name, got[name].Status, st, got[name].Fact)
				}
			}
			if code := doctorExit(checks); code != c.wantExit {
				t.Errorf("exit %d, want %d", code, c.wantExit)
			}
		})
	}
}

func TestDoctorOptionalFacts(t *testing.T) {
	c := docCase{name: "x", mutate: func(c *config.Config) { c.LLM.Enabled, c.LLM.URL = true, "http://llm" }}
	got := map[string]string{}
	for _, ch := range doctorRun(context.Background(), c.env(), "cfg.toml") {
		got[ch.Name] = ch.Fact
	}
	if !strings.HasSuffix(got["llm"], ": configured") || !strings.HasSuffix(got["chat"], ": not configured") {
		t.Errorf("facts: %v", got)
	}
}

func TestDoctorOutputAndJSON(t *testing.T) {
	c := docCase{trivy: &vuln.DBStatus{Present: true, UpdatedAt: docNow.Add(-13 * time.Hour)},
		facts: &store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, MigrationLast: "0005_x.sql", Hosts: 2}}
	checks := doctorRun(context.Background(), c.env(), "cfg.toml")
	var buf bytes.Buffer
	printDoctor(&buf, checks)
	out := buf.String()
	t.Log("\n" + out)
	for _, want := range []string{"OK   config", "WARN hosts", "docs/INSTALL.md 2.1", "WARN trivy-db"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out, "token set") && strings.Contains(out, "secret") {
		t.Error("secret in output")
	}
	b, _ := json.Marshal(checks)
	var back []docCheck
	if err := json.Unmarshal(b, &back); err != nil || len(back) != len(checks) {
		t.Fatalf("json: %v", err)
	}
}

func TestDoctorUsage(t *testing.T) {
	var buf bytes.Buffer
	if code := runDoctor([]string{"-h"}, &buf); code != 2 {
		t.Errorf("-h exit %d", code)
	}
	if code := runDoctor([]string{"-config", filepath.Join(t.TempDir(), "none.toml"), "-json"}, &buf); code != 2 {
		t.Errorf("missing config exit %d", code)
	}
}

// slowDocStore and slowDocZabbix answer only after the timeout. The late answer must not
// reach the later checks (it was a data race before the results came back by channel).
type slowDocStore struct{ d time.Duration }

func (s slowDocStore) DoctorFacts(context.Context) (store.DoctorFacts, error) {
	time.Sleep(s.d)
	return store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, Hosts: 2, HostsWithInventory: 2, Findings: 3, LastScan: docNow}, nil
}
func (slowDocStore) Close() error { return nil }

type slowDocZabbix struct{ d time.Duration }

func (z slowDocZabbix) Hosts(context.Context) ([]zabbix.Host, error) {
	time.Sleep(z.d)
	return []zabbix.Host{{ID: "1", Name: "host-a"}}, nil
}

func TestDoctorLateAnswerIgnored(t *testing.T) {
	e := docCase{}.env()
	e.timeout = 50 * time.Millisecond
	e.openStore = func(string) (doctorStore, error) { return slowDocStore{d: 150 * time.Millisecond}, nil }
	e.newZabbix = func(*config.Config) (doctorZabbix, error) { return slowDocZabbix{d: 150 * time.Millisecond}, nil }
	checks := doctorRun(context.Background(), e, "cfg.toml")
	time.Sleep(250 * time.Millisecond) // let the late closures finish while the race detector watches
	got := map[string]string{}
	for _, ch := range checks {
		got[ch.Name] = ch.Status
	}
	if got["database"] != "FAIL" || got["zabbix"] != "FAIL" || got["scan"] != "WARN" || got["hosts"] != "WARN" {
		t.Errorf("statuses %v", got)
	}
}

func TestDoctorFactsReal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	f, err := ro.DoctorFacts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.Extraction != (store.ExtractionStats{}) {
		t.Errorf("extraction %+v", f.Extraction)
	}
	if f.MigrationsKnown == 0 || f.MigrationsApplied != f.MigrationsKnown || f.Hosts != 0 || !f.LastScan.IsZero() {
		t.Errorf("facts %+v", f)
	}
}

func TestHostsCheckItemsLinkedNoDataYet(t *testing.T) {
	now := time.Now()
	d := hostsCheck(3, true, store.DoctorFacts{Hosts: 2}, nil, now)
	if d.Status != docWarn {
		t.Fatalf("status = %v, want WARN (not covered is never clean)", d.Status)
	}
	if !strings.Contains(d.Fact, "no package data yet") {
		t.Errorf("fact = %q", d.Fact)
	}
	for _, w := range append([]string{packageItemInterval, "restart the Zabbix agent", "Execute now"}, packageItemKeys...) {
		if !strings.Contains(d.Next, w) {
			t.Errorf("next lacks %q: %s", w, d.Next)
		}
	}
	// No hosts row at all: the old text stays, still a WARN.
	d = hostsCheck(3, true, store.DoctorFacts{}, nil, now)
	if d.Status != docWarn || !strings.Contains(d.Fact, "0 sent a package inventory") {
		t.Errorf("no hosts: %+v", d)
	}
	// Data present: OK.
	d = hostsCheck(3, true, store.DoctorFacts{Hosts: 2, HostsWithInventory: 2, NewestInventory: now}, nil, now)
	if d.Status != docOK {
		t.Errorf("with data: %+v", d)
	}
}

func TestPackageItemIntervalMatchesTemplate(t *testing.T) {
	b, err := os.ReadFile("../../lab/zabbix/patchsight-template.yaml")
	if err != nil {
		t.Skip("template not in the tree")
	}
	for _, key := range packageItemKeys {
		i := strings.Index(string(b), "key: "+key+"\n")
		if i < 0 {
			t.Fatalf("item %s not in the template", key)
		}
		rest := string(b[i:])
		j := strings.Index(rest, "delay: ")
		k := strings.Index(rest[j:], "\n")
		if got := rest[j+len("delay: ") : j+k]; got != packageItemInterval {
			t.Errorf("%s: template delay %q, doctor says %q", key, got, packageItemInterval)
		}
	}
}

func TestDoctorHostScope(t *testing.T) {
	hosts := []zabbix.Host{{ID: "1", Groups: []string{"linux"}}, {ID: "2", Groups: []string{"linux", "lab"}}, {ID: "3", Groups: []string{"other"}}}
	f := store.DoctorFacts{Hosts: 1, HostsWithInventory: 1, NewestInventory: docNow}
	c := config.Zabbix{HostGroups: []string{"linux"}, ExcludeHostGroups: []string{"lab"}}
	d := scopedHostsCheck(c, zabbixRead{hosts: hosts, ok: true}, f, nil, docNow)
	if d.Status != docOK || !strings.HasPrefix(d.Fact, "1 Zabbix hosts,") || !strings.Contains(d.Fact, "2 more Zabbix hosts out of scope") {
		t.Errorf("scoped: %+v", d)
	}
	parked := store.DoctorFacts{ParkedIDs: map[string]bool{"1": true}} // also a park that the list does not show
	d = scopedHostsCheck(c, zabbixRead{hosts: hosts, ok: true}, parked, nil, docNow)
	if d.Status != docOK || !strings.Contains(d.Fact, "parked") || !strings.Contains(d.Fact, "2 more Zabbix hosts out of scope") {
		t.Errorf("all in scope parked: %+v", d)
	}
	// stored active hosts and a token that only sees the parked one: the collector rejects that
	stored := store.DoctorFacts{Hosts: 2, HostsWithInventory: 2, NewestInventory: docNow, ParkedIDs: parked.ParkedIDs}
	if d = scopedHostsCheck(c, zabbixRead{hosts: hosts, ok: true}, stored, nil, docNow); d.Status == docOK {
		t.Errorf("lost access to the active hosts: %+v", d)
	}
	d = scopedHostsCheck(config.Zabbix{}, zabbixRead{hosts: hosts, ok: true}, f, nil, docNow)
	if !strings.HasPrefix(d.Fact, "3 Zabbix hosts,") || strings.Contains(d.Fact, "out of scope") {
		t.Errorf("no scope: %+v", d)
	}
	d = scopedHostsCheck(config.Zabbix{HostGroups: []string{"none"}}, zabbixRead{hosts: hosts, ok: true}, f, nil, docNow)
	if d.Status != docFail || !strings.Contains(d.Fact, "all 3 Zabbix hosts are out of scope") {
		t.Errorf("all out: %+v", d)
	}
}

func TestDoctorLLMCheck(t *testing.T) {
	on := config.LLM{Enabled: true, URL: "http://llm"}
	stamp := func(d time.Duration) string { return docNow.Add(-d).Format(time.RFC3339) }
	const e = "llm: unexpected status 404"
	for _, c := range []struct {
		name          string
		errAge, okAge time.Duration // 0 = none
		cfg           config.LLM
		want          string
	}{
		{"off", time.Minute, 0, config.LLM{}, docOK},
		{"no error", 0, time.Minute, on, docOK},
		{"old error, never ok", 5 * time.Hour, 0, on, docWarn},
		{"error newer than success", 3 * time.Hour, 4 * time.Hour, on, docWarn},
		{"fresh error, newer success", 10 * time.Minute, time.Minute, on, docWarn},
		{"old error, newer success", 3 * time.Hour, time.Hour, on, docOK},
	} {
		var f store.DoctorFacts
		if c.errAge > 0 {
			f.Extraction.LastError, f.Extraction.LastErrorAt = e, stamp(c.errAge)
		}
		if c.okAge > 0 {
			f.Extraction.LastOKAt = stamp(c.okAge)
		}
		d := llmCheck(c.cfg, f, nil, docNow)
		if d.Status != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
		if d.Status == docWarn && (!strings.Contains(d.Fact, e) || !strings.Contains(d.Next, "model")) {
			t.Errorf("%s: text %+v", c.name, d)
		}
	}
}

func TestDoctorLLMOffline(t *testing.T) {
	on := config.LLM{Enabled: true, URL: "http://llm"}
	stamp := func(d time.Duration) string { return docNow.Add(-d).Format(time.RFC3339) }
	x := store.ExtractionStats{OfflineAt: stamp(time.Minute), OfflineSince: stamp(3 * time.Hour),
		LastOKAt: stamp(4 * time.Hour), LastError: "llm: unexpected status 500", LastErrorAt: stamp(10 * time.Minute)}
	d := llmCheck(on, store.DoctorFacts{Extraction: x}, nil, docNow)
	want := "LLM: AI offline since " + age(3*time.Hour) + ", extraction paused, retries automatically"
	if d.Status != docOK || d.Fact != want {
		t.Errorf("offline: %+v", d)
	}
	x.LastErrorAt = stamp(0) // the backend answers again, with an error
	if d = llmCheck(on, store.DoctorFacts{Extraction: x}, nil, docNow); d.Status != docWarn {
		t.Errorf("error after offline: %+v", d)
	}
	x.LastError, x.LastErrorAt, x.LastOKAt = "", "", stamp(0)
	if d = llmCheck(on, store.DoctorFacts{Extraction: x}, nil, docNow); d.Status != docOK || d.Fact != "LLM: configured" {
		t.Errorf("success after offline: %+v", d)
	}
}

func TestLangCheck(t *testing.T) {
	t.Parallel()
	facts := func(at ...time.Time) store.DoctorFacts {
		var f store.DoctorFacts
		for i, a := range at {
			f.LangInventories = append(f.LangInventories, store.HostLangAge{Host: fmt.Sprintf("host-%d", i), At: a})
		}
		return f
	}
	for _, c := range []struct {
		name, status string
		f            store.DoctorFacts
		want         []string
	}{
		{"fresh", docOK, facts(docNow.Add(-20 * time.Hour)), []string{"1 hosts current"}},
		{"old", docWarn, facts(docNow.Add(-48*time.Hour), docNow.Add(-time.Hour)), []string{"1 hosts current", "1 old (more than 24 h) [host-0 "}},
		{"missing", docWarn, facts(time.Time{}), []string{"0 hosts current", "1 without a current list [host-0]"}},
		{"many", docWarn, facts(make([]time.Time, store.DoctorNotCoveredMax+2)...), []string{"and 2 more]"}},
	} {
		d := langCheck(c.f, nil, docNow)
		if d.Status != c.status {
			t.Errorf("%s: status %s, want %s (%s)", c.name, d.Status, c.status, d.Fact)
		}
		for _, w := range c.want {
			if !strings.Contains(d.Fact, w) {
				t.Errorf("%s: fact %q lacks %q", c.name, d.Fact, w)
			}
		}
	}
}
