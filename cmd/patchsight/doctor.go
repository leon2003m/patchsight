package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"patchsight/internal/collector"
	"patchsight/internal/config"
	"patchsight/internal/notify"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
	"patchsight/internal/zabbix"
)

// Doctor statuses.
const (
	docOK   = "OK"
	docWarn = "WARN"
	docFail = "FAIL"
)

// trivyRefreshEvery is how often the install refreshes the Trivy DB (docs/INSTALL.md, "Refresh
// the Trivy database": every 6 hours). A DB older than twice this is a WARN.
const trivyRefreshEvery = 6 * time.Hour

// docCheck is one line of the report.
type docCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Fact   string `json:"fact"`
	Next   string `json:"next,omitempty"`
}

// doctorStore is what the doctor reads from the database.
type doctorStore interface {
	DoctorFacts(ctx context.Context) (store.DoctorFacts, error)
	Close() error
}

// doctorZabbix is the one Zabbix call the doctor makes (host.get, read only).
type doctorZabbix interface {
	Hosts(ctx context.Context) ([]zabbix.Host, error)
}

// doctorEnv holds everything the checks touch, so tests can replace it.
type doctorEnv struct {
	load        func(path string) (*config.Config, error)
	openStore   func(path string) (doctorStore, error)
	newZabbix   func(cfg *config.Config) (doctorZabbix, error)
	trivyStatus func(cacheDir string) vuln.DBStatus
	now         func() time.Time
	timeout     time.Duration
}

func liveDoctorEnv(timeout time.Duration) doctorEnv {
	return doctorEnv{
		load: loadConfig,
		openStore: func(path string) (doctorStore, error) {
			return store.OpenReadOnly(path)
		},
		newZabbix: func(cfg *config.Config) (doctorZabbix, error) {
			tok, err := secret.FromFile(cfg.Zabbix.TokenFile)
			if err != nil {
				return nil, err
			}
			return zabbix.New(cfg.Zabbix.URL, tok, cfg.Zabbix.Timeout.Duration, nil), nil
		},
		trivyStatus: func(dir string) vuln.DBStatus { return (&vuln.Trivy{CacheDir: dir}).DBStatus() },
		now:         time.Now,
		timeout:     timeout,
	}
}

// runDoctor implements `patchsight doctor [-config FILE] [-json] [-timeout D]`: one line per
// check (OK, WARN or FAIL, the fact, and for WARN and FAIL the next step). It reads the config,
// opens the database read-only, makes read-only Zabbix calls and sends nothing else. Exit code
// 0 = all OK, 1 = at least one WARN and no FAIL, 2 = at least one FAIL (or a usage error).
func runDoctor(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(w)
	cfgPath := fs.String("config", config.DefaultConfigPath, "path to the TOML config file")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 15*time.Second, "time limit of each check")
	fs.Usage = func() {
		if _, err := fmt.Fprintln(w, "usage: patchsight doctor [-config FILE] [-json] [-timeout D]"); err != nil {
			return
		}
		if _, err := fmt.Fprintln(w, "  checks the install; exit code 0 = all OK, 1 = warnings, 2 = failures"); err != nil {
			return
		}
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	checks := doctorRun(ctx, liveDoctorEnv(*timeout), *cfgPath)
	if *asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"exit": doctorExit(checks), "checks": checks}); err != nil {
			fmt.Fprintln(os.Stderr, "doctor: writing the JSON report:", err) // the exit code still tells the result
		}
	} else {
		if err := printDoctor(w, checks); err != nil {
			return 2
		}
	}
	return doctorExit(checks)
}

func doctorExit(checks []docCheck) int {
	code := 0
	for _, c := range checks {
		switch c.Status {
		case docFail:
			return 2
		case docWarn:
			code = 1
		}
	}
	return code
}

func printDoctor(w io.Writer, checks []docCheck) error {
	for _, c := range checks {
		line := fmt.Sprintf("%-4s %-14s %s", c.Status, c.Name, c.Fact)
		if c.Next != "" {
			line += "  -> " + c.Next
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

// guarded runs fn with a time limit. A check that hangs (a stuck mount, a slow API) becomes a
// FAIL of its own and the next check still runs. fn must not write to variables outside
// itself: its result comes back only through the channel, and on a timeout the caller gets
// the zero T, so a closure that finishes late changes nothing.
func guarded[T any](ctx context.Context, e doctorEnv, name string, fn func(ctx context.Context) (docCheck, T)) (docCheck, T) {
	type res struct {
		c docCheck
		v T
	}
	cctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	done := make(chan res, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- res{c: docCheck{Name: name, Status: docFail, Fact: fmt.Sprintf("the check crashed: %v", r)}}
			}
		}()
		c, v := fn(cctx)
		c.Name = name
		done <- res{c, v}
	}()
	select {
	case r := <-done:
		return r.c, r.v
	case <-cctx.Done():
		var zero T
		return docCheck{Name: name, Status: docFail, Fact: "the check did not finish in " + e.timeout.String(),
			Next: "Run it again. If it repeats, look at the service named in the check (docs/RUNBOOK.md section 14)."}, zero
	}
}

// guard is guarded for a check that returns nothing but its line.
func (e doctorEnv) guard(ctx context.Context, name string, fn func(ctx context.Context) docCheck) docCheck {
	c, _ := guarded(ctx, e, name, func(ctx context.Context) (docCheck, struct{}) { return fn(ctx), struct{}{} })
	return c
}

// dbRead is what the database check hands on; read is false when it did not finish.
type dbRead struct {
	facts store.DoctorFacts
	err   error
	read  bool
}

// zabbixRead is what the Zabbix check hands on; ok is false when it failed or did not finish.
type zabbixRead struct {
	hosts []zabbix.Host
	ok    bool
}

// doctorRun runs every check. A failing check never stops the others.
func doctorRun(ctx context.Context, e doctorEnv, cfgPath string) []docCheck {
	cfgCheck, cfg := guarded(ctx, e, "config", func(context.Context) (docCheck, *config.Config) {
		c, err := e.load(cfgPath)
		if err != nil {
			return docCheck{Status: docFail, Fact: "config does not load: " + oneLine(err.Error()),
				Next: "Fix the file named in the message (docs/INSTALL.md 6.2). Use -config FILE for another path."}, nil
		}
		return docCheck{Status: docOK, Fact: "config loaded from " + cfgPath}, c
	})
	out := []docCheck{cfgCheck}
	if cfg == nil {
		for _, n := range []string{"database", "zabbix", "hosts", "lang-inventory", "root-helper", "scan", "trivy-db", "status-api", "consistency", "cryptography", "feed-exploit", "feed-vendor", "feed-arch", "feed-vex", "feed-coverage-git", "feed-firmware", "project repositories", "digest", "llm", "chat", "mail"} {
			out = append(out, docCheck{Name: n, Status: docFail, Fact: "not checked, the config did not load", Next: "Fix the config first (docs/INSTALL.md 6.2)."})
		}
		return out
	}

	dbCheck, db := guarded(ctx, e, "database", func(ctx context.Context) (docCheck, dbRead) {
		st, err := e.openStore(cfg.DBPath)
		if err != nil {
			return docCheck{Status: docFail, Fact: "database does not open read-only: " + oneLine(err.Error()),
				Next: "Check that the app container runs and that db_path is on the data volume (docs/INSTALL.md 7)."}, dbRead{}
		}
		defer func() { _ = st.Close() }()
		facts, ferr := st.DoctorFacts(ctx)
		r := dbRead{facts: facts, err: ferr, read: true}
		if ferr != nil {
			return docCheck{Status: docFail, Fact: "database read failed: " + oneLine(ferr.Error()),
				Next: "Read the container log for the start (docs/INSTALL.md 9)."}, r
		}
		if facts.MigrationsApplied < facts.MigrationsKnown {
			return docCheck{Status: docWarn, Fact: fmt.Sprintf("database opens read-only; migration level %s, %d of %d applied", facts.MigrationLast, facts.MigrationsApplied, facts.MigrationsKnown),
				Next: "The app has not finished the start or the upgrade. Wait, then run doctor again (docs/INSTALL.md 10)."}, r
		}
		return docCheck{Status: docOK, Fact: fmt.Sprintf("database opens read-only; migration level %s (%d of %d applied)", facts.MigrationLast, facts.MigrationsApplied, facts.MigrationsKnown)}, r
	})
	out = append(out, dbCheck)
	facts := db.facts
	factsErr := db.err
	if !db.read {
		factsErr = errors.New("database not read")
	}

	zCheck, z := guarded(ctx, e, "zabbix", func(ctx context.Context) (docCheck, zabbixRead) {
		if cfg.Zabbix.URL == "" {
			return docCheck{Status: docFail, Fact: "no [zabbix] url in the config: PatchSight does not poll", Next: "Set [zabbix] url and token_file (docs/INSTALL.md 6.2)."}, zabbixRead{}
		}
		zc, err := e.newZabbix(cfg)
		if err != nil {
			return docCheck{Status: docFail, Fact: "Zabbix token not readable: " + oneLine(err.Error()),
				Next: "Make the token file with `patchsight setup-zabbix` or by hand (docs/INSTALL.md 2.2)."}, zabbixRead{}
		}
		hs, err := zc.Hosts(ctx)
		if err != nil {
			return docCheck{Status: docFail, Fact: "Zabbix API call host.get failed (token set): " + oneLine(err.Error()),
				Next: "Check the URL, the network and the token rights: host.get, item.get, history.get (docs/INSTALL.md 2.2)."}, zabbixRead{}
		}
		return docCheck{Status: docOK, Fact: fmt.Sprintf("Zabbix API reachable, token set, host.get returned %d hosts", len(hs))}, zabbixRead{hosts: hs, ok: true}
	})
	out = append(out, zCheck)

	// a Zabbix host without PatchSight items that the assets file names is covered (as on /hosts)
	covered := assetHosts(cfg)
	for _, h := range facts.Uninventoried {
		if covered[h.ZabbixName] == "" && covered[h.Name] == "" {
			facts.Rollout.Uninventoried++
		}
	}

	out = append(out, e.guard(ctx, "hosts", func(context.Context) docCheck {
		return scopedHostsCheck(cfg.Zabbix, z, facts, factsErr, e.now())
	}))

	out = append(out, e.guard(ctx, "lang-inventory", func(context.Context) docCheck {
		return langCheck(facts, factsErr, e.now())
	}))

	out = append(out, e.guard(ctx, "root-helper", func(context.Context) docCheck {
		return rootHelperCheck(facts, factsErr, e.now())
	}))

	out = append(out, e.guard(ctx, "scan", func(context.Context) docCheck {
		switch {
		case factsErr != nil:
			return docCheck{Status: docWarn, Fact: "scan state unknown, the database was not read", Next: "Fix the database check first."}
		case !cfg.Trivy.Enabled:
			return docCheck{Status: docWarn, Fact: "scanning is off ([trivy] enabled = false)", Next: "Set [trivy] enabled = true (docs/INSTALL.md 6.2)."}
		case facts.LastScan.IsZero():
			return docCheck{Status: docWarn, Fact: "no scan has finished yet; this is normal in the first minutes after the first inventory",
				Next: "Wait one scan round, then run doctor again. Without hosts that send an inventory, no scan starts (docs/INSTALL.md 8)."}
		}
		return scanCheck(facts, e.now())
	}))

	out = append(out, e.guard(ctx, "trivy-db", func(context.Context) docCheck {
		s := e.trivyStatus(cfg.Trivy.CacheDir)
		if !s.Present {
			return docCheck{Status: docFail, Fact: "no Trivy DB in " + cfg.Trivy.CacheDir, Next: "Load it: `docker compose run --rm trivy-db` (docs/INSTALL.md 7, \"Refresh the Trivy database\")."}
		}
		a := e.now().Sub(s.UpdatedAt)
		if a > 2*trivyRefreshEvery {
			return docCheck{Status: docWarn, Fact: "Trivy DB is " + age(a) + " old (refresh every " + trivyRefreshEvery.String() + ")",
				Next: "Run the refresh job and set up the timer (docs/INSTALL.md 7, \"Refresh the Trivy database\")."}
		}
		return docCheck{Status: docOK, Fact: "Trivy DB present, " + age(a) + " old"}
	}))

	out = append(out, e.guard(ctx, "status-api", func(context.Context) docCheck {
		if cfg.StatusListen == "" {
			return docCheck{Status: docWarn, Fact: "status_listen is not set: Zabbix cannot pull the status", Next: "Set status_listen and the proxy Basic Auth (docs/INSTALL.md 2.3 and 9)."}
		}
		kind := "TCP address"
		if strings.HasPrefix(cfg.StatusListen, "unix:") {
			kind = "unix socket"
		}
		return docCheck{Status: docOK, Fact: "status listener configured (" + kind + ", " + cfg.StatusListen + ")"}
	}))

	out = append(out, e.guard(ctx, "consistency", func(context.Context) docCheck {
		return consistencyCheck(facts, factsErr, e.now())
	}))

	out = append(out, e.guard(ctx, "cryptography", func(context.Context) docCheck {
		return cryptoProbeWarn(cfg.Crypto, cryptoCheck(cfg.Crypto, facts, factsErr, e.now()))
	}))

	out = append(out, e.guard(ctx, "feed-exploit", func(context.Context) docCheck {
		return exploitFeedsCheck(cfg.Exploit, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-vendor", func(context.Context) docCheck {
		return vendorFeedsCheck(cfg.Vendor, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-arch", func(context.Context) docCheck {
		return archFeedCheck(cfg.Arch, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-vex", func(context.Context) docCheck {
		return vexFeedCheck(cfg.VEX, cfg.Trivy.Enabled, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-coverage-git", func(context.Context) docCheck {
		return coverageGitCheck(cfg.UpdateCoverage, cfg.PlaybookRepo, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-firmware", func(context.Context) docCheck {
		return firmwareFeedCheck(cfg.Firmware, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "feed-projects", func(context.Context) docCheck {
		return projectReposCheck(cfg.ProjectRepos, facts, factsErr, e.now())
	}))
	out = append(out, e.guard(ctx, "digest", func(context.Context) docCheck {
		return digestCheck(cfg.Notify, facts, factsErr, e.now())
	}))

	if n := len(facts.Parked); n > 0 {
		out = append(out, docCheck{Name: "parked", Status: docOK, Fact: fmt.Sprintf("%d hosts parked", n)})
	}

	opt := func(name string, on bool, what string) {
		out = append(out, docCheck{Name: name, Status: docOK, Fact: what + map[bool]string{true: ": configured", false: ": not configured"}[on]})
	}
	out = append(out, e.guard(ctx, "llm", func(context.Context) docCheck {
		return llmCheck(cfg.LLM, facts, factsErr, e.now())
	}))
	opt("chat", cfg.Notify.Enabled && (cfg.Notify.Matrix.Homeserver != "" || cfg.Notify.RocketChat.WebhookFile != ""), "chat")
	opt("mail", cfg.Notify.Enabled && cfg.Notify.Email.Host != "", "mail")
	return out
}

// langCheck reports the age of the language inventory (pw-lang-scan) per host. Old lists and hosts
// without one are named: their language and program findings may show removed software, or miss new one.
func langCheck(f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "language inventory age unknown, the database was not read", Next: "Fix the database check first."}
	}
	if len(f.LangInventories) == 0 {
		return docCheck{Status: docOK, Fact: "language inventory: no host has sent a package inventory yet"}
	}
	var old, missing []string
	current := 0
	for _, h := range f.LangInventories {
		switch {
		case h.At.IsZero():
			missing = append(missing, oneLine(h.Host))
		case now.Sub(h.At) > store.LangOldAge:
			old = append(old, oneLine(h.Host)+" "+age(now.Sub(h.At)))
		default:
			current++
		}
	}
	d := docCheck{Status: docOK, Fact: fmt.Sprintf("language inventory: %d hosts current", current)}
	list := func(names []string) string {
		if more := len(names) - store.DoctorNotCoveredMax; more > 0 {
			return fmt.Sprintf(" [%s; and %d more]", strings.Join(names[:store.DoctorNotCoveredMax], ", "), more)
		}
		return " [" + strings.Join(names, ", ") + "]"
	}
	if len(old) > 0 {
		d.Status = docWarn
		d.Fact += fmt.Sprintf(", %d old (more than %d h)", len(old), int(store.LangOldAge.Hours())) + list(old)
	}
	if len(missing) > 0 {
		d.Status = docWarn
		d.Fact += fmt.Sprintf(", %d without a current list", len(missing)) + list(missing)
	}
	if d.Status == docWarn {
		d.Next = "Check that pw-lang-scan.timer is enabled and runs on these hosts (docs/INSTALL.md 2.1)."
	}
	return d
}

// rootHelperMax caps the hosts that rootHelperCheck names.
const rootHelperMax = 10

// rootHelperCheck reports the optional root helper as the agent sees it (the "@root-helper" line of the item
// patchsight.unmanaged.files). A host with the helper switched on that has no usable result is a WARN with the
// reason: the folders that only root can read are not scanned there. A state reported longer than
// store.MaxItemAge ago (or without a time) is not a working helper.
func rootHelperCheck(f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "root helper state unknown, the database was not read", Next: "Fix the database check first."}
	}
	var bad []string
	for _, h := range f.RootHelpers {
		state, _, _ := strings.Cut(h.State, " ")
		switch {
		case state != "ok":
			bad = append(bad, oneLine(h.Host)+": "+rootHelperReason(h.State))
		case h.At.IsZero():
			bad = append(bad, oneLine(h.Host)+": no usable report time")
		case now.Sub(h.At) > store.MaxItemAge:
			bad = append(bad, oneLine(h.Host)+": last report is "+age(now.Sub(h.At))+" old")
		case h.At.Sub(now) > store.FutureTolerance:
			bad = append(bad, oneLine(h.Host)+": last report is dated in the future")
		}
	}
	on := len(f.RootHelpers)
	switch {
	case on == 0:
		return docCheck{Status: docOK, Fact: "root helper: no host reports it switched on"}
	case len(bad) == 0:
		return docCheck{Status: docOK, Fact: fmt.Sprintf("root helper works on %d hosts", on)}
	}
	fact := fmt.Sprintf("root helper switched on but not working on %d of %d hosts (their root-only folders are not scanned): ", len(bad), on)
	if len(bad) > rootHelperMax {
		fact += strings.Join(bad[:rootHelperMax], "; ") + fmt.Sprintf("; and %d more", len(bad)-rootHelperMax)
	} else {
		fact += strings.Join(bad, "; ")
	}
	return docCheck{Status: docWarn, Fact: fact,
		Next: "On the host: systemctl status pw-root-read.timer pw-root-read.service (docs/INSTALL.md, \"Root helper\")."}
}

// rootHelperReason is the text for a stored helper state that is not "ok".
func rootHelperReason(state string) string {
	kind, rest, _ := strings.Cut(state, " ")
	switch kind {
	case store.RootHelperUnknown:
		return "unknown, the unmanaged files item has no readable value"
	case "missing":
		return "no result file (is pw-root-read.timer enabled?)"
	case "stale":
		if s, err := strconv.ParseInt(rest, 10, 64); err == nil {
			return "result is " + age(time.Duration(s)*time.Second) + " old"
		}
	case "failed":
		return "failed: " + oneLine(rest)
	}
	return oneLine(state)
}

// scanCheck reports the findings and the age of the newest scan. It warns when that scan is older than
// store.MaxItemAge or when a host has no successful newest scan.
func scanCheck(f store.DoctorFacts, now time.Time) docCheck {
	d := docCheck{Status: docOK, Fact: fmt.Sprintf("%d findings, last scan %s ago", f.Findings, age(now.Sub(f.LastScan)))}
	if now.Sub(f.LastScan) > store.MaxItemAge {
		d.Status, d.Next = docWarn, "No scan finished for more than a day: read the PatchSight log (docs/INSTALL.md 9)."
	}
	if f.HostsScanFailed+f.HostsNeverScanned > 0 {
		d.Status = docWarn
		d.Fact += fmt.Sprintf("; %d hosts scan failed, %d never scanned: not covered", f.HostsScanFailed, f.HostsNeverScanned)
		d.Next = strings.TrimSpace(d.Next + " The host page names the failed scan (/hosts).")
	}
	return d
}

// packageItemKeys and packageItemInterval name the template items that carry the package list
// (one per package manager) and their update interval. A test compares them with
// lab/zabbix/patchsight-template.yaml.
var packageItemKeys = []string{"patchsight.dpkg", "patchsight.rpm", "patchsight.pacman", "patchsight.apk"}

const packageItemInterval = "1h"

// scopedHostsCheck runs hostsCheck on the Zabbix hosts that the collector takes, and names the number
// of hosts outside [zabbix] host_groups / exclude_host_groups.
func scopedHostsCheck(c config.Zabbix, z zabbixRead, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	in := collector.InScope(z.hosts, c.HostGroups, c.ExcludeHostGroups)
	outside := len(z.hosts) - len(in)
	n := len(in)
	for _, h := range in {
		if f.ParkedIDs[h.ID] {
			n--
		}
	}
	if z.ok && len(in) == 0 && outside > 0 {
		return docCheck{Status: docFail, Fact: fmt.Sprintf("all %d Zabbix hosts are out of scope: PatchSight takes no host", outside),
			Next: "Fix [zabbix] host_groups and exclude_host_groups (docs/INSTALL.md 6.2)."}
	}
	d := hostsCheck(n, z.ok, f, factsErr, now)
	// every host is parked and none is stored as active: that is no token problem
	if z.ok && n == 0 && len(in) > 0 && factsErr == nil && f.Hosts == 0 && len(f.Uninventoried) == 0 {
		d = docCheck{Status: docOK, Fact: "no host outside the parked ones"}
	}
	if z.ok && outside > 0 {
		d.Fact += fmt.Sprintf("; %d more Zabbix hosts out of scope (host_groups, exclude_host_groups)", outside)
	}
	return d
}

// llmErrorRecent is the age up to which an extraction error is a warning even after a newer success.
const llmErrorRecent = time.Hour

// llmCheck reports the LLM from the stored facts of the precondition extraction; it makes no LLM call.
// An AI backend that is offline since after the newest success and error is an expected state (OK).
// Else it warns when the newest error is newer than the newest success or younger than llmErrorRecent.
func llmCheck(c config.LLM, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !c.Enabled || c.URL == "" {
		return docCheck{Status: docOK, Fact: "LLM: not configured"}
	}
	ok := docCheck{Status: docOK, Fact: "LLM: configured"}
	if factsErr != nil {
		return ok
	}
	x := f.Extraction
	at, err := time.Parse(time.RFC3339, x.LastErrorAt)
	lastOK, _ := time.Parse(time.RFC3339, x.LastOKAt) // zero = no success yet
	if off, oerr := time.Parse(time.RFC3339, x.OfflineAt); oerr == nil && !lastOK.After(off) && !at.After(off) {
		since, serr := time.Parse(time.RFC3339, x.OfflineSince)
		if serr != nil {
			since = off
		}
		return docCheck{Status: docOK, Fact: fmt.Sprintf("LLM: AI offline since %s, extraction paused, retries automatically", age(now.Sub(since)))}
	}
	if x.LastError == "" || err != nil {
		return ok
	}
	a := now.Sub(at)
	if !at.After(lastOK) && a >= llmErrorRecent {
		return ok
	}
	return docCheck{Status: docWarn, Fact: fmt.Sprintf("LLM: configured, but the precondition extraction failed %s ago: %s", age(a), oneLine(x.LastError)),
		Next: "Check [llm] model and url, and that the AI host runs and serves this model (docs/RUNBOOK.md 14.1)."}
}

// hostsCheck reports the host numbers, then adds the agent rollout states (hostsBase has the rest).
func hostsCheck(zabbixHosts int, zabbixOK bool, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	d := hostsBase(zabbixHosts, zabbixOK, f, factsErr, now)
	if factsErr != nil || f.Rollout.Total() == 0 {
		return d
	}
	var parts, fixes []string
	for _, st := range store.RolloutStates {
		if n := f.Rollout.Of(st); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, store.RolloutLabel(st)))
			fixes = append(fixes, store.RolloutLabel(st)+": "+store.RolloutFix(st))
		}
	}
	if n := f.Rollout.Uninventoried; n > 0 {
		parts = append(parts, fmt.Sprintf("%d Zabbix hosts without PatchSight items", n))
		fixes = append(fixes, "Hosts without PatchSight items: link the template (patchsight setup-zabbix), or name a device that is no machine in the assets file.")
	}
	if d.Status == docOK {
		d.Status = docWarn
	}
	d.Fact += "; agent rollout gaps: " + strings.Join(parts, ", ")
	d.Next = strings.TrimSpace(d.Next + " " + strings.Join(fixes, " "))
	return d
}

func hostsBase(zabbixHosts int, zabbixOK bool, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if zabbixOK && zabbixHosts == 0 {
		return docCheck{Status: docFail, Fact: "Zabbix shows 0 hosts to this token",
			Next: "Give the token user read access to the host groups, or fix host_groups (docs/INSTALL.md 2.2 and 6.2)."}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "inventory unknown, the database was not read", Next: "Fix the database check first."}
	}
	seen := "Zabbix hosts unknown"
	if zabbixOK {
		seen = fmt.Sprintf("%d Zabbix hosts", zabbixHosts)
	}
	if f.HostsWithInventory == 0 && f.Hosts > 0 {
		// Hosts reached PatchSight (so the template is linked and other items delivered), but the
		// slow package item has not run yet. The link time is not stored, so the text names none.
		return docCheck{Status: docWarn, Fact: fmt.Sprintf("%s, %d with items linked, no package data yet", seen, f.Hosts),
			Next: "The package item runs every " + packageItemInterval + " (template interval), so the first data can take that long after the template is linked. To get it sooner, restart the Zabbix agent on the host or use \"Execute now\" on the package item (" + strings.Join(packageItemKeys, ", ") + ") in Zabbix. This is not a clean state: the hosts are not covered until the data arrives. If the agent scripts are missing, see docs/INSTALL.md 2.1."}
	}
	if f.HostsWithInventory == 0 {
		return docCheck{Status: docWarn, Fact: seen + ", 0 sent a package inventory",
			Next: "Link the PatchSight template and install the agent scripts: playbooks/agent-install.yml or lab/agent/install.sh (docs/INSTALL.md 2.1). Wait one poll interval."}
	}
	newest := "newest unknown"
	if !f.NewestInventory.IsZero() {
		newest = "newest " + age(now.Sub(f.NewestInventory)) + " ago"
	}
	d := docCheck{Status: docOK, Fact: fmt.Sprintf("%s, %d sent a package inventory, %s", seen, f.HostsWithInventory, newest)}
	if f.HostsOffline > 0 {
		d.Status = docWarn
		d.Fact += fmt.Sprintf("; %d hosts offline (no package list for %s): their numbers are not current", f.HostsOffline, age(store.MaxItemAge))
		d.Next = "Check the Zabbix agent on these hosts (/hosts?state=offline)."
	}
	if !f.NewestInventory.IsZero() && now.Sub(f.NewestInventory) > store.MaxItemAge {
		d.Status = docWarn
		d.Next = strings.TrimSpace("No host sent a package list for more than a day: check the inventory refresh and Zabbix. " + d.Next)
	}
	return d
}

// cryptoProbeWarn adds the warning for a network probe that is turned on.
func cryptoProbeWarn(c config.Crypto, d docCheck) docCheck {
	if !c.ProbeWarn() {
		return d
	}
	d.Status = docWarn
	d.Fact += "; " + config.ProbeOnWarning
	if d.Next == "" {
		d.Next = "Install the agent part on the hosts, then set [cryptography] network_probe = false (docs/CONFIG.md)."
	}
	return d
}

// cryptoCheck reports the cryptography inventory: off = OK (info), on but never ran = WARN, then the
// age of the last run and the counts. A run older than twice the interval is a WARN.
func cryptoCheck(c config.Crypto, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !c.Enabled {
		return docCheck{Status: docOK, Fact: "cryptography inventory: off ([cryptography] enabled = false)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "cryptography inventory is on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	if f.CryptoRunEnd.IsZero() {
		next := "No host sent cryptography data yet. Install the agent part on the hosts (install.sh --crypto-scan) and run doctor again (docs/CRYPTO-EXPOSURE.md)."
		if c.ProbeOn() {
			next = "The first run starts within a minute of the start of the service and takes a while on a large fleet. Run doctor again (docs/CRYPTO-EXPOSURE.md)."
		}
		return docCheck{Status: docWarn, Fact: "cryptography inventory is on and has not finished a run yet", Next: next}
	}
	a := now.Sub(f.CryptoRunEnd)
	fact := fmt.Sprintf("cryptography inventory: last run %s ago, %d owners: %d HIGH, %d MEDIUM, %d LOW, %d not covered",
		age(a), f.CryptoOwners, f.CryptoHigh, f.CryptoMedium, f.CryptoLow, f.CryptoUnknown) + notCoveredList(f) + offlineExcludedFact(f)
	switch {
	case f.CryptoRunError != "":
		return docCheck{Status: docWarn, Fact: fact + "; the last run reported: " + oneLine(f.CryptoRunError), Next: "Read the log of the service (docs/CRYPTO-EXPOSURE.md)."}
	case a > 2*c.Interval.Duration:
		next := "No new cryptography data from any host. Check the scan timer on the hosts and read the log of the service (docs/CRYPTO-EXPOSURE.md)."
		if c.ProbeOn() {
			next = "The scanner is late. Check that the service runs and read its log (docs/CRYPTO-EXPOSURE.md)."
		}
		return docCheck{Status: docWarn, Fact: fact, Next: next}
	case f.CryptoUnknown > 0:
		// A host that runs but has no usable result is a gap, never clean. Offline and excluded
		// owners are not counted here: they are listed, but they are no gap.
		next := "Each host in the list is up but has no usable cryptography result. Install the agent part on it (install.sh --crypto-scan). Hosts that are off on purpose show as offline (docs/CRYPTO-EXPOSURE.md)."
		if c.ProbeOn() {
			next = "Each host in the list is up but has no usable cryptography result. Open a port for the probe or install the agent part. Hosts that are off on purpose show as offline; to skip a host, add it to [cryptography] exclude (docs/CRYPTO-EXPOSURE.md)."
		}
		return docCheck{Status: docWarn, Fact: fact, Next: next}
	}
	return docCheck{Status: docOK, Fact: fact}
}

// offlineExcludedFact says how many owners are offline (the host does not report, so it cannot
// be probed) and how many the config excludes. They are listed, but they are not a warning.
func offlineExcludedFact(f store.DoctorFacts) string {
	var outB strings.Builder
	for _, g := range []struct {
		n     int
		label string
		names []string
	}{{f.CryptoOffline, "offline", f.CryptoOfflineNames}, {f.CryptoExcluded, "excluded", f.CryptoExcludedNames}} {
		if g.n == 0 {
			continue
		}
		names := make([]string, len(g.names))
		for i, n := range g.names {
			names[i] = oneLine(n)
		}
		fmt.Fprintf(&outB, ", %d %s [%s", g.n, g.label, strings.Join(names, ", "))
		if more := g.n - len(g.names); more > 0 {
			fmt.Fprintf(&outB, "; and %d more", more)
		}
		outB.WriteString("]")
	}
	return outB.String()
}

// notCoveredList names the not covered cryptography owners with the reason the store keeps, for
// example " (web1: probed without a usable result, no reachable port; and 3 more)".
func notCoveredList(f store.DoctorFacts) string {
	if len(f.CryptoNotCovered) == 0 {
		return ""
	}
	parts := make([]string, 0, len(f.CryptoNotCovered))
	for _, n := range f.CryptoNotCovered {
		why := "not probed yet"
		if n.Probed > 0 {
			why = "probed without a usable result"
		}
		if d := oneLine(n.Note); d != "" {
			why += ": " + d
		} else if n.Status != "" {
			why += ": " + n.Status
		}
		name := oneLine(n.Owner)
		if n.OwnerKind != store.CryptoOwnerHost {
			name += " (" + n.OwnerKind + ")"
		}
		parts = append(parts, name+" "+why)
	}
	out := " [" + strings.Join(parts, "; ")
	if more := f.CryptoUnknown - len(parts); more > 0 {
		out += fmt.Sprintf("; and %d more", more)
	}
	return out + "]"
}

// age renders a duration in the largest sensible unit.
func age(d time.Duration) string {
	switch {
	case d < 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// reEscape matches terminal escape sequences: CSI (ESC [ ... final byte), OSC
// (ESC ] ... BEL or ESC \) and the two-byte ESC forms.
var reEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]?|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_]?)`)

// oneLine keeps a text for the operator terminal on one line and short. The
// text can come from hosts (crypto owner names, probe notes) or remote errors,
// so escape sequences, control characters and bidi controls are removed.
func oneLine(s string) string {
	return notify.PlainLine(reEscape.ReplaceAllString(s, ""), 200, false)
}
