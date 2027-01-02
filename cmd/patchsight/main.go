// Command patchsight is a self-hosted patch-management web app. See README.md and docs/.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"patchsight/internal/advisory"
	"patchsight/internal/collector"
	"patchsight/internal/config"
	"patchsight/internal/diag"
	"patchsight/internal/exploit"
	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/projectrepo"
	"patchsight/internal/proposalnotify"
	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/statusapi"
	"patchsight/internal/store"
	"patchsight/internal/updatecover"
	"patchsight/internal/vexrefresh"
	"patchsight/internal/vuln"
	"patchsight/internal/web"
	"patchsight/internal/zabbix"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "trivy-db-refresh" {
		os.Exit(runDBRefresh(os.Args[2:], os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "setup-zabbix" {
		os.Exit(runSetupZabbix(os.Args[2:], os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor(os.Args[2:], os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "diag" {
		os.Exit(runDiag(os.Args[2:], os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "chatbot" {
		os.Exit(runChatbot(os.Args[2:], os.Stderr))
	}
	configPath := flag.String("config", config.DefaultConfigPath, "path to the TOML config file")
	verify := flag.Bool("verify", false, "check the database and exit: opens it read-only, runs every consistency check (history, derived tables, host summaries), prints violations; exit code 1 on any")
	verifyDB := flag.String("db", "", "with -verify: the database file to check, instead of db_path of the config file (then no config file is needed)")
	verifyDir := flag.String("verify-dir", "", "with -verify: directory for the private copy of the database that the derived-tables check needs (default: the directory of the database)")
	adoptKey := flag.Bool("adopt-audit-key", false, "one-time: anchor audit_key_file on an existing, unkeyed audit chain (verifies it first)")
	flag.Parse()
	if *verify {
		os.Exit(runVerify(*configPath, *verifyDB, *verifyDir, os.Stdout, os.Stderr))
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)
	defaultMemLimit(log)
	if err := run(*configPath, *adoptKey, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// rolloutAfterVerify decides whether task starting stays enabled after the
// audit chain check (verifyErr is the result of Store.Verify). Fail closed: a
// broken chain disables it. A missing key is fatal: every audit write would
// fail, and so would the proposal state changes that audit.
func rolloutAfterVerify(enabled bool, verifyErr error, log *slog.Logger) (bool, error) {
	switch {
	case verifyErr == nil:
		log.Info("audit log chain verified", "task_starting", enabled)
		return enabled, nil
	case errors.Is(verifyErr, store.ErrAuditKeyMissing):
		return false, fmt.Errorf("audit key removed? %w", verifyErr)
	}
	log.Error("AUDIT LOG VERIFICATION FAILED; task starting is disabled", "err", verifyErr)
	return false, nil
}

func run(configPath string, adoptAuditKey bool, log *slog.Logger) (retErr error) {
	started := time.Now()
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancelJobs := context.WithCancel(sigCtx)
	defer cancelJobs() // also on the early error returns below
	jobs := newJobGroup(log)
	ctx = withJobs(ctx, jobs)

	store.MigrationLog = log
	st, err := store.OpenLazy(cfg.DBPath) // the catch-up work of an upgrade runs in the background (FinishStartup)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close database: %w", err))
		}
	}()

	// The audit chain is keyed if audit_key_file is set. Without it a database
	// writer can rewrite history and recompute the chain; say so on every start.
	var adoptErr error
	if cfg.AuditKeyFile != "" {
		key, err := secret.FromFile(cfg.AuditKeyFile)
		if err != nil {
			return err
		}
		if err := st.SetAuditKey(key); err != nil {
			return err
		}
		// Adopting a key on an existing unkeyed chain is an explicit, one-time
		// operator act: never automatic, or a forged unkeyed chain would be
		// blessed at the next start. A fresh database needs no adoption.
		if adoptAuditKey {
			anchored, err := st.AdoptAuditKey(ctx)
			if err != nil {
				// Not fatal: Verify below fails too and disables task starting.
				adoptErr = err
				log.Error("audit key not anchored", "err", err)
			} else if anchored {
				log.Info("audit key anchored: the audit chain is keyed from now on")
			}
		}
	} else {
		log.Warn("audit log chain is NOT keyed: a database writer can rewrite history undetected (set audit_key_file)")
	}

	// Fail closed on a broken audit chain (see rolloutAfterVerify).
	verifyErr := st.Verify(ctx)
	if verifyErr == nil {
		verifyErr = adoptErr
	}
	st.SetAuditVerified(verifyErr)
	rolloutEnabled, err := rolloutAfterVerify(cfg.Semaphore.Enabled, verifyErr, log)
	if err != nil {
		return err
	}

	// Mirror the assets file into the database (an empty file list removes all).
	if err := st.SyncAssets(ctx, assetRows(cfg)); err != nil {
		return fmt.Errorf("sync assets: %w", err)
	}
	st.SetAnalysisOnly(!cfg.Semaphore.Enabled)
	st.SetAssessmentDefaultExpiry(cfg.Assessment.DefaultExpiry.Duration)
	// A failed refresh leaves the act-now flags stale: stop, so the restart retries
	// instead of serving flags that look current.
	if err := st.SetVEX(cfg.VEX.Enabled && cfg.Trivy.Enabled, cfg.VEX.EPSSFloor); err != nil {
		return fmt.Errorf("set VEX: %w", err)
	}
	store.SetDBJobTimeout(cfg.Timeouts.DBJobOrDefault())
	st.SetParkDays(cfg.Trivy.ParkDays())
	st.SetHeaderStore(true) // the stored header of /vulns and /fix is built in the background (docs/SCALE.md section 38)
	st.SetThirdPartyRepos(cfg.Inventory.ThirdPartyRepos)
	st.SetImageProxies(cfg.Images.Proxies)
	st.SetHistory(store.HistoryOptions{
		Enabled: cfg.History.Enabled, GoneGrace: cfg.History.GoneGraceOrDefault(),
		RetainFindings: cfg.History.RetainFindingsOrDefault(), RetainDailyHostCounts: cfg.History.RetainDailyHostCountsOrDefault(),
		PruneBatch:              cfg.History.PruneBatchOrDefault(),
		MaxPkgChangesPerHostDay: cfg.History.MaxPkgChangesPerHostDayOrDefault(), MaxStateEventsPerHostDay: cfg.History.MaxStateEventsPerHostDayOrDefault(),
	})
	// Page reads use their own query_only pool so they never wait for the
	// background writers on the single write connection. It is opened right after
	// the policy setters (the later ones propagate to it) so the status API, the
	// ranking provider and the history check can read through it as well.
	readPool, err := store.OpenReadPool(st, 8)
	if err != nil {
		return err
	}
	defer func() {
		if err := readPool.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close read pool: %w", err))
		}
	}()
	readPool.SetPageMemo(2 * time.Minute) // trends and open-on-a-day: one computation at a time, kept for 2 minutes
	// Runs before the two Close calls above (defers run last-in first): the
	// background jobs stop and are waited for, so none is cut off mid-transaction
	// by a closed database. Bounded: a stuck job is logged, shutdown goes on.
	defer func() {
		cancelJobs()
		if left := jobs.Wait(jobStopTimeout); len(left) > 0 {
			log.Warn("background jobs did not stop in time; closing the database anyway", "jobs", left, "timeout", jobStopTimeout)
		}
	}()
	startAssessmentSweep(ctx, st, assessmentSweepInterval, log)
	startHistoryJobs(ctx, cfg.History.Enabled, historyStore{Store: st, r: readPool}, log)
	startIntegrityJobs(ctx, st, readPool, cfg.DBPath, log)
	if err := startDigest(ctx, cfg, st, readPool, log); err != nil {
		return err
	}

	// Finish approvals that can no longer finish by themselves (crash between
	// approval and task start, tasks nobody watches). This starts nothing: it
	// only writes final states, so no proposal hangs in "approved".
	recoverApprovals := func(grace time.Duration) {
		n, err := st.RecoverInterruptedApprovals(ctx, grace, cfg.Semaphore.Enabled)
		if err != nil {
			log.Error("recover interrupted approvals", "err", err)
		} else if n > 0 {
			log.Warn("closed interrupted approvals or proposals; check Semaphore by hand", "count", n)
		}
	}
	recoverApprovals(0) // nothing of this process is in flight yet
	goJob(ctx, "recover-approvals", func(ctx context.Context) {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				recoverApprovals(10 * time.Minute) // longer than any task start
			}
		}
	})

	var statusToken secret.Secret
	// The status token (guest role, read only) also feeds the playbook check
	// in analysis-only mode, when it is set.
	if cfg.Semaphore.Enabled || cfg.Semaphore.StatusTokenFile != "" {
		if statusToken, err = secret.FromFile(cfg.Semaphore.StatusTokenFile); err != nil {
			return err
		}
	}
	templates, err := cfg.SemaphoreTemplates(cfg.Semaphore.Enabled)
	if err != nil {
		return err
	}
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: cfg.Semaphore.URL, ProjectID: cfg.Semaphore.ProjectID, StatusToken: statusToken,
		Templates: templates, Stacks: cfg.Semaphore.Stacks,
		HostExists: st.HostRolloutTarget,
	})
	if err != nil {
		return err
	}
	repoChk, repoAdv, err := startPlaybookRepo(ctx, cfg, sem, statusToken, log)
	if err != nil {
		return err
	}
	updCover, err := startUpdateCoverage(ctx, cfg, sem, repoChk, st, log)
	if err != nil {
		return err
	}
	pb := newPlaybookChecker(cfg, sem, statusToken, repoChk, log)
	goJob(ctx, "playbook-check", func(ctx context.Context) { pb.Run(ctx, playbook.DefaultInterval) })
	attempts, err := st.StartAttemptsSince(ctx, time.Now().Add(-time.Hour))
	if err != nil {
		return err
	}
	recent := make([]time.Time, 0, len(attempts))
	recentTenant := map[string][]time.Time{}
	for _, a := range attempts {
		recent = append(recent, a.Time)
		recentTenant[a.Tenant] = append(recentTenant[a.Tenant], a.Time)
	}
	runner := rollout.New(rollout.Options{
		Sem: sem, Enabled: rolloutEnabled, KillSwitchPath: cfg.KillSwitchPath,
		MaxPerHour: cfg.MaxTasksPerHour, MaxPerTenantPerHour: cfg.TenantTaskCap(), RecentStarts: recent, RecentTenantStarts: recentTenant,
		Attempt: func(ctx context.Context, tenant string) error {
			return st.Audit(ctx, "system", store.ActionTaskStartAttempt, "", store.StartAttemptTenantParams(tenant))
		},
	})

	if cfg.Semaphore.Enabled {
		poller := &rollout.Poller{Sem: sem, Store: st, Log: log}
		goJob(ctx, "rollout-poller", func(ctx context.Context) { poller.Run(ctx, 5*time.Second) })
	}

	imgPolicy, err := cfg.ImagePolicy()
	if err != nil {
		return err
	}
	if _, err := setCryptoPolicy(cfg, st, readPool); err != nil {
		return err
	}
	if !cfg.MainSoftware.GitCheckouts {
		if err := st.DisableGitModules(ctx); err != nil {
			return fmt.Errorf("mainsoftware.git_checkouts is off: remove the git modules: %w", err)
		}
	}
	if cfg.Zabbix.URL != "" {
		zToken, err := secret.FromFile(cfg.Zabbix.TokenFile)
		if err != nil {
			return err
		}
		zc := zabbix.New(cfg.Zabbix.URL, zToken, cfg.Zabbix.Timeout.Duration, nil)
		var rules []collector.TenantRule
		for _, t := range cfg.Tenants { // none configured = the implicit "default" tenant takes every host
			rules = append(rules, collector.TenantRule{ID: t.ID, HostGroups: t.HostGroups})
		}
		col := &collector.Collector{Src: zc, Store: st, HostGroups: cfg.Zabbix.HostGroups, ExcludeHostGroups: cfg.Zabbix.ExcludeHostGroups, Tenants: rules, Images: imgPolicy, Log: log,
			CryptoAgent: cfg.Crypto.Enabled, CryptoMaxAge: cfg.Crypto.AgentMaxAge.Duration,
			Firmware: cfg.Firmware.Enabled, FirmwareMaxAge: cfg.Firmware.AgentMaxAge.Duration,
			Kmod: cfg.Kmod.Enabled, KmodMaxAge: cfg.Kmod.AgentMaxAge.Duration,
			AppPlugins: cfg.AppPlugins.Enabled,
			Sandboxed:  cfg.Sandboxed.Enabled, GitCheckouts: cfg.MainSoftware.GitCheckouts}
		goJob(ctx, "zabbix-collector", func(ctx context.Context) { col.Run(ctx, cfg.Zabbix.PollInterval.Duration) })
	} else {
		log.Warn("zabbix.url is empty: inventory polling disabled")
	}

	var dbStatus func() vuln.DBStatus
	if cfg.Trivy.Enabled {
		bin, err := exec.LookPath(cfg.Trivy.Binary)
		if err != nil {
			return fmt.Errorf("trivy.binary: %w", err)
		}
		tr := &vuln.Trivy{Binary: bin, CacheDir: cfg.Trivy.CacheDir, Timeout: cfg.Trivy.Timeout.Duration}
		if cfg.VEX.Enabled && imgPolicy.Enabled() {
			tr.VEX = vuln.VEXOptions{
				Enabled: true, OCI: slices.Contains(cfg.VEX.Sources, vuln.VEXOCI), Repo: slices.Contains(cfg.VEX.Sources, vuln.VEXRepo),
				RepoURLs: cfg.VEX.RepoURLs,
			}
			if tr.VEX.Repo {
				vr := &vexrefresh.Refresher{Opts: vexrefresh.Options{Binary: bin, CacheDir: cfg.Trivy.CacheDir, VEX: tr.VEX}, State: st, Interval: cfg.VEX.Refresh.Duration, Log: log}
				goJob(ctx, "vex-refresh", vr.Loop)
			}
			log.Info("maintainer VEX on", "sources", cfg.VEX.Sources)
		}
		sc := &vuln.Scanner{Engine: tr, Store: st, Interval: cfg.Trivy.ScanInterval.Duration, StartDelay: cfg.Trivy.StartDelay(), Log: log, DebugDir: scanDebugDir(log)}
		goJob(ctx, "vuln-scanner", sc.Run)
		if imgPolicy.Enabled() {
			auth, err := cfg.ImageAuth()
			if err != nil {
				return err
			}
			isc := &vuln.ImageScanner{Engine: vuln.AuthedEngine{Trivy: tr, Auth: auth}, Store: st, Log: log, StartDelay: cfg.Trivy.StartDelay()}
			goJob(ctx, "image-scanner", isc.Run)
			log.Info("container image scanning on", "registries", len(cfg.Images.Registries))
		}
		dbStatus = tr.DBStatus
	}

	if err := startProjectRepos(ctx, cfg, st, log); err != nil {
		return err
	}
	if err := startAdvisories(ctx, cfg, st, log); err != nil {
		return err
	}

	if err := startProposalNotify(ctx, cfg, st, pb, log); err != nil {
		return err
	}

	if _, err := startExtraction(ctx, cfg, st, readPool, log); err != nil {
		return err
	}

	if err := startCrypto(ctx, cfg, st, readPool, log); err != nil {
		return err
	}
	// The background ranking keeps the stored proposal ranks current; no page or
	// MCP request computes ranks. An inventory refresh that changed ranking data
	// and a feed refresh wake it; a periodic check finds the other changes.
	rankBG := &proprank.Refresher{Store: rankStore{w: st, r: readPool}, Log: log}
	st.SetRankChangedHook(rankBG.Kick)
	ranking := startExploit(ctx, cfg, st, readPool, rankBG.Kick, log)
	rankBG.Source = rankSource(ranking)
	goJob(ctx, "proposal-ranking", rankBG.Run)
	startVendor(ctx, cfg, st, log)
	startArch(ctx, cfg, st, log)
	if err := startAssetFeeds(ctx, cfg, st, log); err != nil {
		return err
	}
	startDiagnosticsWith(ctx, cfg, st, dbStatus, pb, repoChk, ranking, log)

	// Without [[tenant]] blocks the implicit default tenant has no groups of its
	// own: only the global groups count, as before.
	var tenantAccess []web.TenantAccess
	for _, t := range cfg.Tenants {
		tenantAccess = append(tenantAccess, web.TenantAccess{ID: t.ID, ViewerGroup: t.ViewerGroup, AdminGroup: t.AdminGroup})
	}
	var slaDays *[store.SLATiers]int
	if cfg.SLA.Enabled {
		d := cfg.SLA.Days()
		slaDays = &d
	}
	cryptoSet, err := cfg.CryptoLibs.Set()
	if err != nil {
		return err
	}
	knownRepos, err := cfg.KnownRepos.Set()
	if err != nil {
		return err
	}
	srv, err := web.New(web.Options{
		CryptoLibs: cryptoSet, KnownRepos: knownRepos,
		Store: st, ReadStore: readPool, Runner: runner, Log: log,
		AdminGroup: cfg.AdminGroup, ViewerGroup: cfg.ViewerGroup, Tenants: tenantAccess,
		PublicURL: cfg.PublicURL, CookieSecure: cfg.CookieSecure, LogoutURL: cfg.LogoutURL, VulnDB: dbStatus, RefreshMaxAge: store.RefreshMaxAge(cfg.Zabbix.PollInterval.Duration),
		Assets: cfg.AssetsFile != "", History: cfg.History.Enabled, Crypto: cfg.Crypto.Enabled, Firmware: cfg.Firmware.Enabled, FirmwareMatch: cfg.Firmware.MatchCVEs, SLA: slaDays, AssetsNVD: cfg.NVD.URL != "", AssetsCSAF: csafNames(cfg), AssetHosts: assetHosts(cfg), Approvals: cfg.Semaphore.Enabled, SemaphoreURL: cfg.Semaphore.URL, Playbook: pb, PlaybookRepo: repoAdv,
		AssessExpiry: cfg.Assessment.DefaultExpiry.Duration, AISuggest: cfg.LLM.Enabled,
		RepoDetect: cfg.Advisories.Enabled && cfg.Advisories.DetectRepos, UpdateCheck: cfg.Advisories.Enabled && cfg.Advisories.UpdateCheck,
		Rank: rankSource(ranking), RankStatus: rankStatus(ranking), RankBackground: rankBG, UpdateCover: updCover,
	})
	if err != nil {
		return err
	}
	ln, err := web.ListenContext(ctx, cfg.Listen, cfg.AllowNonLoopback)
	if err != nil {
		return err
	}
	for _, w := range tcpListenWarnings(cfg) {
		log.Warn(w)
	}
	servers := []*http.Server{web.HTTPServer(srv.Handler())}
	listeners := []net.Listener{ln}
	if cfg.StatusListen != "" {
		// Separate listener, no auth inside: the reverse proxy enforces Basic Auth.
		// It reads through the query_only pool, never the writer connection, and only from a
		// snapshot that a background loop builds: a request never waits for the database.
		sln, err := web.ListenContext(ctx, cfg.StatusListen, cfg.StatusAllowNonLoopback)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("status_listen: %w", err)
		}
		servers = append(servers, web.HTTPServer(statusapi.HandlerSnapshot(ctx, statusapi.DefaultSnapshotEvery, cfg.Timeouts.StatusSnapshotBuildOrDefault(), readPool, statusapi.Health{DB: dbStatus, Refresh: readPool.RefreshState, MaxAge: store.RefreshMaxAge(cfg.Zabbix.PollInterval.Duration), Started: started, Playbook: pb.Health, AuditOK: readPool.AuditVerifiedOK, Check: readPool.CheckResult, Assets: assetCounts(cfg, readPool), Crypto: cryptoCounts(cfg, readPool)}, nil, tenantIDs(cfg))))
		listeners = append(listeners, sln)
		log.Info("status api listening", "addr", cfg.StatusListen)
	}
	mcpSrv, mcpLn, err := startMCP(ctx, cfg, st, readPool, srv, pb, rankSource(ranking), rankBG, log)
	if err != nil {
		for _, l := range listeners {
			_ = l.Close()
		}
		return fmt.Errorf("mcp: %w", err)
	}
	if mcpSrv != nil {
		servers = append(servers, mcpSrv)
		listeners = append(listeners, mcpLn)
	}
	serversDown := make(chan struct{})
	goJob(ctx, "server-shutdown", func(ctx context.Context) {
		defer close(serversDown)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(shutdownCtx)
		}
	})
	log.Info("listening", "addr", cfg.Listen, "rollout_enabled", rolloutEnabled)
	// Last, so no start-up write waits for it: builds the derived tables an upgrade left stale
	// (the pages compute them from the rows meanwhile) and analyzes the new tables.
	// the read pool opens its connections now: a page reads in several goroutines only when the pool has
	// idle connections (docs/SCALE.md section 17)
	readPool.WarmConns(ctx)
	goJob(ctx, "startup-catchup", func(ctx context.Context) {
		t0 := time.Now()
		// first start after a migration, or a changed park or third-party setting: the pages
		// compute the host summaries on the fly until the stored ones are written
		if err := st.RefreshRollups(ctx); err != nil {
			log.Warn("host rollup refresh failed (pages compute it on the fly)", "err", err)
		}
		if err := st.FinishStartup(ctx); err != nil {
			log.Error("start-up catch-up failed (pages keep computing from the rows)", "err", err)
		} else {
			log.Info("start-up catch-up done", "took", time.Since(t0).Round(time.Millisecond))
		}
		// the in-memory copy of the findings: the first search then finds it ready (docs/SCALE.md section 16)
		t1 := time.Now()
		if err := st.WarmRowCols(ctx); err != nil {
			log.Warn("finding copy not built (a search builds it)", "err", err)
		} else {
			log.Info("finding copy ready", "took", time.Since(t1).Round(time.Millisecond))
		}
	})
	errc := make(chan error, len(servers))
	for i := range servers {
		go func() { errc <- servers[i].Serve(listeners[i]) }()
	}
	// The first server to stop (error or shutdown) ends the process.
	err = <-errc
	if !errors.Is(err, http.ErrServerClosed) {
		for _, s := range servers {
			_ = s.Close()
		}
		return err
	}
	// Serve returns as soon as Shutdown starts: wait until the servers are down.
	<-serversDown
	return nil
}

// startAdvisories sets the application to GitHub repository mapping and, if
// enabled, starts the loop that reads those repositories' published security
// advisories. Disabled: nothing is fetched and earlier advisory data is removed,
// so a switched-off feature can neither count findings nor cover an application.
func startAdvisories(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) error {
	a := cfg.Advisories
	if !a.Enabled {
		st.SetAdvisoryPolicy(store.AdvisoryPolicy{})
		// slow after an upgrade: runs after listen opened (nothing else writes advisory data here)
		goJob(ctx, "prune-advisories", func(ctx context.Context) {
			if err := st.PruneAdvisories(ctx, nil); err != nil {
				log.Error("prune advisories", "err", err)
			}
		})
		return nil
	}
	var token secret.Secret
	if a.TokenFile != "" {
		var err error
		if token, err = secret.FromFile(a.TokenFile); err != nil {
			return fmt.Errorf("advisories.token_file: %w", err)
		}
	}
	pol := store.AdvisoryPolicy{Enabled: true, Interval: a.Interval.Duration, Apps: map[string]string{},
		DetectRepos: a.DetectRepos, UpdateCheck: a.UpdateCheck}
	for _, x := range a.Apps {
		pol.Apps[x.Name] = x.Repo
	}
	st.SetAdvisoryPolicy(pol)
	gh := advisory.NewClient(token)
	l := &advisory.Loop{Fetcher: gh, Store: st, Apps: a.AdvisoryApps(), Interval: a.Interval.Duration, Log: log}
	goJob(ctx, "advisories", l.Run)
	log.Info("repository advisories on", "apps", len(a.Apps), "interval", a.Interval.Duration, "authenticated", token.IsSet(),
		"detect_repos", a.DetectRepos, "packagist", a.Packagist, "update_check", a.UpdateCheck)
	return startRepoTools(ctx, cfg, st, gh, log)
}

// startRepoTools starts the optional repository detection (suggestions an
// admin confirms in the UI) and the update check (notices that are not security
// findings). Both are off by default; each makes its own bounded GitHub calls.
func startRepoTools(ctx context.Context, cfg *config.Config, st *store.Store, gh *advisory.Client, log *slog.Logger) error {
	a := cfg.Advisories
	if a.DetectRepos {
		d := &advisory.Detector{GitHub: gh, Store: st, Interval: a.RepoInterval.Duration, MaxPerCycle: a.DetectBatch, Log: log}
		if a.Packagist {
			d.Packagist = advisory.NewPackagist()
		}
		cl, err := newLLMClient(cfg.LLM)
		if err != nil {
			return err
		}
		if cl != nil {
			d.AI = llm.NewRepoSuggester(cl)
		}
		goJob(ctx, "advisory-discovery", d.Run)
		log.Info("repository detection on", "packagist", a.Packagist, "ai_fallback", cl != nil, "interval", a.RepoInterval.Duration)
	}
	if a.UpdateCheck {
		fan, err := cfg.Notifier()
		if err != nil {
			return err
		}
		tns, err := cfg.TenantNotifiers()
		if err != nil {
			return err
		}
		u := &advisory.Updater{GitHub: gh, Store: st, PublicURL: cfg.PublicURL, Interval: a.RepoInterval.Duration, Log: log}
		// The local AI reads the release notes (same shared budget as every other LLM use). Off without [llm].
		cl, err := newLLMClient(cfg.LLM)
		if err != nil {
			return err
		}
		if cl != nil {
			u.Analyzer = llm.NewNotesLLM(cl)
		}
		u.Targets = fanoutTargets(fan, tns, func(name, tenant string, s notify.Fanout) advisory.UpdateTarget {
			return advisory.UpdateTarget{Name: name, Tenant: tenant, Sender: s}
		})
		goJob(ctx, "repo-updates", u.Run)
		log.Info("update check on", "targets", len(u.Targets), "interval", a.RepoInterval.Duration)
	}
	return nil
}

// startDiagnosticsWith is startDiagnostics that also lists the playbook check
// (nil = not listed).
func startDiagnosticsWith(ctx context.Context, cfg *config.Config, st *store.Store, dbStatus func() vuln.DBStatus, pb *playbook.Checker, repo *playbookrepo.Checker, ranking *exploit.Provider, log *slog.Logger) bool {
	d := cfg.Diagnostics
	if !d.LogSnapshot {
		return false
	}
	sn := &diag.Snapshotter{Store: st, Log: log, Version: appVersion(), DB: dbStatus, MaxFindings: d.MaxFindingsPerHost, Extraction: cfg.LLM.Enabled}
	if pb != nil {
		sn.Playbook = pb.Snapshot
	}
	if repo != nil {
		sn.PlaybookRepo = repo.Status
	}
	if ranking != nil {
		sn.Exploit = ranking.Status
	}
	goJob(ctx, "diagnostics", func(ctx context.Context) { sn.Run(ctx, d.Interval.Duration, diagFirstDelay) })
	log.Warn("diagnostics snapshot ON: host names, packages, CVE ids and error texts are written to the log (development/evaluation installs only)",
		"interval", d.Interval.Duration, "max_findings_per_host", d.MaxFindingsPerHost)
	return true
}

// scanDebugDir returns PATCHSIGHT_SCAN_DEBUG_DIR. When it is set, the scanner
// writes the SBOM and a finding summary of every host of every tenant into
// that directory, so the start log shows a warning, like the diagnostics
// snapshot.
func scanDebugDir(log *slog.Logger) string {
	dir := os.Getenv("PATCHSIGHT_SCAN_DEBUG_DIR")
	if dir != "" {
		log.Warn("scan debug ON: PATCHSIGHT_SCAN_DEBUG_DIR keeps the SBOM and findings of every host of every tenant on disk (development installs only)",
			"dir", dir)
	}
	return dir
}

// diagFirstDelay lets the first inventory refresh and scans land before the
// first snapshot.
const diagFirstDelay = time.Minute

// buildVersion is set at link time (-X main.buildVersion=...) by the image build,
// whose context has no .git.
var buildVersion string

// appVersion is the link-time version, else the module version or the VCS
// revision; "unknown" when the build carries none (for example -buildvcs=false).
func appVersion() string {
	if buildVersion != "" {
		return buildVersion
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, dirty := "", ""
	for _, kv := range bi.Settings {
		switch kv.Key {
		case "vcs.revision":
			rev = kv.Value
		case "vcs.modified":
			if kv.Value == "true" {
				dirty = "+dirty"
			}
		}
	}
	if rev != "" {
		return rev[:min(len(rev), 12)] + dirty
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return "unknown"
}

// startProposalNotify starts the loop that writes AI summaries and sends
// proposal notifications. With [notify] and [llm] both disabled nothing is
// started: no goroutine, no network calls.
func startProposalNotify(ctx context.Context, cfg *config.Config, st *store.Store, pb *playbook.Checker, log *slog.Logger) error {
	fan, err := cfg.Notifier()
	if err != nil {
		return err
	}
	tns, err := cfg.TenantNotifiers()
	if err != nil {
		return err
	}
	sum, err := newSummarizer(cfg.LLM)
	if err != nil {
		return err
	}
	if len(fan.Targets) == 0 && len(tns) == 0 && sum == nil {
		return nil
	}
	l := &proposalnotify.Loop{Store: st, PublicURL: cfg.PublicURL, Log: log, SummaryTimeout: cfg.LLM.Timeout.Duration, Playbook: pb, Suggestions: cfg.LLM.Enabled}
	if sum != nil {
		l.Summarizer = sum
	}
	// Tenant targets get only the events of their tenant's hosts (proposalnotify.Target.Tenant).
	l.Targets = fanoutTargets(fan, tns, func(name, tenant string, s notify.Fanout) proposalnotify.Target {
		return proposalnotify.Target{Name: name, Tenant: tenant, Sender: s}
	})
	goJob(ctx, "proposal-notify", l.Run)
	log.Info("proposal notifications", "targets", len(l.Targets), "ai_summary", sum != nil)
	return nil
}

// newSummarizer returns nil (not an error) when [llm] is disabled.
func newSummarizer(c config.LLM) (*llm.Summarizer, error) {
	cl, err := newLLMClient(c)
	if err != nil || cl == nil {
		return nil, err
	}
	return llm.NewSummarizer(cl), nil
}

// newLLMClient returns nil (not an error) when [llm] is disabled.
func newLLMClient(c config.LLM) (*llm.Client, error) {
	if !c.Enabled {
		return nil, nil //nolint:nilnil // nil means the optional LLM integration is disabled.
	}
	var key secret.Secret
	if c.APIKeyFile != "" {
		var err error
		if key, err = secret.FromFile(c.APIKeyFile); err != nil {
			return nil, err
		}
	}
	g, err := sharedGate(c)
	if err != nil {
		return nil, err
	}
	return llm.NewClient(llm.Config{URL: c.URL, Model: c.Model, APIKey: key, Timeout: c.Timeout.Duration, Gate: g})
}

var (
	gateMu  sync.Mutex
	gateCur *llm.Gate
	gateKey llm.GateConfig
)

// sharedGate returns the one request gate of this process: every client built
// from the same [llm] config shares one budget.
func sharedGate(c config.LLM) (*llm.Gate, error) {
	gc := llm.GateConfig{MaxPerHour: c.MaxRequestsPerHour, QuietHours: c.QuietHours, TimeZone: c.TimeZone}
	gateMu.Lock()
	defer gateMu.Unlock()
	if gateCur != nil && gateKey == gc {
		return gateCur, nil
	}
	g, err := llm.NewGate(gc, nil, slog.Default())
	if err != nil {
		return nil, err
	}
	gateCur, gateKey = g, gc
	return g, nil
}

// newPlaybookChecker builds the playbook check (docs/PLAYBOOK-CHECK.md). It
// reads templates only with the status token; without a token (or without url
// and project id) every verdict is "not checked".
func newPlaybookChecker(cfg *config.Config, sem *semaphore.Client, token secret.Secret, repo *playbookrepo.Checker, log *slog.Logger) *playbook.Checker {
	o := playbook.Options{Entries: cfg.PlaybookEntries(), BaseURL: cfg.Semaphore.URL, ProjectID: cfg.Semaphore.ProjectID, Log: log}
	if token.IsSet() && cfg.Semaphore.URL != "" && cfg.Semaphore.ProjectID > 0 {
		o.Lister = sem
	} else if repo != nil {
		o.Repo = repo // no Semaphore: the playbook files of the Git repository stand in for the template list
	}
	return playbook.New(o)
}

// startPlaybookRepo starts the playbook repository reading ([playbook_repo]).
// It returns nil values when the feature is off, so the UI shows nothing. The
// AI fallback only runs when [llm] is enabled.
func startPlaybookRepo(ctx context.Context, cfg *config.Config, sem *semaphore.Client, semToken secret.Secret, log *slog.Logger) (*playbookrepo.Checker, web.PlaybookRepoAdvisor, error) {
	r := cfg.PlaybookRepo
	if !r.Enabled {
		return nil, nil, nil
	}
	var tok secret.Secret
	if r.TokenFile != "" {
		var err error
		if tok, err = secret.FromFile(r.TokenFile); err != nil {
			return nil, nil, fmt.Errorf("playbook_repo.token_file: %w", err)
		}
	}
	o := playbookrepo.Options{APIURL: r.APIURL, Repo: r.Repo, Branch: r.Branch, Dir: r.Dir, Token: tok,
		Interval: r.Refresh.Duration, BaseURL: cfg.Semaphore.URL, ProjectID: cfg.Semaphore.ProjectID, Log: log}
	if semToken.IsSet() && cfg.Semaphore.URL != "" && cfg.Semaphore.ProjectID > 0 {
		o.Templates = sem
	}
	cl, err := newLLMClient(cfg.LLM)
	if err != nil {
		return nil, nil, err
	}
	if cl != nil {
		o.Describer = llm.NewPlaybookDescriber(cl)
	}
	chk := playbookrepo.New(o)
	goJob(ctx, "playbook-repo", chk.Run)
	log.Info("playbook repository reading on", "repo", r.Repo, "branch", r.Branch, "dir", r.Dir, "refresh", r.Refresh.Duration.String(), "ai_fallback", cl != nil)
	return chk, chk, nil
}

// startProjectRepos starts the reading of the lock files of own projects ([project_repos]). Disabled: the links are
// removed, so the next scan drops their findings.
func startProjectRepos(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) error {
	p := cfg.ProjectRepos
	if !p.Enabled {
		return st.ClearProjectLinks(ctx)
	}
	apiURL, tokenFile, _ := cfg.ProjectRepoServer()
	var tok secret.Secret
	if tokenFile != "" {
		var err error
		if tok, err = secret.FromFile(tokenFile); err != nil {
			return fmt.Errorf("project_repos.token_file: %w", err)
		}
	}
	o := projectrepo.Options{APIURL: apiURL, Token: tok, AutoLink: cfg.MainSoftware.GitCheckouts,
		OriginHosts: p.OriginHosts, Interval: p.Refresh.Duration, Log: log}
	for _, x := range p.Projects {
		o.Projects = append(o.Projects, projectrepo.Project{Repo: x.Repo, Path: x.Path, Module: x.Module, Ref: x.Ref, Hosts: x.Hosts})
	}
	goJob(ctx, "project-repos", projectrepo.New(o, st).Run)
	log.Info("private project repositories on", "projects", len(p.Projects), "checkout_links", cfg.MainSoftware.GitCheckouts,
		"refresh", p.Refresh.Duration.String())
	return nil
}

// startUpdateCoverage starts the update coverage check ([update_coverage]).
// It returns a nil interface when the feature is off, so the UI shows nothing.
func startUpdateCoverage(ctx context.Context, cfg *config.Config, sem *semaphore.Client, repo *playbookrepo.Checker, st *store.Store, log *slog.Logger) (web.UpdateCoverage, error) {
	u := cfg.UpdateCoverage
	if !u.Enabled {
		return nil, nil //nolint:nilnil // nil means update coverage is disabled by configuration.
	}
	gitSrc := len(u.GitInventories) > 0
	if gitSrc && repo == nil {
		return nil, errors.New("update_coverage.git_inventories needs [playbook_repo] enabled")
	}
	var tok secret.Secret
	if u.FileTokenFile != "" && !gitSrc {
		var err error
		if tok, err = secret.FromFile(u.FileTokenFile); err != nil {
			return nil, fmt.Errorf("update_coverage.file_token_file: %w", err)
		}
	}
	o := updatecover.Options{
		Source: sem, TemplateID: u.TemplateID, FileURL: u.FileURL, FileToken: tok,
		Interval: u.Refresh.Duration, Ignore: u.Ignore, Log: log,
		Hosts: func(ctx context.Context) ([]updatecover.HostID, error) {
			hs, err := st.ListHostNamesScoped(ctx, store.AllScope)
			if err != nil {
				return nil, err
			}
			out := make([]updatecover.HostID, 0, len(hs))
			for _, h := range hs {
				out = append(out, updatecover.HostID{Name: h.Name, ZabbixName: h.ZabbixName, IPs: h.IPs})
			}
			return out, nil
		},
	}
	if gitSrc {
		o.Source, o.TemplateID = nil, 0
		o.Git, o.GitInventories, o.GitLimit = repo, u.GitInventories, u.GitLimit
		o.Report = func(ctx context.Context, errText string) {
			if err := st.SaveCoverageGit(ctx, errText); err != nil {
				log.Warn("update coverage: saving the Git source state failed", "err", err)
			}
		}
	}
	chk := updatecover.New(o)
	goJob(ctx, "update-coverage", chk.Run)
	log.Info("update coverage check on", "source", map[bool]string{true: "git", false: "semaphore"}[gitSrc], "template_id", u.TemplateID,
		"git_inventories", len(u.GitInventories), "refresh", u.Refresh.Duration.String())
	return chk, nil
}

// tenantIDs are the ids the per-tenant status endpoint answers for.
func tenantIDs(cfg *config.Config) []string {
	ts := cfg.EffectiveTenants()
	if len(ts) == 0 {
		return nil // nil, not an empty list
	}
	ids := make([]string, 0, len(ts))
	for _, t := range ts {
		ids = append(ids, t.ID)
	}
	return ids
}

// loadConfig loads the config file. It refuses the default path when only the pre-rename
// /etc/patchwarden/config.toml exists, so an old install never starts on a missing config.
func loadConfig(path string) (*config.Config, error) {
	if err := config.CheckLegacyPath(path); err != nil {
		return nil, err
	}
	return config.Load(path)
}

// tcpListenWarnings names the listeners that are plain TCP. The identity
// headers are trusted on every listener, so any local process that can reach a
// TCP port can claim any identity; a unix socket (mode 0600/0660) is the
// recommended transport.
func tcpListenWarnings(cfg *config.Config) []string {
	var out []string
	check := func(name, addr string) {
		if addr != "" && !strings.HasPrefix(addr, "unix:") {
			out = append(out, name+" is a TCP address: identity headers are trusted, so any local process that can connect can act as any user; use a unix: socket (see config.example.toml); allow_tcp_listen = true is for a lab only")
		}
	}
	check("listen", cfg.Listen)
	check("status_listen", cfg.StatusListen)
	if cfg.MCP.Enabled {
		check("mcp.listen", cfg.MCP.Listen)
	}
	return out
}

// assetHosts maps the Zabbix host of every asset with a version item to the asset id.
func assetHosts(cfg *config.Config) map[string]string {
	m := map[string]string{}
	for _, a := range cfg.Assets {
		if a.Zabbix != nil && a.Zabbix.Host != "" {
			m[a.Zabbix.Host] = a.ID
		}
	}
	return m
}

// fanoutTargets builds one target per global notifier and one per tenant
// notifier. Each gets its own Fanout of one notifier (separate cursor and
// backoff, so one failing target never delays the others); mk wraps it in the
// target type of the caller. Global targets come first and have tenant "".
func fanoutTargets[T any](fan notify.Fanout, tns []config.TenantNotifier, mk func(name, tenant string, s notify.Fanout) T) []T {
	var out []T
	for _, t := range fan.Targets {
		out = append(out, mk(t.Name(), "", notify.Fanout{Targets: []notify.Notifier{t}, Link: fan.Link}))
	}
	for _, t := range tns {
		out = append(out, mk(t.Notifier.Name(), t.Tenant, notify.Fanout{Targets: []notify.Notifier{t.Notifier}, Link: fan.Link}))
	}
	return out
}
