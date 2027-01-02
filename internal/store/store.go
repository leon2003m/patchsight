// Package store is the SQLite persistence layer: inventory snapshot,
// approvals and the hash-chained audit log.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver

	"patchsight/internal/agentbundle"
	"patchsight/internal/cryptopolicy"
	"patchsight/internal/inventory"
	"patchsight/internal/logonce"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps the database. Safe for concurrent use.
type Store struct {
	db  *sql.DB
	now func() time.Time
	// analysisOnly: no approval path exists (semaphore disabled), so an open
	// proposal is closed as verified_fixed by a clean newer scan.
	analysisOnly bool
	// path is the database file (for OpenReadPool).
	path string
	// stmts are the kept prepared statements of db (stmtcache.go), shared by copies.
	stmts *stmtCache
	// migrationsApplied is how many migrations the opening of this store applied.
	migrationsApplied int
	// reader is the read pool opened by OpenReadPool; the startup setters copy
	// their value to it.
	reader *Store
	// memo keeps the answers of the large history reads for a short time (pagememo.go); nil = off.
	memo *pageMemo
	// advisories is the GitHub advisory mapping (see SetAdvisoryPolicy).
	advisories AdvisoryPolicy
	// imageProxies is [images] proxies (SetImageProxies, upstream_wait.go).
	imageProxies map[string]string
	// upstream: what SyncUpstreamWait remembers. Shared by copies.
	upstream    *upstreamState
	histCheck   *histCheckState // shared by copies; result of the last VerifyHistory (RecordHistoryCheck)
	auditFailed *atomic.Bool    // shared by copies; the recorded chain check failed (SetAuditVerified)
	// auditKey keys the audit chain (see SetAuditKey); nil = unkeyed.
	auditKey []byte
	// assessExpiry is the default expiry of an assessment (0 = DefaultAssessExpiry).
	assessExpiry time.Duration
	// vexOn and vexEPSS: maintainer VEX lowers image findings (see SetVEX).
	vexOn   bool
	vexEPSS float64
	// parkDays: a finding with no fix for more than this many days is parked (0 = off, see park.go).
	parkDays int
	// rankChanged is the hook of SetRankChangedHook (shared by copies).
	rankChanged *atomic.Pointer[func()]
	// combos holds the sets of tenants that wait for the writer (package_combo.go); owner is the writer a read pool belongs to.
	combos *comboState
	owner  *Store
	// fakeClock: SetClock was called (tests); the park cutoff of the views is then exact (parkCutoffKept).
	fakeClock bool
	// thirdOn: no-fix findings of third-party repository packages are lowered (see thirdparty.go).
	thirdOn bool
	// hist: patch history options (see SetHistory, history.go).
	hist HistoryOptions
	// txq, when set, makes the read helpers (q) run inside that write
	// transaction: the host rollup is computed in the transaction that changed
	// its inputs (a shallow copy of the Store, see rollup.go).
	txq querier
	// funnelWait is true while funnel_units is not valid (stale after an upgrade and not yet
	// built, OpenLazy): the funnel is then computed from the groups. Shared with the read pool.
	funnelWait *atomic.Bool
	lazy       bool // OpenLazy: the catch-up work waits for FinishStartup
	// cryptoPolicy rates the crypto observations (nil = the default policy, see crypto.go).
	cryptoPolicy *cryptopolicy.Policy
	// hdr, hdrOn and hdrW: the stored header of /vulns and /fix (header_store.go). hdrW is the writer of a read pool.
	hdr   *hdrState
	hdrOn bool
	hdrW  *Store
}

// funnelStale reports that funnel_units must not be read yet.
func (s *Store) funnelStale() bool { return s.funnelWait != nil && s.funnelWait.Load() }

// FinishStartup does the catch-up work that OpenLazy left: it builds funnel_units when they are
// stale (with the EPSS floor SetVEX set) and runs PRAGMA optimize. Call it once, in a goroutine,
// after the setters and the read pool; it needs the write connection, so a caller that must not
// wait for it starts it last.
func (s *Store) FinishStartup(ctx context.Context) error {
	if err := s.ensureFunnelUnitsNow(ctx); err != nil {
		return err
	}
	s.funnelWait.Store(false)
	s.Optimize(ctx)
	return nil
}

// querier is what the read helpers need from a connection: the pool or a
// transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// q is the connection the read helpers use: the open write transaction of a
// rollup refresh, else the pool.
func (s *Store) q() querier {
	if s.txq != nil {
		return s.txq
	}
	return s.db
}

// SetAnalysisOnly switches the proposal state machine to analysis-only mode
// (see SyncProposals). Call it once at startup.
func (s *Store) SetAnalysisOnly(v bool) {
	s.analysisOnly = v
	if s.reader != nil {
		s.reader.analysisOnly = v
	}
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) { return openWith(path, false) }

// OpenLazy is Open for the program: what a start only needs to catch up (building funnel_units
// after an upgrade, PRAGMA optimize) is not done here but in FinishStartup, which the caller runs
// in the background once it serves. Until it is done the pages compute the funnel from the
// groups (funnel_units_live.go), so every answer stays correct.
func OpenLazy(path string) (*Store, error) { return openWith(path, true) }

// TestProdSQLiteEnv set to any value makes a test binary open SQLite with the production
// journal and sync settings, for tests that need the WAL files or real timings.
const TestProdSQLiteEnv = "PW_TEST_PROD_SQLITE"

// fastTestIO reports whether to open throw-away test databases without fsyncs and WAL
// (saves ~100 GB/day of SSD wear in make check). Only a test binary can report true.
func fastTestIO() bool { return testing.Testing() && os.Getenv(TestProdSQLiteEnv) == "" }

func openWith(path string, lazy bool) (*Store, error) {
	if !lazy {
		seedFromTestTemplate(path)
	}
	return openMigrate(path, lazy)
}

func openMigrate(path string, lazy bool) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	if fastTestIO() {
		q.Add("_pragma", "journal_mode(MEMORY)")
		q.Add("_pragma", "synchronous(OFF)")
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		// synchronous stays at the default FULL (durability over speed, owner decision).
	}
	q.Add("_pragma", "cache_size(-"+strconv.Itoa(writerCacheKiB(dbFileSize(path)))+")")
	q.Add("_pragma", "mmap_size("+strconv.Itoa(mmapBytes(dbFileSize(path)))+")")
	q.Add("_pragma", "wal_autocheckpoint("+walCheckpointPages()+")")
	// Caps the WAL file left behind by a big transaction: after a full checkpoint
	// the next commit resets the WAL and truncates it to this size.
	q.Add("_pragma", "journal_size_limit("+strconv.Itoa(journalSizeLimit)+")")
	q.Add("_pragma", "analysis_limit(1000)") // keeps PRAGMA optimize cheap on big tables
	// Create the file private before SQLite does (it would use the umask); the
	// -wal and -shm files copy the mode of the database file.
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil { // #nosec G304 -- operator-configured database path
		_ = f.Close()
	}
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// One connection: serializes writers, which keeps the audit chain simple.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, stmts: &stmtCache{}, now: time.Now, path: path, auditFailed: new(atomic.Bool), histCheck: new(histCheckState), funnelWait: new(atomic.Bool), rankChanged: new(atomic.Pointer[func()]), combos: &comboState{pending: map[string]bool{}}, lazy: lazy, hdr: newHdrState(), upstream: newUpstreamState()}
	s.SetHistory(HistoryOptions{}) // the defaults, so a store used without SetHistory has a sane retention window
	step := startupStep()
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("migrate")
	if err := s.noteExpectedBundle(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.ensureVulnSummary(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("ensureVulnSummary")
	if err := s.ensurePackageStats(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("ensurePackageStats")
	if err := s.ensurePackageVuln(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("ensurePackageVuln")
	if err := s.ensurePackageScopeStats(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("ensurePackageScopeStats")
	if err := s.ensureSystemContainerProposals(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	step("ensureSystemContainerProposals")
	if !lazy {
		s.Optimize(context.Background())
		step("optimize")
	}
	// The file may have been created or grown by the migrations just now: size the
	// writer's cache again (the single connection keeps the setting).
	// best effort: a failed resize only leaves the smaller cache of the open
	_, _ = db.ExecContext(context.Background(), "PRAGMA cache_size=-"+strconv.Itoa(writerCacheKiB(dbFileSize(path))))
	securePerms(path)
	return s, nil
}

// StartupTrace, when set, receives the name and the duration of each step of Open (the
// migrations, each ensure* check, PRAGMA optimize). Tests and benchmarks use it to find
// what a start does; it is nil in the program.
var StartupTrace func(step string, d time.Duration)

func startupStep() func(string) {
	t := time.Now()
	return func(name string) {
		if f := StartupTrace; f != nil {
			f(name, time.Since(t))
		}
		t = time.Now()
	}
}

// securePerms makes the database and its -wal/-shm files owner-only (0600),
// also for files created by an older version under a permissive umask.
func securePerms(path string) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(path + suffix); err == nil && fi.Mode().Perm() != 0o600 {
			_ = os.Chmod(path+suffix, 0o600)
		}
	}
}

// Page cache and memory map of the connections. The writer has one connection
// (big snapshot transactions), the read pool several, so its cache is smaller.
// Pages are only allocated when touched, but a cache that is far bigger than the
// database only ever fills up with it, so the sizes follow the DB file: a quarter
// of it for the writer, a sixteenth per read connection, between a floor and the
// ceilings below (the former fixed values). Measured: a cold 70 ms scan of the
// package tables drops to 2-16 ms with a warm cache and mmap. PW_SQLITE_WRITER_CACHE_MB,
// PW_SQLITE_READER_CACHE_MB and PW_SQLITE_MMAP_MB override the computed values.
const (
	writerCacheMaxKiB = 256 * 1024
	writerCacheMinKiB = 32 * 1024
	readerCacheMaxKiB = 64 * 1024
	readerCacheMinKiB = 8 * 1024
	mmapMaxBytes      = 2 << 30
	mmapMinBytes      = 256 << 20
)

// walCheckpointPages is the WAL size in pages after which a commit checkpoints.
// SQLite's default (1000 pages, 4 MB) checkpoints after almost every large
// transaction, so a page that every image scan dirties (the summary rows of the
// CVEs) is written to the WAL and again to the database each time. A longer WAL
// lets the checkpoint copy each page once per many commits: the generation of the
// 300k scale fleet wrote 6.4 GB with the default and 4.3 GB with this value, and
// its commits took a third of the time. The cost is a WAL of up to about 100 MB.
// Durability is unchanged (synchronous stays FULL). PW_SQLITE_WAL_PAGES overrides it.
func walCheckpointPages() string {
	if v := os.Getenv("PW_SQLITE_WAL_PAGES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return v
		}
	}
	return "25000"
}

// dbFileSize is the size of the database file (0 when it does not exist yet).
func dbFileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func clampInt64(v, lo, hi int64) int64 { return max(lo, min(hi, v)) }

// envMB reads a size override in MiB, 0 when unset or invalid.
func envMB(name string) int64 {
	n, err := strconv.ParseInt(os.Getenv(name), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// writerCacheKiB is the writer's page cache for a database file of size bytes.
func writerCacheKiB(size int64) int {
	if mb := envMB("PW_SQLITE_WRITER_CACHE_MB"); mb > 0 {
		return int(mb * 1024)
	}
	return int(clampInt64(size/4/1024, writerCacheMinKiB, writerCacheMaxKiB))
}

// readerCacheKiB is the page cache of each read-pool connection.
func readerCacheKiB(size int64) int {
	if mb := envMB("PW_SQLITE_READER_CACHE_MB"); mb > 0 {
		return int(mb * 1024)
	}
	return int(clampInt64(size/16/1024, readerCacheMinKiB, readerCacheMaxKiB))
}

// mmapBytes is the memory map size: twice the file (it grows), within the bounds.
func mmapBytes(size int64) int {
	if mb := envMB("PW_SQLITE_MMAP_MB"); mb > 0 {
		return int(mb << 20)
	}
	return int(clampInt64(size*2, mmapMinBytes, mmapMaxBytes))
}

// journalSizeLimit is the WAL size in bytes the file is cut back to once it was
// checkpointed completely (256 MB, as docs/SCALE-DESIGN.md proposes).
const journalSizeLimit = 256 << 20

// Checkpoint copies the WAL into the database file without blocking anybody. It
// is PASSIVE on purpose: TRUNCATE would take the writer lock and wait (up to the
// busy timeout) for every open reader, so it could stall the UI and SaveScan
// behind a long read, and it can fail with SQLITE_BUSY. PASSIVE never waits and
// never fails because of readers; once it has checkpointed the whole log, the
// next write restarts the WAL at its beginning and journal_size_limit cuts the
// file back. It runs after the collector cycle and the scanner pass, so the big
// transactions' WAL is folded back before the next cycle. A failure does not stop
// anything (it only keeps the file small), but it is logged once while it lasts,
// so a growing WAL has a visible cause.
func (s *Store) Checkpoint(ctx context.Context) {
	maintLog(&checkpointWarn, "wal checkpoint failed; the WAL may grow", "wal_checkpoint",
		func() error { _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`); return err })
}

// Optimize runs PRAGMA optimize: it analyzes only the tables whose statistics
// are missing or out of date (bounded by analysis_limit), so the planner has
// sqlite_stat1/4 after a migration or a big snapshot. Errors are ignored: the
// statistics only steer plans, never results; a failure is logged once while it lasts.
func (s *Store) Optimize(ctx context.Context) {
	maintLog(&optimizeWarn, "pragma optimize failed; planner statistics may be out of date", "optimize",
		func() error { _, err := s.db.ExecContext(ctx, `PRAGMA optimize`); return err })
}

// maintLogger and the trackers: a maintenance statement that fails on every run
// (disk full, a stuck reader) warns once, logs at debug while it lasts, and says
// so when it works again.
var (
	maintLogger    = slog.Default
	checkpointWarn logonce.Tracker
	optimizeWarn   logonce.Tracker
)

func maintLog(t *logonce.Tracker, msg, key string, run func() error) {
	if err := run(); err != nil {
		t.Warn(maintLogger(), key, msg, "err", err)
		return
	}
	t.EndCycle(maintLogger())
}

// ThrowAway makes the database fast and unsafe: no sync, journal in memory. Only for
// generated test databases (pw-scalegen) that can be built again.
func (s *Store) ThrowAway() {
	// best effort, and the signature has no context (callers are generators that rebuild a failed database)
	_, _ = s.db.ExecContext(context.Background(), `PRAGMA synchronous=OFF`)
	_, _ = s.db.ExecContext(context.Background(), `PRAGMA journal_mode=MEMORY`)
}

// Close closes the database.
func (s *Store) Close() error {
	s.WaitHeaderBuilds()
	closeRowCols(s.path)
	return s.db.Close()
}

// MigrationLog, if set (the program sets it), gets one INFO line per migration
// that a start applies and one summary line. Nil = silent (tests).
var MigrationLog *slog.Logger

// MigrationsApplied is how many migrations the start that opened this store applied.
func (s *Store) MigrationsApplied() int { return s.migrationsApplied }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if err := s.refuseNewerSchema(ctx, names); err != nil {
		return err
	}
	applied, last := 0, ""
	for _, name := range names {
		var n int
		if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE name=?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		began := time.Now()
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name, applied_at) VALUES (?,?)`,
			name, s.ts()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		applied, last = applied+1, name
		if MigrationLog != nil {
			MigrationLog.Info("database migration applied", "name", name, "took", time.Since(began).Round(time.Millisecond))
		}
	}
	s.migrationsApplied = applied
	if MigrationLog != nil && applied > 0 {
		MigrationLog.Info("database migrated", "applied", applied, "latest", last)
	}
	return nil
}

// refuseNewerSchema stops an older binary from running on a database that a
// newer version has migrated (a rollback without restoring the backup): the
// migrations are forward-only, and that combination is untested.
func (s *Store) refuseNewerSchema(ctx context.Context, known []string) error {
	k := make(map[string]bool, len(known))
	for _, n := range known {
		k[n] = true
	}
	rows, err := s.q().QueryContext(ctx, `SELECT name FROM schema_migrations WHERE name LIKE '%.sql'`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var unknown []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		if !k[n] {
			unknown = append(unknown, n)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("the database was migrated by a newer version (%s): run that version, or restore the backup taken before the update (RUNBOOK section 13)", strings.Join(unknown, ", "))
	}
	return nil
}

func (s *Store) ts() string { return s.now().UTC().Format(time.RFC3339Nano) }

// RootHelperUnknown is the stored root helper state of a host that had the helper on and sends no readable
// unmanaged files list now.
const RootHelperUnknown = "unknown"

// HostSnapshot is the parsed inventory of one host.
type HostSnapshot struct {
	Name     string
	ZabbixID string
	// ZabbixName is the Zabbix technical name, set only when it differs from Name.
	ZabbixName string
	// TenantID is the tenant the host was assigned to, "" = none (NULL).
	// Ambiguous marks the none caused by several matching tenants. SourceID is
	// the inventory source, "" = "default".
	TenantID       string
	Ambiguous      bool
	SourceID       string
	RebootRequired *bool // nil = unknown
	// VirtContainer is the container type the host reported (one of
	// inventory.ContainerTypes), "none" (reported: not a container) or "" =
	// unknown. Only a container type marks the host's kernel packages.
	VirtContainer string
	// VirtMachine is the machine type the host reported (one of
	// inventory.MachineTypes = a virtual machine), "none" (reported: physical
	// hardware) or "" = unknown. It only feeds the machine type filter and lists.
	VirtMachine string
	// AgentBundle is the fingerprint of the agent scripts the host reported, "" = none (old bundle or no
	// fresh value). A host that delivers fresh data is "agent scripts outdated" unless it equals agentbundle.Expected.
	AgentBundle string
	// AgentBundleAt is the Zabbix clock of that value, zero when AgentBundle is "".
	AgentBundleAt time.Time
	// NoAgentItems is true when Zabbix delivered no PatchSight item (patchsight.*) for the host: the template is not linked
	// (rollout state template-missing).
	NoAgentItems bool
	Rejected     int
	// Truncated lists the item keys whose value was probably cut off by the
	// Zabbix text limit. Their part of the inventory is unknown, not empty.
	Truncated []string
	// Stale lists the checked item keys whose value is too old, dated in the
	// future, unsupported or missing. Their part is not covered.
	Stale      []string
	OS         inventory.OS
	Packages   []inventory.Package
	PackagesAt time.Time // when Zabbix recorded the package list; zero = unknown
	// ItemClocks are the Zabbix clocks of the other checked items that were
	// applied; the read-time age check (ageStale) needs them.
	ItemClocks map[string]time.Time
	Upgradable []inventory.Upgradable
	Containers []inventory.Container
	// ContainersKnown: the docker item was delivered and valid (an empty
	// Containers then means "no containers", otherwise it means unknown).
	ContainersKnown bool
	// DockerGap: the containers are not covered on purpose (inventory.ContainerGap), "" = no such gap.
	// DockerGapUsers: the users without a rootless Podman snapshot, comma separated.
	DockerGap, DockerGapUsers string
	// RootHelper: the state of the optional root helper as the agent saw it (inventory.Result.RootHelper), "" = off
	// or not reported.
	RootHelper string
	// RootHelperAt is the Zabbix clock of the value that reported RootHelper (zero = unknown).
	RootHelperAt time.Time
	// Software the CVE scan does not cover. nil = the item was missing,
	// unsupported or rejected, i.e. unknown (not "none found").
	Origin *inventory.Origins
	Files  *inventory.Result[string]
	Procs  *inventory.Result[string]
	// Python and npm packages (inventory.ParseLang). nil = unknown.
	Lang *inventory.LangScan
	// Unreadable lists the paths the agent helpers could not read (no permission). Not scanned, never clean.
	Unreadable []UnreadablePath
	// Cuts: why each item in Truncated is incomplete.
	Cuts []ItemCut
	// SandboxedOn: the sandboxed inventory is switched on ([sandboxed] enabled). Sandboxed is the list of snaps,
	// flatpaks and AppImages (inventory.ParseSandboxed); nil with SandboxedOn = unknown (not "none found").
	// With SandboxedOn false the source is not part of coverage.
	SandboxedOn bool
	Sandboxed   *inventory.SandboxedScan
	// IPs are the valid addresses of the host's Zabbix interfaces (canonical
	// text form); empty = none known.
	IPs []string
}

// Coverage states of one source. Unknown is the zero state of a host.
const (
	StateUnknown  = "unknown"
	StateOK       = "ok"
	StateNoDistro = "no-distro" // origin only: no Debian/Ubuntu archive configured
	// StateNotCovered is a docker_state only: the containers cannot be listed by design (Coverage.DockerGap).
	StateNotCovered = "not-covered"
	// StateOSUnsupported is a host summary state only: the OS of the host has no package list or advisory
	// support in PatchSight. The host is not covered, which is never clean.
	StateOSUnsupported = "os-unsupported"
)

// ReplaceSnapshot atomically replaces the stored inventory with the given
// hosts. Hosts not in the list are removed. The list of hosts without
// PatchSight items is not touched (see ReplaceInventory).
func (s *Store) ReplaceSnapshot(ctx context.Context, hosts []HostSnapshot) error {
	return s.replaceSnapshot(ctx, hosts, nil)
}

// ReplaceInventory is ReplaceSnapshot together with ReplaceUninventoried in one
// transaction: a host that moves from one list to the other is never in neither.
func (s *Store) ReplaceInventory(ctx context.Context, hosts []HostSnapshot, uninv []UninvHost) error {
	return s.replaceSnapshot(ctx, hosts, func(tx *sql.Tx) error { return replaceUninventoriedTx(ctx, tx, uninv) })
}

// replaceSnapshot is ReplaceSnapshot; also (may be nil) writes in the same transaction.
func (s *Store) replaceSnapshot(ctx context.Context, hosts []HostSnapshot, also func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	before, err := loadSnapshotState(ctx, tx)
	if err != nil {
		return err
	}
	if hosts, err = s.carryStaleContainers(ctx, tx, hosts); err != nil {
		return err
	}
	oldHash, err := queryAllTx(ctx, tx, `SELECT host, inv_hash FROM host_rollup WHERE inv_hash<>''`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	if err != nil {
		return err
	}
	histAt := s.histNow()
	hd, err := s.histSyncHosts(ctx, tx, hosts, histAt) // patch history: dimensions (history.go)
	if err != nil {
		return err
	}
	if err := s.histSyncDigests(ctx, tx, hosts, histAt); err != nil {
		return err
	}
	if err := s.histOnSnapshot(ctx, tx, hd); err != nil { // old rows are still there
		return err
	}
	bind, err := bindingCandidates(ctx, tx, hosts) // host binding (hostbind.go)
	if err != nil {
		return err
	}
	// A host that had the root helper switched on and sends no usable unmanaged files list now (item unsupported,
	// missing or rejected) keeps its place in `patchsight doctor` as "unknown", never silently as "off".
	oldHelper, err := queryAllTx(ctx, tx, `SELECT name, root_helper_at FROM hosts WHERE root_helper<>''`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	if err != nil {
		return err
	}
	prevHelper := make(map[string]string, len(oldHelper))
	for _, o := range oldHelper {
		prevHelper[o[0]] = o[1]
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hosts`); err != nil { // cascades
		return err
	}
	now := s.ts()
	unassigned, ambiguous := 0, 0
	for _, h := range hosts {
		var tenant any
		switch {
		case h.TenantID != "":
			tenant = h.TenantID
		case h.Ambiguous:
			ambiguous++
		default:
			unassigned++
		}
		source := h.SourceID
		if source == "" {
			source = "default"
		}
		var reboot any
		if h.RebootRequired != nil {
			reboot = *h.RebootRequired
		}
		pkgsAt := ""
		if !h.PackagesAt.IsZero() {
			pkgsAt = h.PackagesAt.UTC().Format(time.RFC3339Nano)
		}
		bundleAt := ""
		if !h.AgentBundleAt.IsZero() {
			bundleAt = h.AgentBundleAt.UTC().Format(time.RFC3339Nano)
		}
		rootHelperAt := ""
		if !h.RootHelperAt.IsZero() {
			rootHelperAt = h.RootHelperAt.UTC().Format(time.RFC3339Nano)
		}
		if at, had := prevHelper[h.Name]; had && h.RootHelper == "" && h.Files == nil {
			h.RootHelper, rootHelperAt = RootHelperUnknown, at
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO hosts(name, zabbix_id, zabbix_name, reboot_required, rejected_lines, updated_at, os_id, os_version, os_pretty, packages_at, origin_state, files_state, procs_state, docker_state, truncated_items, stale_items, tenant_id, source_id, virt_container, virt_machine, agent_bundle, agent_bundle_at, no_agent_items, docker_gap, docker_gap_users, root_helper, root_helper_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			h.Name, h.ZabbixID, h.ZabbixName, reboot, h.Rejected, now, h.OS.ID, h.OS.Version, h.OS.Pretty, pkgsAt,
			originState(h.Origin), pathState(h.Files), pathState(h.Procs), dockerState(h), strings.Join(h.Truncated, ","), strings.Join(h.Stale, ","), tenant, source, h.VirtContainer, h.VirtMachine, h.AgentBundle, bundleAt, h.NoAgentItems, h.DockerGap, h.DockerGapUsers, h.RootHelper, rootHelperAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET inv_key=?2 WHERE name=?1`, h.Name, inventoryKey(h)); err != nil {
			return err
		}
		if h.Origin != nil {
			for _, p := range h.Origin.Packages {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO out_of_distro(host,name,version,origin,label,repo,source) VALUES (?,?,?,?,?,?,?)`,
					h.Name, p.Name, p.Version, p.Origin, p.Label, p.Repo, SourceName(p.Origin, p.Label, p.Repo)); err != nil {
					return err
				}
			}
		}
		if err := saveLangTx(ctx, tx, h); err != nil {
			return err
		}
		if err := saveSandboxedTx(ctx, tx, h); err != nil {
			return err
		}
		for k, at := range h.ItemClocks {
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_item_clocks(host,item,at) VALUES (?,?,?)`,
				h.Name, k, at.UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		for _, ip := range h.IPs {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_ips(host,ip) VALUES (?,?)`, h.Name, ip); err != nil {
				return err
			}
		}
		for kind, r := range map[string]*inventory.Result[string]{"file": h.Files, "process": h.Procs} {
			if r == nil {
				continue
			}
			for _, path := range r.Items {
				// only a file can have a class; the agent classifies the paths of the files item
				class := ""
				if kind == "file" {
					class = r.Classes[path]
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO unmanaged(host,kind,path,class) VALUES (?,?,?,?)`, h.Name, kind, path, class); err != nil {
					return err
				}
			}
		}
		if err := insertUnreadable(ctx, tx, h.Name, h.Unreadable); err != nil {
			return err
		}
		if err := insertCuts(ctx, tx, h.Name, h.Cuts); err != nil {
			return err
		}
		for _, p := range h.Packages {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO packages(host,name,version,arch,source_name,source_version) VALUES (?,?,?,?,?,?)`,
				h.Name, p.Name, p.Version, p.Arch, p.SourceName, p.SourceVersion); err != nil {
				return err
			}
		}
		for _, u := range h.Upgradable {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO upgradable(host,name,current_ver,candidate,origin_suite) VALUES (?,?,?,?,?)`,
				h.Name, u.Name, u.Current, u.Candidate, u.OriginSuite); err != nil {
				return err
			}
		}
		for _, c := range h.Containers {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO containers(host,name,image_ref,image_digest,compose_project,state,scan_ref,skip_reason,compose_working_dir,compose_config_files,stale_since,registry_digest,registry_ref,image_source,image_repo,image_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				h.Name, c.Name, c.ImageRef, c.ImageDigest, c.ComposeProject, c.State, c.ScanRef, c.SkipReason, c.ComposeWorkingDir, c.ComposeConfigFiles, c.StaleSince, c.RegistryDigest, c.RegistryRef, c.ImageSource, ImageRepo(c.ImageRef), c.ImageVersion); err != nil {
				return err
			}
		}
	}
	if err := markRefOK(ctx, tx); err != nil { // which containers count (images.go)
		return err
	}
	if err := s.refreshInferredFixes(ctx, tx, nil); err != nil { // apt candidates may have changed (inferfix.go)
		return err
	}
	if err := refreshHostPkgStats(ctx, tx, ""); err != nil {
		return err
	}
	if err := s.refreshSnapshotSummary(ctx, tx, before); err != nil {
		return err
	}
	if err := s.refreshFunnelPickOrders(ctx, tx); err != nil { // a host with another OS picks its versions by another order
		return err
	}
	if err := s.refreshRollupsAfterSnapshot(ctx, tx, hosts, oldHash); err != nil {
		return err
	}
	// A name that a different Zabbix host now uses does not inherit the decisions
	// of the old host: they move to a retired name, the rollups lose them.
	if replaced, err := s.retireForeignRowsTx(ctx, tx, bind); err != nil {
		return err
	} else if len(replaced) > 0 {
		if err := s.refreshRollups(ctx, tx, replaced, partAll); err != nil {
			return err
		}
	}
	if err := s.refreshPackageStats(ctx, tx); err != nil {
		return err
	}
	if err := s.refreshPackageScopeStats(ctx, tx, packageDigests(hosts)); err != nil {
		return err
	}
	if err := s.notePkgVulnHostChanges(ctx, tx, before); err != nil {
		return err
	}
	if err := s.refreshPackageVuln(ctx, tx); err != nil {
		return err
	}
	rankBumped, err := noteSnapshotRankTx(ctx, tx, hosts) // stored proposal ranks (proposal_rank.go)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO refresh_state(id, unassigned_count, ambiguous_count) VALUES (1,?,?)
ON CONFLICT(id) DO UPDATE SET unassigned_count=excluded.unassigned_count, ambiguous_count=excluded.ambiguous_count`,
		unassigned, ambiguous); err != nil {
		return err
	}
	if also != nil {
		if err := also(tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if rankBumped {
		s.rankChangedNow()
	}
	s.Optimize(ctx) // cheap when the statistics are current
	return nil
}

func originState(o *inventory.Origins) string {
	switch {
	case o == nil:
		return StateUnknown
	case !o.Known:
		return StateNoDistro
	}
	return StateOK
}

func dockerState(h HostSnapshot) string {
	switch {
	case h.ContainersKnown:
		return StateOK
	case h.DockerGap != "":
		return StateNotCovered
	}
	return StateUnknown
}

func pathState(r *inventory.Result[string]) string {
	if r == nil {
		return StateUnknown
	}
	return StateOK
}

// Coverage says what the CVE scan does not cover on a host. Each count is
// only meaningful if the matching state is StateOK; anything else is unknown
// and must not be shown as zero. ContainersNotScanned counts containers that
// have no successful image scan (skipped, pending or failed).
type Coverage struct {
	OriginState, FilesState, ProcsState, DockerState string
	// DockerGap is the gap code when DockerState is StateNotCovered. DockerGapUsers: see HostSnapshot.
	DockerGap, DockerGapUsers                   string
	OutOfDistro, UnmanagedFiles, UnmanagedProcs int
	ContainersNotScanned                        int
	// LangState is the state of the language package inventory;
	// Apps counts detected PHP applications (composer root packages) and the
	// "not scanned" markers of lockfiles that could not be read (cargo, golang,
	// maven). They always count as not covered: no confirmed advisory source or
	// no readable list, so findings may be incomplete and none does not mean clean.
	LangState string
	Apps      int
	// SandboxedState is the state of the snap/flatpak/AppImage inventory: off (feature off, not part of
	// coverage), unknown (no current list) or ok. Sandboxed counts the applications of an ok list; none has a
	// product match, so they all count as not covered.
	SandboxedState string
	Sandboxed      int
	// TruncatedItems are the item keys whose Zabbix value was probably cut
	// off at the text limit; what they carry is unknown, not clean.
	TruncatedItems []string
	// StaleItems are the checked item keys whose value is too old,
	// unsupported or missing; what they carry is not current.
	StaleItems []string
	// ScanLimits are the fixed reasons (Limit*) why the last successful OS
	// scan could not judge everything, plus lang-truncated: the scan ran, but
	// "no findings" does not mean clean.
	ScanLimits []string
	// AptNotReported is set by the host list when the host has no usable apt update data.
	AptNotReported bool
	// ProgramsPending counts detected or confirmed programs whose NVD match is not complete (programsPending).
	ProgramsPending int
}

// scanLimitsSQL selects the scan limits of a host row h as one comma separated
// string: those recorded by the last successful scan, plus lang-truncated when
// the host cut its language list at the cap.
const scanLimitsSQL = `trim(COALESCE((SELECT limits FROM scan_state WHERE host=h.name),'')
  || CASE WHEN h.lang_state='ok' AND h.lang_truncated=1 THEN ',` + LimitLangTruncated + `' ELSE '' END
  || CASE WHEN EXISTS (SELECT 1 FROM scan_state so WHERE so.host=h.name AND so.last_ok_at<>'' AND (so.inv_key<>h.inv_key OR so.zabbix_id<>h.zabbix_id))
     THEN ',` + LimitScanOutdated + `' ELSE '' END, ',')`

// langOutdated reports whether the known language list of a host is too old (or from the future, or undated) to prove
// anything now.
func langOutdated(state, at string, now time.Time) bool {
	if state != StateOK {
		return false // unknown already
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	return err != nil || now.Sub(t) > MaxItemAge || t.Sub(now) > FutureTolerance
}

// splitItems turns the stored comma separated item list back into a slice.
// MaxItemAge is how old the newest Zabbix value of a checked item (dpkg,
// apt upgradable, reboot flag, OS release and the coverage items) may be. The items run hourly; a
// value older than this means the agent or the item is broken, and the part
// of the inventory behind it is not covered, never current. The collector
// applies it to every item when it ingests a value. At read time (status API
// and UI) it is applied again to every checked item (their stored clocks), and
// an item that fails it is stale: a host whose data stopped being refreshed
// turns unknown even if the inventory refresh itself keeps succeeding.
const MaxItemAge = 24 * time.Hour

// FutureTolerance is how far ahead of our clock an item value may be dated.
const FutureTolerance = time.Hour

// keyPackages is the Zabbix item key of the package list (collector.KeyDpkg).
const keyPackages = "patchsight.dpkg"

// ageStale adds every checked item whose data is out of range at now to stale:
// older than MaxItemAge or dated beyond FutureTolerance. The package list uses
// packages_at, the Zabbix clock of the package list; the other items use their
// stored clocks, a comma separated list of key=time.
//
// The host updated_at (third argument) is deliberately NOT a fallback for a missing or
// unparsable packages_at. updated_at is the time PatchSight last rewrote the host row;
// every sync sets it, so it moves on each run even when Zabbix keeps serving an old package
// list of a host that is down. Using it would show that old list as fresh. A package list
// without a usable Zabbix clock is stale (unknown), never current (same rule as reportedAt).
// The argument is kept so the callers need no change.
func ageStale(stale []string, packagesAt, _, clocks string, now time.Time) []string {
	out := func(at time.Time) bool { d := now.Sub(at); return d > MaxItemAge || d < -FutureTolerance }
	at, err := time.Parse(time.RFC3339Nano, packagesAt)
	if err != nil || out(at) { // no usable timestamp: unknown
		stale = appendKey(stale, keyPackages)
	}
	for _, kv := range splitItems(clocks) {
		k, v, _ := strings.Cut(kv, "=")
		if at, err := time.Parse(time.RFC3339Nano, v); err != nil || out(at) {
			stale = appendKey(stale, k)
		}
	}
	return stale
}

// ReportedAt is the time the host last reported to Zabbix: the newest Zabbix clock
// of the package list (packagesAt) and of the checked items (clocks, key=time list),
// RFC3339Nano UTC. Zabbix keeps serving the last values of a host that is down, so
// this is the time the data was recorded, never the time PatchSight synced it.
// "" = no usable clock: unknown (the sync time is deliberately not a fallback).
func reportedAt(packagesAt, clocks string) string {
	var best time.Time
	take := func(v string) {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil && t.After(best) {
			best = t
		}
	}
	take(packagesAt)
	for _, kv := range splitItems(clocks) {
		_, v, _ := strings.Cut(kv, "=")
		take(v)
	}
	if best.IsZero() {
		return ""
	}
	return best.UTC().Format(time.RFC3339Nano)
}

// agentOutdated is the agent drift rule: the bundle is not current AND the host delivers data now.
// A host delivers data when its newest Zabbix clock (the package list or any checked item, the same
// clocks as ReportedAt) is within MaxItemAge (and not dated beyond FutureTolerance). A host that is
// switched off or unreachable has no fresh item: it is shown as stale elsewhere, never as drift.
// A host with a fresh package list and no (or an old, unsupported, invalid) bundle value is outdated:
// an old agent without pw-bundle.sh.
func agentOutdated(bundle, packagesAt, clocks string, now time.Time) bool {
	if agentbundle.Current(bundle) {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, reportedAt(packagesAt, scriptClocks(clocks)))
	if err != nil {
		return false
	}
	d := now.Sub(t)
	return d <= MaxItemAge && d >= -FutureTolerance
}

// scriptClocks keeps the clocks of PatchSight's own items (patchsight.*) from a key=time list. The built-in Zabbix
// OS item (system.sw.os.get) works without the agent scripts, so its clock is no sign that the scripts run.
func scriptClocks(clocks string) string {
	var keep []string
	for _, kv := range splitItems(clocks) {
		if strings.HasPrefix(kv, "patchsight.") {
			keep = append(keep, kv)
		}
	}
	return strings.Join(keep, ",")
}

// itemClocksSQL selects the stored item clocks of host row h for ageStale.
const itemClocksSQL = `(SELECT COALESCE(group_concat(item||'='||at),'') FROM host_item_clocks WHERE host=h.name)`

func appendKey(items []string, key string) []string {
	if slices.Contains(items, key) {
		return items
	}
	return append(items, key)
}

func splitItems(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// NotCovered is the number of uncovered items among the sources that are known.
func (c Coverage) NotCovered() int {
	n := 0
	if c.OriginState == StateOK {
		n += c.OutOfDistro
	}
	if c.FilesState == StateOK {
		n += c.UnmanagedFiles
	}
	if c.ProcsState == StateOK {
		n += c.UnmanagedProcs
	}
	if c.DockerState == StateOK {
		n += c.ContainersNotScanned
	}
	if c.LangState == StateOK {
		n += c.Apps
	}
	if c.SandboxedState == StateOK {
		n += c.Sandboxed
	}
	return n + c.ProgramsPending
}

// CoverageUnknown reports whether at least one source could not be evaluated.
func (c Coverage) CoverageUnknown() bool {
	return c.OriginState != StateOK || c.FilesState != StateOK || c.ProcsState != StateOK || c.DockerState != StateOK || c.LangState != StateOK || c.SandboxedState == StateUnknown || len(c.TruncatedItems) > 0 || len(c.StaleItems) > 0 || len(c.ScanLimits) > 0
}

// HostSummary is one row of the host list.
type HostSummary struct {
	Name           string
	ZabbixName     string // Zabbix technical name when it differs from Name, else empty
	OS             inventory.OS
	RebootRequired *bool
	// VirtContainer and VirtMachine are the agent's container and machine type reports
	// (see HostSnapshot); Type() classifies them for the machine type filter.
	VirtContainer, VirtMachine string
	// AgentOutdated: the host does not run this server's agent bundle (another fingerprint, or none) and it delivers fresh data.
	// It is true exactly when Rollout is RolloutScriptsOutdated.
	AgentOutdated bool
	// Rollout is the agent rollout state (rollout.go): ok | template-missing | scripts-missing | scripts-outdated | scripts-waiting.
	Rollout    string
	Packages   int
	Upgradable int
	Containers int
	Rejected   int
	// UpdatedAt is when PatchSight last synced the host row (history snapshot time),
	// NOT when the host reported: ReportedAt is the newest Zabbix clock, "" = unknown.
	UpdatedAt, ReportedAt string
	Coverage
	// Vulnerability counts from the last scan; Scanned is false until a scan succeeded.
	Scanned bool
	// ScanFailed: the newest scan attempt failed; the numbers are from an earlier scan.
	ScanFailed                                   bool
	VulnTotal, VulnCritical, VulnHigh, VulnNoFix int
	// The VulnCritical groups split in five (see CriticalSplit); they add up to it.
	CriticalActionable, CriticalNoFix, CriticalKernelCleanup, CriticalRebootNeeded, CriticalOrphaned, CriticalThirdParty int
	// Parked groups of the host (no fix for more than Store.ParkDays days, see park.go): they are
	// part of VulnTotal, VulnCritical, VulnHigh and VulnNoFix (these stay the full counts: the
	// MCP API and the status numbers read them), but not of the five Critical* parts above.
	VulnParked, VulnParkedCritical, VulnParkedHigh int
	// ImageFindings counts the findings in the images of the host's scanned containers (one per container). Only the
	// host list fills it (HostsPageScoped); it is not part of VulnTotal.
	ImageFindings int
	// ImageTotal, ImageCritical, ImageHigh are the open findings in the images of the host's scanned
	// containers (one per container and finding, not_affected assessments taken out). ImageFixable
	// are those of them with a fixed version. They are not part of VulnTotal. ImageFixable is only
	// filled by ListHostsScoped.
	ImageTotal, ImageCritical, ImageHigh, ImageFixable int
	// StaleContainers counts the containers that are from a last known list (the host does not report a
	// container list now); ContainersStaleSince is the time the list was first missing (RFC 3339, "" = none).
	StaleContainers      int
	ContainersStaleSince string
	// IPs are the host's known interface addresses, IPv4 first (empty = unknown).
	IPs []string
	// ActNow is the act-now count of the status data (status_actnow.go), 0 for a host that was
	// never scanned. Only HostsPageScoped and StartPageScoped fill it.
	ActNow int
	// Programs counts the open CVEs of the detected programs of the host (program_findings.go). They are not part of
	// VulnTotal: every page shows them as a part of their own.
	Programs Severities
}

// CVESortKey orders the CVE column: actionable criticals first, then the CVE total.
func (h HostSummary) CVESortKey() int {
	if !h.Scanned {
		return -1
	}
	return h.CriticalActionable*1000000 + min(h.OpenTotal()+h.ImageFindings, 999999)
}

// ListHosts returns all hosts sorted by name (every tenant: not for the web UI).
func (s *Store) ListHosts(ctx context.Context) ([]HostSummary, error) {
	return s.ListHostsScoped(ctx, AllScope)
}

// ListHostsScoped returns the hosts in sc sorted by name.
func (s *Store) ListHostsScoped(ctx context.Context, sc Scope) ([]HostSummary, error) {
	rolls, err := s.rollups(ctx, sc)
	if err != nil {
		return nil, err
	}
	hs, err := s.listHosts(ctx, sc, rolls)
	if err != nil {
		return nil, err
	}
	return hs, s.fillImageFixable(ctx, sc, hs)
}

// queryVisibleHosts selects cols from the host table h (joined as from) for the hosts in sc that are not parked,
// ordered by name.
func (s *Store) queryVisibleHosts(ctx context.Context, sc Scope, cols, from string) (*sql.Rows, error) {
	return s.q().QueryContext(ctx, `SELECT `+cols+` FROM `+from+` WHERE `+sc.cond("h.name", "?1")+` AND `+notParkedSQL("h")+` ORDER BY h.name`, sc.with(sc.json())...) // #nosec G202 -- constant column lists and conditions, every value is bound
}

// listHosts builds the host rows from the host table and the rollups (the
// per-host counts of findings, the critical split and the inventory).
func (s *Store) listHosts(ctx context.Context, sc Scope, rolls map[string]*hostRollup) ([]HostSummary, error) {
	changed, err := s.bundleChangedAt(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := s.programsPending(ctx, sc) // before the host rows: the pool may have one connection
	if err != nil {
		return nil, err
	}
	rows, err := s.queryVisibleHosts(ctx, sc, `h.name, h.zabbix_name, h.reboot_required, h.rejected_lines, h.updated_at, h.virt_container, h.virt_machine, h.agent_bundle, h.agent_bundle_at, h.no_agent_items, h.os_id, h.os_version, h.os_pretty,
  h.origin_state, h.files_state, h.procs_state, h.docker_state, h.docker_gap, h.docker_gap_users, h.lang_state, h.lang_at, h.truncated_items, h.stale_items, h.packages_at, `+itemClocksSQL+`, `+scanLimitsSQL+`,
  (SELECT COUNT(*) FROM containers c WHERE c.host=h.name AND `+containerNotScanned+`),
  `+notCoveredCount+` + (SELECT COUNT(*) FROM unreadable_paths WHERE host=h.name),
  h.sandboxed_state, (SELECT COUNT(*) FROM sandboxed_apps WHERE host=h.name),
  EXISTS(SELECT 1 FROM scan_state WHERE host=h.name AND input_hash<>''),
  EXISTS(SELECT 1 FROM scan_state WHERE host=h.name AND ok=0)`, `hosts h`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostSummary
	for rows.Next() {
		var h HostSummary
		var reboot sql.NullBool
		var trunc, stale, pkgsAt, clocks, limits, bundle, bundleAt, langAt string
		var noItems bool
		if err := rows.Scan(&h.Name, &h.ZabbixName, &reboot, &h.Rejected, &h.UpdatedAt, &h.VirtContainer, &h.VirtMachine, &bundle, &bundleAt, &noItems, &h.OS.ID, &h.OS.Version, &h.OS.Pretty,
			&h.OriginState, &h.FilesState, &h.ProcsState, &h.DockerState, &h.DockerGap, &h.DockerGapUsers, &h.LangState, &langAt, &trunc, &stale, &pkgsAt, &clocks, &limits, &h.ContainersNotScanned, &h.Apps,
			&h.SandboxedState, &h.Sandboxed, &h.Scanned, &h.ScanFailed); err != nil {
			return nil, err
		}
		h.ProgramsPending = pending[h.Name]
		if reboot.Valid {
			h.RebootRequired = &reboot.Bool
		}
		h.Rollout = rolloutState(noItems, bundle, bundleAt, pkgsAt, clocks, changed, s.now())
		h.AgentOutdated = h.Rollout == RolloutScriptsOutdated
		h.TruncatedItems = splitItems(trunc)
		h.StaleItems = ageStale(splitItems(stale), pkgsAt, h.UpdatedAt, clocks, s.now())
		h.ReportedAt = reportedAt(pkgsAt, clocks)
		h.ScanLimits = splitItems(limits)
		if langOutdated(h.LangState, langAt, s.now()) {
			h.ScanLimits = append(h.ScanLimits, LimitLangOutdated)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close() // release the connection before more queries
	covered, err := s.coveredApps(ctx)
	if err != nil {
		return nil, err
	}
	gaps, err := s.gitGaps(ctx)
	if err != nil {
		return nil, err
	}
	ips, err := s.hostIPsFor(ctx, sc)
	if err != nil {
		return nil, err
	}
	type staleRow struct {
		host, since string
		n           int
	}
	stale, err := queryAll(ctx, s.q(), `SELECT host, COUNT(*), MIN(stale_since) FROM containers WHERE stale_since<>'' AND `+hostScopeSQL("host", "?1")+` GROUP BY host`,
		func(r *sql.Rows, v *staleRow) error { return r.Scan(&v.host, &v.n, &v.since) }, sc.json())
	if err != nil {
		return nil, err
	}
	staleBy := make(map[string]staleRow, len(stale))
	for _, r := range stale {
		staleBy[r.host] = r
	}
	programs, err := s.programCounts(ctx, sc)
	if err != nil {
		return nil, err
	}
	third, err := s.coveredThirdParty(ctx, sc)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Programs = programs[out[i].Name]
		out[i].StaleContainers, out[i].ContainersStaleSince = staleBy[out[i].Name].n, staleBy[out[i].Name].since
		r := rolls[out[i].Name]
		if r == nil {
			r = &hostRollup{}
		}
		g := r.groupCounts()
		gs := g.summary()
		out[i].ImageTotal, out[i].ImageCritical, out[i].ImageHigh = r.ImgSev.Critical+r.ImgSev.High+r.ImgSev.Medium+r.ImgSev.Low+r.ImgSev.Unknown, r.ImgSev.Critical, r.ImgSev.High
		out[i].VulnTotal, out[i].VulnCritical, out[i].VulnHigh, out[i].VulnNoFix = gs[0], gs[1], gs[2], gs[3]
		sp := r.Split
		out[i].CriticalActionable, out[i].CriticalNoFix, out[i].CriticalKernelCleanup, out[i].CriticalRebootNeeded, out[i].CriticalOrphaned, out[i].CriticalThirdParty = sp.Actionable, sp.NoFix, sp.KernelCleanup, sp.RebootNeeded, sp.Orphaned, sp.ThirdParty
		out[i].VulnParked, out[i].VulnParkedCritical, out[i].VulnParkedHigh = g.parkedSummary()
		out[i].Packages, out[i].Upgradable, out[i].Containers = r.Packages, r.Upgradable, r.Containers
		out[i].OutOfDistro, out[i].UnmanagedFiles, out[i].UnmanagedProcs = r.OutOfDistro-third[out[i].Name], r.UnmanagedFiles, r.UnmanagedProcs
		out[i].IPs = ips[out[i].Name]
		out[i].Apps += gaps[out[i].Name] - covered[out[i].Name] // only what is not covered counts
	}
	return out, nil
}

// hostIPs returns the stored IPs per host, sorted (IPv4 before IPv6, then numeric).
func (s *Store) hostIPs(ctx context.Context) (map[string][]string, error) {
	return s.hostIPsFor(ctx, AllScope)
}

// hostIPsFor is hostIPs narrowed to the single host of sc, when set.
func (s *Store) hostIPsFor(ctx context.Context, sc Scope) (map[string][]string, error) {
	type row struct{ host, ip string }
	rows, err := queryAll(ctx, s.q(), `SELECT host, ip FROM host_ips WHERE 1`+sc.hostEq("host"),
		func(r *sql.Rows, v *row) error { return r.Scan(&v.host, &v.ip) }, sc.with()...)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, r := range rows {
		out[r.host] = append(out[r.host], r.ip)
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b string) int {
			x, errX := netip.ParseAddr(a)
			y, errY := netip.ParseAddr(b)
			if errX != nil || errY != nil {
				return strings.Compare(a, b)
			}
			return x.Compare(y)
		})
	}
	return out, nil
}

// HostExists reports whether the host is in the current snapshot (any tenant).
func (s *Store) HostExists(ctx context.Context, name string) (bool, error) {
	return s.queryPositive(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?`, name)
}

// queryPositive runs a query that returns one number and reports whether it is above zero.
func (s *Store) queryPositive(ctx context.Context, q string, args ...any) (bool, error) {
	var n int
	err := s.q().QueryRowContext(ctx, q, args...).Scan(&n)
	return n > 0, err
}

// HostRolloutTarget reports whether the host may be a rollout target: it is in
// the snapshot and its name is its own, not derived from a Zabbix technical
// name (a derived name is not an identity Ansible vouches for; such hosts stay
// analysis-only).
func (s *Store) HostRolloutTarget(ctx context.Context, name string) (bool, error) {
	return s.queryPositive(ctx, `SELECT COUNT(*) FROM hosts WHERE name=? AND zabbix_name=''`, name)
}

// HostExistsScoped reports whether the host is in the snapshot and in sc.
func (s *Store) HostExistsScoped(ctx context.Context, sc Scope, name string) (bool, error) {
	return s.hostVisible(ctx, sc, name)
}

// HostDetail is a host with all its inventory.
type HostDetail struct {
	HostSummary
	PackageList                          []inventory.Package
	UpgradableList                       []inventory.Upgradable
	ContainerViews                       []ContainerView
	OutOfDistroList                      []inventory.OutOfDistro
	UnmanagedFileList, UnmanagedProcList []string
	// Unreadable: paths the agent helpers could not read (no permission): not scanned.
	Unreadable []UnreadablePath
	// Cuts: why each incomplete item is incomplete (empty for rows stored before the reasons existed).
	Cuts []ItemCut
	Lang LangInfo
	// AppViews are the detected applications with their advisory coverage.
	AppViews []AppView
	// ScanFailed: the last vulnerability scan attempt failed (ScanError is the
	// stored reason, at most 300 bytes: ours, plus trivy's own error text).
	ScanFailed bool
	ScanError  string
	// ScannedAt is the time of the last scan attempt (RFC 3339, "" = never).
	ScannedAt string
}

// GetHost returns one host; ok=false if it does not exist (any tenant).
func (s *Store) GetHost(ctx context.Context, name string) (d HostDetail, ok bool, err error) {
	return s.GetHostScoped(ctx, AllScope, name)
}

// GetHostScoped returns one host in sc; ok=false if it does not exist or is
// outside the scope (the two cases are not distinguishable).
func (s *Store) GetHostScoped(ctx context.Context, sc Scope, name string) (d HostDetail, ok bool, err error) {
	d, ok, err = s.HostHeaderScoped(ctx, sc, name)
	if err != nil || !ok {
		return d, false, err
	}
	if d.PackageList, err = queryAll(ctx, s.q(),
		`SELECT name,version,arch,source_name,source_version FROM packages WHERE host=? ORDER BY name,arch`,
		func(r *sql.Rows, p *inventory.Package) error {
			return r.Scan(&p.Name, &p.Version, &p.Arch, &p.SourceName, &p.SourceVersion)
		}, name); err != nil {
		return d, false, err
	}
	if d.UpgradableList, err = queryAll(ctx, s.q(),
		`SELECT name,current_ver,candidate,origin_suite FROM upgradable WHERE host=? ORDER BY name`,
		func(r *sql.Rows, u *inventory.Upgradable) error {
			return r.Scan(&u.Name, &u.Current, &u.Candidate, &u.OriginSuite)
		}, name); err != nil {
		return d, false, err
	}
	if d.ContainerViews, err = s.containerViews(ctx, name); err != nil {
		return d, false, err
	}
	if d.OutOfDistroList, err = s.outOfDistroOf(ctx, name); err != nil {
		return d, false, err
	}
	for kind, dst := range map[string]*[]string{"file": &d.UnmanagedFileList, "process": &d.UnmanagedProcList} {
		if *dst, err = queryAll(ctx, s.q(), `SELECT u.path FROM unmanaged u WHERE u.host=? AND u.kind=? AND u.class='' AND NOT `+moduleExplainsSQL+` ORDER BY u.path`,
			func(r *sql.Rows, p *string) error { return r.Scan(p) }, name, kind); err != nil {
			return d, false, err
		}
	}
	if d.Lang, err = s.HostLang(ctx, name); err != nil {
		return d, false, err
	}
	if d.AppViews, err = s.appViews(ctx, name); err != nil {
		return d, false, err
	}
	return d, true, nil
}

// HostHeaderScoped is GetHostScoped without the inventory lists (packages,
// upgradable, containers, files, programs, language packages, applications):
// the summary row and the scan state, enough for the header of every host
// page. ok=false as for GetHostScoped.
func (s *Store) HostHeaderScoped(ctx context.Context, sc Scope, name string) (d HostDetail, ok bool, err error) {
	// only this host's rows (the scope is narrowed to it, never widened)
	rolls, err := s.rollups(ctx, sc.only(name))
	if err != nil {
		return d, false, err
	}
	one, err := s.listHosts(ctx, sc.only(name), rolls)
	if err != nil {
		return d, false, err
	}
	for _, h := range one {
		if h.Name == name {
			d.HostSummary = h
			ok = true
		}
	}
	if !ok {
		return d, false, nil
	}
	var lt int
	if err = s.q().QueryRowContext(ctx, `SELECT lang_state, lang_at, lang_truncated FROM hosts WHERE name=?`, name).Scan(&d.Lang.State, &d.Lang.At, &lt); err != nil {
		return d, false, err
	}
	d.Lang.Truncated = lt == 1
	if d.Unreadable, err = s.UnreadableOf(ctx, name); err != nil {
		return d, false, err
	}
	if d.Cuts, err = s.CutsOf(ctx, name); err != nil {
		return d, false, err
	}
	if st, known, err := s.GetScanState(ctx, name); err != nil {
		return d, false, err
	} else if known {
		d.ScannedAt = st.ScannedAt
		if !st.OK {
			d.ScanFailed, d.ScanError = true, st.Error
		}
	}
	return d, true, nil
}

// stringSet turns a list of strings into a set.
func stringSet(ss []string) map[string]bool {
	out := make(map[string]bool, len(ss))
	for _, v := range ss {
		out[v] = true
	}
	return out
}

// queryStrings runs a query that selects one text column and returns the values.
func queryStrings(ctx context.Context, db querier, q string, args ...any) ([]string, error) {
	return queryAll(ctx, db, q, func(r *sql.Rows, v *string) error { return r.Scan(v) }, args...)
}

// queryAllPtrs is queryAll for a row type whose columns scan into the fields named by ptrs.
func queryAllPtrs[T any](ctx context.Context, db querier, q string, ptrs func(*T) []any, args ...any) ([]T, error) {
	return queryAll(ctx, db, q, func(r *sql.Rows, v *T) error { return r.Scan(ptrs(v)...) }, args...)
}

// queryAll runs a query and scans every row. A row or iteration error fails
// the whole call, so a partial list is never returned as complete.
func queryAll[T any](ctx context.Context, db querier, q string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		if len(out) == cap(out) && len(out) >= 1024 {
			// double, as append does for small slices; for a large one append grows
			// by a quarter, which allocates about five times the final size in all
			bigger := make([]T, len(out), 2*len(out))
			copy(bigger, out)
			out = bigger
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Approval is one admin approval.
type Approval struct {
	ID          int64
	Host        string
	Template    string
	Params      string // JSON
	RequestedBy string
	CreatedAt   string
	Status      string
	TaskID      int
	Detail      string
}

// CreateApproval stores an approval and its audit entry in one transaction.
func (s *Store) CreateApproval(ctx context.Context, actor, host, template, paramsJSON string) (int64, error) {
	return s.createApproval(ctx, AllScope, actor, host, template, paramsJSON, 0)
}

// CreateApprovalScoped is CreateApproval for a host in sc; any other host
// gives ErrHostNotVisible and records nothing.
func (s *Store) CreateApprovalScoped(ctx context.Context, sc Scope, actor, host, template, paramsJSON string) (int64, error) {
	return s.createApproval(ctx, sc, actor, host, template, paramsJSON, 0)
}

// createApproval is CreateApproval; proposalID > 0 also moves that open
// proposal to "approved" and links it, atomically.
func (s *Store) createApproval(ctx context.Context, sc Scope, actor, host, template, paramsJSON string, proposalID int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := hostInScopeTx(ctx, tx, sc, host); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO approvals(host,template,params,requested_by,created_at,status) VALUES (?,?,?,?,?,'approved')`,
		host, template, paramsJSON, actor, s.ts())
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "approve", host, fmt.Sprintf("approval=%d template=%s params=%s", id, template, paramsJSON)); err != nil {
		return 0, err
	}
	if proposalID > 0 {
		var p Proposal
		err := scanProposal(tx.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM proposals WHERE id=?`, proposalID), &p)
		if err != nil || p.State != StateOpen || p.Host != host || p.Template != template {
			return 0, ErrProposalNotOpen
		}
		if err := s.transition(ctx, tx, &p, actor, StateApproved, fmt.Sprintf("approval %d", id), upd{approvalID: &id}); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// FinishApproval records the outcome of starting the task, plus an audit entry.
// status is "started", "refused" or "failed", or the final Semaphore task
// status ("success", "error", "stopped", "lost") set by the poller.
//
// It takes no Scope on purpose: it acts on an approval id that the caller
// created and authorized itself (CreateApprovalScoped with the admin scope).
// Checking the host's tenant again here would fail when a refresh moves or
// removes the host while the task is being started, and the started task's id
// would then never be recorded (so never polled).
func (s *Store) FinishApproval(ctx context.Context, actor string, id int64, status string, taskID int, detail string) error {
	if len(detail) > 300 {
		detail = detail[:300]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var host string
	if err := tx.QueryRowContext(ctx, `SELECT host FROM approvals WHERE id=?`, id).Scan(&host); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status=?, task_id=?, detail=? WHERE id=?`,
		status, taskID, detail, id); err != nil {
		return err
	}
	action := "task_" + status
	if err := s.appendAuditTx(ctx, tx, actor, action, host,
		fmt.Sprintf("approval=%d task=%d detail=%s", id, taskID, detail)); err != nil {
		return err
	}
	if err := s.proposalFinishTx(ctx, tx, actor, id, status, detail); err != nil {
		return err
	}
	return tx.Commit()
}

// ListApprovals returns the newest approvals first (every tenant).
func (s *Store) ListApprovals(ctx context.Context, limit int) ([]Approval, error) {
	return s.ListApprovalsScoped(ctx, AllScope, limit)
}

// ListApprovalsScoped returns the newest approvals of the hosts in sc first.
// An approval of a host that has since left the inventory is only listed for All.
func (s *Store) ListApprovalsScoped(ctx context.Context, sc Scope, limit int) ([]Approval, error) {
	return queryAll(ctx, s.q(),
		`SELECT `+approvalCols+` FROM approvals WHERE `+hostScopeSQL("host", "?1")+` ORDER BY id DESC LIMIT ?2`,
		scanApproval, sc.json(), limit)
}

const approvalCols = `id,host,template,params,requested_by,created_at,status,task_id,detail`

func scanApproval(r *sql.Rows, a *Approval) error {
	return r.Scan(&a.ID, &a.Host, &a.Template, &a.Params, &a.RequestedBy, &a.CreatedAt, &a.Status, &a.TaskID, &a.Detail)
}

// ActionTaskStartAttempt is the audit action written before every call that may
// reach Semaphore, whether it succeeds or not (see rollout.Options.Attempt).
const ActionTaskStartAttempt = "task_start_attempt"

// StartAttemptTimes returns the times of task start attempts since t, from the
// audit log. The rate limiter uses it to survive restarts: a failed start may
// still have created a task, so it counts like a successful one. (Starts from
// before attempts were recorded are not counted.)
func (s *Store) StartAttemptTimes(ctx context.Context, since time.Time) ([]time.Time, error) {
	rows, err := s.q().QueryContext(ctx, `SELECT ts FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1000`, ActionTaskStartAttempt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []time.Time
	for rows.Next() {
		var ts string
		if err := rows.Scan(&ts); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out, rows.Err()
}

// StartAttempt is one recorded task start attempt.
type StartAttempt struct {
	Time   time.Time
	Tenant string // "" = hosts without a tenant, and attempts recorded before the tenant was
}

// StartAttemptTenantParams is the audit params of a task_start_attempt row for
// tenant ("" = the shared bucket of hosts without a tenant).
func StartAttemptTenantParams(tenant string) string { return "tenant=" + tenant }

// StartAttemptsSince is StartAttemptTimes with the tenant of every attempt, so
// the per-tenant hourly cap survives a restart. Rows written before the tenant
// was recorded have no tenant= param and count in the shared bucket (the safe
// direction: they can only make the cap trip earlier). Rows of task_started
// from before the first attempt row count too, in the shared bucket.
func (s *Store) StartAttemptsSince(ctx context.Context, since time.Time) ([]StartAttempt, error) {
	rows, err := s.q().QueryContext(ctx, `SELECT ts, params FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1000`, ActionTaskStartAttempt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StartAttempt
	for rows.Next() {
		var ts, params string
		if err := rows.Scan(&ts, &params); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || !t.After(since) {
			continue
		}
		out = append(out, StartAttempt{Time: t, Tenant: strings.TrimPrefix(params, "tenant=")})
		if !strings.HasPrefix(params, "tenant=") {
			out[len(out)-1].Tenant = ""
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	old, err := s.preUpgradeStarts(ctx, since)
	if err != nil {
		return nil, err
	}
	return append(out, old...), nil
}

// preUpgradeStarts returns the task_started audit rows since t that were
// written before the first task_start_attempt row. Those starts come from
// before attempts were recorded, so the attempt rows do not cover them. They
// count in the shared bucket (tenant ""), the safe direction for a cap.
func (s *Store) preUpgradeStarts(ctx context.Context, since time.Time) ([]StartAttempt, error) {
	var first sql.NullInt64
	if err := s.q().QueryRowContext(ctx, `SELECT MIN(id) FROM audit_log WHERE action=?`, ActionTaskStartAttempt).Scan(&first); err != nil {
		return nil, err
	}
	rows, err := s.q().QueryContext(ctx, `SELECT ts FROM audit_log WHERE action='task_started' AND id<COALESCE(?, 9223372036854775807) ORDER BY id DESC LIMIT 1000`, first)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StartAttempt
	for rows.Next() {
		var ts string
		if err := rows.Scan(&ts); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil && t.After(since) {
			out = append(out, StartAttempt{Time: t})
		}
	}
	return out, rows.Err()
}

// ListStartedApprovals returns approvals whose task was started but whose
// final status is not yet known, oldest first.
func (s *Store) ListStartedApprovals(ctx context.Context) ([]Approval, error) {
	return queryAll(ctx, s.q(),
		`SELECT `+approvalCols+` FROM approvals WHERE status='started' AND task_id>0 ORDER BY id LIMIT 200`, scanApproval)
}
