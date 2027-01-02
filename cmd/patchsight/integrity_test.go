package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

type fakeIntegrity struct {
	ran      []string
	bad      map[string][]string
	recorded map[string][]string
	aggErr   error                     // returned by the aggregates check
	runs     map[string]store.CheckRun // stored last runs
	atCopy   string                    // the stored outcome while the copy ran
	onCopy   func()                    // called when the copy starts
}

func (f *fakeIntegrity) RecordCheckRun(_ context.Context, fam, outcome string) error {
	if f.runs == nil {
		f.runs = map[string]store.CheckRun{}
	}
	f.runs[fam] = store.CheckRun{At: time.Now(), Outcome: outcome}
	return nil
}

func (f *fakeIntegrity) LastCheckRun(_ context.Context, fam string) (store.CheckRun, bool, error) {
	r, ok := f.runs[fam]
	return r, ok, nil
}

func (f *fakeIntegrity) VerifyFamily(_ context.Context, fam string) ([]string, error) {
	f.ran = append(f.ran, fam)
	return f.bad[fam], nil
}

func (f *fakeIntegrity) VerifyAggregatesOnCopy(_ context.Context, _ string) ([]string, error) {
	f.ran = append(f.ran, store.CheckAggregates)
	f.atCopy = f.runs[store.CheckAggregates].Outcome
	if f.onCopy != nil {
		f.onCopy()
	}
	return f.bad[store.CheckAggregates], f.aggErr
}

func (f *fakeIntegrity) RecordCheck(fam string, bad []string) {
	if f.recorded == nil {
		f.recorded = map[string][]string{}
	}
	f.recorded[fam] = bad
}

// Rollups run once a UTC day, the aggregates (on a copy) once a UTC week from 03:00; a failure is
// recorded for the banner and the status API, a clean run clears it.
func TestIntegrityJobSchedule(t *testing.T) {
	f := &fakeIntegrity{bad: map[string][]string{store.CheckRollups: {"host-a"}}}
	clock := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC) // a Monday
	j := &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	count := func(fam string) int {
		n := 0
		for _, r := range f.ran {
			if r == fam {
				n++
			}
		}
		return n
	}
	for i := 0; i < 30; i++ { // 30 hours
		j.tick(context.Background())
		clock = clock.Add(time.Hour)
	}
	if count(store.CheckRollups) != 2 {
		t.Errorf("rollups ran %d times in 30 hours, want 2 (one per UTC day)", count(store.CheckRollups))
	}
	if count(store.CheckAggregates) != 1 {
		t.Errorf("aggregates ran %d times, want 1 (the first tick of the week from 03:00)", count(store.CheckAggregates))
	}
	if len(f.recorded[store.CheckRollups]) != 1 || len(f.recorded[store.CheckAggregates]) != 0 {
		t.Errorf("recorded %v", f.recorded)
	}
	clock = time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC) // the next Monday, 03:xx
	j.tick(context.Background())
	if count(store.CheckAggregates) != 2 {
		t.Errorf("the next week did not run the aggregates again: %d", count(store.CheckAggregates))
	}
	f.bad[store.CheckRollups] = nil
	clock = clock.Add(24 * time.Hour)
	j.tick(context.Background())
	if len(f.recorded[store.CheckRollups]) != 0 {
		t.Errorf("a clean run did not clear the result: %v", f.recorded[store.CheckRollups])
	}
}

// The start-up run counts for its day and week: the ticks after it in the same day do not run
// the checks again.
func TestIntegrityStartupKeys(t *testing.T) {
	f := &fakeIntegrity{}
	clock := time.Date(2026, 11, 30, 21, 18, 0, 0, time.UTC)
	j := &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }, migrated: true}
	j.startup(context.Background())
	for i := 0; i < 2; i++ { // 22:18, 23:18
		clock = clock.Add(time.Hour)
		j.tick(context.Background())
	}
	if len(f.ran) != 2 {
		t.Fatalf("ran %v, want only the two start-up runs", f.ran)
	}
	clock = clock.Add(time.Hour) // next UTC day: the rollups run again
	j.tick(context.Background())
	if len(f.ran) != 3 || f.ran[2] != store.CheckRollups {
		t.Errorf("next day ran %v, want one more rollups run", f.ran)
	}
}

// patchsight -verify: exit 0 on a consistent database, 1 with the violations listed on a broken one,
// and the live database is not changed.
func TestVerifyAllExitCodes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	w, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ro.SetHistory(store.HistoryOptions{Enabled: true})
	var out, errw bytes.Buffer
	if code := verifyAll(context.Background(), ro, dir, &out, &errw); code != 0 || !strings.Contains(out.String(), "history: ok") ||
		!strings.Contains(out.String(), "aggregates: ok") || !strings.Contains(out.String(), "rollups: ok") {
		t.Fatalf("consistent database: code %d\n%s%s", code, out.String(), errw.String())
	}
	// a daily row of a host that does not exist is a violation of the history check
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n) VALUES (1, 999, 0, 0, 0, 0, 1)`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	if code := verifyAll(context.Background(), ro, dir, &out, &errw); code != 1 || !strings.Contains(out.String(), "unknown host_id") {
		t.Fatalf("broken database: code %d\n%s%s", code, out.String(), errw.String())
	}
}

// patchsight -verify -db FILE needs no config file, and a missing file is exit code 2.
func TestRunVerifyWithDatabaseFlag(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	w, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var out, errw bytes.Buffer
	if code := runVerify("/nonexistent/config.toml", path, dir, &out, &errw); code != 0 || !strings.Contains(out.String(), "rollups: ok") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := runVerify("/nonexistent/config.toml", filepath.Join(dir, "missing.db"), dir, &out, &errw); code != 2 {
		t.Fatalf("missing database: code %d", code)
	}
}

// Without a migration at the start, the startup run does not copy the database.
func TestIntegrityStartupSkipsAggregatesWithoutMigration(t *testing.T) {
	f := &fakeIntegrity{}
	clock := time.Date(2026, 11, 30, 21, 18, 0, 0, time.UTC)
	j := &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	j.startup(context.Background())
	if len(f.ran) != 1 || f.ran[0] != store.CheckRollups {
		t.Fatalf("ran %v, want only the rollups check", f.ran)
	}
}

func TestRemoveVerifyLeftovers(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	age := func(p string, tm time.Time) {
		t.Helper()
		must(os.Chtimes(p, tm, tm))
	}
	// a dead service copy (old), an old-form file, a recent service copy, a recent and an old CLI copy
	must(os.MkdirAll(filepath.Join(dir, "pw-verify-dead"), 0o700))
	must(os.WriteFile(filepath.Join(dir, "pw-verify-dead", "copy.db"), []byte("x"), 0o600))
	age(filepath.Join(dir, "pw-verify-dead", "copy.db"), old)
	age(filepath.Join(dir, "pw-verify-dead"), old)
	must(os.WriteFile(filepath.Join(dir, "pw-verify-456.db"), []byte("x"), 0o600))
	age(filepath.Join(dir, "pw-verify-456.db"), old)
	must(os.MkdirAll(filepath.Join(dir, "pw-verify-live"), 0o700)) // a second service process, now
	must(os.MkdirAll(filepath.Join(dir, "pw-cliverify-live"), 0o700))
	age(filepath.Join(dir, "pw-cliverify-live"), old) // 2 h: a CLI run may take this long
	must(os.MkdirAll(filepath.Join(dir, "pw-cliverify-dead"), 0o700))
	age(filepath.Join(dir, "pw-cliverify-dead"), time.Now().Add(-48*time.Hour))
	must(os.WriteFile(filepath.Join(dir, "patchsight.db"), []byte("x"), 0o600))
	removeVerifyLeftovers(dir, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now())
	var names []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		names = append(names, e.Name())
	}
	want := "patchsight.db pw-cliverify-live pw-verify-live"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("left in dir: %q, want %q", got, want)
	}
}

// A copy that is still written (a new file in an old directory) is not removed.
func TestRemoveVerifyLeftoversKeepsWrittenCopy(t *testing.T) {
	dir := t.TempDir()
	d := filepath.Join(dir, "pw-verify-busy")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "copy.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(d, old, old); err != nil { // the directory is old, the file is new
		t.Fatal(err)
	}
	removeVerifyLeftovers(dir, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now())
	if _, err := os.Stat(d); err != nil {
		t.Fatalf("a copy in use was removed: %v", err)
	}
}

// The CLI and the service use different prefixes, so the start-up clean-up of the service cannot
// match the copy of a running "patchsight -verify".
func TestVerifyPrefixesDoNotOverlap(t *testing.T) {
	if ok, _ := filepath.Match(store.VerifyCopyPrefix+"*", store.CLIVerifyCopyPrefix+"123"); ok {
		t.Fatal("the service glob matches a CLI copy")
	}
	if ok, _ := filepath.Match(store.CLIVerifyCopyPrefix+"*", store.VerifyCopyPrefix+"123"); ok {
		t.Fatal("the CLI glob matches a service copy")
	}
}

func newJob(f *fakeIntegrity, clock *time.Time, migrated bool) *integrityJob {
	return &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return *clock }, migrated: migrated}
}

func aggCount(f *fakeIntegrity) int {
	n := 0
	for _, r := range f.ran {
		if r == store.CheckAggregates {
			n++
		}
	}
	return n
}

// Restarts without a migration must not postpone the weekly check for ever: a stored run of this
// week that passed counts as done; no run, an old run or a restored backup leave it due for the next
// 03:00 tick (never at the start).
func TestIntegrityStartupUsesStoredLastRun(t *testing.T) {
	clock := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC) // a Wednesday
	monday := time.Date(2026, 12, 7, 3, 5, 0, 0, time.UTC)
	cases := []struct {
		name    string
		run     *store.CheckRun
		wantRun bool // the next 03:00 tick runs the check
	}{
		{"no stored run", nil, true},
		{"run this week, passed", &store.CheckRun{At: monday, Outcome: store.CheckOutcomeOK}, false},
		{"run last week", &store.CheckRun{At: time.Date(2026, 12, 3, 3, 5, 0, 0, time.UTC), Outcome: store.CheckOutcomeOK}, true},
		{"run 20 days ago (old backup)", &store.CheckRun{At: clock.Add(-20 * 24 * time.Hour), Outcome: store.CheckOutcomeOK}, true},
		{"run this week, skipped for space", &store.CheckRun{At: monday, Outcome: store.CheckOutcomeNoSpace}, true},
		{"run this week, violations", &store.CheckRun{At: monday, Outcome: store.CheckOutcomeViolations}, false},
		{"run this week, did not finish", &store.CheckRun{At: monday, Outcome: store.CheckOutcomeRunning}, false},
		{"running from last week", &store.CheckRun{At: time.Date(2026, 12, 3, 3, 5, 0, 0, time.UTC), Outcome: store.CheckOutcomeRunning}, true},
		{"run this week, error", &store.CheckRun{At: monday, Outcome: store.CheckOutcomeError}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeIntegrity{}
			if c.run != nil {
				f.runs = map[string]store.CheckRun{store.CheckAggregates: *c.run}
			}
			now := clock
			j := newJob(f, &now, false)
			j.startup(context.Background())
			if aggCount(f) != 0 {
				t.Fatalf("a start without a migration copied the database")
			}
			now = time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC) // before 03:00: never
			j.tick(context.Background())
			if aggCount(f) != 0 {
				t.Fatal("ran before 03:00")
			}
			now = time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
			j.tick(context.Background())
			if got := aggCount(f) == 1; got != c.wantRun {
				t.Errorf("next 03:00 tick ran the check = %v, want %v", got, c.wantRun)
			}
		})
	}
}

// A full disk is stored as skipped (not as passed), the week stays open, and the check is tried
// again at the next 03:00 tick, not a week later; once it passes, the week is done.
func TestIntegrityNoSpaceIsRecordedAndRetriedDaily(t *testing.T) {
	f := &fakeIntegrity{aggErr: store.ErrNotEnoughSpace}
	clock := time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC) // Monday
	j := newJob(f, &clock, false)
	j.tick(context.Background())
	if aggCount(f) != 1 || f.runs[store.CheckAggregates].Outcome != store.CheckOutcomeNoSpace {
		t.Fatalf("ran %d, stored %+v, want one run stored as skipped", aggCount(f), f.runs)
	}
	if got := f.recorded[store.CheckAggregates]; len(got) != 1 || !strings.Contains(got[0], "could not run") {
		t.Errorf("a skipped run must show as not ok, recorded %v", got)
	}
	for h := 1; h < 24; h++ { // the same day: no second try
		clock = clock.Add(time.Hour)
		j.tick(context.Background())
		if clock.Day() != 7 {
			break
		}
	}
	if aggCount(f) != 1 {
		t.Fatalf("tried %d times on one day", aggCount(f))
	}
	clock = time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC) // Tuesday 03:00: retry
	j.tick(context.Background())
	if aggCount(f) != 2 {
		t.Fatalf("no retry on the next day: %d", aggCount(f))
	}
	f.aggErr = nil
	clock = time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	j.tick(context.Background())
	if aggCount(f) != 3 || f.runs[store.CheckAggregates].Outcome != store.CheckOutcomeOK {
		t.Fatalf("ran %d, stored %+v, want a passed run", aggCount(f), f.runs)
	}
	clock = time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	j.tick(context.Background())
	if aggCount(f) != 3 {
		t.Errorf("ran again in the same week: %d", aggCount(f))
	}
}

// A start with a migration runs the check at once; if the disk is full, the next day retries.
func TestIntegrityMigrationStartRunsAndRetries(t *testing.T) {
	f := &fakeIntegrity{aggErr: store.ErrNotEnoughSpace}
	clock := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
	j := newJob(f, &clock, true)
	j.startup(context.Background())
	if aggCount(f) != 1 {
		t.Fatalf("a start with a migration ran the check %d times", aggCount(f))
	}
	clock = time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	j.tick(context.Background())
	if aggCount(f) != 2 {
		t.Errorf("no retry after a skipped start run: %d", aggCount(f))
	}
}

func TestConsistencyCheckDoctor(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-2 * time.Hour)
	for _, c := range []struct {
		name    string
		f       store.DoctorFacts
		want    string
		mention string
	}{
		{"none", store.DoctorFacts{}, "OK", "no run"},
		{"passed", store.DoctorFacts{AggregatesRun: store.CheckRun{At: at, Outcome: store.CheckOutcomeOK}}, "OK", "passed"},
		{"no space", store.DoctorFacts{AggregatesRun: store.CheckRun{At: at, Outcome: store.CheckOutcomeNoSpace}}, "WARN", "not enough free disk space"},
		{"violations", store.DoctorFacts{AggregatesRun: store.CheckRun{At: at, Outcome: store.CheckOutcomeViolations}}, "WARN", "differences"},
		{"crashed", store.DoctorFacts{AggregatesRun: store.CheckRun{At: at, Outcome: store.CheckOutcomeRunning}}, "WARN", "did not finish"},
		{"running now", store.DoctorFacts{AggregatesRun: store.CheckRun{At: now.Add(-5 * time.Minute), Outcome: store.CheckOutcomeRunning}}, "OK", "is running"},
		{"too old", store.DoctorFacts{AggregatesRun: store.CheckRun{At: now.Add(-9 * 24 * time.Hour), Outcome: store.CheckOutcomeOK}}, "WARN", "no finished run for 9 days"},
		{"8 days is fine", store.DoctorFacts{AggregatesRun: store.CheckRun{At: now.Add(-8 * 24 * time.Hour), Outcome: store.CheckOutcomeOK}}, "OK", "passed"},
	} {
		d := consistencyCheck(c.f, nil, now)
		if string(d.Status) != c.want || !strings.Contains(d.Fact, c.mention) || (d.Status != docOK && d.Next == "") {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

// The stored run is kept in the database, read back, and shown in the doctor facts.
func TestCheckRunStored(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, ok, err := st.LastCheckRun(ctx, store.CheckAggregates); err != nil || ok {
		t.Fatalf("empty: ok=%v err=%v", ok, err)
	}
	if err := st.RecordCheckRun(ctx, store.CheckAggregates, store.CheckOutcomeNoSpace); err != nil {
		t.Fatal(err)
	}
	r, ok, err := st.LastCheckRun(ctx, store.CheckAggregates)
	if err != nil || !ok || r.Outcome != store.CheckOutcomeNoSpace || time.Since(r.At) > time.Minute {
		t.Fatalf("got %+v ok=%v err=%v", r, ok, err)
	}
	f, err := st.DoctorFacts(ctx)
	if err != nil || f.AggregatesRun.Outcome != store.CheckOutcomeNoSpace {
		t.Fatalf("doctor facts %+v err=%v", f.AggregatesRun, err)
	}
}

// The weekly copy runs only in the 03:xx UTC hour, also when it is due after a restart.
func TestIntegrityAggregatesOnlyInHour03(t *testing.T) {
	for hour := 0; hour < 24; hour++ {
		f := &fakeIntegrity{}
		clock := time.Date(2026, 12, 9, hour, 10, 0, 0, time.UTC)
		j := newJob(f, &clock, false)
		j.lastDay = clock.Unix()/86400 + 1 // the rollups of this day are done
		j.tick(context.Background())
		if got, want := aggCount(f), map[bool]int{true: 1, false: 0}[hour == 3]; got != want {
			t.Errorf("hour %02d: aggregates ran %d times, want %d", hour, got, want)
		}
	}
}

// A restart keeps a found violation visible and does not run the copy again.
func TestIntegrityStartupSeedsStoredViolations(t *testing.T) {
	for _, c := range []struct{ outcome, want string }{
		{store.CheckOutcomeViolations, "differences were found"},
		{store.CheckOutcomeRunning, "did not finish"},
	} {
		f := &fakeIntegrity{runs: map[string]store.CheckRun{store.CheckAggregates: {At: time.Date(2026, 12, 7, 3, 5, 0, 0, time.UTC), Outcome: c.outcome}}}
		clock := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
		j := newJob(f, &clock, false)
		j.startup(context.Background())
		got := f.recorded[store.CheckAggregates]
		if len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: recorded %v, want a line with %q", c.outcome, got, c.want)
		}
		clock = time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
		j.tick(context.Background())
		if aggCount(f) != 0 {
			t.Errorf("%s: ran again in the same week", c.outcome)
		}
	}
}

// "running" is stored before the copy starts, and a copy of a dead process is removed before the run.
func TestIntegrityRunStoresRunningAndCleansLeftovers(t *testing.T) {
	dir := t.TempDir()
	dead := filepath.Join(dir, "pw-verify-dead")
	if err := os.MkdirAll(dead, 0o700); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	old := clock.Add(-2 * time.Hour)
	if err := os.Chtimes(dead, old, old); err != nil {
		t.Fatal(err)
	}
	f := &fakeIntegrity{}
	j := newJob(f, &clock, false)
	j.dir = dir
	f.onCopy = func() {
		if _, err := os.Stat(dead); err == nil {
			t.Error("the leftover copy was still there when the run started")
		}
	}
	j.tick(context.Background())
	if f.atCopy != store.CheckOutcomeRunning {
		t.Errorf("stored outcome during the copy = %q, want running", f.atCopy)
	}
	if f.runs[store.CheckAggregates].Outcome != store.CheckOutcomeOK {
		t.Errorf("stored outcome after the run = %q, want ok", f.runs[store.CheckAggregates].Outcome)
	}
}

// A check that cannot run is not clean: an error and a full disk are recorded as not ok.
func TestIntegrityCouldNotRunIsNotOK(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"error", errors.New("disk I/O error"), "the check could not run: disk I/O error"},
		{"no space", store.ErrNotEnoughSpace, "not enough free disk space"},
	} {
		f := &fakeIntegrity{aggErr: c.err}
		clock := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
		j := newJob(f, &clock, false)
		j.tick(context.Background())
		got := f.recorded[store.CheckAggregates]
		if len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: recorded %v, want a line with %q", c.name, got, c.want)
		}
	}
}

// After a restart, a stored skipped or failed run still shows as not ok until a run passes.
func TestIntegrityStartupSeedsCouldNotRun(t *testing.T) {
	for _, outcome := range []string{store.CheckOutcomeNoSpace, store.CheckOutcomeError} {
		f := &fakeIntegrity{runs: map[string]store.CheckRun{store.CheckAggregates: {At: time.Date(2026, 12, 7, 3, 5, 0, 0, time.UTC), Outcome: outcome}}}
		clock := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
		j := newJob(f, &clock, false)
		j.startup(context.Background())
		if len(f.recorded[store.CheckAggregates]) != 1 {
			t.Errorf("%s: recorded %v, want one line", outcome, f.recorded)
		}
	}
}

func TestHeapSampler(t *testing.T) {
	hs := startHeapSampler(context.Background())
	start, max := hs.stop()
	if start <= 0 || max < start {
		t.Errorf("start %v max %v", start, max)
	}
}

// After a restart the stored result of every check shows again, also one of an older week; a check
// without a stored run stays without a result.
func TestIntegrityRestartRestoresStoredResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for fam, outcome := range map[string]string{store.CheckAggregates: store.CheckOutcomeViolations, store.CheckRollups: store.CheckOutcomeOK} {
		if err := st.RecordCheckRun(ctx, fam, outcome); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = store.Open(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	startIntegrityJobs(ctx, st, st, path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if r := st.CheckResult(store.CheckAggregates); len(r.Violations) != 1 || r.FirstSeen.IsZero() {
		t.Errorf("stored violations not restored: %+v", r)
	}
	if r := st.CheckResult(store.CheckRollups); len(r.Violations) != 0 || r.LastRun.IsZero() {
		t.Errorf("stored pass not restored: %+v", r)
	}
	if ps := st.CheckProblems(); len(ps) != 1 || ps[0].Family != store.CheckAggregates {
		t.Errorf("banner: %+v", ps)
	}
	// history is disabled in this store: nothing to check, so not "never ran"
	if r := st.CheckResult(store.CheckHistory); r.LastRun.IsZero() || len(r.Violations) != 0 {
		t.Errorf("disabled history: %+v", r)
	}
}

// The rollups and history runs are stored, so a restart can restore them.
func TestCheckRunsStoredForRollupsAndHistory(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	j := &integrityJob{r: st, w: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now}
	j.run(ctx, store.CheckRollups)
	if _, err := (historyStore{Store: st, r: st}).VerifyHistory(ctx); err != nil {
		t.Fatal(err)
	}
	for _, fam := range []string{store.CheckRollups, store.CheckHistory} {
		if r, ok, err := st.LastCheckRun(ctx, fam); err != nil || !ok || r.Outcome != store.CheckOutcomeOK {
			t.Errorf("%s: %+v ok=%v err=%v", fam, r, ok, err)
		}
	}
}
