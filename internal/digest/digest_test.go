package digest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// fixtureStore: two scanned hosts and one never scanned. The scanned hosts have a critical finding
// with a fix, a medium finding on KEV and a low finding.
func fixtureStore(t *testing.T, now time.Time) *store.Store {
	t.Helper()
	st := openStore(t)
	st.SetClock(func() time.Time { return now })
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1"}, {Name: "web2", ZabbixID: "2"}, {Name: "new1", ZabbixID: "3"},
	}); err != nil {
		t.Fatal(err)
	}
	f := func(id, sev, fix string) store.Finding {
		x := store.Finding{Pkg: "libx", Installed: "1", VulnID: id, Severity: sev, FixedVersion: fix, Status: "affected", Title: "title of " + id + "\nsecond line",
			AttackVector: store.VecLocal, PrivRequired: store.PrivLow, UserInteraction: store.UINone, Impact: store.ImpactDoS}
		if sev == "CRITICAL" { // tier now: remote code execution without login
			x.AttackVector, x.PrivRequired, x.Impact, x.RemoteUnauth = store.VecNetwork, store.PrivNone, store.ImpactCodeExec, true
		}
		return x
	}
	for _, h := range []string{"web1", "web2"} {
		if err := st.SaveScan(ctx, h, "h", "db", []store.Finding{
			f("CVE-2026-0001", "CRITICAL", "2"), f("CVE-2026-0002", "MEDIUM", "2"), f("CVE-2026-0003", "LOW", "2"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-0002", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestBuildAndRender(t *testing.T) {
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC) // Monday
	st := fixtureStore(t, now)
	d, err := Build(context.Background(), st, now, 5, 10)
	if err != nil {
		t.Fatal(err)
	}
	if d.ActNow != 2 || len(d.Top) != 2 {
		t.Fatalf("act now = %d, top = %d, want 2 and 2", d.ActNow, len(d.Top))
	}
	if d.NewCritical != 2 {
		t.Errorf("new critical = %d, want 2 (one critical, one KEV)", d.NewCritical)
	}
	if d.FixedKnown {
		t.Error("history is off: fixed must be unknown")
	}
	if d.Unscanned != 1 || d.UnscannedHosts[0].Name != "new1" {
		t.Errorf("unscanned = %+v", d.UnscannedHosts)
	}
	subj, body := d.Render("https://ps.example")
	if subj != "[PatchSight] Weekly digest 2026-11-30 to 2026-12-06" {
		t.Errorf("subject = %q", subj)
	}
	for _, want := range []string{
		"2 CVEs ask for action now (down 3 since the last digest), on 2 hosts.",
		"https://ps.example/cves/CVE-2026-0001", "https://ps.example/cves/CVE-2026-0002", "KEV",
		"2 new critical or KEV CVEs", "Not known: the patch history is off.",
		"new1 (never", "https://ps.example/hosts/new1", "https://ps.example/proposals",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "\nsecond line") {
		t.Error("untrusted title keeps a second line")
	}
	if strings.Contains(body, "CVE-2026-0003") {
		t.Error("a low finding is in the digest")
	}
}

func TestTopListIsCapped(t *testing.T) {
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	st := fixtureStore(t, now)
	d, err := Build(context.Background(), st, now, -1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Top) != 1 || len(d.NewCriticalItems) != 1 || d.NewCritical != 2 {
		t.Fatalf("top %d items %d total %d", len(d.Top), len(d.NewCriticalItems), d.NewCritical)
	}
	_, body := d.Render("https://ps.example")
	if !strings.Contains(body, "All of them: https://ps.example/vulns") || strings.Contains(body, "since the last digest") {
		t.Errorf("body:\n%s", body)
	}
}

// fake is a Source with a saved state and counters.
type fake struct {
	week     int64
	act      int
	builds   int
	saveErr  error
	buildErr error
	tries    map[string]store.DigestTry // the saved retry state
	lost     map[string]int64
}

func TestSaveMatrixStateRequiresChannelState(t *testing.T) {
	job := &Job{Src: &fake{}}
	if err := job.saveState(context.Background(), chatChannel, 2901, 3); err == nil {
		t.Fatal("saveState succeeded without ChannelState")
	}
}

func (f *fake) DigestTry(_ context.Context, ch string) (store.DigestTry, error) {
	return f.tries[ch], nil
}

func (f *fake) SetDigestTry(_ context.Context, ch string, t store.DigestTry) error {
	if f.tries == nil {
		f.tries = map[string]store.DigestTry{}
	}
	f.tries[ch] = t
	return nil
}

func (f *fake) SetDigestLost(_ context.Context, ch string, w int64) error {
	if f.lost == nil {
		f.lost = map[string]int64{}
	}
	f.lost[ch] = w
	return nil
}

func (f *fake) ListCVEGroupsScoped(context.Context, store.Scope, store.CombinedFilter, int) (store.CVEGroupList, error) {
	f.builds++
	if f.buildErr != nil {
		return store.CVEGroupList{}, f.buildErr
	}
	l := store.CVEGroupList{}
	l.ActNow.CVEs = 7
	return l, nil
}

func (f *fake) DigestNewCritical(context.Context, time.Time, int) (int, []store.DigestCVE, error) {
	return 0, nil, nil
}

func (f *fake) DigestFixed(context.Context, time.Time, time.Time) (int, bool, error) {
	return 12, true, nil
}

func (f *fake) HostStatusScoped(context.Context, store.Scope) ([]store.HostStatus, error) {
	return nil, nil
}

func (f *fake) DigestState(context.Context) (int64, int, error) {
	if f.week == 0 {
		return 0, -1, nil
	}
	return f.week, f.act, nil
}

func (f *fake) SetDigestState(_ context.Context, w int64, a int) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.week, f.act = w, a
	return nil
}

type sink struct {
	subjects []string
	bodies   []string
	err      error
}

func (s *sink) SendText(_ context.Context, subj, body string) error {
	if s.err != nil {
		return s.err
	}
	s.subjects = append(s.subjects, subj)
	s.bodies = append(s.bodies, body)
	return nil
}

func newJob(src Source, snd Sender, clock *time.Time) *Job {
	return &Job{Src: src, Send: snd, PublicURL: "https://ps.example", Weekday: time.Monday, Hour: 8, Top: 5,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return *clock }}
}

func TestScheduleOncePerWeek(t *testing.T) {
	clock := time.Date(2026, 12, 7, 7, 59, 0, 0, time.UTC) // Monday before 08:00
	src, snd := &fake{}, &sink{}
	j := newJob(src, snd, &clock)
	if j.Tick(context.Background()) {
		t.Fatal("sent before the hour")
	}
	clock = clock.Add(2 * time.Minute)
	if !j.Tick(context.Background()) || len(snd.subjects) != 1 {
		t.Fatal("not sent at the hour")
	}
	for _, d := range []time.Duration{time.Minute, 3 * time.Hour, 50 * time.Hour} { // later the same week
		clock = clock.Add(d)
		if j.Tick(context.Background()) {
			t.Fatal("sent twice in one week")
		}
	}
	// a restart: a new job with the same saved state
	j2 := newJob(src, snd, &clock)
	if j2.Tick(context.Background()) || len(snd.subjects) != 1 {
		t.Fatal("a restart sent the week again")
	}
	// next week
	clock = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	if !j2.Tick(context.Background()) || len(snd.subjects) != 2 {
		t.Fatal("next week was not sent")
	}
	if !strings.Contains(snd.bodies[1], "(no change since the last digest)") {
		t.Errorf("no change line:\n%s", snd.bodies[1])
	}
	if snd.subjects[1] != "[PatchSight] Weekly digest 2026-12-07 to 2026-12-13" {
		t.Errorf("subject %q", snd.subjects[1])
	}
}

func TestScheduleNoCatchUpFlood(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, snd := &fake{week: Week(clock.AddDate(0, 0, -35)), act: 3}, &sink{}
	j := newJob(src, snd, &clock)
	for i := 0; i < 5; i++ { // five weeks of downtime, many ticks
		j.Tick(context.Background())
	}
	if len(snd.subjects) != 1 {
		t.Fatalf("sent %d digests after downtime, want 1", len(snd.subjects))
	}
}

func TestScheduleWeekdayAndHour(t *testing.T) {
	clock := time.Date(2026, 12, 9, 23, 0, 0, 0, time.UTC) // Wednesday
	snd := &sink{}
	j := newJob(&fake{}, snd, &clock)
	j.Weekday, j.Hour = time.Thursday, 6
	if j.Tick(context.Background()) {
		t.Fatal("sent before the weekday")
	}
	clock = time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	if !j.Tick(context.Background()) {
		t.Fatal("not sent on Thursday 06:00")
	}
	// Sunday is the last day of the UTC week (Monday to Sunday).
	clock = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) // Monday of next week
	j.Weekday, j.Hour = time.Sunday, 8
	if j.Tick(context.Background()) {
		t.Fatal("Sunday target fired on Monday")
	}
	clock = time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	if !j.Tick(context.Background()) {
		t.Fatal("Sunday target did not fire on Sunday")
	}
}

func TestRetryDelay(t *testing.T) {
	for _, c := range []struct {
		tries int
		want  time.Duration
	}{
		{1, 10 * time.Minute}, {2, 20 * time.Minute}, {3, 40 * time.Minute}, {4, 80 * time.Minute},
		{5, 160 * time.Minute}, {6, 320 * time.Minute}, {7, 6 * time.Hour}, {50, 6 * time.Hour},
	} {
		if got := retryDelay(c.tries); got != c.want {
			t.Errorf("retryDelay(%d) = %s, want %s", c.tries, got, c.want)
		}
	}
}

// A long outage: the job keeps trying with a growing wait and sends when the target is back.
func TestFailedSendBacksOffAndRecovers(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, snd := &fake{}, &sink{err: errors.New("smtp down")}
	j := newJob(src, snd, &clock)
	for i := 0; i < 6*24; i++ { // one day of ticks every 10 minutes
		j.Tick(context.Background())
		clock = clock.Add(10 * time.Minute)
	}
	// 10m, 20m, 40m, 80m, 160m, 320m, then every 6h: far fewer builds than ticks, far more than 4
	if src.builds < 8 || src.builds > 12 {
		t.Errorf("tried %d times in a day, want 8 to 12", src.builds)
	}
	if src.week != 0 || len(snd.subjects) != 0 {
		t.Error("state saved or mail sent while the send failed")
	}
	snd.err = nil // back after more than a day, still in the same week
	clock = clock.Add(7 * time.Hour)
	if !j.Tick(context.Background()) || len(snd.subjects) != 1 {
		t.Fatal("not sent after the outage")
	}
	if src.tries[mailChannel].Tries != 0 {
		t.Error("retry state kept after a send")
	}
}

func TestRetryStateSurvivesRestart(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, snd := &fake{}, &sink{err: errors.New("smtp down")}
	j := newJob(src, snd, &clock)
	j.Tick(context.Background())
	j2 := newJob(src, snd, &clock) // restart: new job, same saved state
	clock = clock.Add(2 * time.Minute)
	j2.Tick(context.Background())
	if src.builds != 1 {
		t.Fatalf("a restart tried again at once (%d builds)", src.builds)
	}
	clock = clock.Add(9 * time.Minute) // 11 minutes after the failure
	j2.Tick(context.Background())
	if src.builds != 2 {
		t.Fatalf("no retry after the wait (%d builds)", src.builds)
	}
	if got := src.tries[mailChannel].Tries; got != 2 {
		t.Errorf("saved tries = %d, want 2", got)
	}
}

// The week ends without a send: the loss is saved once, and the next week sends again.
func TestGiveUpAtWeekEnd(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	wk := Week(clock)
	src, snd := &fake{}, &sink{err: errors.New("smtp down")}
	j := newJob(src, snd, &clock)
	j.Tick(context.Background())
	clock = time.Date(2026, 12, 13, 23, 50, 0, 0, time.UTC) // Sunday, same week
	j.Tick(context.Background())
	if src.lost[mailChannel] != 0 {
		t.Fatal("reported as lost before the week ended")
	}
	clock = time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC) // next week, before the send hour
	j.Tick(context.Background())
	if src.lost[mailChannel] != wk {
		t.Fatalf("lost week = %d, want %d", src.lost[mailChannel], wk)
	}
	if src.tries[mailChannel].Tries != 0 {
		t.Error("retry state kept after giving up")
	}
	snd.err = nil
	clock = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	if !j.Tick(context.Background()) {
		t.Error("next week did not send")
	}
}

func TestWeekStart(t *testing.T) {
	if got := WeekStart(Week(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))); !got.Equal(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("WeekStart = %s", got)
	}
}

// The send worked, the save failed: the save is repeated and the week is not sent again, not even
// by a restart after the save worked.
func TestStateSaveIsRetried(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, snd := &fake{saveErr: errors.New("db")}, &sink{}
	j := newJob(src, snd, &clock)
	j.Tick(context.Background())
	clock = clock.Add(10 * time.Minute)
	j.Tick(context.Background())
	if src.week != 0 || len(snd.subjects) != 1 {
		t.Fatalf("week %d, sent %d", src.week, len(snd.subjects))
	}
	src.saveErr = nil
	clock = clock.Add(10 * time.Minute)
	j.Tick(context.Background())
	if src.week != Week(clock) {
		t.Fatalf("state not saved after the retry (week %d)", src.week)
	}
	j2 := newJob(src, snd, &clock)
	clock = clock.Add(10 * time.Minute)
	if j2.Tick(context.Background()) || len(snd.subjects) != 1 {
		t.Fatal("sent again after the state was saved")
	}
}

func TestStateSaveFailureDoesNotResend(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, snd := &fake{saveErr: errors.New("db")}, &sink{}
	j := newJob(src, snd, &clock)
	for i := 0; i < 5; i++ {
		j.Tick(context.Background())
	}
	if len(snd.subjects) != 1 {
		t.Fatalf("sent %d times", len(snd.subjects))
	}
}

func TestStoreStateSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if w, a, err := st.DigestState(ctx); err != nil || w != 0 || a != -1 {
		t.Fatalf("empty state %d %d %v", w, a, err)
	}
	if err := st.SetDigestState(ctx, 2900, 14); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if w, a, err := st.DigestState(ctx); err != nil || w != 2900 || a != 14 {
		t.Fatalf("state after reopen %d %d %v", w, a, err)
	}
}

// Feed-sourced titles get the chat treatment in the mail: no bidi or control
// characters and no clickable address.
func TestRenderCleansFeedTitles(t *testing.T) {
	bad := "Bug\u202egnp.exe\u0007 see https://evil.example/x and 10.1.2.3"
	d := Data{ActNow: 1, Top: []store.CVEGroup{{VulnID: "CVE-2026-0001", Title: bad}},
		SLAOn: true, Overdue: store.Overdue{Total: 1, Items: []store.OverdueItem{{VulnID: "CVE-2026-0001", Host: "web\u202e1", Title: bad}}},
		ImageOverdue: store.Overdue{Total: 1}, ImageItems: []store.OverdueRow{{VulnID: "CVE-2026-0001", Where: "img", Pkg: "libx", Title: bad}}}
	_, body := d.Render("https://ps.example")
	for _, bad := range []string{"\u202e", "\u0007", "https://evil", "evil.example", "10.1.2.3"} {
		if strings.Contains(body, bad) {
			t.Errorf("body has %q:\n%s", bad, body)
		}
	}
	if n := strings.Count(body, "evil[.]example"); n != 3 {
		t.Errorf("%d defanged titles, want 3:\n%s", n, body)
	}
}
