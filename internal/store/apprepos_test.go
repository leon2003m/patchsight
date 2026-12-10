package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func suggest(t *testing.T, s *Store, name, repo string) {
	t.Helper()
	if err := s.SaveSuggestions(context.Background(), name, []RepoSuggestion{{Name: name, Repo: repo, Source: SuggestSearch, TagState: TagFound, Version: "10.0.11", Ref: "10.0.11"}}, 0, ""); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmedMappingCoversLikeConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, DetectRepos: true}) // no config mapping
	v := e.views(t, "ok")
	if v.Covered || !hasReason(v, "not configured") {
		t.Fatalf("before: %+v", v)
	}
	suggest(t, e.s, "glpi/glpi", "glpi-project/glpi")
	if v = e.views(t, "ok"); v.Covered || len(v.Suggestions) != 1 || v.MappingSource != "" {
		t.Fatalf("a suggestion must not cover: %+v", v)
	}
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "admin@x", "ok", "glpi/glpi", "glpi-project/glpi"); err != nil {
		t.Fatal(err)
	}
	// confirmed, advisories not fetched yet: mapped, the same reason a config mapping gives
	v = e.views(t, "ok")
	if v.Covered || v.MappingSource != MapConfirmed || v.Repo != "glpi-project/glpi" || !hasReason(v, "advisories not fetched yet") || len(v.Suggestions) != 0 {
		t.Fatalf("after confirm: %+v", v)
	}
	if err := e.s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	if v = e.views(t, "ok"); !v.Covered {
		t.Fatalf("coverage did not flip after the advisories were read: %+v", v)
	}
	if e.notCovered(t, "ok") != 0 {
		t.Error("host list still counts the application as not covered")
	}
	// the version-unknown host stays not covered, exactly as with a config mapping
	if v = e.views(t, "unk"); v.Covered || !hasReason(v, "version unknown") {
		t.Errorf("unknown version: %+v", v)
	}
	eff, _ := e.s.EffectiveAppRepos(ctx)
	if eff["glpi/glpi"] != "glpi-project/glpi" {
		t.Errorf("effective: %v", eff)
	}
	// the audit log has an entry with the actor, host and tenant tag
	var n int
	if err := e.s.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='app_repo_confirm' AND actor='admin@x' AND target='ok' AND params LIKE 'app=glpi/glpi repo=glpi-project/glpi%'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("audit entries: %d %v", n, err)
	}
	// removing it flips coverage back and the repository is not suggested again
	if err := e.s.UnconfirmAppRepo(ctx, AllScope, "admin@x", "ok", "glpi/glpi"); err != nil {
		t.Fatal(err)
	}
	if v = e.views(t, "ok"); v.Covered || v.MappingSource != "" {
		t.Errorf("after unconfirm: %+v", v)
	}
	if rej, _ := e.s.RejectedRepos(ctx); !rej["glpi/glpi glpi-project/glpi"] {
		t.Errorf("unconfirmed repository is not marked rejected: %v", rej)
	}
}

func TestEffectiveMappingConfigWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true) // config: glpi/glpi -> glpi-project/glpi
	// a confirmed mapping for a name that the config maps too (config added later)
	if _, err := e.s.db.ExecContext(ctx, `INSERT INTO app_repo_mappings(name,repo,confirmed_by,confirmed_at) VALUES ('glpi/glpi','other/fork','x','t'),('only/db','o/db','x','t')`); err != nil {
		t.Fatal(err)
	}
	eff, err := e.s.EffectiveAppRepos(ctx)
	if err != nil || eff["glpi/glpi"] != "glpi-project/glpi" || eff["only/db"] != "o/db" || len(eff) != 2 {
		t.Fatalf("%v %v", eff, err)
	}
	if v := e.views(t, "ok"); v.Repo != "glpi-project/glpi" || v.MappingSource != MapConfig {
		t.Errorf("config must win in the view: %+v", v)
	}
	// a config-mapped application cannot be decided in the UI
	suggest(t, e.s, "glpi/glpi", "other/fork")
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "a", "ok", "glpi/glpi", "other/fork"); !errors.Is(err, ErrInvalid) {
		t.Errorf("confirm over a config mapping: %v", err)
	}
	// feature off: nothing is effective
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{})
	if eff, _ := e.s.EffectiveAppRepos(ctx); len(eff) != 0 {
		t.Errorf("disabled: %v", eff)
	}
}

func TestDecisionsNeedAVisibleHostAndAPendingSuggestion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, DetectRepos: true})
	suggest(t, e.s, "glpi/glpi", "glpi-project/glpi")
	if err := e.s.ConfirmAppRepo(ctx, TenantScope("nobody"), "a", "ok", "glpi/glpi", "glpi-project/glpi"); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("host outside the scope: %v", err)
	}
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "a", "nohost", "glpi/glpi", "glpi-project/glpi"); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("unknown host: %v", err)
	}
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "a", "ok", "other/app", "o/r"); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("application the host does not run: %v", err)
	}
	// a repository that was never suggested cannot be confirmed (no free-text mapping through the UI)
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "a", "ok", "glpi/glpi", "evil/repo"); !errors.Is(err, ErrNoSuggestion) {
		t.Errorf("unsuggested repository: %v", err)
	}
	if eff, _ := e.s.EffectiveAppRepos(ctx); len(eff) != 0 {
		t.Errorf("a refused decision changed the mapping: %v", eff)
	}
	// reject: gone from the view, and a fresh detection run does not bring it back
	if err := e.s.RejectAppRepo(ctx, AllScope, "a", "ok", "glpi/glpi", "glpi-project/glpi"); err != nil {
		t.Fatal(err)
	}
	if v := e.views(t, "ok"); len(v.Suggestions) != 0 {
		t.Errorf("rejected suggestion still shown: %+v", v.Suggestions)
	}
	if err := e.s.RejectAppRepo(ctx, AllScope, "a", "ok", "glpi/glpi", "glpi-project/glpi"); !errors.Is(err, ErrNoSuggestion) {
		t.Errorf("second reject: %v", err)
	}
	if err := e.s.ConfirmAppRepo(ctx, AllScope, "a", "ok", "glpi/glpi", "glpi-project/glpi"); !errors.Is(err, ErrNoSuggestion) {
		t.Errorf("confirming a rejected suggestion: %v", err)
	}
}

func TestSuggestionsAreOnlyShownWithDetectionOn(t *testing.T) {
	t.Parallel()
	e := newAdvEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour})
	suggest(t, e.s, "glpi/glpi", "glpi-project/glpi")
	if v := e.views(t, "ok"); len(v.Suggestions) != 0 || !strings.Contains(strings.Join(v.Reasons, ";"), "not configured") {
		t.Errorf("%+v", v)
	}
}

func TestReleaseStateDoesNotTouchFindingsOrCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, UpdateCheck: true, Apps: map[string]string{"glpi/glpi": "glpi-project/glpi"}})
	if err := e.s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	before := e.views(t, "ok")
	if err := e.s.SaveRelease(ctx, "glpi-project/glpi", "10.0.20", "release"); err != nil {
		t.Fatal(err)
	}
	after := e.views(t, "ok")
	if after.Release == nil || after.Release.Latest != "10.0.20" || after.Covered != before.Covered || len(after.Findings) != len(before.Findings) ||
		len(after.Reasons) != len(before.Reasons) || len(after.Review) != len(before.Review) {
		t.Errorf("before %+v after %+v", before, after)
	}
	if n, _, err := e.s.ListFindings(ctx, "ok", "", 10); err != nil || len(n) != 0 {
		t.Errorf("findings: %v %v", n, err)
	}
	// update checking off: no release in the view
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{"glpi/glpi": "glpi-project/glpi"}})
	if v := e.views(t, "ok"); v.Release != nil {
		t.Errorf("release shown with update_check off: %+v", v.Release)
	}
}
