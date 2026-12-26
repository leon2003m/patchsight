package advisory

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/secret"
)

func TestValidRepoAndAppName(t *testing.T) {
	for s, want := range map[string]bool{
		"glpi-project/glpi": true, "a/b": true, "a/b.c_d-e": true, "A1/x": true,
		"": false, "noslash": false, "a/": false, "/b": false, "a/b/c": false, "-a/b": false,
		"a/..": false, "a/.": false, "a/repo.git": false, "a b/c": false, "a/b c": false,
		strings.Repeat("a", 40) + "/b": false, strings.Repeat("a", 39) + "/b": true,
		"a/" + strings.Repeat("b", 101): false,
	} {
		if got := ValidRepo(s); got != want {
			t.Errorf("ValidRepo(%q) = %v want %v", s, got, want)
		}
	}
	for s, want := range map[string]bool{
		"glpi/glpi": true, "a/b": true, "v.n/p_q-r": true, "": false, "glpi": false, "GLPI/glpi": false,
		"a/b/c": false, "-a/b": false, "a/-b": false, "a b/c": false,
		strings.Repeat("a", 101) + "/b": false,
	} {
		if got := ValidAppName(s); got != want {
			t.Errorf("ValidAppName(%q) = %v want %v", s, got, want)
		}
	}
}

func TestValidateApps(t *testing.T) {
	var many []App
	for i := 0; i <= MaxApps; i++ {
		many = append(many, App{Name: fmt.Sprintf("v/p%d", i), Repo: "o/r"})
	}
	for _, c := range []struct {
		name string
		apps []App
		want string // "" = valid
	}{
		{"valid", []App{{"glpi/glpi", "glpi-project/glpi"}, {"a/b", "o/r"}}, ""},
		{"nil", nil, "at least one"},
		{"empty", []App{}, "at least one"},
		{"too many", many, "at most"},
		{"exactly the maximum", many[:MaxApps], ""},
		{"bad name", []App{{"GLPI", "o/r"}}, "app[0].name"},
		{"bad repo", []App{{"a/b", "o/r"}, {"c/d", "not a repo"}}, "app[1].repo"},
		{"duplicate", []App{{"a/b", "o/r"}, {"a/b", "o/s"}}, `duplicate application "a/b"`},
		{"same repo twice is fine", []App{{"a/b", "o/r"}, {"c/d", "o/r"}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateApps(c.apps)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestKindLabelAndNotable(t *testing.T) {
	for k, c := range map[UpdateKind]struct {
		label   string
		notable bool
	}{
		KindSecurity: {"Security release", true}, KindFeature: {"Feature release", true},
		KindBugfix: {"Bug-fix release", false}, KindNone: {"", false}, "other": {"", false},
	} {
		if k.Label() != c.label || k.Notable() != c.notable {
			t.Errorf("%q: %q %v", k, k.Label(), k.Notable())
		}
	}
}

func TestFlagTextAndSummaryLines(t *testing.T) {
	for f, want := range map[string]string{"security": "Security", "feature": "Feature", "bugfix": "Bug fix", "breaking": "Breaking", "": "Breaking"} {
		if got := (FlagEvidence{Flag: f}).FlagText(); got != want {
			t.Errorf("FlagText(%q) = %q want %q", f, got, want)
		}
	}
	if (Assessment{}).SummaryLines() != nil {
		t.Error("empty summary has no lines")
	}
	if got := (Assessment{Summary: "a\nb\n\nc"}).SummaryLines(); !slices.Equal(got, []string{"a", "b", "", "c"}) {
		t.Errorf("%q", got)
	}
	if got := (Assessment{Summary: "one"}).SummaryLines(); !slices.Equal(got, []string{"one"}) {
		t.Errorf("%q", got)
	}
}

func TestComposerName(t *testing.T) {
	enc := func(s string) string { // GitHub wraps base64 at 60 columns
		b := base64.StdEncoding.EncodeToString([]byte(s))
		var out []string
		for len(b) > 60 {
			out, b = append(out, b[:60]), b[60:]
		}
		return strings.Join(append(out, b), "\n")
	}
	ctx := context.Background()
	serve := func(t *testing.T, status int, body string) *Client {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/o/r/contents/composer.json" || r.URL.Query().Get("ref") != "v1.2" {
				t.Errorf("request %s", r.URL)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}), "")
		return c
	}
	file := func(content string) string {
		return `{"type":"file","encoding":"base64","content":` + fmt.Sprintf("%q", content) + `}`
	}
	long := `{"name":"vendor/pkg","description":"` + strings.Repeat("x", 200) + `"}`
	if got, err := serve(t, 200, file(enc(long))).ComposerName(ctx, "o/r", "v1.2"); err != nil || got != "vendor/pkg" {
		t.Errorf("wrapped base64: %q %v", got, err)
	}
	if got, err := serve(t, 200, file(enc(`{}`))).ComposerName(ctx, "o/r", "v1.2"); err != nil || got != "" {
		t.Errorf("no name: %q %v", got, err)
	}
	if _, err := serve(t, 404, `{}`).ComposerName(ctx, "o/r", "v1.2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing file must be ErrNotFound: %v", err)
	}
	for name, body := range map[string]string{
		"directory":     `{"type":"dir"}`,
		"not base64":    `{"type":"file","encoding":"none","content":"x"}`,
		"bad base64":    file("!!!not base64"),
		"not json":      file(enc("<?php")),
		"not an object": `[]`,
		"oversize":      file(enc(strings.Repeat("a", maxComposerLen+10))),
	} {
		if got, err := serve(t, 200, body).ComposerName(ctx, "o/r", "v1.2"); err == nil {
			t.Errorf("%s: want error, got %q", name, got)
		}
	}
	c := serve(t, 200, file(enc(`{"name":"a/b"}`)))
	for _, bad := range []struct{ repo, ref string }{
		{"bad repo", "v1"}, {"o/r", ""}, {"o/r", strings.Repeat("a", 101)}, {"o/r", "a b"}, {"o/r", "a?b"}, {"o/r", "a#b"}, {"o/r", "a\nb"},
	} {
		if _, err := c.ComposerName(ctx, bad.repo, bad.ref); err == nil || err.Error() != "invalid ref" {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestConstructorsNeverFollowRedirects(t *testing.T) {
	gh := NewClient(secret.New("t"))
	pk := NewPackagist()
	for name, c := range map[string]*http.Client{"github": gh.http, "packagist": pk.http} {
		if c.Timeout <= 0 {
			t.Errorf("%s: no timeout", name)
		}
		if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("%s follows redirects: %v", name, err)
		}
	}
	if gh.base != apiBase || pk.base != packagistBase {
		t.Errorf("bases %q %q", gh.base, pk.base)
	}
}
