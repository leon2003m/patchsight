package proposalnotify

import (
	"context"
	"errors"
	"strings"
	"testing"

	"patchsight/internal/playbook"
	"patchsight/internal/semaphore"
)

type stubLister struct {
	list []semaphore.RemoteTemplate
	err  error
}

func (s stubLister) ListTemplates(context.Context) ([]semaphore.RemoteTemplate, error) {
	return s.list, s.err
}

func checker(entries []playbook.Entry, l stubLister) *playbook.Checker {
	c := playbook.New(playbook.Options{Entries: entries, Lister: l})
	c.CheckOnce(context.Background())
	return c
}

func TestOpenMessagePlaybookLine(t *testing.T) {
	entry := []playbook.Entry{{Name: "os_update", Fixes: playbook.FixOSUpdate, TemplateID: 12, Playbook: "system-update.yml"}}
	ok := stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "U", Playbook: "system-update.yml"}}}
	for name, tc := range map[string]struct {
		c    *playbook.Checker
		want string
	}{
		"fits":        {checker(entry, ok), "Semaphore: template os_update fits"},
		"no template": {checker(nil, ok), "Semaphore: no fitting playbook"},
		"missing":     {checker(entry, stubLister{}), "Semaphore: no fitting playbook"},
		"mismatch": {checker(entry, stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "U", Playbook: "other.yml"}}}),
			"Semaphore: no fitting playbook"},
		"not checked": {checker(entry, stubLister{err: errors.New("down")}), "Semaphore: playbook not checked"},
	} {
		e := newEnv(t)
		l := e.loop(nil)
		l.Playbook = tc.c
		l.Tick(context.Background())
		e.scan("CVE-2026-1")
		l.Tick(context.Background())
		if len(e.snd.msgs) != 1 {
			t.Fatalf("%s: %v", name, e.titles())
		}
		txt := e.snd.msgs[0].Text
		if !strings.Contains(txt, tc.want+"\n") && !strings.HasSuffix(txt, tc.want) {
			t.Errorf("%s: text %q lacks %q", name, txt, tc.want)
		}
		if tc.want != "Semaphore: template os_update fits" && strings.Contains(txt, "fits") {
			t.Errorf("%s: claims a fit: %q", name, txt)
		}
	}
}

func TestPlaybookLineOnlyOnOpenAndOptional(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil) // no Playbook: no line
	l.Tick(context.Background())
	e.scan("CVE-2026-1")
	l.Tick(context.Background())
	if strings.Contains(e.snd.msgs[0].Text, "Semaphore:") {
		t.Errorf("line without a checker: %q", e.snd.msgs[0].Text)
	}
	// Later events (final states) carry no playbook line.
	l.Playbook = checker(nil, stubLister{})
	e.approve(e.proposal(), "success")
	l.Tick(context.Background())
	for _, m := range e.snd.msgs[1:] {
		if strings.Contains(m.Text, "Semaphore:") {
			t.Errorf("line on %q: %q", m.Title, m.Text)
		}
	}
}

func TestPlaybookLineOnTenantAndGlobalTargets(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	l.Playbook = checker([]playbook.Entry{{Name: "os_update", Fixes: playbook.FixOSUpdate, TemplateID: 12, Playbook: "system-update.yml"}},
		stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "U", Playbook: "system-update.yml"}}})
	l.Tick(context.Background())
	e.open("a1")
	l.Tick(context.Background())
	for name, f := range map[string]*fakeSender{"global": e.global, "tenant": e.a} {
		if len(f.msgs) != 1 || !strings.Contains(f.msgs[0].Text, "Semaphore: template os_update fits") {
			t.Errorf("%s: %+v", name, f.msgs)
		}
	}
}
