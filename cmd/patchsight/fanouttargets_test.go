package main

import (
	"context"
	"testing"

	"patchsight/internal/config"
	"patchsight/internal/notify"
)

type nameOnly struct{ name string }

func (n nameOnly) Name() string                               { return n.name }
func (nameOnly) Notify(context.Context, notify.Message) error { return nil }

func TestFanoutTargets(t *testing.T) {
	fan := notify.Fanout{Targets: []notify.Notifier{nameOnly{"matrix"}, nameOnly{"chat"}}}
	tns := []config.TenantNotifier{{Tenant: "acme", Notifier: nameOnly{"chat:acme"}}}
	type tgt struct {
		name, tenant string
		n            int
	}
	got := fanoutTargets(fan, tns, func(name, tenant string, s notify.Fanout) tgt {
		return tgt{name, tenant, len(s.Targets)}
	})
	want := []tgt{{"matrix", "", 1}, {"chat", "", 1}, {"chat:acme", "acme", 1}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d: got %v want %v", i, got[i], want[i])
		}
	}
	if len(fanoutTargets(notify.Fanout{}, nil, func(string, string, notify.Fanout) tgt { return tgt{} })) != 0 {
		t.Error("no notifiers must give no targets")
	}
}
