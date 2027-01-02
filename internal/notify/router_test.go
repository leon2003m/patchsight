package notify

import (
	"context"
	"strings"
	"testing"
)

type rec struct {
	name string
	got  []Message
}

func (r *rec) Name() string                              { return r.name }
func (r *rec) Notify(_ context.Context, m Message) error { r.got = append(r.got, m); return nil }

func TestRouterSendsOnlyToOwnTenantAndGlobal(t *testing.T) {
	g, a, b := &rec{name: "matrix"}, &rec{name: "rocketchat:acme"}, &rec{name: "matrix:beta"}
	lp := LinkPolicy{PublicURL: "https://pw.example"}
	r := Router{Global: Fanout{Targets: []Notifier{g}, Link: lp}, Tenant: map[string]Fanout{
		"acme": {Targets: []Notifier{a}, Link: lp}, "beta": {Targets: []Notifier{b}, Link: lp}}}
	m := Message{Title: "x", Link: "https://pw.example/proposals/1"}
	ctx := context.Background()
	for _, tenant := range []string{"acme", "", "gone"} { // "" = unassigned or ambiguous
		if err := r.Send(ctx, tenant, m); err != nil {
			t.Fatal(err)
		}
	}
	if len(g.got) != 3 || len(a.got) != 1 || len(b.got) != 0 {
		t.Errorf("global=%d acme=%d beta=%d", len(g.got), len(a.got), len(b.got))
	}
}

func TestRouterWithoutGlobalTargets(t *testing.T) {
	a := &rec{name: "rocketchat:acme"}
	lp := LinkPolicy{PublicURL: "https://pw.example"}
	r := Router{Tenant: map[string]Fanout{"acme": {Targets: []Notifier{a}, Link: lp}}}
	m := Message{Title: "x", Link: "https://pw.example/proposals/1"}
	if err := r.Send(context.Background(), "acme", m); err != nil || len(a.got) != 1 {
		t.Fatalf("%v %d", err, len(a.got))
	}
	if err := r.Send(context.Background(), "", m); err != nil || len(a.got) != 1 {
		t.Fatalf("unassigned host reached a tenant: %v %d", err, len(a.got))
	}
}

func TestNamedKeepsBehaviour(t *testing.T) {
	r := &rec{name: "x"}
	n := Named(r, "rocketchat:acme")
	if n.Name() != "rocketchat:acme" || !strings.Contains(n.Name(), "acme") {
		t.Fatal(n.Name())
	}
	_ = n.Notify(context.Background(), Message{Title: "t"})
	if len(r.got) != 1 {
		t.Fatal("not forwarded")
	}
}
