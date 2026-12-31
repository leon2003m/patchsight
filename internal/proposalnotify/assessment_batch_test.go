package proposalnotify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const batchRepo = "reg.example/nextcloud"

// bulkEnv: 7 acme hosts (ax1..ax7), 2 beta hosts (bx1, bx2), one unassigned host
// and one ambiguous one. Every host has the package finding CVE-2026-7; every
// host also runs a nextcloud container whose image has CVE-2026-9.
func bulkEnv(t *testing.T) (*tenantEnv, *Loop, []store.AssessTarget) {
	t.Helper()
	e := newTenantEnv(t)
	dg := "sha256:" + strings.Repeat("a", 64)
	ctr := []inventory.Container{{Name: "nc", ImageRef: "nextcloud:29", ImageDigest: dg, State: "running", ScanRef: batchRepo + "@" + dg}}
	var snaps []store.HostSnapshot
	add := func(name, tenant string, amb bool) {
		snaps = append(snaps, store.HostSnapshot{Name: name, ZabbixID: name, TenantID: tenant, Ambiguous: amb, Containers: ctr, ContainersKnown: true})
	}
	for i := 1; i <= 7; i++ {
		add(fmt.Sprintf("ax%d", i), "acme", false)
	}
	add("bx1", "beta", false)
	add("bx2", "beta", false)
	add("none1", "", false)
	add("amb1", "", true)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	var targets []store.AssessTarget
	for _, h := range snaps {
		f := store.Finding{Pkg: "gitlab", Installed: "1", VulnID: "CVE-2026-7", Severity: "CRITICAL", Status: "affected", Title: "t"}
		if err := e.st.SaveScan(ctx, h.Name, "h", "db", []store.Finding{f}); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, store.AssessTarget{Host: h.Name})
	}
	if err := e.st.SaveImageScan(ctx, dg, batchRepo+"@"+dg, "db", 0, []store.Finding{
		{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-9", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	l := e.loop(true, true)
	l.Tick(ctx) // cursors start at the end of the history
	return e, l, targets
}

func bulkInput(note string) store.AssessInput {
	return store.AssessInput{VulnID: "CVE-2026-7", State: store.AssessNotAffected, Justification: "component_not_present", Note: note}
}

func TestBulkAssessmentIsOneMessagePerTarget(t *testing.T) {
	e, l, targets := bulkEnv(t)
	ctx := context.Background()
	long := strings.Repeat("n", 300)
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", bulkInput(long), targets); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	// tenant acme: one message, its 7 hosts counted, 5 named, nothing of the others
	if len(e.a.msgs) != 1 {
		t.Fatalf("acme got %d messages", len(e.a.msgs))
	}
	m := e.a.msgs[0]
	if !strings.Contains(m.Title, "CVE-2026-7") || !strings.Contains(m.Title, "7 host(s)") || !strings.Contains(m.Title, "not_affected") {
		t.Errorf("title %q", m.Title)
	}
	for _, want := range []string{"component_not_present", "admin@x", "Note: " + strings.Repeat("n", 100), "Hosts (7): ax1, ax2, ax3, ax4, ax5 and 2 more"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text %q lacks %q", m.Text, want)
		}
	}
	if strings.Contains(m.Text, long) {
		t.Error("the whole note is in the chat")
	}
	if want := "https://pw.example/vulns/assess?cve=CVE-2026-7"; m.Link != want {
		t.Errorf("link %q, want %q", m.Link, want)
	}
	for _, bad := range []string{"bx", "none1", "amb1", "ax6", "ax7"} {
		if strings.Contains(m.Text+m.Title, bad) {
			t.Errorf("acme message names %q: %q", bad, m.Text)
		}
	}
	// beta: its two hosts only
	if len(e.b.msgs) != 1 || !strings.Contains(e.b.msgs[0].Text, "Hosts (2): bx1, bx2") || strings.Contains(e.b.msgs[0].Text, "ax") ||
		strings.Contains(e.b.msgs[0].Text, "none1") || strings.Contains(e.b.msgs[0].Title, "11 host") {
		t.Errorf("beta: %+v", e.b.msgs)
	}
	// the global target gets one message with everything
	if len(e.global.msgs) != 1 || !strings.Contains(e.global.msgs[0].Title, "11 host(s)") || !strings.Contains(e.global.msgs[0].Text, "and 6 more") {
		t.Errorf("global: %+v", e.global.msgs)
	}
	// not sent twice
	l.Tick(ctx)
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 || len(e.global.msgs) != 1 {
		t.Errorf("resent: %d %d %d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
}

func TestBulkAssessmentTenantWithoutVisibleHostsGetsNothing(t *testing.T) {
	e, l, _ := bulkEnv(t)
	ctx := context.Background()
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", bulkInput("n"),
		[]store.AssessTarget{{Host: "none1"}, {Host: "amb1"}, {Host: "ax1"}}); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	if len(e.b.msgs) != 0 {
		t.Errorf("beta got %+v", e.b.msgs)
	}
	if len(e.a.msgs) != 1 || !strings.Contains(e.a.msgs[0].Text, "Hosts (1): ax1") || strings.Contains(e.a.msgs[0].Text, "none1") {
		t.Errorf("acme: %+v", e.a.msgs)
	}
	if len(e.global.msgs) != 1 || !strings.Contains(e.global.msgs[0].Text, "Hosts (3): none1, amb1, ax1") {
		t.Errorf("global: %+v", e.global.msgs)
	}
}

func TestBulkAssessmentFailClosedWithoutTenantAssignment(t *testing.T) {
	e, l, targets := bulkEnv(t)
	ctx := context.Background()
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", bulkInput("n"), targets); err != nil {
		t.Fatal(err)
	}
	l.Store = failingTenants{e.st}
	l.Tick(ctx)
	if len(e.global.msgs) != 1 {
		t.Errorf("the global target must still get its message: %d", len(e.global.msgs))
	}
	if len(e.a.msgs)+len(e.b.msgs) != 0 {
		t.Errorf("a tenant target got a message although the assignment could not be read: %d %d", len(e.a.msgs), len(e.b.msgs))
	}
}

// failingTenants cannot read the host to tenant assignment.
type failingTenants struct{ *store.Store }

func (failingTenants) HostTenants(context.Context) (map[string]store.HostTenant, error) {
	return nil, errors.New("boom")
}

func TestBulkAssessmentImageNamesAndSingleEvents(t *testing.T) {
	e, l, _ := bulkEnv(t)
	ctx := context.Background()
	in := store.AssessInput{VulnID: "CVE-2026-9", State: store.AssessNotAffected, Justification: "component_not_present", Note: "not exposed"}
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", in,
		[]store.AssessTarget{{Host: "ax1", Image: batchRepo}, {Host: "ax2", Image: batchRepo}, {Host: "bx1", Image: batchRepo}}); err != nil {
		t.Fatal(err)
	}
	// a single image save names the repository and links with it
	single := in
	single.Host, single.Image = "ax3", batchRepo
	if _, err := e.st.AssessScoped(ctx, store.AllScope, "admin@x", single); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	if len(e.a.msgs) != 2 {
		t.Fatalf("acme: %d messages", len(e.a.msgs))
	}
	if m := e.a.msgs[0]; !strings.Contains(m.Text, "Hosts (2): ax1, ax2") || !strings.Contains(m.Text, "Images: "+batchRepo) || strings.Contains(m.Text, "bx1") {
		t.Errorf("batch message: %+v", m)
	}
	m := e.a.msgs[1]
	if !strings.Contains(m.Title, "ax3 (image "+batchRepo+")") || !strings.Contains(m.Link, "/hosts/ax3/assess?cve=CVE-2026-9&image=reg.example%2Fnextcloud") {
		t.Errorf("single image message: %+v", m)
	}
}

func TestBulkAssessmentReopenInsideABatchIsItsOwnMessage(t *testing.T) {
	e, l, targets := bulkEnv(t)
	ctx := context.Background()
	if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin@x", "ax1", "gitlab.public_repos", "false", 30); err != nil {
		t.Fatal(err)
	}
	rel := bulkInput("n")
	rel.VulnID = "CVE-2026-9"
	rel.ReliesOn = []string{"gitlab.public_repos"}
	rel.Host, rel.Image = "ax1", batchRepo
	if _, err := e.st.AssessScoped(ctx, store.AllScope, "admin@x", rel); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	before := len(e.a.msgs)
	// a bulk save of another CVE changes the fact: the image assessment reopens inside the batch
	in := bulkInput("n")
	in.NewFacts = []store.FactInput{{Key: "gitlab.public_repos", Value: "true"}}
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", in, targets[:2]); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	got := e.a.msgs[before:]
	if len(got) != 2 || !strings.Contains(got[0].Title, "on 2 host(s)") || !strings.Contains(got[1].Title, "reopened") || !strings.Contains(got[1].Title, "image "+batchRepo) {
		t.Errorf("messages: %+v", got)
	}
	for _, m := range got {
		if strings.Contains(m.Text+m.Title, "true") {
			t.Errorf("fact value in %+v", m)
		}
	}
}

// A send that fails keeps the whole batch for the retry: nothing is lost or cut.
func TestBulkAssessmentSendFailureRetriesTheBatch(t *testing.T) {
	e, l, targets := bulkEnv(t)
	ctx := context.Background()
	if _, err := e.st.AssessBulkScoped(ctx, store.AllScope, "admin@x", bulkInput("n"), targets[:3]); err != nil {
		t.Fatal(err)
	}
	e.global.err = errors.New("down")
	l.Tick(ctx)
	if len(e.global.msgs) != 0 {
		t.Fatal("sent despite the error")
	}
	e.global.err = nil
	e.clock = e.clock.Add(time.Hour) // past the backoff
	l.Tick(ctx)
	if len(e.global.msgs) != 1 || !strings.Contains(e.global.msgs[0].Title, "3 host(s)") {
		t.Errorf("retry: %+v", e.global.msgs)
	}
}
