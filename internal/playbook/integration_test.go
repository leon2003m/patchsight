package playbook

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
)

// TestIntegrationLabSemaphore runs the check against a real Semaphore (the lab
// one, lab/README.md) with the guest-role status token. Skipped unless
// PW_ITEST_SEMAPHORE_URL, PW_ITEST_SEMAPHORE_PROJECT and
// PW_ITEST_SEMAPHORE_TOKEN_FILE are set; the lab Semaphore speaks plain http,
// so the url is http://127.0.0.1:<port>.
func TestIntegrationLabSemaphore(t *testing.T) {
	url, tokenFile := os.Getenv("PW_ITEST_SEMAPHORE_URL"), os.Getenv("PW_ITEST_SEMAPHORE_TOKEN_FILE")
	project, _ := strconv.Atoi(os.Getenv("PW_ITEST_SEMAPHORE_PROJECT"))
	if url == "" || tokenFile == "" || project <= 0 {
		t.Skip("PW_ITEST_SEMAPHORE_URL / _PROJECT / _TOKEN_FILE not set")
	}
	tok, err := secret.FromFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := semaphore.New(semaphore.Config{BaseURL: url, ProjectID: project, StatusToken: tok,
		HostExists: func(context.Context, string) (bool, error) { return false, nil }})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := cl.ListTemplates(context.Background())
	if err != nil || len(remote) == 0 {
		t.Fatalf("templates: %v %v", remote, err)
	}
	for _, r := range remote {
		t.Logf("remote template #%d name=%q playbook=%q bad=%v", r.ID, r.Name, r.Playbook, r.Bad)
	}
	first := remote[0]
	entries := []Entry{
		{Name: "real", Fixes: FixOSUpdate, TemplateID: first.ID, Playbook: first.Playbook},
		{Name: "wrong_playbook", Fixes: FixStackUpdate, TemplateID: first.ID, Playbook: "not-this-one.yml"},
		{Name: "gone", Fixes: FixIPLimit, TemplateID: 999999, Playbook: "x.yml"},
	}
	c := New(Options{Entries: entries, Lister: cl, BaseURL: url, ProjectID: project})
	c.CheckOnce(context.Background())
	snap := c.Snapshot()
	for _, r := range snap.Results {
		t.Logf("%s -> %s (actual %q) link %s", r.Name, r.Verdict, r.Actual, c.Link(r.Entry))
	}
	want := map[string]Verdict{"real": OK, "wrong_playbook": Mismatch, "gone": Missing}
	for _, r := range snap.Results {
		if r.Verdict != want[r.Name] {
			t.Errorf("%s: %s, want %s (err %q)", r.Name, r.Verdict, want[r.Name], snap.Err)
		}
	}
	if time.Since(snap.LastOK) > time.Minute {
		t.Error("last_ok not set")
	}
}
