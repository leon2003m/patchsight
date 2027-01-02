package diag

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/playbook"
)

func TestPlaybookRecords(t *testing.T) {
	s := newStore(t)
	var buf bytes.Buffer
	sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), MaxFindings: 5, Now: func() time.Time { return fixedNow },
		Playbook: func() playbook.Snapshot {
			return playbook.Snapshot{Attempted: true, LastOK: fixedNow, Results: []playbook.Result{
				{Entry: playbook.Entry{Name: "os_update", Fixes: "os_update", TemplateID: 12, Playbook: "system-update.yml"}, Verdict: playbook.Mismatch, Actual: "other.yml"},
			}}
		}}
	if err := sn.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	recs := byKind(strings.Split(strings.TrimSpace(buf.String()), "\n"), "playbook")
	if len(recs) != 1 {
		t.Fatalf("%v", recs)
	}
	for _, want := range []string{"template=os_update", "template_id=12", "verdict=mismatch", "actual_playbook=other.yml", "playbook=system-update.yml"} {
		if !strings.Contains(recs[0], want) {
			t.Errorf("%q lacks %q", recs[0], want)
		}
	}
}
