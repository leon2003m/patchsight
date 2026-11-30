package diag

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/playbookrepo"
)

func TestPlaybookRepoRecords(t *testing.T) {
	s := newStore(t)
	var buf bytes.Buffer
	sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), MaxFindings: 5, Now: func() time.Time { return fixedNow },
		PlaybookRepo: func() playbookrepo.Status {
			return playbookrepo.Status{Attempted: true, LastOK: fixedNow, Files: 7, WithHeader: 3, InvalidHeader: 1, AIDescribed: 2, NoMeta: 1, Errors: 0, AIOn: true,
				Problems: []string{"playbooks/x.yml: header: unknown fix kind"}}
		}}
	if err := sn.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	recs := byKind(lines, "playbook_repo")
	if len(recs) != 1 {
		t.Fatalf("%v", recs)
	}
	for _, want := range []string{"files=7", "with_header=3", "invalid_header=1", "ai_described=2", "errors=0", "ai_on=true"} {
		if !strings.Contains(recs[0], want) {
			t.Errorf("%q lacks %q", recs[0], want)
		}
	}
	if p := byKind(lines, "playbook_repo_problem"); len(p) != 1 || !strings.Contains(p[0], "unknown fix kind") {
		t.Errorf("%v", p)
	}
	// off: nothing is listed
	buf.Reset()
	sn.PlaybookRepo = nil
	if err := sn.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "playbook_repo") {
		t.Error("listed with the feature off")
	}
}
