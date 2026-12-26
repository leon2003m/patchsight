package digest

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestOverdueSection(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	st := openStore(t)
	st.SetHistory(store.HistoryOptions{Enabled: true})
	st.SetClock(func() time.Time { return t0 })
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Pkg: "libx", Installed: "1", VulnID: "CVE-2026-0009", Severity: "HIGH", FixedVersion: "2", Status: "affected", Title: "bad bug",
		AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec, SourceName: "x", SourceVersion: "1"}
	if err := st.SaveScan(ctx, "web1", "h", "db", []store.Finding{f}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC) // 17 days after the fix
	st.SetClock(func() time.Time { return now })
	d, err := Build(ctx, st, now, -1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, body := d.Render("https://ps.example"); strings.Contains(body, "OVERDUE") {
		t.Error("the overdue section is in the mail while the SLA clock is off")
	}
	if err := d.AddOverdue(ctx, st, [3]int{7, 30, 90}, 5); err != nil {
		t.Fatal(err)
	}
	_, body := d.Render("https://ps.example")
	for _, want := range []string{"OVERDUE", "1 findings with a fix are past their SLA limit: 1 Now (and KEV) (7 days)",
		"CVE-2026-0009 on web1 (Now, 10 days over) https://ps.example/cves/CVE-2026-0009"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	d.Overdue = store.Overdue{}
	if _, body := d.Render("https://ps.example"); !strings.Contains(body, "No fixable finding is past its SLA limit") {
		t.Errorf("empty section:\n%s", body)
	}
}
