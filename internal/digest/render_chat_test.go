package digest

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestRenderChatTable(t *testing.T) {
	from := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 0, 7)
	grp := func(id, sev string, kev bool, hosts int) store.CVEGroup {
		return store.CVEGroup{VulnID: id, WorstSeverity: sev, KEV: kev, Hosts: hosts}
	}
	var seven []store.CVEGroup
	for i := 1; i <= 7; i++ {
		seven = append(seven, grp("CVE-2026-"+string(rune('0'+i)), "HIGH", false, i))
	}
	base := Data{From: from, To: to, ActNow: 3, Prev: -1, TopHosts: 2, NewCritical: 1, Unscanned: 4, AwaitingApproval: 5, OpenProposals: 9}

	t.Run("title and link", func(t *testing.T) {
		title, _, link := base.RenderChat("https://ps.example/")
		if title != "PatchSight weekly digest 2026-12-07 to 2026-12-13" {
			t.Errorf("title %q (the end date is the last covered day, not To)", title)
		}
		if link != "https://ps.example/vulns" {
			t.Errorf("link %q", link)
		}
	})
	t.Run("counts without optional parts", func(t *testing.T) {
		_, text, _ := base.RenderChat("https://ps.example")
		want := "Act now: 3 CVEs, on 2 hosts.\nNew critical or KEV CVEs: 1.\nHosts not scanned: 4.\nProposals: 5 wait for approval, 9 open."
		if text != want {
			t.Errorf("got:\n%s\nwant:\n%s", text, want)
		}
	})
	t.Run("change against the last digest", func(t *testing.T) {
		for _, c := range []struct {
			prev int
			want string
		}{{1, "3 CVEs (up 2 since the last digest)"}, {5, "3 CVEs (down 2 since the last digest)"}, {3, "3 CVEs (no change since the last digest)"}, {0, "3 CVEs (up 3 since the last digest)"}} {
			d := base
			d.Prev = c.prev
			if _, text, _ := d.RenderChat("https://x"); !strings.Contains(text, c.want) {
				t.Errorf("prev %d: %s", c.prev, text)
			}
		}
	})
	t.Run("top list is capped and tags KEV", func(t *testing.T) {
		d := base
		d.Top = append([]store.CVEGroup{grp("CVE-2026-100", "CRITICAL", true, 1)}, seven...)
		_, text, _ := d.RenderChat("https://x")
		lines := strings.Split(text, "\n")
		var items []string
		for _, l := range lines {
			if strings.HasPrefix(l, "- ") {
				items = append(items, l)
			}
		}
		if len(items) != chatTop {
			t.Fatalf("%d items: %v", len(items), items)
		}
		if items[0] != "- CVE-2026-100 (critical KEV, 1 hosts)" || items[1] != "- CVE-2026-1 (high, 1 hosts)" {
			t.Errorf("%v", items[:2])
		}
		if strings.Contains(text, "CVE-2026-6") {
			t.Error("more than chatTop CVEs listed")
		}
	})
	t.Run("fixed only when the patch history is on", func(t *testing.T) {
		d := base
		d.Fixed = 12
		if _, text, _ := d.RenderChat("https://x"); strings.Contains(text, "Fixed:") {
			t.Errorf("history off but Fixed listed: %s", text)
		}
		d.FixedKnown = true
		if _, text, _ := d.RenderChat("https://x"); !strings.Contains(text, "Fixed: 12 findings.") {
			t.Errorf("%s", text)
		}
		d.Fixed = 0 // zero is a real answer once the history is on
		if _, text, _ := d.RenderChat("https://x"); !strings.Contains(text, "Fixed: 0 findings.") {
			t.Errorf("%s", text)
		}
	})
	t.Run("overdue only when the SLA clock is on", func(t *testing.T) {
		d := base
		d.Overdue.Total, d.ImageOverdue.Total = 6, 2
		if _, text, _ := d.RenderChat("https://x"); strings.Contains(text, "Overdue") {
			t.Errorf("SLA off but overdue listed: %s", text)
		}
		d.SLAOn = true
		if _, text, _ := d.RenderChat("https://x"); !strings.Contains(text, "Overdue: 6 host findings, 2 image findings.") {
			t.Errorf("%s", text)
		}
	})
	t.Run("no trailing newline", func(t *testing.T) {
		if _, text, _ := base.RenderChat("https://x"); strings.HasSuffix(text, "\n") {
			t.Error("trailing newline")
		}
	})
}
