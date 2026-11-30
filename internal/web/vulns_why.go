package web

import (
	"context"
	"fmt"

	"patchsight/internal/store"
)

// The "Why now" column of /vulns: plain reasons a row is urgent, shown as small
// chips. Display only; nothing here changes ranking, counting or stored values.

func epssChip(score float64) string { return fmt.Sprintf("EPSS %.2f", score) }

// whyOfGroup lists the reasons of one CVE row.
func whyOfGroup(g store.CVEGroup) []string {
	var w []string
	if g.KEV {
		w = append(w, "in KEV")
		if g.Ransomware {
			w = append(w, "used by ransomware")
		}
	}
	if g.HasEPSS && g.EPSS > 0 {
		w = append(w, epssChip(g.EPSS))
	}
	if g.RemoteUnauth {
		w = append(w, "remote, no login")
	} else if g.Worst == store.TierNow {
		w = append(w, "network attack, high impact")
	}
	switch {
	case g.WithFix > 0 && g.NoFix == 0:
		w = append(w, "fix available")
	case g.WithFix > 0:
		w = append(w, "fix for some hosts")
	default:
		w = append(w, "no fix yet")
	}
	return w
}

// whyOfListed lists the reasons of each listed finding (same order as l). KEV and
// EPSS come from the feeds for the CVEs of the page only. A failed lookup leaves
// those chips out.
func (s *Server) whyOfListed(ctx context.Context, ss store.Scope, l []store.ListedFinding) [][]string {
	ids := make([]string, 0, len(l))
	seen := map[string]bool{}
	for _, f := range l {
		if !seen[f.VulnID] {
			seen[f.VulnID] = true
			ids = append(ids, f.VulnID)
		}
	}
	kev, err := s.store.KEVOfScoped(ctx, ss, ids)
	if err != nil {
		s.log.Error("why now: kev", "err", err)
	}
	epss, err := s.store.EPSSOfScoped(ctx, ss, ids)
	if err != nil {
		s.log.Error("why now: epss", "err", err)
	}
	out := make([][]string, len(l))
	for i, f := range l {
		var w []string
		if k, ok := kev[f.VulnID]; ok {
			w = append(w, "in KEV")
			if k.Ransomware {
				w = append(w, "used by ransomware")
			}
		}
		if e, ok := epss[f.VulnID]; ok && e.Score > 0 {
			w = append(w, epssChip(e.Score))
		}
		if f.RemoteUnauth {
			w = append(w, "remote, no login")
		} else if f.Priority() == store.TierNow {
			w = append(w, "network attack, high impact")
		}
		if f.FixedVersion != "" {
			w = append(w, "fix available")
		} else {
			w = append(w, "no fix yet")
		}
		out[i] = w
	}
	return out
}
