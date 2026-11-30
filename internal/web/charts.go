package web

import (
	"fmt"
	"html/template"
	"math"
	"net/url"
	"slices"

	"patchsight/internal/store"
)

// Slice is one segment of a chart (a 100% stacked bar). Class is a fixed CSS class name from
// style.css (never user data). Path/Full are filled by buildPie.
type Slice struct {
	Label string
	Count int
	Class string
	Href  template.URL // "" = no link
	Pct   string       // "37.5%", filled by buildPie
	Path  string       // SVG path of the wedge, "" when Count is 0 or the slice is the whole pie
	Full  bool         // the slice is 100% of the total
	Off   string       // left edge of the bar segment in percent ("12.50"), filled by buildPie
	Wid   string       // width of the bar segment in percent, "" when Count is 0
}

// Chart is one pie with its legend.
type Chart struct {
	Title  string
	Note   string // fixed explanation under the legend
	Total  int
	Slices []Slice
}

const (
	pieCX, pieCY, pieR = 50.0, 50.0, 48.0
)

// buildPie fills Total, the percentages and the wedge paths. Zero total gives
// no wedges (the template draws an empty ring); one slice with all the weight
// gives a circle.
func buildPie(c Chart) Chart {
	c.Total = 0
	for _, s := range c.Slices {
		c.Total += s.Count
	}
	out := make([]Slice, len(c.Slices))
	copy(out, c.Slices)
	angle := -math.Pi / 2 // start at 12 o'clock
	cum := 0.0            // running share for the stacked-bar offsets
	for i := range out {
		s := &out[i]
		s.Pct = "0%"
		if c.Total == 0 || s.Count <= 0 {
			continue
		}
		frac := float64(s.Count) / float64(c.Total)
		s.Pct = fmt.Sprintf("%.1f%%", frac*100)
		s.Off = fmt.Sprintf("%.2f", (cum)*100)
		s.Wid = fmt.Sprintf("%.2f", frac*100)
		cum += frac
		if s.Count == c.Total {
			s.Full = true
			continue
		}
		end := angle + frac*2*math.Pi
		large := 0
		if frac > 0.5 {
			large = 1
		}
		x1, y1 := pieCX+pieR*math.Cos(angle), pieCY+pieR*math.Sin(angle)
		x2, y2 := pieCX+pieR*math.Cos(end), pieCY+pieR*math.Sin(end)
		s.Path = fmt.Sprintf("M%.2f,%.2f L%.2f,%.2f A%.2f,%.2f 0 %d 1 %.2f,%.2f Z", pieCX, pieCY, x1, y1, pieR, pieR, large, x2, y2)
		angle = end
	}
	c.Slices = out
	return c
}

// vulnsLink is a /vulns URL with the given filters.
func vulnsLink(kv ...string) template.URL {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return template.URL("/vulns?" + v.Encode()) // #nosec G203 -- fixed local path, query values encoded
}

// overviewCharts turns the store counts into the three pies of the host list.
// Links go to the /vulns list with the closest filter; the list shows findings,
// the pies count packages or hosts, so the numbers differ by design.
func overviewCharts(o store.Overview) []Chart {
	pk := o
	remote := pk.PackagesVulnerableRemote
	other := pk.PackagesVulnerable - remote
	notScanned := pk.PackagesNotScanned
	none := max(pk.Packages-pk.PackagesVulnerable-notScanned, 0)
	// parked findings (store/park.go): only mentioned, and only given a slice, when parking is on
	parkNote := ""
	var parkSlice []Slice
	if o.ParkDays > 0 {
		parkNote = "Findings that have had no fix for " + fmt.Sprint(o.ParkDays) + "+ days (parked, see /vulns?fix=parked) do not count towards a host's worst severity; a host with nothing else open is shown as \"only parked findings\", never as clean. "
		parkSlice = []Slice{{Label: "Only parked findings (no fix for a long time)", Count: o.HostsOnlyParked, Class: "pie-c8", Href: vulnsLink("fix", "parked")}}
	}
	return []Chart{
		buildPie(Chart{
			Title: "Installed packages",
			Note:  "OS packages of your hosts. \"Remotely attackable\" means an open finding with network attack vector and no login needed. Packages on hosts that were never scanned or whose newest scan failed are shown apart: unknown, not clean. Language packages and container contents are not counted here.",
			Slices: []Slice{
				{Label: "With open vulnerabilities, remotely attackable without login", Count: remote, Class: "pie-c1", Href: vulnsLink("location", "host", "remote", "1")},
				{Label: "With other open vulnerabilities", Count: other, Class: "pie-c2", Href: vulnsLink("location", "host")},
				{Label: "No known open vulnerabilities", Count: none, Class: "pie-ok"},
				{Label: "On hosts not scanned (unknown)", Count: notScanned, Class: "pie-na"},
			},
		}),
		buildPie(Chart{
			Title: "Hosts by worst open severity",
			Note:  "Critical is split: \"fix available\" means the host has a critical CVE with a distro fix on a running kernel (patch it); \"fixed but reboot pending\" means the fixed kernel is already installed and only the reboot is missing; the last group has only criticals without a fix yet, in orphaned packages (left over from an older release, no configured archive carries them: remove them) or in old kernel builds that are installed but not booted (remove them; on a container patch the host kernel). " + parkNote + "Nothing is hidden: every finding stays listed. \"No known findings\" is not a safety statement: it only counts hosts that were scanned successfully with a complete, current inventory. A host that is not fully visible is counted as not covered.",
			Slices: slices.Concat([]Slice{
				{Label: "Critical, fix available", Count: o.HostsCritical - o.HostsCriticalNoAction - o.HostsCriticalReboot, Class: "pie-c1", Href: vulnsLink("severity", "CRITICAL", "fix", "available", "kernel", "active", "orphan", "none")},
				{Label: "Critical, fixed but reboot pending", Count: o.HostsCriticalReboot, Class: "pie-c7", Href: vulnsLink("severity", "CRITICAL", "kernel", "reboot")},
				{Label: "Critical, only no-fix, orphaned or old-kernel cleanup", Count: o.HostsCriticalNoAction, Class: "pie-c6", Href: vulnsLink("severity", "CRITICAL")},
				{Label: "High", Count: o.HostsHigh, Class: "pie-c2", Href: vulnsLink("severity", "HIGH")},
				{Label: "Medium", Count: o.HostsMedium, Class: "pie-c3", Href: vulnsLink("severity", "MEDIUM")},
				{Label: "Low", Count: o.HostsLow, Class: "pie-c4", Href: vulnsLink("severity", "LOW")},
				{Label: "Unrated severity", Count: o.HostsUnrated, Class: "pie-c5", Href: vulnsLink("severity", "UNKNOWN")},
			}, parkSlice, []Slice{
				{Label: "No known findings", Count: o.HostsNoKnown, Class: "pie-ok"},
				{Label: "Not covered / scan failing", Count: o.HostsNotCovered, Class: "pie-na"},
			}),
		}),
		buildPie(Chart{
			Title: "Hosts with code execution findings",
			Note:  "Open findings classed as code execution, on the host or in a scanned container image. Of the hosts without one, " + fmt.Sprint(o.CodeExecNotCovered) + " are not fully visible, so for them \"none known\" is unknown, not clean.",
			Slices: []Slice{
				{Label: "Code execution, remotely attackable without login", Count: o.HostsCodeExecRemote, Class: "pie-c1", Href: vulnsLink("impact", "code-exec", "remote", "1")},
				{Label: "Code execution, other attack paths", Count: o.HostsCodeExecOther, Class: "pie-c2", Href: vulnsLink("impact", "code-exec")},
				{Label: "None known", Count: o.HostsCodeExecNone, Class: "pie-ok"},
			},
		}),
	}
}
