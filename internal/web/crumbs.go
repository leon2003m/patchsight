package web

// The breadcrumb line above the heading of every page below the top level. One
// shared template (layout.html) renders it; the steps are built here, from the
// page name and the title, unless a handler sets pageData.Crumbs itself (the
// object pages with tabs do, because they know the object and the tab).
//
// The rule behind it: the depth is fixed at list, then detail page, then action.
// A crumb is a way back up that chain; it never leads sideways into another list.

// crumb is one step; URL "" is the current page (not a link).
type crumb struct{ Label, URL string }

// crumbParent is the top-level list a detail page belongs to.
var crumbParent = map[string]crumb{
	"image":             {"Containers", "/containers"},
	"proposal":          {"Proposals", "/proposals"},
	"source":            {"Sources", "/sources"},
	"asset":             {"Assets", "/assets"},
	"crypto_endpoint":   {"Cryptography", "/cryptography"},
	"firmware_matching": {"Firmware", "/firmware"},
	"history_day":       {"History", "/history"},
	"history_changes":   {"History", "/history"},
	"history_trends":    {"History", "/history"},
	"assess_bulk":       {"Vulnerabilities", "/vulns"},
}

// hostCrumbs is Hosts / host [/ tab].
func hostCrumbs(host, tab string) []crumb {
	if tab == "" || tab == "Overview" {
		return []crumb{{"Hosts", "/hosts"}, {host, ""}}
	}
	return []crumb{{"Hosts", "/hosts"}, {host, hostPath(host)}, {tab, ""}}
}

// autoCrumbs derives the steps of a page that did not set them. A top-level
// page has none.
func autoCrumbs(page string, d pageData) []crumb {
	switch page {
	case "host", "host_vulns", "host_software", "host_containers", "host_facts", "history_host":
		if d.Crumb == "" {
			return nil
		}
		return hostCrumbs(d.Crumb, d.TabTitle)
	case "crypto_lib":
		return []crumb{{"Cryptography", "/cryptography"}, {"Libraries", "/cryptography/libraries"}, {d.Title, ""}}
	case "crypto_libs":
		return []crumb{{"Cryptography", "/cryptography"}, {"Libraries", ""}}
	}
	if p, ok := crumbParent[page]; ok {
		return []crumb{p, {d.Title, ""}}
	}
	return nil
}
