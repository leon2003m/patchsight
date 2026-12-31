package web

// The breadcrumb line above the heading of every page below the top level. One
// shared template (layout.html) renders it; the steps are built here, from the
// page name and the title, unless a handler sets pageData.Crumbs itself (the
// object pages with tabs do, because they know the object and the tab).
//
// The rule behind it: the depth is fixed at list, then detail page, then action.
// A crumb is a way back up that chain; it never leads sideways into another list.
// The menu group of the chain stands before it (crumbGroup; phones hide it).
// Pages whose section bar already names the section (the History pages, the
// library list) have no breadcrumb. The crumbs replace separate "back" links.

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
	"module":            {"Software modules", "/modules"},
	"confirmation":      {"Confirmed software", "/confirmations"},
}

// crumbGroups is the menu group of the top-level list a trail starts with (the
// same groups as the menu in layout.html).
var crumbGroups = map[string]string{
	"/proposals": "Act now",
	"/hosts":     "Inventory", "/vulns": "Inventory", "/packages": "Inventory", "/containers": "Inventory", "/confirmations": "Inventory",
	"/sources": "Coverage", "/cryptography": "Coverage", "/firmware": "Coverage", "/assets": "Coverage", "/modules": "Coverage",
}

// crumbGroup is the menu group of a trail ("" = no trail).
func crumbGroup(c []crumb) string {
	if len(c) == 0 {
		return ""
	}
	return crumbGroups[c[0].URL]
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
		back := "/cryptography/libraries"
		if d.CryptoLib != nil && d.CryptoLib.BackURL != "" {
			back = d.CryptoLib.BackURL // the versions of this library
		}
		return []crumb{{"Cryptography", "/cryptography"}, {"Libraries", back}, {d.Title, ""}}
	}
	if p, ok := crumbParent[page]; ok {
		return []crumb{p, {d.Title, ""}}
	}
	return nil
}
