package web

import (
	"net/url"
)

// /vulns lists the CVE rows or the findings of one filter. The whitelisted
// ?sort= column, ?dir=, ?per= and ?page= go to the store, which orders and cuts
// the complete result in SQL (rows with an equal key keep the urgency order), so
// every row is reachable. The headers are the shared server-side sort headers
// (listing.go), not the client-side script, which would sort severities
// alphabetically.

var vulnCVESpec = listSpec{Path: "/vulns", DefPer: 25, Cols: []listCol{
	{Key: "id", Label: "CVE"}, {Key: "priority", Label: "Priority"}, {Key: "severity", Label: "Severity", DescFirst: true},
	{Key: "whynow", Label: "Why now"}, {Key: "hosts", Label: "Hosts", DescFirst: true}, {Key: "findings", Label: "Findings", DescFirst: true},
	{Key: "pkgs", Label: "Packages"}, {Key: "fix", Label: "Fix available"}, {Key: "vendor", Label: "Vendor says"},
}}

var vulnFindSpec = listSpec{Path: "/vulns", DefPer: 25, Cols: []listCol{
	{Key: "id", Label: "CVE"}, {Key: "priority", Label: "Priority"}, {Key: "severity", Label: "Severity", DescFirst: true},
	{Key: "host", Label: "Host and location"}, {Key: "package", Label: "Package"}, {Key: "fix", Label: "Fixed in"},
	{Key: "seen", Label: "First seen"}, {Label: "Details", NoSort: true},
	// the detail fields sit in the closed "details" of a row: their sort keys are in the "Also sort by" bar
	{Key: "whynow", Label: "Why now", BarOnly: true}, {Key: "attack", Label: "Attack path", BarOnly: true},
	{Key: "vex", Label: "Vendor and VEX", BarOnly: true}, {Key: "status", Label: "Status", BarOnly: true},
}}

// sortKey is the store sort key of the request ("" = the urgency order).
func (p listParams) sortKey() string { return p.Sort }

// vulnListParams parses the sort and page parameters of /vulns for the view of d
// and returns them with the function that builds the header view for a total.
// Default order: without a search the store's urgency order; with a search q= the
// severity, most severe first, ties in the urgency order.
func vulnListParams(d *pageData, q url.Values) (*listParams, func(total int) *ListView) {
	spec := vulnFindSpec
	if d.CVEView {
		spec = vulnCVESpec
	}
	if d.FilterQuery != "" {
		spec.DefSort, spec.DefDesc = "severity", true
	}
	p := parseList(q, spec)
	// the filters every link and the page-size form keep: the validated values of
	// the request (a host the viewer cannot see or a hostile id is never echoed)
	filters := url.Values{}
	set := func(k, v string) {
		if v != "" {
			filters.Set(k, v)
		}
	}
	set("host", d.FilterHost)
	set("severity", d.FilterSev)
	set("vector", d.FilterVector)
	set("impact", d.FilterImpact)
	if d.FilterRemote {
		set("remote", "1")
	}
	if d.FilterCVE == "" || d.FilterQuery != d.FilterCVE {
		set("q", d.FilterQuery)
	}
	set("cve", d.FilterCVE)
	set("priority", d.FilterPrio)
	set("type", d.FilterType)
	if d.FilterType == "" { // the type implies the location
		set("location", d.FilterLoc)
	}
	set("kernel", d.FilterKernel)
	set("orphan", d.FilterOrphan)
	set("thirdparty", d.FilterThird)
	set("fix", d.FilterFix)
	set("subnet", d.FilterSubnet)
	if d.HideUnknown {
		set("hide_unknown", "1")
	}
	if !d.CVEView {
		set("view", "findings")
	}
	return &p, func(total int) *ListView { return p.view(filters, total) }
}
