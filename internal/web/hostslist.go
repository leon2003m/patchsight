package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"patchsight/internal/store"
	"patchsight/internal/updatecover"
)

// /hosts is a server-side sorted and paged table (listing.go). The store orders and cuts the host names in
// SQL (Store.HostsOrderPage): the stored keys read the host and rollup tables, the computed keys (CVEs, data,
// auto-update, last report) read numbers that this handler gives for each host, because they depend on the
// clock, on the image scans or on a file outside the database. Without a stored rollup for every host the
// store says no, and the handler orders the hosts itself with the same keys (the page is right, only slower).

func hostsSpec(updateOn bool) listSpec {
	cols := []listCol{
		{Key: store.HostSortHost, Label: "Host"}, {Key: store.HostSortIP, Label: "IP"}, {Key: store.HostSortType, Label: "Type", Title: "Machine type: VM, physical, container host / system container (LXC); unknown until the agent reports it"},
		{Key: store.HostSortPackages, Label: "Packages", Num: true, DescFirst: true}, {Key: store.HostSortContainers, Label: "Containers", Num: true, DescFirst: true},
		{Key: store.HostSortOS, Label: "OS"}, {Key: "cves", Label: "CVEs", Num: true, DescFirst: true, Title: "Open findings in the packages of the host. Findings in the images of its containers are not in this number: the host page shows both."}, {Key: "data", Label: "Data", Title: "Fresh, incomplete or unknown: can the inventory and the scan of this host be trusted? The reason is in the tooltip."},
	}
	if updateOn {
		cols = append(cols, listCol{Key: "update", Label: "Auto-update", Title: "Is the host reached by the automatic OS update job?"})
	}
	cols = append(cols, listCol{Key: "reboot", Label: "Reboot needed", DescFirst: true, Title: "Does the host report a pending reboot (for example after a kernel or libc update)? Unknown until the agent reports it. The host page shows the time of the last report."})
	// the default order is "worst first"; it is no column, so no header shows it as active
	return listSpec{Path: "/hosts", Cols: cols, DefSort: store.HostSortWorst, DefPer: 50}
}

// hostKeys are the numbers of the computed sort keys of a host.
func hostKeys(h store.HostSummary, v updatecover.Verdict) map[string]int64 {
	return map[string]int64{"cves": int64(h.CVESortKey()), "data": int64(h.DataRank()), "update": int64(v.SortKey()), "reboot": rebootKey(h.RebootRequired)}
}

// rebootKey orders the reboot state: no reboot (0), unknown (1), reboot needed (2). Descending puts the hosts
// that need a reboot first, then the hosts whose state is unknown.
func rebootKey(r *bool) int64 {
	switch {
	case r == nil:
		return 1
	case *r:
		return 2
	}
	return 0
}

// hostsFilterValues are the query values that every link of the table keeps.
func hostsFilterValues(d *pageData) url.Values {
	f := url.Values{}
	set := func(k, v string) {
		if v != "" {
			f.Set(k, v)
		}
	}
	set("update", d.FilterUpdate)
	set("state", d.FilterState)
	set("rollout", d.FilterRollout)
	set("subnet", d.FilterSubnet)
	if d.HideUnknown && d.FilterSubnet != "" {
		f.Set("hide_unknown", "1")
	}
	return f
}

// pageHosts orders and cuts the filtered hosts (all) and returns the rows of the page. filtered says whether a
// filter that the handler evaluates is active; the SQL order then only keeps the names of all.
func (s *Server) pageHosts(ctx context.Context, r *http.Request, d *pageData, sc store.Scope, all []store.HostSummary, filtered bool) []store.HostSummary {
	p := parseList(r.URL.Query(), hostsSpec(d.UpdateOn))
	if len(all) > 0 && p.Offset() >= len(all) { // a page past the end: show the last one
		p.Page = (len(all) + p.Per - 1) / p.Per
	}
	d.List = p.view(hostsFilterValues(d), len(all)) // after the clamp: the pager of the Go fallback too
	by := make(map[string]store.HostSummary, len(all))
	for _, h := range all {
		by[h.Name] = h
	}
	o := store.HostOrder{Sort: p.Sort, Desc: p.Desc, Offset: p.Offset(), Limit: p.Per}
	if filtered {
		o.Only = make([]string, len(all))
		for i, h := range all {
			o.Only[i] = h.Name
		}
	}
	if slices.Contains(store.HostSortKeyed, p.Sort) {
		o.Keys = make(map[string]int64, len(all))
		for _, h := range all {
			o.Keys[h.Name] = hostKeys(h, d.UpdateV[h.Name])[p.Sort]
		}
	}
	if os, ok := s.store.(interface {
		HostsOrderPage(context.Context, store.Scope, store.HostOrder) ([]string, int, bool, error)
	}); ok {
		names, total, ok, err := os.HostsOrderPage(ctx, sc, o)
		if err != nil {
			s.log.Error("order hosts", "err", err)
		} else if ok && total == len(all) {
			d.List = p.view(hostsFilterValues(d), total)
			out := make([]store.HostSummary, 0, len(names))
			for _, n := range names {
				if h, ok := by[n]; ok {
					out = append(out, h)
				}
			}
			return out
		}
	}
	return orderHostsInGo(all, p, d.UpdateV)
}

// orderHostsInGo is the fallback of pageHosts: the same keys and the same ties as HostsOrderPage, in Go.
func orderHostsInGo(all []store.HostSummary, p listParams, upd map[string]updatecover.Verdict) []store.HostSummary {
	hosts := slices.Clone(all)
	minIP := func(h store.HostSummary) string {
		m := ""
		for _, ip := range h.IPs {
			if m == "" || ip < m {
				m = ip
			}
		}
		return m
	}
	key := func(a, b store.HostSummary) int {
		switch p.Sort {
		case store.HostSortHost:
			return strings.Compare(a.Name, b.Name)
		case store.HostSortIP:
			return strings.Compare(minIP(a), minIP(b))
		case store.HostSortType:
			return cmp.Or(strings.Compare(a.VirtContainer, b.VirtContainer), strings.Compare(a.VirtMachine, b.VirtMachine))
		case store.HostSortOS:
			return strings.Compare(strings.ToLower(a.OS.Pretty), strings.ToLower(b.OS.Pretty))
		case store.HostSortPackages:
			return cmp.Compare(a.Packages, b.Packages)
		case store.HostSortContainers:
			return cmp.Compare(a.Containers, b.Containers)
		case "cves", "data", "update", "reboot":
			return cmp.Compare(hostKeys(a, upd[a.Name])[p.Sort], hostKeys(b, upd[b.Name])[p.Sort])
		}
		// worst first: most open critical, then most open high findings (parked ones do not count), then most upgradable packages
		return cmp.Or(openCritical(b)-openCritical(a), b.OpenHigh()-a.OpenHigh(), b.Upgradable-a.Upgradable)
	}
	slices.SortStableFunc(hosts, func(a, b store.HostSummary) int {
		if p.Sort == store.HostSortIP { // a host without an IP comes last in both directions
			if x, y := minIP(a) == "", minIP(b) == ""; x != y {
				if x {
					return 1
				}
				return -1
			}
		}
		c := key(a, b)
		if p.Sort == store.HostSortWorst { // the order of the key is worst first; the direction flips it
			if p.Desc {
				c = -c
			}
		} else if p.Desc {
			c = -c
		}
		return cmp.Or(c, strings.Compare(a.Name, b.Name))
	})
	lo := min(p.Offset(), len(hosts))
	return hosts[lo:min(lo+p.Per, len(hosts))]
}

// rolloutLink is one entry of the rollout summary above the host list.
type rolloutLink struct {
	State, Label, Fix string
	Count             int
}

// rolloutLinks lists the states that need action, with their counts.
func rolloutLinks(c store.RolloutCounts) []rolloutLink {
	out := make([]rolloutLink, 0, len(store.RolloutStates))
	for _, st := range store.RolloutStates {
		l := rolloutLink{State: st, Label: store.RolloutLabel(st), Fix: store.RolloutFix(st), Count: c.Of(st)}
		out = append(out, l)
	}
	return out
}
