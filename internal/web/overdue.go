package web

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"

	"patchsight/internal/store"
)

// The overdue list (/fix/overdue, a tab of To fix; /overdue redirects to it) and the overdue parts of other pages. They exist only when [sla] is on
// (Options.SLA): without it the route is not registered and no page shows an overdue number.
// The numbers and the list come from the store's SLA queries, so a count always equals its list.

// slaTierNames name the SLA tiers (store.SLATiers).
var slaTierNames = [store.SLATiers]string{"Now", "Soon", "Plan"}

// slaLink is one filter link of the overdue list (a count with the list that holds it).
type slaLink struct {
	Label string
	N     int
	URL   template.URL
	On    bool
}

// slaView is the overdue data of a page.
type slaView struct {
	Days          [store.SLATiers]int
	Hosts, Images store.Overdue
	// the list page
	Source, Host, Digest string
	Tier                 int // -1 = all tiers
	Rows                 []store.OverdueRow
	Sources, Tiers       []slaLink
	// HostURL and ImagesURL are the lists of the host findings and of the image findings of the page's
	// scope (all, one host or one image digest), at the top.
	HostURL, ImagesURL template.URL
	// HostTiers and ImageTiers are the per-tier counts of the two sources with the list of each.
	HostTiers, ImageTiers []slaLink
}

// tierLinks are the per-tier counts of a source, each with its list (host and digest keep the page's scope).
func tierLinks(source string, o store.Overdue, host, digest string) []slaLink {
	out := make([]slaLink, store.SLATiers)
	for t := range out {
		out[t] = slaLink{slaTierNames[t], o.ByTier[t], overdueURL(source, t, host, digest), false}
	}
	return out
}

// newSLAView is the overdue data of a page that shows both sources of one scope (host "" = all hosts).
func (s *Server) newSLAView(hosts, images store.Overdue, host, digest string) *slaView {
	return &slaView{Days: *s.sla, Hosts: hosts, Images: images, Tier: -1,
		HostURL: overdueURL(store.OverdueHosts, -1, host, ""), ImagesURL: overdueURL(store.OverdueImages, -1, host, digest),
		HostTiers: tierLinks(store.OverdueHosts, hosts, host, ""), ImageTiers: tierLinks(store.OverdueImages, images, host, digest)}
}

// ImageSortURL is the overdue list of the image digest of the page, sorted by key. The image page lists
// only the first rows, so its column headers lead to the full list that is sorted in SQL.
func (v slaView) ImageSortURL(key string) template.URL {
	q := url.Values{"source": {store.OverdueImages}, "sort": {key}}
	if v.Digest != "" {
		q.Set("digest", v.Digest)
	}
	for _, c := range overdueCols("") {
		if c.Key == key && c.DescFirst {
			q.Set("dir", "desc")
		}
	}
	return template.URL("/fix/overdue?" + q.Encode()) // #nosec G203 -- fixed local path, query values encoded
}

// TierNames are the names of the SLA tiers, for the templates.
func (slaView) TierNames() []string { return slaTierNames[:] }

// overdueURL is the link to the first page of the overdue list with the filters.
func overdueURL(source string, tier int, host, digest string) template.URL {
	q := url.Values{}
	if source == store.OverdueImages {
		q.Set("source", source)
	}
	if tier >= 0 {
		q.Set("tier", strconv.Itoa(tier))
	}
	if host != "" {
		q.Set("host", host)
	}
	if digest != "" {
		q.Set("digest", digest)
	}
	if len(q) == 0 {
		return "/fix/overdue"
	}
	return template.URL("/fix/overdue?" + q.Encode()) // #nosec G203 -- fixed local path, query values encoded
}

// maxOverdueHost bounds the host filter text.
const maxOverdueHost = 255

var overdueCols = func(where string) []listCol {
	return []listCol{
		{Key: "tier", Label: "Tier"},
		{Key: "cve", Label: "CVE"},
		{Key: "where", Label: where},
		{Key: "pkg", Label: "Package"},
		{Key: "fixed", Label: "Fixed in"},
		{Key: "due", Label: "Overdue by (days)", Num: true, DescFirst: true},
	}
}

func overdueSpec(source string) listSpec {
	where := "Host"
	if source == store.OverdueImages {
		where = "Image"
	}
	return listSpec{Path: "/fix/overdue", Cols: overdueCols(where), DefSort: "tier", DefPer: 25}
}

// slaTotals reads the overdue counts of both sources for the scope, narrowed to one host when host is set.
func (s *Server) slaTotals(r *http.Request, sc store.Scope, host string) (hosts, images store.Overdue, err error) {
	ctx := r.Context()
	if host != "" {
		if hosts, err = s.store.HostOverdue(ctx, sc, host, *s.sla); err != nil {
			return
		}
		images, err = s.store.HostOverdueImages(ctx, sc, host, *s.sla)
		return
	}
	if hosts, err = s.store.OverdueScoped(ctx, sc, *s.sla, 0); err != nil {
		return
	}
	images, err = s.store.OverdueImagesScoped(ctx, sc, *s.sla)
	return
}

func (s *Server) handleOverdue(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	v := &slaView{Days: *s.sla, Source: store.OverdueHosts, Tier: -1}
	if q.Get("source") == store.OverdueImages {
		v.Source = store.OverdueImages
		if dg := q.Get("digest"); imageDigestRE.MatchString(dg) {
			v.Digest = dg
		}
	}
	if t, err := strconv.Atoi(q.Get("tier")); err == nil && t >= 0 && t < store.SLATiers {
		v.Tier = t
	}
	if h := q.Get("host"); h != "" && len(h) <= maxOverdueHost {
		v.Host = h
	}
	sc := s.scopeOf(sess.Identity).Store()
	var err error
	if v.Digest != "" {
		v.Images, err = s.store.ImageOverdue(r.Context(), sc, v.Digest, *s.sla)
	} else {
		v.Hosts, v.Images, err = s.slaTotals(r, sc, v.Host)
	}
	if err != nil {
		s.log.Error("overdue counts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	shown := v.Hosts
	if v.Source == store.OverdueImages {
		shown = v.Images
	}
	total := shown.Total
	if v.Tier >= 0 {
		total = shown.ByTier[v.Tier]
	}
	lp := parseList(q, overdueSpec(v.Source))
	if total > 0 {
		if lp.Offset() >= total { // a page past the end: show the last one
			lp.Page = (total + lp.Per - 1) / lp.Per
		}
		v.Rows, err = s.store.OverdueListScoped(r.Context(), sc, *s.sla, store.OverdueFilter{Source: v.Source, Tier: v.Tier, Digest: v.Digest, Host: v.Host, Total: total,
			Sort: lp.Sort, Desc: lp.Desc, Offset: lp.Offset(), Limit: lp.Per})
		if err != nil {
			s.log.Error("overdue list", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
	}
	if v.Digest == "" {
		v.Sources = []slaLink{
			{"Hosts", v.Hosts.Total, overdueURL(store.OverdueHosts, v.Tier, v.Host, ""), v.Source == store.OverdueHosts},
			{"Images", v.Images.Total, overdueURL(store.OverdueImages, v.Tier, v.Host, ""), v.Source == store.OverdueImages},
		}
	}
	v.Tiers = []slaLink{{"All tiers", shown.Total, overdueURL(v.Source, -1, v.Host, v.Digest), v.Tier < 0}}
	for t := range store.SLATiers {
		v.Tiers = append(v.Tiers, slaLink{slaTierNames[t], shown.ByTier[t], overdueURL(v.Source, t, v.Host, v.Digest), v.Tier == t})
	}
	f := url.Values{}
	if v.Source == store.OverdueImages {
		f.Set("source", v.Source)
	}
	if v.Tier >= 0 {
		f.Set("tier", strconv.Itoa(v.Tier))
	}
	if v.Host != "" {
		f.Set("host", v.Host)
	}
	if v.Digest != "" {
		f.Set("digest", v.Digest)
	}
	d := s.fixBase(r.Context(), sess, "overdue")
	d.SLA = v
	d.List = lp.view(f, total)
	s.render(w, http.StatusOK, "overdue", d)
}
