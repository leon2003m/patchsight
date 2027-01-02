package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// containersSpec is the sort whitelist of /containers (image groups). Default: image name.
var containersSpec = listSpec{
	Path: "/containers", DefSort: "name", DefPer: store.MaxContainerImagesPage,
	Cols: []listCol{
		{Key: "name", Label: "Image reference"},
		{Key: "digest", Label: "Digest"},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
		{Key: "containers", Label: "Running", Num: true, DescFirst: true},
		{Key: "scan", Label: "Scan"},
		{Key: "scanned", Label: "Last scan", DescFirst: true},
		{Key: "findings", Label: "Findings", DescFirst: true},
		{Key: "actnow", Label: "Act now", Num: true, DescFirst: true},
		{Key: "digests", Label: "Number of digests", Num: true, DescFirst: true, BarOnly: true},
	},
}

// handleContainers is the fleet-wide container view: every container of the
// hosts in the user's scope, grouped by image, with the hosts running it, its
// scan state and finding counts. An image that was not scanned is never shown
// as clean, and hosts without a current container list are counted.
func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if rs := []rune(query); len(rs) > store.MaxContainerQueryRunes {
		query = string(rs[:store.MaxContainerQueryRunes])
	}
	if q.Get("view") == "containers" {
		s.handleContainerList(w, r, sess, query)
		return
	}
	lp := parseList(q, containersSpec)
	readInv := func() (store.ContainerInventory, error) {
		return s.store.ContainerInventoryScoped(r.Context(), s.scopeOf(sess.Identity).Store(), store.ContainerFilter{
			Query: query, Offset: lp.Offset(), Limit: lp.Per, Sort: lp.Sort, Desc: lp.Desc,
		})
	}
	inv, err := readInv()
	inv, err = lastPage(&lp, inv, err, len(inv.Images), inv.Total, readInv)
	if err != nil {
		s.log.Error("container inventory", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Containers")
	d.Ctrs = inv
	d.CtrView = "images"
	s.containersOverdue(r, s.scopeOf(sess.Identity).Store(), &d)
	d.PkgQuery = query
	f := url.Values{}
	if query != "" {
		f.Set("q", query)
	}
	d.List = lp.view(f, inv.Total)
	s.render(w, http.StatusOK, "containers", d)
}

// containerListSpec is the sort whitelist of the flat container list (/containers?view=containers).
var containerListSpec = listSpec{
	Path: "/containers", DefSort: "name", DefPer: store.MaxContainerImagesPage,
	Cols: []listCol{
		{Key: "name", Label: "Container"},
		{Key: "image", Label: "Image"},
		{Key: "host", Label: "Host"},
		{Key: "state", Label: "State"},
		{Key: "scan", Label: "Scan"},
		{Key: "findings", Label: "Findings", Num: true, DescFirst: true},
	},
}

// handleContainerList is the flat view of /containers: one row per container, container -> image -> host.
func (s *Server) handleContainerList(w http.ResponseWriter, r *http.Request, sess Session, query string) {
	lp := parseList(r.URL.Query(), containerListSpec)
	readRes := func() (store.ContainerList, error) {
		return s.store.ContainerListScoped(r.Context(), s.scopeOf(sess.Identity).Store(), lp.filter(query))
	}
	res, err := readRes()
	res, err = lastPage(&lp, res, err, len(res.Rows), res.Total, readRes)
	if err != nil {
		s.log.Error("container list", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Containers")
	d.CtrList = res
	d.CtrView = "containers"
	s.containersOverdue(r, s.scopeOf(sess.Identity).Store(), &d)
	d.PkgQuery = query
	f := url.Values{"view": {"containers"}}
	if query != "" {
		f.Set("q", query)
	}
	d.List = lp.view(f, res.Total)
	s.render(w, http.StatusOK, "containers", d)
}

// imageDigestRE is the shape of an image digest as the collector stores it.
var imageDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var imageFindingCols = []listCol{
	{Key: "sev", Label: "Severity"},
	{Key: "cve", Label: "CVE"},
	{Key: "pkg", Label: "Package"},
	{Key: "fixed", Label: "Fixed in"},
	{Key: "act", Label: "Act now"},
}

// imageOverdueRows is how many overdue findings the image page lists; the list page has all.
const imageOverdueRows = 25

// containersOverdue sets the overdue note of the /containers page (the image findings of the scope).
func (s *Server) containersOverdue(r *http.Request, sc store.Scope, d *pageData) {
	if s.sla == nil {
		return
	}
	o, err := s.store.OverdueImagesScoped(r.Context(), sc, *s.sla)
	if err != nil {
		s.log.Error("containers overdue", "err", err) // the page stays usable without the note
		return
	}
	d.SLA = s.newSLAView(store.Overdue{}, o, "", "")
}

// handleImage is the detail page of one image digest: where it runs, how it was scanned, its findings.
func (s *Server) handleImage(w http.ResponseWriter, r *http.Request, sess Session) {
	digest := r.PathValue("digest")
	if !imageDigestRE.MatchString(digest) {
		s.fail(w, sess, http.StatusNotFound, "Image not found.")
		return
	}
	lp := parseList(r.URL.Query(), listSpec{Path: "/images/" + digest, Cols: imageFindingCols, DefSort: "sev", DefPer: store.MaxContainerImagesPage})
	readRes := func() (store.ImageDetail, error) {
		return s.store.ImageDetailScoped(r.Context(), s.scopeOf(sess.Identity).Store(), digest, lp.Sort, lp.Desc, lp.Offset(), lp.Per)
	}
	res, err := readRes()
	res, err = lastPage(&lp, res, err, len(res.Findings), res.Total, readRes)
	if err != nil {
		s.log.Error("image detail", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !res.Found {
		s.fail(w, sess, http.StatusNotFound, "Image not found.")
		return
	}
	d := s.base(sess, "Image "+shortDigest(digest))
	d.Image = res
	if s.sla != nil {
		sc := s.scopeOf(sess.Identity).Store()
		ov, err := s.store.ImageOverdue(r.Context(), sc, digest, *s.sla)
		if err == nil && ov.Total > 0 {
			var rows []store.OverdueRow
			rows, err = s.store.OverdueListScoped(r.Context(), sc, *s.sla, store.OverdueFilter{Source: store.OverdueImages, Digest: digest, Tier: -1,
				Sort: "due", Desc: true, Limit: imageOverdueRows})
			d.SLA = s.newSLAView(store.Overdue{}, ov, "", digest)
			d.SLA.Rows = rows
		} else if err == nil {
			d.SLA = s.newSLAView(store.Overdue{}, ov, "", digest)
		}
		if err != nil {
			s.log.Error("image overdue", "err", err) // the page stays usable without the card
			d.SLA = nil
		}
	}
	d.List = lp.view(nil, res.Total)
	s.render(w, http.StatusOK, "image", d)
}

// filter is the store query of a request: the search text with the sort and page of the list.
func (p listParams) filter(query string) store.ListFilter {
	return store.ListFilter{Query: query, Offset: p.Offset(), Limit: p.Per, Sort: p.Sort, Desc: p.Desc}
}
