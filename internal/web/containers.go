package web

import (
	"net/http"
	"net/url"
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
		{Key: "findings", Label: "Findings", DescFirst: true},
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
	lp := parseList(q, containersSpec)
	inv, err := s.store.ContainerInventoryScoped(r.Context(), s.scopeOf(sess.Identity).Store(), store.ContainerFilter{
		Query: query, Offset: lp.Offset(), Limit: lp.Per, Sort: lp.Sort, Desc: lp.Desc,
	})
	if err != nil {
		s.log.Error("container inventory", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Containers")
	d.Ctrs = inv
	d.PkgQuery = query
	f := url.Values{}
	if query != "" {
		f.Set("q", query)
	}
	d.List = lp.view(f, inv.Total)
	s.render(w, http.StatusOK, "containers", d)
}
