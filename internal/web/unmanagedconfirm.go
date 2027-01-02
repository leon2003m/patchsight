package web

// Confirmations of software outside the package manager: an admin says that a
// path on a host (or on every host of the tenant) is product X version Y, and
// PatchSight matches the product against NVD by CPE (the external-asset
// matcher). Reads go through the scoped store methods: a confirmation of
// another tenant is 404. Writes need the admin role for the tenant of the
// host or the confirmation. The routes sit behind the central route table, so
// the origin and CSRF checks apply to every POST.

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"patchsight/internal/store"
)

// confView is the data of the confirmation pages.
type confView struct {
	C        store.UnmanagedConfirmation
	Findings []store.AssetFinding
	// Form values (the confirm form of a path that has no confirmation yet).
	Host, Kind, Path, Product, Vendor, CPEProduct, Version string
	AllHosts                                               bool
	Editing                                                bool
	// Hints are name-collision warnings (text only): a package or another CPE
	// vendor with the same name as the confirmed product.
	Hints []string
}

func confPath(id int64) string { return "/confirmations/" + strconv.FormatInt(id, 10) }

// confKind maps the kind of a software row (file, proc) or the query value to the store kind.
func confKind(v string) string {
	switch v {
	case "file", "files":
		return store.UnmanagedFile
	case "proc", "process", "procs":
		return store.UnmanagedProcess
	case "kmod":
		return store.UnmanagedKmod
	}
	return ""
}

// rowKind maps the store kind of a confirmation to the kind of a software row (file, proc, kmod).
func rowKind(kind string) string {
	switch kind {
	case store.UnmanagedProcess:
		return "proc"
	case store.UnmanagedKmod:
		return "kmod"
	}
	return "file"
}

// confOf finds the confirmation of a software row of the host page (nil = none).
func confOf(m map[string]*store.UnmanagedConfirmation, kind, path string) *store.UnmanagedConfirmation {
	return m[kind+"|"+path]
}

// hostConfirmations reads the confirmations that apply to host, for the
// software page: one per row key (a confirmation for the host wins over one
// for all hosts), plus the stale ones.
func (s *Server) hostConfirmations(r *http.Request, sc store.Scope, host string) (map[string]*store.UnmanagedConfirmation, []store.UnmanagedConfirmation, error) {
	cs, err := s.store.HostUnmanagedConfirmationsScoped(r.Context(), sc, host)
	if err != nil {
		return nil, nil, err
	}
	by := map[string]*store.UnmanagedConfirmation{}
	var stale []store.UnmanagedConfirmation
	for i := range cs {
		c := cs[i]
		if c.Stale {
			stale = append(stale, c)
		}
		k := rowKind(c.Kind)
		k += "|" + c.Path
		if old, ok := by[k]; !ok || (old.Host == "" && c.Host != "") {
			by[k] = &cs[i]
		}
	}
	return by, stale, nil
}

// handleConfirmForm shows the form that confirms one unmanaged entry of a host
// (or edits its confirmation).
func (s *Server) handleConfirmForm(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc, ok := s.adminForHost(w, r, sess, host)
	if !ok {
		return
	}
	kind, path := confKind(r.URL.Query().Get("kind")), r.URL.Query().Get("path")
	if kind == "" || path == "" {
		s.failTitled(w, sess, http.StatusBadRequest, "Confirmation not saved", "The kind or the path is missing. Open the item from the list again.")
		return
	}
	by, _, err := s.hostConfirmations(r, sc.Store(), host)
	if err != nil {
		s.writeFailed(w, sess, "confirm form", err)
		return
	}
	d := s.base(sess, "Confirm "+path)
	d.Crumbs = []crumb{{"Hosts", "/hosts"}, {host, hostPath(host)}, {"Software", hostPath(host) + "/software?origin=unmanaged"}, {d.Title, ""}}
	v := &confView{Host: host, Kind: kind, Path: path}
	k := rowKind(kind)
	if c := by[k+"|"+path]; c != nil {
		v.C, v.Editing = *c, true
		v.Product, v.Vendor, v.CPEProduct, v.Version, v.AllHosts = c.Product, c.CPEVendor, c.CPEProduct, c.Version, c.Host == ""
		if v.Hints, err = s.store.ConfirmationCollisionsOfScoped(r.Context(), sc.Store(), *c); err != nil {
			s.writeFailed(w, sess, "confirm form", err)
			return
		}
	}
	d.Conf = v
	s.render(w, http.StatusOK, "confirm_unmanaged", d)
}

// handleConfirmSave records (or updates) a confirmation.
func (s *Server) handleConfirmSave(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc, ok := s.adminForHost(w, r, sess, host)
	if !ok {
		return
	}
	in := store.UnmanagedConfirmationInput{Host: host, Kind: confKind(r.PostFormValue("kind")), Path: r.PostFormValue("path"),
		AllHosts: r.PostFormValue("scope") == "all", Product: r.PostFormValue("product"),
		CPEVendor: r.PostFormValue("vendor"), CPEProduct: r.PostFormValue("cpe_product"), Version: r.PostFormValue("version")}
	c, err := s.store.ConfirmUnmanagedScoped(r.Context(), sc.AdminStore(), sess.Name, in)
	if err != nil {
		s.writeFailed(w, sess, "confirm unmanaged", err)
		return
	}
	http.Redirect(w, r, doneURL(confPath(c.ID), "conf-saved"), http.StatusSeeOther)
}

func confID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// confAdmin loads the confirmation and checks the admin role for its tenant.
func (s *Server) confAdmin(w http.ResponseWriter, r *http.Request, sess Session) (Scope, store.UnmanagedConfirmation, bool) {
	sc := s.scopeOf(sess.Identity)
	id, ok := confID(r)
	if !ok {
		s.notFound(w, sess)
		return sc, store.UnmanagedConfirmation{}, false
	}
	c, found, err := s.store.GetUnmanagedConfirmationScoped(r.Context(), sc.Store(), id)
	if err != nil {
		s.log.Error("get confirmation", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return sc, c, false
	}
	if !found {
		s.notFound(w, sess)
		return sc, c, false
	}
	if sc.RoleFor(c.TenantID) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the confirmation's tenant", "user", sess.Name, "confirmation", c.ID, "tenant", c.TenantID)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this tenant.")
		return sc, c, false
	}
	return sc, c, true
}

// handleConfirmEdit changes product, CPE and version of a confirmation.
func (s *Server) handleConfirmEdit(w http.ResponseWriter, r *http.Request, sess Session) {
	sc, c, ok := s.confAdmin(w, r, sess)
	if !ok {
		return
	}
	in := store.UnmanagedConfirmationInput{Product: r.PostFormValue("product"), CPEVendor: r.PostFormValue("vendor"),
		CPEProduct: r.PostFormValue("cpe_product"), Version: r.PostFormValue("version")}
	if err := s.store.EditUnmanagedConfirmationScoped(r.Context(), sc.AdminStore(), sess.Name, c.ID, in); err != nil {
		s.writeConfFailed(w, sess, "edit confirmation", err)
		return
	}
	http.Redirect(w, r, doneURL(confPath(c.ID), "conf-edited"), http.StatusSeeOther)
}

// handleConfirmRemove deletes a confirmation.
func (s *Server) handleConfirmRemove(w http.ResponseWriter, r *http.Request, sess Session) {
	sc, c, ok := s.confAdmin(w, r, sess)
	if !ok {
		return
	}
	if r.PostFormValue("understand") != "1" {
		s.failTitled(w, sess, http.StatusBadRequest, "Nothing removed", "Nothing was removed. Tick the box to confirm the removal, then try again.")
		return
	}
	if err := s.store.RemoveUnmanagedConfirmationScoped(r.Context(), sc.AdminStore(), sess.Name, c.ID); err != nil {
		s.writeConfFailed(w, sess, "remove confirmation", err)
		return
	}
	http.Redirect(w, r, doneURL("/confirmations", "conf-removed"), http.StatusSeeOther)
}

func (s *Server) writeConfFailed(w http.ResponseWriter, sess Session, what string, err error) {
	if errors.Is(err, store.ErrNoConfirmation) {
		s.notFound(w, sess)
		return
	}
	s.writeFailed(w, sess, what, err)
}

// handleConfirmations lists the confirmations the user may see.
func (s *Server) handleConfirmations(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity)
	cs, err := s.store.ListUnmanagedConfirmationsScoped(r.Context(), sc.Store())
	if err != nil {
		s.log.Error("list confirmations", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Confirmed unmanaged software")
	d.ConfList = cs
	s.render(w, http.StatusOK, "confirmations", d)
}

// handleConfirmation shows one confirmation with its findings.
func (s *Server) handleConfirmation(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity)
	id, ok := confID(r)
	if !ok {
		s.notFound(w, sess)
		return
	}
	c, found, err := s.store.GetUnmanagedConfirmationScoped(r.Context(), sc.Store(), id)
	if err == nil && found {
		var fs []store.AssetFinding
		var hints []string
		if fs, err = s.store.FindingsOfAssetScoped(r.Context(), sc.Store(), c.AssetID()); err == nil {
			hints, err = s.store.ConfirmationCollisionsOfScoped(r.Context(), sc.Store(), c)
		}
		if err == nil {
			d := s.base(sess, c.Product+" "+c.Version)
			d.Admin = sc.RoleFor(c.TenantID) == RoleAdmin
			d.Conf = &confView{C: c, Findings: fs, Hints: hints, Host: c.Host, Product: c.Product, Vendor: c.CPEVendor, CPEProduct: c.CPEProduct, Version: c.Version}
			s.render(w, http.StatusOK, "confirmation", d)
			return
		}
	}
	if err != nil {
		s.log.Error("get confirmation", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	s.notFound(w, sess)
}

// confirmURL is the form link of an unmanaged row of a host page.
func confirmURL(base, kind, path string) string {
	k := "file"
	switch kind {
	case "proc", store.UnmanagedProcess:
		k = "process"
	case store.UnmanagedKmod:
		k = "kmod"
	}
	return base + "/confirm?kind=" + k + "&path=" + url.QueryEscape(path)
}
