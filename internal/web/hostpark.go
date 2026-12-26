package web

import (
	"errors"
	"net/http"

	"patchsight/internal/store"
)

// Parked hosts (docs/REFERENCE.md, "Parking a host"; store/hostpark.go). The
// access rules are those of the purge: a host outside the user's scope is 404,
// a visible host needs the admin role for its tenant.

// parkedView is the page of a parked host.
type parkedView struct {
	store.ParkedHost
	Base           string
	History, Purge bool // there is stored history; an admin can delete it now
	PurgeLater     bool // the host is still in the inventory until the next update
}

// parkedPage renders /hosts/{name} for a parked host and reports whether it did.
func (s *Server) parkedPage(w http.ResponseWriter, r *http.Request, sess Session) bool {
	ctx := r.Context()
	scope := s.scopeOf(sess.Identity)
	p, ok, err := s.store.ParkedHostScoped(ctx, scope.Store(), r.PathValue("name"))
	if err != nil {
		s.log.Error("parked host", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return true
	}
	if !ok {
		return false
	}
	d := s.base(sess, p.Name)
	d.Crumb, d.DB = p.Name, s.dbView()
	d.Admin = scope.RoleFor(p.Tenant) == RoleAdmin
	v := &parkedView{ParkedHost: p, Base: hostPath(p.Name)}
	_, err = s.store.HostPurgeTarget(ctx, scope.Store(), p.Name)
	switch {
	case err == nil:
		v.History, v.Purge = true, d.Admin
	case errors.Is(err, store.ErrHostPresent):
		v.History, v.PurgeLater = true, d.Admin
	case !errors.Is(err, store.ErrHostNotVisible):
		s.log.Error("purge target", "err", err)
	}
	d.Parked = v
	s.render(w, http.StatusOK, "host_parked", d)
	return true
}

// handleParkHost parks the host of the page.
func (s *Server) handleParkHost(w http.ResponseWriter, r *http.Request, sess Session) {
	name := r.PathValue("name")
	sc, ok := s.adminForHost(w, r, sess, name)
	if !ok {
		return
	}
	if err := s.store.ParkHost(r.Context(), sc.AdminStore(), sess.Name, name, r.PostFormValue("reason")); err != nil {
		s.writeFailed(w, sess, "park host", err)
		return
	}
	http.Redirect(w, r, doneURL(hostPath(name), "host-parked"), http.StatusSeeOther) // #nosec G710 -- fixed local path /hosts/ + path-escaped name, query re-encoded
}

// handleUnparkHost removes the park of a host.
func (s *Server) handleUnparkHost(w http.ResponseWriter, r *http.Request, sess Session) {
	name := r.PathValue("name")
	sc := s.scopeOf(sess.Identity)
	p, ok, err := s.store.ParkedHostScoped(r.Context(), sc.Store(), name)
	if err != nil {
		s.writeFailed(w, sess, "parked host", err)
		return
	}
	if !ok {
		s.notFound(w, sess)
		return
	}
	if sc.RoleFor(p.Tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the host's tenant", "user", sess.Name, "host", name, "tenant", p.Tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
		return
	}
	if err := s.store.UnparkHost(r.Context(), sc.AdminStore(), sess.Name, name); err != nil {
		s.writeFailed(w, sess, "unpark host", err)
		return
	}
	http.Redirect(w, r, doneURL("/hosts", "host-unparked"), http.StatusSeeOther)
}
