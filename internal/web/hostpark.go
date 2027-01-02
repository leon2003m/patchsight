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
	Base       string
	History    []parkedHistory // the stored history of this Zabbix host id
	Purge      bool            // an admin can delete it now
	PurgeLater bool            // the host is still in the inventory until the next update
}

// parkedHistory links one history row. Its name can differ from the parked name.
type parkedHistory struct{ Name, URL string }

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
	rows, err := s.store.ParkedHistoryScoped(ctx, scope.Store(), p.ZabbixID)
	if err != nil {
		s.log.Error("parked history", "err", err)
	}
	for _, t := range rows {
		v.History = append(v.History, parkedHistory{t.Name, hostPath(t.Name) + "/history"})
	}
	if len(rows) > 0 {
		_, err = s.store.HostPurgeTarget(ctx, scope.Store(), rows[0].Name)
		switch {
		case err == nil:
			v.Purge = d.Admin
		case errors.Is(err, store.ErrHostPresent):
			v.PurgeLater = d.Admin
		case !errors.Is(err, store.ErrHostNotVisible):
			s.log.Error("purge target", "err", err)
		}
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

// parkedForAdmin is the park of the Zabbix host id that the page of a parked host
// posted, checked like adminForHost. It answers the request itself and returns
// false when the write must not go on.
func (s *Server) parkedForAdmin(w http.ResponseWriter, r *http.Request, sess Session, zabbixID string) (store.ParkedHost, Scope, bool) {
	sc := s.scopeOf(sess.Identity)
	p, ok, err := s.store.ParkedByIDScoped(r.Context(), sc.Store(), zabbixID)
	if err != nil {
		s.writeFailed(w, sess, "parked host", err)
		return p, sc, false
	}
	if !ok {
		s.notFound(w, sess)
		return p, sc, false
	}
	if sc.RoleFor(p.Tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the host's tenant", "user", sess.Name, "host", p.Name, "tenant", p.Tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
		return p, sc, false
	}
	return p, sc, true
}

// handleUnparkHost removes the park of a host.
func (s *Server) handleUnparkHost(w http.ResponseWriter, r *http.Request, sess Session) {
	p, sc, ok := s.parkedForAdmin(w, r, sess, r.PostFormValue("zabbix_id"))
	if !ok {
		return
	}
	if err := s.store.UnparkHost(r.Context(), sc.AdminStore(), sess.Name, p.ZabbixID); err != nil {
		s.writeFailed(w, sess, "unpark host", err)
		return
	}
	http.Redirect(w, r, doneURL("/hosts", "host-unparked"), http.StatusSeeOther)
}
