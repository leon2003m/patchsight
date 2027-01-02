package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"patchsight/internal/store"
)

// presentText says why a host in the inventory cannot be purged yet.
func (s *Server) presentText(ctx context.Context, sc store.Scope, name string) string {
	if _, parked, err := s.store.ParkedHostScoped(ctx, sc, name); err == nil && parked {
		return "This host is parked, but it is still in the inventory. Wait for the next inventory update, then purge it."
	}
	return "This host is still in the Zabbix inventory. Park it first, or disable it in Zabbix. You can purge it when it is missing from the inventory."
}

// handlePurgeHost deletes every row of a host that left the Zabbix inventory
// (docs/REFERENCE.md, "Retiring and purging hosts"). The checks follow
// adminForHost: a host outside the user's scope is 404, a visible host needs
// the admin role for its tenant. The admin types the host name to confirm.
func (s *Server) handlePurgeHost(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	name := r.PathValue("name")
	// the page of a parked host sends the Zabbix host id: the name is not used
	if id := r.PostFormValue("parked_id"); r.PostForm.Has("parked_id") {
		s.purgeParked(w, r, sess, id)
		return
	}
	sc := s.scopeOf(sess.Identity)
	t, err := s.store.HostPurgeTarget(ctx, sc.Store(), name)
	switch {
	case errors.Is(err, store.ErrHostNotVisible):
		s.notFound(w, sess)
		return
	case errors.Is(err, store.ErrHostPresent):
		s.failTitled(w, sess, http.StatusConflict, "Host not purged", s.presentText(ctx, sc.Store(), name))
		return
	case err != nil:
		s.log.Error("purge target", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if sc.RoleFor(t.Tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the host's tenant", "user", sess.Name, "host", name, "tenant", t.Tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
		return
	}
	if r.PostFormValue("confirm_name") != t.Name {
		s.failTitled(w, sess, http.StatusBadRequest, "Host not purged", "The typed name is not the host name. Nothing was deleted. Type the exact host name, then try again.")
		return
	}
	// the form names the history it was opened for: the name can stand for another host since then
	const outOfDate = "This page is out of date: the name belongs to another host history now. Nothing more was deleted. Open the history of the host again."
	if r.PostFormValue("history_id") != strconv.FormatInt(t.ID, 10) || r.PostFormValue("zabbix_id") != t.ZabbixID {
		s.failTitled(w, sess, http.StatusConflict, "Host not purged", outOfDate)
		return
	}
	counts, err := s.store.PurgeHost(ctx, sc.AdminStore(), sess.Name, t)
	if err != nil {
		if errors.Is(err, store.ErrHostChanged) {
			s.failTitled(w, sess, http.StatusConflict, "Host not purged", outOfDate)
			return
		}
		if errors.Is(err, store.ErrHostPresent) {
			s.failTitled(w, sess, http.StatusConflict, "Host not purged", "This host came back into the Zabbix inventory. Nothing more was deleted.")
			return
		}
		s.writeFailed(w, sess, "purge host", err)
		return
	}
	var rows int64
	for _, n := range counts {
		rows += n
	}
	s.log.Info("host purged", "user", sess.Name, "host", t.Name, "zabbix_id", t.ZabbixID, "rows", rows)
	http.Redirect(w, r, doneURL("/hosts", "host-purged"), http.StatusSeeOther)
}

// purgeParked deletes the history of one parked Zabbix host id. The admin types
// the name that the parked page shows.
func (s *Server) purgeParked(w http.ResponseWriter, r *http.Request, sess Session, zabbixID string) {
	ctx := r.Context()
	p, sc, ok := s.parkedForAdmin(w, r, sess, zabbixID)
	if !ok {
		return
	}
	rows, err := s.store.ParkedHistoryScoped(ctx, sc.Store(), p.ZabbixID)
	if err != nil {
		s.writeFailed(w, sess, "parked history", err)
		return
	}
	for _, t := range rows {
		if sc.RoleFor(t.Tenant) != RoleAdmin {
			s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
			return
		}
	}
	if r.PostFormValue("confirm_name") != p.Name {
		s.failTitled(w, sess, http.StatusBadRequest, "Host not purged", "The typed name is not the host name. Nothing was deleted. Type the exact host name, then try again.")
		return
	}
	counts, err := s.store.PurgeParkedHost(ctx, sc.AdminStore(), sess.Name, p.ZabbixID)
	if errors.Is(err, store.ErrHostChanged) {
		s.failTitled(w, sess, http.StatusConflict, "Host not purged", "A history of this host changed while it was purged. Histories deleted before the change stay deleted; nothing more was deleted. Open the parked list again.")
		return
	}
	if errors.Is(err, store.ErrHostPresent) {
		s.failTitled(w, sess, http.StatusConflict, "Host not purged", "This host is parked, but it is still in the inventory. Wait for the next inventory update, then purge it.")
		return
	}
	if err != nil {
		s.writeFailed(w, sess, "purge host", err)
		return
	}
	var n int64
	for _, c := range counts {
		n += c
	}
	s.log.Info("host purged", "user", sess.Name, "host", p.Name, "zabbix_id", p.ZabbixID, "rows", n)
	http.Redirect(w, r, doneURL("/hosts", "host-purged"), http.StatusSeeOther)
}
