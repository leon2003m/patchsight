package web

import (
	"errors"
	"net/http"

	"patchsight/internal/store"
)

// handlePurgeHost deletes every row of a host that left the Zabbix inventory
// (docs/REFERENCE.md, "Retiring and purging hosts"). The checks follow
// adminForHost: a host outside the user's scope is 404, a visible host needs
// the admin role for its tenant. The admin types the host name to confirm.
func (s *Server) handlePurgeHost(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	name := r.PathValue("name")
	sc := s.scopeOf(sess.Identity)
	t, err := s.store.HostPurgeTarget(ctx, sc.Store(), name)
	switch {
	case errors.Is(err, store.ErrHostNotVisible):
		s.notFound(w, sess)
		return
	case errors.Is(err, store.ErrHostPresent):
		s.fail(w, sess, http.StatusConflict, "Rejected: this host is still in the Zabbix inventory. Delete or disable it in Zabbix first; the purge is possible when it is missing from the inventory.")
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
		s.fail(w, sess, http.StatusBadRequest, "Rejected: the typed name is not the host name. Nothing was deleted.")
		return
	}
	counts, err := s.store.PurgeHost(ctx, sc.AdminStore(), sess.Name, t.Name)
	if err != nil {
		if errors.Is(err, store.ErrHostPresent) {
			s.fail(w, sess, http.StatusConflict, "Rejected: this host came back into the Zabbix inventory. Nothing more was deleted.")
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
	http.Redirect(w, r, "/hosts", http.StatusSeeOther)
}
