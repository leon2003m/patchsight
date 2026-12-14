package web

import (
	"errors"
	"net/http"
	"net/url"

	"patchsight/internal/advisory"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// mainView is one entry of the "Main software" section of a host page. A candidate (not confirmed) carries a
// repository SUGGESTION in Repo; it counts for nothing until an admin confirms it.
type mainView struct {
	store.MainSoftware
	TypeLabel string
	Info      updateInfo
	ByVersion bool
	// Comparable is false when the installed version is known but cannot be compared (for example a
	// calendar-style tag), so the entry is checked but never announced.
	Comparable bool
}

// newMainView builds the view of an entry. The link of a release is built only from the validated repository
// and version.
func newMainView(m store.MainSoftware) mainView {
	v := mainView{MainSoftware: m, TypeLabel: store.MainKindLabel(m.Kind)}
	as, latest, byVersion := advisory.MainUpdate(m)
	v.ByVersion = byVersion
	_, perr := advisory.ParseInstalledVersion(m.Compare)
	v.Comparable = m.Compare != "" && perr == nil
	if latest == "" {
		return v
	}
	if _, err := advisory.ParseVersion(latest); err != nil {
		return v
	}
	v.Info = updateInfo{Show: true, Latest: latest, A: as, Available: as.Update, Notable: as.Flags.Notable(), VersionUnknown: !v.Comparable}
	if !byVersion && advisory.ValidRepo(m.Repo) {
		v.Info.URL = "https://github.com/" + m.Repo + "/releases/tag/" + url.PathEscape(latest)
	}
	return v
}

func newMainViews(ms []store.MainSoftware) []mainView {
	out := make([]mainView, 0, len(ms))
	for _, m := range ms {
		out = append(out, newMainView(m))
	}
	return out
}

// handleMainSoftware confirms or removes the main software of a host. Like the application mappings it needs a
// GLOBAL admin: a tenant admin is refused. The host must be visible; a detected item must exist on the host.
// Nothing here changes a host: PatchSight only shows information and posts notices.
func (s *Server) handleMainSoftware(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc := s.scopeOf(sess.Identity)
	if sc.Global != RoleAdmin {
		s.log.Warn("forbidden: main software needs a global admin", "user", sess.Name, "host", host)
		s.fail(w, sess, http.StatusForbidden, "Only a global admin can confirm or remove main software: the release check is shared by every tenant.")
		return
	}
	kind, ref, repo, action := r.PostFormValue("kind"), r.PostFormValue("ref"), r.PostFormValue("repo"), r.PostFormValue("action")
	version := r.PostFormValue("version")
	if kind == store.MainManual && action == "confirm" {
		ref = r.PostFormValue("name")
	}
	if ref == "" || len(ref) > 300 || (action == "confirm" && repo != "" && !advisory.ValidRepo(repo)) ||
		(action == "confirm" && kind == store.MainManual && !inventory.ValidMainName(ref)) {
		s.fail(w, sess, http.StatusBadRequest, "Rejected: invalid name, path or repository.")
		return
	}
	if action == "confirm" && kind == store.MainManual {
		if _, err := advisory.ParseInstalledVersion(version); err != nil {
			s.fail(w, sess, http.StatusBadRequest, "Rejected: the version cannot be compared (use a number such as 1.2.3).")
			return
		}
	}
	var err error
	switch action {
	case "confirm":
		err = s.store.ConfirmMainSoftware(r.Context(), sc.Store(), sess.Name, host, kind, ref, repo, version)
	case "remove":
		err = s.store.UnconfirmMainSoftware(r.Context(), sc.Store(), sess.Name, host, kind, ref)
	default:
		s.fail(w, sess, http.StatusBadRequest, "Rejected: unknown action.")
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNoSuggestion):
		s.fail(w, sess, http.StatusConflict, "That item is no longer on the host, or the entry does not exist.")
		return
	case errors.Is(err, store.ErrInvalid):
		s.fail(w, sess, http.StatusBadRequest, "Rejected: "+err.Error())
		return
	case errors.Is(err, store.ErrHostNotVisible):
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return
	default:
		s.writeFailed(w, sess, "main software", err)
		return
	}
	http.Redirect(w, r, "/hosts/"+url.PathEscape(host)+"/software#main", http.StatusSeeOther)
}
