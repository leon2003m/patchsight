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
	// Unconfirmed says why the version of the image label is not accepted as current ("" = accepted). The label
	// can come from the base image: a label newer than the newest release, or one that cannot be compared.
	Unconfirmed string
}

// EnterVersion is true when an admin can enter the version: a container whose tag gives none.
func (v mainView) EnterVersion() bool {
	return v.Kind == store.MainDocker && (v.VersionFrom == store.VersionFromLabel || v.VersionFrom == store.VersionFromAdmin)
}

// AdminVersion is the version that an admin entered for a container ("" = none). The form sends it again, so
// that a new confirmation keeps it. The version of the label is never filled in.
func (v mainView) AdminVersion() string {
	if v.VersionFrom == store.VersionFromAdmin {
		return v.Installed
	}
	return ""
}

// unconfirmedLabel returns why the label version of m is not accepted, for the newest release latest.
func unconfirmedLabel(m store.MainSoftware, latest advisory.Version, latestText string) string {
	if m.VersionFrom != store.VersionFromLabel || !m.Present {
		return ""
	}
	says := "The image label says " + m.Installed + "."
	switch installed, err := advisory.ParseInstalledVersion(m.Compare); {
	case err != nil:
		return says + " PatchSight cannot compare it with the newest release " + latestText + ". The label may come from the base image."
	case installed.Compare(latest) > 0:
		return says + " The newest release is " + latestText + ". The label may come from the base image."
	}
	return ""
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
	lv, err := advisory.ParseVersion(latest)
	if err != nil {
		return v
	}
	v.Unconfirmed = unconfirmedLabel(m, lv, latest)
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
		s.failTitled(w, sess, http.StatusBadRequest, "Main software not saved", "The name, the path or the repository is not valid. Check the values, then save again.")
		return
	}
	if action == "confirm" && (kind == store.MainManual || (kind == store.MainDocker && version != "")) {
		if _, err := advisory.ParseInstalledVersion(version); err != nil {
			s.failTitled(w, sess, http.StatusBadRequest, "Main software not saved", "The version cannot be compared. Use a number such as 1.2.3, then save again.")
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
		s.failTitled(w, sess, http.StatusBadRequest, "Main software not saved", "The action is not known. Reload the page and try again.")
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNoSuggestion):
		s.fail(w, sess, http.StatusConflict, "That item is no longer on the host, or the entry does not exist.")
		return
	case errors.Is(err, store.ErrInvalid):
		s.failTitled(w, sess, http.StatusBadRequest, "Main software not saved", capFirst(invalidText(err)))
		return
	case errors.Is(err, store.ErrHostNotVisible):
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return
	default:
		s.writeFailed(w, sess, "main software", err)
		return
	}
	key := "main-confirmed"
	if action == "remove" {
		key = "main-removed"
	}
	http.Redirect(w, r, doneURL("/hosts/"+url.PathEscape(host)+"/software#main-software", key), http.StatusSeeOther)
}
