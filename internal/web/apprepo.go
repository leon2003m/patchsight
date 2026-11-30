package web

import (
	"errors"
	"net/http"
	"net/url"

	"patchsight/internal/advisory"
	"patchsight/internal/store"
)

// updateInfo is the update notice of one application as the host page shows
// it. It is not a finding and never changes coverage.
type updateInfo struct {
	Show, Available, VersionUnknown bool
	Latest, URL                     string
}

// appUpdate compares the installed version with the latest release of the
// mapped repository. Anything that cannot be compared is not "available". The
// link is built only from the validated repository and version.
func appUpdate(a store.AppView) updateInfo {
	if a.Release == nil || !advisory.ValidRepo(a.Repo) {
		return updateInfo{}
	}
	if _, err := advisory.ParseVersion(a.Release.Latest); err != nil {
		return updateInfo{}
	}
	u := updateInfo{Show: true, Latest: a.Release.Latest,
		URL: "https://github.com/" + a.Repo + "/releases/tag/" + url.PathEscape(a.Release.Latest)}
	if _, err := advisory.ParseVersion(a.Version); err != nil { // unknown or not comparable
		u.VersionUnknown = true
		return u
	}
	u.Available = advisory.Behind(a.Version, a.Release.Latest)
	return u
}

// suggestSource is the fixed label of how a suggestion was found.
func suggestSource(s string) string {
	switch s {
	case store.SuggestPackagist:
		return "packagist metadata"
	case store.SuggestDirect:
		return "the package name as a GitHub repository"
	case store.SuggestSearch:
		return "GitHub search by the package name"
	case store.SuggestAI:
		return "a guess of the local AI (nobody reviewed it; it passed the same verification)"
	}
	return "unknown"
}

// handleAppRepo confirms or rejects a suggested repository, or removes a
// confirmed mapping. A mapping is global (keyed by composer name) and changes
// the coverage of every tenant's hosts, so only a GLOBAL admin may decide; a
// tenant admin is refused. The host must be visible and run the application.
func (s *Server) handleAppRepo(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc := s.scopeOf(sess.Identity)
	if sc.Global != RoleAdmin {
		s.log.Warn("forbidden: repository mapping needs a global admin", "user", sess.Name, "host", host)
		s.fail(w, sess, http.StatusForbidden, "Only a global admin can confirm or reject a repository: the mapping applies to every tenant.")
		return
	}
	name, repo, action := r.PostFormValue("app"), r.PostFormValue("repo"), r.PostFormValue("action")
	if !advisory.ValidAppName(name) || (action != "unconfirm" && !advisory.ValidRepo(repo)) {
		s.fail(w, sess, http.StatusBadRequest, "Rejected: invalid application or repository.")
		return
	}
	var err error
	switch action {
	case "confirm":
		err = s.store.ConfirmAppRepo(r.Context(), sc.Store(), sess.Name, host, name, repo)
	case "reject":
		err = s.store.RejectAppRepo(r.Context(), sc.Store(), sess.Name, host, name, repo)
	case "unconfirm":
		err = s.store.UnconfirmAppRepo(r.Context(), sc.Store(), sess.Name, host, name)
	default:
		s.fail(w, sess, http.StatusBadRequest, "Rejected: unknown action.")
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNoSuggestion):
		s.fail(w, sess, http.StatusConflict, "That suggestion no longer exists (it may have been decided already).")
		return
	default:
		s.writeFailed(w, sess, "app repo", err)
		return
	}
	http.Redirect(w, r, "/hosts/"+url.PathEscape(host)+"/software?origin=php#apps", http.StatusSeeOther)
}
