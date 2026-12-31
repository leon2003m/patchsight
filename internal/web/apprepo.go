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
	// A holds the labels (flags) of the update: security, feature, bug fix, breaking, set from the release
	// notes read by the local AI, from advisory data, or from the version number (A.ByVersion).
	// Notable: a security or feature release gets a prominent notice; a bug-fix-only
	// release only a quiet, collapsed line.
	A       advisory.Assessment
	Notable bool
}

// flagChip is one chip of the labels.
type flagChip struct{ Label, Class string }

// Chips are the chips of the set flags. The colours come from the colour-blind-safe palette; the label always
// says the category in words.
func (u updateInfo) Chips() []flagChip {
	var out []flagChip
	f := u.A.Flags
	if f.Security {
		out = append(out, flagChip{"Security", "chip-high"})
	}
	if f.Feature {
		out = append(out, flagChip{"Feature", "chip-info"})
	}
	if f.Bugfix {
		out = append(out, flagChip{"Bug fix", "chip-unk"})
	}
	if f.Breaking {
		out = append(out, flagChip{"Breaking", "chip-med"})
	}
	return out
}

// Title is the plain text of the labels ("Security + feature release").
func (u updateInfo) Title() string { return u.A.Flags.Title() }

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
	if u.Available {
		fixed := make([]string, 0, len(a.Findings))
		for _, f := range a.Findings {
			fixed = append(fixed, f.FixedVersion)
		}
		u.A = advisory.Assess(a.Version, a.Release.Latest, fixed, a.Release.Notes)
		u.Notable = u.A.Flags.Notable()
	}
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
		s.failTitled(w, sess, http.StatusBadRequest, "Repository not saved", "The application or the repository is not valid. Check the values, then save again.")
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
		s.failTitled(w, sess, http.StatusBadRequest, "Repository not saved", "The action is not known. Reload the page and try again.")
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
	key := map[string]string{"confirm": "repo-confirmed", "reject": "repo-rejected", "unconfirm": "repo-removed"}[action]
	http.Redirect(w, r, doneURL("/hosts/"+url.PathEscape(host)+"/software?origin=php#apps", key), http.StatusSeeOther)
}
