package web

// Contextual assessment (docs/ASSESSMENT.md, part 1): the page where an admin
// records whether a CVE really affects a host, and the routes that save it and
// the host's facts. Every read and write goes through the scoped store methods;
// the role is checked for the host's tenant, an object outside the user's scope
// is 404.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/store"
)

// maxFactRows is how many new facts the assessment form takes.
const maxFactRows = 3

// assessPath is the page of one (host, CVE) or, with an image repository, of one
// (host, image, CVE); the chat links to it.
func assessPath(host, cve, image string) string {
	p := "/hosts/" + url.PathEscape(host) + "/assess?cve=" + url.QueryEscape(cve)
	if image != "" {
		p += "&image=" + url.QueryEscape(image)
	}
	return p
}

// bulkPath is the page that assesses one CVE on many hosts.
func bulkPath(cve string) string { return "/vulns/assess?cve=" + url.QueryEscape(cve) }

// assessDays is the default expiry in whole days, for the form hints.
func (s *Server) assessDays() int {
	d := s.assessExpiry
	if d <= 0 {
		d = store.DefaultAssessExpiry
	}
	return int(d / (24 * time.Hour))
}

func (s *Server) notFound(w http.ResponseWriter, sess Session) {
	s.fail(w, sess, http.StatusNotFound, "Not found.")
}

func (s *Server) handleAssess(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	host, cve := r.PathValue("name"), strings.TrimSpace(r.URL.Query().Get("cve"))
	sc := s.scopeOf(sess.Identity)
	ss := sc.Store()
	tenant, visible, err := s.store.HostTenantScoped(ctx, ss, host)
	if err != nil {
		s.log.Error("host tenant", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !visible {
		s.notFound(w, sess)
		return
	}
	view, ok, err := s.store.AssessmentViewImageScoped(ctx, ss, host, strings.TrimSpace(r.URL.Query().Get("image")), cve)
	if err != nil {
		s.log.Error("assessment view", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.notFound(w, sess)
		return
	}
	d := s.base(sess, "Assessment of "+view.VulnID)
	d.Crumbs = []crumb{{"Vulnerabilities", "/vulns"}, {view.VulnID, "/cves/" + url.PathEscape(view.VulnID)}, {"Assess on " + host, ""}}
	d.Admin = sc.RoleFor(tenant) == RoleAdmin
	d.AView = &view
	d.AssessStates, d.Justifications = store.AssessStates, store.Justifications
	d.DefaultDays, d.MaxDays, d.FactRows = s.assessDays(), int(store.MaxAssessExpiry/(24*time.Hour)), []int{1, 2, 3}
	s.assessAIHint(ctx, &d, ss, host, view.VulnID)
	if view.Image == "" {
		d.HistHostCVE = s.histHostCVEView(ctx, ss, host, view.VulnID)
	}
	s.render(w, http.StatusOK, "assess", d)
}

// adminForHost does the access checks of every assessment write, in the order
// of approve: a host outside the user's scope is 404 (not distinguishable from
// a missing one), a visible host needs the admin role for ITS tenant. It
// answers the request itself and returns false when the write must not go on.
func (s *Server) adminForHost(w http.ResponseWriter, r *http.Request, sess Session, host string) (Scope, bool) {
	sc := s.scopeOf(sess.Identity)
	tenant, visible, err := s.store.HostTenantScoped(r.Context(), sc.Store(), host)
	if err != nil {
		s.log.Error("host tenant", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return sc, false
	}
	if !visible {
		s.notFound(w, sess)
		return sc, false
	}
	if sc.RoleFor(tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the host's tenant", "user", sess.Name, "host", host, "tenant", tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
		return sc, false
	}
	return sc, true
}

// writeFailed maps a store error of an assessment write to the response.
func (s *Server) writeFailed(w http.ResponseWriter, sess Session, what string, err error) {
	switch {
	case errors.Is(err, store.ErrHostNotVisible), errors.Is(err, store.ErrFindingNotFound), errors.Is(err, store.ErrFactNotFound):
		s.notFound(w, sess)
	case errors.Is(err, store.ErrInvalid):
		s.failTitled(w, sess, http.StatusBadRequest, "Change not saved", capFirst(invalidText(err)))
	default:
		s.log.Error(what, "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
	}
}

// days reads an optional expiry in days ("" = 0 = the default).
func days(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

func (s *Server) handleAssessSave(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc, ok := s.adminForHost(w, r, sess, host)
	if !ok {
		return
	}
	n, ok := days(r.PostFormValue("expiry_days"))
	if !ok {
		s.failTitled(w, sess, http.StatusBadRequest, "Assessment not saved", "The expiry must be a number of days. Enter a whole number, then save again.")
		return
	}
	in := store.AssessInput{
		Host: host, VulnID: r.PostFormValue("cve"), Image: strings.TrimSpace(r.PostFormValue("image")), State: r.PostFormValue("state"),
		Justification: r.PostFormValue("justification"), Note: r.PostFormValue("note"),
		ExpiryDays: n, ReliesOn: r.PostForm["relies"],
	}
	in.NewFacts = newFactsOf(r)
	a, err := s.store.AssessScoped(r.Context(), sc.AdminStore(), sess.Name, in)
	if err != nil {
		s.writeFailed(w, sess, "assess", err)
		return
	}
	// The target is a fixed local path: the host is a visible host name, path-escaped, and the CVE is query-escaped.
	http.Redirect(w, r, doneURL(assessPath(host, a.VulnID, a.Image), "assess-saved"), http.StatusSeeOther) // #nosec G710 -- fixed local path built by assessPath, query re-encoded
}

// newFactsOf reads the new fact rows of an assessment form.
func newFactsOf(r *http.Request) []store.FactInput {
	var out []store.FactInput
	for i := 1; i <= maxFactRows; i++ {
		k, v := strings.TrimSpace(r.PostFormValue("fact_key_"+strconv.Itoa(i))), r.PostFormValue("fact_value_"+strconv.Itoa(i))
		if k == "" && strings.TrimSpace(v) == "" {
			continue // an empty row
		}
		out = append(out, store.FactInput{Key: k, Value: v})
	}
	return out
}

// targetValue is the form value of one bulk target: "p:HOST" for the host's
// package findings, "i:HOST|IMAGE" for an image repository (a repository never
// contains "|").
func targetValue(t store.BulkTarget) string {
	if t.Image == "" {
		return "p:" + t.Host
	}
	return "i:" + t.Host + "|" + t.Image
}

func parseTarget(v string) (store.AssessTarget, bool) {
	switch {
	case strings.HasPrefix(v, "p:") && len(v) > 2:
		return store.AssessTarget{Host: v[2:]}, true
	case strings.HasPrefix(v, "i:"):
		i := strings.LastIndex(v, "|")
		if i > 2 && i < len(v)-1 {
			return store.AssessTarget{Host: v[2:i], Image: v[i+1:]}, true
		}
	}
	return store.AssessTarget{}, false
}

// handleBulkAssess shows every target in the user's ADMIN scope where a CVE is a
// current finding, with one form that assesses the selected ones.
func (s *Server) handleBulkAssess(w http.ResponseWriter, r *http.Request, sess Session) {
	cve := strings.TrimSpace(r.URL.Query().Get("cve"))
	sc := s.scopeOf(sess.Identity)
	view, err := s.store.BulkViewScoped(r.Context(), sc.AdminStore(), cve)
	if err != nil {
		s.log.Error("bulk assessment view", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if cve == "" || len(view.Targets) == 0 {
		s.notFound(w, sess)
		return
	}
	d := s.base(sess, "Assess "+view.VulnID+" on several hosts")
	d.Admin = true
	d.Bulk = &view
	d.Crumbs = []crumb{{"Vulnerabilities", "/vulns"}, {view.VulnID, "/cves/" + url.PathEscape(view.VulnID)}, {"Assess on several hosts", ""}}
	d.BulkAll = r.URL.Query().Get("all") == "1"
	d.AssessStates, d.Justifications = store.AssessStates, store.Justifications
	d.DefaultDays, d.MaxDays, d.FactRows = s.assessDays(), int(store.MaxAssessExpiry/(24*time.Hour)), []int{1, 2, 3}
	d.MaxTargets = store.MaxBulkTargets
	s.render(w, http.StatusOK, "assess_bulk", d)
}

// handleBulkAssessSave writes one assessment per selected target in ONE
// transaction. Every target is checked in the store against the user's admin
// scope and for a current finding; one bad target fails the whole request.
func (s *Server) handleBulkAssessSave(w http.ResponseWriter, r *http.Request, sess Session) {
	raw := r.PostForm["target"]
	if len(raw) > store.MaxBulkTargets {
		s.failTitled(w, sess, http.StatusBadRequest, "Assessment not saved", fmt.Sprintf("More than %d targets were selected. Select fewer targets, then save again.", store.MaxBulkTargets))
		return
	}
	targets := make([]store.AssessTarget, 0, len(raw))
	for _, v := range raw {
		t, ok := parseTarget(v)
		if !ok {
			s.failTitled(w, sess, http.StatusBadRequest, "Assessment not saved", "One selected target is not valid. Reload the page, select the targets again, then save.")
			return
		}
		targets = append(targets, t)
	}
	n, ok := days(r.PostFormValue("expiry_days"))
	if !ok {
		s.failTitled(w, sess, http.StatusBadRequest, "Assessment not saved", "The expiry must be a number of days. Enter a whole number, then save again.")
		return
	}
	in := store.AssessInput{
		VulnID: r.PostFormValue("cve"), State: r.PostFormValue("state"),
		Justification: r.PostFormValue("justification"), Note: r.PostFormValue("note"),
		ExpiryDays: n, ReliesOn: r.PostForm["relies"], NewFacts: newFactsOf(r),
	}
	sc := s.scopeOf(sess.Identity)
	as, err := s.store.AssessBulkScoped(r.Context(), sc.AdminStore(), sess.Name, in, targets)
	if err != nil {
		s.writeFailed(w, sess, "bulk assess", err)
		return
	}
	// The target is a fixed local path with the CVE query-escaped.
	http.Redirect(w, r, doneURL(bulkPath(as[0].VulnID), "assess-bulk-saved"), http.StatusSeeOther) // #nosec G710 -- fixed local path built by bulkPath, query re-encoded
}

// factKeyCustom is the key_choice value that means "use the free text key".
const factKeyCustom = "custom"

// handleFact records, changes or revokes one fact of the host.
func (s *Server) handleFact(w http.ResponseWriter, r *http.Request, sess Session) {
	host := r.PathValue("name")
	sc, ok := s.adminForHost(w, r, sess, host)
	if !ok {
		return
	}
	ctx, key := r.Context(), strings.TrimSpace(r.PostFormValue("key"))
	// The key select (key_choice) names a known key. Empty or "custom" (and a
	// request without the field) uses the free text key.
	if c := r.PostFormValue("key_choice"); c != "" && c != factKeyCustom {
		key = c
	}
	var err error
	done := "fact-saved"
	switch r.PostFormValue("action") {
	case "set":
		n, ok := days(r.PostFormValue("expiry_days"))
		if !ok || n < 0 {
			s.failTitled(w, sess, http.StatusBadRequest, "Assessment not saved", "The expiry must be a number of days. Enter a whole number, then save again.")
			return
		}
		if r.PostFormValue("never_expires") != "" {
			n = store.FactNeverExpires
		}
		// The value select (value_choice) wins over the free text value.
		value := r.PostFormValue("value")
		if c := r.PostFormValue("value_choice"); c != "" {
			value = c
		}
		if value, err = store.ValidateKnownFactValue(key, value); err != nil {
			s.writeFailed(w, sess, "fact", err)
			return
		}
		_, err = s.store.SetFactScoped(ctx, sc.AdminStore(), sess.Name, host, key, value, n)
	case "revoke":
		done = "fact-revoked"
		err = s.store.RevokeFactScoped(ctx, sc.AdminStore(), sess.Name, host, key)
	default:
		s.failTitled(w, sess, http.StatusBadRequest, "Fact not saved", "The action is not known. Reload the page and try again.")
		return
	}
	if err != nil {
		s.writeFailed(w, sess, "fact", err)
		return
	}
	http.Redirect(w, r, doneURL("/hosts/"+url.PathEscape(host)+"/facts", done), http.StatusSeeOther)
}
