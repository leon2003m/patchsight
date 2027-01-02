package web

// Firmware CVE matching (docs/FIRMWARE.md, "Matching to CVEs"). /firmware/matching lists each firmware component
// model with the CPE it is matched to, how sure that is, and whether the NVD data covers it. An admin of the tenant
// confirms or corrects the CPE of a model (dated, audited). A component without a usable CPE is not covered.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"patchsight/internal/store"
)

// fwModelView is one row of /firmware/matching.
type fwModelView struct {
	store.FirmwareModel
	KindLabel string
	CPE       string // cpe:2.3:<part>:<vendor>:<product>, "" = none
	Findings  []store.AssetFinding
	Admin     bool
	StatusTxt string
}

// firmwareMatchView is the data of /firmware/matching.
type firmwareMatchView struct {
	Rows  []fwModelView
	Cover store.FirmwareCoverCounts
	Kinds []firmwareKindOpt
}

const fwModelFindingsMax = 10

func fwCPE(part, vendor, product string) string {
	if vendor == "" {
		return ""
	}
	return "cpe:2.3:" + part + ":" + vendor + ":" + product
}

func fwStatusText(m store.FirmwareModel) string {
	switch {
	case m.Stale:
		return "stale: no host reports this model any more"
	case m.Status == store.FirmwareMatched:
		return "covered"
	case m.Status == store.FirmwareUnverified && m.Origin == "confirmed":
		return "not covered yet: the NVD data of this CPE was not fetched"
	case m.Status == store.FirmwareUnverified:
		return "not covered: a guess, and NVD has no data for this name (or it was not fetched yet)"
	}
	return "not covered: no CPE"
}

// handleFirmwareMatching lists the component models with their CPE and coverage.
func (s *Server) handleFirmwareMatching(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity)
	ctx := r.Context()
	ms, err := s.store.ListFirmwareModelsScoped(ctx, sc.Store())
	if err != nil {
		s.log.Error("firmware models", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	v := &firmwareMatchView{Kinds: firmwareKindOpts()}
	if v.Cover, err = s.store.FirmwareMatchCoverageScoped(ctx, sc.Store()); err != nil {
		s.log.Error("firmware match coverage", "err", err)
	}
	for _, m := range ms {
		row := fwModelView{FirmwareModel: m, KindLabel: firmwareKindLabels[m.Kind], CPE: fwCPE(m.Part, m.CPEVendor, m.CPEProduct),
			Admin: sc.RoleFor(m.TenantID) == RoleAdmin, StatusTxt: fwStatusText(m)}
		if m.Open > 0 {
			if row.Findings, err = s.store.FirmwareModelFindingsScoped(ctx, sc.Store(), m.TenantID, m.Kind, m.Vendor, m.Model, fwModelFindingsMax); err != nil {
				s.log.Error("firmware model findings", "err", err)
			}
		}
		v.Rows = append(v.Rows, row)
	}
	d := s.base(sess, "Firmware matching")
	d.FirmwareMatch = v
	s.render(w, http.StatusOK, "firmware_matching", d)
}

func (s *Server) fwModelFailed(w http.ResponseWriter, sess Session, what string, err error) {
	switch {
	case errors.Is(err, store.ErrNoFirmwareModel):
		s.notFound(w, sess)
	default:
		s.writeFailed(w, sess, what, err)
	}
}

// handleFirmwareMatchingConfirm records the CPE of a component model.
func (s *Server) handleFirmwareMatchingConfirm(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity)
	in := store.FirmwareModelInput{Tenant: r.PostFormValue("tenant"), Kind: r.PostFormValue("kind"), Vendor: r.PostFormValue("vendor"), Model: r.PostFormValue("model"),
		CPEPart: r.PostFormValue("part"), CPEVendor: r.PostFormValue("cpe_vendor"), CPEProd: r.PostFormValue("cpe_product")}
	if sc.RoleFor(in.Tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the tenant of the firmware model", "user", sess.Name, "tenant", in.Tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this tenant.")
		return
	}
	if err := s.store.ConfirmFirmwareModelScoped(r.Context(), sc.AdminStore(), sess.Name, in); err != nil {
		s.fwModelFailed(w, sess, "confirm firmware CPE", err)
		return
	}
	http.Redirect(w, r, doneURL("/firmware/matching", "fw-confirmed"), http.StatusSeeOther)
}

// handleFirmwareMatchingRemove removes the statement of a component model.
func (s *Server) handleFirmwareMatchingRemove(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity)
	tenant := r.PostFormValue("tenant")
	if sc.RoleFor(tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the tenant of the firmware model", "user", sess.Name, "tenant", tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this tenant.")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("id")), 10, 64)
	if err != nil || id <= 0 {
		s.notFound(w, sess)
		return
	}
	if r.PostFormValue("understand") != "1" {
		s.failTitled(w, sess, http.StatusBadRequest, "Nothing removed", "Nothing was removed. Tick the box to confirm the removal, then try again.")
		return
	}
	if err := s.store.RemoveFirmwareModelScoped(r.Context(), sc.AdminStore(), sess.Name, id); err != nil {
		s.fwModelFailed(w, sess, "remove firmware CPE", err)
		return
	}
	http.Redirect(w, r, doneURL("/firmware/matching", "fw-removed"), http.StatusSeeOther)
}
