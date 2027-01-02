package web

// External asset reviews (docs/EXTERNAL-ASSETS.md): the page of one asset and
// the route that records a review. Every read goes through the scoped store
// methods; an asset outside the user's scope is 404, also for the POST, and a
// review needs the admin role for the asset's tenant.

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/store"
)

// assetHistoryLimit is how many reviews the asset page lists.
const assetHistoryLimit = 50

// assetPath is the page of one asset (the chat links to it). The id is
// [a-z0-9-], but is escaped anyway.
func assetPath(id string) string { return "/assets/" + url.PathEscape(id) }

// assetViews reads the assets in sc with their findings, reviews and feed
// state, summarised for display.
func (s *Server) assetViews(r *http.Request, sc store.Scope) ([]assetfeed.AssetView, assetfeed.Overview, error) {
	ctx := r.Context()
	assets, err := s.store.ListAssetsScoped(ctx, sc)
	if err != nil {
		return nil, assetfeed.Overview{}, err
	}
	var findings []store.AssetFinding
	var reviews []store.AssetReview
	var feeds map[string]store.FeedState
	if findings, err = s.store.ListAssetFindingsScoped(ctx, sc); err != nil {
		return nil, assetfeed.Overview{}, err
	}
	if reviews, err = s.store.LatestAssetReviewsScoped(ctx, sc); err != nil {
		return nil, assetfeed.Overview{}, err
	}
	if feeds, err = s.store.AssetFeedStates(ctx, sc); err != nil {
		return nil, assetfeed.Overview{}, err
	}
	v, ov := assetfeed.SummarizeReviewed(assets, findings, reviews, feeds, s.assetsNVD, s.assetsCSAF, time.Now())
	return v, ov, nil
}

// assetLine fills the "External assets" line of the front page. A failure only
// leaves the line out: the hosts page stays usable.
func (s *Server) assetLine(r *http.Request, d *pageData, sc store.Scope) {
	if !s.assets {
		return
	}
	views, ov, err := s.assetViews(r, sc)
	if err != nil {
		s.log.Error("asset overview", "err", err)
		return
	}
	d.AssetLine = &assetfeed.Counts{Affected: ov.Affected, Assess: ov.Assess, ReviewDue: ov.ReviewDue,
		VersionUnknown: ov.VersionUnknown, FeedsStale: len(ov.StaleFeeds), Assets: len(views)}
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity)
	a, ok, err := s.store.GetAssetScoped(ctx, sc.Store(), r.PathValue("asset"))
	if err != nil {
		s.log.Error("get asset", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.notFound(w, sess)
		return
	}
	views, ov, err := s.assetViews(r, sc.Store())
	var hist []store.AssetReview
	if err == nil {
		hist, err = s.store.AssetReviewHistoryScoped(ctx, sc.Store(), a.ID, assetHistoryLimit)
	}
	if err != nil {
		s.log.Error("asset page", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, a.Name)
	for i := range views {
		if views[i].Asset.ID == a.ID {
			d.AssetV = &views[i]
		}
	}
	if d.AssetV == nil {
		s.notFound(w, sess)
		return
	}
	d.AssetsInfo = ov
	d.AssetHistory = hist
	d.ReviewVerdicts = store.ReviewVerdicts
	d.Admin = sc.RoleFor(a.TenantID) == RoleAdmin
	s.render(w, http.StatusOK, "asset", d)
}

func (s *Server) handleAssetReview(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id := r.PathValue("asset")
	sc := s.scopeOf(sess.Identity)
	a, ok, err := s.store.GetAssetScoped(ctx, sc.Store(), id)
	if err != nil {
		s.log.Error("get asset", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.notFound(w, sess)
		return
	}
	if sc.RoleFor(a.TenantID) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the asset's tenant", "user", sess.Name, "asset", a.ID, "tenant", a.TenantID)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this asset's tenant.")
		return
	}
	in := store.AssetReviewInput{AssetID: a.ID, VulnID: strings.TrimSpace(r.PostFormValue("cve")),
		Verdict: r.PostFormValue("verdict"), Note: r.PostFormValue("note")}
	if in.VulnID == "" {
		in.Verdict = store.ReviewAck
	}
	// The write checks the asset against the admin scope again, inside its
	// transaction, so a tenant change between the check and the write is refused.
	if _, err := s.store.AssetReviewScoped(ctx, sc.AdminStore(), sess.Name, in); err != nil {
		switch {
		case errors.Is(err, store.ErrAssetNotVisible):
			s.notFound(w, sess)
		case errors.Is(err, store.ErrInvalid):
			s.failTitled(w, sess, http.StatusBadRequest, "Review not saved", capFirst(invalidText(err)))
		default:
			s.log.Error("asset review", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		}
		return
	}
	done := "review-saved"
	if in.VulnID == "" {
		done = "asset-review-saved"
	}
	// A fixed local path with the escaped asset id.
	http.Redirect(w, r, doneURL(assetPath(a.ID), done), http.StatusSeeOther)
}
