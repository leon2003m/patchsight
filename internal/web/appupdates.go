package web

import (
	"net/http"
	"net/url"
	"sort"

	"patchsight/internal/store"
)

// AppUpdateRow is one installed application with a newer release.
type AppUpdateRow struct {
	Host, App, Installed, Latest, Repo, URL string
	Info                                    updateInfo
	HostURL                                 string
	// Type says what the entry is: a PHP application, or a kind of main software (git checkout, container image,
	// vendor package, manual entry). ByVersion: no release notes, the category comes from the version number only.
	Type      string
	ByVersion bool
	Auto      bool   // main software that was detected automatically, not confirmed by an admin
	Reason    string // why the version is not confirmed (rows of AppUpdatesPage.Unconfirmed)
}

// KindRank orders the rows for a sort: security first, then feature, then the rest.
func (r AppUpdateRow) KindRank() int {
	switch {
	case r.Info.A.Flags.Security:
		return 0
	case r.Info.A.Flags.Feature:
		return 1
	}
	return 2
}

// AppUpdatesPage lists the applications with a feature or security release
// (Notable) and, collapsed, those that are only behind by bug-fix releases. Unconfirmed lists the entries
// whose version from the image label is not accepted: they are not counted as current.
// The list is as long as the number of detected applications (not packages),
// so it is not paged; the browser sorts the headers.
type AppUpdatesPage struct {
	Notable, Bugfix []AppUpdateRow
	Unconfirmed     []AppUpdateRow
	Enabled         bool
	// Pending: detected applications per host that wait for a repository confirmation; PendingN is their sum.
	Pending  []store.MainPending
	PendingN int
}

func (s *Server) addUpdateRow(p *AppUpdatesPage, row AppUpdateRow, notable bool) {
	if notable {
		p.Notable = append(p.Notable, row)
	} else {
		p.Bugfix = append(p.Bugfix, row)
	}
}

// handleAppUpdates is the fleet-wide list of application updates. Update
// notices are not findings: the CVE scanner owns the alerts.
func (s *Server) handleAppUpdates(w http.ResponseWriter, r *http.Request, sess Session) {
	d := s.base(sess, "Application updates")
	d.AppUpdates.Enabled = s.updateCheck
	if s.updateCheck {
		views, err := s.store.AppUpdatesScoped(r.Context(), s.scopeOf(sess.Identity).Store())
		if err != nil {
			s.log.Error("app updates", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		phpRepos := map[string]bool{} // one row for a checkout or container of a listed PHP application
		for _, v := range views {
			phpRepos[v.Host+" "+v.Repo] = true
			u := appUpdate(v)
			if !u.Available || !u.A.Update {
				continue
			}
			s.addUpdateRow(&d.AppUpdates, AppUpdateRow{Host: v.Host, App: v.Name, Installed: v.Version, Latest: u.Latest, Repo: v.Repo, URL: u.URL, Info: u,
				HostURL: "/hosts/" + url.PathEscape(v.Host) + "/software?origin=php#apps", Type: "PHP application"}, u.Notable)
		}
		mains, err := s.store.MainSoftwareScoped(r.Context(), s.scopeOf(sess.Identity).Store())
		if err != nil {
			s.log.Error("main software updates", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		for _, m := range mains {
			mv := newMainView(m)
			if m.Auto && phpRepos[m.Host+" "+m.Repo] {
				continue
			}
			row := AppUpdateRow{Host: m.Host, App: m.Name, Installed: m.Installed, Latest: mv.Info.Latest, Repo: m.Repo, URL: mv.Info.URL,
				Info: mv.Info, HostURL: "/hosts/" + url.PathEscape(m.Host) + "/software#main-software", Type: mv.TypeLabel, ByVersion: mv.ByVersion, Auto: m.Auto, Reason: mv.Unconfirmed}
			switch {
			case mv.Unconfirmed != "":
				d.AppUpdates.Unconfirmed = append(d.AppUpdates.Unconfirmed, row)
			case mv.Info.Available && mv.Info.A.Update:
				s.addUpdateRow(&d.AppUpdates, row, mv.Info.Notable)
			}
		}
		if d.AppUpdates.Pending, err = s.store.MainSoftwarePending(r.Context(), s.scopeOf(sess.Identity).Store()); err != nil {
			s.log.Error("pending main software", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		for _, p := range d.AppUpdates.Pending {
			d.AppUpdates.PendingN += p.N
		}
		for _, rows := range [][]AppUpdateRow{d.AppUpdates.Notable, d.AppUpdates.Bugfix, d.AppUpdates.Unconfirmed} {
			sort.SliceStable(rows, func(i, j int) bool {
				if rows[i].KindRank() != rows[j].KindRank() {
					return rows[i].KindRank() < rows[j].KindRank()
				}
				if rows[i].App != rows[j].App {
					return rows[i].App < rows[j].App
				}
				return rows[i].Host < rows[j].Host
			})
		}
	}
	s.render(w, http.StatusOK, "appupdates", d)
}
