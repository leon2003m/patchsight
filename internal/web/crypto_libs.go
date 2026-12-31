package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"patchsight/internal/cryptolibs"
	"patchsight/internal/store"
)

// cryptoLibsSpec is the sort whitelist of /cryptography/libraries. Default: family, then package.
var cryptoLibsSpec = listSpec{
	Path: "/cryptography/libraries", DefSort: store.CryptoSortFamily, DefPer: 25,
	Cols: []listCol{
		{Key: store.CryptoSortFamily, Label: "Family"},
		{Key: store.CryptoSortName, Label: "Package"},
		{Key: store.CryptoSortKind, Label: "Kind"},
		{Key: store.CryptoSortVersion, Label: "Version"},
		{Key: store.CryptoSortHosts, Label: "Hosts", Num: true, DescFirst: true},
		{Key: store.CryptoSortImages, Label: "Images", Num: true, DescFirst: true},
	},
}

// cryptoUsersSpec is the sort whitelist of the drill-down page.
var cryptoUsersSpec = listSpec{
	Path: "/cryptography/library", DefSort: store.CryptoUserSortType, DefPer: 25,
	Cols: []listCol{
		{Key: store.CryptoUserSortType, Label: "Type"},
		{Key: store.CryptoUserSortName, Label: "Name"},
		{Key: store.CryptoUserSortHosts, Label: "Hosts", Num: true, DescFirst: true},
	},
}

// cryptoRow is one library version of the list, with the link to its drill-down page.
type cryptoRow struct {
	store.CryptoLibRow
	URL string
}

// cryptoLibsPage is the data of /cryptography/libraries.
type cryptoLibsPage struct {
	Query string
	Page  store.CryptoLibPage
	Rows  []cryptoRow
	List  *ListView
}

// cryptoLibPage is the data of /cryptography/library.
type cryptoLibPage struct {
	Lib     store.CryptoLibKey
	Page    store.CryptoUsersPage
	List    *ListView
	BackURL string
}

var cryptoKindRE = regexp.MustCompile(`^[a-z]{2,16}$`)

func cryptoLibURL(l store.CryptoLibKey) string {
	return "/cryptography/library?" + url.Values{"kind": {l.Kind}, "name": {l.Name}, "version": {l.Version}}.Encode()
}

// handleCryptoLibraries lists the cryptography libraries on the hosts and images in the user's scope.
func (s *Server) handleCryptoLibraries(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	raw := strings.TrimSpace(q.Get("q"))
	if rs := []rune(raw); len(rs) > cryptolibs.MaxQueryRunes {
		raw = string(rs[:cryptolibs.MaxQueryRunes])
	}
	lp := parseList(q, cryptoLibsSpec)
	readPg := func() (store.CryptoLibPage, error) {
		return s.store.CryptoLibrariesScoped(r.Context(), s.scopeOf(sess.Identity).Store(), s.cryptoLibs, store.CryptoLibFilter{
			Query: cryptolibs.ParseQuery(raw), Sort: lp.Sort, Desc: lp.Desc, Limit: lp.Per, Offset: lp.Offset(),
		})
	}
	pg, err := readPg()
	pg, err = lastPage(&lp, pg, err, len(pg.Rows), pg.Total, readPg)
	if err != nil {
		s.log.Error("crypto libraries", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p := &cryptoLibsPage{Query: raw, Page: pg}
	for _, row := range pg.Rows {
		p.Rows = append(p.Rows, cryptoRow{CryptoLibRow: row, URL: cryptoLibURL(row.CryptoLibKey)})
	}
	p.List = lp.view(url.Values{"q": {raw}}, pg.Total)
	d := s.base(sess, "Cryptography libraries")
	d.CryptoLibs = p
	s.render(w, http.StatusOK, "crypto_libs", d)
}

// handleCryptoLibrary lists the hosts and images that run one library version (a leaf page).
func (s *Server) handleCryptoLibrary(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	lib := store.CryptoLibKey{Kind: q.Get("kind"), Name: strings.TrimSpace(q.Get("name")), Version: q.Get("version")}
	if !cryptoKindRE.MatchString(lib.Kind) || lib.Name == "" || len(lib.Name) > 255 || len(lib.Version) > 255 {
		s.fail(w, sess, http.StatusBadRequest, "That is not a valid library.")
		return
	}
	lp := parseList(q, cryptoUsersSpec)
	pg, err := s.store.CryptoLibraryUsersScoped(r.Context(), s.scopeOf(sess.Identity).Store(), s.cryptoLibs, lib, store.CryptoUsersFilter{
		Sort: lp.Sort, Desc: lp.Desc, Limit: lp.Per, Offset: lp.Offset(),
	})
	if err != nil {
		s.log.Error("crypto library users", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if pg.Family == "" {
		s.fail(w, sess, http.StatusNotFound, "That package is not in the cryptography library list.")
		return
	}
	p := &cryptoLibPage{Lib: lib, Page: pg, BackURL: "/cryptography/libraries?" + url.Values{"q": {lib.Name}}.Encode()}
	p.List = lp.view(url.Values{"kind": {lib.Kind}, "name": {lib.Name}, "version": {lib.Version}}, pg.Total)
	d := s.base(sess, lib.Name+" "+lib.Version)
	d.CryptoLib = p
	s.render(w, http.StatusOK, "crypto_lib", d)
}
