package web

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"patchsight/internal/store"
)

// Cryptography inventory pages: the overview /cryptography (fleet counts, algorithms in use, endpoint list)
// and the leaf page of one endpoint /cryptography/endpoints/{id}. The data is the cryptography inventory of
// internal/store/crypto_read.go. An UNKNOWN verdict means "not covered": it is never shown as clean.

// Prefixes of the query parameters of the two paged tables of /cryptography.
const (
	cryptoEpPre  = "e_"
	cryptoAlgPre = "a_"
)

// Verdicts in the order of the fleet cards, and the categories of the filter.
var (
	cryptoVerdicts   = []string{"HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN", "NONE"}
	cryptoCategories = []string{"pubkey", "signature", "kex", "cipher", "mac", "protocol"}
)

// cryptoVerdictChip is the chip class of a verdict: lightness and border style carry the meaning
// next to the word (the shared chip classes).
func cryptoVerdictChip(v string) string {
	switch v {
	case "HIGH":
		return "chip-crit"
	case "MEDIUM":
		return "chip-high"
	case "LOW":
		return "chip-med"
	case "INFO":
		return "chip-info"
	case "UNKNOWN", "":
		return "chip-unk"
	}
	return ""
}

// cryptoVerdictText is the visible word of a verdict.
func cryptoVerdictText(v string) string {
	switch v {
	case "":
		return "UNRATED"
	case "NONE":
		return "NO FINDING"
	}
	return v
}

// cryptoVerdictHint is the title text of a verdict chip.
func cryptoVerdictHint(v string) string {
	switch v {
	case "UNKNOWN", "":
		return "Not covered: nothing could be read, or no rule rates this. This is unknown, not clean."
	case "NONE":
		return "The endpoint was read and no rule flagged anything."
	}
	return ""
}

type cryptoTile struct {
	Label string
	N     int
	Href  template.URL
	Hint  string
	Class string
}

// cryptoEPRow is one row of an endpoint table (the overview and the host card).
type cryptoEPRow struct {
	ID                       int64
	Host, Kind               string
	HostURL                  template.URL
	Port                     int
	Protocol, SNI            string
	Verdict, Class, Hint     string
	VerdictHref              template.URL // the endpoint list of this verdict, on this page (#endpoints)
	Key                      string
	Kex                      []string
	PQ, QV, Plain            bool
	LastProbe, Status, Error string
}

type cryptoAlgRow struct {
	Category, Algorithm, Param string
	Verdict, Class, Hint       string
	VerdictHref                template.URL // the endpoint list of this verdict, on this page (#endpoints)
	Tags                       []string
	Endpoints, Hosts           int
	URL                        template.URL
}

type cryptoHostRow struct {
	Host, Kind string
	HostURL    template.URL
	Reason     string
	LastProbe  string
}

type cryptoFilterView struct {
	Verdict, Category, Algorithm, Param, Host string
	QV                                        bool
	Active                                    bool
}

type cryptoView struct {
	Empty                  bool
	Tiles                  []cryptoTile
	QVTile                 cryptoTile
	Unprobed, UnknownHosts int
	EndpointsTotal         int
	LastProbe              string
	Filter                 cryptoFilterView
	Verdicts, Categories   []string
	Eps                    []cryptoEPRow
	EpTotal                int
	EpList                 *ListView
	Algs                   []cryptoAlgRow
	AlgTotal               int
	AlgList                *ListView
	NotCovered             []cryptoHostRow
	NotCoveredTotal        int
	NotCoveredMore         bool
}

var cryptoEpSpec = listSpec{
	Path: "/cryptography", DefSort: "verdict", DefPer: 25,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "port", Label: "Port", Num: true},
		{Key: "protocol", Label: "Protocol"},
		{Key: "verdict", Label: "Worst verdict"},
		{Key: "alg", Label: "Key"},
		{Key: "kex", Label: "Key exchange"},
		{Key: "last_seen", Label: "Last scan", DescFirst: true},
	},
}

var cryptoAlgSpec = listSpec{
	Path: "/cryptography", DefSort: "severity", DefPer: 25,
	Cols: []listCol{
		{Key: "severity", Label: "Verdict"},
		{Key: "category", Label: "Category"},
		{Key: "algorithm", Label: "Algorithm"},
		{Key: "param", Label: "Parameter"},
		{Key: "endpoints", Label: "Endpoints", Num: true, DescFirst: true},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
	},
}

func cryptoSortOf(p listParams) store.CryptoSort { return store.CryptoSort{Key: p.Sort, Desc: p.Desc} }

// cryptoOwnerURL is the page of the owner of an endpoint ("" = no page).
func (s *Server) cryptoOwnerURL(kind, owner string) template.URL {
	switch kind {
	case store.CryptoOwnerHost:
		return template.URL(hostPath(owner)) // #nosec G203 -- fixed path, name path-escaped
	case store.CryptoOwnerAsset:
		if s.assets {
			return template.URL("/assets/" + url.PathEscape(owner)) // #nosec G203 -- fixed path, name path-escaped
		}
	}
	return ""
}

// cryptoKeyText is "RSA 2048" for the key of an endpoint ("" without one).
func cryptoKeyText(alg string, bits int) string {
	if alg == "" {
		return ""
	}
	if bits > 0 {
		return strings.ToUpper(alg) + " " + strconv.Itoa(bits)
	}
	return strings.ToUpper(alg)
}

func cryptoFilterOf(q url.Values) (store.CryptoFilter, cryptoFilterView) {
	trim := func(k string, max int) string {
		v := strings.TrimSpace(q.Get(k))
		if rs := []rune(v); len(rs) > max {
			v = string(rs[:max])
		}
		return v
	}
	fv := cryptoFilterView{Verdict: strings.ToUpper(trim("verdict", 16)), Category: trim("category", 16), Algorithm: strings.ToLower(trim("algorithm", 64)),
		Param: trim("param", 32), Host: trim("host", 100), QV: q.Get("qv") == "1"}
	if !slices.Contains(cryptoVerdicts, fv.Verdict) {
		fv.Verdict = ""
	}
	if !slices.Contains(cryptoCategories, fv.Category) {
		fv.Category = ""
	}
	fv.Active = fv.Verdict != "" || fv.Category != "" || fv.Algorithm != "" || fv.Param != "" || fv.Host != "" || fv.QV
	f := store.CryptoFilter{Host: fv.Host, Category: fv.Category, Algorithm: fv.Algorithm, Param: fv.Param, QVNoPQ: fv.QV}
	if fv.Verdict != "" {
		f.Verdicts = []string{fv.Verdict}
	}
	return f, fv
}

func (fv cryptoFilterView) values() url.Values {
	v := url.Values{}
	for k, x := range map[string]string{"verdict": fv.Verdict, "category": fv.Category, "algorithm": fv.Algorithm, "param": fv.Param, "host": fv.Host} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if fv.QV {
		v.Set("qv", "1")
	}
	return v
}

// cryptoListURL is the endpoint list filtered by the given values.
func cryptoListURL(v url.Values) template.URL {
	u := "/cryptography"
	if len(v) > 0 {
		u += "?" + v.Encode()
	}
	return template.URL(u + "#endpoints") // #nosec G203 -- fixed path, values query-encoded
}

func (s *Server) handleCrypto(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity).Store()
	f, fv := cryptoFilterOf(q)
	ep := parseList(subQuery(q, cryptoEpPre), cryptoEpSpec)
	ap := parseList(subQuery(q, cryptoAlgPre), cryptoAlgSpec)

	fail := func(what string, err error) {
		s.log.Error(what, "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
	}
	fleet, err := s.store.CryptoFleetCounts(ctx, sc)
	if err != nil {
		fail("crypto fleet", err)
		return
	}
	epPage, err := s.store.ListCryptoEndpointsKex(ctx, sc, f, cryptoSortOf(ep), store.CryptoPage{Limit: ep.Per, Offset: ep.Offset()})
	if err != nil {
		fail("crypto endpoints", err)
		return
	}
	algPage, err := s.store.CryptoAlgorithmCounts(ctx, sc, store.CryptoAlgFilter{}, cryptoSortOf(ap), store.CryptoPage{Limit: ap.Per, Offset: ap.Offset()})
	if err != nil {
		fail("crypto algorithms", err)
		return
	}
	hosts, err := s.store.ListCryptoHosts(ctx, sc, store.CryptoHostFilter{Verdicts: []string{"UNKNOWN"}}, store.CryptoSort{Key: "host"}, store.CryptoPage{Limit: 100})
	if err != nil {
		fail("crypto hosts", err)
		return
	}

	v := &cryptoView{Verdicts: cryptoVerdicts, Categories: cryptoCategories, Filter: fv, LastProbe: fleet.LastProbe,
		Unprobed: fleet.Unprobed, UnknownHosts: fleet.UnknownTotal, EpTotal: epPage.Total, AlgTotal: algPage.Total}
	for _, n := range fleet.Endpoints {
		v.EndpointsTotal += n
	}
	v.Empty = fleet.HostsTotal == 0 && len(fleet.Endpoints) == 0
	for _, vd := range cryptoVerdicts {
		n := fleet.Endpoints[vd]
		if vd == "NONE" && n == 0 {
			continue
		}
		v.Tiles = append(v.Tiles, cryptoTile{Label: cryptoVerdictText(vd), N: n, Class: cryptoVerdictChip(vd), Hint: cryptoVerdictHint(vd),
			Href: cryptoListURL(url.Values{"verdict": {vd}})})
	}
	v.QVTile = cryptoTile{Label: "Quantum-vulnerable, no post-quantum key exchange", N: fleet.QVNoPQ, Href: cryptoListURL(url.Values{"qv": {"1"}}),
		Hint: "Endpoints whose key or key exchange a quantum computer can break, and that offer no post-quantum hybrid key exchange."}

	for _, e := range epPage.Rows {
		v.Eps = append(v.Eps, cryptoEPRow{ID: e.ID, Host: e.Owner, Kind: e.OwnerKind, HostURL: s.cryptoOwnerURL(e.OwnerKind, e.Owner), Port: e.Port, Protocol: e.Protocol, SNI: e.SNI,
			Verdict: cryptoVerdictText(e.Verdict), Class: cryptoVerdictChip(e.Verdict), Hint: cryptoVerdictHint(e.Verdict), VerdictHref: cryptoListURL(url.Values{"verdict": {e.Verdict}}),
			Key: cryptoKeyText(e.TopAlg, e.TopBits), Kex: e.Kex, PQ: e.PQHybrid, QV: e.QuantumVulnerable, Plain: e.Plaintext, LastProbe: e.LastProbe, Status: e.Status, Error: e.Error})
	}
	for _, a := range algPage.Rows {
		fl := url.Values{"category": {a.Category}, "algorithm": {a.Algorithm}}
		if a.Param != "" {
			fl.Set("param", a.Param)
		}
		v.Algs = append(v.Algs, cryptoAlgRow{Category: a.Category, Algorithm: a.Algorithm, Param: a.Param, Verdict: cryptoVerdictText(a.Severity),
			Class: cryptoVerdictChip(a.Severity), Hint: cryptoVerdictHint(a.Severity), VerdictHref: cryptoListURL(url.Values{"verdict": {a.Severity}}), Tags: a.Tags, Endpoints: a.Endpoints, Hosts: a.Hosts, URL: cryptoListURL(fl)})
	}
	var hostNames []string
	for _, h := range hosts.Rows {
		if h.OwnerKind == store.CryptoOwnerHost && h.Status != store.CryptoHostExcluded {
			hostNames = append(hostNames, h.Owner)
		}
	}
	offline, err := s.store.HostsOffline(ctx, sc, hostNames)
	if err != nil {
		fail("crypto offline hosts", err)
		return
	}
	for _, h := range hosts.Rows {
		reason := cryptoHostReason(h)
		if offline[h.Owner] && h.OwnerKind == store.CryptoOwnerHost {
			reason = "Offline: the host has not reported for over 24 hours, so it cannot be probed. " + reason
		}
		v.NotCovered = append(v.NotCovered, cryptoHostRow{Host: h.Owner, Kind: h.OwnerKind, HostURL: s.cryptoOwnerURL(h.OwnerKind, h.Owner), Reason: reason, LastProbe: h.LastProbe})
	}
	v.NotCoveredTotal, v.NotCoveredMore = hosts.Total, hosts.Total > len(hosts.Rows)

	// Each table keeps the sort, page size and page of the other one in its links (the parameters are prefixed).
	keep := func(pre string) url.Values {
		o := url.Values{}
		for _, k := range []string{"sort", "dir", "per", "page"} {
			if x := q.Get(pre + k); x != "" {
				o.Set(pre+k, x)
			}
		}
		return o
	}
	epF, algF := fv.values(), fv.values()
	for k, vs := range keep(cryptoAlgPre) {
		epF[k] = vs
	}
	for k, vs := range keep(cryptoEpPre) {
		algF[k] = vs
	}
	v.EpList = prefixed(ep.view(epF, epPage.Total), cryptoEpPre, "endpoints")
	v.AlgList = prefixed(ap.view(algF, algPage.Total), cryptoAlgPre, "algorithms")

	d := s.base(sess, "Cryptography inventory")
	d.Crypto = v
	s.render(w, http.StatusOK, "crypto", d)
}

// cryptoSourceText says where the data of an endpoint comes from.
func cryptoSourceText(src string) string {
	switch src {
	case store.CryptoSourceAgent:
		return "Zabbix agent (the host tested itself)"
	case store.CryptoSourceNetwork:
		return "network probe from PatchSight"
	}
	return src
}

// cryptoHostReason says why an owner has no usable cryptography data: the fixed text for the probe state.
func cryptoHostReason(h store.CryptoHost) string {
	switch h.Status {
	case store.CryptoHostNoAgent:
		if h.Note != "" {
			return "No current cryptography data from the host: " + h.Note
		}
		return "No current cryptography data from the host."
	case store.CryptoHostProbeOff:
		return "The network probe is off, so nothing checks this asset."
	case store.CryptoHostNoPort:
		return "No reachable cryptography port answered."
	case store.CryptoHostNoAddr:
		return "No address to probe."
	case store.CryptoHostPublic:
		return "Public address, not opted in to probing."
	case store.CryptoHostExcluded:
		return "Excluded by config ([cryptography] exclude): not probed on purpose."
	case store.CryptoStatusOK, "":
		if h.Endpoints == 0 {
			return "No endpoint recorded."
		}
		return "Some endpoints could not be read."
	}
	return "Not probed: " + h.Status
}

// ---- endpoint detail ----

type cryptoObsRow struct {
	Category, Algorithm, Param string
	Bits                       int
	Verdict, Class, Hint       string
	Reason, Rule, Details      string
	Tags                       []string
	FirstSeen, LastSeen        string
	Fingerprint                string
	Gone                       string
}

type cryptoEPView struct {
	ID                   int64
	Host, Kind           string
	HostURL              template.URL
	IP, SNI, Port        string
	Protocol, Status     string
	Source               string
	Error, Notes         string
	Verdict, Class, Hint string
	FlagSince, FirstSeen string
	LastProbe, LastOK    string
	QV, PQ               bool
	RSASince             string
	Active, Gone         []cryptoObsRow
	Plain                bool // offers no TLS at all
	// Visible is the number of observations shown before the rest is folded.
	Visible int
}

const cryptoObsVisible = 12

func cryptoObsRows(os []store.CryptoObservation) []cryptoObsRow {
	out := make([]cryptoObsRow, 0, len(os))
	for _, o := range os {
		out = append(out, cryptoObsRow{Category: o.Category, Algorithm: o.Algorithm, Param: o.Param, Bits: o.Bits, Verdict: cryptoVerdictText(o.Severity),
			Class: cryptoVerdictChip(o.Severity), Hint: cryptoVerdictHint(o.Severity), Reason: o.Reason, Rule: o.Rule, Details: o.Details, Tags: o.Tags,
			FirstSeen: o.FirstSeen, LastSeen: o.LastSeen, Fingerprint: o.Fingerprint, Gone: o.GoneAt})
	}
	return out
}

func (s *Server) handleCryptoEndpoint(w http.ResponseWriter, r *http.Request, sess Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.fail(w, sess, http.StatusNotFound, "Cryptography endpoint not found.")
		return
	}
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity).Store()
	e, ok, err := s.store.CryptoEndpointByID(ctx, sc, id)
	var all []store.CryptoObservation
	if err == nil && ok {
		all, err = s.store.CryptoEndpointObservations(ctx, sc, id, true)
	}
	if err != nil {
		s.log.Error("crypto endpoint", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.fail(w, sess, http.StatusNotFound, "Cryptography endpoint not found.")
		return
	}
	v := &cryptoEPView{ID: e.ID, Host: e.Owner, Kind: e.OwnerKind, HostURL: s.cryptoOwnerURL(e.OwnerKind, e.Owner), IP: e.IP, SNI: e.SNI, Port: strconv.Itoa(e.Port),
		Protocol: e.Protocol, Status: e.Status, Source: cryptoSourceText(e.Source), Error: e.Error, Notes: e.Notes, Verdict: cryptoVerdictText(e.Verdict), Class: cryptoVerdictChip(e.Verdict),
		Hint: cryptoVerdictHint(e.Verdict), FlagSince: e.FlagSince, FirstSeen: e.FirstSeen, LastProbe: e.LastProbe, LastOK: e.LastOK, QV: e.QuantumVulnerable,
		PQ: e.PQHybrid, RSASince: e.RSASince, Visible: cryptoObsVisible}
	var act, gone []store.CryptoObservation
	for _, o := range all {
		if o.GoneAt == "" {
			act = append(act, o)
		} else {
			gone = append(gone, o)
		}
	}
	for _, o := range act {
		if o.Category == "protocol" && o.Algorithm == "plaintext" {
			v.Plain = true
		}
	}
	v.Active, v.Gone = cryptoObsRows(act), cryptoObsRows(gone)
	d := s.base(sess, "Cryptography endpoint "+v.Host+":"+v.Port)
	d.CryptoEP = v
	s.render(w, http.StatusOK, "crypto_endpoint", d)
}

// ---- host page card and start page tile ----

type hostCryptoView struct {
	Verdict, Class, Hint string
	Reason               string // why the host has no cryptography data (UNKNOWN), "" = it has endpoints
	LastProbe            string
	Eps                  []cryptoEPRow
}

// hostCrypto builds the Crypto card of a host page; nil = the cryptography inventory has no data at all (the scanner is not in use).
func (s *Server) hostCrypto(ctx context.Context, sc store.Scope, host string) *hostCryptoView {
	if !s.crypto {
		return nil
	}
	h, eps, ok, err := s.store.CryptoHostDetail(ctx, sc, store.CryptoOwnerHost, host)
	if err != nil {
		s.log.Error("host crypto", "err", err) // the page stays usable without the card
		return nil
	}
	if !ok {
		// no crypto row for this host: say "not covered", but only when the scanner has data for other hosts
		some, err := s.store.ListCryptoHosts(ctx, sc, store.CryptoHostFilter{}, store.CryptoSort{}, store.CryptoPage{Limit: 1})
		if err != nil || some.Total == 0 {
			return nil
		}
		return &hostCryptoView{Verdict: "UNKNOWN", Class: cryptoVerdictChip("UNKNOWN"), Hint: cryptoVerdictHint("UNKNOWN"), Reason: "No cryptography scan of this host yet."}
	}
	v := &hostCryptoView{Verdict: cryptoVerdictText(h.Verdict), Class: cryptoVerdictChip(h.Verdict), Hint: cryptoVerdictHint(h.Verdict), LastProbe: h.LastProbe}
	if h.Endpoints == 0 {
		v.Reason = cryptoHostReason(h)
	}
	plain, err := s.store.CryptoPlaintextEndpoints(ctx, sc, store.CryptoOwnerHost, host)
	if err != nil {
		s.log.Error("host crypto plaintext", "err", err)
	}
	for _, e := range eps {
		if e.Status == store.CryptoStatusClosed {
			continue
		}
		v.Eps = append(v.Eps, cryptoEPRow{ID: e.ID, Host: e.Owner, Port: e.Port, Protocol: e.Protocol, SNI: e.SNI, Verdict: cryptoVerdictText(e.Verdict),
			Class: cryptoVerdictChip(e.Verdict), Hint: cryptoVerdictHint(e.Verdict), Key: cryptoKeyText(e.TopAlg, e.TopBits), PQ: e.PQHybrid, QV: e.QuantumVulnerable, Plain: plain[e.ID],
			LastProbe: e.LastProbe, Status: e.Status, Error: e.Error})
	}
	return v
}

type cryptoStartView struct {
	High, QV, Unknown int
	LastProbe         string
}

// startCrypto builds the tile of the start page; nil = no cryptography data.
func (s *Server) startCrypto(ctx context.Context, sc store.Scope) *cryptoStartView {
	if !s.crypto {
		return nil
	}
	f, err := s.store.CryptoFleetCounts(ctx, sc)
	if err != nil {
		s.log.Error("start page crypto", "err", err)
		return nil
	}
	if f.HostsTotal == 0 && len(f.Endpoints) == 0 {
		return nil
	}
	return &cryptoStartView{High: f.Endpoints["HIGH"], QV: f.QVNoPQ, Unknown: f.UnknownTotal, LastProbe: f.LastProbe}
}

// redirectCryptography answers the old /crypto* paths with a permanent redirect to the same
// path under /cryptography. The query string stays.
func redirectCryptography(w http.ResponseWriter, r *http.Request, _ Session) {
	u := "/cryptography" + strings.TrimPrefix(r.URL.Path, "/crypto")
	if r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, u, http.StatusMovedPermanently) // #nosec G710 -- u always starts with the fixed path /cryptography, so it stays on this site
}
