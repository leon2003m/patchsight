package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"

	"patchsight/internal/cryptopolicy"
)

// Crypto inventory: read side for the UI, the status API and doctor. Every list is filtered,
// sorted over all rows on the server and paged. Scope: a tenant scope sees the endpoints of its
// hosts only (assets and explicit targets have no tenant: only an All scope sees them).

// CryptoEndpoint is one probed endpoint with its derived verdict.
type CryptoEndpoint struct {
	ID                   int64
	OwnerKind, Owner, IP string
	Port                 int
	Protocol, SNI        string
	Status, Error, Notes string
	Source               string // zabbix-agent or network
	FirstSeen            string
	LastProbe, LastOK    string
	Verdict              string // HIGH MEDIUM LOW UNKNOWN INFO NONE, "" = closed
	Rank                 int
	QuantumVulnerable    bool // has a quantum-vulnerable observation
	PQHybrid             bool // has a post-quantum hybrid key exchange
	TopAlg               string
	TopBits              int
	RSASince             string // "" = no active RSA key
	FlagSince            string // since when the endpoint has had this verdict
}

// CryptoObservation is one normalized observation of an endpoint.
type CryptoObservation struct {
	ID, EndpointID              int64
	Category, Algorithm, Param  string
	Bits                        int
	Fingerprint, Details        string
	FirstSeen, LastSeen, GoneAt string // GoneAt "" = still offered
	Severity                    string // "" = no rule matched
	Rank                        int
	Rule, Reason                string
	Tags                        []string
}

// CryptoHost is the verdict of one owner (host, asset or target).
type CryptoHost struct {
	OwnerKind, Owner      string
	LastProbe, FirstProbe string
	Probed                int
	Status, Note          string // Status ok, or why the host is UNKNOWN
	Source                string // zabbix-agent or network
	Endpoints             int
	Verdict               string
	Rank                  int
	QuantumVulnerable     bool
	PQHybrid              bool
	RSAEndpoints          int
}

// CryptoPage is the paging of a list. Limit 0 = 50, at most 500. Offset 0-based.
type CryptoPage struct{ Limit, Offset int }

func (p CryptoPage) norm() (int, int) {
	l := p.Limit
	if l <= 0 {
		l = 50
	}
	if l > 500 {
		l = 500
	}
	if p.Offset < 0 {
		return l, 0
	}
	return l, p.Offset
}

// CryptoSort is a sort key and direction. Endpoint keys: verdict (default, worst first), host,
// port, alg, bits, first_seen, last_seen, protocol, since. Host keys: verdict, host, endpoints,
// first_seen, last_seen. Alg keys: severity (default), category, algorithm, param, endpoints,
// hosts, first_seen, last_seen. Desc reverses the natural direction of the key (verdict and
// severity: natural is worst first).
type CryptoSort struct {
	Key  string
	Desc bool
}

// CryptoFilter filters endpoints. Empty fields do not filter. Algorithm and Param match an
// observation that is still offered (exact, lower case); Category narrows it. Host is a substring
// of the owner name. QVNoPQ: quantum-vulnerable and no post-quantum hybrid key exchange.
type CryptoFilter struct {
	Verdicts                   []string
	Host, OwnerKind, Protocol  string
	Port                       int
	Category, Algorithm, Param string
	Tag                        string
	QVNoPQ                     bool
	IncludeClosed              bool
}

// CryptoEndpointPage is one page of endpoints plus the total number of matches.
type CryptoEndpointPage = CryptoRowsPage[CryptoEndpoint]

// CryptoRowsPage is one page of rows plus the total number of matches.
type CryptoRowsPage[T any] struct {
	Rows  []T
	Total int
}

// cryptoScopeSQL: the endpoint/host row (alias col prefix) is visible. n is the numbered scope parameter.
func cryptoScopeSQL(prefix, n string) string {
	return `(` + n + `='` + allJSON + `' OR (` + prefix + `owner_kind='host' AND ` + prefix + `owner IN (SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(` + n + `)))))`
}

type sqlArgs struct {
	conds []string
	args  []any
}

func (a *sqlArgs) add(cond string, v any) {
	a.args = append(a.args, v)
	a.conds = append(a.conds, strings.ReplaceAll(cond, "?", "?"+strconv.Itoa(len(a.args))))
}

func (a *sqlArgs) raw(cond string) { a.conds = append(a.conds, cond) }

// inUpper adds "col IN (...)" with the upper-cased values; no values = no condition.
func (a *sqlArgs) inUpper(col string, vals []string) {
	if len(vals) == 0 {
		return
	}
	ph := make([]string, len(vals))
	for i, v := range vals {
		a.args = append(a.args, strings.ToUpper(v))
		ph[i] = "?" + strconv.Itoa(len(a.args))
	}
	a.raw(col + ` IN (` + strings.Join(ph, ",") + `)`)
}

// cryptoPage counts the rows of from (with alias) under a, then reads one sorted page.
func cryptoPage[T any](ctx context.Context, s *Store, from, cols, order string, a *sqlArgs, pg CryptoPage, scan func(*sql.Rows, *T) error) (CryptoRowsPage[T], error) {
	var out CryptoRowsPage[T]
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+from+a.where(), a.args...).Scan(&out.Total); err != nil {
		return out, err
	}
	l, off := pg.norm()
	var err error
	out.Rows, err = queryAll(ctx, s.q(), `SELECT `+cols+` FROM `+from+a.where()+` ORDER BY `+order+` LIMIT `+strconv.Itoa(l)+` OFFSET `+strconv.Itoa(off), scan, a.args...)
	return out, err
}

func (a *sqlArgs) where() string {
	if len(a.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(a.conds, " AND ")
}

func (f CryptoFilter) build(sc Scope) *sqlArgs {
	a := &sqlArgs{}
	a.add(cryptoScopeSQL("e.", "?"), sc.json())
	if !f.IncludeClosed {
		a.raw(`e.status<>'closed'`)
	}
	a.inUpper("e.verdict", f.Verdicts)
	if f.Host != "" {
		a.add(`instr(lower(e.owner), lower(?))>0`, f.Host)
	}
	if f.OwnerKind != "" {
		a.add(`e.owner_kind=?`, f.OwnerKind)
	}
	if f.Protocol != "" {
		a.add(`e.protocol=?`, f.Protocol)
	}
	if f.Port > 0 {
		a.add(`e.port=?`, f.Port)
	}
	if f.QVNoPQ {
		a.raw(`e.qv=1 AND e.pq=0 AND e.status='ok'`)
	}
	if f.Category != "" || f.Algorithm != "" || f.Param != "" || f.Tag != "" {
		sub := &sqlArgs{args: a.args}
		sub.raw(`o.gone_at=''`)
		if f.Category != "" {
			sub.add(`o.category=?`, f.Category)
		}
		if f.Algorithm != "" {
			sub.add(`o.algorithm=?`, strings.ToLower(f.Algorithm))
		}
		if f.Param != "" {
			sub.add(`o.param=?`, f.Param)
		}
		if f.Tag != "" {
			sub.add(`o.tags LIKE ?`, "%,"+f.Tag+",%")
		}
		a.args = sub.args
		a.raw(`e.id IN (SELECT o.endpoint_id FROM crypto_obs o` + sub.where() + `)`)
	}
	return a
}

func orderDir(desc bool) string {
	if desc {
		return " DESC"
	}
	return ""
}

func (s CryptoSort) endpointOrder() string {
	d := orderDir(s.Desc)
	switch s.Key {
	case "host":
		return `e.owner` + d + `, e.port, e.id`
	case "port":
		return `e.port` + d + `, e.owner, e.id`
	case "alg":
		return `e.top_alg` + d + `, e.top_bits, e.owner, e.id`
	case "bits":
		return `e.top_bits` + d + `, e.owner, e.id`
	case "first_seen":
		return `e.first_seen` + d + `, e.id`
	case "last_seen":
		return `e.last_probe` + d + `, e.id`
	case "protocol":
		return `e.protocol` + d + `, e.rank DESC, e.owner, e.id`
	case "since":
		return `e.flag_since` + d + `, e.id`
	}
	// verdict: worst first by default; Desc flips to best first
	if s.Desc {
		return `e.rank, e.owner, e.port, e.id`
	}
	return `e.rank DESC, e.owner, e.port, e.id`
}

const cryptoEndpointCols = `e.id, e.owner_kind, e.owner, e.ip, e.port, e.protocol, e.sni, e.status, e.error, e.notes, e.first_seen, e.last_probe, e.last_ok,
 e.verdict, e.rank, e.qv, e.pq, e.top_alg, e.top_bits, e.rsa_since, e.flag_since, e.source`

func scanCryptoEndpoint(r *sql.Rows, e *CryptoEndpoint) error {
	var qv, pq int
	if err := r.Scan(&e.ID, &e.OwnerKind, &e.Owner, &e.IP, &e.Port, &e.Protocol, &e.SNI, &e.Status, &e.Error, &e.Notes, &e.FirstSeen, &e.LastProbe, &e.LastOK,
		&e.Verdict, &e.Rank, &qv, &pq, &e.TopAlg, &e.TopBits, &e.RSASince, &e.FlagSince, &e.Source); err != nil {
		return err
	}
	e.QuantumVulnerable, e.PQHybrid = qv == 1, pq == 1
	return nil
}

// ListCryptoEndpoints returns one page of endpoints, filtered and sorted on the server.
func (s *Store) ListCryptoEndpoints(ctx context.Context, sc Scope, f CryptoFilter, so CryptoSort, pg CryptoPage) (CryptoEndpointPage, error) {
	return cryptoPage(ctx, s, "crypto_endpoints e", cryptoEndpointCols, so.endpointOrder(), f.build(sc), pg, scanCryptoEndpoint)
}

// scanDest lists the fields of o in the column order of CryptoEndpointObservations (without tags).
func (o *CryptoObservation) scanDest() []any {
	return []any{&o.ID, &o.EndpointID, &o.Category, &o.Algorithm, &o.Param, &o.Bits, &o.Fingerprint, &o.Details, &o.FirstSeen, &o.LastSeen, &o.GoneAt,
		&o.Severity, &o.Rank, &o.Rule, &o.Reason}
}

// CryptoEndpointObservations returns the observations of one endpoint (worst first). A tenant
// scope gets nothing for an endpoint outside it. includeGone adds observations no longer offered.
func (s *Store) CryptoEndpointObservations(ctx context.Context, sc Scope, endpointID int64, includeGone bool) ([]CryptoObservation, error) {
	gone := ` AND o.gone_at=''`
	if includeGone {
		gone = ""
	}
	type row struct {
		o    CryptoObservation
		tags string
	}
	rows, err := queryAll(ctx, s.q(), `SELECT o.id, o.endpoint_id, o.category, o.algorithm, o.param, o.bits, o.fingerprint, o.details, o.first_seen, o.last_seen, o.gone_at,
 o.severity, o.rank, o.rule, o.reason, o.tags
FROM crypto_obs o JOIN crypto_endpoints e ON e.id=o.endpoint_id
WHERE o.endpoint_id=?1 AND `+cryptoScopeSQL("e.", "?2")+gone+` ORDER BY o.rank DESC, o.category, o.algorithm, o.param, o.id`,
		func(r *sql.Rows, v *row) error {
			return r.Scan(append(v.o.scanDest(), &v.tags)...)
		}, endpointID, sc.json())
	if err != nil {
		return nil, err
	}
	out := make([]CryptoObservation, len(rows))
	for i, r := range rows {
		out[i] = r.o
		for _, t := range strings.Split(r.tags, ",") {
			if t != "" {
				out[i].Tags = append(out[i].Tags, t)
			}
		}
	}
	return out, nil
}

// CryptoHostFilter filters the owner list. Category/Algorithm/Param: the owner has an endpoint
// that still offers it. HasRSA: at least one endpoint with an active RSA key.
type CryptoHostFilter struct {
	Verdicts                   []string
	Host, OwnerKind, Status    string
	Category, Algorithm, Param string
	QVNoPQ                     bool
	HasRSA                     bool
}

// CryptoHostPage is one page of owners plus the total.
type CryptoHostPage = CryptoRowsPage[CryptoHost]

func (f CryptoHostFilter) build(sc Scope) *sqlArgs {
	a := &sqlArgs{}
	a.add(cryptoScopeSQL("h.", "?"), sc.json())
	a.inUpper("h.verdict", f.Verdicts)
	if f.Host != "" {
		a.add(`instr(lower(h.owner), lower(?))>0`, f.Host)
	}
	if f.OwnerKind != "" {
		a.add(`h.owner_kind=?`, f.OwnerKind)
	}
	if f.Status != "" {
		a.add(`h.status=?`, f.Status)
	}
	if f.QVNoPQ {
		a.raw(`h.qv=1 AND h.pq=0`)
	}
	if f.HasRSA {
		a.raw(`h.rsa>0`)
	}
	if f.Category != "" || f.Algorithm != "" || f.Param != "" {
		sub := &sqlArgs{args: a.args}
		sub.raw(`e.status<>'closed' AND o.endpoint_id=e.id AND o.gone_at=''`)
		if f.Category != "" {
			sub.add(`o.category=?`, f.Category)
		}
		if f.Algorithm != "" {
			sub.add(`o.algorithm=?`, strings.ToLower(f.Algorithm))
		}
		if f.Param != "" {
			sub.add(`o.param=?`, f.Param)
		}
		a.args = sub.args
		a.raw(`(h.owner_kind, h.owner) IN (SELECT e.owner_kind, e.owner FROM crypto_endpoints e, crypto_obs o` + sub.where() + `)`)
	}
	return a
}

func (s CryptoSort) hostOrder() string {
	d := orderDir(s.Desc)
	switch s.Key {
	case "host":
		return `h.owner` + d + `, h.owner_kind`
	case "endpoints":
		return `h.endpoints` + d + `, h.owner`
	case "first_seen":
		return `h.first_probe` + d + `, h.owner`
	case "last_seen":
		return `h.last_probe` + d + `, h.owner`
	}
	if s.Desc {
		return `h.rank, h.owner, h.owner_kind`
	}
	return `h.rank DESC, h.owner, h.owner_kind`
}

const cryptoHostCols = `h.owner_kind, h.owner, h.last_probe, h.first_probe, h.probed, h.status, h.note, h.endpoints, h.verdict, h.rank, h.qv, h.pq, h.rsa, h.source`

func scanCryptoHost(r *sql.Rows, h *CryptoHost) error {
	var qv, pq int
	if err := r.Scan(&h.OwnerKind, &h.Owner, &h.LastProbe, &h.FirstProbe, &h.Probed, &h.Status, &h.Note, &h.Endpoints, &h.Verdict, &h.Rank, &qv, &pq, &h.RSAEndpoints, &h.Source); err != nil {
		return err
	}
	h.QuantumVulnerable, h.PQHybrid = qv == 1, pq == 1
	return nil
}

// ListCryptoHosts returns one page of owners with their verdict, filtered and sorted on the server.
func (s *Store) ListCryptoHosts(ctx context.Context, sc Scope, f CryptoHostFilter, so CryptoSort, pg CryptoPage) (CryptoHostPage, error) {
	return cryptoPage(ctx, s, "crypto_hosts h", cryptoHostCols, so.hostOrder(), f.build(sc), pg, scanCryptoHost)
}

// CryptoHostDetail returns the summary of one owner and all its endpoints (worst first, closed
// ones last). ok=false: no such owner or not visible.
func (s *Store) CryptoHostDetail(ctx context.Context, sc Scope, ownerKind, owner string) (CryptoHost, []CryptoEndpoint, bool, error) {
	hs, err := queryAll(ctx, s.q(), `SELECT `+cryptoHostCols+` FROM crypto_hosts h WHERE h.owner_kind=?1 AND h.owner=?2 AND `+cryptoScopeSQL("h.", "?3"),
		scanCryptoHost, ownerKind, owner, sc.json())
	if err != nil || len(hs) == 0 {
		return CryptoHost{}, nil, false, err
	}
	eps, err := queryAll(ctx, s.q(), `SELECT `+cryptoEndpointCols+` FROM crypto_endpoints e WHERE e.owner_kind=?1 AND e.owner=?2
ORDER BY (e.status='closed'), e.rank DESC, e.port, e.ip, e.sni, e.id`, scanCryptoEndpoint, ownerKind, owner)
	return hs[0], eps, true, err
}

// CryptoFleet is the fleet overview: counts per verdict. Hosts counts owners (hosts, assets,
// targets) by their verdict. Unprobed are inventoried hosts the scanner has not covered yet; they
// are UNKNOWN too (UnknownTotal = Hosts["UNKNOWN"] + Unprobed). QVNoPQ counts endpoints with a
// quantum-vulnerable observation and no post-quantum hybrid key exchange.
type CryptoFleet struct {
	Hosts        map[string]int
	Endpoints    map[string]int
	HostsTotal   int
	Unprobed     int
	UnknownTotal int
	QVNoPQ       int
	RSAEndpoints int // endpoints with an active RSA key
	LastProbe    string
	FirstProbe   string
}

// countByVerdict fills into the row count per verdict of fromWhere (alias al) and returns the sum.
func (s *Store) countByVerdict(ctx context.Context, fromWhere, al string, sc Scope, into map[string]int) (int, error) {
	type kv struct {
		k string
		n int
	}
	rows, err := queryAll(ctx, s.q(), `SELECT `+al+`.verdict, COUNT(*) FROM `+fromWhere+` GROUP BY `+al+`.verdict`,
		func(r *sql.Rows, v *kv) error { return r.Scan(&v.k, &v.n) }, sc.json())
	sum := 0
	for _, v := range rows {
		into[v.k] = v.n
		sum += v.n
	}
	return sum, err
}

// CryptoFleetCounts returns the fleet overview for a scope.
func (s *Store) CryptoFleetCounts(ctx context.Context, sc Scope) (CryptoFleet, error) {
	f := CryptoFleet{Hosts: map[string]int{}, Endpoints: map[string]int{}}
	var err error
	if f.HostsTotal, err = s.countByVerdict(ctx, `crypto_hosts h WHERE `+cryptoScopeSQL("h.", "?1"), "h", sc, f.Hosts); err != nil {
		return f, err
	}
	if _, err = s.countByVerdict(ctx, `crypto_endpoints e WHERE e.status<>'closed' AND `+cryptoScopeSQL("e.", "?1"), "e", sc, f.Endpoints); err != nil {
		return f, err
	}
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM crypto_endpoints e WHERE e.status='ok' AND e.qv=1 AND e.pq=0 AND `+cryptoScopeSQL("e.", "?1"), sc.json()).Scan(&f.QVNoPQ); err != nil {
		return f, err
	}
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM crypto_endpoints e WHERE e.status<>'closed' AND e.rsa_since<>'' AND `+cryptoScopeSQL("e.", "?1"), sc.json()).Scan(&f.RSAEndpoints); err != nil {
		return f, err
	}
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts h WHERE `+hostScopeSQL("h.name", "?1")+`
 AND NOT EXISTS (SELECT 1 FROM crypto_hosts c WHERE c.owner_kind='host' AND c.owner=h.name)`, sc.json()).Scan(&f.Unprobed); err != nil {
		return f, err
	}
	f.UnknownTotal = f.Hosts[cryptoUnknown] + f.Unprobed
	var last, first sql.NullString
	if err := s.q().QueryRowContext(ctx, `SELECT MAX(last_probe), MIN(first_probe) FROM crypto_hosts`).Scan(&last, &first); err != nil {
		return f, err
	}
	f.LastProbe, f.FirstProbe = last.String, first.String
	return f, nil
}

const cryptoUnknown = "UNKNOWN"

// CryptoAlgCount is one algorithm of the inventory with the number of endpoints and owners that offer it.
type CryptoAlgCount struct {
	Category, Algorithm, Param string
	Severity                   string // "" = no rule matched
	Rank                       int
	Tags                       []string
	Endpoints, Hosts           int
	FirstSeen, LastSeen        string
}

// CryptoAlgFilter filters the algorithm overview. Algorithm is a substring.
type CryptoAlgFilter struct {
	Category, Algorithm, Severity, Tag string
}

// CryptoAlgPage is one page of algorithm counts plus the total.
type CryptoAlgPage struct {
	Rows  []CryptoAlgCount
	Total int
}

// CryptoAlgorithmCounts answers "which algorithms does the fleet use, and how many endpoints and
// hosts each". An All scope reads the rollup (rebuilt after every run); a tenant scope counts live.
func (s *Store) CryptoAlgorithmCounts(ctx context.Context, sc Scope, f CryptoAlgFilter, so CryptoSort, pg CryptoPage) (CryptoAlgPage, error) {
	src := `crypto_alg_counts c`
	var args []any
	if !sc.All {
		src = `(SELECT o.category, o.algorithm, o.param, '' AS severity, MAX(o.rank) AS rank, MAX(o.tags) AS tags, COUNT(*) AS endpoints,
 COUNT(DISTINCT e.owner_kind || '/' || e.owner) AS hosts, MIN(o.first_seen) AS first_seen, MAX(o.last_seen) AS last_seen
 FROM crypto_obs o JOIN crypto_endpoints e ON e.id=o.endpoint_id
 WHERE o.gone_at='' AND e.status<>'closed' AND ` + cryptoScopeSQL("e.", "?1") + ` GROUP BY o.category, o.algorithm, o.param) c`
		args = append(args, sc.json())
	}
	a := &sqlArgs{args: args}
	if f.Category != "" {
		a.add(`c.category=?`, f.Category)
	}
	if f.Algorithm != "" {
		a.add(`instr(c.algorithm, lower(?))>0`, f.Algorithm)
	}
	if f.Severity != "" {
		a.add(`c.rank=?`, rankOfSeverity(f.Severity))
	}
	if f.Tag != "" {
		a.add(`c.tags LIKE ?`, "%,"+f.Tag+",%")
	}
	var out CryptoAlgPage
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+src+a.where(), a.args...).Scan(&out.Total); err != nil {
		return out, err
	}
	d := orderDir(so.Desc)
	order := `c.rank DESC, c.endpoints DESC, c.category, c.algorithm, c.param`
	switch so.Key {
	case "category":
		order = `c.category` + d + `, c.algorithm, c.param`
	case "algorithm":
		order = `c.algorithm` + d + `, c.category, c.param`
	case "param":
		order = `c.param` + d + `, c.category, c.algorithm`
	case "endpoints":
		order = `c.endpoints` + d + `, c.category, c.algorithm, c.param`
	case "hosts":
		order = `c.hosts` + d + `, c.category, c.algorithm, c.param`
	case "first_seen":
		order = `c.first_seen` + d + `, c.category, c.algorithm, c.param`
	case "last_seen":
		order = `c.last_seen` + d + `, c.category, c.algorithm, c.param`
	default:
		if so.Desc {
			order = `c.rank, c.endpoints DESC, c.category, c.algorithm, c.param`
		}
	}
	l, off := pg.norm()
	type row struct {
		c    CryptoAlgCount
		tags string
	}
	rows, err := queryAll(ctx, s.q(), `SELECT c.category, c.algorithm, c.param, c.rank, c.tags, c.endpoints, c.hosts, c.first_seen, c.last_seen FROM `+src+a.where()+
		` ORDER BY `+order+` LIMIT `+strconv.Itoa(l)+` OFFSET `+strconv.Itoa(off),
		func(r *sql.Rows, v *row) error {
			c := &v.c
			return r.Scan(&c.Category, &c.Algorithm, &c.Param, &c.Rank, &v.tags, &c.Endpoints, &c.Hosts, &c.FirstSeen, &c.LastSeen)
		}, a.args...)
	if err != nil {
		return out, err
	}
	for _, r := range rows {
		c := r.c
		if c.Rank > 0 {
			c.Severity = severityOfRank(c.Rank)
		}
		for _, t := range strings.Split(r.tags, ",") {
			if t != "" {
				c.Tags = append(c.Tags, t)
			}
		}
		out.Rows = append(out.Rows, c)
	}
	return out, nil
}

func rankOfSeverity(s string) int { return cryptopolicy.Rank(strings.ToUpper(s)) }

func severityOfRank(r int) string { return cryptopolicy.SeverityOfRank(r) }
