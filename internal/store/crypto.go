package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/cryptopolicy"
)

// Crypto inventory: write side (docs/CRYPTO-EXPOSURE.md). The scanner (internal/cryptoscan) hands
// one CryptoProbeIn per owner (host, asset or explicit target) to RecordCryptoProbe. The store
// keeps the endpoints and the normalized observations, rates every observation with the crypto
// policy and derives the endpoint and host verdicts. ReevaluateCrypto re-rates everything after a
// policy change without a rescan. The read side is in crypto_read.go.

// Owner kinds of a crypto endpoint.
const (
	CryptoOwnerHost   = "host"
	CryptoOwnerAsset  = "asset"
	CryptoOwnerTarget = "target"
)

// Endpoint and host probe states.
const (
	CryptoStatusOK     = "ok"     // the handshake gave data
	CryptoStatusError  = "error"  // a port answered but nothing could be read: UNKNOWN, never clean
	CryptoStatusClosed = "closed" // the endpoint existed before and does not answer any more (history only)

	CryptoHostNoPort = "no-reachable-port"
	CryptoHostNoAddr = "no-address"
	CryptoHostPublic = "public-not-opted-in"
	// CryptoHostNoAgent: the Zabbix item patchsight.crypto.host of the host is missing, unreadable or too old.
	CryptoHostNoAgent = "no-agent-data"
	// CryptoHostProbeOff: only the network probe ever checked this asset, and the probe is off.
	CryptoHostProbeOff = "network-probe-off"
)

// cryptoExpired is the error text of a network probe endpoint that nothing checks any more.
const cryptoExpired = "the network probe is off: nothing checks this endpoint"

// Sources of crypto data (column source of crypto_endpoints and crypto_hosts).
const (
	CryptoSourceAgent   = "zabbix-agent"
	CryptoSourceNetwork = "network"
)

const cryptoTime = "2006-01-02T15:04:05Z"

// CryptoObsIn is one normalized observation: category (cryptopolicy.Cat*), lower-case algorithm,
// param (bits as text for rsa/dsa/dh, curve for ecdsa, else ""), bits (0 = unknown),
// fingerprint of the key or certificate (SHA-256 hex, "" for none), details (short JSON or text).
type CryptoObsIn struct {
	Category, Algorithm, Param string
	Bits                       int
	Fingerprint, Details       string
}

// CryptoEndpointIn is one probed endpoint. Status is CryptoStatusOK (Obs filled) or
// CryptoStatusError (a port answered, nothing could be read: Error says why). A port that
// refused the connection is simply left out. Notes lists what the probe could not test.
type CryptoEndpointIn struct {
	IP                   string
	Port                 int
	Protocol             string // tls, ssh or starttls-<proto>
	SNI                  string
	Status, Error, Notes string
	Obs                  []CryptoObsIn
}

// CryptoEndpointKey names a connection that timed out (not refused): a known endpoint there is
// kept as "error" (unknown now), not closed.
type CryptoEndpointKey struct {
	IP   string
	Port int
}

// CryptoProbeIn is the result of probing one owner. When no endpoint answered, Status (one of
// CryptoHostNoPort, CryptoHostNoAddr, CryptoHostPublic; default no-reachable-port) and Note say
// why; the host is then UNKNOWN.
type CryptoProbeIn struct {
	// Source is CryptoSourceAgent or CryptoSourceNetwork (default). A result only closes or
	// unknowns the endpoints of its own source.
	Source           string
	OwnerKind, Owner string
	At               time.Time
	Probed           int // connections tried
	Status, Note     string
	Endpoints        []CryptoEndpointIn
	Timeouts         []CryptoEndpointKey
}

// SetCryptoPolicy sets the policy that rates crypto observations (nil = default). Call it at
// startup, then ReevaluateCrypto.
func (s *Store) SetCryptoPolicy(p *cryptopolicy.Policy) {
	s.cryptoPolicy = p
	if s.reader != nil {
		s.reader.cryptoPolicy = p
	}
}

// CryptoPolicy returns the effective policy.
func (s *Store) CryptoPolicy() *cryptopolicy.Policy {
	if s.cryptoPolicy == nil {
		return cryptopolicy.Default()
	}
	return s.cryptoPolicy
}

const (
	sqlCryptoRankToVerdict = `CASE rank WHEN 5 THEN 'HIGH' WHEN 4 THEN 'MEDIUM' WHEN 3 THEN 'LOW' WHEN 2 THEN 'UNKNOWN' WHEN 1 THEN 'INFO' ELSE `
)

// recomputeCryptoEndpoints derives rank, verdict, flags and "since" dates of the endpoints that
// match where (a SQL condition on crypto_endpoints, "" = all).
func recomputeCryptoEndpoints(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	w := ""
	if where != "" {
		w = " WHERE " + where
	}
	if _, err := tx.ExecContext(ctx, `UPDATE crypto_endpoints SET
 rank = CASE WHEN status='closed' THEN 0 ELSE max(CASE status WHEN 'ok' THEN 0 ELSE 2 END,
   COALESCE((SELECT MAX(o.rank) FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.gone_at=''),0)) END,
 qv = EXISTS(SELECT 1 FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.gone_at='' AND o.tags LIKE '%,quantum-vulnerable,%'),
 pq = EXISTS(SELECT 1 FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.gone_at='' AND o.tags LIKE '%,pq-hybrid,%'),
 top_alg = COALESCE((SELECT o.algorithm FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.category='pubkey' AND o.gone_at=''
   ORDER BY o.rank DESC, CASE WHEN o.bits=0 THEN 1073741824 ELSE o.bits END, o.id LIMIT 1),''),
 top_bits = COALESCE((SELECT o.bits FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.category='pubkey' AND o.gone_at=''
   ORDER BY o.rank DESC, CASE WHEN o.bits=0 THEN 1073741824 ELSE o.bits END, o.id LIMIT 1),0),
 rsa_since = COALESCE((SELECT MIN(o.first_seen) FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.category='pubkey' AND o.algorithm='rsa' AND o.gone_at=''),'')`+w, args...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE crypto_endpoints SET
 verdict = `+sqlCryptoRankToVerdict+`CASE status WHEN 'closed' THEN '' ELSE 'NONE' END END,
 flag_since = COALESCE((SELECT MIN(o.first_seen) FROM crypto_obs o WHERE o.endpoint_id=crypto_endpoints.id AND o.gone_at='' AND o.rank=crypto_endpoints.rank AND o.rank>0),'')`+w, args...)
	return err
}

// recomputeCryptoHosts derives the host rows from their endpoints. where is a condition on crypto_hosts.
func recomputeCryptoHosts(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	w := ""
	if where != "" {
		w = " WHERE " + where
	}
	const live = `e.owner_kind=crypto_hosts.owner_kind AND e.owner=crypto_hosts.owner AND e.status<>'closed'`
	if _, err := tx.ExecContext(ctx, `UPDATE crypto_hosts SET
 endpoints = (SELECT COUNT(*) FROM crypto_endpoints e WHERE `+live+`),
 qv  = EXISTS(SELECT 1 FROM crypto_endpoints e WHERE `+live+` AND e.qv=1),
 pq  = EXISTS(SELECT 1 FROM crypto_endpoints e WHERE `+live+` AND e.pq=1),
 rsa = (SELECT COUNT(*) FROM crypto_endpoints e WHERE `+live+` AND e.rsa_since<>'')`+w, args...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE crypto_hosts SET
 rank = CASE WHEN endpoints=0 THEN 2 ELSE COALESCE((SELECT MAX(e.rank) FROM crypto_endpoints e WHERE `+live+`),0) END`+w, args...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE crypto_hosts SET verdict = `+sqlCryptoRankToVerdict+`'NONE' END`+w, args...)
	return err
}

// RecordCryptoProbe stores the result of probing one owner in one transaction.
func (s *Store) RecordCryptoProbe(ctx context.Context, p CryptoProbeIn) error {
	if p.OwnerKind == "" || p.Owner == "" {
		return errors.New("crypto probe: owner is required")
	}
	pol := s.CryptoPolicy()
	at := p.At.UTC().Format(cryptoTime)
	src := p.Source
	switch src {
	case "":
		src = CryptoSourceNetwork
	case CryptoSourceAgent, CryptoSourceNetwork:
	default:
		return errors.New("crypto probe: unknown source")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	seen := map[int64]bool{}
	for _, ep := range p.Endpoints {
		if ep.Status != CryptoStatusOK && ep.Status != CryptoStatusError {
			return errors.New("crypto probe: endpoint status must be ok or error")
		}
		okAt := ""
		if ep.Status == CryptoStatusOK {
			okAt = at
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `
INSERT INTO crypto_endpoints(owner_kind, owner, ip, port, protocol, sni, status, error, notes, first_seen, last_probe, last_ok, source)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10,?11,?12)
ON CONFLICT(owner_kind, owner, ip, port, protocol, sni) DO UPDATE SET status=excluded.status, error=excluded.error,
  notes=excluded.notes, last_probe=excluded.last_probe, source=excluded.source,
  last_ok=CASE WHEN excluded.status='ok' THEN excluded.last_ok ELSE crypto_endpoints.last_ok END
RETURNING id`, p.OwnerKind, p.Owner, ep.IP, ep.Port, ep.Protocol, ep.SNI, ep.Status, ep.Error, ep.Notes, at, okAt, src).Scan(&id); err != nil {
			return err
		}
		seen[id] = true
		if ep.Status != CryptoStatusOK {
			continue
		}
		for _, o := range ep.Obs {
			v := pol.Eval(o.Category, o.Algorithm, o.Param, o.Bits)
			if _, err := tx.ExecContext(ctx, `
INSERT INTO crypto_obs(endpoint_id, category, algorithm, param, bits, fingerprint, details, first_seen, last_seen, severity, rank, rule, reason, tags)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8,?9,?10,?11,?12,?13)
ON CONFLICT(endpoint_id, category, algorithm, param, fingerprint) DO UPDATE SET last_seen=excluded.last_seen,
  details=excluded.details, bits=excluded.bits,
  first_seen=CASE WHEN crypto_obs.gone_at<>'' THEN excluded.first_seen ELSE crypto_obs.first_seen END, gone_at=''`,
				id, o.Category, strings.ToLower(o.Algorithm), o.Param, o.Bits, o.Fingerprint, o.Details, at, v.Severity, v.Rank, v.Rule, v.Reason, v.Tags); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE crypto_obs SET gone_at=?2 WHERE endpoint_id=?1 AND gone_at='' AND last_seen<>?2`, id, at); err != nil {
			return err
		}
	}

	// Known endpoints of this owner that no longer answer: timed out = unknown now, else closed.
	timeouts := map[CryptoEndpointKey]bool{}
	for _, t := range p.Timeouts {
		timeouts[t] = true
	}
	type old struct {
		id   int64
		ip   string
		port int
	}
	olds, err := queryAllTx(ctx, tx, `SELECT id, ip, port FROM crypto_endpoints WHERE owner_kind=?1 AND owner=?2 AND status<>'closed' AND (source=?3 OR (?3=?4 AND error=?5))`,
		func(r *sql.Rows, o *old) error { return r.Scan(&o.id, &o.ip, &o.port) }, p.OwnerKind, p.Owner, src, CryptoSourceAgent, cryptoExpired)
	if err != nil {
		return err
	}
	for _, o := range olds {
		if seen[o.id] {
			continue
		}
		if timeouts[CryptoEndpointKey{IP: o.ip, Port: o.port}] {
			_, err = tx.ExecContext(ctx, `UPDATE crypto_endpoints SET status='error', error='timeout', last_probe=?2 WHERE id=?1`, o.id, at)
		} else {
			if _, err = tx.ExecContext(ctx, `UPDATE crypto_endpoints SET status='closed', error='', last_probe=?2 WHERE id=?1`, o.id, at); err == nil {
				_, err = tx.ExecContext(ctx, `UPDATE crypto_obs SET gone_at=?2 WHERE endpoint_id=?1 AND gone_at=''`, o.id, at)
			}
		}
		if err != nil {
			return err
		}
	}
	if err := recomputeCryptoEndpoints(ctx, tx, `owner_kind=?1 AND owner=?2`, p.OwnerKind, p.Owner); err != nil {
		return err
	}

	st, note := p.Status, p.Note
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM crypto_endpoints WHERE owner_kind=?1 AND owner=?2 AND status<>'closed'`, p.OwnerKind, p.Owner).Scan(&live); err != nil {
		return err
	}
	switch {
	case len(p.Endpoints) > 0:
		st, note = "ok", p.Note
	case live > 0 && src == CryptoSourceNetwork:
		st = "ok" // the other source still has live endpoints of this owner
	case st == "":
		st = CryptoHostNoPort
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO crypto_hosts(owner_kind, owner, last_probe, first_probe, probed, status, note, verdict, rank, source)
VALUES(?1,?2,?3,?3,?4,?5,?6,'UNKNOWN',2,?7)
ON CONFLICT(owner_kind, owner) DO UPDATE SET last_probe=excluded.last_probe, probed=excluded.probed, status=excluded.status, note=excluded.note, source=excluded.source`,
		p.OwnerKind, p.Owner, at, p.Probed, st, note, src); err != nil {
		return err
	}
	if err := recomputeCryptoHosts(ctx, tx, `owner_kind=?1 AND owner=?2`, p.OwnerKind, p.Owner); err != nil {
		return err
	}
	return tx.Commit()
}

const cryptoPolicyKey = "policy_hash"

// ReevaluateCrypto re-rates every stored observation with the current policy when the policy
// changed since the last evaluation (no rescan), then rebuilds endpoint and host verdicts and the
// rollup. It reports whether it changed anything. Call it at start-up and when the policy changes.
func (s *Store) ReevaluateCrypto(ctx context.Context) (bool, error) {
	pol := s.CryptoPolicy()
	var have string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM crypto_meta WHERE key=?`, cryptoPolicyKey).Scan(&have)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if have == pol.Hash() {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	type tuple struct {
		cat, alg, param string
		bits            int
	}
	tuples, err := queryAllTx(ctx, tx, `SELECT DISTINCT category, algorithm, param, bits FROM crypto_obs`,
		func(r *sql.Rows, t *tuple) error { return r.Scan(&t.cat, &t.alg, &t.param, &t.bits) })
	if err != nil {
		return false, err
	}
	for _, t := range tuples {
		v := pol.Eval(t.cat, t.alg, t.param, t.bits)
		if _, err := tx.ExecContext(ctx, `UPDATE crypto_obs SET severity=?5, rank=?6, rule=?7, reason=?8, tags=?9
WHERE category=?1 AND algorithm=?2 AND param=?3 AND bits=?4`, t.cat, t.alg, t.param, t.bits, v.Severity, v.Rank, v.Rule, v.Reason, v.Tags); err != nil {
			return false, err
		}
	}
	if err := recomputeCryptoEndpoints(ctx, tx, ""); err != nil {
		return false, err
	}
	if err := recomputeCryptoHosts(ctx, tx, ""); err != nil {
		return false, err
	}
	if err := refreshCryptoRollupTx(ctx, tx); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO crypto_meta(key, value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, cryptoPolicyKey, pol.Hash()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RefreshCryptoRollup rebuilds the per-algorithm counts (call it after a scan run).
func (s *Store) RefreshCryptoRollup(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := refreshCryptoRollupTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func refreshCryptoRollupTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM crypto_alg_counts`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO crypto_alg_counts(category, algorithm, param, severity, rank, tags, endpoints, hosts, first_seen, last_seen)
SELECT o.category, o.algorithm, o.param,
  CASE MAX(o.rank) WHEN 5 THEN 'HIGH' WHEN 4 THEN 'MEDIUM' WHEN 3 THEN 'LOW' WHEN 1 THEN 'INFO' ELSE '' END,
  MAX(o.rank), MAX(o.tags), COUNT(*), COUNT(DISTINCT e.owner_kind || '/' || e.owner), MIN(o.first_seen), MAX(o.last_seen)
FROM crypto_obs o JOIN crypto_endpoints e ON e.id=o.endpoint_id
WHERE o.gone_at='' AND e.status<>'closed'
GROUP BY o.category, o.algorithm, o.param`)
	return err
}

// PruneCryptoOwners deletes the crypto rows of owners of the given kind that are not in keep
// (a host left the inventory, an asset or target left the config).
func (s *Store) PruneCryptoOwners(ctx context.Context, kind string, keep map[string]bool) error {
	owners, err := queryAll(ctx, s.db, `SELECT owner FROM crypto_hosts WHERE owner_kind=?`,
		func(r *sql.Rows, o *string) error { return r.Scan(o) }, kind)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, o := range owners {
		if keep[o] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM crypto_endpoints WHERE owner_kind=?1 AND owner=?2`, kind, o); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM crypto_hosts WHERE owner_kind=?1 AND owner=?2`, kind, o); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordCryptoRun records the end of a scan run (shown by doctor and the status API).
func (s *Store) RecordCryptoRun(ctx context.Context, start, end time.Time, owners, endpoints int, errText string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for k, v := range map[string]string{
		"run_start":     start.UTC().Format(cryptoTime),
		"run_end":       end.UTC().Format(cryptoTime),
		"run_owners":    strconv.Itoa(owners),
		"run_endpoints": strconv.Itoa(endpoints),
		"run_error":     errText,
	} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO crypto_meta(key, value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CryptoRunInfo describes the last finished scan run. End "" = no run has finished yet.
type CryptoRunInfo struct {
	Start, End string
	Owners     int
	Endpoints  int
	Error      string
}

// CryptoLastRun returns the last finished run.
func (s *Store) CryptoLastRun(ctx context.Context) (CryptoRunInfo, error) {
	kv, err := queryAll(ctx, s.q(), `SELECT key, value FROM crypto_meta WHERE key LIKE 'run\_%' ESCAPE '\'`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	var info CryptoRunInfo
	if err != nil {
		return info, err
	}
	for _, e := range kv {
		switch e[0] {
		case "run_start":
			info.Start = e[1]
		case "run_end":
			info.End = e[1]
		case "run_owners":
			info.Owners, _ = strconv.Atoi(e[1])
		case "run_endpoints":
			info.Endpoints, _ = strconv.Atoi(e[1])
		case "run_error":
			info.Error = e[1]
		}
	}
	return info, nil
}

// PruneCryptoClosed deletes closed endpoints (and their observations) not probed since before.
func (s *Store) PruneCryptoClosed(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM crypto_endpoints WHERE status='closed' AND last_probe<?`, before.UTC().Format(cryptoTime))
	return err
}

// CryptoAgentGap says why a host has no usable agent data now. Create makes a host row (UNKNOWN,
// "no-agent-data") when the host has none yet; without Create only a host that has agent data
// from before is changed.
type CryptoAgentGap struct {
	Reason string
	Create bool
}

// RecordCryptoAgentGaps marks hosts whose Zabbix item patchsight.crypto.host is missing, unreadable or
// too old. Their agent endpoints are kept but become "error" (unknown now, never clean) and the host
// is UNKNOWN. A host that has data from the network probe is left alone. It returns how many hosts
// changed. A host whose row already says the same is not written again.
func (s *Store) RecordCryptoAgentGaps(ctx context.Context, gaps map[string]CryptoAgentGap, at time.Time) (int, error) {
	if len(gaps) == 0 {
		return 0, nil
	}
	ts := at.UTC().Format(cryptoTime)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	changed := 0
	for host, g := range gaps {
		var src, st, note string
		err := tx.QueryRowContext(ctx, `SELECT source, status, note FROM crypto_hosts WHERE owner_kind=?1 AND owner=?2`, CryptoOwnerHost, host).Scan(&src, &st, &note)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		switch {
		case exists && src != CryptoSourceAgent:
			continue
		case !exists && !g.Create:
			continue
		case exists && st == CryptoHostNoAgent && note == g.Reason:
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE crypto_endpoints SET status='error', error=?3, last_probe=?4
WHERE owner_kind=?1 AND owner=?2 AND source=?5 AND status<>'closed'`, CryptoOwnerHost, host, "no current agent data: "+g.Reason, ts, CryptoSourceAgent); err != nil {
			return 0, err
		}
		if err := recomputeCryptoEndpoints(ctx, tx, `owner_kind=?1 AND owner=?2`, CryptoOwnerHost, host); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO crypto_hosts(owner_kind, owner, last_probe, first_probe, probed, status, note, verdict, rank, source)
VALUES(?1,?2,?3,?3,0,?4,?5,'UNKNOWN',2,?6)
ON CONFLICT(owner_kind, owner) DO UPDATE SET last_probe=excluded.last_probe, status=excluded.status, note=excluded.note`,
			CryptoOwnerHost, host, ts, CryptoHostNoAgent, g.Reason, CryptoSourceAgent); err != nil {
			return 0, err
		}
		if err := recomputeCryptoHosts(ctx, tx, `owner_kind=?1 AND owner=?2`, CryptoOwnerHost, host); err != nil {
			return 0, err
		}
		changed++
	}
	return changed, tx.Commit()
}

// ExpireCryptoNetworkData runs at start when the network probe is off, so that its old results do not
// stay current. Where a host has a current report of its own, that report replaces the probe: the probe
// endpoints are closed. All other probe endpoints become "error" (unknown now, never clean; old flags
// stay), a host waits for agent data and an asset says that the probe is off. Rows of targets and of
// assets that left the config (keepAssets) are deleted, as a probe run would do. It is idempotent.
func (s *Store) ExpireCryptoNetworkData(ctx context.Context, keepAssets map[string]bool, at time.Time) error {
	if err := s.PruneCryptoOwners(ctx, CryptoOwnerTarget, nil); err != nil {
		return err
	}
	if err := s.PruneCryptoOwners(ctx, CryptoOwnerAsset, keepAssets); err != nil {
		return err
	}
	ts := at.UTC().Format(cryptoTime)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var changed int64
	exec := func(q string, args ...any) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		changed += n
		return err
	}
	const covered = `source=?1 AND status<>'closed' AND EXISTS(SELECT 1 FROM crypto_hosts h WHERE h.owner_kind=crypto_endpoints.owner_kind
 AND h.owner=crypto_endpoints.owner AND h.source=?2 AND h.status=?3)`
	if err := exec(`UPDATE crypto_obs SET gone_at=?4 WHERE gone_at='' AND endpoint_id IN (SELECT id FROM crypto_endpoints WHERE `+covered+`)`,
		CryptoSourceNetwork, CryptoSourceAgent, CryptoStatusOK, ts); err != nil {
		return err
	}
	if err := exec(`UPDATE crypto_endpoints SET status='closed', error='' WHERE `+covered,
		CryptoSourceNetwork, CryptoSourceAgent, CryptoStatusOK); err != nil {
		return err
	}
	if err := exec(`UPDATE crypto_endpoints SET status='error', error=?2 WHERE source=?1 AND status<>'closed' AND error<>?2`,
		CryptoSourceNetwork, cryptoExpired); err != nil {
		return err
	}
	if err := exec(`UPDATE crypto_hosts SET source=?3, status=?4, note=?5 WHERE source=?1 AND owner_kind=?2`,
		CryptoSourceNetwork, CryptoOwnerHost, CryptoSourceAgent, CryptoHostNoAgent, "the network probe is off and the host sent no scan of its own yet"); err != nil {
		return err
	}
	if err := exec(`UPDATE crypto_hosts SET status=?2, note='' WHERE source=?1 AND status<>?2`,
		CryptoSourceNetwork, CryptoHostProbeOff); err != nil {
		return err
	}
	if changed == 0 {
		return nil
	}
	if err := recomputeCryptoEndpoints(ctx, tx, `source=?1`, CryptoSourceNetwork); err != nil {
		return err
	}
	if err := recomputeCryptoHosts(ctx, tx, ""); err != nil {
		return err
	}
	if err := refreshCryptoRollupTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// CryptoAgentProbeTimes returns, per host with usable agent data, the time of the scan that is
// stored (the "generated" time of the item). The collector skips a scan that is already stored.
func (s *Store) CryptoAgentProbeTimes(ctx context.Context) (map[string]string, error) {
	rows, err := queryAll(ctx, s.q(), `SELECT owner, last_probe FROM crypto_hosts WHERE owner_kind=?1 AND source=?2 AND status<>?3`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) }, CryptoOwnerHost, CryptoSourceAgent, CryptoHostNoAgent)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(rows))
	for _, r := range rows {
		m[r[0]] = r[1]
	}
	return m, nil
}

// CryptoTimeString formats a time the way the crypto tables store it.
func CryptoTimeString(t time.Time) string { return t.UTC().Format(cryptoTime) }
