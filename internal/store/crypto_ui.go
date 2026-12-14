package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
)

// Crypto inventory: extra reads for the web UI that crypto_read.go does not have: the key
// exchange algorithms next to each listed endpoint (sortable), and one endpoint by id.

// CryptoEndpointKex is an endpoint of the list with the key exchange algorithms it still offers
// (worst first).
type CryptoEndpointKex struct {
	CryptoEndpoint
	Kex []string
	// Plaintext: the endpoint still offers the protocol observation "plaintext" (no TLS at all).
	Plaintext bool
}

// CryptoEndpointKexPage is one page of CryptoEndpointKex plus the total number of matches.
type CryptoEndpointKexPage struct {
	Rows  []CryptoEndpointKex
	Total int
}

const cryptoPlainCond = `EXISTS(SELECT 1 FROM crypto_obs o WHERE o.endpoint_id=e.id AND o.category='protocol' AND o.algorithm='plaintext' AND o.gone_at='')`

const cryptoKexCol = `COALESCE((SELECT json_group_array(algorithm) FROM (SELECT o.algorithm FROM crypto_obs o
 WHERE o.endpoint_id=e.id AND o.category='kex' AND o.gone_at='' ORDER BY o.rank DESC, o.algorithm)), '') AS kex, ` + cryptoPlainCond + ` AS plain`

// ListCryptoEndpointsKex is ListCryptoEndpoints plus the key exchange algorithms of each row. It
// also sorts by "kex" (the key exchange list as text).
func (s *Store) ListCryptoEndpointsKex(ctx context.Context, sc Scope, f CryptoFilter, so CryptoSort, pg CryptoPage) (CryptoEndpointKexPage, error) {
	a := f.build(sc)
	var out CryptoEndpointKexPage
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM crypto_endpoints e`+a.where(), a.args...).Scan(&out.Total); err != nil {
		return out, err
	}
	order := so.endpointOrder()
	if so.Key == "kex" {
		order = `kex` + orderDir(so.Desc) + `, e.owner, e.port, e.id`
	}
	l, off := pg.norm()
	type row struct {
		e   CryptoEndpoint
		kex string
		pl  int
	}
	rows, err := queryAll(ctx, s.q(), `SELECT `+cryptoEndpointCols+`, `+cryptoKexCol+` FROM crypto_endpoints e`+a.where()+` ORDER BY `+order+` LIMIT `+strconv.Itoa(l)+` OFFSET `+strconv.Itoa(off),
		func(r *sql.Rows, v *row) error {
			e := &v.e
			var qv, pq int
			if err := r.Scan(&e.ID, &e.OwnerKind, &e.Owner, &e.IP, &e.Port, &e.Protocol, &e.SNI, &e.Status, &e.Error, &e.Notes, &e.FirstSeen, &e.LastProbe, &e.LastOK,
				&e.Verdict, &e.Rank, &qv, &pq, &e.TopAlg, &e.TopBits, &e.RSASince, &e.FlagSince, &e.Source, &v.kex, &v.pl); err != nil {
				return err
			}
			e.QuantumVulnerable, e.PQHybrid = qv == 1, pq == 1
			return nil
		}, a.args...)
	if err != nil {
		return out, err
	}
	for _, r := range rows {
		k := CryptoEndpointKex{CryptoEndpoint: r.e, Plaintext: r.pl == 1}
		// a JSON array, so an algorithm name that holds any separator character stays one item
		if r.kex != "" && r.kex != "[]" {
			if err := json.Unmarshal([]byte(r.kex), &k.Kex); err != nil {
				return out, err
			}
		}
		out.Rows = append(out.Rows, k)
	}
	return out, nil
}

// CryptoEndpointByID returns one endpoint. ok=false: no such endpoint or not visible in the scope.
func (s *Store) CryptoEndpointByID(ctx context.Context, sc Scope, id int64) (CryptoEndpoint, bool, error) {
	rows, err := queryAll(ctx, s.q(), `SELECT `+cryptoEndpointCols+` FROM crypto_endpoints e WHERE e.id=?1 AND `+cryptoScopeSQL("e.", "?2"),
		scanCryptoEndpoint, id, sc.json())
	if err != nil || len(rows) == 0 {
		return CryptoEndpoint{}, false, err
	}
	return rows[0], true, nil
}

// CryptoPlaintextEndpoints returns the ids of the endpoints of one owner that offer no TLS at all
// (the observation "plaintext"). A tenant scope gets nothing for an owner outside it.
func (s *Store) CryptoPlaintextEndpoints(ctx context.Context, sc Scope, ownerKind, owner string) (map[int64]bool, error) {
	type id struct{ v int64 }
	rows, err := queryAll(ctx, s.q(), `SELECT e.id FROM crypto_endpoints e WHERE e.owner_kind=?1 AND e.owner=?2 AND `+cryptoScopeSQL("e.", "?3")+` AND `+cryptoPlainCond,
		func(r *sql.Rows, v *id) error { return r.Scan(&v.v) }, ownerKind, owner, sc.json())
	out := map[int64]bool{}
	for _, r := range rows {
		out[r.v] = true
	}
	return out, err
}
