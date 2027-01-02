package web

import (
	"context"

	"patchsight/internal/store"
)

// cryptoReads is the part of the store the crypto exposure pages use (all reads).
type cryptoReads interface {
	CryptoFleetCounts(ctx context.Context, sc store.Scope) (store.CryptoFleet, error)
	ListCryptoEndpointsKex(ctx context.Context, sc store.Scope, f store.CryptoFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoEndpointKexPage, error)
	CryptoAlgorithmCounts(ctx context.Context, sc store.Scope, f store.CryptoAlgFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoAlgPage, error)
	ListCryptoHosts(ctx context.Context, sc store.Scope, f store.CryptoHostFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoHostPage, error)
	HostsOffline(ctx context.Context, sc store.Scope, names []string) (map[string]bool, error)
	CryptoHostDetail(ctx context.Context, sc store.Scope, ownerKind, owner string) (store.CryptoHost, []store.CryptoEndpoint, bool, error)
	CryptoEndpointByID(ctx context.Context, sc store.Scope, id int64) (store.CryptoEndpoint, bool, error)
	CryptoEndpointObservations(ctx context.Context, sc store.Scope, endpointID int64, includeGone bool) ([]store.CryptoObservation, error)
	CryptoPlaintextEndpoints(ctx context.Context, sc store.Scope, ownerKind, owner string) (map[int64]bool, error)
}

// The one-line forwarders to the read pool are in splitstore.go (the clone gate skips that file).
