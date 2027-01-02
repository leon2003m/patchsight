package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/cryptolibs"
)

// TestCryptoPagesEqualTheGoSort compares the SQL pages with the old sort in Go for every sort key,
// both directions, several page sizes, for all hosts, tenants and an empty scope.
func TestCryptoPagesEqualTheGoSort(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cryptoFixture(t) // not parallel: the switch is a package variable
	set := cryptolibs.Default()
	ctx := context.Background()
	scopes := []Scope{AllScope, TenantScope("t2"), TenantScope("t1", "t2"), {}}
	for si, sc := range scopes {
		for _, key := range append([]string{"", "bogus"}, CryptoSortKeys...) {
			for _, desc := range []bool{false, true} {
				for _, lim := range []int{1, 3, 500} {
					for off := 0; off < 14; off += lim {
						f := CryptoLibFilter{Sort: key, Desc: desc, Limit: lim, Offset: off}
						useCryptoLibsSQL = false
						old, err := s.CryptoLibrariesScoped(ctx, sc, set, f)
						useCryptoLibsSQL = true
						if err != nil {
							t.Fatal(err)
						}
						nw, err := s.CryptoLibrariesScoped(ctx, sc, set, f)
						if err != nil {
							t.Fatal(err)
						}
						if fmt.Sprint(old) != fmt.Sprint(nw) {
							t.Fatalf("scope %d %+v:\nold %v\nnew %v", si, f, old, nw)
						}
					}
				}
			}
		}
	}
	libs := []CryptoLibKey{{"os", "libssl3", "3.0.11-1~deb12u2"}, {"os", "libssl3", "3.0.9-r0"}, {"pypi", "cryptography", "41.0.7"}, {"os", "curl", "7.1"}}
	for _, sc := range scopes {
		for _, lib := range libs {
			full, err := s.CryptoLibraryUsersScoped(ctx, sc, set, lib, CryptoUsersFilter{Limit: 500})
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"", "bogus", CryptoUserSortType, CryptoUserSortName, CryptoUserSortHosts} {
				for _, desc := range []bool{false, true} {
					want := append([]CryptoUser(nil), full.Rows...)
					sortCryptoUsers(want, key, desc)
					for _, lim := range []int{1, 2, 500} {
						for off := 0; off < 5; off += lim {
							pg, err := s.CryptoLibraryUsersScoped(ctx, sc, set, lib, CryptoUsersFilter{Sort: key, Desc: desc, Limit: lim, Offset: off})
							if err != nil {
								t.Fatal(err)
							}
							var exp []CryptoUser
							if off < len(want) {
								exp = want[off:min(len(want), off+lim)]
							}
							if pg.Total != full.Total || pg.HostN != full.HostN || pg.ImageN != full.ImageN || fmt.Sprint(pg.Rows) != fmt.Sprint(exp) {
								t.Fatalf("%v %s desc=%v lim=%d off=%d: got %v want %v", lib, key, desc, lim, off, pg.Rows, exp)
							}
						}
					}
				}
			}
		}
	}
}

// sortCryptoUsers is the old sort in Go of the users list: the oracle of the SQL order.
func sortCryptoUsers(rows []CryptoUser, key string, desc bool) {
	if key != CryptoUserSortType && key != CryptoUserSortName && key != CryptoUserSortHosts {
		key, desc = CryptoUserSortType, false
	}
	slices.SortStableFunc(rows, func(a, b CryptoUser) int {
		c := 0
		switch key {
		case CryptoUserSortType:
			c = strings.Compare(a.Type, b.Type)
		case CryptoUserSortName:
			c = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case CryptoUserSortHosts:
			c = a.Hosts - b.Hosts
		}
		if desc {
			c = -c
		}
		if c != 0 {
			return c
		}
		if c = strings.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		if c = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.Digest, b.Digest)
	})
}
