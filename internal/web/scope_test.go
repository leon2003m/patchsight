package web

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// storeMethodsWithoutScope are the store methods the web package may call
// without a store.Scope: they hold no tenant data.
var storeMethodsWithoutScope = map[string]bool{
	"AuditKeyed":          true, // whether the audit chain has a key
	"AuditVerifiedOK":     true, // whether the startup audit check passed
	"StaleContainerHosts": true, // a count of hosts and a time (global users only)
	"CheckProblems":       true, // the failing consistency checks (counts only)
	"CheckOverview":       true, // counts and the time of the consistency checks
	"HistoryRuleDays":     true, // days a counting rule changed (no host or tenant data)
	"ParkDays":            true, // config value (days until a no-fix finding is parked), no data
	"RefreshState":        true, // refresh health; the host-naming counters are masked in refreshBanner
	"Audit":               true, // audit write (the entry gets the tenant tag from the host)
	"FinishApproval":      true, // acts on an approval id the handler just created with the admin scope
	// Ranking maintenance (proprank.Ensure): computes and stores the ranks of the open proposals of
	// every tenant; the ranks carry no host or tenant data and every read of them is scoped.
	"RankState":         true,
	"OpenProposalHosts": true,
	"ProposalsToRank":   true,
	"SaveProposalRanks": true,
	"FinishRanking":     true,
}

func hasScopeParam(m reflect.Method) bool {
	t := m.Type
	for i := 0; i < t.NumIn(); i++ {
		if t.In(i) == reflect.TypeOf(store.Scope{}) {
			return true
		}
	}
	return false
}

// TestWebCallsOnlyScopedStoreReads parses the web package and fails when it
// calls a store method that has no scope parameter (outside the allowlist), or
// reaches for the all-hosts scope, or the unscoped *store.Store, outside the
// two places that may (scope.go builds scopes, server.go receives the Store).
func TestWebCallsOnlyScopedStoreReads(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, e := range ents {
		if n := e.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			f, err := parser.ParseFile(fset, n, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files[n] = f
		}
	}
	storeType := reflect.TypeOf(&store.Store{})
	called := map[string]bool{}
	for file, f := range files {
		base := filepath.Base(file)
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				// s.store.Method(...)
				if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "store" {
					called[sel.Sel.Name] = true
					m, found := storeType.MethodByName(sel.Sel.Name)
					if !found {
						// a method of the webStore interface only: checked below
						return true
					}
					if !hasScopeParam(m) && !storeMethodsWithoutScope[sel.Sel.Name] {
						t.Errorf("%s: store.%s has no store.Scope parameter", fset.Position(x.Pos()), sel.Sel.Name)
					}
				}
			case *ast.CompositeLit:
				if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Scope" && base != "scope.go" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "store" {
						t.Errorf("%s: store.Scope literal outside scope.go: scopes come from scopeOf only", fset.Position(x.Pos()))
					}
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "store" {
					if (x.Sel.Name == "AllScope" || x.Sel.Name == "TenantScope") && base != "scope.go" {
						t.Errorf("%s: store.%s outside scope.go: scopes come from scopeOf only", fset.Position(x.Pos()), x.Sel.Name)
					}
					if x.Sel.Name == "Store" && base != "server.go" {
						t.Errorf("%s: *store.Store outside server.go: use the webStore interface", fset.Position(x.Pos()))
					}
				}
			}
			return true
		})
	}
	if len(called) == 0 {
		t.Fatal("found no store calls: the test is not looking at the right thing")
	}
	// The interface the Server holds has the same property, so a new method
	// cannot be added to it without a scope.
	it := reflect.TypeOf((*webStore)(nil)).Elem()
	var names []string
	for i := 0; i < it.NumMethod(); i++ {
		names = append(names, it.Method(i).Name)
	}
	sort.Strings(names)
	for _, n := range names {
		m, _ := storeType.MethodByName(n)
		if !hasScopeParam(m) && !storeMethodsWithoutScope[n] {
			t.Errorf("webStore.%s has no store.Scope parameter", n)
		}
	}
}

// TestAdminStoreOnlyAdministeredTenants: the approval write scope never
// includes a tenant where the user is only a viewer, and a global viewer with
// one tenant admin group does not get the all-hosts scope for writes.
func TestAdminStoreOnlyAdministeredTenants(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		sc   Scope
		want store.Scope
	}{
		{"global admin", Scope{Global: RoleAdmin}, store.AllScope},
		{"global viewer + a admin", Scope{Global: RoleViewer, Tenants: map[string]Role{"a": RoleAdmin, "b": RoleViewer}}, store.TenantScope("a")},
		{"a admin, b viewer", Scope{Tenants: map[string]Role{"b": RoleViewer, "a": RoleAdmin}}, store.TenantScope("a")},
		{"viewer only", Scope{Tenants: map[string]Role{"a": RoleViewer}}, store.TenantScope()},
		{"empty", Scope{}, store.TenantScope()},
	}
	for _, c := range cases {
		if got := c.sc.AdminStore(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: AdminStore() = %+v, want %+v", c.name, got, c.want)
		}
	}
}
