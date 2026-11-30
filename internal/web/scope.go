package web

import (
	"slices"
	"sort"

	"patchsight/internal/store"
)

// TenantAccess is the access part of one [[tenant]] block: which groups see
// the tenant and which administer it. An empty group name never matches.
type TenantAccess struct {
	ID          string
	ViewerGroup string
	AdminGroup  string
}

// Scope is what one user may see: the global role (from the global admin or
// viewer group: all tenants, including hosts that belong to no tenant) and the
// role per tenant from the tenant's own groups. The zero value sees nothing.
type Scope struct {
	Global  Role
	Tenants map[string]Role
}

// scopeOf maps the user's groups to a Scope (docs/TENANTS.md, "Who sees
// what"). Without [[tenant]] blocks only the global groups count, which is the
// behaviour of a single-tenant install.
func (s *Server) scopeOf(id Identity) Scope {
	sc := Scope{Global: s.roleOf(id)}
	for _, t := range s.tenants {
		role := RoleNone
		for _, g := range id.Groups {
			switch {
			case t.AdminGroup != "" && g == t.AdminGroup:
				role = RoleAdmin
			case t.ViewerGroup != "" && g == t.ViewerGroup && role < RoleViewer:
				role = RoleViewer
			}
		}
		if role != RoleNone {
			if sc.Tenants == nil {
				sc.Tenants = map[string]Role{}
			}
			sc.Tenants[t.ID] = role
		}
	}
	return sc
}

// Empty reports that the user may see nothing at all.
func (sc Scope) Empty() bool { return sc.Global == RoleNone && len(sc.Tenants) == 0 }

// All reports a global role: every tenant and the hosts without a tenant.
func (sc Scope) All() bool { return sc.Global != RoleNone }

// Max is the highest role the user has anywhere (RoleNone for an empty scope).
func (sc Scope) Max() Role {
	m := sc.Global
	for _, r := range sc.Tenants {
		m = max(m, r)
	}
	return m
}

// RoleFor is the user's role for a host of the given tenant ("" = a host with
// no tenant, which only a global role reaches).
func (sc Scope) RoleFor(tenant string) Role {
	r := sc.Global
	if tenant != "" {
		r = max(r, sc.Tenants[tenant])
	}
	return r
}

// Store is the scope as the store reads take it.
func (sc Scope) Store() store.Scope {
	if sc.All() {
		return store.AllScope
	}
	ids := make([]string, 0, len(sc.Tenants))
	for id := range sc.Tenants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return store.TenantScope(ids...)
}

// AdminStore is the scope in which the user may act (approve): every host for
// a global admin, otherwise only the tenants the user administers. The approval
// write checks the host against it inside its transaction, so a host that a
// refresh moved to a tenant where the user is only a viewer is refused even
// after the handler's RoleFor check passed.
func (sc Scope) AdminStore() store.Scope {
	if sc.Global == RoleAdmin {
		return store.AllScope
	}
	var ids []string
	for id, r := range sc.Tenants {
		if r == RoleAdmin {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return store.TenantScope(ids...)
}

// viewerGroups lists the groups that would grant access (the global viewer
// group and every tenant's viewer group), for the 403 text.
func (s *Server) viewerGroups() []string {
	gs := []string{s.viewerGroup}
	for _, t := range s.tenants {
		if t.ViewerGroup != "" && !slices.Contains(gs, t.ViewerGroup) {
			gs = append(gs, t.ViewerGroup)
		}
	}
	return gs
}

// noAccessText is the 403 text for a user with an empty scope. It names only
// the global viewer group: listing the tenants' groups would tell a user who
// belongs to no tenant which tenants exist. The full list goes to the log.
func (s *Server) noAccessText() string {
	return "forbidden: your account is in none of the groups that grant access. Ask your administrator for access (for example the group " + s.viewerGroup + ", or your tenant's viewer group)."
}
