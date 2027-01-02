package web

import (
	"net/http"

	"patchsight/internal/mcpapi"
)

// MCPIdentify is the identity step of the MCP listener (internal/mcpapi). It is
// the web UI's own mapping, not a second one: the identity comes from the
// X-Forwarded-* headers that the bearer-only oauth2-proxy in front of the MCP
// listener sets (identityFromHeaders), and the scope from the same global and
// [[tenant]] groups (scopeOf). It verifies no token. No identity is a 401, an
// identity in none of the groups a 403, exactly like the UI's guard.
func (s *Server) MCPIdentify(r *http.Request) (mcpapi.Caller, int) {
	id, ok := identityFromHeaders(r)
	if !ok {
		return mcpapi.Caller{}, http.StatusUnauthorized
	}
	sc := s.scopeOf(id)
	if sc.Empty() {
		s.log.Warn("forbidden: no group grants access (mcp)", "user", id.Name, "groups", id.Groups, "needs_one_of", s.viewerGroups())
		return mcpapi.Caller{}, http.StatusForbidden
	}
	return mcpapi.Caller{Name: id.Name, Scope: sc.Store()}, 0
}
