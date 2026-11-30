package web

import (
	"net/http"
	"strings"
)

// Role is an authorization level. The zero value is deliberately invalid so a
// route that forgets to declare a role is caught by the routes test.
type Role int

const (
	RoleNone Role = iota
	RoleViewer
	RoleAdmin
)

func (r Role) String() string {
	switch r {
	case RoleViewer:
		return "viewer"
	case RoleAdmin:
		return "admin"
	}
	return "none"
}

// Identity is what oauth2-proxy tells us. The app does no authentication of
// its own: it must only be reachable through the proxy (loopback / unix
// socket), which strips and sets these headers.
type Identity struct {
	Name   string // email, or user if no email
	Groups []string
}

const maxHeaderValue = 4096

// identityFromHeaders reads X-Forwarded-Email, X-Forwarded-User and
// X-Forwarded-Groups. It returns ok=false if there is no usable identity.
func identityFromHeaders(r *http.Request) (Identity, bool) {
	email := r.Header.Get("X-Forwarded-Email")
	user := r.Header.Get("X-Forwarded-User")
	groups := r.Header.Get("X-Forwarded-Groups")
	for _, v := range []string{email, user, groups} {
		if len(v) > maxHeaderValue || hasControl(v) {
			return Identity{}, false
		}
	}
	name := strings.TrimSpace(email)
	if name == "" {
		name = strings.TrimSpace(user)
	}
	if name == "" {
		return Identity{}, false
	}
	var gs []string
	for _, g := range strings.Split(groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			gs = append(gs, g)
		}
	}
	return Identity{Name: name, Groups: gs}, true
}

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// roleOf maps groups to the highest matching role.
func (s *Server) roleOf(id Identity) Role {
	role := RoleNone
	for _, g := range id.Groups {
		switch g {
		case s.adminGroup:
			return RoleAdmin
		case s.viewerGroup:
			role = RoleViewer
		}
	}
	return role
}
