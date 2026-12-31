package web

import (
	"strings"
	"testing"
)

func TestLogoutLinkRendered(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for _, who := range []string{"viewer", "admin"} {
		h := viewer
		if who == "admin" {
			h = admin
		}
		body := do(e, "GET", "/hosts", h, nil).Body.String()
		if !strings.Contains(body, `<a class="logout" href="/oauth2/sign_out">Log out</a>`) {
			t.Errorf("%s: default logout link missing", who)
		}
	}
	e.srv.logoutURL = "https://sso.example/logout?client_id=ps&x=1"
	e.h = e.srv.Handler()
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(body, `href="https://sso.example/logout?client_id=ps&amp;x=1"`) {
		t.Errorf("configured logout link missing")
	}
}
