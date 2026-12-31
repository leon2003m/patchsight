package config

import (
	"strconv"
	"testing"
)

func TestLoadLogoutURL(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	c, err := Load(write(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogoutURL != "/oauth2/sign_out" {
		t.Errorf("default %q", c.LogoutURL)
	}
	for _, ok := range []string{
		"/oauth2/sign_out",
		"/oauth2/sign_out?rd=https%3A%2F%2Fsso.example%2Frealms%2Fr%2Fprotocol%2Fopenid-connect%2Flogout",
		"https://sso.example/realms/r/protocol/openid-connect/logout?client_id=patchsight",
	} {
		c, err := Load(write(t, base+"logout_url = "+strconv.Quote(ok)+"\n"))
		if err != nil || c.LogoutURL != ok {
			t.Errorf("%q: got %q, %v", ok, c.LogoutURL, err)
		}
	}
	for _, bad := range []string{
		"//evil.example/x", "http://sso.example/logout", "javascript:alert(1)", "https:///nohost",
		"/a\\b", "/a b", "/a\nb", "oauth2/sign_out", "https://u:p@sso.example/",
	} {
		if _, err := Load(write(t, base+"logout_url = "+strconv.Quote(bad)+"\n")); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
