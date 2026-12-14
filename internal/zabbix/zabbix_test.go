package zabbix

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"patchsight/internal/secret"
)

const tok = "zbx-canary-token"

// fake serves canned results per method and records the requests.
func fake(t *testing.T, results map[string]string) (*httptest.Server, *[]string) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(b, &req)
		methods = append(methods, req.Method)
		res, ok := results[req.Method]
		if !ok {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32601,"message":"no method"},"id":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":` + res + `,"id":1}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &methods
}

func TestHostsItemsHistory(t *testing.T) {
	srv, methods := fake(t, map[string]string{
		"host.get":    `[{"hostid":"1","host":"web1","hostgroups":[{"name":"Linux"}]}]`,
		"item.get":    `[{"itemid":"10","hostid":"1","key_":"patchsight.dpkg","value_type":"4"}]`,
		"history.get": `[{"value":"#pw-v1 dpkg\n","clock":"1700000000"}]`,
	})
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	ctx := context.Background()
	hosts, err := c.Hosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Name != "web1" || hosts[0].Groups[0] != "Linux" {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	items, err := c.Items(ctx, []string{"1"}, []string{"patchsight.dpkg"})
	if err != nil || len(items) != 1 {
		t.Fatalf("items: %+v %v", items, err)
	}
	v, clock, ok, err := c.LatestValue(ctx, items[0])
	if err != nil || !ok || v != "#pw-v1 dpkg\n" || clock.Unix() != 1700000000 {
		t.Fatalf("value: %q %v %v", v, ok, err)
	}
	if strings.Join(*methods, ",") != "host.get,item.get,history.get" {
		t.Errorf("methods: %v", *methods)
	}
}

func TestEmptyHistory(t *testing.T) {
	srv, _ := fake(t, map[string]string{"history.get": `[]`})
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	_, _, ok, err := c.LatestValue(context.Background(), Item{ID: "1", ValueType: "4"})
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestWriteMethodsRefused(t *testing.T) {
	srv, methods := fake(t, nil)
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	for _, m := range []string{"host.update", "host.delete", "item.create", "script.execute", "user.login", "configuration.import", ""} {
		if err := c.call(context.Background(), m, map[string]any{}, new(any)); err == nil {
			t.Errorf("%q must be refused", m)
		}
	}
	if len(*methods) != 0 {
		t.Errorf("no request may be sent, got %v", *methods)
	}
}

func TestErrors(t *testing.T) {
	srv, _ := fake(t, nil) // every method -> API error
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	if _, err := c.Hosts(context.Background()); err == nil || strings.Contains(err.Error(), tok) {
		t.Errorf("API error expected without token: %v", err)
	}
	bad := New(srv.URL, secret.New("wrong"), time.Second, nil)
	if _, err := bad.Hosts(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("want 401, got %v", err)
	}
}

func TestNoRedirects(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer target.Close()
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.RedirectHandler(target.URL, code))
		c := New(srv.URL, secret.New(tok), time.Second, nil)
		if _, err := c.Hosts(context.Background()); err == nil {
			t.Errorf("%d: want an error", code)
		}
		srv.Close()
	}
	if hits != 0 {
		t.Errorf("redirect followed: target got %d requests", hits)
	}
}

func TestResponseSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":[{"hostid":"1","host":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", MaxResponseBytes)))
		_, _ = w.Write([]byte(`"}]}`))
	}))
	defer srv.Close()
	c := New(srv.URL, secret.New(tok), 5*time.Second, nil)
	if _, err := c.Hosts(context.Background()); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("want size error, got %v", err)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	c := New(srv.URL, secret.New(tok), 50*time.Millisecond, nil)
	start := time.Now()
	if _, err := c.Hosts(context.Background()); err == nil {
		t.Fatal("want timeout")
	}
	if time.Since(start) > time.Second {
		t.Error("timeout not enforced")
	}
}

func TestTLSVerificationOn(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":[]}`))
	}))
	defer srv.Close()
	// Default client does not trust the httptest certificate.
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	if _, err := c.Hosts(context.Background()); err == nil {
		t.Fatal("self-signed certificate must be rejected")
	}
	// With the server's own client it works (proves the failure was TLS).
	c = New(srv.URL, secret.New(tok), time.Second, srv.Client())
	if _, err := c.Hosts(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHostsInterfaceIPs(t *testing.T) {
	srv, _ := fake(t, map[string]string{
		"host.get": `[{"hostid":"1","host":"web1","hostgroups":[],"interfaces":[
		  {"ip":"10.1.2.3","useip":"1","main":"0"},
		  {"ip":"10.9.9.9","useip":"1","main":"1"},
		  {"ip":"","useip":"0","main":"0"},
		  {"ip":"0.0.0.0","useip":"1","main":"0"},
		  {"ip":"127.0.0.1","useip":"1","main":"0"},
		  {"ip":"10.7.7.7","useip":"0","main":"0"},
		  {"ip":"{$MACRO}","useip":"1","main":"0"},
		  {"ip":"fe80::1%eth0","useip":"1","main":"0"},
		  {"ip":"::ffff:10.1.2.3","useip":"1","main":"0"},
		  {"ip":"2001:db8::5","useip":"1","main":"0"}]},
		 {"hostid":"2","host":"web2","hostgroups":[],"interfaces":[]}]`,
	})
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	hosts, err := c.Hosts(context.Background())
	if err != nil || len(hosts) != 2 {
		t.Fatalf("%+v %v", hosts, err)
	}
	var got []string
	for _, a := range hosts[0].IPs {
		got = append(got, a.String())
	}
	if want := "10.9.9.9 10.1.2.3 2001:db8::5"; strings.Join(got, " ") != want {
		t.Errorf("ips = %v, want %s", got, want)
	}
	if len(hosts[1].IPs) != 0 {
		t.Errorf("web2: %v", hosts[1].IPs)
	}
}

// TestHostsOnlyMonitored: host.get asks Zabbix for monitored hosts only. A
// disabled host (status 1) counts as retired, like a deleted host.
func TestHostsOnlyMonitored(t *testing.T) {
	var params map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params map[string]any `json:"params"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		params = req.Params
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":[{"hostid":"1","host":"web1"}],"id":1}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, secret.New(tok), time.Second, nil)
	if _, err := c.Hosts(context.Background()); err != nil {
		t.Fatal(err)
	}
	f, ok := params["filter"].(map[string]any)
	if !ok || f["status"] != "0" {
		t.Fatalf("host.get params = %v, want filter status 0 (monitored only)", params)
	}
}
