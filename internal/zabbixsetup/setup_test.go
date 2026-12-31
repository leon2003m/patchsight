package zabbixsetup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"patchsight/internal/secret"
)

const (
	adminTok = "admin-token-value"
	statusPW = "status-password-value"
)

// fakeZabbix is a small in-memory Zabbix JSON-RPC server.
type fakeZabbix struct {
	mu      sync.Mutex
	version string
	tables  map[string][]obj
	next    int
	calls   []string
	writes  []string
	lastSrc string
}

var idKeys = map[string]string{
	"role": "roleid", "hostgroup": "groupid", "usergroup": "usrgrpid", "user": "userid",
	"token": "tokenid", "template": "templateid", "host": "hostid", "usermacro": "hostmacroid",
}

func newFake() *fakeZabbix {
	f := &fakeZabbix{version: "8.0.1", tables: map[string][]obj{}}
	f.add("hostgroup", obj{"name": "Servers"})
	for _, h := range []string{"web1", "web2"} {
		f.add("host", obj{"host": h, "groups": []any{obj{"groupid": "1"}}, "templates": []any{}})
	}
	return f
}

func (f *fakeZabbix) add(table string, o obj) string {
	f.next++
	id := fmt.Sprint(f.next)
	o[idKeys[table]] = id
	f.tables[table] = append(f.tables[table], o)
	return id
}

func (f *fakeZabbix) find(table, id string) obj {
	for _, r := range f.tables[table] {
		if str(r, idKeys[table]) == id {
			return r
		}
	}
	return nil
}

func match(r obj, params obj) bool {
	flt, _ := params["filter"].(map[string]any)
	for k, v := range flt {
		ok := false
		vs, isList := v.([]any)
		if !isList {
			vs = []any{v}
		}
		for _, x := range vs {
			ok = ok || fmt.Sprint(x) == str(r, k)
		}
		if !ok {
			return false
		}
	}
	inList := func(key string, have []string) bool {
		want, ok := params[key].([]any)
		if !ok {
			return true
		}
		for _, w := range want {
			for _, h := range have {
				if fmt.Sprint(w) == h {
					return true
				}
			}
		}
		return false
	}
	var gids []string
	gs, _ := r["groups"].([]any)
	for _, g := range gs {
		gids = append(gids, str(g.(map[string]any), "groupid"))
	}
	return inList("groupids", gids) && inList("hostids", []string{str(r, "hostid")})
}

func (f *fakeZabbix) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var req struct {
		Method string `json:"method"`
		Params any    `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.calls = append(f.calls, req.Method)
	if isWrite(req.Method) {
		f.writes = append(f.writes, req.Method)
	}
	reply := func(res any, errMsg, data string) {
		out := obj{"jsonrpc": "2.0", "id": 1}
		if errMsg != "" {
			out["error"] = obj{"code": -32500, "message": errMsg, "data": data}
		} else {
			out["result"] = res
		}
		_ = json.NewEncoder(w).Encode(out)
	}
	if req.Method == "apiinfo.version" {
		reply(f.version, "", "")
		return
	}
	switch r.Header.Get("Authorization") {
	case "Bearer " + adminTok:
	case "Bearer norights":
		reply(nil, "Application error.", fmt.Sprintf("No permissions to call \"%s\".", req.Method))
		return
	default:
		reply(nil, "Not authorized.", "")
		return
	}
	table, op, _ := strings.Cut(req.Method, ".")
	params, _ := req.Params.(map[string]any)
	switch {
	case req.Method == "configuration.import":
		f.lastSrc, _ = params["source"].(string)
		for _, m := range regexp.MustCompile(`(?m)^\s+template: (.+)$`).FindAllStringSubmatch(f.lastSrc, -1) {
			if len(f.tables["template"]) == 0 || f.byHost("template", m[1]) == nil {
				f.add("template", obj{"host": strings.Trim(m[1], "'")})
			}
		}
		reply(true, "", "")
	case op == "get":
		var rows []obj
		for _, r := range f.tables[table] {
			if match(r, params) {
				c := obj{}
				for k, v := range r {
					c[k] = v
				}
				if table == "host" {
					c["parentTemplates"] = c["templates"]
				}
				if table == "usermacro" && str(c, "type") == "1" {
					delete(c, "value")
				}
				rows = append(rows, c)
			}
		}
		reply(rows, "", "")
	case op == "create":
		o := obj{}
		for k, v := range params {
			o[k] = v
		}
		if table == "host" && f.byHost("template", str(o, "host")) != nil {
			reply(nil, "Invalid params.", fmt.Sprintf("Template with the same name %q already exists.", str(o, "host")))
			return
		}
		if table == "role" {
			// Real Zabbix allows every UI element, action and module of a new role,
			// whatever the default_access keys say.
			rules := obj{}
			for k, v := range params["rules"].(map[string]any) {
				rules[k] = v
			}
			rules["ui"] = []any{obj{"name": "monitoring.dashboard", "status": "1"}, obj{"name": "inventory.hosts", "status": "1"}}
			rules["actions"] = []any{obj{"name": "edit_dashboards", "status": "1"}}
			rules["modules"] = []any{obj{"moduleid": 1, "status": "1"}}
			o["rules"] = rules
		}
		id := f.add(table, o)
		if table == "host" {
			ms, _ := params["macros"].([]any)
			for _, m := range ms {
				mm := obj{"hostid": id}
				for k, v := range m.(map[string]any) {
					mm[k] = v
				}
				f.add("usermacro", mm)
			}
		}
		reply(obj{idKeys[table] + "s": []string{id}}, "", "")
	case req.Method == "token.generate":
		ids := req.Params.([]any)
		reply([]obj{{"tokenid": ids[0], "token": fmt.Sprintf("SECRET-TOKEN-%d", f.next)}}, "", "")
		f.next++
	case req.Method == "token.delete":
		id := req.Params.([]any)[0].(string)
		var keep []obj
		for _, t := range f.tables["token"] {
			if str(t, "tokenid") != id {
				keep = append(keep, t)
			}
		}
		f.tables["token"] = keep
		reply(true, "", "")
	case req.Method == "host.massadd":
		tpls, _ := params["templates"].([]any)
		for _, h := range params["hosts"].([]any) {
			row := f.find("host", str(h.(map[string]any), "hostid"))
			row["templates"] = append(row["templates"].([]any), tpls...)
		}
		reply(true, "", "")
	case req.Method == "role.update" && !uiAllowed(params):
		reply(nil, "Invalid params.", "At least one UI element must be enabled for user role.")
	case op == "update":
		row := f.find(table, str(params, idKeys[table]))
		for k, v := range params {
			row[k] = v
		}
		reply(true, "", "")
	default:
		reply(nil, "Method not found", req.Method)
	}
}

// uiAllowed mirrors the Zabbix check that a role keeps at least one UI element.
func uiAllowed(params obj) bool {
	rules, _ := params["rules"].(map[string]any)
	l, ok := rules["ui"].([]any)
	if !ok {
		return true
	}
	for _, x := range l {
		if str(x.(map[string]any), "status") == "1" {
			return true
		}
	}
	return false
}

func (f *fakeZabbix) byHost(table, name string) obj {
	for _, r := range f.tables[table] {
		if str(r, "host") == name {
			return r
		}
	}
	return nil
}

func (f *fakeZabbix) reset() { f.calls, f.writes = nil, nil }

type env struct {
	f   *fakeZabbix
	srv *httptest.Server
	o   Options
	dir string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f := newFake()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	inv := filepath.Join(dir, "inv.yaml")
	st := filepath.Join(dir, "st.yaml")
	must(t, os.WriteFile(inv, []byte("zabbix_export:\n  version: '8.0'\n  templates:\n    - uuid: x\n      template: PatchSight\n"), 0o600))
	must(t, os.WriteFile(st, []byte("zabbix_export:\n  version: '8.0'\n  templates:\n    - uuid: y\n      template: 'PatchSight status'\n"), 0o600))
	return &env{f: f, srv: srv, dir: dir, o: Options{
		URL: srv.URL, AllowHTTP: true, AdminToken: secret.New(adminTok), HostGroups: []string{"Servers"},
		PatchSightURL: "https://patchsight.example.com/", StatusPassword: secret.New(statusPW),
		TokenOut: filepath.Join(dir, "zabbix_token"), InventoryTemplate: inv, StatusTemplate: st,
		StatusHost: "patchsight-app", StatusUser: "pw-status",
	}}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (e *env) run(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	must(t, Run(context.Background(), e.o, &sb))
	return sb.String()
}

func TestFirstRunCreatesEverything(t *testing.T) {
	e := newEnv(t)
	out := e.run(t)
	f := e.f
	for _, tb := range []string{"role", "usergroup", "user", "token"} {
		if n := len(f.tables[tb]); n != 1 {
			t.Errorf("%s rows = %d, want 1", tb, n)
		}
	}
	if len(f.tables["template"]) != 2 {
		t.Errorf("templates = %d, want 2", len(f.tables["template"]))
	}
	role := f.tables["role"][0]
	rules := role["rules"].(map[string]any)
	if !sameSet(rules["api"], ReadOnlyMethods) || str(rules, "ui.default_access") != "0" || str(rules, "api.mode") != "1" {
		t.Errorf("role rules = %v", rules)
	}
	if !denied(rules) {
		t.Errorf("role still allows UI elements, actions or modules: %v", rules)
	}
	if n := allowedUI(rules); n != 1 {
		t.Errorf("role allows %d UI elements, want exactly 1 (%s)", n, keepUI)
	}
	rights := f.tables["usergroup"][0]["hostgroup_rights"].([]any)[0].(map[string]any)
	if str(rights, "id") != "1" || str(rights, "permission") != "2" {
		t.Errorf("rights = %v", rights)
	}
	for _, h := range []string{"web1", "web2"} {
		if n := len(f.byHost("host", h)["templates"].([]any)); n != 1 {
			t.Errorf("%s has %d templates, want 1", h, n)
		}
	}
	macros := map[string]obj{}
	for _, m := range f.tables["usermacro"] {
		macros[str(m, "macro")] = m
	}
	if len(macros) != 4 || str(macros["{$PW.STATUS.URL}"], "value") != "https://patchsight.example.com/api/v1/status" ||
		str(macros["{$PW.STATUS.PASSWORD}"], "type") != "1" || str(macros["{$PW.URL}"], "value") != "https://patchsight.example.com" {
		t.Errorf("macros = %v", macros)
	}
	st, err := os.Stat(e.o.TokenOut)
	must(t, err)
	if st.Mode().Perm() != 0o640 {
		t.Errorf("token file mode = %v", st.Mode().Perm())
	}
	b, _ := os.ReadFile(e.o.TokenOut)
	if !strings.HasPrefix(string(b), "SECRET-TOKEN-") {
		t.Errorf("token file = %q", b)
	}
	for _, secretText := range []string{strings.TrimSpace(string(b)), statusPW, adminTok} {
		if strings.Contains(out, secretText) {
			t.Errorf("summary leaks a secret: %q", out)
		}
	}
}

func TestSecondRunIsNoop(t *testing.T) {
	e := newEnv(t)
	e.run(t)
	before, _ := os.ReadFile(e.o.TokenOut)
	e.f.reset()
	out := e.run(t)
	if len(e.f.writes) != 0 {
		t.Errorf("second run wrote: %v", e.f.writes)
	}
	after, _ := os.ReadFile(e.o.TokenOut)
	if string(before) != string(after) {
		t.Error("token file changed")
	}
	if !strings.Contains(out, "exists") {
		t.Errorf("summary = %q", out)
	}
}

func TestRepairsDriftAndRotatesOnRequest(t *testing.T) {
	e := newEnv(t)
	e.run(t)
	e.f.tables["role"][0]["rules"] = obj{"api": []any{"host.get", "host.delete"}, "api.mode": "1", "api.access": "1", "ui.default_access": "1"}
	e.f.tables["usergroup"][0]["hostgroup_rights"] = []any{}
	first, _ := os.ReadFile(e.o.TokenOut)
	e.o.RotateToken = true
	e.run(t)
	rules := e.f.tables["role"][0]["rules"].(map[string]any)
	if !sameSet(rules["api"], ReadOnlyMethods) {
		t.Errorf("role not repaired: %v", rules)
	}
	if len(e.f.tables["usergroup"][0]["hostgroup_rights"].([]any)) != 1 {
		t.Error("rights not repaired")
	}
	second, _ := os.ReadFile(e.o.TokenOut)
	if string(first) == string(second) || len(e.f.tables["token"]) != 1 {
		t.Errorf("token not rotated: %d tokens", len(e.f.tables["token"]))
	}
}

func TestDryRunSendsNoWriteCalls(t *testing.T) {
	e := newEnv(t)
	e.o.DryRun = true
	out := e.run(t)
	if len(e.f.writes) != 0 {
		t.Errorf("dry run sent writes: %v", e.f.writes)
	}
	if _, err := os.Stat(e.o.TokenOut); err == nil {
		t.Error("dry run wrote the token file")
	}
	for _, want := range []string{"plan: role.create", "plan: token.create", "plan: host.create", "plan: configuration.import", "<secret>"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, statusPW) {
		t.Error("plan leaks the status password")
	}
}

func TestMissingHostGroup(t *testing.T) {
	e := newEnv(t)
	e.o.HostGroups = []string{"Servers", "Nope"}
	err := Run(context.Background(), e.o, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), `host group not found in Zabbix: "Nope"`) {
		t.Fatalf("err = %v", err)
	}
	if len(e.f.writes) != 0 {
		t.Errorf("writes before the check: %v", e.f.writes)
	}
}

func TestAdminTokenWithoutRights(t *testing.T) {
	e := newEnv(t)
	e.o.AdminToken = secret.New("norights")
	err := Run(context.Background(), e.o, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "too few rights") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "norights") || len(e.f.writes) != 0 {
		t.Errorf("err = %v, writes = %v", err, e.f.writes)
	}
}

func TestNoTemplateLinkAndOldVersion(t *testing.T) {
	e := newEnv(t)
	e.f.version = "7.0.5"
	e.o.NoTemplateLink = true
	e.run(t)
	if !strings.Contains(e.f.lastSrc, "version: '7.0'") {
		t.Errorf("import source = %q", e.f.lastSrc)
	}
	if n := len(e.f.byHost("host", "web1")["templates"].([]any)); n != 0 {
		t.Errorf("web1 linked despite NoTemplateLink")
	}
}

func TestUnsupportedVersionAndBadOptions(t *testing.T) {
	e := newEnv(t)
	e.f.version = "6.0.3"
	if err := Run(context.Background(), e.o, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("err = %v", err)
	}
	e.o.HostGroups = nil
	if err := Run(context.Background(), e.o, &strings.Builder{}); err == nil {
		t.Error("no host group accepted")
	}
}

func allowedUI(rules map[string]any) int {
	n := 0
	l, _ := rules["ui"].([]any)
	for _, x := range l {
		if str(x.(map[string]any), "status") == "1" {
			n++
		}
	}
	return n
}

// The Super admin token must not go over http unless the operator says so.
func TestHTTPURLNeedsAllowHTTP(t *testing.T) {
	e := newEnv(t)
	e.o.AllowHTTP = false
	if err := Run(context.Background(), e.o, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "-allow-http") {
		t.Errorf("err = %v", err)
	}
	if n := len(e.f.calls); n != 0 {
		t.Errorf("%d API calls before the refusal", n)
	}
	e.o.AllowHTTP = true
	e.run(t)
}
