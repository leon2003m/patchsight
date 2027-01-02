// Package zabbixsetup provisions the Zabbix side of PatchSight through the
// API: the inventory and status templates, a read-only role, user group, user
// and API token, and the status host with its macros. Every step finds its
// object by name first, so a second run changes nothing.
//
// It supports the Zabbix 7.0 and 8.0 API (Bearer authentication). The
// shipped template files are in the 8.0 export format. For a 7.x server the
// format line is changed to 7.0 before the import; the items and triggers are
// plain and carry over.
package zabbixsetup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"patchsight/internal/secret"
)

// Names of the objects that the setup owns. It finds them by these names.
const (
	InventoryTemplateName = "PatchSight"
	StatusTemplateName    = "PatchSight status"
	RoleName              = "PatchSight read-only"
	UserGroupName         = "PatchSight read-only"
	UserName              = "patchsight-ro"
	TokenName             = "PatchSight"
	StatusHostGroupName   = "PatchSight"
)

// Shipped template files and the flags that set another path.
const (
	InventoryTemplateFile = "patchsight-template.yaml"
	StatusTemplateFile    = "patchsight-status-template.yaml"
	inventoryTemplateFlag = "-inventory-template"
	statusTemplateFlag    = "-status-template"
)

// executable returns the path of the running binary. The tests replace it.
var executable = os.Executable

// templateDirs are the folders, relative to the folder of the binary, that can hold the shipped
// templates: bin/patchsight in a checkout (../lab/zabbix) and a binary in the root of the tree.
var templateDirs = []string{filepath.Join("..", "lab", "zabbix"), filepath.Join("lab", "zabbix")}

// shippedTemplate finds a shipped template file relative to the binary. It never looks in the
// working directory: the file is imported with a Super admin token and linked to every host of
// the groups, so a file that happens to be in the current folder must not be used without a word.
func shippedTemplate(file, flag string) (string, error) {
	exe, err := executable()
	if err != nil {
		return "", fmt.Errorf("%s is not set and the folder of the binary is unknown (%w): give the path of %s with %s", flag, err, file, flag)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved // a symlink in a bin folder points to the binary in the checkout
	}
	var tried []string
	for _, d := range templateDirs {
		dir := filepath.Join(filepath.Dir(exe), d)
		p := filepath.Join(dir, file)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
		tried = append(tried, dir)
	}
	return "", fmt.Errorf("%s is not set and %s is not in %s: give the path with %s", flag, file, strings.Join(tried, " or "), flag)
}

// ReadOnlyMethods are the only API methods that the role allows.
var ReadOnlyMethods = []string{"host.get", "item.get", "history.get"}

// Options are the inputs of Run.
type Options struct {
	URL             string        // Zabbix API endpoint (…/api_jsonrpc.php)
	AllowHTTP       bool          // accept an http:// URL (the admin token then goes in clear text)
	AdminToken      secret.Secret // one-time admin API token
	HostGroups      []string      // read access, and inventory template link
	NoTemplateLink  bool          // do not link the inventory template to hosts
	PatchSightURL   string        // public URL of PatchSight
	StatusPassword  secret.Secret // clear-text password of the status user
	TokenOut        string        // file for the new read-only token (mode 0640)
	DryRun          bool
	RotateToken     bool // replace an existing token
	UpdatePassword  bool // write the status password macro again
	UpdateTemplates bool // import the templates again when they exist

	InventoryTemplate string // path of patchsight-template.yaml ("": the shipped file next to the binary)
	StatusTemplate    string // path of patchsight-status-template.yaml ("": the shipped file next to the binary)
	StatusHost        string // name of the status host
	StatusUser        string // value of {$PW.STATUS.USER}
}

type result struct{ what, state string }

type setup struct {
	o       Options
	a       *api
	w       io.Writer
	version string
	res     []result
	warn    []string
}

func (s *setup) note(what, state string) { s.res = append(s.res, result{what, state}) }

// Run provisions Zabbix and prints a summary to w. It never prints a token or a password.
func Run(ctx context.Context, o Options, w io.Writer) error {
	if err := o.validate(); err != nil {
		return err
	}
	s := &setup{o: o, a: newAPI(o.URL, o.AdminToken.Reveal(), o.DryRun, w), w: w}
	if err := s.run(ctx); err != nil {
		if noRights(err) {
			return fmt.Errorf("the admin token is not accepted or has too few rights (use a token of a Super admin user): %w", err)
		}
		return err
	}
	s.summary()
	return nil
}

func (o *Options) validate() error {
	if u, err := url.Parse(o.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("zabbix URL must be an http(s) URL, for example https://zabbix.example.com/api_jsonrpc.php")
	} else if u.Scheme == "http" && !o.AllowHTTP {
		return errors.New("zabbix URL uses http: the Super admin token would go over the network in clear text. Use https, or add -allow-http for a lab")
	}
	if !o.AdminToken.IsSet() {
		return errors.New("admin token is empty")
	}
	if len(o.HostGroups) == 0 {
		return errors.New("at least one host group is needed (the read access is granted on it)")
	}
	if u, err := url.Parse(o.PatchSightURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("PatchSight URL must be an http(s) URL, for example https://patchsight.example.com")
	}
	o.PatchSightURL = strings.TrimRight(o.PatchSightURL, "/")
	if !o.StatusPassword.IsSet() {
		return errors.New("status password is empty")
	}
	if o.TokenOut == "" {
		return errors.New("an output path for the token file is needed")
	}
	return nil
}

func (s *setup) run(ctx context.Context) error {
	var ver string
	if err := s.a.call(ctx, "apiinfo.version", obj{}, &ver); err != nil {
		return fmt.Errorf("cannot reach the Zabbix API: %w", err)
	}
	major, minor, _ := strings.Cut(ver, ".")
	minor, _, _ = strings.Cut(minor, ".")
	if major != "7" && major != "8" {
		return fmt.Errorf("server version %s is not supported (7.0 and 8.0 are)", ver)
	}
	s.version = major + "." + minor
	s.note("zabbix version", ver)
	// A read that needs admin rights: fails early with a clear error.
	if _, err := s.a.list(ctx, "role.get", obj{"output": []string{"roleid"}, "limit": 1}); err != nil {
		return err
	}
	groupIDs, err := s.hostGroupIDs(ctx)
	if err != nil {
		return err
	}
	invID, err := s.template(ctx, InventoryTemplateName, s.o.InventoryTemplate, InventoryTemplateFile, inventoryTemplateFlag)
	if err != nil {
		return err
	}
	statusTplID, err := s.template(ctx, StatusTemplateName, s.o.StatusTemplate, StatusTemplateFile, statusTemplateFlag)
	if err != nil {
		return err
	}
	roleID, err := s.role(ctx)
	if err != nil {
		return err
	}
	ugID, err := s.userGroup(ctx, groupIDs)
	if err != nil {
		return err
	}
	userID, err := s.user(ctx, roleID, ugID)
	if err != nil {
		return err
	}
	if err := s.token(ctx, userID); err != nil {
		return err
	}
	if !s.o.NoTemplateLink {
		if err := s.linkInventory(ctx, groupIDs, invID); err != nil {
			return err
		}
	}
	return s.statusHost(ctx, statusTplID)
}

// hostGroupIDs resolves the host group names. A missing group is an error.
func (s *setup) hostGroupIDs(ctx context.Context) ([]string, error) {
	rows, err := s.a.list(ctx, "hostgroup.get", obj{"output": []string{"groupid", "name"}, "filter": obj{"name": s.o.HostGroups}})
	if err != nil {
		return nil, err
	}
	byName := map[string]string{}
	for _, r := range rows {
		byName[str(r, "name")] = str(r, "groupid")
	}
	var ids, missing []string
	for _, n := range s.o.HostGroups {
		if id, ok := byName[n]; ok {
			ids = append(ids, id)
		} else {
			missing = append(missing, fmt.Sprintf("%q", n))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("host group not found in Zabbix: %s (names are case-sensitive; nothing was changed)", strings.Join(missing, ", "))
	}
	s.note("host groups", fmt.Sprintf("%d found", len(ids)))
	return ids, nil
}

// template imports a template file unless a template of that name exists.
// It returns the template id ("" if it is only planned).
// ConvertTemplate turns a shipped template export (format 8.0) into the export format of the given
// Zabbix server version ("7.0" or "8.0"). Only the format line differs: the items, triggers and
// preprocessing steps of the shipped templates use fields that both formats know. The test
// TestShippedTemplates70 checks this and keeps lab/zabbix/7.0 in step.
func ConvertTemplate(text, version string) string {
	if version == "8.0" {
		return text
	}
	return strings.Replace(text, "version: '8.0'", "version: '"+version+"'", 1)
}

// An empty path means the shipped file (shippedTemplate); flag names the option that sets the path.
func (s *setup) template(ctx context.Context, name, path, file, flag string) (string, error) {
	get := func() (string, error) {
		t, err := s.a.one(ctx, "template.get", obj{"output": []string{"templateid"}, "filter": obj{"host": []string{name}}})
		return str(t, "templateid"), err
	}
	id, err := get()
	if err != nil {
		return "", err
	}
	if id != "" && !s.o.UpdateTemplates {
		s.note("template "+name, "exists")
		return id, nil
	}
	if path == "" {
		if path, err = shippedTemplate(file, flag); err != nil {
			return "", err
		}
		s.note("template file "+name, path)
	}
	src, err := os.ReadFile(path) // #nosec G304 -- the path is a flag of the operator or next to the binary
	if err != nil {
		return "", fmt.Errorf("read template file: %w", err)
	}
	text := string(src)
	text = ConvertTemplate(text, s.version)
	upd := id != ""
	rule := func(del bool) obj {
		r := obj{"createMissing": true, "updateExisting": upd}
		if del {
			r["deleteMissing"] = false
		}
		return r
	}
	rules := obj{
		"template_groups": obj{"createMissing": true, "updateExisting": false},
		"templates":       rule(false),
		"items":           rule(true),
		"triggers":        rule(true),
		"graphs":          rule(true),
		"discoveryRules":  rule(true),
		"valueMaps":       rule(true),
		"templateLinkage": obj{"createMissing": true, "deleteMissing": false},
	}
	err = s.a.call(ctx, "configuration.import", obj{"format": "yaml", "source": text, "rules": rules}, nil)
	if err != nil {
		return "", fmt.Errorf("import of %s: %w", filepath.Base(path), err)
	}
	if s.o.DryRun {
		s.note("template "+name, "planned import")
		return id, nil
	}
	if id, err = get(); err != nil {
		return "", err
	}
	if id == "" {
		return "", fmt.Errorf("template %q is not in Zabbix after the import: the template name in %s must be %q", name, filepath.Base(path), name)
	}
	state := "imported"
	if upd {
		state = "updated"
	}
	s.note("template "+name, state)
	return id, nil
}

// roleRules is the rule set of the read-only role: no UI, no actions or
// modules, API allow list with exactly the three read methods.
func roleRules() obj {
	return obj{
		"ui.default_access":      "0",
		"actions.default_access": "0",
		"modules.default_access": "0",
		"api.access":             "1",
		"api.mode":               "1",
		"api":                    ReadOnlyMethods,
	}
}

func (s *setup) role(ctx context.Context) (string, error) {
	get := func() (obj, error) {
		return s.a.one(ctx, "role.get", obj{"output": []string{"roleid", "name", "type"}, "selectRules": "extend", "filter": obj{"name": []string{RoleName}}})
	}
	r, err := get()
	if err != nil {
		return "", err
	}
	if r == nil {
		id, err := s.a.create(ctx, "role.create", "roleids", obj{"name": RoleName, "type": 1, "rules": roleRules()})
		if err != nil {
			return "", err
		}
		s.note("role "+RoleName, "created")
		if s.o.DryRun {
			return id, nil
		}
		// The default_access keys only cover elements that are added later; a
		// new role starts with every UI element, action and module allowed.
		if r, err = get(); err != nil || r == nil {
			return id, err
		}
		have, _ := r["rules"].(map[string]any)
		if denied(have) {
			return id, nil
		}
		return id, s.a.call(ctx, "role.update", obj{"roleid": id, "rules": denyRules(have)}, nil)
	}
	have, _ := r["rules"].(map[string]any)
	same := denied(have)
	for k, want := range roleRules() {
		if k == "api" {
			same = same && sameSet(have[k], ReadOnlyMethods)
		} else {
			same = same && str(have, k) == fmt.Sprint(want)
		}
	}
	id := str(r, "roleid")
	if same {
		s.note("role "+RoleName, "exists")
		return id, nil
	}
	err = s.a.call(ctx, "role.update", obj{"roleid": id, "rules": denyRules(have)}, nil)
	s.note("role "+RoleName, "updated")
	return id, err
}

// roleLists are the rule lists of a role: UI elements, actions and modules.
var roleLists = []string{"ui", "actions", "modules"}

// keepUI is the one UI element that stays allowed: Zabbix refuses a role
// without any UI element. It does no harm, because the user group switches the
// frontend off (gui_access 3) and the user has no password.
const keepUI = "monitoring.dashboard"

// listStatus returns the status that an entry of a role list must have.
func listStatus(list string, m map[string]any) string {
	if list == "ui" && str(m, "name") == keepUI {
		return "1"
	}
	return "0"
}

// denied reports whether every action and module of the role and every UI
// element but keepUI is denied.
func denied(have map[string]any) bool {
	for _, k := range roleLists {
		l, _ := have[k].([]any)
		for _, x := range l {
			m, _ := x.(map[string]any)
			if str(m, "status") != listStatus(k, m) {
				return false
			}
		}
	}
	return true
}

// denyRules is roleRules plus the lists of the role with every status denied (but keepUI).
func denyRules(have map[string]any) obj {
	r := roleRules()
	for _, k := range roleLists {
		l, _ := have[k].([]any)
		var out []obj
		for _, x := range l {
			m, _ := x.(map[string]any)
			e := obj{"status": listStatus(k, m)}
			for _, key := range []string{"name", "moduleid"} {
				if v, ok := m[key]; ok {
					e[key] = v
				}
			}
			out = append(out, e)
		}
		if len(out) > 0 {
			r[k] = out
		}
	}
	return r
}

func sameSet(v any, want []string) bool {
	l, _ := v.([]any)
	got := make([]string, 0, len(l))
	for _, x := range l {
		got = append(got, fmt.Sprint(x))
	}
	slices.Sort(got)
	w := slices.Clone(want)
	slices.Sort(w)
	return slices.Equal(got, w)
}

// userGroup grants read (permission 2) on the host groups and switches the
// frontend off for the group, so the user needs no password.
func (s *setup) userGroup(ctx context.Context, groupIDs []string) (string, error) {
	rights := make([]obj, 0, len(groupIDs))
	for _, id := range groupIDs {
		rights = append(rights, obj{"id": id, "permission": 2})
	}
	g, err := s.a.one(ctx, "usergroup.get", obj{"output": []string{"usrgrpid", "gui_access"}, "selectHostGroupRights": "extend", "filter": obj{"name": []string{UserGroupName}}})
	if err != nil {
		return "", err
	}
	if g == nil {
		id, err := s.a.create(ctx, "usergroup.create", "usrgrpids", obj{"name": UserGroupName, "gui_access": 3, "hostgroup_rights": rights})
		s.note("user group "+UserGroupName, "created")
		return id, err
	}
	have := map[string]bool{}
	rs, _ := g["hostgroup_rights"].([]any)
	for _, x := range rs {
		m, _ := x.(map[string]any)
		have[str(m, "id")+"/"+str(m, "permission")] = true
	}
	want := map[string]bool{}
	for _, id := range groupIDs {
		want[id+"/2"] = true
	}
	id := str(g, "usrgrpid")
	if slices.Equal(sortedKeys(have), sortedKeys(want)) && str(g, "gui_access") == "3" {
		s.note("user group "+UserGroupName, "exists")
		return id, nil
	}
	err = s.a.call(ctx, "usergroup.update", obj{"usrgrpid": id, "gui_access": 3, "hostgroup_rights": rights}, nil)
	s.note("user group "+UserGroupName, "updated")
	return id, err
}

func (s *setup) user(ctx context.Context, roleID, groupID string) (string, error) {
	u, err := s.a.one(ctx, "user.get", obj{"output": []string{"userid", "roleid"}, "selectUsrgrps": []string{"usrgrpid"}, "filter": obj{"username": []string{UserName}}})
	if err != nil {
		return "", err
	}
	groups := []obj{{"usrgrpid": groupID}}
	if u == nil {
		id, err := s.a.create(ctx, "user.create", "userids", obj{"username": UserName, "roleid": roleID, "usrgrps": groups})
		s.note("user "+UserName, "created")
		return id, err
	}
	var in []string
	gs, _ := u["usrgrps"].([]any)
	for _, x := range gs {
		m, _ := x.(map[string]any)
		in = append(in, str(m, "usrgrpid"))
	}
	id := str(u, "userid")
	if str(u, "roleid") == roleID && slices.Equal(in, []string{groupID}) {
		s.note("user "+UserName, "exists")
		return id, nil
	}
	err = s.a.call(ctx, "user.update", obj{"userid": id, "roleid": roleID, "usrgrps": groups}, nil)
	s.note("user "+UserName, "updated")
	return id, err
}

// token creates the API token of the read-only user and writes it to the
// output file. An existing token stays, unless RotateToken is set.
func (s *setup) token(ctx context.Context, userID string) (retErr error) {
	var t obj
	if userID != "" {
		var err error
		t, err = s.a.one(ctx, "token.get", obj{"output": []string{"tokenid"}, "filter": obj{"userid": userID, "name": TokenName}})
		if err != nil {
			return err
		}
	}
	state := "created"
	if t != nil {
		if !s.o.RotateToken {
			s.note("API token "+TokenName, "exists")
			if _, err := os.Stat(s.o.TokenOut); err != nil {
				s.warn = append(s.warn, "the token exists in Zabbix but the token file is missing; Zabbix shows a token once. Run again with -rotate-token to make a new one.")
			}
			return nil
		}
		state = "rotated"
	}
	if s.o.DryRun {
		if t != nil {
			_ = s.a.call(ctx, "token.delete", []string{str(t, "tokenid")}, nil)
		}
		_ = s.a.call(ctx, "token.create", obj{"name": TokenName, "userid": userID}, nil)
		_ = s.a.call(ctx, "token.generate", []string{"<new token>"}, nil)
		s.note("API token "+TokenName, "planned "+state)
		return nil
	}
	// Open the target first: a token that cannot be saved must not be made.
	tmp, err := os.CreateTemp(filepath.Dir(s.o.TokenOut), ".pw-token-*")
	if err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	closed := false
	defer func() {
		if !closed {
			if err := tmp.Close(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close token file: %w", err))
			}
		}
	}()
	if t != nil {
		if err := s.a.call(ctx, "token.delete", []string{str(t, "tokenid")}, nil); err != nil {
			return err
		}
	}
	tid, err := s.a.create(ctx, "token.create", "tokenids", obj{"name": TokenName, "userid": userID})
	if err != nil {
		return err
	}
	var gen []obj
	if err := s.a.call(ctx, "token.generate", []string{tid}, &gen); err != nil {
		if cleanupErr := s.a.call(ctx, "token.delete", []string{tid}, nil); cleanupErr != nil {
			s.note("API token cleanup failed", cleanupErr.Error())
		}
		return fmt.Errorf("token.generate failed: %w", err)
	}
	if len(gen) == 0 || str(gen[0], "token") == "" {
		if cleanupErr := s.a.call(ctx, "token.delete", []string{tid}, nil); cleanupErr != nil {
			s.note("API token cleanup failed", cleanupErr.Error())
		}
		return errors.New("token.generate returned no token")
	}
	if err := tmp.Chmod(0o640); err != nil {
		return err
	}
	if _, err := tmp.WriteString(str(gen[0], "token") + "\n"); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return err
	}
	closed = true
	if err := os.Rename(tmp.Name(), s.o.TokenOut); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	s.note("API token "+TokenName, state+", saved to the token file")
	return nil
}

// linkInventory links the inventory template to the hosts of the groups that lack it.
func (s *setup) linkInventory(ctx context.Context, groupIDs []string, tplID string) error {
	hosts, err := s.a.list(ctx, "host.get", obj{"output": []string{"hostid", "host"}, "groupids": groupIDs, "selectParentTemplates": []string{"templateid"}})
	if err != nil {
		return err
	}
	var todo []obj
	for _, h := range hosts {
		if tplID != "" && hasTemplate(h, tplID) {
			continue
		}
		todo = append(todo, obj{"hostid": str(h, "hostid")})
	}
	if len(todo) > 0 {
		if tplID == "" {
			tplID = "<new template>"
		}
		err = s.a.call(ctx, "host.massadd", obj{"hosts": todo, "templates": []obj{{"templateid": tplID}}}, nil)
		if err != nil {
			return err
		}
	}
	s.note("inventory template link", fmt.Sprintf("%d of %d hosts newly linked", len(todo), len(hosts)))
	return nil
}

func hasTemplate(h obj, id string) bool {
	ts, _ := h["parentTemplates"].([]any)
	for _, x := range ts {
		m, _ := x.(map[string]any)
		if str(m, "templateid") == id {
			return true
		}
	}
	return false
}

// statusHost creates the host that carries the status template and its macros.
func (s *setup) statusHost(ctx context.Context, tplID string) error {
	macros := []obj{
		{"macro": "{$PW.STATUS.URL}", "value": s.o.PatchSightURL + "/api/v1/status"},
		{"macro": "{$PW.STATUS.USER}", "value": s.o.StatusUser},
		{"macro": "{$PW.URL}", "value": s.o.PatchSightURL},
		{"macro": "{$PW.STATUS.PASSWORD}", "value": s.o.StatusPassword.Reveal(), "type": 1},
	}
	h, err := s.a.one(ctx, "host.get", obj{"output": []string{"hostid"}, "selectParentTemplates": []string{"templateid"}, "filter": obj{"host": []string{s.o.StatusHost}}})
	if err != nil {
		return err
	}
	if h == nil {
		gid, err := s.statusGroup(ctx)
		if err != nil {
			return err
		}
		_, err = s.a.create(ctx, "host.create", "hostids", obj{
			"host": s.o.StatusHost, "groups": []obj{{"groupid": gid}},
			"templates": []obj{{"templateid": tplID}}, "macros": macros,
		})
		s.note("status host "+s.o.StatusHost, "created with 4 macros")
		return err
	}
	hid := str(h, "hostid")
	if !hasTemplate(h, tplID) {
		tpls := []obj{{"templateid": tplID}}
		old, _ := h["parentTemplates"].([]any)
		for _, x := range old {
			m, _ := x.(map[string]any)
			tpls = append(tpls, obj{"templateid": str(m, "templateid")})
		}
		if err := s.a.call(ctx, "host.update", obj{"hostid": hid, "templates": tpls}, nil); err != nil {
			return err
		}
		s.note("status host template link", "added")
	}
	return s.macros(ctx, hid, macros)
}

func (s *setup) statusGroup(ctx context.Context) (string, error) {
	g, err := s.a.one(ctx, "hostgroup.get", obj{"output": []string{"groupid"}, "filter": obj{"name": []string{StatusHostGroupName}}})
	if err != nil {
		return "", err
	}
	if g != nil {
		return str(g, "groupid"), nil
	}
	id, err := s.a.create(ctx, "hostgroup.create", "groupids", obj{"name": StatusHostGroupName})
	s.note("host group "+StatusHostGroupName, "created")
	return id, err
}

// macros makes the macros of an existing host match. A secret value cannot be
// read back, so an existing secret macro stays unless UpdatePassword is set.
func (s *setup) macros(ctx context.Context, hostID string, want []obj) error {
	rows, err := s.a.list(ctx, "usermacro.get", obj{"output": []string{"hostmacroid", "macro", "value", "type"}, "hostids": []string{hostID}})
	if err != nil {
		return err
	}
	have := map[string]obj{}
	for _, r := range rows {
		have[str(r, "macro")] = r
	}
	changed := 0
	for _, m := range want {
		secretMacro := str(m, "type") == "1"
		cur, ok := have[str(m, "macro")]
		switch {
		case !ok:
			m["hostid"] = hostID
			err = s.a.call(ctx, "usermacro.create", m, nil)
		case secretMacro && str(cur, "type") == "1" && !s.o.UpdatePassword:
			continue
		case !secretMacro && str(cur, "value") == str(m, "value") && str(cur, "type") != "1":
			continue
		default:
			u := obj{"hostmacroid": str(cur, "hostmacroid"), "value": m["value"]}
			if secretMacro {
				u["type"] = 1
			}
			err = s.a.call(ctx, "usermacro.update", u, nil)
		}
		if err != nil {
			return err
		}
		changed++
	}
	state := "exists"
	if changed > 0 {
		state = fmt.Sprintf("%d macros written", changed)
	}
	s.note("status host macros", state)
	return nil
}

func (s *setup) summary() {
	head := "Zabbix setup summary"
	if s.o.DryRun {
		head += " (dry run, nothing was changed)"
	}
	_, _ = fmt.Fprintln(s.w, head)
	for _, r := range s.res {
		_, _ = fmt.Fprintf(s.w, "  %-40s %s\n", r.what, r.state)
	}
	for _, w := range s.warn {
		_, _ = fmt.Fprintln(s.w, "warning:", w)
	}
}
