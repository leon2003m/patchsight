package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const assetOK = `
[[asset]]
id = "fw-core"
name = "Core firewall"
kind = "zabbix"
cpe = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"
owner = "netops"
csaf = ["fortinet"]
[asset.zabbix]
host = "fw-core"
item_key = "system.descr[sysDescr.0]"
version_re = 'v(\d+\.\d+\.\d+)'

[[asset]]
id = "nas-1"
name = "NAS"
kind = "manual"
cpe = "cpe:2.3:a:synology:dsm:*:*:*:*:*:*:*:*"
version = "7.2.1"
review_days = 30

[[asset]]
id = "crm"
name = "CRM"
kind = "saas"
cpe = "cpe:2.3:a:vendor:crm:*:*:*:*:*:*:*:*"
`

// writeAssets writes the assets file and a main config that points at it.
func writeAssets(t *testing.T, main, assets string) string {
	t.Helper()
	dir := t.TempDir()
	af := filepath.Join(dir, "assets.toml")
	if err := os.WriteFile(af, []byte(assets), 0o600); err != nil {
		t.Fatal(err)
	}
	cf := filepath.Join(dir, "c.toml")
	if err := os.WriteFile(cf, []byte("kill_switch_path = \"/k\"\nassets_file = '"+af+"'\n"+main), 0o600); err != nil {
		t.Fatal(err)
	}
	return cf
}

func TestAssetsFileLoads(t *testing.T) {
	c, err := Load(writeAssets(t, "", assetOK))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Assets) != 3 {
		t.Fatalf("assets: %+v", c.Assets)
	}
	a := c.Assets[0]
	if a.Tenant != DefaultTenantID || a.CPEVendor != "fortinet" || a.CPEProduct != "fortios" || a.ReviewDays != DefaultReviewDays {
		t.Errorf("defaults: %+v", a)
	}
	if z := a.Zabbix; z == nil || z.MaxAge.Duration != DefaultItemMaxAge {
		t.Errorf("max_age default: %+v", a.Zabbix)
	}
	if c.Assets[1].ReviewDays != 30 || c.Assets[1].Version != "7.2.1" {
		t.Errorf("manual: %+v", c.Assets[1])
	}
}

func TestAssetsExampleFileLoads(t *testing.T) {
	as, err := LoadAssets("../../assets.example.toml", []string{"acme"}, true)
	if err != nil || len(as) != 3 {
		t.Fatalf("%v %d", err, len(as))
	}
}

func TestAssetsOffWhenNoFile(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.AssetsFile != "" || len(c.Assets) != 0 {
		t.Fatalf("%v %+v", err, c.Assets)
	}
}

func TestAssetsMissingFileStopsStartup(t *testing.T) {
	_, err := Load(write(t, "kill_switch_path = \"/k\"\nassets_file = \"/no/such/assets.toml\""))
	if err == nil || !strings.Contains(err.Error(), "assets file") {
		t.Fatalf("err = %v", err)
	}
}

func TestAssetsTenantRules(t *testing.T) {
	tenants := "[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\n"
	one := func(extra string) string {
		return "[[asset]]\nid = \"a1\"\nname = \"A\"\nkind = \"saas\"\ncpe = \"cpe:2.3:a:v:p:*:*:*:*:*:*:*:*\"\n" + extra
	}
	c, err := Load(writeAssets(t, tenants, one("tenant = \"acme\"\n")))
	if err != nil || c.Assets[0].Tenant != "acme" {
		t.Fatalf("known tenant: %v", err)
	}
	for name, tc := range map[string]struct{ main, in, want string }{
		"tenant required with tenant blocks": {tenants, one(""), "tenant is required"},
		"unknown tenant":                     {tenants, one("tenant = \"nope\"\n"), "tenant \"nope\" is unknown"},
		"default needs no blocks":            {tenants, one("tenant = \"default\"\n"), "unknown"},
		"tenant name without blocks":         {"", one("tenant = \"acme\"\n"), "unknown"},
	} {
		if _, err := Load(writeAssets(t, tc.main, tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestAssetsValidationErrors(t *testing.T) {
	const cpe = "cpe = \"cpe:2.3:a:v:p:*:*:*:*:*:*:*:*\"\n"
	hdr := func(id, kind string) string {
		return "[[asset]]\nid = \"" + id + "\"\nname = \"N\"\nkind = \"" + kind + "\"\n"
	}
	zb := "[asset.zabbix]\nhost = \"h\"\nitem_key = \"k\"\n"
	for name, tc := range map[string]struct{ in, want string }{
		"unknown key":          {hdr("a", "saas") + cpe + "colour = \"red\"\n", "unknown keys"},
		"unknown zabbix key":   {hdr("a", "zabbix") + cpe + zb + "version_re = '(1)'\nport = 1\n", "unknown keys"},
		"missing id":           {hdr("", "saas") + cpe, "id must match"},
		"upper case id":        {hdr("Fw", "saas") + cpe, "id must match"},
		"unsafe id":            {hdr("a/b", "saas") + cpe, "id must match"},
		"long id":              {hdr(strings.Repeat("a", 49), "saas") + cpe, "id must match"},
		"duplicate id":         {hdr("a", "saas") + cpe + hdr("a", "saas") + cpe, "used twice"},
		"bad kind":             {hdr("a", "agent") + cpe, "kind must be"},
		"missing kind":         {hdr("a", "") + cpe, "kind must be"},
		"missing name":         {"[[asset]]\nid = \"a\"\nkind = \"saas\"\n" + cpe, "name is required"},
		"missing cpe":          {hdr("a", "saas"), "cpe must be"},
		"cpe not 2.3":          {hdr("a", "saas") + "cpe = \"cpe:/a:v:p\"\n", "cpe must be"},
		"cpe wildcard vendor":  {hdr("a", "saas") + "cpe = \"cpe:2.3:a:*:p:*:*:*:*:*:*:*:*\"\n", "vendor and a product"},
		"cpe wildcard product": {hdr("a", "saas") + "cpe = \"cpe:2.3:a:v:*:*:*:*:*:*:*:*:*\"\n", "vendor and a product"},
		"cpe empty vendor":     {hdr("a", "saas") + "cpe = \"cpe:2.3:a::p:*:*:*:*:*:*:*:*\"\n", "vendor and a product"},
		"cpe bad part":         {hdr("a", "saas") + "cpe = \"cpe:2.3:x:v:p:*:*:*:*:*:*:*:*\"\n", "cpe must be"},
		"zabbix without block": {hdr("a", "zabbix") + cpe, "needs [asset.zabbix]"},
		"zabbix no item key":   {hdr("a", "zabbix") + cpe + "[asset.zabbix]\nhost = \"h\"\nversion_re = '(1)'\n", "needs [asset.zabbix]"},
		"zabbix no regex":      {hdr("a", "zabbix") + cpe + zb, "needs [asset.zabbix]"},
		"regex broken":         {hdr("a", "zabbix") + cpe + zb + "version_re = '(1'\n", "does not compile"},
		"regex no group":       {hdr("a", "zabbix") + cpe + zb + "version_re = 'v1'\n", "exactly one capture group"},
		"regex two groups":     {hdr("a", "zabbix") + cpe + zb + "version_re = '(1)(2)'\n", "exactly one capture group"},
		"zabbix block on saas": {hdr("a", "saas") + cpe + zb + "version_re = '(1)'\n", "only allowed for kind zabbix"},
		"saas with version":    {hdr("a", "saas") + cpe + "version = \"1.0\"\n", "only allowed for kind manual"},
		"zabbix with version":  {hdr("a", "zabbix") + cpe + "version = \"1.0\"\n" + zb + "version_re = '(1)'\n", "only allowed for kind manual"},
		"review days negative": {hdr("a", "saas") + cpe + "review_days = -1\n", "review_days"},
		"review days huge":     {hdr("a", "saas") + cpe + "review_days = 100000\n", "review_days"},
		"bad csaf name":        {hdr("a", "saas") + cpe + "csaf = [\"A B\"]\n", "csaf name"},
		"max age too small":    {hdr("a", "zabbix") + cpe + zb + "version_re = '(1)'\nmax_age = \"1m\"\n", "max_age"},
		"max age too large":    {hdr("a", "zabbix") + cpe + zb + "version_re = '(1)'\nmax_age = \"9000h\"\n", "max_age"},
	} {
		if _, err := Load(writeAssets(t, "", tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestCSAFProviders(t *testing.T) {
	const ok = "[[csaf_provider]]\nname = \"cisco\"\nurl = \"https://sec.example/.well-known/csaf/provider-metadata.json\"\n"
	c, err := Load(write(t, "kill_switch_path = \"/k\"\n"+ok+"mirror_url = \"https://mirror.internal/csaf/cisco/provider-metadata.json\"\n"))
	if err != nil || len(c.CSAFProviders) != 1 || c.CSAFProviders[0].MaxAgeDays != CSAFDefaultWindowDays || c.CSAF.Refresh.Duration != ExploitDefaultRefresh {
		t.Fatalf("%v %+v", err, c.CSAFProviders)
	}
	if c, err := Load(write(t, `kill_switch_path = "/k"`)); err != nil || len(c.CSAFProviders) != 0 {
		t.Errorf("off by default: %v %+v", err, c.CSAFProviders)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"no url":      {"[[csaf_provider]]\nname = \"x\"\n", "needs a url"},
		"bad name":    {"[[csaf_provider]]\nname = \"X Y\"\nurl = \"https://a.example/m.json\"\n", "name"},
		"duplicate":   {ok + ok, "twice"},
		"http":        {"[[csaf_provider]]\nname = \"x\"\nurl = \"http://a.example/m.json\"\n", "https"},
		"http mirror": {ok + "mirror_url = \"http://m.internal/m.json\"\n", "https"},
		"credentials": {"[[csaf_provider]]\nname = \"x\"\nurl = \"https://u:p@a.example/m.json\"\n", "credentials"},
		"query":       {"[[csaf_provider]]\nname = \"x\"\nurl = \"https://a.example/m.json?x=1\"\n", "query"},
		"window":      {ok + "max_age_days = 3\n", "max_age_days"},
		"unknown key": {ok + "colour = 1\n", "colour"},
	} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n"+tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[csaf]\nrefresh = \"1m\"\n")); err == nil {
		t.Error("csaf.refresh below 1h accepted")
	}
	// product ids an asset names
	bad := "[[asset]]\nid = \"a\"\nname = \"N\"\nkind = \"saas\"\ncpe = \"cpe:2.3:a:v:p:*:*:*:*:*:*:*:*\"\ncsaf_products = [\"a b\"]\n"
	if _, err := Load(writeAssets(t, "", bad)); err == nil || !strings.Contains(err.Error(), "csaf_products") {
		t.Errorf("bad product id: %v", err)
	}
}

func TestParseCPELowerCase(t *testing.T) {
	v, p, err := parseCPE("cpe:2.3:a:Fortinet:FortiOS:*:*:*:*:*:*:*:*")
	if err != nil || v != "fortinet" || p != "fortios" {
		t.Fatalf("%q %q %v", v, p, err)
	}
}

func TestAssetsHardwareCPE(t *testing.T) {
	asset := func(cpe, hw string) string {
		return "[[asset]]\nid = \"a1\"\nname = \"A\"\nkind = \"saas\"\ncpe = \"" + cpe + "\"\nhardware_cpe = \"" + hw + "\"\n"
	}
	const fw, hw = "cpe:2.3:o:acme:gw_firmware:*:*:*:*:*:*:*:*", "cpe:2.3:h:acme:gw-200:-:*:*:*:*:*:*:*"
	c, err := Load(writeAssets(t, "", asset(fw, hw)))
	if err != nil || c.Assets[0].HWVendor != "acme" || c.Assets[0].HWProduct != "gw-200" {
		t.Fatalf("valid hardware_cpe: %v", err)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"not hardware":        {asset(fw, "cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*"), "must be a hardware CPE"},
		"on a hardware asset": {asset(hw, hw), "only allowed when"},
		"no model":            {asset(fw, "cpe:2.3:h:acme:*:*:*:*:*:*:*:*:*"), "hardware_cpe"},
	} {
		if _, err := Load(writeAssets(t, "", tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
