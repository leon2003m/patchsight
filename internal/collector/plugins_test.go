package collector

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The plugin rows of the lang item are kept only with [app_plugins] enabled.
func TestAppPluginsSwitch(t *testing.T) {
	for _, on := range []bool{false, true} {
		e := newStaleEnv(t)
		e.c.AppPlugins = on
		e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0\n" +
			"plugin\twordpress/plugin/akismet\t5.3.1\t/var/www/wp/wp-content/plugins/akismet/akismet.php\t1\n"
		e.run()
		pv, err := e.st.HostPluginsScoped(context.Background(), store.AllScope, "web1")
		if err != nil {
			t.Fatal(err)
		}
		if on != (len(pv) == 1) {
			t.Errorf("enabled=%v: got %+v", on, pv)
		}
	}
}

// The gomain row of the lang item (the program itself) is stored as a software module with its CPE from the shipped list;
// a dependency row of the same binary stays a plain package.
func TestLangGoMainRowBecomesModule(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0\n" +
		"gomain\tgithub.com/AdguardTeam/AdGuardHome\tv0.107.52\t/opt/AdGuardHome/AdGuardHome\t1\n" +
		"golang\tgolang.org/x/net\tv0.30.0\t/opt/AdGuardHome/AdGuardHome\t1\n" +
		"gomain\tbad name\tv1\t/opt/x\t1\n"
	e.run()
	ms, err := e.st.SoftwareModulesScoped(context.Background(), store.AllScope, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Identity != "github.com/AdguardTeam/AdGuardHome" || ms[0].Version != "v0.107.52" || ms[0].CPEVendor != "adguard" ||
		ms[0].Path != "/opt/AdGuardHome/AdGuardHome" || ms[0].Coverage != store.ModNotCovered {
		t.Fatalf("modules: %+v", ms)
	}
	pkgs, ok, err := e.st.HostLangPackages(context.Background(), "web1")
	if err != nil || !ok || len(pkgs) != 2 {
		t.Fatalf("packages: %+v %v %v", pkgs, ok, err)
	}
}
