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
