package store

import (
	"reflect"
	"sort"
	"testing"
)

// The keys and pkgNames of the orphan and third-party host sets are the lookup inputs for the SQL
// side: they must list every (host, name, version) key and every distinct name, honour the host
// filter and treat a nil filter as "all hosts".
func TestHostSetKeysAndPkgNames(t *testing.T) {
	t.Parallel()
	o := orphanSet{
		"h1": &orphanHost{names: map[string]bool{"a": true, "b": true}, nv: map[[2]string]bool{{"a", "1"}: true, {"b", "2"}: true}},
		"h2": &orphanHost{names: map[string]bool{"a": true}, nv: map[[2]string]bool{{"a", "3"}: true}},
	}
	th := thirdSet{
		"h1": &thirdHost{names: map[string]bool{"a": true, "b": true}, nv: map[[2]string]string{{"a", "1"}: "Zabbix", {"b", "2"}: "Docker"}},
		"h2": &thirdHost{names: map[string]bool{"a": true}, nv: map[[2]string]string{{"a", "3"}: "Zabbix"}},
	}
	sorted := func(s []string) []string { sort.Strings(s); return s }
	allKeys := []string{"h1\x1fa\x1f1", "h1\x1fb\x1f2", "h2\x1fa\x1f3"}
	h1Keys := []string{"h1\x1fa\x1f1", "h1\x1fb\x1f2"}
	only := map[string]bool{"h1": true}
	for name, got := range map[string][]string{"orphan all": o.keys(nil), "third all": th.keys(nil)} {
		if !reflect.DeepEqual(sorted(got), allKeys) {
			t.Errorf("%s keys = %q", name, got)
		}
	}
	for name, got := range map[string][]string{"orphan h1": o.keys(only), "third h1": th.keys(only)} {
		if !reflect.DeepEqual(sorted(got), h1Keys) {
			t.Errorf("%s keys = %q", name, got)
		}
	}
	for name, got := range map[string][]string{"orphan": o.pkgNames(nil), "third": th.pkgNames(nil), "orphan h2": o.pkgNames(map[string]bool{"h2": true})} {
		want := []string{"a", "b"}
		if name == "orphan h2" {
			want = []string{"a"}
		}
		if !reflect.DeepEqual(sorted(got), want) {
			t.Errorf("%s pkgNames = %q", name, got)
		}
	}
	if got := o.keys(map[string]bool{}); len(got) != 0 {
		t.Errorf("empty filter keys = %q", got)
	}
}
