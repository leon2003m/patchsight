package projectrepo

import (
	"slices"
	"strings"
	"testing"
)

func TestParseLock(t *testing.T) {
	t.Parallel()
	for file, c := range map[string]struct {
		body string
		want []string
		gaps int
	}{
		"go.mod": {"module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.0.0 // indirect\n\tgithub.com/c/d v1.0.0\n)\nreplace github.com/c/d => github.com/e/f v2.0.0\n",
			[]string{"golang github.com/a/b v1.0.0", "golang github.com/e/f v2.0.0"}, 0},
		"composer.lock":     {`{"packages":[{"name":"a/b","version":"v1.2.3"}],"packages-dev":[{"name":"c/d","version":"dev-main"}]}`, []string{"composer a/b v1.2.3"}, 1},
		"package-lock.json": {`{"lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"},"node_modules/@s/a":{"version":"1.0.0"},"node_modules/@s/a/node_modules/b":{"version":"2.0.0"}}}`, []string{"npm @s/a 1.0.0", "npm b 2.0.0"}, 0},
		"requirements.txt":  {"# c\nFlask==2.0.1 \\\n    --hash=sha256:ab\nrequests[socks]==2.31.0 ; python_version > '3'\n-r more.txt\n", []string{"pypi flask 2.0.1", "pypi requests 2.31.0"}, 1},
		"poetry.lock":       {"[[package]]\nname = \"Jinja2\"\nversion = \"3.0.0\"\n", []string{"pypi jinja2 3.0.0"}, 0},
		"Cargo.lock":        {"[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n", []string{"cargo serde 1.0.0"}, 0},
		"Gemfile.lock":      {"GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n", []string{"gem nokogiri 1.15.0", "gem rack 3.0.0"}, 0},
	} {
		p, gaps, err := parseLock(file, map[string][]byte{file: []byte(c.body)})
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		var got []string
		for _, d := range p.deps {
			got = append(got, d.Ecosystem+" "+d.Name+" "+d.Version)
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) || len(gaps) != c.gaps {
			t.Errorf("%s: %v gaps %v", file, got, gaps)
		}
	}
}

// Incomplete dependency sets are a gap or an error, never a silently complete list.
func TestParseLockIncomplete(t *testing.T) {
	t.Parallel()
	mod := "module x\ngo 1.22\nrequire\tgithub.com/a/b v1.0.0\nrequire(\n\tgithub.com/c/d v1.0.0\n\n\t// c\n)\n"
	p, gaps, err := parseLock("go.mod", map[string][]byte{"go.mod": []byte(mod)})
	if err != nil || len(p.deps) != 2 || len(gaps) != 0 {
		t.Errorf("go.mod with tab: %v %v %v", p.deps, gaps, err)
	}
	if _, gaps, _ = parseLock("go.mod", map[string][]byte{"go.mod": []byte("go 1.22\nrequire github.com/a/b\n")}); len(gaps) != 1 {
		t.Errorf("go.mod without version: %v", gaps)
	}
	for _, body := range []string{`{"lockfileVersion":3}`, `{"lockfileVersion":2,"dependencies":{}}`, `{"lockfileVersion":3,"packages":{}}`, `{"lockfileVersion":1}`} {
		if _, _, err := parseLock("package-lock.json", map[string][]byte{"package-lock.json": []byte(body)}); err == nil {
			t.Errorf("%s: no error", body)
		}
	}
	for depth, want := range map[int]int{maxNPMDepth + 1: 0, maxNPMDepth + 2: 1} {
		body := `{"lockfileVersion":1,"dependencies":{` + strings.Repeat(`"a":{"version":"1.0.0","dependencies":{`, depth-1) +
			`"a":{"version":"1.0.0"}` + strings.Repeat(`}}`, depth-1) + `}}`
		_, gaps, err := parseLock("package-lock.json", map[string][]byte{"package-lock.json": []byte(body)})
		if err != nil || len(gaps) != want {
			t.Errorf("depth %d: %v %v", depth, gaps, err)
		}
	}
}
