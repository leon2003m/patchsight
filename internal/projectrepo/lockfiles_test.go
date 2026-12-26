package projectrepo

import (
	"slices"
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
