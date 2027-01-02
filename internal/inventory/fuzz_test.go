package inventory

import (
	"testing"
)

// Invariants for all fuzz targets: no panic; every returned item passes the
// field rules; counts stay within limits.

func FuzzParseDpkg(f *testing.F) {
	f.Add("#pw-v1 dpkg\nbash\t5.2\tamd64\tbash\t5.2\n")
	f.Add("#pw-v1 dpkg\n\t\t\t\t\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseDpkg(s)
		if err != nil {
			return
		}
		if len(r.Items)+r.Rejected > MaxLines {
			t.Fatal("too many rows")
		}
		for _, p := range r.Items {
			if !match(reName, p.Name) || !match(reVersion, p.Version) || !match(reArch, p.Arch) ||
				!match(reName, p.SourceName) || !match(reVersion, p.SourceVersion) {
				t.Fatalf("invalid item accepted: %+v", p)
			}
		}
	})
}

func FuzzParseUpgradable(f *testing.F) {
	f.Add("#pw-v1 apt-upgradable\nopenssl\t1\t2\ttrixie-security\n")
	f.Add("#pw-v1 apt-upgradable\na\tb\tc\t\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseUpgradable(s)
		if err != nil {
			return
		}
		for _, u := range r.Items {
			if !match(reAptName, u.Name) || !match(reVersion, u.Current) ||
				!match(reVersion, u.Candidate) || !match(reSuite, u.OriginSuite) {
				t.Fatalf("invalid item accepted: %+v", u)
			}
		}
	})
}

func FuzzParseDocker(f *testing.F) {
	f.Add("#pw-v1 docker\nweb\tnginx:1\t\tshop\trunning\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseDocker(s)
		if err != nil {
			return
		}
		for _, c := range r.Items {
			if !match(reCName, c.Name) || !match(reImage, c.ImageRef) || !match(reDigest, c.ImageDigest) ||
				!match(reProject, c.ComposeProject) || !match(reState, c.State) {
				t.Fatalf("invalid item accepted: %+v", c)
			}
		}
	})
}

func FuzzParseLang(f *testing.F) {
	f.Add("#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t0\npypi\trequests\t2.25.1\t/home/u/venv/lib/python3.11/site-packages/requests-2.25.1.dist-info/METADATA\t1\n")
	f.Add("#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t1\nnpm\t@babel/traverse\t7.20.0\t/opt/app/node_modules/@babel/traverse/package.json\t2\n")
	f.Add("#pw-v1 lang\n@generated\tx\n@truncated\t0\n")
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParseLang(s)
		if err != nil {
			return
		}
		if len(l.Packages)+l.Rejected > MaxLangRows {
			t.Fatal("too many rows")
		}
		for _, p := range l.Packages {
			name := rePyName
			switch p.Ecosystem {
			case EcoNPM:
				name = reNpmName
			case EcoComposer:
				name = reComposerName
			case EcoCargo:
				name = reCargoName
			case EcoGolang:
				name = reGoName
			case EcoMaven:
				name = reMavenName
			case EcoPyPI:
			default:
				t.Fatalf("invalid ecosystem accepted: %+v", p)
			}
			if p.IsUnparsed() {
				name = reUnparsed
			}
			if !match(name, p.Name) || !(match(reLangVer, p.Version) || ((p.Ecosystem == EcoComposer || p.IsUnparsed()) && p.Version == VersionUnknown)) || !match(rePath, p.Path) || p.Count < 1 {
				t.Fatalf("invalid item accepted: %+v", p)
			}
		}
	})
}

func FuzzParseReboot(f *testing.F) {
	f.Add("0")
	f.Add("1\n")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseReboot(s)
		if err == nil && v != (len(s) > 0 && containsOne(s)) {
			t.Fatalf("inconsistent result for %q", s)
		}
	})
}

func containsOne(s string) bool {
	for _, c := range s {
		if c == '1' {
			return true
		}
	}
	return false
}
