package inventory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const langHead = "#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t0\n"

func TestParseLang(t *testing.T) {
	in := langHead +
		"pypi\trequests\t2.25.1\t/home/u/venv/lib/python3.11/site-packages/requests-2.25.1.dist-info/METADATA\t2\n" +
		"npm\t@babel/traverse\t7.20.0\t/opt/app/node_modules/@babel/traverse/package.json\t1\n" +
		"npm\tlodash\t4.17.20\t/opt/app/node_modules/lodash/package.json\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 3 || l.Rejected != 0 || l.Truncated {
		t.Fatalf("got %+v", l)
	}
	if !l.GeneratedAt.Equal(time.Date(2026, 11, 8, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("generated %v", l.GeneratedAt)
	}
	if p := l.Packages[0]; p.Ecosystem != "pypi" || p.Name != "requests" || p.Count != 2 {
		t.Fatalf("got %+v", p)
	}
}

func TestParseLangEmptyAndTruncated(t *testing.T) {
	l, err := ParseLang("#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t1")
	if err != nil || len(l.Packages) != 0 || !l.Truncated {
		t.Fatalf("got %+v, %v", l, err)
	}
}

func TestParseLangRejectsBadRows(t *testing.T) {
	in := langHead +
		"nuget\trails\t1.0\t/x\t1\n" + // unknown ecosystem
		"pypi\tbad name\t1.0\t/x\t1\n" +
		"pypi\t@scope/x\t1.0\t/x\t1\n" + // scope only valid for npm
		"npm\tx\t1.0 beta\t/x\t1\n" +
		"npm\tx\t1.0\trelative/path\t1\n" +
		"npm\tx\t1.0\t/x\t0\n" +
		"npm\tx\t1.0\t/x\tmany\n" +
		"npm\tx\t1.0\t/x\n" +
		"npm\tgood\t1.0\t/x\t1\n" +
		"npm\tgood\t1.0\t/y\t1\n" // duplicate key
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 1 || l.Rejected != 9 {
		t.Fatalf("got %d packages, %d rejected", len(l.Packages), l.Rejected)
	}
}

func TestParseLangLongPnpmPath(t *testing.T) {
	name := "@babel/plugin-bugfix-safari-id-destructuring-collision-in-function-expression"
	pnpm := "/opt/jellyseerr/jellyseerr/jellyseerr/node_modules/.pnpm/@babel+plugin-bugfix-safari-id-destructuring-collision-in-function-expression@7.24.7_@babel+core@7.24.7/node_modules/" + name + "/package.json"
	tooLong := "/" + strings.Repeat("a", 1024)
	l, err := ParseLang(langHead +
		"npm\t" + name + "\t7.24.7\t" + pnpm + "\t2\n" +
		"npm\tx\t1.0\t" + tooLong + "\t1\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(pnpm) <= 255 || len(l.Packages) != 1 || l.Rejected != 1 {
		t.Fatalf("path len %d: got %d packages, %d rejected", len(pnpm), len(l.Packages), l.Rejected)
	}
}

func TestParseLangHeaderErrors(t *testing.T) {
	for _, s := range []string{
		"",
		"#pw-v1 dpkg\n@generated\t2026-11-08T03:00:00Z\n@truncated\t0\n",
		"#pw-v1 lang\n",
		"#pw-v1 lang\n@truncated\t0\n@generated\t2026-11-08T03:00:00Z\n",
		"#pw-v1 lang\n@generated\tyesterday\n@truncated\t0\n",
		"#pw-v1 lang\n@generated\t2026-11-08T03:00:00Z\n@truncated\t2\n",
	} {
		if _, err := ParseLang(s); !errors.Is(err, ErrBadHeader) {
			t.Errorf("%q: want ErrBadHeader, got %v", s, err)
		}
	}
}

func TestParseLangLimits(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(langHead)
	for i := 0; i <= MaxLangRows; i++ {
		sb.WriteString("bogus\n")
	}
	if _, err := ParseLang(sb.String()); !errors.Is(err, ErrTooManyRows) {
		t.Fatalf("want ErrTooManyRows, got %v", err)
	}
	if _, err := ParseLang(langHead + strings.Repeat("x", MaxValueBytes)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestParseLangComposer(t *testing.T) {
	in := langHead +
		"composer\tglpi/glpi\t10.0.10\t/var/www/glpi/vendor/composer/installed.php\t1\n" +
		"composer\tmonolog/monolog\t2.8.0\t/var/www/glpi/vendor/composer/installed.json\t1\n" +
		"composer\tacme/shop\tunknown\t/var/www/app/vendor/composer/installed.php\t1\n" + // detected, no usable version
		"composer\tmonolog\t1.0\t/x\t1\n" + // no vendor
		"composer\tAcme/Shop\t1.0\t/x\t1\n" + // not lowercase
		"composer\tacme/a b\t1.0\t/x\t1\n" +
		"composer\tacme/x\tdev-main\t/x\t1\n" + // dev versions are filtered on the host
		"pypi\tfoo/bar\t1.0\t/x\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 3 || l.Rejected != 5 {
		t.Fatalf("got %d packages, %d rejected: %+v", len(l.Packages), l.Rejected, l.Packages)
	}
	if !l.Packages[0].Matchable() || l.Packages[2].Matchable() || l.Packages[2].Version != VersionUnknown {
		t.Fatalf("matchable: %+v", l.Packages)
	}
}

// An application and a library of the same name and version on different paths
// are two rows; the role follows the metadata file, not the name.
func TestParseLangRoles(t *testing.T) {
	in := "#pw-v1 lang\n@generated\t2026-11-08T03:12:45Z\n@truncated\t0\n" +
		"composer\tacme/lib\t1.0.0\t/var/www/a/vendor/composer/installed.php\t1\n" +
		"composer\tacme/lib\t1.0.0\t/var/www/b/vendor/composer/installed.json\t1\n" +
		"composer\tacme/lib\t1.0.0\t/var/www/c/vendor/composer/installed.json\t1\n"
	l, err := ParseLang(in)
	if err != nil || len(l.Packages) != 2 || l.Rejected != 1 || !l.Packages[0].IsApp() || l.Packages[1].IsApp() {
		t.Errorf("%+v %v", l, err)
	}
}

// A rejected row does not claim its key: the valid row with the same name and version is kept.
func TestParseLangRejectedRowDoesNotShadowValidRow(t *testing.T) {
	l, err := ParseLang(langHead + "npm\tx\t1.0\trelative/path\t1\nnpm\tx\t1.0\t/x\t1\n")
	if err != nil || len(l.Packages) != 1 || l.Rejected != 1 {
		t.Fatalf("%+v %v", l, err)
	}
}

// "@unreadable <path>" lines (a path the scanner could not read) are no rows and no rejected lines.
func TestParseLangUnreadable(t *testing.T) {
	in := langHead + "@unreadable /root\n" +
		"npm\tlodash\t4.17.20\t/opt/app/node_modules/lodash/package.json\t1\n" +
		"@unreadable /home/u/private\n@unreadable not-absolute\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 1 || l.Rejected != 0 || len(l.Unreadable) != 2 || l.Unreadable[0] != "/root" || !l.Truncated {
		t.Fatalf("%+v", l) // the invalid marker line marks the list as incomplete
	}
}
