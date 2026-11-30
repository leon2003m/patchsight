// Package advisory reads the published security advisories of GitHub
// repositories that an admin mapped to detected applications, and matches them
// against the installed versions.
//
// The mapping in the config is the only confirmation that a repository belongs
// to an application: nothing here guesses a repository. All advisory text is
// untrusted data; it is stored and shown escaped, and only https://github.com/
// URLs are ever rendered as links.
package advisory

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	// reAppName is the composer root package name pattern of docs/ZABBIX-KEYS.md.
	reAppName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$`)
	// reRepo is owner/name as GitHub allows it. It is the only value from the
	// config that is placed into a URL path.
	reRepo = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)
)

// MaxApps bounds the mapping (one request per repository and interval).
const MaxApps = 100

// App maps a detected composer root package to its GitHub repository.
type App struct {
	Name string // composer name as detected, e.g. glpi/glpi
	Repo string // owner/name on GitHub
}

// ValidAppName reports whether s is a composer package name.
func ValidAppName(s string) bool { return reAppName.MatchString(s) }

// ValidRepo reports whether s is a GitHub owner/name.
func ValidRepo(s string) bool {
	if !reRepo.MatchString(s) {
		return false
	}
	_, name, _ := strings.Cut(s, "/")
	return name != "." && name != ".." && !strings.HasSuffix(name, ".git")
}

// ValidateApps checks the mapping strictly: valid names and repositories, no
// duplicate application names, not empty, not more than MaxApps.
func ValidateApps(apps []App) error {
	if len(apps) == 0 {
		return errors.New("at least one [[advisories.app]] is required")
	}
	if len(apps) > MaxApps {
		return fmt.Errorf("at most %d [[advisories.app]] entries", MaxApps)
	}
	seen := map[string]bool{}
	for i, a := range apps {
		if !ValidAppName(a.Name) {
			return fmt.Errorf("advisories.app[%d].name must be a composer package name (vendor/name, lower case)", i)
		}
		if !ValidRepo(a.Repo) {
			return fmt.Errorf("advisories.app[%d].repo must be a GitHub owner/name", i)
		}
		if seen[a.Name] {
			return fmt.Errorf("advisories.app[%d]: duplicate application %q", i, a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}
