// Package config loads and validates the TOML configuration. Secrets are never
// in the config: it only holds the paths of files that contain them.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"patchsight/internal/advisory"
	"patchsight/internal/images"
	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/vuln"
)

// Config is the full configuration.
type Config struct {
	// Notes lists legacy fallbacks chosen while applying defaults (for the start-up log); never read from the file.
	Notes []string `toml:"-"`

	Listen           string `toml:"listen"` // "127.0.0.1:8080" or "unix:/run/patchsight/web.sock"
	AllowNonLoopback bool   `toml:"allow_nonloopback"`
	// StatusListen serves only GET /api/v1/status (numbers per host) for
	// Zabbix. Empty disables it. It has NO authentication of its own: the
	// reverse proxy must enforce Basic Auth and be the only thing that can
	// reach it (loopback/unix socket, or a firewall with status_allow_nonloopback).
	StatusListen           string `toml:"status_listen"`
	StatusAllowNonLoopback bool   `toml:"status_allow_nonloopback"`
	PublicURL              string `toml:"public_url"` // e.g. https://patchsight.example; used for the Origin check
	CookieSecure           bool   `toml:"cookie_secure"`
	// LogoutURL is the target of the "Log out" link in the header. Default
	// "/oauth2/sign_out" (oauth2-proxy). A relative path or an https:// URL.
	LogoutURL   string `toml:"logout_url"`
	AdminGroup  string `toml:"admin_group"`
	ViewerGroup string `toml:"viewer_group"`

	DBPath         string `toml:"db_path"`
	KillSwitchPath string `toml:"kill_switch_path"`
	// AuditKeyFile (optional) holds the key of the audit log's HMAC chain, at
	// least 32 bytes. Empty = the chain is plain SHA-256, which a database
	// writer can recompute; PatchSight reports that state.
	AuditKeyFile    string `toml:"audit_key_file"`
	MaxTasksPerHour int    `toml:"max_tasks_per_hour"`
	// MaxTasksPerHourPerTenant caps one tenant's task starts (0 = half of
	// max_tasks_per_hour, at least 1, when [[tenant]] blocks exist; no extra cap without tenants).
	MaxTasksPerHourPerTenant int `toml:"max_tasks_per_hour_per_tenant"`

	// Tenants are the optional [[tenant]] blocks (docs/TENANTS.md). Without any,
	// the implicit tenant "default" covers every collected host.
	Tenants []Tenant `toml:"tenant"`

	// AssetsFile (optional) is a TOML file with [[asset]] blocks: external
	// assets that PatchSight tracks without an inventory. Empty = feature off.
	AssetsFile string `toml:"assets_file"`
	// Assets are the validated blocks of AssetsFile (filled by Load).
	Assets []Asset `toml:"-"`

	Zabbix    Zabbix    `toml:"zabbix"`
	Semaphore Semaphore `toml:"semaphore"`
	// UpdateCoverage flags hosts the automatic update job does not cover. Off by default.
	UpdateCoverage UpdateCoverage `toml:"update_coverage"`
	Trivy          Trivy          `toml:"trivy"`
	// PlaybookRepo lets PatchSight read the playbook repository (read only) to
	// suggest playbooks for the problems it shows. Off by default.
	PlaybookRepo PlaybookRepo `toml:"playbook_repo"`
	Images       Images       `toml:"images"`
	LLM          LLM          `toml:"llm"`
	Notify       Notify       `toml:"notify"`
	// Advisories maps detected applications to the GitHub repository whose
	// published security advisories apply to them.
	Advisories Advisories `toml:"advisories"`
	// Diagnostics is the optional log snapshot for development and evaluation
	// installs. Off by default.
	Diagnostics Diagnostics `toml:"diagnostics"`
	// Assessment configures the contextual assessment (docs/ASSESSMENT.md).
	Assessment Assessment `toml:"assessment"`
	// MCP is the optional agent API (docs/MCP.md). Off by default.
	MCP MCP `toml:"mcp"`
	// Exploit configures the exploitability feeds (CISA KEV, EPSS) that feed the
	// proposal ranking (docs/MCP.md). Off by default.
	Exploit Exploit `toml:"exploit"`
	// Vendor configures the vendor verdict feeds (Debian security tracker, Red Hat
	// Security Data API): what the distribution says about a CVE, shown next to findings.
	Vendor Vendor `toml:"vendor"`
	// Inventory tunes how the collected inventory shapes the findings. Off by default.
	Inventory Inventory `toml:"inventory"`
	// VEX trusts maintainer-published VEX statements for container images
	// (docs/MAINTAINER-VEX.md). Off by default.
	VEX VEX `toml:"vex"`
	// NVD configures the NVD CVE API 2.0 feed of the external assets
	// (docs/EXTERNAL-ASSETS.md). Off when url is empty.
	NVD NVD `toml:"nvd"`
	// CSAF and CSAFProviders configure the vendor CSAF 2.0 advisory feeds of
	// the external assets. Off unless a [[csaf_provider]] is set: then no
	// request is made at all.
	CSAF          CSAF           `toml:"csaf"`
	CSAFProviders []CSAFProvider `toml:"csaf_provider"`
	// Chatbot lets the Matrix bot answer CVE questions in its rooms (docs/RUNBOOK.md). Off by default.
	Chatbot Chatbot `toml:"chatbot"`
	// History is the patch history (docs/HISTORY-DESIGN.md). Off by default.
	History History `toml:"history"`
	// Exposure points at the generated exposure.toml (host exposure levels).
	Exposure Exposure `toml:"exposure"`
}

// Chatbot is the [chatbot] section: the Matrix bot answers messages with a CVE
// id in its rooms, read-only. It reuses the homeserver, token_file and
// allow_http of [notify.matrix] and answers in the Matrix rooms of [notify].
type Chatbot struct {
	Enabled bool `toml:"enabled"`
	// AllowedSenders are the Matrix user ids whose messages are answered. Required when enabled.
	AllowedSenders []string `toml:"allowed_senders"`
	// Rooms limits the bot to some of the Matrix notify rooms (default: all of them).
	Rooms []string `toml:"rooms"`
	// StateDir is the bot's own writable directory (sync position, NVD and article cache). The bot
	// opens the PatchSight database read-only; nothing else it runs may write there.
	StateDir string `toml:"state_dir"`
	// ArticleDomains are the sites whose links the bot reads (with [llm] it also extracts products). A host matches an entry
	// when it equals it or is a subdomain; an entry may carry a path (github.com/advisories, * = one
	// segment). Empty = no link is ever fetched.
	ArticleDomains []string `toml:"article_domains"`
	// RedirectDomains are known short-link hosts (share.google, t.co, ...). Such a link is only
	// followed (https, each hop on this list or on article_domains, final target on
	// article_domains); the redirector's own page is never read. Empty = short links are
	// answered as "not on the allowlist".
	RedirectDomains []string `toml:"redirect_domains"`
}

// Exploit is the [exploit] section: two optional outbound feeds. An empty URL
// switches that feed off.
type Exploit struct {
	KEVURL    string   `toml:"kev_url"`    // CISA known-exploited-vulnerabilities JSON
	EPSSURL   string   `toml:"epss_url"`   // EPSS daily scores, csv.gz
	Refresh   Duration `toml:"refresh"`    // default 24h, 1h..168h
	AllowHTTP bool     `toml:"allow_http"` // lab only: allow http:// feed URLs
}

// Vendor is the [vendor] section: two optional outbound sources of vendor
// verdicts (will not fix, fix deferred, minor, ...). An empty URL switches that
// source off.
type Vendor struct {
	DebianURL       string   `toml:"debian_url"`        // Debian security tracker JSON
	DebianReleases  []string `toml:"debian_releases"`   // extra release names to keep (the hosts' releases are always kept)
	RedHatURL       string   `toml:"redhat_url"`        // base of the Red Hat Security Data CVE endpoint (<CVE>.json is appended)
	RedHatPerMinute int      `toml:"redhat_per_minute"` // queries per minute, default 20, 1..120
	UbuntuURL       string   `toml:"ubuntu_url"`        // base of the Ubuntu Security CVE endpoint (<CVE>.json is appended)
	UbuntuPerMinute int      `toml:"ubuntu_per_minute"` // queries per minute, default 20, 1..120
	Refresh         Duration `toml:"refresh"`           // default 24h, 1h..168h
	AllowHTTP       bool     `toml:"allow_http"`        // lab only: allow http:// URLs
}

// VEX is the [vex] section: Trivy applies VEX statements of the image or package
// maintainer ("CVE-X: not_affected") to image scans. A statement of status
// not_affected or fixed lowers the finding to the lowest priority tier and labels
// it "Maintainer says"; it is never hidden, and never lowered when the CVE is on
// CISA KEV, has an EPSS score of EPSSFloor or more, or a human assessed the
// finding. Needs [trivy] enabled and [images] registries.
type VEX struct {
	Enabled bool `toml:"enabled"`
	// Sources: "oci" (VEX attestations attached to the image, fetched from its
	// registry during the scan) and/or "repo" (VEX repositories, downloaded by
	// PatchSight into the Trivy cache every Refresh). Default both.
	Sources []string `toml:"sources"`
	// RepoURLs are the VEX repositories (default: the public VEX Hub).
	RepoURLs []string `toml:"repo_urls"`
	// Refresh is how often the repositories are downloaded, 1h..168h, default 24h.
	Refresh Duration `toml:"refresh"`
	// EPSSFloor: EPSS score (0..1) from which VEX never lowers a finding, default 0.10.
	EPSSFloor float64 `toml:"epss_floor"`
	// AllowHTTP: lab only: http:// repository URLs.
	AllowHTTP bool `toml:"allow_http"`
}

// NVD is the [nvd] section: where the external assets' NVD data comes from.
// There is no default URL: production points at an internal mirror (the VM has
// no internet). The KEV catalogue is not configured here; it is the [exploit]
// kev_url (one download, one home).
type NVD struct {
	URL        string   `toml:"url"`          // NVD CVE API 2.0 base URL, for example https://nvd.example/rest/json/cves/2.0
	APIKeyFile string   `toml:"api_key_file"` // optional; raises the NVD rate limit
	Refresh    Duration `toml:"refresh"`      // default 24h, 1h..168h
	AllowHTTP  bool     `toml:"allow_http"`   // lab only: allow an http:// URL
}

// Bounds of [[csaf_provider]] max_age_days.
const (
	CSAFDefaultWindowDays = 365
	csafMinWindowDays     = 30
	csafMaxWindowDays     = 1825
)

// CSAF is the [csaf] section: settings shared by all [[csaf_provider]] blocks.
type CSAF struct {
	Refresh   Duration `toml:"refresh"`    // default 24h, 1h..168h
	AllowHTTP bool     `toml:"allow_http"` // lab only: allow http:// URLs
}

// CSAFProvider is one [[csaf_provider]] block: a vendor that publishes CSAF 2.0
// advisories. Assets name it in their csaf list.
type CSAFProvider struct {
	Name string `toml:"name"` // [a-z0-9-]{1,32}, unique
	// URL is the provider-metadata.json URL of the vendor (https).
	URL string `toml:"url"`
	// MirrorURL, when set, is fetched instead of URL, and every document
	// URL the metadata names is re-based onto the mirror's host (the vendor is
	// then never contacted). Infra mirrors external feeds this way.
	MirrorURL string `toml:"mirror_url"`
	// MaxAgeDays: only documents changed within this many days are read.
	MaxAgeDays int `toml:"max_age_days"` // default 365, 30..1825
}

// Bounds of [exploit].
const (
	ExploitDefaultRefresh = 24 * time.Hour
	ExploitMinRefresh     = time.Hour
	ExploitMaxRefresh     = 168 * time.Hour
)

// Exposure is the [exposure] section.
type Exposure struct {
	File string `toml:"file"` // path of exposure.toml; empty = off (every host "unknown")
}

// MCP configures the MCP listener. It serves only POST /mcp, has NO token
// verification of its own and must be reachable only through a bearer-only
// oauth2-proxy (loopback or unix socket, or a firewall with allow_nonloopback).
type MCP struct {
	Enabled          bool     `toml:"enabled"`
	Listen           string   `toml:"listen"` // "unix:/run/pw/mcp.sock" or a loopback "127.0.0.1:8082"
	AllowNonLoopback bool     `toml:"allow_nonloopback"`
	AllowedOrigins   []string `toml:"allowed_origins"` // browser origins allowed to call it; MCP clients send none
}

// Assessment is the [assessment] section.
type Assessment struct {
	// DefaultExpiry is how long a not_affected assessment (and the facts recorded
	// with it) holds when the admin gives no expiry. Default 90 days, minimum 24h,
	// maximum 365 days.
	DefaultExpiry Duration `toml:"default_expiry"`
}

// Bounds of [assessment].
const (
	AssessDefaultExpiry = 90 * 24 * time.Hour
	AssessMinExpiry     = 24 * time.Hour
	AssessMaxExpiry     = 365 * 24 * time.Hour
)

// DefaultTenantID is the id of the implicit tenant that exists when the config
// has no [[tenant]] block. It is reserved: a [[tenant]] block cannot use it.
const DefaultTenantID = "default"

// DefaultSourceID is the only inventory source of model A: the [zabbix] section.
const DefaultSourceID = "default"

// Tenant is one [[tenant]] block. A host belongs to the tenant when one of its
// Zabbix host groups is in HostGroups. ViewerGroup, AdminGroup and Notify are
// read from step 2 and 3 of the build order on; they are accepted now.
type Tenant struct {
	ID          string   `toml:"id"` // [a-z0-9-]{1,32}
	Name        string   `toml:"name"`
	Source      string   `toml:"source"` // inventory source, "default" (= [zabbix]) or empty
	HostGroups  []string `toml:"host_groups"`
	ViewerGroup string   `toml:"viewer_group"`
	AdminGroup  string   `toml:"admin_group"`
	Notify      []string `toml:"notify"`
}

var tenantIDRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Defaults of the scanner and of `patchsight trivy-db-refresh`: one home, so
// the scanner reads the cache that the refresh writes (the image's data volume).
const (
	DefaultTrivyBinary   = "trivy" // name found in PATH
	DefaultTrivyCacheDir = "/data/trivy-cache"
)

// EffectiveTenants returns the configured tenants, or the implicit "default"
// tenant when there is no [[tenant]] block. The implicit tenant has no host
// group list: it takes every host in the collected scope (zabbix.host_groups).
func (c *Config) EffectiveTenants() []Tenant {
	if len(c.Tenants) > 0 {
		return c.Tenants
	}
	return []Tenant{{ID: DefaultTenantID, Name: DefaultTenantID, Source: DefaultSourceID,
		ViewerGroup: c.ViewerGroup, AdminGroup: c.AdminGroup}}
}

func (c *Config) validateTenants() error {
	seen := map[string]bool{}
	for i, t := range c.Tenants {
		where := fmt.Sprintf("config: tenant #%d", i+1)
		if t.ID != "" {
			where = fmt.Sprintf("config: tenant %q", t.ID)
		}
		if !tenantIDRe.MatchString(t.ID) {
			return fmt.Errorf("%s: id must match [a-z0-9-]{1,32}", where)
		}
		if t.ID == DefaultTenantID {
			return fmt.Errorf("%s: the id %q is reserved for the implicit tenant that exists when there is no [[tenant]] block", where, DefaultTenantID)
		}
		if seen[t.ID] {
			return fmt.Errorf("%s: id is used twice", where)
		}
		seen[t.ID] = true
		if t.Source != "" && t.Source != DefaultSourceID {
			return fmt.Errorf("%s: source %q is unknown (only %q exists)", where, t.Source, DefaultSourceID)
		}
		if len(t.HostGroups) == 0 {
			return fmt.Errorf("%s: host_groups is required (a tenant without host groups would never get a host)", where)
		}
		for _, g := range t.HostGroups {
			if strings.TrimSpace(g) == "" || strings.ContainsAny(g, "\x00\r\n") {
				return fmt.Errorf("%s: host_groups contains an empty or invalid name", where)
			}
		}
	}
	return nil
}

// Diagnostics configures the optional diagnostics snapshot: a periodic dump of
// inventory, coverage, findings and proposals to the log, for installs whose
// developers can read the logs but have no shell. It writes host names,
// package names, CVE ids and error texts to the log, so it is for development
// and evaluation installs only. It never logs secrets, tokens or user names.
type Diagnostics struct {
	LogSnapshot        bool     `toml:"log_snapshot"`          // default false
	Interval           Duration `toml:"interval"`              // default 6h, minimum 10m
	MaxFindingsPerHost int      `toml:"max_findings_per_host"` // default 50, maximum 500
}

// Bounds of [diagnostics].
const (
	DiagMinInterval        = 10 * time.Minute
	DiagDefaultInterval    = 6 * time.Hour
	DiagDefaultMaxFindings = 50
	DiagMaxFindingsLimit   = 500
)

// Advisories configures the GitHub repository advisory source. The App list
// is the admin's confirmation that a repository belongs to an application;
// PatchSight never guesses one. Off by default.
type Advisories struct {
	Enabled   bool     `toml:"enabled"`
	Interval  Duration `toml:"interval"`   // fetch every mapped repository at most this often
	TokenFile string   `toml:"token_file"` // optional GitHub token (raises the rate limit); anonymous if empty
	Apps      []App    `toml:"app"`

	// DetectRepos suggests the GitHub repository of detected applications that
	// have no mapping. Every suggestion is verified deterministically and counts
	// for nothing until an admin confirms it in the UI. Packagist additionally
	// looks the composer name up at repo.packagist.org (the names leave the
	// network). UpdateCheck reads the latest release of every mapped repository
	// and shows/announces "update available" notices (not security findings).
	// All off by default.
	DetectRepos  bool     `toml:"detect_repos"`
	Packagist    bool     `toml:"packagist"`
	UpdateCheck  bool     `toml:"update_check"`
	RepoInterval Duration `toml:"repo_interval"` // between two detection runs per application and two release checks per repository
	DetectBatch  int      `toml:"detect_batch"`  // applications examined per minute-round (each costs a few GitHub requests)
}

// Bounds of the repository detection and update check.
const (
	RepoIntervalMin     = time.Hour
	RepoIntervalMax     = 30 * 24 * time.Hour
	RepoIntervalDefault = 24 * time.Hour
	DetectBatchMax      = 20
	DetectBatchDefault  = 3
)

// App is one [[advisories.app]] entry.
type App struct {
	Name string `toml:"name"` // composer root package as detected, e.g. glpi/glpi
	Repo string `toml:"repo"` // GitHub owner/name
}

// AdvisoryApps returns the mapping in the advisory package's type.
func (a Advisories) AdvisoryApps() []advisory.App {
	out := make([]advisory.App, len(a.Apps))
	for i, x := range a.Apps {
		out[i] = advisory.App{Name: x.Name, Repo: x.Repo}
	}
	return out
}

// Notify configures informational messages with a link into the web UI.
// Notifications never approve anything. Secrets are file paths only.
type Notify struct {
	Enabled   bool     `toml:"enabled"`
	AllowHTTP bool     `toml:"allow_http"` // lab only: allow http:// for public_url, webhook and homeserver
	Timeout   Duration `toml:"timeout"`

	RocketChat struct {
		WebhookFile string `toml:"webhook_file"` // file with the incoming webhook URL (it contains a token)
	} `toml:"rocketchat"`
	Matrix struct {
		Homeserver string `toml:"homeserver"` // https://matrix.example
		RoomID     string `toml:"room_id"`    // !abc:matrix.example
		TokenFile  string `toml:"token_file"` // bot access token
	} `toml:"matrix"`
	// Targets are named extra targets for tenants ([[notify.target]]); the two
	// sections above stay the global (operator) targets.
	Targets []NotifyTarget `toml:"target"`
}

// NotifyTarget is one [[notify.target]] block, referenced by name from
// [[tenant]].notify. It has the same fields and checks as the global sections.
type NotifyTarget struct {
	Name        string `toml:"name"`         // unique, [a-z0-9:-]{1,64}; not "rocketchat" or "matrix"
	Kind        string `toml:"kind"`         // rocketchat | matrix
	WebhookFile string `toml:"webhook_file"` // rocketchat
	Homeserver  string `toml:"homeserver"`   // matrix
	RoomID      string `toml:"room_id"`      // matrix
	TokenFile   string `toml:"token_file"`   // matrix
}

var notifyTargetNameRe = regexp.MustCompile(`^[a-z0-9:-]{1,64}$`)

// LLM configures the optional local AI (OpenAI-compatible endpoint). It only
// adds display text; PatchSight works fully without it.
type LLM struct {
	Enabled    bool     `toml:"enabled"`
	URL        string   `toml:"url"`          // base URL, e.g. http://127.0.0.1:8086
	Model      string   `toml:"model"`        // model name sent in the request
	APIKeyFile string   `toml:"api_key_file"` // optional; file with the API key
	Timeout    Duration `toml:"timeout"`      // per request
	// MaxRequestsPerHour is a hard cap for ALL LLM requests of one process (default 30).
	MaxRequestsPerHour int `toml:"max_requests_per_hour"`
	// QuietHours "HH:MM-HH:MM" (may wrap midnight): no background LLM requests then.
	QuietHours string `toml:"quiet_hours"`
	TimeZone   string `toml:"time_zone"` // IANA name for quiet_hours, default UTC
}

// Trivy configures CVE matching of host OS packages. The vulnerability DB in
// CacheDir is updated outside PatchSight; scans never use the network.
type Trivy struct {
	Enabled      bool     `toml:"enabled"`
	Binary       string   `toml:"binary"`        // path or name found in PATH
	CacheDir     string   `toml:"cache_dir"`     // contains db/trivy.db
	ScanInterval Duration `toml:"scan_interval"` // rescan every host at least this often
	Timeout      Duration `toml:"timeout"`       // per scan
	// ParkNoFixDays: a finding without a fix that was first seen more than this many
	// days ago is "parked": it leaves the default /vulns list and the open counts of
	// the host list, the host page and the overview, and is listed under fix=parked.
	// Default 30; 0 switches parking off. Nothing else changes (status API totals,
	// chat notifications, proposals).
	ParkNoFixDays *int `toml:"park_no_fix_days"`
}

// Inventory is the [inventory] section.
type Inventory struct {
	// ThirdPartyRepos: a finding without a fix in a package from a third-party apt
	// repository (the distro tracker describes the distro build, not this package)
	// moves to the plan tier unless it is on CISA KEV, has an EPSS score of at least
	// [vex] epss_floor or was assessed by a human. Off: only the label and filter.
	ThirdPartyRepos bool `toml:"third_party_repos"`
}

// Parking bounds of [trivy] park_no_fix_days.
const (
	DefaultParkNoFixDays = 30
	MaxParkNoFixDays     = 3650
)

// ParkDays is the effective number of days after which a finding without a fix is parked.
func (t Trivy) ParkDays() int {
	if t.ParkNoFixDays == nil {
		return DefaultParkNoFixDays
	}
	return *t.ParkNoFixDays
}

// Images configures CVE scanning of running container images (visibility
// only). Trivy pulls the image by digest from the registry; only registries in
// the allowlist are ever contacted. Empty Registries = container scanning off.
type Images struct {
	Registries   []string `toml:"registries"`    // host or host:port, lower case, e.g. "harbor.example:443"
	Username     string   `toml:"username"`      // optional registry account (pull only)
	PasswordFile string   `toml:"password_file"` // file with its password; required with username
	AllowHTTP    bool     `toml:"allow_http"`    // lab only: plain-http registry (skips TLS verification)
	// CredentialRegistry is the one registry the account above belongs to; the
	// credential is sent only there. Default: the first entry of registries.
	CredentialRegistry string `toml:"credential_registry"`
	// Proxies maps an upstream registry that is not allowed to a pull-through
	// proxy-cache prefix on an allowed registry, e.g. "ghcr.io" =
	// "harbor.example/ghcr-proxy". Such images are scanned by digest through
	// the proxy. Empty = no proxying.
	Proxies map[string]string `toml:"proxies"`
}

// Zabbix configures the inventory source.
type Zabbix struct {
	URL          string   `toml:"url"` // empty disables polling
	TokenFile    string   `toml:"token_file"`
	Timeout      Duration `toml:"timeout"`
	PollInterval Duration `toml:"poll_interval"`
	HostGroups   []string `toml:"host_groups"` // empty = every host the token can see
	// ExcludeHostGroups: a host in any of these Zabbix groups is skipped completely, also when it
	// is in host_groups (no inventory, no "without PatchSight items" entry, no count).
	ExcludeHostGroups []string `toml:"exclude_host_groups"`
	AllowHTTP         bool     `toml:"allow_http"` // lab only: allow an http:// url (the token travels in clear text)
}

// Semaphore configures task starting.
type Semaphore struct {
	// Enabled false (the default) is analysis-only: no approve route or UI,
	// no task is started, no secret is read. URL alone is then only shown as
	// a link to Semaphore.
	Enabled bool   `toml:"enabled"`
	URL     string `toml:"url"`
	// AllowHTTP is a lab-only override that permits an http:// url.
	AllowHTTP bool `toml:"allow_http"`
	// StatusTokenFile holds a guest-role API token, used only to read task
	// status. There is deliberately no token able to create tasks.
	StatusTokenFile string              `toml:"status_token_file"`
	ProjectID       int                 `toml:"project_id"`
	Stacks          []string            `toml:"stacks"`
	Templates       map[string]Template `toml:"templates"`
}

// UpdateCoverage configures the "is this host reached by the automatic update
// job" check. It reads the update template and its inventory from the
// [semaphore] project with the read-only status token.
type UpdateCoverage struct {
	Enabled bool `toml:"enabled"`
	// TemplateID is the id of the Semaphore template that runs the OS update.
	TemplateID int `toml:"template_id"`
	// FileURL is the URL template for inventories kept in a repository ("file"
	// type); "{path}" is replaced by the inventory's path. Optional.
	FileURL string `toml:"file_url"`
	// FileTokenFile (optional) holds a read token sent as "Authorization: token ...".
	FileTokenFile string `toml:"file_token_file"`
	// AllowHTTP is a lab-only override that permits an http:// file_url.
	AllowHTTP bool `toml:"allow_http"`
	// Refresh is how often the check reruns (default 1h, 5m..24h).
	Refresh Duration `toml:"refresh"`
	// Ignore lists host names that are left out of the check (e.g. hosts that
	// are patched by other means).
	Ignore []string `toml:"ignore"`
}

// PlaybookRepo configures the read-only reading of a Forgejo/Gitea playbook
// repository (docs/PLAYBOOK-CHECK.md, "Repo recommendations").
type PlaybookRepo struct {
	Enabled bool `toml:"enabled"`
	// APIURL is the Forgejo/Gitea base URL (https; http only with AllowHTTP).
	APIURL string `toml:"api_url"`
	// Repo is "owner/name".
	Repo   string `toml:"repo"`
	Branch string `toml:"branch"` // default main
	Dir    string `toml:"dir"`    // default playbooks
	// TokenFile (optional) holds a read token sent as "Authorization: token ...".
	TokenFile string `toml:"token_file"`
	// AllowHTTP is a lab-only override that permits an http:// api_url.
	AllowHTTP bool `toml:"allow_http"`
	// Refresh is how often the repository is read again (default 1h, 5m..24h).
	Refresh Duration `toml:"refresh"`
}

// Template is one allowlisted Semaphore template.
type Template struct {
	Alias          string   `toml:"alias"`            // Semaphore integration alias
	HMACSecretFile string   `toml:"hmac_secret_file"` // file with the integration's HMAC secret
	AllowedVars    []string `toml:"allowed_vars"`
	// Playbook check catalog (docs/PLAYBOOK-CHECK.md). Either all three are
	// set or none: Fixes is the kind of fix (os_update, stack_update,
	// disable_service, ip_limit), SemaphoreTemplateID the template's id in the
	// Semaphore project, Playbook the path the template must run.
	Fixes               string `toml:"fixes"`
	SemaphoreTemplateID int    `toml:"semaphore_template_id"`
	Playbook            string `toml:"playbook"`
}

// Duration is a time.Duration that decodes from a string like "10s".
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

// Default and legacy locations. The legacy values are the names from before the rename to PatchSight
// (legacy name, remove after migration); they are only used when the new file does not exist.
const (
	DefaultConfigPath = "/etc/patchsight/config.toml"
	LegacyConfigPath  = "/etc/patchwarden/config.toml"
	DefaultDBPath     = "data/patchsight.db"
	LegacyDBPath      = "data/patchwarden.db"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ResolvePath returns the config file to read. The default path /etc/patchsight/config.toml falls
// back to /etc/patchwarden/config.toml when it does not exist and the old one does; any other path
// is returned unchanged. note is non-empty when the legacy file was chosen (log it).
func ResolvePath(path string) (resolved, note string) {
	if path == DefaultConfigPath && !fileExists(path) && fileExists(LegacyConfigPath) {
		return LegacyConfigPath, "config " + DefaultConfigPath + " not found: using the legacy " + LegacyConfigPath + " (move it to finish the migration)"
	}
	return path, ""
}

// Load reads, decodes (rejecting unknown keys), applies defaults and validates.
func Load(path string) (*Config, error) {
	// Secure cookies unless the config explicitly opts out (plain-http lab).
	c := Config{CookieSecure: true}
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("config: unknown keys: %v", u)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.AssetsFile != "" {
		var ids []string
		for _, t := range c.EffectiveTenants() {
			ids = append(ids, t.ID)
		}
		if c.Assets, err = LoadAssets(c.AssetsFile, ids, len(c.Tenants) > 0); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.LogoutURL == "" {
		c.LogoutURL = "/oauth2/sign_out"
	}
	if c.AdminGroup == "" {
		c.AdminGroup = "patchsight-admin"
	}
	if c.ViewerGroup == "" {
		c.ViewerGroup = "patchsight-viewer"
	}
	if c.DBPath == "" {
		c.DBPath = DefaultDBPath
		// An existing database under the old name is kept in use (legacy name, remove after migration).
		if !fileExists(DefaultDBPath) && fileExists(LegacyDBPath) {
			c.DBPath = LegacyDBPath
			c.Notes = append(c.Notes, "db_path not set: using the existing legacy database "+LegacyDBPath+" (rename it to "+DefaultDBPath+" to finish the migration)")
		}
	}
	if c.MaxTasksPerHour == 0 {
		c.MaxTasksPerHour = 5
	}
	if c.UpdateCoverage.Refresh.Duration == 0 {
		c.UpdateCoverage.Refresh.Duration = time.Hour
	}
	if c.PlaybookRepo.Refresh.Duration == 0 {
		c.PlaybookRepo.Refresh.Duration = time.Hour
	}
	if c.PlaybookRepo.Branch == "" {
		c.PlaybookRepo.Branch = "main"
	}
	if c.PlaybookRepo.Dir == "" {
		c.PlaybookRepo.Dir = "playbooks"
	}
	if c.Trivy.Binary == "" {
		c.Trivy.Binary = DefaultTrivyBinary
	}
	if c.Trivy.CacheDir == "" {
		c.Trivy.CacheDir = DefaultTrivyCacheDir
	}
	if c.Trivy.ScanInterval.Duration == 0 {
		c.Trivy.ScanInterval.Duration = 6 * time.Hour
	}
	if c.Trivy.Timeout.Duration == 0 {
		c.Trivy.Timeout.Duration = 2 * time.Minute
	}
	if c.LLM.URL == "" {
		c.LLM.URL = "http://127.0.0.1:8086"
	}
	if c.LLM.Timeout.Duration == 0 {
		c.LLM.Timeout.Duration = 60 * time.Second
	}
	if c.LLM.MaxRequestsPerHour == 0 {
		c.LLM.MaxRequestsPerHour = 30
	}
	if c.LLM.TimeZone == "" {
		c.LLM.TimeZone = "UTC"
	}
	if c.Notify.Timeout.Duration == 0 {
		c.Notify.Timeout.Duration = 10 * time.Second
	}
	if c.Advisories.Interval.Duration == 0 {
		c.Advisories.Interval.Duration = 6 * time.Hour
	}
	if c.Advisories.RepoInterval.Duration == 0 {
		c.Advisories.RepoInterval.Duration = RepoIntervalDefault
	}
	if c.Advisories.DetectBatch == 0 {
		c.Advisories.DetectBatch = DetectBatchDefault
	}
	if c.Diagnostics.Interval.Duration == 0 {
		c.Diagnostics.Interval.Duration = DiagDefaultInterval
	}
	if c.Assessment.DefaultExpiry.Duration == 0 {
		c.Assessment.DefaultExpiry.Duration = AssessDefaultExpiry
	}
	if c.Diagnostics.MaxFindingsPerHost == 0 {
		c.Diagnostics.MaxFindingsPerHost = DiagDefaultMaxFindings
	}
	if c.NVD.Refresh.Duration == 0 {
		c.NVD.Refresh.Duration = ExploitDefaultRefresh
	}
	if c.CSAF.Refresh.Duration == 0 {
		c.CSAF.Refresh.Duration = ExploitDefaultRefresh
	}
	for i := range c.CSAFProviders {
		if c.CSAFProviders[i].MaxAgeDays == 0 {
			c.CSAFProviders[i].MaxAgeDays = CSAFDefaultWindowDays
		}
	}
	if c.Exploit.Refresh.Duration == 0 {
		c.Exploit.Refresh.Duration = ExploitDefaultRefresh
	}
	if c.Vendor.Refresh.Duration == 0 {
		c.Vendor.Refresh.Duration = ExploitDefaultRefresh
	}
	if len(c.VEX.Sources) == 0 {
		c.VEX.Sources = []string{"oci", "repo"}
	}
	if len(c.VEX.RepoURLs) == 0 {
		c.VEX.RepoURLs = []string{"https://" + "github.com/aquasecurity/vexhub"}
	}
	if c.VEX.Refresh.Duration == 0 {
		c.VEX.Refresh.Duration = ExploitDefaultRefresh
	}
	if c.VEX.EPSSFloor == 0 {
		c.VEX.EPSSFloor = 0.10
	}
	if c.Vendor.RedHatPerMinute == 0 {
		c.Vendor.RedHatPerMinute = 20
	}
	if c.Vendor.UbuntuPerMinute == 0 {
		c.Vendor.UbuntuPerMinute = 20
	}
	if c.Zabbix.Timeout.Duration == 0 {
		c.Zabbix.Timeout.Duration = 15 * time.Second
	}
	if c.Zabbix.PollInterval.Duration == 0 {
		c.Zabbix.PollInterval.Duration = 5 * time.Minute
	}
}

// checkHTTPS requires a set url to be https with a host and no credentials.
// http is only accepted with the explicit per-section allow_http override.
func checkHTTPS(section, u string, allowHTTP bool) error {
	if u == "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil || (p.Scheme != "https" && p.Scheme != "http") {
		return fmt.Errorf("config: %s.url must be an https URL without credentials", section)
	}
	if p.Scheme == "http" && !allowHTTP {
		return fmt.Errorf("config: %s.url must be https (http only with %s.allow_http = true, lab only)", section, section)
	}
	return nil
}

func (c *Config) validate() error {
	if c.KillSwitchPath == "" {
		return errors.New("config: kill_switch_path is required")
	}
	if c.StatusListen != "" && c.StatusListen == c.Listen {
		return errors.New("config: status_listen must differ from listen (the UI and the status API never share a listener)")
	}
	if !validLogoutURL(c.LogoutURL) {
		return errors.New("config: logout_url must be a path starting with / or an https:// URL")
	}
	if err := c.MCP.validate(c); err != nil {
		return err
	}
	if c.MaxTasksPerHour < 0 {
		return errors.New("config: max_tasks_per_hour must be >= 0")
	}
	if c.MaxTasksPerHourPerTenant < 0 {
		return errors.New("config: max_tasks_per_hour_per_tenant must be >= 0")
	}
	if c.Zabbix.URL != "" && c.Zabbix.TokenFile == "" {
		return errors.New("config: zabbix.token_file is required when zabbix.url is set")
	}
	for _, list := range []struct {
		key    string
		groups []string
	}{{"host_groups", c.Zabbix.HostGroups}, {"exclude_host_groups", c.Zabbix.ExcludeHostGroups}} {
		for _, g := range list.groups {
			if strings.TrimSpace(g) == "" || strings.ContainsAny(g, "\x00\r\n") {
				return fmt.Errorf("config: zabbix.%s contains an empty or invalid name", list.key)
			}
		}
	}
	if c.Semaphore.Enabled && (c.Semaphore.URL == "" || c.Semaphore.StatusTokenFile == "" || c.Semaphore.ProjectID <= 0) {
		return errors.New("config: semaphore.url, status_token_file and project_id are required when semaphore.enabled")
	}
	if err := c.validateUpdateCoverage(); err != nil {
		return err
	}
	if err := c.validatePlaybookRepo(); err != nil {
		return err
	}
	if err := checkHTTPS("zabbix", c.Zabbix.URL, c.Zabbix.AllowHTTP); err != nil {
		return err
	}
	if err := checkHTTPS("semaphore", c.Semaphore.URL, c.Semaphore.AllowHTTP); err != nil {
		return err
	}
	if err := c.validateNVD(); err != nil {
		return err
	}
	if err := c.validateCSAF(); err != nil {
		return err
	}
	if err := c.validateVendor(); err != nil {
		return err
	}
	if err := c.validateVEX(); err != nil {
		return err
	}
	if err := c.validateExploit(); err != nil {
		return err
	}
	if err := c.History.validate(); err != nil {
		return err
	}
	if d := c.Trivy.ParkDays(); d < 0 || d > MaxParkNoFixDays {
		return fmt.Errorf("config: trivy.park_no_fix_days must be between 0 (off) and %d", MaxParkNoFixDays)
	}
	if c.Trivy.Enabled {
		if c.Trivy.ScanInterval.Duration < time.Minute {
			return errors.New("config: trivy.scan_interval must be >= 1m")
		}
		if c.Trivy.Timeout.Duration < time.Second || c.Trivy.Timeout.Duration > c.Trivy.ScanInterval.Duration {
			return errors.New("config: trivy.timeout must be >= 1s and <= scan_interval")
		}
	}
	if err := c.validateTenants(); err != nil {
		return err
	}
	if c.Diagnostics.LogSnapshot && len(c.Tenants) > 0 {
		return errors.New("config: diagnostics.log_snapshot = true is not allowed with [[tenant]] blocks: the snapshot logs every tenant's hosts and CVE ids to one log")
	}
	if err := c.validateChatbot(); err != nil {
		return err
	}
	if err := c.validateNotifyTargets(); err != nil {
		return err
	}
	if err := c.validateImages(); err != nil {
		return err
	}
	if err := c.validateAdvisories(); err != nil {
		return err
	}
	if d := c.Assessment.DefaultExpiry.Duration; d < AssessMinExpiry || d > AssessMaxExpiry {
		return errors.New("config: assessment.default_expiry must be between 24h and 8760h (365 days)")
	}
	if d := c.Diagnostics; d.Interval.Duration < DiagMinInterval {
		return errors.New("config: diagnostics.interval must be >= 10m")
	} else if d.MaxFindingsPerHost < 1 || d.MaxFindingsPerHost > DiagMaxFindingsLimit {
		return fmt.Errorf("config: diagnostics.max_findings_per_host must be between 1 and %d", DiagMaxFindingsLimit)
	}
	if c.LLM.Enabled {
		if _, err := llm.NewGate(llm.GateConfig{MaxPerHour: c.LLM.MaxRequestsPerHour, QuietHours: c.LLM.QuietHours, TimeZone: c.LLM.TimeZone}, nil, nil); err != nil {
			return fmt.Errorf("config: llm.%w", err)
		}
		u, err := url.Parse(c.LLM.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return errors.New("config: llm.url must be an http(s) URL without credentials")
		}
		if c.LLM.Model == "" {
			return errors.New("config: llm.model is required when llm.enabled")
		}
		if c.LLM.Timeout.Duration < time.Second || c.LLM.Timeout.Duration > 10*time.Minute {
			return errors.New("config: llm.timeout must be between 1s and 10m")
		}
	}
	if err := c.validateNotify(); err != nil {
		return err
	}
	for name, t := range c.Semaphore.Templates {
		// alias and hmac_secret_file start a task: needed only when rollout is
		// enabled. In analysis-only mode an entry is a catalog entry.
		if (c.Semaphore.Enabled || t.Alias != "") && !semaphore.ValidAlias(t.Alias) {
			return fmt.Errorf("config: semaphore.templates.%s.alias must match ^[A-Za-z0-9_-]{8,128}$", name)
		}
		if c.Semaphore.Enabled && t.HMACSecretFile == "" {
			return fmt.Errorf("config: semaphore.templates.%s.hmac_secret_file is required", name)
		}
		if err := validateCatalog(name, t); err != nil {
			return err
		}
	}
	return nil
}

// validateCatalog checks the playbook check fields of one template.
func validateCatalog(name string, t Template) error {
	if t.Fixes == "" && t.SemaphoreTemplateID == 0 && t.Playbook == "" {
		return nil // not a catalog entry
	}
	if !playbook.ValidFixes(t.Fixes) {
		return fmt.Errorf("config: semaphore.templates.%s.fixes must be os_update, stack_update, disable_service, ip_limit, reboot or package_remove", name)
	}
	if t.SemaphoreTemplateID <= 0 {
		return fmt.Errorf("config: semaphore.templates.%s.semaphore_template_id must be > 0", name)
	}
	if !semaphore.ValidPlaybook(t.Playbook) {
		return fmt.Errorf("config: semaphore.templates.%s.playbook must be a relative path of letters, digits, . _ - / (max 200)", name)
	}
	return nil
}

// PlaybookEntries returns the catalog entries (templates with fixes,
// semaphore_template_id and playbook set), sorted by name.
func (c *Config) PlaybookEntries() []playbook.Entry {
	var out []playbook.Entry
	for n, t := range c.Semaphore.Templates {
		if t.Fixes != "" {
			out = append(out, playbook.Entry{Name: n, Fixes: t.Fixes, TemplateID: t.SemaphoreTemplateID, Playbook: t.Playbook})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// credentialRegistry is the registry the account is sent to ("" = none).
func (im Images) credentialRegistry() string {
	if im.CredentialRegistry != "" {
		return strings.ToLower(im.CredentialRegistry)
	}
	if len(im.Registries) > 0 {
		return strings.ToLower(im.Registries[0])
	}
	return ""
}

func (c *Config) validateImages() error {
	im := c.Images
	if im.CredentialRegistry != "" {
		found := false
		for _, r := range im.Registries {
			if strings.EqualFold(r, im.CredentialRegistry) {
				found = true
			}
		}
		if !found {
			return errors.New("config: images.credential_registry must be one of images.registries")
		}
	}
	if _, err := images.NewPolicyProxies(im.Registries, im.Proxies); err != nil {
		return fmt.Errorf("config: images.registries/proxies: %w", err)
	}
	if len(im.Registries) > 0 && !c.Trivy.Enabled {
		return errors.New("config: images.registries needs trivy.enabled")
	}
	if (im.Username == "") != (im.PasswordFile == "") {
		return errors.New("config: images.username and images.password_file go together")
	}
	if len(im.Username) > 256 || strings.ContainsAny(im.Username, "\x00\r\n") {
		return errors.New("config: images.username is not valid")
	}
	return nil
}

func (c *Config) validateAdvisories() error {
	a := c.Advisories
	if !a.Enabled && len(a.Apps) == 0 && !a.DetectRepos && !a.Packagist && !a.UpdateCheck {
		return nil
	}
	if a.Enabled {
		if a.Interval.Duration < time.Hour || a.Interval.Duration > 7*24*time.Hour {
			return errors.New("config: advisories.interval must be between 1h and 168h")
		}
		if strings.ContainsAny(a.TokenFile, "\x00\r\n") {
			return errors.New("config: advisories.token_file is not valid")
		}
		if a.RepoInterval.Duration < RepoIntervalMin || a.RepoInterval.Duration > RepoIntervalMax {
			return errors.New("config: advisories.repo_interval must be between 1h and 720h")
		}
		if a.DetectBatch < 1 || a.DetectBatch > DetectBatchMax {
			return fmt.Errorf("config: advisories.detect_batch must be between 1 and %d", DetectBatchMax)
		}
	} else if a.DetectRepos || a.Packagist || a.UpdateCheck {
		return errors.New("config: advisories.detect_repos, packagist and update_check need advisories.enabled = true")
	}
	if a.Packagist && !a.DetectRepos {
		return errors.New("config: advisories.packagist needs advisories.detect_repos = true")
	}
	// Confirmed mappings can come later from the UI, so an empty list is fine
	// when detection is on; otherwise there would be nothing to read.
	if len(a.Apps) == 0 && a.DetectRepos {
		return nil
	}
	if err := advisory.ValidateApps(a.AdvisoryApps()); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// ImagePolicy returns the registry allowlist (nothing allowed if unset).
func (c *Config) ImagePolicy() (*images.Policy, error) {
	return images.NewPolicyProxies(c.Images.Registries, c.Images.Proxies)
}

// ImageAuth reads the registry password file (if configured).
func (c *Config) ImageAuth() (vuln.ImageAuth, error) {
	a := vuln.ImageAuth{Username: c.Images.Username, AllowHTTP: c.Images.AllowHTTP, CredentialRegistry: c.Images.credentialRegistry()}
	if c.Images.PasswordFile != "" {
		pw, err := secret.FromFile(c.Images.PasswordFile)
		if err != nil {
			return a, fmt.Errorf("images.password_file: %w", err)
		}
		a.Password = pw
	}
	return a, nil
}

func (c *Config) validateUpdateCoverage() error {
	u := c.UpdateCoverage
	if !u.Enabled {
		return nil
	}
	if c.Semaphore.URL == "" || c.Semaphore.StatusTokenFile == "" || c.Semaphore.ProjectID <= 0 {
		return errors.New("config: update_coverage needs semaphore.url, status_token_file and project_id")
	}
	if u.TemplateID <= 0 {
		return errors.New("config: update_coverage.template_id must be > 0")
	}
	if u.Refresh.Duration < 5*time.Minute || u.Refresh.Duration > 24*time.Hour {
		return errors.New("config: update_coverage.refresh must be between 5m and 24h")
	}
	if u.FileURL != "" {
		if !strings.Contains(u.FileURL, "{path}") {
			return errors.New("config: update_coverage.file_url must contain {path}")
		}
		if err := checkHTTPS("update_coverage.file", strings.ReplaceAll(u.FileURL, "{path}", "x"), u.AllowHTTP); err != nil {
			return err
		}
	} else if u.FileTokenFile != "" {
		return errors.New("config: update_coverage.file_token_file needs file_url")
	}
	for _, h := range u.Ignore {
		if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n/") {
			return errors.New("config: update_coverage.ignore entries must be plain host names")
		}
	}
	return nil
}

func (c *Config) validatePlaybookRepo() error {
	p := c.PlaybookRepo
	if !p.Enabled {
		return nil
	}
	if p.APIURL == "" {
		return errors.New("config: playbook_repo.api_url is required")
	}
	if err := checkHTTPS("playbook_repo", p.APIURL, p.AllowHTTP); err != nil {
		return err
	}
	if u, err := url.Parse(p.APIURL); err != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: playbook_repo.api_url must not carry a query or fragment")
	}
	if !playbookrepo.ValidRepo(p.Repo) {
		return errors.New("config: playbook_repo.repo must be owner/name (letters, digits, . _ -)")
	}
	if !playbookrepo.ValidBranch(p.Branch) {
		return errors.New("config: playbook_repo.branch contains characters that are not allowed")
	}
	if !playbookrepo.ValidDir(p.Dir) {
		return errors.New("config: playbook_repo.dir must be a relative directory (letters, digits, . _ - /)")
	}
	if p.Refresh.Duration < 5*time.Minute || p.Refresh.Duration > 24*time.Hour {
		return errors.New("config: playbook_repo.refresh must be between 5m and 24h")
	}
	return nil
}

func (c *Config) validateNotify() error {
	n := c.Notify
	if !n.Enabled {
		return nil
	}
	if n.Timeout.Duration < time.Second || n.Timeout.Duration > time.Minute {
		return errors.New("config: notify.timeout must be between 1s and 1m")
	}
	if err := (notify.LinkPolicy{PublicURL: c.PublicURL, AllowHTTP: n.AllowHTTP}).Check(c.PublicURL); err != nil {
		return fmt.Errorf("config: notify requires a valid public_url: %w", err)
	}
	rc, mx := n.RocketChat.WebhookFile != "", n.Matrix
	matrixAny := mx.Homeserver != "" || mx.RoomID != "" || mx.TokenFile != ""
	if !rc && !matrixAny && len(n.Targets) == 0 {
		return errors.New("config: notify.enabled needs notify.rocketchat.webhook_file and/or notify.matrix")
	}
	if matrixAny {
		if mx.Homeserver == "" || mx.RoomID == "" || mx.TokenFile == "" {
			return errors.New("config: notify.matrix needs homeserver, room_id and token_file")
		}
		if _, err := notify.NewMatrix(mx.Homeserver, mx.RoomID, secret.New("x"), n.AllowHTTP, n.Timeout.Duration); err != nil {
			return fmt.Errorf("config: notify: %w", err)
		}
	}
	return nil
}

// validateNotifyTargets checks [[notify.target]] and [[tenant]].notify, also
// when [notify] is disabled: a wrong reference is a config error either way.
// A target is used by exactly one tenant (a shared target would put one
// tenant's findings into another tenant's channel) and an unused target is an
// error (it would silently never send).
func (c *Config) validateNotifyTargets() error {
	n := c.Notify
	targets := map[string]NotifyTarget{}
	for i, t := range n.Targets {
		where := fmt.Sprintf("config: notify.target #%d", i+1)
		if t.Name != "" {
			where = fmt.Sprintf("config: notify.target %q", t.Name)
		}
		if !notifyTargetNameRe.MatchString(t.Name) {
			return fmt.Errorf("%s: name must match [a-z0-9:-]{1,64}", where)
		}
		if t.Name == "rocketchat" || t.Name == "matrix" {
			return fmt.Errorf("%s: the names rocketchat and matrix are reserved for the global targets", where)
		}
		if _, dup := targets[t.Name]; dup {
			return fmt.Errorf("%s: name is used twice", where)
		}
		targets[t.Name] = t
		switch t.Kind {
		case "rocketchat":
			if t.WebhookFile == "" || t.Homeserver != "" || t.RoomID != "" || t.TokenFile != "" {
				return fmt.Errorf("%s: kind rocketchat needs webhook_file and nothing else", where)
			}
		case "matrix":
			if t.Homeserver == "" || t.RoomID == "" || t.TokenFile == "" || t.WebhookFile != "" {
				return fmt.Errorf("%s: kind matrix needs homeserver, room_id and token_file", where)
			}
			if _, err := notify.NewMatrix(t.Homeserver, t.RoomID, secret.New("x"), n.AllowHTTP, time.Second); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		default:
			return fmt.Errorf("%s: kind must be rocketchat or matrix", where)
		}
	}
	usedBy := map[string]string{}
	for _, tn := range c.Tenants {
		for _, name := range tn.Notify {
			if _, ok := targets[name]; !ok {
				return fmt.Errorf("config: tenant %q: notify names unknown target %q", tn.ID, name)
			}
			if other, ok := usedBy[name]; ok {
				return fmt.Errorf("config: notify target %q is used by tenants %q and %q (a target belongs to one tenant)", name, other, tn.ID)
			}
			usedBy[name] = tn.ID
		}
	}
	for name := range targets {
		if _, ok := usedBy[name]; !ok {
			return fmt.Errorf("config: notify target %q is not used by any tenant", name)
		}
	}
	return nil
}

// Notifier builds the fan-out from [notify], reading the secret files. With
// notify disabled it returns an empty Fanout whose Send does nothing.
// Example (proposal lifecycle):
//
//	n, err := cfg.Notifier()
//	...
//	err = n.Send(ctx, notify.Message{Title: "...", Link: notify.JoinLink(cfg.PublicURL, "/proposals/42"), Severity: notify.SevHigh})
func (c *Config) Notifier() (notify.Fanout, error) {
	n := c.Notify
	if !n.Enabled {
		return notify.Fanout{}, nil
	}
	f := notify.Fanout{Link: notify.LinkPolicy{PublicURL: c.PublicURL, AllowHTTP: n.AllowHTTP}}
	if n.RocketChat.WebhookFile != "" {
		rc, err := buildRocketChat(n.RocketChat.WebhookFile, n)
		if err != nil {
			return notify.Fanout{}, fmt.Errorf("notify.rocketchat: %w", err)
		}
		f.Targets = append(f.Targets, rc)
	}
	if n.Matrix.Homeserver != "" {
		mx, err := buildMatrix(n.Matrix.Homeserver, n.Matrix.RoomID, n.Matrix.TokenFile, n)
		if err != nil {
			return notify.Fanout{}, fmt.Errorf("notify.matrix: %w", err)
		}
		f.Targets = append(f.Targets, mx)
	}
	return f, nil
}

func buildRocketChat(webhookFile string, n Notify) (notify.Notifier, error) {
	hook, err := secret.FromFile(webhookFile)
	if err != nil {
		return nil, err
	}
	return notify.NewRocketChat(hook, n.AllowHTTP, n.Timeout.Duration)
}

func buildMatrix(homeserver, roomID, tokenFile string, n Notify) (notify.Notifier, error) {
	tok, err := secret.FromFile(tokenFile)
	if err != nil {
		return nil, err
	}
	return notify.NewMatrix(homeserver, roomID, tok, n.AllowHTTP, n.Timeout.Duration)
}

// TenantNotifier is one tenant's extra notification target. Its Name (the key
// of the delivery cursor and backoff) is the configured target name.
type TenantNotifier struct {
	Tenant   string
	Notifier notify.Notifier // Name() is the target name
}

// TenantNotifiers builds the [[notify.target]] targets, reading their secret
// files, each tied to the one tenant that lists it. Empty with notify disabled.
func (c *Config) TenantNotifiers() ([]TenantNotifier, error) {
	n := c.Notify
	if !n.Enabled {
		return nil, nil
	}
	byName := map[string]NotifyTarget{}
	for _, t := range n.Targets {
		byName[t.Name] = t
	}
	var out []TenantNotifier
	for _, tn := range c.Tenants {
		for _, name := range tn.Notify {
			t := byName[name]
			var nt notify.Notifier
			var err error
			if t.Kind == "rocketchat" {
				nt, err = buildRocketChat(t.WebhookFile, n)
			} else {
				nt, err = buildMatrix(t.Homeserver, t.RoomID, t.TokenFile, n)
			}
			if err != nil {
				return nil, fmt.Errorf("notify.target %q: %w", name, err)
			}
			out = append(out, TenantNotifier{Tenant: tn.ID, Notifier: notify.Named(nt, name)})
		}
	}
	return out, nil
}

// TenantRouter builds the router for direct sends: global targets plus each
// tenant's own.
func (c *Config) TenantRouter() (notify.Router, error) {
	g, err := c.Notifier()
	if err != nil {
		return notify.Router{}, err
	}
	tns, err := c.TenantNotifiers()
	if err != nil {
		return notify.Router{}, err
	}
	r := notify.Router{Global: g, Tenant: map[string]notify.Fanout{}}
	for _, t := range tns {
		f := r.Tenant[t.Tenant]
		f.Link = g.Link
		if f.Link.PublicURL == "" {
			f.Link = notify.LinkPolicy{PublicURL: c.PublicURL, AllowHTTP: c.Notify.AllowHTTP}
		}
		f.Targets = append(f.Targets, t.Notifier)
		r.Tenant[t.Tenant] = f
	}
	return r, nil
}

// SemaphoreTemplates converts the config templates to the semaphore package
// type, reading each HMAC secret file. With loadSecrets=false (rollout
// disabled) the files are not read and the secrets stay unset.
func (c *Config) SemaphoreTemplates(loadSecrets bool) (map[string]semaphore.Template, error) {
	out := make(map[string]semaphore.Template, len(c.Semaphore.Templates))
	for n, t := range c.Semaphore.Templates {
		if !loadSecrets && t.Alias == "" {
			continue // analysis-only catalog entry: nothing can be started through it
		}
		st := semaphore.Template{Alias: t.Alias, AllowedVars: t.AllowedVars}
		if loadSecrets {
			sec, err := secret.FromFile(t.HMACSecretFile)
			if err != nil {
				return nil, fmt.Errorf("template %s: %w", n, err)
			}
			st.HMACSecret = sec
		}
		out[n] = st
	}
	return out, nil
}

func (m MCP) validate(c *Config) error {
	if !m.Enabled {
		return nil
	}
	if m.Listen == "" {
		return errors.New("config: mcp.listen is required when mcp.enabled")
	}
	if m.Listen == c.Listen || (c.StatusListen != "" && m.Listen == c.StatusListen) {
		return errors.New("config: mcp.listen must differ from listen and status_listen (the UI, the status API and the MCP API never share a listener)")
	}
	for _, o := range m.AllowedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.User != nil {
			return fmt.Errorf("config: mcp.allowed_origins entry %q must look like https://host[:port]", o)
		}
	}
	return nil
}

func (c *Config) validateVEX() error {
	v := c.VEX
	if v.EPSSFloor <= 0 || v.EPSSFloor > 1 {
		return errors.New("config: vex.epss_floor must be above 0 and at most 1")
	}
	if d := v.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: vex.refresh must be between 1h and 168h")
	}
	if len(v.Sources) > 2 || len(v.RepoURLs) > 10 {
		return errors.New("config: vex.sources or vex.repo_urls has too many entries")
	}
	for _, s := range v.Sources {
		if s != "oci" && s != "repo" {
			return fmt.Errorf("config: vex.sources entry %q must be \"oci\" or \"repo\"", s)
		}
	}
	for _, u := range v.RepoURLs {
		if u == "" {
			return errors.New("config: vex.repo_urls has an empty entry")
		}
		if err := checkFeedURL("vex.repo_urls", u, v.AllowHTTP); err != nil {
			return err
		}
		if len(u) > 300 {
			return errors.New("config: vex.repo_urls entry is too long")
		}
	}
	if v.Enabled {
		if !c.Trivy.Enabled {
			return errors.New("config: vex.enabled needs trivy.enabled")
		}
		if len(c.Images.Registries) == 0 {
			return errors.New("config: vex.enabled needs images.registries (VEX is applied to image scans)")
		}
	}
	return nil
}

func (c *Config) validateVendor() error {
	v := c.Vendor
	if err := checkFeedURL("vendor.debian_url", v.DebianURL, v.AllowHTTP); err != nil {
		return err
	}
	if err := checkFeedURL("vendor.redhat_url", v.RedHatURL, v.AllowHTTP); err != nil {
		return err
	}
	if err := checkFeedURL("vendor.ubuntu_url", v.UbuntuURL, v.AllowHTTP); err != nil {
		return err
	}
	for k, b := range map[string]string{"vendor.redhat_url": v.RedHatURL, "vendor.ubuntu_url": v.UbuntuURL} {
		if u, err := url.Parse(b); b != "" && (err != nil || u.RawQuery != "" || u.Fragment != "") {
			return fmt.Errorf("config: %s must not have a query or fragment", k)
		}
	}
	if v.UbuntuPerMinute < 1 || v.UbuntuPerMinute > 120 {
		return errors.New("config: vendor.ubuntu_per_minute must be between 1 and 120")
	}
	if len(v.DebianReleases) > 20 {
		return errors.New("config: vendor.debian_releases has too many entries")
	}
	for _, r := range v.DebianReleases {
		if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`).MatchString(r) {
			return fmt.Errorf("config: vendor.debian_releases entry %q is not a release name", r)
		}
	}
	if v.RedHatPerMinute < 1 || v.RedHatPerMinute > 120 {
		return errors.New("config: vendor.redhat_per_minute must be between 1 and 120")
	}
	if d := v.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: vendor.refresh must be between 1h and 168h")
	}
	return nil
}

func (c *Config) validateExploit() error {
	e := c.Exploit
	if err := checkFeedURL("exploit.kev_url", e.KEVURL, e.AllowHTTP); err != nil {
		return err
	}
	if err := checkFeedURL("exploit.epss_url", e.EPSSURL, e.AllowHTTP); err != nil {
		return err
	}
	if d := e.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: exploit.refresh must be between 1h and 168h")
	}
	if strings.ContainsAny(c.Exposure.File, "\x00\r\n") {
		return errors.New("config: exposure.file is not a valid path")
	}
	return nil
}

func (c *Config) validateNVD() error {
	n := c.NVD
	if n.URL == "" {
		if n.APIKeyFile != "" {
			return errors.New("config: nvd.api_key_file needs nvd.url")
		}
		return nil
	}
	if err := checkFeedURL("nvd.url", n.URL, n.AllowHTTP); err != nil {
		return err
	}
	if u, _ := url.Parse(n.URL); u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: nvd.url must not have a query or fragment")
	}
	if strings.ContainsAny(n.APIKeyFile, "\x00\r\n") {
		return errors.New("config: nvd.api_key_file is not a valid path")
	}
	if d := n.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: nvd.refresh must be between 1h and 168h")
	}
	return nil
}

func (c *Config) validateCSAF() error {
	if d := c.CSAF.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: csaf.refresh must be between 1h and 168h")
	}
	seen := map[string]bool{}
	for _, p := range c.CSAFProviders {
		if !csafNameRe.MatchString(p.Name) {
			return fmt.Errorf("config: csaf_provider name %q must match [a-z0-9-]{1,32}", p.Name)
		}
		if seen[p.Name] {
			return fmt.Errorf("config: csaf_provider %q is defined twice", p.Name)
		}
		seen[p.Name] = true
		if p.URL == "" {
			return fmt.Errorf("config: csaf_provider %q needs a url (its provider-metadata.json)", p.Name)
		}
		for _, f := range []struct{ key, u string }{{"url", p.URL}, {"mirror_url", p.MirrorURL}} {
			if f.u == "" {
				continue
			}
			if err := checkFeedURL("csaf_provider "+p.Name+" "+f.key, f.u, c.CSAF.AllowHTTP); err != nil {
				return err
			}
			if pu, _ := url.Parse(f.u); pu.RawQuery != "" || pu.Fragment != "" {
				return fmt.Errorf("config: csaf_provider %q %s must not have a query or fragment", p.Name, f.key)
			}
		}
		if p.MaxAgeDays < csafMinWindowDays || p.MaxAgeDays > csafMaxWindowDays {
			return fmt.Errorf("config: csaf_provider %q max_age_days must be between %d and %d", p.Name, csafMinWindowDays, csafMaxWindowDays)
		}
	}
	return nil
}

func checkFeedURL(key, u string, allowHTTP bool) error {
	if u == "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil || (p.Scheme != "https" && p.Scheme != "http") {
		return fmt.Errorf("config: %s must be an https URL without credentials", key)
	}
	if p.Scheme == "http" && !allowHTTP {
		return fmt.Errorf("config: %s must be https (http only with allow_http = true, lab only)", key)
	}
	return nil
}

// validLogoutURL accepts a same-site path ("/oauth2/sign_out?rd=...") or an
// absolute https URL with a host. It rejects scheme-relative "//host",
// backslashes, whitespace and control characters.
func validLogoutURL(v string) bool {
	if v == "" || strings.ContainsAny(v, "\\ \t\r\n") {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if strings.HasPrefix(v, "/") {
		return !strings.HasPrefix(v, "//")
	}
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// TenantTaskCap is the per-tenant hourly start cap the runner uses: the
// configured value, else half of the global one (at least 1) when tenants are
// configured, else 0 (no extra cap: the single implicit tenant has the global budget).
func (c *Config) TenantTaskCap() int {
	if c.MaxTasksPerHourPerTenant > 0 {
		return c.MaxTasksPerHourPerTenant
	}
	if len(c.Tenants) == 0 {
		return 0
	}
	return max(1, c.MaxTasksPerHour/2)
}
