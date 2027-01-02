// Package config loads and validates the TOML configuration. Secrets are never
// in the config: it only holds the paths of files that contain them.
package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
	"patchsight/internal/updatecover"
	"patchsight/internal/vuln"
)

// Config is the full configuration.
type Config struct {
	Listen           string `toml:"listen"` // default "unix:/run/patchsight/web.sock"; a TCP address needs allow_tcp_listen
	AllowNonLoopback bool   `toml:"allow_nonloopback"`
	// AllowTCPListen opts in to a TCP listen address. The UI trusts the identity
	// headers of oauth2-proxy, so on TCP (loopback too) any local process could
	// send them itself. Off by default; lab and dev only.
	AllowTCPListen bool `toml:"allow_tcp_listen"`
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
	// Arch configures the Arch Linux Security Tracker feed: the advisory source for Arch Linux
	// hosts (Trivy has no data for Arch). Off by default.
	Arch Arch `toml:"arch"`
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
	// Timeouts sets the time limits of the long background builds (docs/CONFIG.md).
	Timeouts Timeouts `toml:"timeouts"`
	// SLA is the SLA clock (docs/CONFIG.md). Measurement only. Off by default.
	SLA SLA `toml:"sla"`
	// Exposure points at the generated exposure.toml (host exposure levels).
	Exposure Exposure `toml:"exposure"`
	// CryptoLibs tunes the cryptography library inventory (/cryptography/libraries). On by default.
	// The documented TOML name is [cryptography_libs]; the old name [crypto_libs] still works (see applyCryptographyNames).
	CryptoLibs CryptoLibs `toml:"crypto_libs"`
	// CryptographyLibs is the new TOML name of CryptoLibs. Load copies it into CryptoLibs.
	CryptographyLibs CryptoLibs `toml:"cryptography_libs"`
	// KnownRepos extends the built-in list of known third-party package repositories (labels only).
	KnownRepos KnownRepos `toml:"known_repos"`
	// Crypto is the active cryptography inventory (docs/CRYPTO-EXPOSURE.md). Off by default.
	// The documented TOML name is [cryptography]; the old name [crypto] still works (see applyCryptographyNames).
	Crypto Crypto `toml:"crypto"`
	// Cryptography is the new TOML name of Crypto. Load copies it into Crypto.
	Cryptography Crypto `toml:"cryptography"`
	// Firmware is the firmware inventory from the hosts (docs/FIRMWARE.md). Off by default.
	Firmware Firmware `toml:"firmware"`
	// Sandboxed is the inventory of snaps, flatpaks and AppImages from the hosts (docs/ZABBIX-KEYS.md). Off by default.
	Sandboxed Sandboxed `toml:"sandboxed"`
	// Kmod is the kernel module and NIC driver inventory from the hosts (docs/KMOD.md). Off by default.
	Kmod Kmod `toml:"kmod"`
	// ProjectRepos reads the lock files of own projects in private Forgejo/Gitea repositories (read only) and
	// matches their dependencies for the hosts that run them (docs/CONFIG.md). Off by default.
	ProjectRepos ProjectRepos `toml:"project_repos"`
	// MainSoftware is the tracking of the main software of a host: git checkouts from the hosts (docs/ZABBIX-KEYS.md "git"). Off by default.
	MainSoftware MainSoftware `toml:"mainsoftware"`
	// AppPlugins lists the plugins, themes and modules of web applications (WordPress, Drupal,
	// Nextcloud, ...) that the lang scanner found. Off by default.
	AppPlugins AppPlugins `toml:"app_plugins"`
}

// AppPlugins is the [app_plugins] section. Enabled keeps the plugin rows of the lang item and shows
// them in the PHP applications section of the host. The hosts must also run the scanner with
// PW_PLUGINS=1 (docs/ZABBIX-KEYS.md). Plugins have no advisory source, so each one is "Not scanned".
type AppPlugins struct {
	Enabled bool `toml:"enabled"`
}

// Crypto is the [cryptography] section: the cryptography inventory (docs/CRYPTO-EXPOSURE.md). The data comes
// from the Zabbix item patchsight.crypto.host: every host tests its own TLS ports and reads its sshd
// settings and reports them. The optional network probe (network_probe, off by default) opens
// handshake-only connections from PatchSight to the inventoried hosts, the external assets that have
// an address and the listed targets. Off by default.
type Crypto struct {
	Enabled bool `toml:"enabled"`
	// NetworkProbe turns the network probe on (true) or off (false): PatchSight itself connects to the
	// hosts, assets and targets. Not set: the probe runs as before (and a warning is logged) until you set
	// false after the Zabbix agent rollout. The keys below (ports, targets, deep, concurrency, timeout,
	// interval, jitter, probe_public, public_include, exclude) only apply to the network probe.
	NetworkProbe *bool `toml:"network_probe"`
	// AgentMaxAge is how old the scan of a host (from the Zabbix item) may be. Older: the host is
	// not covered (UNKNOWN). Default 72h, 24h..720h. The host scans once a day.
	AgentMaxAge Duration `toml:"agent_max_age"`
	// TLSPorts are ports that speak TLS at once (default 443, 8443, 636, 993, 995, 465, 5986, 3269, 8006, 8007).
	TLSPorts []int `toml:"tls_ports"`
	// STARTTLSPorts are "port=protocol" entries (smtp, imap, pop3, ftp, ldap, postgres, xmpp, rdp)
	// whose plain connection is upgraded to TLS first (default 25, 587, 143, 110, 21, 389, 5432, 5222, 3389).
	STARTTLSPorts []string `toml:"starttls_ports"`
	// SSHPorts are the SSH ports (default 22).
	SSHPorts []int `toml:"ssh_ports"`
	// Targets are extra probe targets: "name=host[:port][/proto]" (no port = every configured port).
	Targets []string `toml:"targets"`
	// Deep enumerates every accepted protocol version, cipher suite and key-exchange group (many
	// handshakes per endpoint). false = only the negotiated values. Default true.
	Deep *bool `toml:"deep"`
	// Concurrency is the number of parallel connections, default 16, 1..256.
	Concurrency int `toml:"concurrency"`
	// Timeout is the limit of one connection (and of one handshake), default 5s, 1s..60s.
	Timeout Duration `toml:"timeout"`
	// Interval is the time between two runs, default 24h, 1h..168h. Jitter (default 10m) is added at random.
	Interval Duration `toml:"interval"`
	Jitter   Duration `toml:"jitter"`
	// ProbePublic: also probe public (not private, not loopback, not link-local) addresses. Default false:
	// such a target is recorded as UNKNOWN "public, not opted in".
	ProbePublic bool `toml:"probe_public"`
	// PublicInclude are host names or CIDRs that may be probed although they are public.
	PublicInclude []string `toml:"public_include"`
	// Exclude are host names or CIDRs that are never probed (recorded as UNKNOWN with status "excluded"; doctor and the cryptography pages list them as excluded, not as a gap).
	Exclude []string `toml:"exclude"`
	// ReplaceDefaultRules: use only the [[cryptography.rule]] blocks, not the shipped rules.
	ReplaceDefaultRules bool         `toml:"replace_default_rules"`
	Rules               []CryptoRule `toml:"rule"`
}

// CryptoRule is one [[cryptography.rule]] block: how serious an observed algorithm is. A rule listed
// here is checked before the shipped rules; the first match wins. See docs/CRYPTO-EXPOSURE.md.
type CryptoRule struct {
	ID        string   `toml:"id"`
	Category  string   `toml:"category"`  // pubkey, signature, kex, cipher, mac, hash, protocol, compression, port
	Algorithm string   `toml:"algorithm"` // glob, for example "rsa", "ecdhe-*"; empty = any
	Param     string   `toml:"param"`     // glob on the key size or curve, for example "P-256"
	MinBits   int      `toml:"min_bits"`
	MaxBits   int      `toml:"max_bits"`
	Severity  string   `toml:"severity"` // HIGH, MEDIUM, LOW, INFO
	Reason    string   `toml:"reason"`
	Tags      []string `toml:"tags"`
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

// Arch is the [arch] section: the Arch Linux Security Tracker. Without the feed an Arch Linux
// host is not covered (never "clean").
type Arch struct {
	URL       string   `toml:"url"`        // tracker JSON, https://security.archlinux.org/issues/all.json; empty = off
	Refresh   Duration `toml:"refresh"`    // default 24h, 1h..168h
	AllowHTTP bool     `toml:"allow_http"` // lab only: allow an http:// URL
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
	Listen           string   `toml:"listen"` // "unix:/run/pw/mcp.sock"; a TCP address needs allow_tcp_listen
	AllowNonLoopback bool     `toml:"allow_nonloopback"`
	AllowTCPListen   bool     `toml:"allow_tcp_listen"` // see Config.AllowTCPListen
	AllowedOrigins   []string `toml:"allowed_origins"`  // browser origins allowed to call it; MCP clients send none
	// ResourceMetadata is the optional OAuth discovery block (RFC 9728,
	// docs/MCP.md). Off when empty.
	ResourceMetadata MCPResourceMetadata `toml:"resource_metadata"`
}

// MCPResourceMetadata is [mcp.resource_metadata]: the static OAuth protected
// resource metadata (RFC 9728) the MCP listener serves under
// /.well-known/oauth-protected-resource, so that an MCP client finds the
// authorization server by itself. It is data only: PatchSight still verifies
// no token.
type MCPResourceMetadata struct {
	Resource             string   `toml:"resource"`              // https URL of the MCP endpoint, e.g. https://host/mcp
	AuthorizationServers []string `toml:"authorization_servers"` // https issuer URLs, at least one
	ScopesSupported      []string `toml:"scopes_supported"`      // optional
}

// Enabled reports whether the block is set.
func (m MCPResourceMetadata) Enabled() bool {
	return m.Resource != "" || len(m.AuthorizationServers) > 0 || len(m.ScopesSupported) > 0
}

// Bounds of [mcp.resource_metadata].
const (
	mcpMaxAuthServers = 8
	mcpMaxScopes      = 32
)

// mcpResourcePathRE is the allowed path of mcp.resource_metadata.resource: empty
// or slash-separated plain segments (the path becomes part of a well-known path
// and of a quoted header value).
var mcpResourcePathRE = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)

// mcpScopeRE is an RFC 6749 scope-token.
var mcpScopeRE = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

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
	// Email is the SMTP target. Off while every key is empty. The connection is
	// always encrypted and the certificate is always verified.
	Email NotifyEmail `toml:"email"`
	// Targets are named extra targets for tenants ([[notify.target]]); the two
	// sections above stay the global (operator) targets.
	Targets []NotifyTarget `toml:"target"`
	// Digest is the weekly summary mail. Off by default. It uses [notify.email].
	Digest NotifyDigest `toml:"digest"`
}

// NotifyDigest is [notify.digest]: one summary per week. It goes by mail to the
// [notify.email] recipients and, with matrix = true, to the [notify.matrix] room.
// The time is in UTC.
type NotifyDigest struct {
	Enabled bool `toml:"enabled"`
	// Matrix sends a short digest to the [notify.matrix] room. Off by default.
	Matrix bool `toml:"matrix"`
	// Email = false keeps the digest out of the mailbox when [notify.email] is set
	// for alerts. Default: on while [notify.email] is set.
	Email   *bool  `toml:"email"`
	Weekday string `toml:"weekday"` // monday (default) ... sunday
	Hour    *int   `toml:"hour"`    // 0-23 UTC; default 8
	Top     int    `toml:"top"`     // length of the top lists; 0 = 10, at most 50
}

// emailOn reports whether the digest goes by mail: [notify.email] is set and the
// digest has not opted out.
func (d NotifyDigest) emailOn(e NotifyEmail) bool {
	return e.isSet() && (d.Email == nil || *d.Email)
}

// DigestWeekday returns the configured weekday (default Monday).
func (d NotifyDigest) DigestWeekday() time.Weekday {
	w, _ := parseWeekday(d.Weekday)
	return w
}

// DigestHour returns the configured hour (UTC, default 8).
func (d NotifyDigest) DigestHour() int {
	if d.Hour == nil {
		return 8
	}
	return *d.Hour
}

// TopOrDefault returns the length of the top lists.
func (d NotifyDigest) TopOrDefault() int {
	if d.Top == 0 {
		return 10
	}
	return d.Top
}

func parseWeekday(s string) (time.Weekday, bool) {
	if s == "" {
		return time.Monday, true
	}
	for w := time.Sunday; w <= time.Saturday; w++ {
		if strings.EqualFold(s, w.String()) {
			return w, true
		}
	}
	return time.Monday, false
}

func (d NotifyDigest) validate() error {
	if !d.Enabled {
		return nil
	}
	if _, ok := parseWeekday(d.Weekday); !ok {
		return errors.New("config: notify.digest.weekday must be monday, tuesday, ... or sunday")
	}
	if h := d.DigestHour(); h < 0 || h > 23 {
		return errors.New("config: notify.digest.hour must be between 0 and 23 (UTC)")
	}
	if d.Top < 0 || d.Top > 50 {
		return errors.New("config: notify.digest.top must be between 1 and 50")
	}
	return nil
}

// DigestEmail builds the email target of the weekly digest. It returns nil when the
// digest is off.
func (c *Config) DigestEmail() (*notify.Email, error) {
	if !c.Notify.Enabled || !c.Notify.Digest.Enabled || !c.Notify.Digest.emailOn(c.Notify.Email) {
		return nil, nil //nolint:nilnil // nil means the email digest is disabled by configuration.
	}
	n, err := buildEmail(c.Notify.Email, c.Notify)
	if err != nil {
		return nil, fmt.Errorf("notify.digest: %w", err)
	}
	em, ok := n.(*notify.Email)
	if !ok {
		return nil, errors.New("notify.digest: email target has an unexpected type")
	}
	return em, nil
}

// DigestMatrix builds the Matrix target of the weekly digest. It returns nil when
// the digest is off or does not go to Matrix.
func (c *Config) DigestMatrix() (*notify.Matrix, error) {
	n := c.Notify
	if !n.Enabled || !n.Digest.Enabled || !n.Digest.Matrix {
		return nil, nil //nolint:nilnil // nil means the Matrix digest is disabled by configuration.
	}
	t, err := buildMatrix(n.Matrix.Homeserver, n.Matrix.RoomID, n.Matrix.TokenFile, n)
	if err != nil {
		return nil, fmt.Errorf("notify.digest: %w", err)
	}
	mx, ok := t.(*notify.Matrix)
	if !ok {
		return nil, errors.New("notify.digest: matrix target has an unexpected type")
	}
	return mx, nil
}

// NotifyEmail is [notify.email]. Recipients and sender are fixed here.
type NotifyEmail struct {
	Host         string   `toml:"host"`          // mail.example.org
	Port         int      `toml:"port"`          // default 587 (starttls) or 465 (implicit)
	TLS          string   `toml:"tls"`           // starttls (default) | implicit
	CAFile       string   `toml:"ca_file"`       // optional extra CA certificates (PEM)
	Username     string   `toml:"username"`      // optional SMTP AUTH
	PasswordFile string   `toml:"password_file"` // file with the SMTP password
	From         string   `toml:"from"`
	To           []string `toml:"to"`
}

func (e NotifyEmail) isSet() bool {
	return e.Host != "" || e.Port != 0 || e.TLS != "" || e.CAFile != "" || e.Username != "" ||
		e.PasswordFile != "" || e.From != "" || len(e.To) > 0
}

// NotifyTarget is one [[notify.target]] block, referenced by name from
// [[tenant]].notify. It has the same fields and checks as the global sections.
type NotifyTarget struct {
	Name        string `toml:"name"`         // unique, [a-z0-9:-]{1,64}; not "rocketchat", "matrix" or "email"
	Kind        string `toml:"kind"`         // rocketchat | matrix | email
	WebhookFile string `toml:"webhook_file"` // rocketchat
	Homeserver  string `toml:"homeserver"`   // matrix
	RoomID      string `toml:"room_id"`      // matrix
	TokenFile   string `toml:"token_file"`   // matrix
	// kind email: the keys of [notify.email] (host, port, tls, ca_file, username,
	// password_file, from, to) with the same checks.
	NotifyEmail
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
	// ScanStartDelay holds back the first scan pass after a start, so it does not overlap the
	// startup work. Default 3m; "0s" starts at once.
	ScanStartDelay *Duration `toml:"scan_start_delay"`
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
	// repository (the distro tracker entry may not match this package)
	// moves to the plan tier unless it is on CISA KEV, has an EPSS score of at least
	// [vex] epss_floor or was assessed by a human. Off: only the label and filter.
	ThirdPartyRepos bool `toml:"third_party_repos"`
	// ThirdPartyMatch: packages of known third-party repositories that have a CPE mapping
	// (internal/knownrepo) are matched to NVD. Needs [nvd] url. Off: they stay not covered.
	ThirdPartyMatch bool `toml:"third_party_match"`
}

// Parking bounds of [trivy] park_no_fix_days.
const (
	DefaultParkNoFixDays = 30
	MaxParkNoFixDays     = 3650
)

// DefaultScanStartDelay is the wait before the first scan pass after a start.
const DefaultScanStartDelay = 3 * time.Minute

// StartDelay is the effective delay of the first scan pass.
func (t Trivy) StartDelay() time.Duration {
	if t.ScanStartDelay == nil {
		return DefaultScanStartDelay
	}
	return t.ScanStartDelay.Duration
}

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
	// Credentials holds one account per registry ([[images.credentials]]).
	// The single-account keys above are a shorthand for one entry.
	Credentials []ImageCredential `toml:"credentials"`
}

// ImageCredential is the pull account of one registry. It is sent only there.
type ImageCredential struct {
	Registry     string `toml:"registry"`      // host or host:port, must be in images.registries
	Username     string `toml:"username"`      // pull-only account
	PasswordFile string `toml:"password_file"` // file with its password
	CAFile       string `toml:"ca_file"`       // optional PEM file: extra CA for this registry only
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
// job" check. It has exactly one source. Semaphore: it reads the update
// template and its inventory from the [semaphore] project with the read-only
// status token (template_id). Git: it reads the inventory files from the
// [playbook_repo] repository, read only, with no Semaphore connection
// (git_inventories).
type UpdateCoverage struct {
	Enabled bool `toml:"enabled"`
	// TemplateID is the id of the Semaphore template that runs the OS update
	// (Semaphore source).
	TemplateID int `toml:"template_id"`
	// GitInventories are the inventory files in the [playbook_repo] repository
	// (paths from the repository root; INI or YAML by the file name; several
	// files are read as one inventory). Setting it selects the Git source.
	GitInventories []string `toml:"git_inventories"`
	// GitLimit is the host pattern the update playbook runs with (what
	// "--limit" gives in ansible-playbook). Empty = every host of the inventories.
	GitLimit string `toml:"git_limit"`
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

// ProjectRepos is the [project_repos] section. Without api_url the server, token file and allow_http of
// [playbook_repo] are used, all three together: a token is only ever sent to the server it was configured with.
type ProjectRepos struct {
	Enabled bool `toml:"enabled"`
	// APIURL is the Forgejo/Gitea base URL (https; http only with AllowHTTP).
	APIURL string `toml:"api_url"`
	// TokenFile (optional) holds a read token sent as "Authorization: token ...".
	TokenFile string `toml:"token_file"`
	// AllowHTTP is a lab-only override that permits an http:// api_url.
	AllowHTTP bool `toml:"allow_http"`
	// Refresh is how often a repository is read again (default 1h, 5m..24h).
	Refresh Duration `toml:"refresh"`
	// OriginHosts are further host names under which the server appears in the origin of a checkout (for SSH).
	OriginHosts []string `toml:"origin_hosts"`
	// Projects are the repositories that may be read, each with the hosts that run it.
	Projects []ProjectRepo `toml:"project"`
}

// ProjectRepo maps one repository to a path or a software module.
type ProjectRepo struct {
	Repo   string   `toml:"repo"`   // owner/name
	Path   string   `toml:"path"`   // absolute install path on the hosts
	Module string   `toml:"module"` // or the identity of a software module
	Hosts  []string `toml:"hosts"`  // empty = every host where path or module is detected
	Ref    string   `toml:"ref"`    // tag, branch or commit to read; empty = default branch
}

// ProjectRepoServer returns api_url, token_file and allow_http that [project_repos] uses.
func (c *Config) ProjectRepoServer() (apiURL, tokenFile string, allowHTTP bool) {
	if p := c.ProjectRepos; p.APIURL != "" {
		return p.APIURL, p.TokenFile, p.AllowHTTP
	}
	r := c.PlaybookRepo
	return r.APIURL, r.TokenFile, r.AllowHTTP
}

func (c *Config) validateProjectRepos() error {
	p := c.ProjectRepos
	if !p.Enabled {
		return nil
	}
	if p.APIURL == "" && (p.TokenFile != "" || p.AllowHTTP) {
		return errors.New("config: project_repos.token_file and allow_http need project_repos.api_url")
	}
	apiURL, _, allowHTTP := c.ProjectRepoServer()
	if apiURL == "" {
		return errors.New("config: project_repos.api_url is required (or set playbook_repo.api_url)")
	}
	if err := checkHTTPS("project_repos", apiURL, allowHTTP); err != nil {
		return err
	}
	if u, err := url.Parse(apiURL); err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: project_repos.api_url must not carry a user, query or fragment")
	}
	if p.Refresh.Duration < 5*time.Minute || p.Refresh.Duration > 24*time.Hour {
		return errors.New("config: project_repos.refresh must be between 5m and 24h")
	}
	for _, h := range p.OriginHosts {
		if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n/:@") {
			return errors.New("config: project_repos.origin_hosts entries must be plain host names")
		}
	}
	for _, x := range p.Projects {
		if !playbookrepo.ValidRepo(x.Repo) {
			return errors.New("config: project_repos.project.repo must be owner/name (letters, digits, . _ -)")
		}
		if (x.Path == "") == (x.Module == "") {
			return fmt.Errorf("config: project_repos.project %s needs exactly one of path and module", x.Repo)
		}
		if x.Path != "" && (!strings.HasPrefix(x.Path, "/") || strings.TrimRight(x.Path, "/") == "") {
			return fmt.Errorf("config: project_repos.project %s: path must be an absolute directory below /", x.Repo)
		}
		if x.Ref != "" && !playbookrepo.ValidBranch(x.Ref) {
			return fmt.Errorf("config: project_repos.project %s: ref contains characters that are not allowed", x.Repo)
		}
	}
	return nil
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

// Default locations. The names from before the rename to PatchSight are only used to refuse a
// start that would otherwise silently ignore the old install's config file or database.
const (
	DefaultDBPath = "data/patchsight.db"
	LegacyDBPath  = "data/patchwarden.db"
)

// The config file locations are variables so tests can point them into a temp dir.
var (
	DefaultConfigPath = "/etc/patchsight/config.toml"
	LegacyConfigPath  = "/etc/patchwarden/config.toml"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// CheckLegacyPath fails when the default config path does not exist but the pre-rename
// /etc/patchwarden/config.toml does: the old file is no longer read, so the operator must move it.
func CheckLegacyPath(path string) error {
	if path == DefaultConfigPath && !fileExists(path) && fileExists(LegacyConfigPath) {
		return fmt.Errorf("config: %s not found but the legacy %s exists: move it to %s (or pass -config)", DefaultConfigPath, LegacyConfigPath, DefaultConfigPath)
	}
	return nil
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
	if c.DBPath == "" && !fileExists(DefaultDBPath) && fileExists(LegacyDBPath) {
		return nil, fmt.Errorf("config: db_path not set and only the legacy database %s exists: rename it to %s or set db_path = %q", LegacyDBPath, DefaultDBPath, LegacyDBPath)
	}
	if err := c.applyCryptographyNames(md); err != nil {
		return nil, err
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
		c.Listen = "unix:/run/patchsight/web.sock"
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
	if c.ProjectRepos.Refresh.Duration == 0 {
		c.ProjectRepos.Refresh.Duration = time.Hour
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
	c.Crypto.applyDefaults()
	c.Firmware.applyDefaults()
	c.Kmod.applyDefaults()
	if c.Vendor.Refresh.Duration == 0 {
		c.Vendor.Refresh.Duration = ExploitDefaultRefresh
	}
	if c.Arch.Refresh.Duration == 0 {
		c.Arch.Refresh.Duration = ExploitDefaultRefresh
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

// requireTCPOptIn refuses a TCP listen address unless the operator set the
// explicit allow_tcp_listen option. The listener trusts the identity headers of
// the proxy, and 127.0.0.1 is no access control: any local user can connect.
func requireTCPOptIn(key, addr string, allow bool) error {
	if allow || strings.HasPrefix(addr, "unix:") {
		return nil
	}
	return fmt.Errorf("config: %s %q is a TCP address, and this listener trusts the identity headers of the proxy, so any local process that can connect can act as admin; use a unix: socket, or set allow_tcp_listen = true (lab only)", key, addr)
}

func (c *Config) validate() error {
	if c.KillSwitchPath == "" {
		return errors.New("config: kill_switch_path is required")
	}
	if c.StatusListen != "" && c.StatusListen == c.Listen {
		return errors.New("config: status_listen must differ from listen (the UI and the status API never share a listener)")
	}
	if err := requireTCPOptIn("listen", c.Listen, c.AllowTCPListen); err != nil {
		return err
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
	if err := c.validateProjectRepos(); err != nil {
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
	if err := c.validateArch(); err != nil {
		return err
	}
	if err := c.validateVEX(); err != nil {
		return err
	}
	if err := c.validateExploit(); err != nil {
		return err
	}
	if err := c.validateCrypto(); err != nil {
		return err
	}
	if err := c.Firmware.validate(); err != nil {
		return err
	}
	if c.Firmware.MatchCVEs && (!c.Firmware.Enabled || c.NVD.URL == "") {
		return errors.New("config: firmware.match_cves needs firmware.enabled = true and nvd.url (the NVD feed)")
	}
	if err := c.Kmod.validate(); err != nil {
		return err
	}
	if err := c.History.validate(); err != nil {
		return err
	}
	if err := c.Timeouts.validate(); err != nil {
		return err
	}
	if err := c.SLA.validate(c.History.Enabled); err != nil {
		return err
	}
	if err := c.CryptoLibs.validate(); err != nil {
		return err
	}
	if _, err := c.KnownRepos.Set(); err != nil {
		return err
	}
	if d := c.Trivy.ParkDays(); d < 0 || d > MaxParkNoFixDays {
		return fmt.Errorf("config: trivy.park_no_fix_days must be between 0 (off) and %d", MaxParkNoFixDays)
	}
	if d := c.Trivy.StartDelay(); d < 0 || d > time.Hour {
		return errors.New("config: trivy.scan_start_delay must be between 0s and 1h")
	}
	if c.Trivy.Enabled {
		if c.Trivy.ScanInterval.Duration < time.Minute {
			return errors.New("config: trivy.scan_interval must be >= 1m")
		}
		// The software pages call a package clean only with a scan of the last 24 hours (store.hostSoftCTE).
		if c.Trivy.ScanInterval.Duration > 24*time.Hour {
			return errors.New("config: trivy.scan_interval must be <= 24h")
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
		if err := validateCatalog(name, t, c.Semaphore.URL == "" && c.PlaybookRepo.Enabled); err != nil {
			return err
		}
	}
	return nil
}

// validateCatalog checks the playbook check fields of one template.
//
// repoOnly: no Semaphore is configured and the playbook check reads the Git
// repository, so a Semaphore template id is not needed.
func validateCatalog(name string, t Template, repoOnly bool) error {
	if t.Fixes == "" && t.SemaphoreTemplateID == 0 && t.Playbook == "" {
		return nil // not a catalog entry
	}
	if !playbook.ValidFixes(t.Fixes) {
		return fmt.Errorf("config: semaphore.templates.%s.fixes must be os_update, stack_update, disable_service, ip_limit, reboot or package_remove", name)
	}
	if t.SemaphoreTemplateID <= 0 && !repoOnly {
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

// credentialEntries returns every account, the shorthand first. The registry
// names are lower case.
func (im Images) credentialEntries() []ImageCredential {
	var out []ImageCredential
	if im.Username != "" || im.PasswordFile != "" {
		out = append(out, ImageCredential{Registry: im.credentialRegistry(), Username: im.Username, PasswordFile: im.PasswordFile})
	}
	for _, e := range im.Credentials {
		e.Registry = strings.ToLower(strings.TrimSpace(e.Registry))
		out = append(out, e)
	}
	return out
}

func (c *Config) validateImages() error {
	im := c.Images
	inList := func(reg string) bool {
		for _, r := range im.Registries {
			if strings.EqualFold(r, reg) {
				return true
			}
		}
		return false
	}
	if im.CredentialRegistry != "" && !inList(im.CredentialRegistry) {
		return errors.New("config: images.credential_registry must be one of images.registries")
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
	seen := map[string]bool{}
	legacy := ""
	if im.Username != "" {
		legacy = im.credentialRegistry()
	}
	for i, e := range im.Credentials {
		reg := strings.ToLower(strings.TrimSpace(e.Registry))
		at := fmt.Sprintf("config: images.credentials[%d]", i)
		switch {
		case reg == "":
			return fmt.Errorf("%s: registry is empty", at)
		case !inList(reg):
			return fmt.Errorf("%s: registry %q is not in images.registries", at, reg)
		case reg == legacy:
			return fmt.Errorf("%s: registry %q already has the account of images.username; use only one form for it", at, reg)
		case seen[reg]:
			return fmt.Errorf("%s: registry %q has more than one credential", at, reg)
		}
		seen[reg] = true
		if e.Username == "" {
			return fmt.Errorf("%s: username is empty", at)
		}
		if len(e.Username) > 256 || hasControl(e.Username) {
			return fmt.Errorf("%s: username is not valid (too long or control characters)", at)
		}
		if e.PasswordFile == "" {
			return fmt.Errorf("%s: password_file is empty", at)
		}
		if hasControl(e.PasswordFile) || hasControl(e.CAFile) {
			return fmt.Errorf("%s: password_file or ca_file has control characters", at)
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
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

// ImageAuth reads the password files and CA files of all registry accounts.
// An error names the registry and the key, never a secret value.
func (c *Config) ImageAuth() (vuln.ImageAuth, error) {
	a := vuln.ImageAuth{AllowHTTP: c.Images.AllowHTTP}
	for _, e := range c.Images.credentialEntries() {
		pw, err := secret.FromFile(e.PasswordFile)
		if err != nil {
			return a, fmt.Errorf("images credential for %s: password_file: %w", e.Registry, err)
		}
		rc := vuln.RegistryCredential{Registry: e.Registry, Username: e.Username, Password: pw}
		if e.CAFile != "" {
			pem, err := os.ReadFile(e.CAFile)
			if err != nil {
				return a, fmt.Errorf("images credential for %s: ca_file: %w", e.Registry, err)
			}
			if !x509.NewCertPool().AppendCertsFromPEM(pem) {
				return a, fmt.Errorf("images credential for %s: ca_file has no PEM certificate", e.Registry)
			}
			rc.CAPEM = pem
		}
		a.Credentials = append(a.Credentials, rc)
	}
	return a, nil
}

func (c *Config) validateUpdateCoverage() error {
	u := c.UpdateCoverage
	if !u.Enabled {
		return nil
	}
	gitSrc := len(u.GitInventories) > 0 || u.GitLimit != ""
	if gitSrc && u.TemplateID > 0 {
		return errors.New("config: update_coverage has two sources: use either template_id (Semaphore) or git_inventories (Git), not both")
	}
	if gitSrc {
		if len(u.GitInventories) == 0 {
			return errors.New("config: update_coverage.git_limit needs update_coverage.git_inventories")
		}
		if !c.PlaybookRepo.Enabled {
			return errors.New("config: update_coverage.git_inventories reads the repository of [playbook_repo]: set playbook_repo.enabled = true with api_url and repo")
		}
		if len(u.GitInventories) > 20 {
			return errors.New("config: update_coverage.git_inventories has too many files (max 20)")
		}
		for _, p := range u.GitInventories {
			if !updatecover.ValidRepoPath(p) {
				return errors.New("config: update_coverage.git_inventories entries must be relative file paths in the repository")
			}
		}
		if err := updatecover.ValidLimit(u.GitLimit); err != nil {
			return fmt.Errorf("config: update_coverage.git_limit: %w", err)
		}
		if u.FileURL != "" || u.FileTokenFile != "" {
			return errors.New("config: update_coverage.file_url and file_token_file belong to the Semaphore source; the Git source uses the [playbook_repo] token")
		}
	} else {
		if u.TemplateID <= 0 {
			return errors.New("config: update_coverage needs a source: template_id (Semaphore) or git_inventories (Git)")
		}
		if c.Semaphore.URL == "" || c.Semaphore.StatusTokenFile == "" || c.Semaphore.ProjectID <= 0 {
			return errors.New("config: update_coverage with template_id needs semaphore.url, status_token_file and project_id")
		}
	}
	if u.Refresh.Duration < 5*time.Minute || u.Refresh.Duration > 24*time.Hour {
		return errors.New("config: update_coverage.refresh must be between 5m and 24h")
	}
	if u.FileURL != "" && !gitSrc {
		if !strings.Contains(u.FileURL, "{path}") {
			return errors.New("config: update_coverage.file_url must contain {path}")
		}
		if err := checkHTTPS("update_coverage.file", strings.ReplaceAll(u.FileURL, "{path}", "x"), u.AllowHTTP); err != nil {
			return err
		}
	} else if u.FileTokenFile != "" && !gitSrc {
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
	if n.Digest.Enabled {
		if !n.Enabled {
			return errors.New("config: notify.digest needs notify.enabled")
		}
		mxSet := n.Matrix.Homeserver != "" && n.Matrix.RoomID != "" && n.Matrix.TokenFile != ""
		if n.Digest.Matrix && !mxSet {
			return errors.New("config: notify.digest.matrix needs a [notify.matrix] section with homeserver, room_id and token_file")
		}
		if !n.Digest.emailOn(n.Email) && !n.Digest.Matrix {
			return errors.New("config: notify.digest needs notify.enabled and a [notify.email] section, or notify.digest.matrix = true")
		}
		if err := n.Digest.validate(); err != nil {
			return err
		}
	}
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
	if !rc && !matrixAny && !n.Email.isSet() && len(n.Targets) == 0 {
		return errors.New("config: notify.enabled needs notify.rocketchat.webhook_file, notify.matrix and/or notify.email")
	}
	if n.Email.isSet() {
		if err := validateEmail(n.Email, n.Timeout.Duration); err != nil {
			return fmt.Errorf("config: notify.email: %w", err)
		}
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

// validateEmail checks the static parts of an email target. The files are
// read when the notifier is built.
func validateEmail(e NotifyEmail, timeout time.Duration) error {
	if e.Host == "" || e.From == "" || len(e.To) == 0 {
		return errors.New("needs host, from and to")
	}
	if e.TLS != "" && e.TLS != "starttls" && e.TLS != "implicit" {
		return errors.New("tls must be starttls or implicit")
	}
	if (e.Username == "") != (e.PasswordFile == "") {
		return errors.New("username and password_file go together")
	}
	if e.Port < 0 || e.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	_, err := notify.NewEmail(emailConfig(e, nil, secret.New("x"), timeout))
	return err
}

func emailConfig(e NotifyEmail, ca []byte, pass secret.Secret, timeout time.Duration) notify.EmailConfig {
	cfg := notify.EmailConfig{Host: e.Host, Port: e.Port, Implicit: e.TLS == "implicit", CAPEM: ca,
		Username: e.Username, From: e.From, To: e.To, Timeout: timeout}
	if e.Username != "" {
		cfg.Password = pass
	}
	return cfg
}

func buildEmail(e NotifyEmail, n Notify) (notify.Notifier, error) {
	var ca []byte
	if e.CAFile != "" {
		b, err := os.ReadFile(e.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		ca = b
	}
	var pass secret.Secret
	if e.PasswordFile != "" {
		p, err := secret.FromFile(e.PasswordFile)
		if err != nil {
			return nil, err
		}
		pass = p
	}
	return notify.NewEmail(emailConfig(e, ca, pass, n.Timeout.Duration))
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
		if t.Name == "rocketchat" || t.Name == "matrix" || t.Name == "email" {
			return fmt.Errorf("%s: the names rocketchat, matrix and email are reserved for the global targets", where)
		}
		if _, dup := targets[t.Name]; dup {
			return fmt.Errorf("%s: name is used twice", where)
		}
		targets[t.Name] = t
		switch t.Kind {
		case "rocketchat":
			if t.WebhookFile == "" || t.Homeserver != "" || t.RoomID != "" || t.TokenFile != "" || t.NotifyEmail.isSet() {
				return fmt.Errorf("%s: kind rocketchat needs webhook_file and nothing else", where)
			}
		case "matrix":
			if t.Homeserver == "" || t.RoomID == "" || t.TokenFile == "" || t.WebhookFile != "" || t.NotifyEmail.isSet() {
				return fmt.Errorf("%s: kind matrix needs homeserver, room_id and token_file", where)
			}
			if _, err := notify.NewMatrix(t.Homeserver, t.RoomID, secret.New("x"), n.AllowHTTP, time.Second); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		case "email":
			if t.WebhookFile != "" || t.Homeserver != "" || t.RoomID != "" || t.TokenFile != "" {
				return fmt.Errorf("%s: kind email takes only host, port, tls, ca_file, username, password_file, from and to", where)
			}
			if err := validateEmail(t.NotifyEmail, n.Timeout.Duration); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		default:
			return fmt.Errorf("%s: kind must be rocketchat, matrix or email", where)
		}
	}
	if err := n.checkDistinctTargets(); err != nil {
		return err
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

// checkDistinctTargets refuses a tenant target that sends to the global Matrix
// room or Rocket.Chat webhook, or to the room or webhook of another target: the
// findings of one tenant would go to the channel of all tenants or of another
// tenant. The webhook URLs themselves are compared when the files are read
// (TenantNotifiers).
func (n Notify) checkDistinctTargets() error {
	rooms := map[string]string{} // room id -> owner
	hooks := map[string]string{} // cleaned webhook file -> owner
	if n.Matrix.RoomID != "" {
		rooms[n.Matrix.RoomID] = "the global [notify.matrix]"
	}
	if n.RocketChat.WebhookFile != "" {
		hooks[filepath.Clean(n.RocketChat.WebhookFile)] = "the global [notify.rocketchat]"
	}
	for _, t := range n.Targets {
		switch t.Kind {
		case "matrix":
			if other, ok := rooms[t.RoomID]; ok {
				return fmt.Errorf("config: notify.target %q: room_id %s is also used by %s (each tenant target needs its own room)", t.Name, t.RoomID, other)
			}
			rooms[t.RoomID] = fmt.Sprintf("notify.target %q", t.Name)
		case "rocketchat":
			f := filepath.Clean(t.WebhookFile)
			if other, ok := hooks[f]; ok {
				return fmt.Errorf("config: notify.target %q: webhook_file %s is also used by %s (each tenant target needs its own webhook)", t.Name, t.WebhookFile, other)
			}
			hooks[f] = fmt.Sprintf("notify.target %q", t.Name)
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
	if n.Email.isSet() {
		em, err := buildEmail(n.Email, n)
		if err != nil {
			return notify.Fanout{}, fmt.Errorf("notify.email: %w", err)
		}
		f.Targets = append(f.Targets, em)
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
	if err := n.checkDistinctWebhooks(); err != nil {
		return nil, err
	}
	var out []TenantNotifier
	for _, tn := range c.Tenants {
		for _, name := range tn.Notify {
			t := byName[name]
			var nt notify.Notifier
			var err error
			switch t.Kind {
			case "rocketchat":
				nt, err = buildRocketChat(t.WebhookFile, n)
			case "email":
				nt, err = buildEmail(t.NotifyEmail, n)
			default:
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

// checkDistinctWebhooks reads the webhook files and refuses a tenant target
// whose webhook URL is the global one or the one of another target (two files
// with the same URL).
func (n Notify) checkDistinctWebhooks() error {
	seen := map[string]string{} // webhook URL -> owner
	if n.RocketChat.WebhookFile != "" {
		hook, err := secret.FromFile(n.RocketChat.WebhookFile)
		if err != nil {
			return fmt.Errorf("notify.rocketchat: %w", err)
		}
		seen[hook.Reveal()] = "the global [notify.rocketchat]"
	}
	for _, t := range n.Targets {
		if t.Kind != "rocketchat" {
			continue
		}
		hook, err := secret.FromFile(t.WebhookFile)
		if err != nil {
			return fmt.Errorf("notify.target %q: %w", t.Name, err)
		}
		u := hook.Reveal()
		if other, ok := seen[u]; ok {
			return fmt.Errorf("notify.target %q: the webhook URL in %s is also used by %s (each tenant target needs its own webhook)", t.Name, t.WebhookFile, other)
		}
		seen[u] = fmt.Sprintf("notify.target %q", t.Name)
	}
	return nil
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
		st := semaphore.Template{Alias: t.Alias, AllowedVars: t.AllowedVars, TemplateID: t.SemaphoreTemplateID}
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
	if err := requireTCPOptIn("mcp.listen", m.Listen, m.AllowTCPListen); err != nil {
		return err
	}
	for _, o := range m.AllowedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.User != nil {
			return fmt.Errorf("config: mcp.allowed_origins entry %q must look like https://host[:port]", o)
		}
	}
	return m.ResourceMetadata.validate()
}

// validate checks [mcp.resource_metadata] when it is set.
func (m MCPResourceMetadata) validate() error {
	if !m.Enabled() {
		return nil
	}
	u, err := mcpHTTPSURL(m.Resource)
	if err != nil {
		return fmt.Errorf("config: mcp.resource_metadata.resource: %w", err)
	}
	if !mcpResourcePathRE.MatchString(u.Path) || strings.Contains(u.Path, "/./") || strings.Contains(u.Path, "/../") ||
		strings.HasSuffix(u.Path, "/.") || strings.HasSuffix(u.Path, "/..") {
		return errors.New("config: mcp.resource_metadata.resource path may only hold plain segments of [A-Za-z0-9._~-]")
	}
	if len(m.AuthorizationServers) == 0 || len(m.AuthorizationServers) > mcpMaxAuthServers {
		return fmt.Errorf("config: mcp.resource_metadata.authorization_servers needs 1 to %d entries", mcpMaxAuthServers)
	}
	seen := map[string]bool{}
	for _, a := range m.AuthorizationServers {
		if _, err := mcpHTTPSURL(a); err != nil {
			return fmt.Errorf("config: mcp.resource_metadata.authorization_servers entry %q: %w", a, err)
		}
		if seen[a] {
			return fmt.Errorf("config: mcp.resource_metadata.authorization_servers entry %q is given twice", a)
		}
		seen[a] = true
	}
	if len(m.ScopesSupported) > mcpMaxScopes {
		return fmt.Errorf("config: mcp.resource_metadata.scopes_supported has more than %d entries", mcpMaxScopes)
	}
	for _, sc := range m.ScopesSupported {
		if !mcpScopeRE.MatchString(sc) {
			return fmt.Errorf("config: mcp.resource_metadata.scopes_supported entry %q is not a valid scope", sc)
		}
	}
	return nil
}

// mcpHTTPSURL parses an absolute https URL without user info, query or fragment.
func mcpHTTPSURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("must be an absolute https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "#?%\"\\ ") {
		return nil, errors.New("must have no user info, query, fragment, quote, space or percent escape")
	}
	return u, nil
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

func (c *Config) validateArch() error {
	a := c.Arch
	if err := checkFeedURL("arch.url", a.URL, a.AllowHTTP); err != nil {
		return err
	}
	if d := a.Refresh.Duration; d < ExploitMinRefresh || d > ExploitMaxRefresh {
		return errors.New("config: arch.refresh must be between 1h and 168h")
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
