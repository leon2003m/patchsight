// Package zabbix is a minimal read-only JSON-RPC client for the Zabbix API.
// Only host.get, item.get and history.get can be called.
package zabbix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"patchsight/internal/secret"
)

// MaxResponseBytes caps what we read from the API. Zabbix itself keeps at most
// 65535 bytes of a text item (the collector treats a wire value of 65530 or
// more as cut off). The agent sends list items gzip-compressed and
// base64-encoded ("#pw-gz1 "), which the parsers inflate to at most 4 MiB; JSON escaping can grow a value, so
// leave generous room.
const MaxResponseBytes = 16 << 20

// readOnlyMethods is the complete list of API methods this client can call.
var readOnlyMethods = map[string]bool{
	"host.get":    true,
	"item.get":    true,
	"history.get": true,
}

// Client talks to one Zabbix API endpoint (…/api_jsonrpc.php).
type Client struct {
	url   string
	token secret.Secret
	http  *http.Client
}

// New returns a client. If httpClient is nil a client with the given timeout
// and the default (verifying) TLS configuration is used. It follows no
// redirects: the API token must never be replayed to another place.
func New(url string, token secret.Secret, timeout time.Duration, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{url: url, token: token, http: httpClient}
}

// Host is a monitored host.
type Host struct {
	ID     string   `json:"hostid"`
	Name   string   `json:"host"`
	Groups []string `json:"-"`
	// IPs are the valid addresses of the host's interfaces (see parseIPs), main
	// interface first. Empty when none is known.
	IPs []netip.Addr `json:"-"`
}

// maxHostIPs caps the addresses kept per host.
const maxHostIPs = 16

// iface is one host interface as host.get returns it (all values are strings).
type iface struct {
	IP    string `json:"ip"`
	UseIP string `json:"useip"`
	Main  string `json:"main"`
}

// parseIPs keeps the usable addresses of the interfaces: only interfaces that
// connect by IP (useip=1, not DNS-only), a literal address (no macro, no
// zone), and not empty, unspecified, loopback or multicast. IPv4-mapped IPv6
// is unmapped. Duplicates are dropped; main interfaces come first.
func parseIPs(ifs []iface) []netip.Addr {
	var out []netip.Addr
	for pass := 0; pass < 2; pass++ {
		for _, i := range ifs {
			if (i.Main == "1") != (pass == 0) || i.UseIP != "1" || len(i.IP) > 64 {
				continue
			}
			a, err := netip.ParseAddr(i.IP)
			if err != nil || a.Zone() != "" {
				continue
			}
			a = a.Unmap()
			if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || slices.Contains(out, a) || len(out) >= maxHostIPs {
				continue
			}
			out = append(out, a)
		}
	}
	return out
}

// Item is an item definition. ValueType is Zabbix' history type
// (4 = text, 1 = character, ...).
type Item struct {
	ID        string `json:"itemid"`
	HostID    string `json:"hostid"`
	Key       string `json:"key_"`
	ValueType string `json:"value_type"`
	// State is "0" (normal) or "1" (not supported: the last item run failed).
	State string `json:"state"`
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
	ID      int    `json:"id"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data"`
	} `json:"error"`
}

// ErrTransport marks a failure of the connection to the Zabbix API itself (no answer, an HTTP
// status other than 200, a broken read). It concerns every request, not one item. A request that
// got an answer but failed for its own data (API error, too large, not decodable) does not carry it.
var ErrTransport = errors.New("transport failure")

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	if !readOnlyMethods[method] {
		return fmt.Errorf("zabbix: method %q not allowed", method)
	}
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", Method: method, Params: params, ID: 1})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json-rpc")
	req.Header.Set("Authorization", "Bearer "+c.token.Reveal())

	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error contains the URL but not headers; the token is safe.
		return fmt.Errorf("zabbix %s: %w: %w", method, ErrTransport, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("zabbix %s: %w: HTTP status %d", method, ErrTransport, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("zabbix %s: %w: read: %w", method, ErrTransport, err)
	}
	if len(raw) > MaxResponseBytes {
		return fmt.Errorf("zabbix %s: response larger than %d bytes", method, MaxResponseBytes)
	}
	var rr rpcResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		return fmt.Errorf("zabbix %s: decode: %w", method, err)
	}
	if rr.Error != nil {
		return fmt.Errorf("zabbix %s: API error %d: %s", method, rr.Error.Code, rr.Error.Message)
	}
	if rr.Result == nil {
		return errors.New("zabbix " + method + ": empty result")
	}
	if err := json.Unmarshal(rr.Result, out); err != nil {
		return fmt.Errorf("zabbix %s: decode result: %w", method, err)
	}
	return nil
}

// hostMonitored is the Zabbix host status of a monitored host; 1 is disabled.
const hostMonitored = "0"

// ItemSource is the read side of the Zabbix client that the collector and the asset version reader
// need (*Client implements it). Tests give them a fake.
type ItemSource interface {
	Hosts(ctx context.Context) ([]Host, error)
	Items(ctx context.Context, hostIDs, keys []string) ([]Item, error)
	LatestValue(ctx context.Context, it Item) (string, time.Time, bool, error)
}

// Hosts returns the monitored hosts visible to the token, with their host-group
// names. A host that is disabled in Zabbix (status 1) is not returned: it counts
// as retired, the same as a host deleted in Zabbix.
func (c *Client) Hosts(ctx context.Context) ([]Host, error) {
	var raw []struct {
		Host
		HostGroups []struct {
			Name string `json:"name"`
		} `json:"hostgroups"`
		Interfaces []iface `json:"interfaces"`
	}
	params := map[string]any{
		"output":           []string{"hostid", "host"},
		"selectHostGroups": []string{"name"},
		"selectInterfaces": []string{"ip", "useip", "main"},
		"filter":           map[string]any{"status": hostMonitored},
	}
	if err := c.call(ctx, "host.get", params, &raw); err != nil {
		return nil, err
	}
	hosts := make([]Host, 0, len(raw))
	for _, r := range raw {
		h := r.Host
		h.IPs = parseIPs(r.Interfaces)
		for _, g := range r.HostGroups {
			h.Groups = append(h.Groups, g.Name)
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// Items returns the definitions of the given item keys on the given hosts.
func (c *Client) Items(ctx context.Context, hostIDs, keys []string) ([]Item, error) {
	var items []Item
	params := map[string]any{
		"output":  []string{"itemid", "hostid", "key_", "value_type", "state"},
		"hostids": hostIDs,
		"filter":  map[string]any{"key_": keys},
	}
	if err := c.call(ctx, "item.get", params, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// LatestValue returns the newest history value of an item and the time Zabbix
// recorded it (zero if unreadable), or ok=false if the item has no history.
// The text is untrusted. Zabbix cuts it silently at 65535 bytes, so callers
// must not treat a value of that size as complete (plain or compressed: the
// size of the stored value counts, not of the decoded one).
func (c *Client) LatestValue(ctx context.Context, it Item) (value string, clock time.Time, ok bool, err error) {
	var rows []struct {
		Value string `json:"value"`
		Clock string `json:"clock"`
	}
	params := map[string]any{
		"output":    []string{"value", "clock"},
		"history":   it.ValueType,
		"itemids":   []string{it.ID},
		"sortfield": "clock",
		"sortorder": "DESC",
		"limit":     1,
	}
	if err := c.call(ctx, "history.get", params, &rows); err != nil {
		return "", time.Time{}, false, err
	}
	if len(rows) == 0 {
		return "", time.Time{}, false, nil
	}
	if sec, err := strconv.ParseInt(rows[0].Clock, 10, 64); err == nil && sec > 0 {
		clock = time.Unix(sec, 0).UTC()
	}
	return rows[0].Value, clock, true, nil
}
