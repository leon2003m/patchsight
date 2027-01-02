package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// parseAgentJSON reads the common frame of the JSON items of the host scans (crypto, firmware): the
// header "#pw-v1 <name>", one JSON document that is decoded into v, the format version (errFormat if it
// is not wantFormat) and the "generated" time (RFC 3339, returned in UTC).
func parseAgentJSON(wire, name string, wantFormat int, errFormat error, v any) (time.Time, error) {
	s, err := decode(wire)
	if err != nil {
		return time.Time{}, err
	}
	head, body, ok := strings.Cut(s, "\n")
	if !ok || head != "#pw-v1 "+name {
		return time.Time{}, ErrBadHeader
	}
	if err := json.Unmarshal([]byte(body), v); err != nil {
		return time.Time{}, fmt.Errorf("%w: %s json", ErrBadHeader, name)
	}
	var h struct {
		Format    int    `json:"format"`
		Generated string `json:"generated"`
	}
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		return time.Time{}, fmt.Errorf("%w: %s json", ErrBadHeader, name)
	}
	if h.Format != wantFormat {
		return time.Time{}, errFormat
	}
	if len(h.Generated) > 40 {
		return time.Time{}, ErrBadHeader
	}
	t, err := time.Parse(time.RFC3339, h.Generated)
	if err != nil {
		return time.Time{}, ErrBadHeader
	}
	return t.UTC(), nil
}

// agentScan is what ParseAgent needs from a parsed scan: take the generated time, check the limits and
// clip the texts.
type agentScan interface {
	setGenerated(time.Time)
	check() error
	clip()
}

// ParseAgent parses a JSON scan item (see parseAgentJSON), then checks and clips it. On any error the
// zero value is returned: the host is then not covered.
func ParseAgent[T any, P interface {
	*T
	agentScan
}](wire, name string, wantFormat int, errFormat error) (T, error) {
	var v T
	t, err := parseAgentJSON(wire, name, wantFormat, errFormat, &v)
	if err != nil {
		return *new(T), err
	}
	p := P(&v)
	p.setGenerated(t)
	if err := p.check(); err != nil {
		return *new(T), err
	}
	p.clip()
	return v, nil
}
