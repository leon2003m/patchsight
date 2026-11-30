package inventory

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// GzipPrefix starts a compressed item value: this prefix (with its one space),
// then the standard base64 (no line wraps) of the gzip of the plain value.
// The plain value keeps its own "#pw-v1 <type>" header. Plain values stay
// accepted. Exactly one level of compression is allowed.
const GzipPrefix = "#pw-gz1 "

// gzipTag is the part of the prefix without the space: a value that starts
// with it but not with GzipPrefix is a broken compressed value, never plain.
const gzipTag = "#pw-gz1"

// decode is the one central step every item value goes through before it is
// parsed. It judges the size of what Zabbix stored (the wire value): 65530
// bytes or more is probably cut, plain or compressed. A compressed value is
// then decoded within MaxValueBytes; the result may exceed TruncatedAtBytes,
// because that limit applies to the wire only.
func decode(wire string) (string, error) {
	if err := checkWireSize(wire); err != nil {
		return "", err
	}
	if !strings.HasPrefix(wire, gzipTag) {
		return wire, nil
	}
	if !strings.HasPrefix(wire, GzipPrefix) {
		return "", fmt.Errorf("%w: prefix without space", ErrBadEncoding)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimRight(wire[len(GzipPrefix):], " \t\r\n"))
	if err != nil {
		return "", fmt.Errorf("%w: base64", ErrBadEncoding)
	}
	br := bytes.NewReader(raw)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return "", fmt.Errorf("%w: gzip header", ErrBadEncoding)
	}
	zr.Multistream(false)
	// Read one byte more than allowed: a bomb stops here instead of filling memory.
	out, err := io.ReadAll(io.LimitReader(zr, MaxValueBytes+1))
	if err != nil {
		return "", fmt.Errorf("%w: gzip stream", ErrBadEncoding)
	}
	if len(out) > MaxValueBytes {
		return "", ErrTooLarge
	}
	if br.Len() > 0 {
		return "", fmt.Errorf("%w: data after the gzip stream", ErrBadEncoding)
	}
	s := string(out)
	switch {
	case s == "":
		return "", fmt.Errorf("%w: empty payload", ErrBadEncoding)
	case strings.HasPrefix(s, gzipTag):
		return "", fmt.Errorf("%w: nested compression", ErrBadEncoding)
	}
	return s, nil
}

// checkWireSize rejects a wire value that is too large or probably truncated
// by Zabbix.
func checkWireSize(s string) error {
	switch {
	case len(s) > MaxValueBytes:
		return ErrTooLarge
	case len(s) >= TruncatedAtBytes:
		return ErrTruncated
	}
	return nil
}

// agentFailureRe matches the last line pw-compress.sh prints when the wrapped
// script fails: "<script> failed with exit status N" or "<script> printed nothing".
var agentFailureRe = regexp.MustCompile(`^(pw-[a-z0-9-]+\.sh) (failed with exit status ([0-9]{1,3})|printed nothing)$`)

// AgentFailure reports whether a value without a header is the failure message
// of pw-compress.sh. It returns the script name and the exit status ("" when
// the script printed nothing). Only these two fields are taken from the value:
// the rest is the script's stderr and is never logged.
func AgentFailure(wire string) (script, status string, ok bool) {
	if strings.HasPrefix(wire, "#pw-") {
		return "", "", false
	}
	s := strings.TrimRight(wire, " \t\r\n")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	m := agentFailureRe.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	return m[1], m[3], true
}
