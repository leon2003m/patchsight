// Package secret provides a string wrapper that never prints its value.
package secret

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

const redacted = "[REDACTED]"

// Secret holds a sensitive value (API token). Every formatting path
// (fmt verbs, JSON, text, slog) prints "[REDACTED]". The only way to get the
// value is Reveal, which should be called only where the secret is used.
type Secret struct {
	v string
}

// New wraps a value.
func New(v string) Secret { return Secret{v: v} }

// FromFile reads a secret from a file. Surrounding whitespace is trimmed.
// An empty file is an error.
func FromFile(path string) (Secret, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the path comes from the admin's config file
	if err != nil {
		// os errors contain the path only, never file content.
		return Secret{}, fmt.Errorf("read secret file: %w", err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return Secret{}, errors.New("secret file is empty: " + path)
	}
	return Secret{v: v}, nil
}

// Reveal returns the secret value.
func (s Secret) Reveal() string { return s.v }

// IsSet reports whether a value is present.
func (s Secret) IsSet() bool { return s.v != "" }

func (s Secret) String() string   { return redacted }
func (s Secret) GoString() string { return redacted }

// Format implements fmt.Formatter so that %v, %+v, %#v, %s, %q, %x all redact.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON implements json.Marshaler.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// MarshalText implements encoding.TextMarshaler (TOML, YAML, ...).
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }
