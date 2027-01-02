package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "s3cr3t-canary-value"

func TestRedaction(t *testing.T) {
	s := New(canary)
	type wrap struct{ Token Secret }
	outs := []string{
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %d", s, s, s, s, s, s, s),
		fmt.Sprintf("%+v", wrap{s}), fmt.Sprintf("%#v", &wrap{s}),
	}
	j, err := json.Marshal(wrap{s})
	if err != nil {
		t.Fatal(err)
	}
	outs = append(outs, string(j))
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "token", s)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "token", s)
	outs = append(outs, buf.String())
	for _, o := range outs {
		if strings.Contains(o, canary) {
			t.Errorf("secret leaked in %q", o)
		}
	}
	if s.Reveal() != canary {
		t.Error("Reveal broken")
	}
}

func TestFromFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	if err := os.WriteFile(p, []byte("  abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := FromFile(p)
	if err != nil || s.Reveal() != "abc" {
		t.Fatalf("got %v %v", s.Reveal(), err)
	}
	if err := os.WriteFile(p, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromFile(p); err == nil {
		t.Error("empty file must fail")
	}
	if _, err := FromFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file must fail")
	}
}

func TestIsSetAndAccessors(t *testing.T) {
	var zero Secret
	if zero.IsSet() || zero.Reveal() != "" {
		t.Error("zero value must be unset")
	}
	s := New(canary)
	if !s.IsSet() || s.Reveal() != canary {
		t.Error("New value lost")
	}
	if s.String() != redacted || s.GoString() != redacted {
		t.Errorf("%q %q", s.String(), s.GoString())
	}
	b, err := s.MarshalText()
	if err != nil || string(b) != redacted || strings.Contains(string(b), canary) {
		t.Errorf("%q %v", b, err)
	}
}

func TestFromFileErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := FromFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file must fail")
	}
	p := filepath.Join(dir, "blank")
	if err := os.WriteFile(p, []byte(" \n\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := FromFile(p)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("blank file: %v", err)
	}
}
