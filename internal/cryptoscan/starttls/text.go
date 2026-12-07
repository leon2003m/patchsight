package starttls

import (
	"bytes"
	"strings"
)

// reply is one numeric reply (SMTP, FTP): the three-digit code and the text of every line.
type reply struct {
	code  string
	lines []string
}

func (r reply) String() string { return r.code + " " + strings.Join(r.lines, " ") }

// readReply reads a reply that may have several lines ("250-..." then "250 ...").
func (s *session) readReply() (reply, error) {
	var r reply
	for {
		line, err := s.readLine()
		if err != nil {
			return r, err
		}
		if len(line) < 3 || !isDigits(line[:3]) || (len(line) > 3 && line[3] != ' ' && line[3] != '-') {
			return r, protoErr("reply", line)
		}
		code := string(line[:3])
		if r.code != "" && code != r.code {
			return r, protoErr("reply code change", line)
		}
		r.code = code
		r.lines = append(r.lines, strings.TrimSpace(string(line[3:])))
		if len(line) == 3 || line[3] == ' ' {
			return r, nil
		}
	}
}

func isDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// exchange sends cmd (if not empty) and reads one reply.
func (s *session) exchange(cmd string) (reply, error) {
	if cmd != "" {
		if err := s.send(cmd); err != nil {
			return reply{}, err
		}
	}
	return s.readReply()
}

// expectCode reads or sends as exchange does, and requires the reply code want.
func (s *session) expectCode(cmd, want string) (reply, error) {
	r, err := s.exchange(cmd)
	if err == nil && r.code != want {
		err = protoErr("reply", []byte(r.String()))
	}
	return r, err
}

// finishNumeric judges the answer to the upgrade command: the code ok means go on, 4xx and 5xx
// mean that the server refuses TLS.
func finishNumeric(r reply, ok string) error {
	switch {
	case r.code == ok:
		return nil
	case r.code[0] == '4' || r.code[0] == '5':
		return ErrNoTLS
	}
	return protoErr("reply", []byte(r.String()))
}

func smtpUpgrade(s *session) error {
	if _, err := s.expectCode("", "220"); err != nil {
		return err
	}
	r, err := s.expectCode("EHLO "+ehloName, "250")
	if err != nil {
		return err
	}
	offered := false
	for _, l := range r.lines[1:] {
		offered = offered || strings.EqualFold(strings.Fields(l + " x")[0], "STARTTLS")
	}
	if !offered {
		return ErrNoTLS
	}
	if r, err = s.exchange("STARTTLS"); err != nil {
		return err
	}
	return finishNumeric(r, "220")
}

func ftpUpgrade(s *session) error {
	if _, err := s.expectCode("", "220"); err != nil {
		return err
	}
	r, err := s.exchange("AUTH TLS")
	if err != nil {
		return err
	}
	return finishNumeric(r, "234")
}

func pop3Upgrade(s *session) error {
	line, err := s.readLine()
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(line, []byte("+OK")) {
		return protoErr("greeting", line)
	}
	if err = s.send("STLS"); err != nil {
		return err
	}
	if line, err = s.readLine(); err != nil {
		return err
	}
	switch {
	case bytes.HasPrefix(line, []byte("+OK")):
		return nil
	case bytes.HasPrefix(line, []byte("-ERR")):
		return ErrNoTLS
	}
	return protoErr("STLS reply", line)
}

// imapTagged sends "tag cmd" and reads lines until the tagged completion. It returns the untagged
// lines and the status word (OK, NO, BAD).
func (s *session) imapTagged(tag, cmd string) ([]string, string, error) {
	if err := s.send(tag + " " + cmd); err != nil {
		return nil, "", err
	}
	var untagged []string
	for {
		line, err := s.readLine()
		if err != nil {
			return nil, "", err
		}
		f := strings.Fields(string(line))
		switch {
		case len(f) >= 2 && f[0] == tag:
			return untagged, strings.ToUpper(f[1]), nil
		case len(f) >= 1 && f[0] == "*":
			untagged = append(untagged, string(line))
		}
	}
}

func imapUpgrade(s *session) error {
	line, err := s.readLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(string(line)), "* OK") {
		return protoErr("greeting", line)
	}
	untagged, status, err := s.imapTagged("a1", "CAPABILITY")
	if err != nil {
		return err
	}
	if status != "OK" {
		return protoErr("CAPABILITY status", []byte(status))
	}
	offered := false
	for _, u := range untagged {
		f := strings.Fields(strings.ToUpper(u))
		if len(f) >= 2 && f[1] == "CAPABILITY" {
			for _, c := range f[2:] {
				offered = offered || c == "STARTTLS"
			}
		}
	}
	if !offered {
		return ErrNoTLS
	}
	if _, status, err = s.imapTagged("a2", "STARTTLS"); err != nil {
		return err
	}
	switch status {
	case "OK":
		return nil
	case "NO", "BAD":
		return ErrNoTLS
	}
	return protoErr("STARTTLS status", []byte(status))
}
