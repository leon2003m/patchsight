package starttls

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
)

// session holds one negotiation: the connection and the number of bytes that may still be read.
type session struct {
	ctx    context.Context
	conn   net.Conn
	budget int
}

var errTooLarge = errors.New("response is too large")

// readN reads exactly n bytes and takes them from the budget.
func (s *session) readN(n int) ([]byte, error) {
	if n < 0 || n > s.budget {
		return nil, errTooLarge
	}
	s.budget -= n
	buf := make([]byte, n)
	if _, err := io.ReadFull(s.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// readLine reads up to and including LF, and returns the line without CR LF. It reads one byte at
// a time, so it never takes bytes that belong to the TLS handshake.
func (s *session) readLine() ([]byte, error) {
	data, err := s.readUntil("\n")
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(data[:len(data)-1], []byte{'\r'}), nil
}

// readUntil reads byte by byte until the data ends with one of the markers, and returns the data.
func (s *session) readUntil(markers ...string) ([]byte, error) {
	var data []byte
	for {
		b, err := s.readN(1)
		if err != nil {
			return nil, err
		}
		data = append(data, b[0])
		for _, m := range markers {
			if bytes.HasSuffix(data, []byte(m)) {
				return data, nil
			}
		}
	}
}

func (s *session) write(p []byte) error {
	_, err := s.conn.Write(p)
	return err
}

func (s *session) send(line string) error {
	return s.write([]byte(line + "\r\n"))
}
