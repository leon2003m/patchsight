package web

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// Listen opens the listener for the app. "unix:/path" opens a unix socket
// (mode 0660). Otherwise addr is host:port and the host must be a loopback
// address, unless allowNonLoopback is set explicitly.
func Listen(addr string, allowNonLoopback bool) (net.Listener, error) {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		if path == "" {
			return nil, errors.New("listen: empty unix socket path")
		}
		if fi, err := os.Lstat(path); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return nil, fmt.Errorf("listen: %s exists and is not a socket", path)
			}
			if err := os.Remove(path); err != nil { // stale socket
				return nil, err
			}
		}
		l, err := net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		// oauth2-proxy connects as another user in the same group.
		if err := os.Chmod(path, 0o660); err != nil { // #nosec G302 -- socket, group access needed
			_ = l.Close()
			return nil, err
		}
		return l, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if !isLoopbackHost(host) && !allowNonLoopback {
		return nil, fmt.Errorf("listen: %q is not a loopback address; set allow_nonloopback = true only if a firewall limits access to the proxy", addr)
	}
	return net.Listen("tcp", addr)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
