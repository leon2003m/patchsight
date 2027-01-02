package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Listen opens the listener for the app. "unix:/path" opens a unix socket
// (mode 0660, see listenUnix). Otherwise addr is host:port and the host must be a loopback
// address, unless allowNonLoopback is set explicitly.
// ListenContext opens a listener while honoring cancellation of startup.
func ListenContext(ctx context.Context, addr string, allowNonLoopback bool) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
		return listenUnix(path)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if !isLoopbackHost(host) && !allowNonLoopback {
		return nil, fmt.Errorf("listen: %q is not a loopback address; set allow_nonloopback = true only if a firewall limits access to the proxy", addr)
	}
	return (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// listenUnix binds the socket in a new private directory (mode 0700) next to
// path, sets its mode to 0660 and then renames it to path. The socket appears
// at path with its final mode: there is no moment when the umask decides who
// can connect. The process umask is not changed (other goroutines can create
// files at the same time).
func listenUnix(path string) (net.Listener, error) {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".pw-sock-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("listener: remove temporary socket directory", "path", dir, "err", err)
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs x; private to the service user
		return nil, err
	}
	tmp := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false) // the socket moves to path; unixListener.Close removes it there
	// oauth2-proxy connects as another user in the same group.
	if err := os.Chmod(tmp, 0o660); err != nil { // #nosec G302 -- socket, group access needed
		_ = l.Close()
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = l.Close()
		return nil, err
	}
	return &unixListener{UnixListener: l, path: path}, nil
}

// unixListener removes the socket file at its final path on Close, as
// net.UnixListener does for the path it was bound to.
type unixListener struct {
	*net.UnixListener
	path string
}

func (u *unixListener) Close() error {
	err := u.UnixListener.Close()
	_ = os.Remove(u.path)
	return err
}
