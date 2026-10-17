package control

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Listen creates an owner-only Unix socket without changing the process umask.
// Every ancestor must be a real directory owned by root or the effective user,
// with no group/world write bits. The immediate directory must additionally be
// owned by the effective user and private (0700 or stricter). Missing directories
// are created with mode 0700. Existing targets, including stale sockets, are
// never removed. In particular, paths below a writable /tmp are rejected.
// As with other owner-only filesystem resources, root and same-UID processes
// are trusted not to replace path components concurrently.
func Listen(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return nil, fmt.Errorf("control socket path must be absolute and contain no NUL")
	}
	if filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("control socket path must be clean and name a socket")
	}
	directory := filepath.Dir(path)
	current := "/"
	components := strings.Split(strings.TrimPrefix(directory, "/"), "/")
	if err := checkDirectory(current, directory == current); err != nil {
		return nil, err
	}
	for _, component := range components {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
			return nil, fmt.Errorf("create socket directory: %w", err)
		}
		if err := checkDirectory(current, current == directory); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("control socket target already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect socket target: %w", err)
	}
	// The private directory prevents other users connecting during the interval
	// between bind and chmod. ListenUnix also refuses an existing target at bind.
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen on control socket: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("secure control socket: %w", err)
	}
	return listener, nil
}

func checkDirectory(path string, private bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect socket directory %s: %w", path, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket directory must not be a symlink or non-directory: %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return fmt.Errorf("socket directory has an untrusted owner: %s", path)
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("socket directory is group/world writable: %s", path)
	}
	if private && (stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("immediate socket directory must be owner-only: %s", path)
	}
	return nil
}
