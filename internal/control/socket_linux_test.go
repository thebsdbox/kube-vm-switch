package control

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Keep successful listener tests out of /tmp: writable ancestors are deliberately
// forbidden. The checkout and its ancestors must satisfy the same policy.
func socketTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".socket-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	absolute, err := filepath.Abs(directory)
	if err != nil {
		t.Fatal(err)
	}
	return absolute
}

func TestListenPermissionsAndExistingSocket(t *testing.T) {
	root := socketTestDirectory(t)
	path := filepath.Join(root, "private", "control.sock")
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for name, mode := range map[string]os.FileMode{filepath.Dir(path): 0700, path: 0600} {
		info, err := os.Lstat(name)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s: info=%v error=%v; want mode %o", name, info, err, mode)
		}
	}
	if other, err := Listen(path); err == nil {
		other.Close()
		t.Fatal("overwrote existing listener")
	}
	connection, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("original socket was disturbed: %v", err)
	}
	connection.Close()
}

func TestListenRejectsUnsafePaths(t *testing.T) {
	root := socketTestDirectory(t)
	if _, err := Listen("relative.sock"); err == nil {
		t.Fatal("accepted relative path")
	}
	if _, err := Listen(root + "/../control.sock"); err == nil {
		t.Fatal("accepted unclean path")
	}
	if err := os.WriteFile(filepath.Join(root, "existing"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("existing", filepath.Join(root, "target-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "directory-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "unsafe"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "unsafe"), 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{
		"existing", "target-link", "directory-link/control.sock",
		"unsafe/control.sock", "unsafe/nested/control.sock", "public/control.sock",
	} {
		t.Run(relative, func(t *testing.T) {
			listener, err := Listen(filepath.Join(root, relative))
			if err == nil {
				listener.Close()
				t.Fatal("accepted unsafe path")
			}
		})
	}
	data, err := os.ReadFile(filepath.Join(root, "existing"))
	if err != nil || string(data) != "preserve" {
		t.Fatal("existing file was changed")
	}
	stale := filepath.Join(root, "stale.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	if listener, err := Listen(stale); err == nil {
		listener.Close()
		t.Fatal("overwrote stale socket")
	}
	if _, err := os.Lstat(stale); err != nil {
		t.Fatal("stale socket was removed")
	}
}
