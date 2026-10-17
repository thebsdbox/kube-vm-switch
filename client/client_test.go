package client_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kube-vm-switch/api"
	"kube-vm-switch/client"
	"kube-vm-switch/internal/control"
	"kube-vm-switch/internal/switcher"
)

type backend struct{}

func (backend) Add(port api.Port) (api.Port, error) {
	if port.ID == "backend-error" {
		return api.Port{}, errors.New("backend failed")
	}
	port.IfIndex = 7
	return port, nil
}

func (backend) Delete(api.Port) error { return nil }

func unixServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	// Direct bind permits the system test temp directory; production callers
	// use control.Listen, whose stricter permissions have dedicated tests.
	path := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
	return path
}

func TestUnixRoundTrip(t *testing.T) {
	path := unixServer(t, control.NewHandler(switcher.New(backend{})))
	c := client.New(path)
	defer c.Close()
	ctx := context.Background()
	ports, err := c.List(ctx)
	if err != nil || ports == nil || len(ports) != 0 {
		t.Fatalf("empty list: %v %v", ports, err)
	}
	port := api.Port{ID: "vm.eth0", Interface: "tap0", MAC: "02:00:00:00:00:01", IfIndex: 999}
	for i := 0; i < 2; i++ {
		registered, err := c.Register(ctx, port)
		if err != nil || registered.IfIndex != 7 {
			t.Fatalf("register: %v %v", registered, err)
		}
	}
	ports, err = c.List(ctx)
	if err != nil || len(ports) != 1 || ports[0].ID != port.ID {
		t.Fatalf("list: %v %v", ports, err)
	}
	port.Interface = "tap1"
	_, err = c.Register(ctx, port)
	assertStatus(t, err, 409)
	for i := 0; i < 2; i++ {
		if err := c.Remove(ctx, port.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Register(ctx, api.Port{}); err == nil {
		t.Fatal("expected invalid port error")
	} else {
		assertStatus(t, err, 400)
	}
	port.ID = "backend-error"
	_, err = c.Register(ctx, port)
	assertStatus(t, err, 500)
	assertStatus(t, c.Remove(ctx, "bad/id"), 400)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.List(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation not preserved: %v", err)
	}
}

func assertStatus(t *testing.T, err error, status int) {
	t.Helper()
	var failure *client.Error
	if !errors.As(err, &failure) || failure.StatusCode != status {
		t.Fatalf("got %v, want HTTP %d", err, status)
	}
}

func TestBadResponses(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"malformed", "not json", 200},
		{"multiple", "[] []", 200},
		{"oversized", strings.Repeat(" ", 1024*1024+1), 200},
		{"unexpected status", `{"error":"unavailable"}`, 503},
		{"non JSON error", "upstream failed", 500},
		{"redirect", "", 302},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "http://example.invalid/")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			c := client.New(path)
			defer c.Close()
			if _, err := c.List(context.Background()); err == nil {
				t.Fatal("accepted bad response")
			}
		})
	}
}
