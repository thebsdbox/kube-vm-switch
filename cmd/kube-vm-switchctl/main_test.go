package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"kube-vm-switch/api"
)

func TestFlags(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"no command", nil},
		{"unknown command", []string{"unknown"}},
		{"missing register flags", []string{"register", "--id", "vm"}},
		{"missing remove ID", []string{"remove"}},
		{"extra list argument", []string{"list", "extra"}},
		{"late socket", []string{"list", "--socket", "/not-used.sock"}},
		{"missing socket value", []string{"--socket"}},
		{"empty socket", []string{"--socket", "", "list"}},
		{"extra register argument", []string{"register", "--id", "vm", "stray", "--interface", "tap0"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := run(context.Background(), test.args, io.Discard, io.Discard); err == nil {
				t.Fatal("expected usage error")
			}
		})
	}
}

func TestHelp(t *testing.T) {
	var output bytes.Buffer
	if err := run(context.Background(), []string{"--help"}, io.Discard, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "must precede") || !strings.Contains(output.String(), "--interface") {
		t.Fatal("missing flag ordering or register documentation")
	}
	for _, command := range []string{"register", "remove", "list"} {
		if err := run(context.Background(), []string{command, "--help"}, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGlobalSocketAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, []string{"--socket", "/not-used.sock", "list"}, io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("global socket flag was not parsed: %v", err)
	}
}

func TestTable(t *testing.T) {
	var output bytes.Buffer
	ports := []api.Port{{ID: "vm.eth0", Interface: "tap0", MAC: "02:00:00:00:00:01", IfIndex: 7}}
	if err := printPorts(&output, ports); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ID", "INTERFACE", "MAC", "IFINDEX", "vm.eth0", "tap0", "02:00:00:00:00:01", "7"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("table missing %q: %s", expected, &output)
		}
	}
	if err := printPorts(failingWriter{}, ports); err == nil {
		t.Fatal("ignored output error")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
