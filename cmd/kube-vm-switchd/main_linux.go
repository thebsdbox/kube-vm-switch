//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"kube-vm-switch/api"
	"kube-vm-switch/internal/control"
	"kube-vm-switch/internal/dataplane"
	"kube-vm-switch/internal/switcher"
)

func run() (result error) {
	uplink := flag.String("uplink", "", "explicit Ethernet uplink; never auto-detected")
	socket := flag.String("socket", api.DefaultSocket, "owner-only Unix control socket")
	object := flag.String("bpf-object", "/usr/local/lib/kube-vm-switch/switch.bpf.o", "compiled BPF ELF object")
	mark := flag.Uint("mark-bit", 1<<30, "single skb mark bit reserved exclusively for this switch")
	promisc := flag.Bool("manage-promisc", false, "explicitly allow enabling uplink promiscuous mode until graceful shutdown")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *uplink == "" {
		return errors.New("--uplink is required")
	}
	if uint64(*mark) > 0xffffffff {
		return errors.New("--mark-bit must fit uint32")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// Bind before loading anything: a second instance cannot alter networking.
	listener, err := control.Listen(*socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	updates := make(chan netlink.LinkUpdate, 256)
	watchErrors := make(chan error, 1)
	if err := netlink.LinkSubscribeWithOptions(updates, ctx.Done(), netlink.LinkSubscribeOptions{
		ErrorCallback: func(err error) {
			select {
			case watchErrors <- err:
			default:
			}
		},
	}); err != nil {
		return fmt.Errorf("subscribe to link lifecycle: %w", err)
	}
	backend, err := dataplane.Open(dataplane.Options{Uplink: *uplink, Object: *object, MarkBit: uint32(*mark), ManagePromisc: *promisc})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, backend.Close()) }()
	manager := switcher.New(backend)
	defer func() { result = errors.Join(result, manager.Close()) }()
	server := &http.Server{
		Handler: control.NewHandler(manager), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 8192,
	}
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.Serve(listener) }()
	slog.Info("switch ready", "uplink", *uplink, "socket", *socket, "max_ports", switcher.MaxPorts)
	running := true
	for running {
		select {
		case <-ctx.Done():
			running = false
		case err := <-serverErrors:
			if !errors.Is(err, http.ErrServerClosed) {
				result = err
			}
			running = false
		case err := <-watchErrors:
			result = fmt.Errorf("link monitor lost synchronization: %w", err)
			running = false
		case update, ok := <-updates:
			if !ok {
				result = errors.New("link monitor closed")
				running = false
				continue
			}
			if update.Link == nil {
				continue
			}
			a := update.Link.Attrs()
			if a.Index == backend.UplinkIndex() {
				if update.Header.Type == unix.RTM_DELLINK || a.Name != *uplink || a.HardwareAddr.String() != backend.UplinkMAC().String() || a.MasterIndex != 0 || a.Flags&net.FlagUp == 0 {
					result = errors.New("uplink disappeared or changed identity/state; stopping safely")
					running = false
				}
			} else if update.Header.Type == unix.RTM_DELLINK {
				if err := manager.RemoveInterface(a.Index); err != nil {
					result = fmt.Errorf("retire deleted port: %w", err)
					running = false
				}
			}
		}
	}
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := server.Shutdown(shutdown); err != nil {
		result = errors.Join(result, err, server.Close())
	}
	return result
}

func main() {
	if err := run(); err != nil {
		slog.Error("switch stopped")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
