//go:build linux

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"kube-vm-switch/api"
	"kube-vm-switch/client"
)

// This suite never operates on links in the caller's network namespace. Every
// link, address, neighbor entry, and promiscuous-mode change belongs to one of
// the four namespaces created here. No shell or user-supplied command is used.
func TestSwitchNetworkNamespaces(t *testing.T) {
	if os.Getenv("KUBE_VM_SWITCH_NETNS_TEST") != "1" {
		t.Skip("opt in with KUBE_VM_SWITCH_NETNS_TEST=1; requires root, Linux 6.6+ TCX, and built daemon/BPF object")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit network-namespace test requires root")
	}
	ip := requireExecutable(t, "ip")
	ping := requireExecutable(t, "ping")
	cat := requireExecutable(t, "cat") // Reads only per-netns ICMP counters.
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "bin", "kube-vm-switchd")
	object := filepath.Join(root, "build", "switch.bpf.o")
	for _, path := range []string{binary, object} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			t.Fatalf("required built artifact %s is missing, empty, or not regular: %v", path, err)
		}
		if path == binary && info.Mode().Perm()&0111 == 0 {
			t.Fatalf("daemon is not executable: %s", path)
		}
	}

	// /tmp and user-home ancestors are deliberately avoided: the socket server
	// rejects writable ancestors, even when the final directory is private.
	runDir, err := os.MkdirTemp("/run", "kvs-netns-test-")
	if err != nil {
		t.Fatalf("create private runtime directory under /run: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(runDir); err != nil {
			t.Errorf("remove owned runtime directory: %v", err)
		}
	})
	if err := os.Chmod(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Base(runDir)
	sw, wire, vm1, vm2 := prefix+"-sw", prefix+"-wire", prefix+"-vm1", prefix+"-vm2"
	for _, ns := range []string{sw, wire, vm1, vm2} {
		mustCommand(t, ip, "netns", "add", ns)
		// Register only after successful creation: never delete an existing ns.
		t.Cleanup(func() {
			if output, err := boundedCommand(ip, "netns", "delete", ns); err != nil {
				t.Errorf("delete owned namespace %s: %v\n%s", ns, err, output)
			}
		})
		mustCommand(t, ip, "-n", ns, "link", "set", "dev", "lo", "up")
	}
	// Create both ends directly inside owned namespaces, never in the host ns.
	mustCommand(t, ip, "-n", sw, "link", "add", "uplink", "type", "veth", "peer", "name", "eth0", "netns", wire)
	mustCommand(t, ip, "-n", sw, "link", "add", "p1", "type", "veth", "peer", "name", "eth0", "netns", vm1)
	mustCommand(t, ip, "-n", sw, "link", "add", "p2", "type", "veth", "peer", "name", "eth0", "netns", vm2)
	type endpoint struct{ ns, iface, mac, ipv4, ipv6 string }
	endpoints := []endpoint{
		{sw, "uplink", "02:00:00:00:00:01", "192.0.2.1", "2001:db8::1"},
		{wire, "eth0", "02:00:00:00:00:90", "192.0.2.90", "2001:db8::90"},
		{vm1, "eth0", "02:00:00:00:00:11", "192.0.2.11", "2001:db8::11"},
		{vm2, "eth0", "02:00:00:00:00:12", "192.0.2.12", "2001:db8::12"},
	}
	for _, ep := range endpoints {
		mustCommand(t, ip, "-n", ep.ns, "link", "set", "dev", ep.iface, "address", ep.mac)
		mustCommand(t, ip, "-n", ep.ns, "address", "add", ep.ipv4+"/24", "dev", ep.iface)
		mustCommand(t, ip, "-n", ep.ns, "link", "set", "dev", ep.iface, "up")
	}
	for _, port := range []string{"p1", "p2"} {
		mustCommand(t, ip, "-n", sw, "link", "set", "dev", port, "up")
	}

	logPath := filepath.Join(runDir, "daemon.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	socket := filepath.Join(runDir, "control.sock")
	daemon := exec.Command(ip, "netns", "exec", sw, binary, "--uplink", "uplink", "--manage-promisc", "--socket", socket, "--bpf-object", object)
	daemon.Stdout, daemon.Stderr = logFile, logFile
	if err := daemon.Start(); err != nil {
		t.Fatalf("start owned daemon: %v", err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = daemon.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			// Signal only the child we started; never use pkill or process groups.
			if err := daemon.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("SIGTERM owned daemon: %v", err)
			}
			select {
			case <-done:
			case <-time.After(7 * time.Second):
				t.Error("daemon did not stop within seven seconds of SIGTERM")
				_ = daemon.Process.Kill()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Error("owned daemon did not exit after Kill")
				}
			}
		}
		select {
		case <-done:
			if waitErr != nil {
				t.Errorf("daemon exit: %v", waitErr)
			}
		default:
		}
		_ = logFile.Close()
		if t.Failed() {
			if data, err := os.ReadFile(logPath); err == nil {
				t.Logf("daemon log:\n%s", data)
			}
		}
	})
	c := client.New(socket)
	t.Cleanup(c.Close)
	waitForPorts(t, c, done, 0)
	for _, p := range []api.Port{
		{ID: "vm1.eth0", Interface: "p1", MAC: endpoints[2].mac},
		{ID: "vm2.eth0", Interface: "p2", MAC: endpoints[3].mac},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		registered, err := c.Register(ctx, p)
		cancel()
		if err != nil {
			t.Fatalf("register %s: %v", p.ID, err)
		}
		if registered.ID != p.ID || registered.Interface != p.Interface || registered.MAC != p.MAC || registered.IfIndex <= 0 {
			t.Fatalf("unexpected registration: %+v", registered)
		}
	}
	waitForPorts(t, c, done, 2)
	checkMatrix := func(t *testing.T, ipv6 bool) {
		t.Helper()
		for src, from := range endpoints {
			for dst, to := range endpoints {
				if src == dst || (src < 2 && dst < 2) {
					continue
				}
				address, family := to.ipv4, "-4"
				if ipv6 {
					address, family = to.ipv6, "-6"
				}
				t.Run(fmt.Sprintf("%d-to-%d", src, dst), func(t *testing.T) {
					checkPing(t, ip, ping, from.ns, from.iface, family, address, true)
				})
			}
		}
	}
	t.Run("IPv4-host-wire-and-VMs", func(t *testing.T) { checkMatrix(t, false) })
	if t.Failed() {
		t.FailNow()
	}
	t.Run("IPv6-neighbor-discovery", func(t *testing.T) {
		if _, err := exec.LookPath("ping6"); err != nil {
			t.Skip("IPv6 ping utility unavailable; install ping6 for IPv6 coverage")
		}
		// IPv6 is optional only if it cannot be configured in the fresh ns.
		// Once available, all ND and reachability failures are real failures.
		first := endpoints[0]
		if output, err := boundedCommand(ip, "-n", first.ns, "-6", "address", "add", first.ipv6+"/64", "dev", first.iface, "nodad"); err != nil {
			t.Skipf("IPv6 unavailable in isolated namespace: %v: %s", err, output)
		}
		for _, ep := range endpoints[1:] {
			mustCommand(t, ip, "-n", ep.ns, "-6", "address", "add", ep.ipv6+"/64", "dev", ep.iface, "nodad")
		}
		// No static IPv6 neighbors: these pings exercise multicast ND flooding.
		checkMatrix(t, true)
	})
	if t.Failed() {
		t.FailNow()
	}

	t.Run("source-MAC-spoofing", func(t *testing.T) {
		guest, target := endpoints[2], endpoints[1]
		// A permanent destination neighbor ensures spoofed echo requests are
		// actually emitted, rather than merely failing to resolve ARP.
		mustCommand(t, ip, "-n", guest.ns, "neighbor", "replace", target.ipv4, "lladdr", target.mac, "nud", "permanent", "dev", guest.iface)
		before := icmpEchoRequests(t, ip, cat, target.ns)
		mustCommand(t, ip, "-n", guest.ns, "link", "set", "dev", guest.iface, "address", endpoints[3].mac)
		defer mustCommand(t, ip, "-n", guest.ns, "link", "set", "dev", guest.iface, "address", guest.mac)
		checkPing(t, ip, ping, guest.ns, guest.iface, "-4", target.ipv4, false)
		// Checking target ICMP counters avoids a false pass caused solely by
		// replies being delivered to the spoofed MAC's other registered port.
		if after := icmpEchoRequests(t, ip, cat, target.ns); after != before {
			t.Errorf("spoofed echo requests reached wire: InEchos %d -> %d", before, after)
		}
	})
	checkPing(t, ip, ping, vm1, "eth0", "-4", "192.0.2.90", true)

	t.Run("unregister-and-idempotent-remove", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.Remove(ctx, "vm1.eth0")
			cancel()
			if err != nil {
				t.Fatalf("remove attempt %d: %v", i+1, err)
			}
		}
		waitForPorts(t, c, done, 1)
		for _, from := range []endpoint{endpoints[0], endpoints[1], endpoints[3]} {
			// Emit unicast frames even after unregistering. Otherwise an ARP
			// timeout can mask the forwarding result or stall some ping variants.
			mustCommand(t, ip, "-n", from.ns, "neighbor", "replace", "192.0.2.11", "lladdr", endpoints[2].mac, "nud", "permanent", "dev", from.iface)
			checkPing(t, ip, ping, from.ns, from.iface, "-4", "192.0.2.11", false)
		}
		checkPing(t, ip, ping, vm1, "eth0", "-4", "192.0.2.90", false)
		checkPing(t, ip, ping, vm2, "eth0", "-4", "192.0.2.90", true)
	})
	if t.Failed() {
		t.FailNow()
	}
	t.Run("deleted-port-auto-retires", func(t *testing.T) {
		mustCommand(t, ip, "-n", sw, "link", "delete", "dev", "p2")
		waitForPorts(t, c, done, 0)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Remove(ctx, "vm2.eth0"); err != nil {
			t.Fatalf("remove auto-retired port: %v", err)
		}
	})
}

func requireExecutable(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("explicit integration test requires %s: %v", name, err)
	}
	return path
}

func boundedCommand(command string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.WaitDelay = time.Second
	return cmd.CombinedOutput()
}

func mustCommand(t *testing.T, command string, args ...string) []byte {
	t.Helper()
	output, err := boundedCommand(command, args...)
	if err != nil {
		t.Fatalf("%s %q: %v\n%s", command, args, err, output)
	}
	return output
}

func checkPing(t *testing.T, ip, ping, ns, iface, family, address string, reachable bool) {
	t.Helper()
	// GNU inetutils ping does not support iputils' -4/-6/-I options. Each
	// isolated namespace has one interface with the tested subnet, so normal
	// routing selects it unambiguously; ping6 selects the IPv6 address family.
	if family == "-6" {
		ping = requireExecutable(t, "ping6")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ip, "netns", "exec", ns, ping, "-n", "-c", "2", "-w", "4", address)
	// SIGINT makes both ping implementations print received/lost counters.
	// Keep WaitDelay as a hard fallback if a broken probe ignores the signal.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGINT) }
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if reachable {
		if err != nil {
			t.Fatalf("ping %s/%s -> %s: %v\n%s", ns, iface, address, err, output)
		}
		return
	}
	var exit *exec.ExitError
	if ctx.Err() != nil && strings.Contains(string(output), "100% packet loss") {
		return
	}
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("expected packet loss (ping exit 1), got %v from %s -> %s\n%s", err, ns, address, output)
	}
}

func waitForPorts(t *testing.T, c *client.Client, daemonDone <-chan struct{}, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var last string
	for {
		select {
		case <-daemonDone:
			t.Fatal("daemon exited while waiting for control service; see daemon log")
		default:
		}
		ports, err := c.List(ctx)
		if err == nil && len(ports) == count {
			return
		}
		last = fmt.Sprintf("ports=%+v error=%v", ports, err)
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %d ports: %s", count, last)
		case <-daemonDone:
			t.Fatal("daemon exited while polling ports; see daemon log")
		case <-tick.C:
		}
	}
}

func icmpEchoRequests(t *testing.T, ip, cat, ns string) uint64 {
	t.Helper()
	data := mustCommand(t, ip, "netns", "exec", ns, cat, "/proc/net/snmp")
	var header []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "Icmp:" {
			continue
		}
		if header == nil {
			header = fields
			continue
		}
		for i, name := range header {
			if name != "InEchos" || i >= len(fields) {
				continue
			}
			value, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				t.Fatalf("parse ICMP InEchos: %v", err)
			}
			return value
		}
	}
	t.Fatal("per-netns ICMP InEchos counter missing")
	return 0
}
