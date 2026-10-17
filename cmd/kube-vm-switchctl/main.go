// kube-vm-switchctl controls an existing service; it never modifies links itself.
// Global flags must precede the subcommand, for example:
// kube-vm-switchctl --socket /run/kube-vm-switch/control.sock register --id vm.eth0 --interface tap0 --mac 02:00:00:00:00:01
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"text/tabwriter"

	"kube-vm-switch/api"
	"kube-vm-switch/client"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	global := flag.NewFlagSet("kube-vm-switchctl", flag.ContinueOnError)
	global.SetOutput(stderr)
	socket := global.String("socket", api.DefaultSocket, "Unix control socket (global flag; place before subcommand)")
	global.Usage = func() {
		fmt.Fprintln(stderr, "Usage: kube-vm-switchctl [--socket PATH] <register|remove|list> [flags]")
		fmt.Fprintln(stderr, "Global --socket must precede the subcommand.")
		fmt.Fprintln(stderr, "  register --id ID --interface NAME --mac MAC")
		fmt.Fprintln(stderr, "  remove --id ID")
		fmt.Fprintln(stderr, "  list")
		global.PrintDefaults()
	}
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	remaining := global.Args()
	if len(remaining) == 0 {
		global.Usage()
		return errors.New("a subcommand is required")
	}
	command := flag.NewFlagSet(remaining[0], flag.ContinueOnError)
	command.SetOutput(stderr)
	var id, iface, mac string
	switch remaining[0] {
	case "register":
		command.StringVar(&id, "id", "", "stable VM NIC identifier (required)")
		command.StringVar(&iface, "interface", "", "existing TAP or veth interface (required)")
		command.StringVar(&mac, "mac", "", "unicast Ethernet MAC (required)")
	case "remove":
		command.StringVar(&id, "id", "", "stable VM NIC identifier (required)")
	case "list":
	default:
		return fmt.Errorf("unknown subcommand %q", remaining[0])
	}
	if err := command.Parse(remaining[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if command.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", command.Args())
	}
	if *socket == "" {
		return errors.New("--socket must not be empty")
	}
	c := client.New(*socket)
	defer c.Close()
	switch remaining[0] {
	case "register":
		if id == "" || iface == "" || mac == "" {
			return errors.New("register requires --id, --interface and --mac")
		}
		port, err := c.Register(ctx, api.Port{ID: id, Interface: iface, MAC: mac})
		if err != nil {
			return err
		}
		return printPorts(stdout, []api.Port{port})
	case "remove":
		if id == "" {
			return errors.New("remove requires --id")
		}
		return c.Remove(ctx, id)
	default:
		ports, err := c.List(ctx)
		if err != nil {
			return err
		}
		return printPorts(stdout, ports)
	}
}

func printPorts(w io.Writer, ports []api.Port) error {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "ID\tINTERFACE\tMAC\tIFINDEX\tSTATE"); err != nil {
		return err
	}
	for _, port := range ports {
		state := "active"
		if port.CleanupPending {
			state = "cleanup-pending"
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", port.ID, port.Interface, port.MAC, port.IfIndex, state); err != nil {
			return err
		}
	}
	return table.Flush()
}
