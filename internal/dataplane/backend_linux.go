//go:build linux

// Package dataplane loads the TCX switch and owns its unpinned maps and links.
package dataplane

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"

	"kube-vm-switch/api"
	"kube-vm-switch/internal/switcher"
)

type Options struct {
	Uplink        string
	Object        string
	MarkBit       uint32
	ManagePromisc bool
}

// These structures must match bpf/switch.bpf.c exactly.
type macKey struct {
	Addr [6]byte
	Pad  [2]byte
}
type switchConfig struct {
	UplinkIndex uint32
	MarkBit     uint32
	UplinkMAC   [6]byte
	Pad         [2]byte
}

type portState struct {
	port       api.Port
	key        macKey
	slot       uint32
	attachment link.Link
}

type Backend struct {
	mu           sync.Mutex
	objects      *ebpf.Collection
	uplink       netlink.Link
	uplinkLinks  []link.Link
	promiscOwned bool
	ports        map[int]*portState
	slots        [switcher.MaxPorts]bool
	closed       bool
}

// Open never moves addresses, changes routes, or creates/deletes interfaces.
// The uplink must be explicit; guessing the default route risks host lockout.
func Open(opts Options) (_ *Backend, err error) {
	if opts.Uplink == "" {
		return nil, errors.New("an explicit --uplink is required")
	}
	if opts.MarkBit == 0 || opts.MarkBit&(opts.MarkBit-1) != 0 {
		return nil, errors.New("mark bit must contain exactly one set bit")
	}
	uplink, err := netlink.LinkByName(opts.Uplink)
	if err != nil {
		return nil, fmt.Errorf("uplink: %w", err)
	}
	a := uplink.Attrs()
	if len(a.HardwareAddr) != 6 || a.HardwareAddr[0]&1 != 0 || a.Flags&net.FlagLoopback != 0 || a.MasterIndex != 0 {
		return nil, errors.New("uplink must be an unenslaved Ethernet interface with a unicast MAC")
	}
	if a.Flags&net.FlagUp == 0 {
		return nil, errors.New("uplink must already be UP")
	}
	if a.Promisc == 0 && !opts.ManagePromisc {
		return nil, errors.New("uplink is not promiscuous; configure it externally or explicitly allow --manage-promisc")
	}
	spec, err := ebpf.LoadCollectionSpec(opts.Object)
	if err != nil {
		return nil, fmt.Errorf("load BPF object: %w (build it with make bpf)", err)
	}
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, bpfLoadError(err)
	}
	b := &Backend{objects: objects, uplink: uplink, ports: make(map[int]*portState)}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.Close())
		}
	}()
	var cfg switchConfig
	cfg.UplinkIndex = uint32(a.Index)
	cfg.MarkBit = opts.MarkBit
	copy(cfg.UplinkMAC[:], a.HardwareAddr)
	if err = objects.Maps["config"].Update(uint32(0), cfg, ebpf.UpdateAny); err != nil {
		return nil, err
	}
	if a.Promisc == 0 {
		if err = netlink.SetPromiscOn(uplink); err != nil {
			return nil, fmt.Errorf("enable promiscuous mode: %w", err)
		}
		b.promiscOwned = true
	}
	for _, hook := range []struct {
		name string
		kind ebpf.AttachType
	}{
		{"uplink_ingress", ebpf.AttachTCXIngress}, {"uplink_egress", ebpf.AttachTCXEgress},
	} {
		var attachment link.Link
		attachment, err = link.AttachTCX(link.TCXOptions{Interface: a.Index, Program: objects.Programs[hook.name], Attach: hook.kind})
		if err != nil {
			return nil, fmt.Errorf("attach %s (Linux 6.6+ TCX required): %w", hook.name, err)
		}
		b.uplinkLinks = append(b.uplinkLinks, attachment)
	}
	return b, nil
}

func bpfLoadError(err error) error {
	var verifier *ebpf.VerifierError
	if errors.As(err, &verifier) {
		// Error() abbreviates the log. The %+v formatter retains the complete
		// instruction trace and the verifier's actual rejection reason.
		return fmt.Errorf("load BPF maps/programs: %w\nverifier details:\n%+v", err, verifier)
	}
	return fmt.Errorf("load BPF maps/programs: %w", err)
}

func validateSpec(spec *ebpf.CollectionSpec) error {
	for name, abi := range map[string][3]uint32{
		"ports": {4, 8, switcher.MaxPorts}, "destinations": {8, 4, switcher.MaxPorts},
		"flood_ports": {4, 4, switcher.MaxPorts}, "config": {4, 16, 1},
	} {
		m := spec.Maps[name]
		if m == nil || m.KeySize != abi[0] || m.ValueSize != abi[1] || m.MaxEntries != abi[2] {
			return fmt.Errorf("incompatible BPF map ABI: %s", name)
		}
		want := ebpf.Hash
		if name == "config" || name == "flood_ports" {
			want = ebpf.Array
		}
		if m.Type != want {
			return fmt.Errorf("incompatible BPF map type: %s", name)
		}
	}
	for _, name := range []string{"uplink_ingress", "uplink_egress", "port_ingress"} {
		p := spec.Programs[name]
		if p == nil {
			return fmt.Errorf("missing BPF program %s", name)
		}
		p.Type = ebpf.SchedCLS
		p.AttachType = ebpf.AttachTCXIngress
		if name == "uplink_egress" {
			p.AttachType = ebpf.AttachTCXEgress
		}
	}
	return nil
}

func (b *Backend) UplinkIndex() int { return b.uplink.Attrs().Index }
func (b *Backend) UplinkMAC() net.HardwareAddr {
	return append(net.HardwareAddr(nil), b.uplink.Attrs().HardwareAddr...)
}

func (b *Backend) Add(p api.Port) (api.Port, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return api.Port{}, errors.New("dataplane closed")
	}
	device, err := netlink.LinkByName(p.Interface)
	if err != nil {
		return api.Port{}, fmt.Errorf("%w: interface: %v", switcher.ErrInvalid, err)
	}
	a := device.Attrs()
	if a.Index == b.UplinkIndex() || a.MasterIndex != 0 || a.Flags&net.FlagUp == 0 {
		return api.Port{}, fmt.Errorf("%w: port must be UP, not enslaved, and different from the uplink", switcher.ErrInvalid)
	}
	switch device.Type() {
	case "veth":
	case "tuntap":
		tap, ok := device.(*netlink.Tuntap)
		if !ok || tap.Mode != netlink.TUNTAP_MODE_TAP {
			return api.Port{}, fmt.Errorf("%w: only TAP, not TUN, is supported", switcher.ErrInvalid)
		}
	default:
		return api.Port{}, fmt.Errorf("%w: port must be a TAP or host-side veth", switcher.ErrInvalid)
	}
	if a.MTU > b.uplink.Attrs().MTU {
		return api.Port{}, fmt.Errorf("%w: port MTU exceeds uplink MTU", switcher.ErrInvalid)
	}
	mac, err := net.ParseMAC(p.MAC)
	if err != nil || len(mac) != 6 {
		return api.Port{}, fmt.Errorf("%w: invalid MAC", switcher.ErrInvalid)
	}
	if mac.String() == b.uplink.Attrs().HardwareAddr.String() {
		return api.Port{}, fmt.Errorf("%w: VM cannot use the host uplink MAC", switcher.ErrInvalid)
	}
	if _, exists := b.ports[a.Index]; exists {
		return api.Port{}, fmt.Errorf("%w: interface index already owned", switcher.ErrConflict)
	}
	var slot int
	for slot = 0; slot < len(b.slots) && b.slots[slot]; slot++ {
	}
	if slot == len(b.slots) {
		return api.Port{}, fmt.Errorf("%w: no free flood slots", switcher.ErrConflict)
	}
	p.IfIndex = a.Index
	s := &portState{port: p, slot: uint32(slot)}
	copy(s.key.Addr[:], mac)
	s.attachment, err = link.AttachTCX(link.TCXOptions{Interface: a.Index, Program: b.objects.Programs["port_ingress"], Attach: ebpf.AttachTCXIngress})
	if err != nil {
		return api.Port{}, fmt.Errorf("attach port ingress: %w", err)
	}
	b.ports[a.Index] = s
	b.slots[slot] = true
	// Commit active membership last: staged maps alone cannot forward frames.
	if err = b.objects.Maps["destinations"].Update(s.key, uint32(a.Index), ebpf.UpdateNoExist); err == nil {
		err = b.objects.Maps["flood_ports"].Update(s.slot, uint32(a.Index), ebpf.UpdateAny)
	}
	if err == nil {
		err = b.objects.Maps["ports"].Update(uint32(a.Index), s.key, ebpf.UpdateNoExist)
	}
	if err != nil {
		cleanupErr := b.removeLocked(s)
		if cleanupErr != nil {
			p.CleanupPending = true
			return p, errors.Join(fmt.Errorf("program port maps: %w", err), cleanupErr)
		}
		return api.Port{}, fmt.Errorf("program port maps: %w", err)
	}
	return p, nil
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (b *Backend) removeLocked(s *portState) error {
	// Failure to revoke membership must not be hidden by removing the guard.
	if err := ignoreMissing(b.objects.Maps["ports"].Delete(uint32(s.port.IfIndex))); err != nil {
		return err
	}
	var errs []error
	if err := ignoreMissing(b.objects.Maps["destinations"].Delete(s.key)); err != nil {
		errs = append(errs, err)
	}
	if err := b.objects.Maps["flood_ports"].Update(s.slot, uint32(0), ebpf.UpdateAny); err != nil {
		errs = append(errs, err)
	}
	if s.attachment != nil {
		if err := s.attachment.Close(); err != nil {
			errs = append(errs, err)
		} else {
			s.attachment = nil
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	b.slots[s.slot] = false
	delete(b.ports, s.port.IfIndex)
	return nil
}

func (b *Backend) Delete(p api.Port) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("dataplane closed")
	}
	s, ok := b.ports[p.IfIndex]
	if !ok {
		return nil
	}
	if s.port.ID != p.ID || s.port.MAC != p.MAC {
		return errors.New("port ownership mismatch")
	}
	return b.removeLocked(s)
}

func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	var errs []error
	// Close all attachments even if a map operation fails during teardown.
	for _, s := range b.ports {
		if s.attachment != nil {
			errs = append(errs, s.attachment.Close())
		}
	}
	for _, attachment := range b.uplinkLinks {
		errs = append(errs, attachment.Close())
	}
	if b.objects != nil {
		b.objects.Close()
	}
	if b.promiscOwned {
		if current, err := netlink.LinkByIndex(b.UplinkIndex()); err == nil && current.Attrs().Name == b.uplink.Attrs().Name && current.Attrs().HardwareAddr.String() == b.UplinkMAC().String() {
			errs = append(errs, netlink.SetPromiscOff(current))
		} else if err == nil {
			errs = append(errs, errors.New("uplink identity changed; promiscuous mode left untouched"))
		}
	}
	return errors.Join(errs...)
}
