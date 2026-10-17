//go:build linux

package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"

	"kube-vm-switch/internal/switcher"
)

func TestBPFLoadErrorIncludesFullVerifierLog(t *testing.T) {
	cause := errors.New("invalid argument")
	verifier := &ebpf.VerifierError{Cause: cause}
	for i := 0; i < 250; i++ {
		verifier.Log = append(verifier.Log, fmt.Sprintf("instruction %03d: verifier state", i))
	}
	verifier.Log = append(verifier.Log, "infinite loop detected at insn 141")
	err := bpfLoadError(fmt.Errorf("program uplink_egress: %w", verifier))
	for _, line := range verifier.Log {
		if !strings.Contains(err.Error(), line) {
			t.Fatalf("verifier output omitted %q", line)
		}
	}
	var recovered *ebpf.VerifierError
	if !errors.Is(err, cause) || !errors.As(err, &recovered) || recovered != verifier {
		t.Fatal("load diagnostics lost the original error chain")
	}
}

func TestBPFLoadErrorPreservesOtherErrors(t *testing.T) {
	cause := errors.New("map allocation failed")
	err := bpfLoadError(cause)
	if !errors.Is(err, cause) || err.Error() != "load BPF maps/programs: map allocation failed" {
		t.Fatalf("load error = %v", err)
	}
}

// These tests construct specs only: no BPF syscall, netlink, or privilege needed.
func validTestSpec() *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			"ports":        {Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: switcher.MaxPorts},
			"destinations": {Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: switcher.MaxPorts},
			"flood_ports":  {Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: switcher.MaxPorts},
			"config":       {Type: ebpf.Array, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			"uplink_ingress": {}, "uplink_egress": {}, "port_ingress": {},
		},
	}
}

func TestValidateSpecMapABI(t *testing.T) {
	if err := validateSpec(validTestSpec()); err != nil {
		t.Fatalf("valid spec: %v", err)
	}
	mutations := []struct {
		name  string
		apply func(*ebpf.MapSpec)
	}{
		{"key size", func(m *ebpf.MapSpec) { m.KeySize++ }},
		{"value size", func(m *ebpf.MapSpec) { m.ValueSize++ }},
		{"capacity", func(m *ebpf.MapSpec) { m.MaxEntries++ }},
		{"zero capacity", func(m *ebpf.MapSpec) { m.MaxEntries = 0 }},
		{"type", func(m *ebpf.MapSpec) {
			if m.Type == ebpf.Hash {
				m.Type = ebpf.Array
			} else {
				m.Type = ebpf.Hash
			}
		}},
	}
	for _, name := range []string{"ports", "destinations", "flood_ports", "config"} {
		t.Run(name, func(t *testing.T) {
			for _, missing := range []bool{false, true} {
				spec := validTestSpec()
				if missing {
					delete(spec.Maps, name)
				} else {
					spec.Maps[name] = nil
				}
				if err := validateSpec(spec); err == nil || !strings.Contains(err.Error(), name) {
					t.Errorf("missing/nil map: %v, want error naming %s", err, name)
				}
			}
			for _, mutation := range mutations {
				t.Run(mutation.name, func(t *testing.T) {
					spec := validTestSpec()
					mutation.apply(spec.Maps[name])
					if err := validateSpec(spec); err == nil || !strings.Contains(err.Error(), name) {
						t.Fatalf("invalid map: %v, want error naming %s", err, name)
					}
				})
			}
		})
	}
	if err := validateSpec(&ebpf.CollectionSpec{}); err == nil {
		t.Fatal("empty spec accepted")
	}
}

func TestValidateSpecProgramAttachTypes(t *testing.T) {
	spec := validTestSpec()
	for _, p := range spec.Programs {
		p.Type, p.AttachType = ebpf.XDP, ebpf.AttachXDP
	}
	for i := 0; i < 2; i++ { // Normalization must also be idempotent.
		if err := validateSpec(spec); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]ebpf.AttachType{
			"uplink_ingress": ebpf.AttachTCXIngress,
			"uplink_egress":  ebpf.AttachTCXEgress,
			"port_ingress":   ebpf.AttachTCXIngress,
		} {
			p := spec.Programs[name]
			if p.Type != ebpf.SchedCLS || p.AttachType != want {
				t.Errorf("%s: type=%v attach=%v, want SchedCLS/%v", name, p.Type, p.AttachType, want)
			}
		}
	}
	for _, name := range []string{"uplink_ingress", "uplink_egress", "port_ingress"} {
		for _, missing := range []bool{false, true} {
			spec := validTestSpec()
			if missing {
				delete(spec.Programs, name)
			} else {
				spec.Programs[name] = nil
			}
			if err := validateSpec(spec); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("missing/nil %s: %v", name, err)
			}
		}
	}
}

func TestMapStructBinaryLayout(t *testing.T) {
	if got := binary.Size(macKey{}); got != 8 {
		t.Errorf("macKey binary size = %d, want 8", got)
	}
	if got := binary.Size(switchConfig{}); got != 16 {
		t.Errorf("switchConfig binary size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(macKey{}); got != 8 {
		t.Errorf("macKey memory size = %d, want 8", got)
	}
	if got := unsafe.Sizeof(switchConfig{}); got != 16 {
		t.Errorf("switchConfig memory size = %d, want 16", got)
	}
	if got := unsafe.Offsetof(switchConfig{}.UplinkMAC); got != 8 {
		t.Errorf("uplink MAC offset = %d, want 8", got)
	}
}
