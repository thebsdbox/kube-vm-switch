package switcher

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"kube-vm-switch/api"
)

type fakeBackend struct {
	adds, deletes     []api.Port
	addErr, deleteErr error
	addPending        bool
}

func (b *fakeBackend) Add(p api.Port) (api.Port, error) {
	b.adds = append(b.adds, p)
	p.IfIndex = 100 + len(b.adds)
	p.CleanupPending = b.addPending
	return p, b.addErr
}

func (b *fakeBackend) Delete(p api.Port) error {
	b.deletes = append(b.deletes, p)
	return b.deleteErr
}

func testPort() api.Port {
	return api.Port{ID: "vm1.eth0", Interface: "p1", MAC: "02:00:00:00:00:11"}
}

func registerPort(t *testing.T, m *Manager, p api.Port) api.Port {
	t.Helper()
	got, err := m.Register(p)
	if err != nil {
		t.Fatalf("Register(%+v): %v", p, err)
	}
	return got
}

func TestRegisterNormalization(t *testing.T) {
	for _, mac := range []string{"02:AB:CD:EF:00:11", "02-ab-cd-ef-00-11", "02ab.cdef.0011"} {
		t.Run(mac, func(t *testing.T) {
			b := &fakeBackend{}
			m := New(b)
			p := testPort()
			p.MAC, p.IfIndex = mac, 999999
			got := registerPort(t, m, p)
			wantInput := p
			wantInput.MAC, wantInput.IfIndex = "02:ab:cd:ef:00:11", 0
			if len(b.adds) != 1 || b.adds[0] != wantInput {
				t.Fatalf("backend input = %+v, want %+v", b.adds, wantInput)
			}
			want := wantInput
			want.IfIndex = 101
			if got != want || !reflect.DeepEqual(m.List(), []api.Port{want}) {
				t.Fatalf("registered = %+v, list = %+v, want %+v", got, m.List(), want)
			}
		})
	}
}

func TestRegisterInvalid(t *testing.T) {
	tests := []struct{ name, field, value string }{
		{"empty ID", "id", ""},
		{"long ID", "id", strings.Repeat("a", 65)},
		{"leading dot", "id", ".vm"},
		{"leading underscore", "id", "_vm"},
		{"leading hyphen", "id", "-vm"},
		{"slash ID", "id", "vm/eth0"},
		{"space ID", "id", "vm eth0"},
		{"unicode ID", "id", "vmé"},
		{"NUL ID", "id", "vm\x00"},
		{"newline ID", "id", "vm\n"},
		{"empty MAC", "mac", ""},
		{"malformed MAC", "mac", "not-a-mac"},
		{"short MAC", "mac", "02:00:00:00:11"},
		{"EUI64", "mac", "02:00:00:00:00:00:00:11"},
		{"multicast", "mac", "01:00:5e:00:00:01"},
		{"broadcast", "mac", "ff:ff:ff:ff:ff:ff"},
		{"zero MAC", "mac", "00:00:00:00:00:00"},
		{"empty interface", "interface", ""},
		{"long interface", "interface", strings.Repeat("p", 16)},
		{"dot interface", "interface", "."},
		{"dotdot interface", "interface", ".."},
		{"slash interface", "interface", "p/1"},
		{"colon interface", "interface", "p:1"},
		{"space interface", "interface", "p 1"},
		{"tab interface", "interface", "p\t1"},
		{"CR interface", "interface", "p\r1"},
		{"LF interface", "interface", "p\n1"},
		{"NUL interface", "interface", "p\x001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &fakeBackend{}
			m := New(b)
			p := testPort()
			switch tt.field {
			case "id":
				p.ID = tt.value
			case "mac":
				p.MAC = tt.value
			case "interface":
				p.Interface = tt.value
			}
			if _, err := m.Register(p); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Register(%+v) error = %v, want ErrInvalid", p, err)
			}
			if len(b.adds) != 0 || len(m.List()) != 0 {
				t.Fatalf("invalid input changed state: adds=%+v list=%+v", b.adds, m.List())
			}
		})
	}
}

func TestRegisterValidBoundaries(t *testing.T) {
	b := &fakeBackend{}
	p := testPort()
	p.ID, p.Interface = "A"+strings.Repeat("._-0", 15)+"xyz", strings.Repeat("p", 15)
	if len(p.ID) != 64 {
		t.Fatal("bad test fixture")
	}
	registerPort(t, New(b), p)
}

func TestRegisterIdempotenceAndConflicts(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	p := testPort()
	first := registerPort(t, m, p)
	p.MAC, p.IfIndex = "0200.0000.0011", -123
	if got := registerPort(t, m, p); got != first || len(b.adds) != 1 {
		t.Fatalf("idempotent Register = %+v, adds=%d", got, len(b.adds))
	}
	for _, p := range []api.Port{
		{ID: first.ID, Interface: "p2", MAC: first.MAC},
		{ID: first.ID, Interface: first.Interface, MAC: "02:00:00:00:00:12"},
		{ID: first.ID, Interface: "p2", MAC: "02:00:00:00:00:12"},
		{ID: "vm2.eth0", Interface: "p2", MAC: "0200.0000.0011"},
		{ID: "vm2.eth0", Interface: first.Interface, MAC: "02:00:00:00:00:12"},
	} {
		if _, err := m.Register(p); !errors.Is(err, ErrConflict) {
			t.Errorf("Register(%+v) = %v, want ErrConflict", p, err)
		}
	}
	if len(b.adds) != 1 || !reflect.DeepEqual(m.List(), []api.Port{first}) {
		t.Fatalf("conflicts changed state: adds=%+v list=%+v", b.adds, m.List())
	}
}

func TestFailedAddLeavesNoEntry(t *testing.T) {
	failure := errors.New("add failed")
	b := &fakeBackend{addErr: failure}
	m := New(b)
	if _, err := m.Register(testPort()); !errors.Is(err, failure) {
		t.Fatalf("Register error = %v", err)
	}
	if len(m.List()) != 0 || len(b.deletes) != 0 {
		t.Fatalf("failed Add committed state or invoked Delete: %+v %+v", m.List(), b.deletes)
	}
	b.addErr = nil
	registerPort(t, m, testPort())
	if len(b.adds) != 2 || len(m.List()) != 1 {
		t.Fatal("registration could not be retried")
	}
}

func TestRemoveRetryPreservesState(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	p := registerPort(t, m, testPort())
	failure := errors.New("delete failed")
	b.deleteErr = failure
	if err := m.Remove(p.ID); !errors.Is(err, failure) {
		t.Fatalf("Remove error = %v", err)
	}
	pending := p
	pending.CleanupPending = true
	if !reflect.DeepEqual(m.List(), []api.Port{pending}) {
		t.Fatal("failed Delete lost manager state")
	}
	if _, err := m.Register(testPort()); !errors.Is(err, ErrConflict) {
		t.Fatalf("pending teardown must not report a successful registration: %v", err)
	}
	if len(b.adds) != 1 {
		t.Fatal("failed Delete released ownership")
	}
	b.deleteErr = nil
	for i := 0; i < 2; i++ {
		if err := m.Remove(p.ID); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.List()) != 0 || !reflect.DeepEqual(b.deletes, []api.Port{p, pending}) {
		t.Fatalf("retry/idempotence: list=%+v deletes=%+v", m.List(), b.deletes)
	}
	registerPort(t, m, testPort()) // Successful teardown releases MAC and interface.
}

func TestFailedRollbackRetainsRetryableOwnership(t *testing.T) {
	b := &fakeBackend{addErr: errors.New("rollback incomplete"), addPending: true}
	m := New(b)
	if _, err := m.Register(testPort()); err == nil {
		t.Fatal("expected Add failure")
	}
	ports := m.List()
	if len(ports) != 1 || !ports[0].CleanupPending || ports[0].IfIndex != 101 {
		t.Fatalf("lost cleanup ownership: %+v", ports)
	}
	if _, err := m.Register(testPort()); !errors.Is(err, ErrConflict) {
		t.Fatal("pending ID unexpectedly reusable")
	}
	other := testPort()
	other.ID = "other"
	if _, err := m.Register(other); !errors.Is(err, ErrConflict) {
		t.Fatal("pending MAC/interface unexpectedly reusable")
	}
	if err := m.Remove(testPort().ID); err != nil {
		t.Fatal(err)
	}
	if len(m.List()) != 0 || len(b.deletes) != 1 {
		t.Fatal("cleanup could not be retried")
	}
}

func TestClientCannotSetTrustedMetadata(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	p := testPort()
	p.CleanupPending, p.IfIndex = true, 999
	got := registerPort(t, m, p)
	if got.CleanupPending || got.IfIndex != 101 || b.adds[0].CleanupPending || b.adds[0].IfIndex != 0 {
		t.Fatalf("trusted client metadata: %+v, backend %+v", got, b.adds)
	}
}

func TestRemoveInvalidID(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	p := registerPort(t, m, testPort())
	for _, id := range []string{"", "bad/id", "-vm", strings.Repeat("a", 65)} {
		if err := m.Remove(id); !errors.Is(err, ErrInvalid) {
			t.Errorf("Remove(%q) = %v, want ErrInvalid", id, err)
		}
	}
	if len(b.deletes) != 0 || !reflect.DeepEqual(m.List(), []api.Port{p}) {
		t.Fatal("invalid removal changed state")
	}
}

func TestRemoveInterfaceUsesBackendIndex(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	input := testPort()
	input.IfIndex = 999999
	p1 := registerPort(t, m, input)
	p2 := registerPort(t, m, api.Port{ID: "vm2.eth0", Interface: "p2", MAC: "02:00:00:00:00:12"})
	for _, index := range []int{input.IfIndex, 0, -1} {
		if err := m.RemoveInterface(index); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.deletes) != 0 || len(m.List()) != 2 {
		t.Fatal("client-supplied or unknown index retired a port")
	}
	failure := errors.New("link cleanup failed")
	b.deleteErr = failure
	if err := m.RemoveInterface(p1.IfIndex); !errors.Is(err, failure) || len(m.List()) != 2 {
		t.Fatalf("failed interface cleanup: err=%v list=%+v", err, m.List())
	}
	b.deleteErr = nil
	for i := 0; i < 2; i++ {
		if err := m.RemoveInterface(p1.IfIndex); err != nil {
			t.Fatal(err)
		}
	}
	pending := p1
	pending.CleanupPending = true
	if !reflect.DeepEqual(m.List(), []api.Port{p2}) || !reflect.DeepEqual(b.deletes, []api.Port{p1, pending}) {
		t.Fatalf("wrong interface retired: list=%+v deletes=%+v", m.List(), b.deletes)
	}
}

func TestCapacityAndReuse(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	ports := make([]api.Port, MaxPorts+1)
	for i := range ports {
		ports[i] = api.Port{ID: fmt.Sprintf("vm%d.eth0", i), Interface: fmt.Sprintf("p%d", i), MAC: fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&255)}
		if i < MaxPorts {
			registerPort(t, m, ports[i])
		}
	}
	registerPort(t, m, ports[0]) // Idempotence still holds at capacity.
	if _, err := m.Register(ports[MaxPorts]); !errors.Is(err, ErrConflict) {
		t.Fatalf("over-capacity Register = %v", err)
	}
	if len(b.adds) != MaxPorts || len(m.List()) != MaxPorts {
		t.Fatal("capacity failure changed state")
	}
	if err := m.Remove(ports[0].ID); err != nil {
		t.Fatal(err)
	}
	registerPort(t, m, ports[MaxPorts])
	if len(m.List()) != MaxPorts || len(b.adds) != MaxPorts+1 {
		t.Fatal("freed capacity was not reusable")
	}
}

func TestListStableJSONAndSnapshot(t *testing.T) {
	m := New(&fakeBackend{})
	marshal := func() string {
		t.Helper()
		data, err := json.Marshal(m.List())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if got := marshal(); got != "[]" {
		t.Fatalf("empty JSON = %s, want []", got)
	}
	registerPort(t, m, api.Port{ID: "z.eth0", Interface: "pz", MAC: "02:00:00:00:00:12"})
	registerPort(t, m, api.Port{ID: "a.eth0", Interface: "pa", MAC: "02:00:00:00:00:11"})
	want := `[{"id":"a.eth0","interface":"pa","mac":"02:00:00:00:00:11","ifindex":102},{"id":"z.eth0","interface":"pz","mac":"02:00:00:00:00:12","ifindex":101}]`
	for i := 0; i < 20; i++ {
		if got := marshal(); got != want {
			t.Fatalf("list JSON = %s, want %s", got, want)
		}
	}
	snapshot := m.List()
	snapshot[0].MAC = "mutated"
	if got := marshal(); got != want {
		t.Fatal("modifying List result changed manager state")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if got := marshal(); got != "[]" {
		t.Fatalf("closed JSON = %s", got)
	}
}

func TestCloseRetry(t *testing.T) {
	b := &fakeBackend{}
	m := New(b)
	registerPort(t, m, testPort())
	registerPort(t, m, api.Port{ID: "vm2.eth0", Interface: "p2", MAC: "02:00:00:00:00:12"})
	failure := errors.New("close delete failed")
	b.deleteErr = failure
	if err := m.Close(); !errors.Is(err, failure) || len(m.List()) != 2 || len(b.deletes) != 2 {
		t.Fatalf("failed Close: err=%v ports=%+v deletes=%+v", err, m.List(), b.deletes)
	}
	b.deleteErr = nil
	if err := m.Close(); err != nil || len(m.List()) != 0 || len(b.deletes) != 4 {
		t.Fatalf("retry Close: err=%v ports=%+v deletes=%+v", err, m.List(), b.deletes)
	}
	if err := m.Close(); err != nil || len(b.deletes) != 4 {
		t.Fatalf("idempotent Close: err=%v deletes=%+v", err, b.deletes)
	}
}
