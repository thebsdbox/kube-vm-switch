// Package switcher serializes port registration and enforces ownership.
package switcher

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"

	"kube-vm-switch/api"
)

const MaxPorts = 128

var (
	ErrInvalid  = errors.New("invalid port")
	ErrConflict = errors.New("port conflict")
	idPattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

// Backend must roll back a failed Add, or return a port with CleanupPending
// set so ownership remains visible and Remove can finish cleanup. Delete must
// be retryable and disable forwarding before removing ancillary resources.
// Interface indices are resolved by the backend, never trusted from a client.
type Backend interface {
	Add(api.Port) (api.Port, error)
	Delete(api.Port) error
}

type Manager struct {
	mu      sync.Mutex
	backend Backend
	ports   map[string]api.Port
}

func New(backend Backend) *Manager {
	return &Manager{backend: backend, ports: make(map[string]api.Port)}
}

func ValidateID(id string) bool { return idPattern.MatchString(id) }

func normalize(p api.Port) (api.Port, error) {
	if !ValidateID(p.ID) {
		return api.Port{}, fmt.Errorf("%w: ID must be 1-64 letters, digits, dots, underscores or hyphens and start with a letter or digit", ErrInvalid)
	}
	if p.Interface == "" || len(p.Interface) > 15 || strings.ContainsAny(p.Interface, "/:\x00 \t\r\n") || p.Interface == "." || p.Interface == ".." {
		return api.Port{}, fmt.Errorf("%w: invalid interface name", ErrInvalid)
	}
	mac, err := net.ParseMAC(p.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return api.Port{}, fmt.Errorf("%w: MAC must be a nonzero unicast Ethernet address", ErrInvalid)
	}
	p.MAC = mac.String()
	p.IfIndex = 0
	p.CleanupPending = false
	return p, nil
}

func (m *Manager) Register(p api.Port) (api.Port, error) {
	p, err := normalize(p)
	if err != nil {
		return api.Port{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.ports[p.ID]; ok {
		if old.CleanupPending {
			return api.Port{}, fmt.Errorf("%w: ID %q has pending cleanup; retry removal first", ErrConflict, p.ID)
		}
		if old.Interface == p.Interface && old.MAC == p.MAC {
			return old, nil
		}
		return api.Port{}, fmt.Errorf("%w: ID %q is already registered; remove it before changing its mapping", ErrConflict, p.ID)
	}
	for _, old := range m.ports {
		if old.Interface == p.Interface || old.MAC == p.MAC {
			return api.Port{}, fmt.Errorf("%w: MAC or interface belongs to %q", ErrConflict, old.ID)
		}
	}
	if len(m.ports) >= MaxPorts {
		return api.Port{}, fmt.Errorf("%w: maximum of %d ports reached", ErrConflict, MaxPorts)
	}
	p, err = m.backend.Add(p)
	if err != nil {
		if p.CleanupPending {
			m.ports[p.ID] = p
		}
		return api.Port{}, err
	}
	m.ports[p.ID] = p
	return p, nil
}

// Remove is idempotent so teardown can safely be retried.
func (m *Manager) Remove(id string) error {
	if !ValidateID(id) {
		return fmt.Errorf("%w: invalid port ID", ErrInvalid)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.ports[id]
	if !ok {
		return nil
	}
	if err := m.backend.Delete(p); err != nil {
		p.CleanupPending = true
		m.ports[id] = p
		return err
	}
	delete(m.ports, id)
	return nil
}

func (m *Manager) List() []api.Port {
	m.mu.Lock()
	defer m.mu.Unlock()
	ports := make([]api.Port, 0, len(m.ports))
	for _, p := range m.ports {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].ID < ports[j].ID })
	return ports
}

// RemoveInterface retires stale mappings after a kernel link deletion event.
func (m *Manager) RemoveInterface(index int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for id, p := range m.ports {
		if p.IfIndex != index {
			continue
		}
		if err := m.backend.Delete(p); err != nil {
			p.CleanupPending = true
			m.ports[id] = p
			errs = append(errs, err)
			continue
		}
		delete(m.ports, id)
	}
	return errors.Join(errs...)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for id, p := range m.ports {
		if err := m.backend.Delete(p); err != nil {
			p.CleanupPending = true
			m.ports[id] = p
			errs = append(errs, err)
			continue
		}
		delete(m.ports, id)
	}
	return errors.Join(errs...)
}
