// Package api defines the local switch control protocol.
package api

const DefaultSocket = "/run/kube-vm-switch/control.sock"

// Port binds one guest source/destination MAC to a pre-existing TAP or veth.
// ID is a stable VM NIC identifier, for example "vm-123.eth0".
type Port struct {
	ID             string `json:"id"`
	Interface      string `json:"interface"`
	MAC            string `json:"mac"`
	IfIndex        int    `json:"ifindex,omitempty"`
	CleanupPending bool   `json:"cleanup_pending,omitempty"`
}

type Error struct {
	Error string `json:"error"`
}
