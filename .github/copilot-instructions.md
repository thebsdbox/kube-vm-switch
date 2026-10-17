# kube-vm-switch project instructions

## Setup status

- [x] Workspace instructions created.
- [x] Requirements confirmed: independent Go/Linux TCX L2 switch and Unix API.
- [x] Standalone module and local Git repository initialized; no remote or commit.
- [x] Implemented daemon, control client/CLI, TCX loader and Ethernet forwarding.
- [x] Extensions reviewed: none required or installed.
- [x] Dependencies resolved; Go tests, race tests, vet, binaries and BPF compiled.
- [x] Saved and ran VS Code build/test tasks.
- [x] Production launch skipped: no active host adapter was modified.
- [x] README covers setup, API, integration lifecycle and limitations.
- [x] Root namespace tests passed via sudo: verifier, IPv4/IPv6 veth forwarding,
  MAC spoof rejection, unregister and link-deletion cleanup. Physical NIC/TAP
  and real-VM workloads remain unvalidated.

## Development rules

- Keep this repository independent of kube-vm. The client API is the integration
  boundary; do not edit another repository as part of ordinary changes here.
- Linux 6.6+ TCX is the baseline. Prefer cilium/ebpf and vishvananda/netlink over
  custom syscall encodings. Keep Go map layouts synchronized with BPF C types.
- Never attach to a default-route/management interface automatically. Require
  an explicit uplink; never move host addresses/routes or replace other filters.
- Use the existing TAP/veth port; the VM manager owns its lifetime. Guest MAC
  must be registered before guest execution. Remove before closing the port.
- Preserve host delivery and bounded multicast replication. Guest TX is port
  ingress, guest RX is port egress. Reserve the skb mark bit explicitly.
- Commit active membership last; revoke it first. Preserve retryable ownership
  state if cleanup fails; never free a flood slot while stale references remain.
- Unix socket is owner-only, private-parent, no TCP. Treat callers as privileged;
  retain strict bounded JSON, validation, duplicate ownership and timeout checks.
- Unit tests must not change networking or need root. Privileged tests require
  KUBE_VM_SWITCH_NETNS_TEST=1 and use only namespaces/links they create.
- Compilation is not kernel-verifier or packet-forwarding validation. Do not
  describe this as production-ready without passing isolated integration tests.
- Prefer saved VS Code tasks if direct terminal execution fails with ENOPRO.
- Check generated Go file headers: editor tooling has inserted duplicate package
  declarations before build tags during creation. Remove those duplicates.