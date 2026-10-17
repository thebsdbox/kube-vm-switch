# kube-vm-switch

Standalone Linux layer-2 forwarding daemon for VM TAP ports or host-side veth
ports. A private Unix HTTP socket lets a VM manager register a guest's MAC before
starting its CPUs, then unregister it before releasing the port. This project is
independent of kube-vm; no kube-vm source or host networking is changed by setup.

**Initial implementation, not production-validated.** Go tests, race tests, vet,
both binaries, and Clang compilation of the BPF object passed in this workspace.
The privileged namespace suite now also passes on the current host: all three
TCX programs load, IPv4/IPv6 host/wire/guest-port connectivity works, source-MAC
spoofing is rejected, and removal/link-deletion cleanup passes. This uses veth
ports in isolated namespaces, not a physical NIC or an actual VM/TAP workload.
No active host adapter has been modified. Re-run on each deployment kernel and
validate your NIC/TAP/offload setup before using a management uplink.

## Requirements and scope

- Linux **6.6+**, with BPF, BTF map support, TCX, network namespaces for tests,
  and a suitable Ethernet driver. Go 1.23+, a BPF-capable Clang, Linux UAPI
  headers, a C compiler for locating architecture headers, and make.
- Root, or carefully configured BPF/network capabilities. The supplied service
  uses root with a bounded capability set. Do not run untrusted control clients.
- One **explicit** unenslaved, already-UP Ethernet uplink per daemon. No default
  route guessing; no automatic address, route, MTU, bridge, or firewall changes.
- Up to 128 ports, one unicast MAC per port. Guest interfaces must already exist
  and be UP, unenslaved, and have an MTU no larger than the uplink's. Only TAP and
  veth ports are accepted; the daemon does not own or delete them.
- Untagged Ethernet only. Guest VLAN-tagged traffic is rejected; uplink VLAN
  traffic remains host-only. No unknown-unicast flooding, learning, STP,
  multicast snooping, DHCP server, NAT, or XDP acceleration in this version.

## Build and validation

Run `go mod download` to fetch the checksum-locked dependencies, then
`make all` to compile the BPF ELF and both binaries. `make test` runs unprivileged
unit tests; privileged network tests skip by default. `make check` adds vet.
The Makefile defaults to little-endian BPF, suitable for amd64/arm64; override
`BPF_TARGET` and `BPF_SYS_INCLUDES` for other architectures/header layouts.

`make integration`, explicitly run as root on a disposable Linux test machine,
builds and runs the namespace suite. It creates an isolated simulated uplink,
wire-side network, and two guests; it does not attach to a real host NIC. It
checks host/guest/wire/peer traffic, source-MAC rejection, removal, and link
deletion cleanup, with optional IPv6 coverage. Missing prerequisites fail the
explicitly enabled suite rather than silently claiming success.

From a non-root shell, use `make integration-sudo`. This builds as your normal
user and elevates only the test binary, setting the opt-in variable **after**
sudo's environment filtering. The equivalent test invocation is:

```sh
go test -exec 'sudo env KUBE_VM_SWITCH_NETNS_TEST=1' -v -count=1 ./integration
```

Setting `KUBE_VM_SWITCH_NETNS_TEST=1` only before `go test -exec sudo` is not
sufficient on systems where sudo strips that variable. An output containing
`--- SKIP: TestSwitchNetworkNamespaces` followed by `PASS` means the suite did
**not** run; it does not validate BPF loading or forwarding. Look for
`--- PASS: TestSwitchNetworkNamespaces` and the connectivity subtests. Optional
IPv6 coverage may still be skipped independently if IPv6 is unavailable.
The suite uses `ping` for IPv4 and `ping6` for IPv6, with flags shared by GNU
inetutils and iputils. Install `ping6` to enable the IPv6 checks. Negative
probes use explicit neighbors and bounded execution so ARP resolution delays
are not mistaken for forwarding behaviour.

Verifier failures include the full instruction log, printed as separate lines
by the daemon rather than only cilium/ebpf's abbreviated error summary. The
flood loop keeps its induction counter separate from helper-visible map keys;
passing the counter's address to map lookup can lose its verifier bounds.

The workspace build task performs dependency resolution, tests, vet, and builds;
it never launches the daemon. A separate race-test task also passed. Kernel
verifier acceptance requires the opt-in namespace test, not just a successful C
compilation or clean editor diagnostics. Direct terminal execution failed with
a filesystem-provider error during setup; the saved VS Code tasks worked.

## Run deliberately

After verifying the isolated tests, run the daemon with `--uplink` set to your
chosen Ethernet interface and `--bpf-object` pointing to the compiled object.
For a local build the object is `build/switch.bpf.o`; the installed default is
`/usr/local/lib/kube-vm-switch/switch.bpf.o`.

The NIC must accept guest destination MACs. If already configured promiscuous,
no flag is needed. Otherwise `--manage-promisc` explicitly permits the daemon
to take a promiscuity reference and release it on graceful shutdown. A crash or
SIGKILL can leave that reference behind: inspect and correct the NIC state
manually after confirming no other consumer needs it. XDP cannot recover frames
discarded by the NIC before reception.

The default socket is `/run/kube-vm-switch/control.sock`, directory 0700 and
socket 0600. Its complete path must have trusted, non-group/world-writable,
non-symlink ancestors; `/tmp` is deliberately unsuitable. Existing targets,
including stale sockets, are never silently unlinked. After an unclean exit,
verify the old daemon is gone before manually removing a stale socket.

The service example in `deploy/kube-vm-switch.service` is not installed or
started automatically. `make install` installs binaries and the ELF only.
For systemd, create `/etc/kube-vm-switch.conf` containing `UPLINK=` followed by
the actual interface name, then install the supplied unit deliberately. Its
runtime directory is managed by systemd. A custom install prefix also requires
adjusting the executable/object paths.

## Control API and CLI

HTTP/1.1 over the Unix socket; there is **no TCP listener**. The socket owner is
trusted to manage all registered ports. JSON bodies are bounded to 4 KiB and
unknown fields/trailing JSON are rejected. Interface indices are resolved by the
daemon, not trusted from clients.

| Method | Endpoint | Request/result |
| --- | --- | --- |
| GET | `/healthz` | Service health |
| GET | `/v1/ports` | Sorted array of port registrations |
| POST | `/v1/ports` | Register `{ "id": "vm123.eth0", "interface": "tap123", "mac": "02:00:00:00:01:23" }`; returns mapping with resolved `ifindex` |
| DELETE | `/v1/ports/vm123.eth0` | Idempotent removal, HTTP 204 |

IDs are 1-64 letters/digits/dots/underscores/hyphens, beginning with a letter or
digit. Registering the same ID/MAC/interface is idempotent. Changing an existing
mapping requires remove then register; duplicate MAC or interface ownership is
rejected. Invalid requests return 400, conflicts 409, backend errors 500. If
rollback or teardown is incomplete, the mapping remains reserved with
`cleanup_pending: true` (CLI state `cleanup-pending`); retry removal before
re-registering it. Never interpret such an entry as active forwarding.

The `kube-vm-switchctl` client supports `register --id ... --interface ... --mac
...`, `remove --id ...`, and `list`. Global `--socket` must appear **before**
the subcommand. The `client` Go package exposes context-aware `Register`,
`Remove`, and `List` for a VM manager.

### VM manager lifecycle

1. Allocate a stable guest MAC; configure the guest virtio NIC to use that MAC.
   Create/open the TAP, keep its FD open, bring it UP, and match the uplink MTU.
2. Register the VM NIC ID, TAP name, and guest MAC. Wait for success before
   starting vCPUs; abort VM creation if registration fails.
3. During teardown, stop/quiesce the guest, remove its registration and await
   success, then close/delete its TAP. Removal can safely be retried.
4. If a port disappears unexpectedly, the daemon retires its registration from
   netlink deletion events. Loss of monitor synchronization stops the daemon.
5. Registrations are in-memory, not pinned/persisted. After daemon restart,
   reconcile active VMs and re-register them. There are no ownership leases:
   a crashed VM manager whose veth persists still needs explicit reconciliation.

The current kube-vm integration is **not changed**. It still needs the small
client lifecycle hooks and a reliable configured/advertised guest MAC before
using pre-programmed registrations. Register the **guest Ethernet MAC**, not
the TAP interface's own host-side MAC. Future snapshot integration must preserve
that guest MAC and register the new destination host's TAP before resuming.

## Forwarding model

- Physical ingress host-MAC traffic continues into the host kernel. Known guest
  destination MACs redirect to the guest port's **egress** (TAP guest RX).
- Broadcast/multicast is copied to active guest ports while the original still
  reaches the host. Reserved bridge-control multicast is not forwarded.
- Guest TX enters its port's **ingress**. Source MAC must equal the registration.
  Known guest destinations switch locally without hairpin; host destinations
  reinject into uplink ingress; external destinations go to uplink egress.
- Guest broadcasts reach other guests, host ingress, and the wire exactly once
  along the intended paths. Host-originated broadcasts also reach guests.
- TCX programs return NEXT for ordinary host traffic rather than terminating
  other TC processing. Only owned BPF links/maps are closed; qdiscs and unrelated
  TC/XDP programs are never replaced or removed. Conflicting existing policies
  can still affect forwarding and must be audited.

A single skb mark bit, default `1<<30`, is reserved for reinjection/reflood
prevention. `--mark-bit` changes it; ensure that bit is unused by firewall,
routing, QoS, namespaces, and other BPF programs. Port ingress never trusts a
guest-provided bypass mark. Clone failures are best-effort packet loss.

Map registration stages ancillary entries and commits active membership last;
removal revokes membership first. This is not an atomic multi-map transaction
or a barrier for frames already in flight. Failed registrations are rolled
back where possible; backend errors must be handled, not ignored.

## Networking and security limits

The host IP/MAC remain on the physical NIC. Guests need LAN-valid addresses,
from upstream DHCP or static configuration. Upstream switches must permit
multiple MACs; Wi-Fi station links and cloud anti-spoof policies often do not.
Broadcast replication is bounded by 128 ports and has no storm control.

This is not a tenant firewall. It enforces source **MAC** ownership only, not
source IP/ARP/ND claims or DHCP-server authorization. A permitted guest MAC can
still send hostile IP/ARP/DHCP traffic. Redirects may bypass normal routed or
bridge firewall paths. Add explicit policy before treating guests as untrusted.
Keep testing away from remote-management uplinks until recovery is available.

Maps and BPF links are unpinned; kernel resources detach when their final FDs
close, including normal process exit. Uplink deletion, MAC/name change,
enslavement or down state causes shutdown rather than silently changing the
switch identity. A crash is not a durable fail-closed security boundary and
does not undo unrelated network configuration.

## Repository status

This is a standalone Go module in its own initialized local Git repository,
with no dependencies on kube-vm source. No commit or remote repository/account
has been created. Publication and the module's future remote import path remain
repository choices; update the module/import paths before publishing a Go SDK
under a hosted repository path.