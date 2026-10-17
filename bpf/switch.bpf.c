// SPDX-License-Identifier: GPL-2.0-only
/*
 * Linux >= 6.6 TCX Ethernet switch. No libbpf headers or CO-RE required.
 * Build with BPF-capable Clang, optimization (-O2), and BTF debug info (-g).
 * Prerequisites: Linux UAPI headers (e.g. linux-libc-dev/kernel-headers),
 * including their architecture asm headers. Cross-target BPF builds may need
 * an explicit architecture include directory, e.g.
 * /usr/include/x86_64-linux-gnu. The cilium/ebpf loader must attach these
 * sections as TCX, not legacy TC.
 *
 * Control plane: prepare destinations/flood_ports before committing ports;
 * delete ports first on teardown. Keep flood slots unique, use zero for empty
 * slots, exclude the uplink from ports, and reserve mark_bit exclusively.
 * Map deletion is not a barrier for packets already executing this program.
 * Configuration updates are not transactional with membership updates.
 *
 * Only Ethernet source MAC ownership is enforced; no IP anti-spoofing,
 * address learning, multicast snooping, or unknown-unicast flooding.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int(*name)[value]
#define __type(name, value) value *name
#define INLINE static __inline __attribute__((always_inline))

#define MAX_PORTS 128
#define DEFAULT_MARK_BIT (1U << 30)
#define TCX_NEXT (-1)
#define TCX_DROP 2
#define TCX_REDIRECT 7

struct mac_key {
  __u8 addr[6];
  __u8 pad[2];
};

struct switch_config {
  __u32 uplink_index;
  __u32 mark_bit;
  __u8 uplink_mac[6];
  __u8 pad[2];
};

_Static_assert(sizeof(struct mac_key) == 8, "mac_key ABI size");
_Static_assert(sizeof(struct switch_config) == 16, "switch_config ABI size");
_Static_assert(__builtin_offsetof(struct switch_config, uplink_mac) == 8,
               "switch_config MAC offset");
_Static_assert(TCX_DROP == TC_ACT_SHOT, "TCX/helper drop compatibility");
_Static_assert(TCX_REDIRECT == TC_ACT_REDIRECT,
               "TCX/helper redirect compatibility");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PORTS);
  __type(key, __u32);
  __type(value, struct mac_key);
} ports SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PORTS);
  __type(key, struct mac_key);
  __type(value, __u32);
} destinations SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, MAX_PORTS);
  __type(key, __u32);
  __type(value, __u32);
} flood_ports SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct switch_config);
} config SEC(".maps");

static void *(*const bpf_map_lookup_elem)(const void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static long (*const bpf_clone_redirect)(struct __sk_buff *skb, __u32 ifindex,
                                        __u64 flags) = (void *)
    BPF_FUNC_clone_redirect;
static long (*const bpf_redirect)(__u32 ifindex,
                                  __u64 flags) = (void *)BPF_FUNC_redirect;

struct ethernet_frame {
  struct mac_key source;
  struct mac_key destination;
  __u32 tagged;
};

INLINE int mac_equal(const __u8 *a, const __u8 *b) {
  return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3] &&
         a[4] == b[4] && a[5] == b[5];
}

INLINE int bridge_control(const struct mac_key *mac) {
  return mac->addr[0] == 0x01 && mac->addr[1] == 0x80 && mac->addr[2] == 0xc2 &&
         mac->addr[3] == 0x00 && mac->addr[4] == 0x00 && mac->addr[5] <= 0x0f;
}

INLINE int read_ethernet(struct __sk_buff *skb, struct ethernet_frame *frame) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  const struct ethhdr *eth = data;
  __u16 protocol;

  if ((void *)(eth + 1) > data_end)
    return 0;

  /* Finish every packet read before any clone helper invalidates pointers.
   * Initialize the complete keys, including padding, for HASH lookups.
   */
  frame->source = (struct mac_key){};
  frame->destination = (struct mac_key){};
  __builtin_memcpy(frame->source.addr, eth->h_source, ETH_ALEN);
  __builtin_memcpy(frame->destination.addr, eth->h_dest, ETH_ALEN);
  /* Byte reads avoid depending on the compiler target's endianness. */
  protocol = ((__u16)((const __u8 *)eth)[12] << 8) | ((const __u8 *)eth)[13];
  /* Also catch tags stripped into metadata by VLAN offload. */
  frame->tagged =
      skb->vlan_present || protocol == ETH_P_8021Q || protocol == ETH_P_8021AD;
  return 1;
}

INLINE int read_config(struct switch_config *cfg) {
  __u32 zero = 0;
  const struct switch_config *value;

  value = bpf_map_lookup_elem(&config, &zero);
  if (!value)
    return 0;
  *cfg = *value;
  /* ARRAY entries initially contain zeros; zero selects the default bit.
   * The loader must validate nonzero mark_bit as a single reserved bit.
   */
  if (!cfg->mark_bit)
    cfg->mark_bit = DEFAULT_MARK_BIT;
  return 1;
}

INLINE __u32 destination_port(const struct mac_key *destination) {
  const __u32 *value;
  __u32 target;

  value = bpf_map_lookup_elem(&destinations, destination);
  if (!value)
    return 0;
  target = *value;
  /* Ancillary entries alone never activate a forwarding destination. */
  if (!target || !bpf_map_lookup_elem(&ports, &target))
    return 0;
  return target;
}

INLINE void flood_guests(struct __sk_buff *skb, __u32 excluded_port) {
  /* A fixed bound and disabled unrolling keep code size and verifier work
   * bounded. Never use a helper-controlled or data-dependent loop bound.
   */
#pragma clang loop unroll(disable)
  for (__u64 slot = 0; slot < MAX_PORTS; slot++) {
    /* Do not pass the induction variable's address to a helper: helper-visible
     * stack values can lose their scalar bounds. Keep a distinct 32-bit map key
     * and a register-resident counter whose progress remains provable.
     */
    __u32 key = (__u32)slot;
    const __u32 *value = bpf_map_lookup_elem(&flood_ports, &key);
    __u32 target;

    if (!value)
      continue;
    target = *value;
    if (!target || target == excluded_port)
      continue;
    if (!bpf_map_lookup_elem(&ports, &target))
      continue;
    /* TAP egress delivers to the guest. Never set a bypass mark here.
     * Clone errors are best-effort loss, not a reason to drop the host
     * original or send a second copy down another path.
     */
    bpf_clone_redirect(skb, target, 0);
  }
}

INLINE void clone_uplink(struct __sk_buff *skb, const struct switch_config *cfg,
                         __u64 flags) {
  __u32 saved_mark = skb->mark;

  skb->mark = saved_mark | cfg->mark_bit;
  bpf_clone_redirect(skb, cfg->uplink_index, flags);
  /* Restore even if cloning failed; other guest clones must not inherit
   * a bypass bit introduced by this switch.
   */
  skb->mark = saved_mark;
}

INLINE int redirect_uplink(struct __sk_buff *skb,
                           const struct switch_config *cfg, __u64 flags) {
  skb->mark |= cfg->mark_bit;
  return bpf_redirect(cfg->uplink_index, flags);
}

INLINE int handle_uplink(struct __sk_buff *skb, int ingress) {
  struct switch_config cfg;
  struct ethernet_frame frame;
  __u32 target;

  if (!read_config(&cfg))
    return TCX_NEXT;
  /* Only the two uplink programs honor this bit. Clear precisely our bit
   * before continuing the TCX chain, preserving every unrelated mark bit.
   */
  if (skb->mark & cfg.mark_bit) {
    skb->mark &= ~cfg.mark_bit;
    return TCX_NEXT;
  }
  if (!cfg.uplink_index || !read_ethernet(skb, &frame))
    return TCX_NEXT;
  if (frame.tagged || bridge_control(&frame.destination))
    return TCX_NEXT;
  if (ingress && mac_equal(frame.destination.addr, cfg.uplink_mac))
    return TCX_NEXT;
  if (frame.destination.addr[0] & 1) {
    flood_guests(skb, 0);
    return TCX_NEXT;
  }
  target = destination_port(&frame.destination);
  if (target)
    return bpf_redirect(target, 0);
  /* Unknown unicast stays exclusively on the host/wire path. TCX_NEXT,
   * rather than TC_ACT_OK, preserves other attached TCX programs.
   */
  return TCX_NEXT;
}

SEC("tcx/ingress")
int uplink_ingress(struct __sk_buff *skb) { return handle_uplink(skb, 1); }

SEC("tcx/egress")
int uplink_egress(struct __sk_buff *skb) { return handle_uplink(skb, 0); }

SEC("tcx/ingress")
int port_ingress(struct __sk_buff *skb) {
  struct ethernet_frame frame;
  struct switch_config cfg;
  const struct mac_key *owner;
  __u32 source_port = skb->ifindex;
  __u32 target;

  /* Never honor a guest's mark as a bypass, including on a veth. */
  owner = bpf_map_lookup_elem(&ports, &source_port);
  if (!owner || !read_ethernet(skb, &frame))
    return TCX_DROP;
  if (!mac_equal(frame.source.addr, owner->addr) || frame.tagged)
    return TCX_DROP;
  if (bridge_control(&frame.destination))
    return TCX_DROP;
  /* An all-zero ARRAY entry is unconfigured, not a usable uplink. */
  if (!read_config(&cfg) || !cfg.uplink_index)
    return TCX_DROP;

  if (frame.destination.addr[0] & 1) {
    flood_guests(skb, source_port);
    /* Local host receives one copy; the wire receives the original.
     * Both uplink hooks consume the bypass bit instead of reflooding.
     */
    clone_uplink(skb, &cfg, BPF_F_INGRESS);
    return redirect_uplink(skb, &cfg, 0);
  }

  target = destination_port(&frame.destination);
  if (target) {
    if (target == source_port)
      return TCX_DROP;
    return bpf_redirect(target, 0);
  }
  if (mac_equal(frame.destination.addr, cfg.uplink_mac))
    return redirect_uplink(skb, &cfg, BPF_F_INGRESS);
  return redirect_uplink(skb, &cfg, 0);
}

char LICENSE[] SEC("license") = "GPL";