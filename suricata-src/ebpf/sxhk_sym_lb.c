/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * SXHK Symmetric 5-Tuple eBPF Socket Filter Load Balancer (sxhk_sym_lb.c).
 *
 * Handles BOTH AF_PACKET skb->data layouts across Linux kernels:
 *   1) L2 header at offset 0 (Ethernet + optional 1-2x 802.1Q / 802.1ad VLAN tags)
 *   2) L3 header at offset 0 (kernel already pulled MAC + HW-offloaded VLAN; skb->protocol == IP/IPv6)
 *
 * Computes a strictly commutative 32-bit 5-tuple hash (ignoring VLAN IDs) so forward (A->B)
 * and reverse (B->A) packets ALWAYS land on the same Suricata AF_PACKET worker thread.
 */

#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/filter.h>

#include <bpf/bpf_helpers.h>
#include "llvm_bpfload.h"

#define LINUX_VERSION_CODE 263682

#ifndef __section
# define __section(x) __attribute__((section(x), used))
#endif

struct vlan_hdr {
    __u16 h_vlan_TCI;
    __u16 h_vlan_encapsulated_proto;
};

static __always_inline __u32 mix32(__u32 h)
{
    h ^= h >> 16;
    h *= 0x85ebca6bU;
    h ^= h >> 13;
    h *= 0xc2b2ae35U;
    h ^= h >> 16;
    return h ? h : 1U;
}

static __always_inline __u32 sym_pair32(__u32 a, __u32 b)
{
    /* Strictly commutative: f(a, b) == f(b, a) */
    return (a ^ b) + (a + b) * 0x9e3779b1U;
}

static __always_inline __u32 ipv4_sym_hash(struct __sk_buff *skb, __u32 nhoff)
{
    __u8 ver_ihl = load_byte(skb, nhoff);
    __u32 ihl = (ver_ihl & 0x0fU) * 4U;
    if (ihl < 20U) {
        ihl = 20U;
    }

    __u8 proto = load_byte(skb, nhoff + offsetof(struct iphdr, protocol));
    __u32 src = load_word(skb, nhoff + offsetof(struct iphdr, saddr));
    __u32 dst = load_word(skb, nhoff + offsetof(struct iphdr, daddr));
    __u32 h = sym_pair32(src, dst) ^ ((__u32)proto * 0x27d4eb2dU);

    __u16 frag_off = load_half(skb, nhoff + offsetof(struct iphdr, frag_off));
    if ((frag_off & 0x1fffU) == 0 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
        __u32 l4_off = nhoff + ihl;
        __u32 sport = load_half(skb, l4_off);
        __u32 dport = load_half(skb, l4_off + 2);
        h ^= sym_pair32(sport, dport);
    }
    return mix32(h);
}

static __always_inline __u32 ipv6_addr_fold(struct __sk_buff *skb, __u32 off)
{
    __u32 w0 = load_word(skb, off);
    __u32 w1 = load_word(skb, off + 4);
    __u32 w2 = load_word(skb, off + 8);
    __u32 w3 = load_word(skb, off + 12);
    return w0 ^ w1 ^ w2 ^ w3;
}

static __always_inline __u32 ipv6_sym_hash(struct __sk_buff *skb, __u32 nhoff)
{
    __u8 proto = load_byte(skb, nhoff + offsetof(struct ipv6hdr, nexthdr));
    __u32 src = ipv6_addr_fold(skb, nhoff + offsetof(struct ipv6hdr, saddr));
    __u32 dst = ipv6_addr_fold(skb, nhoff + offsetof(struct ipv6hdr, daddr));
    __u32 h = sym_pair32(src, dst) ^ ((__u32)proto * 0x27d4eb2dU);

    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        __u32 l4_off = nhoff + sizeof(struct ipv6hdr);
        __u32 sport = load_half(skb, l4_off);
        __u32 dport = load_half(skb, l4_off + 2);
        h ^= sym_pair32(sport, dport);
    }
    return mix32(h);
}

__u32 __section("loadbalancer") lb(struct __sk_buff *skb)
{
    /*
     * In Linux AF_PACKET fanout_demux_ebpf(), eth_type_trans() has already
     * pulled the 14-byte Ethernet header so skb->data starts at L3 (offset 0)
     * — or at an unstripped 4-byte 802.1Q/802.1ad VLAN tag (IP at offset 4/8).
     * We also keep an L2 Ethernet fallback (offset 14/18/22) for kernels or
     * drivers that pass L2 headers at offset 0.
     *
     * Note: We intentionally do NOT rely on skb->protocol byte order, because
     * hardware VLAN-offloaded NICs (e.g. vmxnet3) and different kernels may
     * expose ETH_P_8021Q or differing endianness in __sk_buff.protocol.
     */
    __u8 b0 = load_byte(skb, 0);

    /* Fast path 1: L3 IPv4 directly at offset 0 (99.9%+ of AF_PACKET traffic) */
    if ((b0 >> 4) == 4 && (b0 & 0x0fU) >= 5) {
        return ipv4_sym_hash(skb, 0);
    }

    /* Fast path 2: L3 IPv6 directly at offset 0 */
    if ((b0 >> 4) == 6) {
        return ipv6_sym_hash(skb, 0);
    }

    /* Fast path 3: Unstripped 802.1Q / QinQ tag(s) at offset 0 (VLAN TCI + inner EtherType) */
    __u16 inner_proto = load_half(skb, 2);
    if (inner_proto == ETH_P_IP) {
        __u8 v4 = load_byte(skb, 4);
        if ((v4 >> 4) == 4 && (v4 & 0x0fU) >= 5) {
            return ipv4_sym_hash(skb, 4);
        }
    } else if (inner_proto == ETH_P_IPV6) {
        if ((load_byte(skb, 4) >> 4) == 6) {
            return ipv6_sym_hash(skb, 4);
        }
    } else if (inner_proto == ETH_P_8021Q || inner_proto == ETH_P_8021AD) {
        __u16 inner2 = load_half(skb, 6);
        if (inner2 == ETH_P_IP) {
            __u8 v8 = load_byte(skb, 8);
            if ((v8 >> 4) == 4 && (v8 & 0x0fU) >= 5) {
                return ipv4_sym_hash(skb, 8);
            }
        } else if (inner2 == ETH_P_IPV6 && (load_byte(skb, 8) >> 4) == 6) {
            return ipv6_sym_hash(skb, 8);
        }
    }

    /* Fast path 4: L2 Ethernet header at offset 0 (with optional 1-2 VLAN tags) */
    __u32 nhoff = ETH_HLEN;
    __u16 proto = load_half(skb, ETH_HLEN - ETH_TLEN);
    if (proto == ETH_P_8021Q || proto == ETH_P_8021AD) {
        proto = load_half(skb, nhoff + offsetof(struct vlan_hdr, h_vlan_encapsulated_proto));
        nhoff += sizeof(struct vlan_hdr);
        if (proto == ETH_P_8021Q || proto == ETH_P_8021AD) {
            proto = load_half(skb, nhoff + offsetof(struct vlan_hdr, h_vlan_encapsulated_proto));
            nhoff += sizeof(struct vlan_hdr);
        }
    }
    if (proto == ETH_P_IP) {
        __u8 v = load_byte(skb, nhoff);
        if ((v >> 4) == 4 && (v & 0x0fU) >= 5) {
            return ipv4_sym_hash(skb, nhoff);
        }
    }
    if (proto == ETH_P_IPV6) {
        if ((load_byte(skb, nhoff) >> 4) == 6) {
            return ipv6_sym_hash(skb, nhoff);
        }
    }

    /* Safe fallback for non-IP/unknown protocols (ARP, LLDP, etc.) */
    __u32 fallback = skb->hash;
    return fallback ? fallback : mix32(proto);
}

char __license[] __section("license") = "GPL";
__u32 __version __section("version") = LINUX_VERSION_CODE;
