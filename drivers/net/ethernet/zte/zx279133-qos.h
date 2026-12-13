/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_QOS_H
#define _ZX279133_QOS_H

#include <linux/bitops.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/skbuff.h>
#include <linux/unaligned.h>
#include <linux/zte_nppt_native.h>

struct zx279133_eth;
struct attribute_group;

struct zx279133_shaper_policy {
	struct zte_nppt_shaper_status status;
	struct zte_nppt_ssch_shaper original;
	struct zte_nppt_shaper_request request;
	struct zte_nppt_red_buffer red_original[8];
	u32 red_out_original[8];
	u32 red_in_original[8];
	bool red_saved;
	bool red_limits_saved;
	bool red_tcont0;
};

struct zx279133_scheduler_policy {
	bool configured;
	bool applied;
	bool uncertain;
	u64 owner;
	u8 strict_queue;	/* 0..7, or ZTE_NPPT_SHAPER_PORT for all-DWRR */
	u8 original_mode[8];
	u32 original_weight[8];
	u32 weight[8];
};

#define ZX279133_QOS_SSCH_PORTS	6
#define ZX279133_QOS_PORT_PON	6
#define ZX279133_QOS_PORTS	7

/*
 * Slots 0..5 map to physical SSCH outputs (SMAC0..3 = 0..3, XMAC0 = 4, XMAC1 = 5);
 * Slot 6 maps to PON upstream USCH (business T-CONTs 1..15; T-CONT 0 OMCI protected).
 */
struct zx279133_qos {
	struct zx279133_shaper_policy policy[ZX279133_QOS_PORTS][9];
	struct zx279133_scheduler_policy scheduler[ZX279133_QOS_PORTS];
};

struct zte_npu_qos_status;
struct zte_npu_qos_op_req;

bool zx279133_qos_enabled(void);
bool zx279133_qos_port_shaped(const struct zx279133_eth *eth, u8 slot);
int zx279133_qos_set_enabled(bool val);
bool zx279133_qos_split_enabled(void);
int zx279133_qos_set_split_enabled(struct zx279133_eth *eth, bool val);
u8 zx279133_qos_live_qmask(void);
void zx279133_qos_fill_status(struct zx279133_eth *eth,
			      struct zte_npu_qos_status *st);
int zx279133_qos_ctl_op(struct zx279133_eth *eth,
			const struct zte_npu_qos_op_req *req);
int zx279133_qos_set(struct zx279133_eth *eth, struct net_device *dev, u8 queue,
		     u64 owner, const struct zte_nppt_shaper_request *request);
int zx279133_qos_clear(struct zx279133_eth *eth, struct net_device *dev, u8 queue,
		       u64 owner);
int zx279133_qos_scheduler_set(struct zx279133_eth *eth,
			       struct net_device *dev, u8 strict_queue,
			       const u32 weight[8], u64 owner);
int zx279133_qos_scheduler_clear(struct zx279133_eth *eth,
				 struct net_device *dev, u64 owner);
bool zx279133_qos_conflicts(struct zx279133_eth *eth, int port);
bool zx279133_qos_uncertain(struct zx279133_eth *eth);
int zx279133_qos_resume(struct zx279133_eth *eth);
void zx279133_qos_stop(struct zx279133_eth *eth);
void zx279133_qos_forget_dev(struct zx279133_eth *eth, struct net_device *dev);
void zx279133_qos_sync_pon_mode(struct zx279133_eth *eth);

#define ZX279133_SQM_SKB_PRIO_MASK	0xfffffff8U
#define ZX279133_SQM_SKB_PRIO_MAGIC	0x53510000U

static inline u8 zx279133_select_qmask_queue(u8 qmask, u32 hash)
{
	unsigned int cnt, idx, q;

	if (qmask == 0xffU || !qmask)
		return (u8)(hash & 7U);
	cnt = hweight8(qmask);
	if (cnt <= 1U)
		return (u8)__ffs(qmask);
	idx = hash % cnt;
	for (q = 0; q < 8U; q++) {
		if (!(qmask & BIT(q)))
			continue;
		if (!idx--)
			return (u8)q;
	}
	return 4U;
}

static inline u32 zx279133_skb_tuple_hash(const struct sk_buff *skb)
{
	unsigned int hlen, off = ETH_HLEN;
	u32 h, a = 0, b = 0, ports = 0;
	__be16 proto;
	int v;

	if (!skb)
		return 0U;
	h = skb_get_hash_raw(skb);
	if (h)
		return h;
	hlen = skb_headlen(skb);
	if (hlen < ETH_HLEN)
		return 0U;

	proto = ((const struct ethhdr *)skb->data)->h_proto;
	for (v = 0; v < 2; v++) {
		if (proto != htons(ETH_P_8021Q) && proto != htons(ETH_P_8021AD))
			break;
		if (hlen < off + VLAN_HLEN)
			return (__force u32)proto;
		proto = get_unaligned((const __be16 *)(skb->data + off + 2U));
		off += VLAN_HLEN;
	}
	if (proto == htons(ETH_P_PPP_SES) && hlen >= off + 8U) {
		__be16 ppp_p = get_unaligned((const __be16 *)(skb->data + off + 6U));

		if (ppp_p == htons(0x0021U))
			proto = htons(ETH_P_IP);
		else if (ppp_p == htons(0x0057U))
			proto = htons(ETH_P_IPV6);
		off += 8U;
	}
	if (proto == htons(ETH_P_IP) && hlen >= off + sizeof(struct iphdr)) {
		const struct iphdr *iph = (const struct iphdr *)(skb->data + off);
		unsigned int ihl = (unsigned int)iph->ihl * 4U;

		a = (__force u32)iph->saddr;
		b = (__force u32)iph->daddr;
		if (ihl >= sizeof(*iph) && hlen >= off + ihl + 4U &&
		    (iph->protocol == IPPROTO_TCP || iph->protocol == IPPROTO_UDP))
			ports = get_unaligned((const u32 *)(skb->data + off + ihl));
		return jhash_3words(a, b, ports ^ iph->protocol, 0x53514d31U);
	}
	if (proto == htons(ETH_P_IPV6) && hlen >= off + sizeof(struct ipv6hdr)) {
		const struct ipv6hdr *ip6h = (const struct ipv6hdr *)(skb->data + off);

		a = (__force u32)ip6h->saddr.s6_addr32[3] ^
		    (__force u32)ip6h->saddr.s6_addr32[1];
		b = (__force u32)ip6h->daddr.s6_addr32[3] ^
		    (__force u32)ip6h->daddr.s6_addr32[1];
		if (hlen >= off + sizeof(*ip6h) + 4U &&
		    (ip6h->nexthdr == IPPROTO_TCP || ip6h->nexthdr == IPPROTO_UDP))
			ports = get_unaligned((const u32 *)(skb->data + off + sizeof(*ip6h)));
		return jhash_3words(a, b, ports ^ ip6h->nexthdr, 0x53514d31U);
	}
	return jhash(skb->data, min_t(unsigned int, hlen, ETH_HLEN), 0x53514d31U);
}

static inline bool zx279133_skb_is_ctrl_prio0(const struct sk_buff *skb)
{
	unsigned int hlen, off = ETH_HLEN;
	__be16 proto;
	int v;

	if (!skb)
		return false;
	hlen = skb_headlen(skb);
	if (hlen < ETH_HLEN)
		return false;

	proto = ((const struct ethhdr *)skb->data)->h_proto;
	for (v = 0; v < 2; v++) {
		if (proto != htons(ETH_P_8021Q) && proto != htons(ETH_P_8021AD))
			break;
		if (hlen < off + VLAN_HLEN)
			return false;
		proto = get_unaligned((const __be16 *)(skb->data + off + 2U));
		off += VLAN_HLEN;
	}

	if (proto == htons(ETH_P_ARP) || proto == htons(ETH_P_PPP_DISC) ||
	    proto == htons(ETH_P_PAE) || proto == htons(ETH_P_SLOW))
		return true;

	if (proto == htons(ETH_P_PPP_SES)) {
		__be16 ppp_proto;

		if (hlen < off + 8U)
			return false;
		ppp_proto = get_unaligned((const __be16 *)(skb->data + off + 6U));
		if (ntohs(ppp_proto) & 0x8000U)
			return true;
		if (ppp_proto == htons(0x0021U))
			proto = htons(ETH_P_IP);
		else if (ppp_proto == htons(0x0057U))
			proto = htons(ETH_P_IPV6);
		else
			return false;
		off += 8U;
	}

	if (skb->len > off + 192U)
		return false;

	if (proto == htons(ETH_P_IP) && hlen >= off + sizeof(struct iphdr)) {
		const struct iphdr *iph = (const struct iphdr *)(skb->data + off);
		unsigned int ihl = (unsigned int)iph->ihl * 4U;

		if (iph->protocol == IPPROTO_ICMP)
			return true;
		if (iph->protocol == IPPROTO_UDP && ihl >= sizeof(*iph) &&
		    hlen >= off + ihl + 4U) {
			__be16 sport = get_unaligned((const __be16 *)(skb->data + off + ihl));
			__be16 dport = get_unaligned((const __be16 *)(skb->data + off + ihl + 2U));

			if (sport == htons(53) || dport == htons(53) ||
			    sport == htons(123) || dport == htons(123))
				return true;
		}
		return false;
	}

	if (proto == htons(ETH_P_IPV6) && hlen >= off + sizeof(struct ipv6hdr)) {
		const struct ipv6hdr *ip6h = (const struct ipv6hdr *)(skb->data + off);

		if (ip6h->nexthdr == IPPROTO_ICMPV6)
			return true;
		if (ip6h->nexthdr == IPPROTO_UDP &&
		    hlen >= off + sizeof(*ip6h) + 4U) {
			__be16 sport = get_unaligned((const __be16 *)(skb->data + off + sizeof(*ip6h)));
			__be16 dport = get_unaligned((const __be16 *)(skb->data + off + sizeof(*ip6h) + 2U));

			if (sport == htons(53) || dport == htons(53) ||
			    sport == htons(123) || dport == htons(123))
				return true;
		}
		return false;
	}

	return false;
}

static inline u8 zx279133_skb_sqm_qid(const struct sk_buff *skb,
				      u8 pcp, bool pcp_fallback)
{
	u32 prio = skb ? READ_ONCE(skb->priority) : 0U;

	if (zx279133_qos_split_enabled()) {
		if ((prio & ZX279133_SQM_SKB_PRIO_MASK) == ZX279133_SQM_SKB_PRIO_MAGIC)
			return (u8)(prio & 7U);
		if (zx279133_skb_is_ctrl_prio0(skb))
			return 0U;
		if (pcp_fallback && pcp != 0U)
			return pcp & 7U;
		return zx279133_select_qmask_queue(zx279133_qos_live_qmask(),
						   zx279133_skb_tuple_hash(skb));
	}
	if (pcp_fallback && pcp != 0U)
		return pcp & 7U;
	return zx279133_select_qmask_queue(0xffU, zx279133_skb_tuple_hash(skb));
}

extern const struct attribute_group *zx279133_qos_groups[];
#endif
