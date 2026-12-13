/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_QOS_H
#define _ZX279133_QOS_H

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/skbuff.h>
#include <linux/zte_nppt_native.h>

struct zx279133_eth;
struct attribute_group;

struct zx279133_shaper_policy {
	struct zte_nppt_shaper_status status;
	struct zte_nppt_ssch_shaper original;
	struct zte_nppt_shaper_request request;
	struct zte_nppt_red_buffer red_original[8];
	bool red_saved;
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

bool zx279133_qos_enabled(void);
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
		proto = *(__be16 *)(skb->data + off + 2U);
		off += VLAN_HLEN;
	}

	if (proto == htons(ETH_P_ARP) || proto == htons(ETH_P_PPP_DISC) ||
	    proto == htons(ETH_P_PAE) || proto == htons(ETH_P_SLOW))
		return true;

	if (proto == htons(ETH_P_PPP_SES)) {
		__be16 ppp_proto;

		if (hlen < off + 8U)
			return false;
		ppp_proto = *(__be16 *)(skb->data + off + 6U);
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
	if (proto == htons(ETH_P_IP) && hlen >= off + sizeof(struct iphdr))
		return ((const struct iphdr *)(skb->data + off))->protocol ==
		       IPPROTO_ICMP;
	if (proto == htons(ETH_P_IPV6) && hlen >= off + sizeof(struct ipv6hdr))
		return ((const struct ipv6hdr *)(skb->data + off))->nexthdr ==
		       IPPROTO_ICMPV6;
	return false;
}

static inline u8 zx279133_skb_sqm_qid(const struct sk_buff *skb,
				      u8 pcp, bool pcp_fallback)
{
	u32 prio = skb ? READ_ONCE(skb->priority) : 0U;

	if (!zx279133_qos_enabled())
		return pcp_fallback ? ((prio < 8U ? (u8)prio : pcp) & 7U) : 0U;
	if ((prio & ZX279133_SQM_SKB_PRIO_MASK) == ZX279133_SQM_SKB_PRIO_MAGIC)
		return (u8)(prio & 7U);
	if (prio >= 1U && prio <= 7U)
		return (u8)(prio & 7U);
	if (pcp_fallback && pcp != 0U)
		return pcp & 7U;
	if (zx279133_skb_is_ctrl_prio0(skb))
		return 0U;
	return 4U;
}

extern const struct attribute_group *zx279133_qos_groups[];
#endif
