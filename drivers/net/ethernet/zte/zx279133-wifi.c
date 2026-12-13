// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 / ZX279132 unified WLAN vport & WLTBL hardware offload manager
 *
 * Designed primarily for mtkfeeds mtwifi (MediaTek MT7916 DBDC SDK driver:
 * ra*, rax*, rai*, apcli*, apclix*, wds*, mesh*) with zero mandatory changes
 * to mt_wifi.ko, while also supporting standard cfg80211/mac80211 WLAN netdevs
 * and explicit WLTBL/WOE registration via <linux/zte_woe.h>.
 *
 * Datapath architecture (Disp 1936 @ PPU PC 5316..5323 + zfp-wifi-tx/rx @ PC 10824..10847, zero 0x533 ERAM opcodes):
 *  - Upstream (mtwifi -> __netif_receive_skb_core -> IDM CPU TX -> PPU PC 561):
 *    Unicast IPv4/IPv6/PPPoE data frames enter PPU with in_port = 16..47;
 *    ZCAM/SE-DDR hits transmit at wire speed out PON (USCH), LAN (SSCH), or
 *    cross-band WiFi (zfp-wifi-tx), applying NAT, PPPoE, 4in6, VLAN, and PLCR-4K SQM.
 *    Unlearned/slow frames punt back with source_port = 16..47 and
 *    skb->zte_wifi_punted = 1 so Linux br-lan / nf_flow_table learns them
 *    cleanly without loops.
 *  - Downstream / LAN->WiFi (PON/LAN -> PPU -> zfp-wifi-tx -> IDM Q11/Q15 -> mtwifi):
 *    PPU executes full NAT/PPPoE/4in6/VLAN/TTL/CSUM/PLCR-4K and stamps
 *    0x57468000 | da_port in desc->metadata[3], steering even vports (2.4G)
 *    to Q11 (CPU1) and odd vports (5G) to Q15 (CPU0) for direct dev_queue_xmit
 *    into mtwifi, bypassing the entire Linux bridge/netfilter/routing stack.
 */

#include <linux/bitmap.h>
#include <linux/ctype.h>
#include <linux/debugfs.h>
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <net/cfg80211.h>
#include <linux/ipv6.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/tcp.h>
#include <linux/zte_nppt_offload.h>
#include <linux/zte_woe.h>
#include <net/flow_offload.h>
#include <net/ip.h>
#include <net/switchdev.h>

#include "zx279133.h"
#include "zx279133-host.h"
#include "zx279133-wifi.h"

static struct zx279133_eth __rcu *zx279133_wifi_primary_eth __read_mostly;
static DEFINE_MUTEX(zx279133_wifi_reg_lock);
static atomic_t zx279133_wifi_static_key_refs = ATOMIC_INIT(0);
static bool wifi_wmm_qos = true;
static bool wifi_d15_en = true;

static int zx279133_wifi_d15_en_set(const char *val,
				    const struct kernel_param *kp)
{
	struct zx279133_eth *eth;
	bool old_v = READ_ONCE(wifi_d15_en);
	int ret = param_set_bool(val, kp);

	if (ret || old_v == READ_ONCE(wifi_d15_en))
		return ret;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		queue_work(system_percpu_wq, &eth->wifi_sync_work);
	rcu_read_unlock();
	return 0;
}

static const struct kernel_param_ops zx279133_wifi_d15_en_ops = {
	.set = zx279133_wifi_d15_en_set,
	.get = param_get_bool,
};

module_param_cb(wifi_d15_en, &zx279133_wifi_d15_en_ops, &wifi_d15_en, 0644);
MODULE_PARM_DESC(wifi_d15_en,
		 "Auto-bind WLAN netdevs for zfp-wifi NPU fastpath when hardware WOE is disabled (default: Y)");

static int zx279133_wifi_wmm_qos_set(const char *val,
				     const struct kernel_param *kp)
{
	struct zx279133_eth *eth;
	bool old_v = READ_ONCE(wifi_wmm_qos);
	int ret = param_set_bool(val, kp);

	if (ret || old_v == READ_ONCE(wifi_wmm_qos))
		return ret;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		queue_work(system_percpu_wq, &eth->wifi_sync_work);
	rcu_read_unlock();
	return 0;
}

static const struct kernel_param_ops zx279133_wifi_wmm_qos_ops = {
	.set = zx279133_wifi_wmm_qos_set,
	.get = param_get_bool,
};

module_param_cb(wifi_wmm_qos, &zx279133_wifi_wmm_qos_ops, &wifi_wmm_qos, 0644);
MODULE_PARM_DESC(wifi_wmm_qos,
		 "Map NPU-SQM v5 / OAF 3.0 queues to MT7916 WMM AC via PPU zfp-wmm (default: Y)");

static inline u32
zx279133_wifi_slot_policy_flags(const struct zx279133_wifi_slot *s)
{
	u32 flags = 0;

	if (READ_ONCE(s->isolate) && !READ_ONCE(s->is_mesh_backhaul))
		flags |= ZX279133_WIFI_VPORT_F_ISOLATE;
	if (READ_ONCE(s->hairpin_cpu))
		flags |= ZX279133_WIFI_VPORT_F_HAIRPIN_CPU;
	if (READ_ONCE(s->mc2uc))
		flags |= ZX279133_WIFI_VPORT_F_MC2UC;
	return flags;
}

static bool zx279133_wifi_any_mc2uc(const struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
		if (READ_ONCE(eth->wifi_slots[i].used) &&
		    !READ_ONCE(eth->wifi_slots[i].is_usb) &&
		    READ_ONCE(eth->wifi_slots[i].up) &&
		    READ_ONCE(eth->wifi_slots[i].mc2uc))
			return true;
	}
	return false;
}

static bool zx279133_wifi_match_prefix_digits(const char *name,
					      const char *pfx,
					      unsigned int max_num)
{
	size_t plen = strlen(pfx);
	unsigned int val = 0;
	const char *p;

	if (strncmp(name, pfx, plen) != 0)
		return false;
	p = name + plen;
	if (!isdigit((unsigned char)*p))
		return false;
	while (isdigit((unsigned char)*p)) {
		val = val * 10U + (unsigned int)(*p - '0');
		if (val > max_num)
			return false;
		p++;
	}
	return *p == '\0';
}

/*
 * Classify mtkfeeds mtwifi (ra*, rax*, rai*, rae*, apcli*, wds*, mesh*) and
 * standard cfg80211/mac80211 WLAN netdevs without board-specific hardcoding.
 */
static bool zx279133_wifi_classify_netdev(const struct net_device *dev,
					  u8 *band_hint, u8 *bss_hint)
{
	const char *n;

	if (!dev || dev->type != ARPHRD_ETHER)
		return false;
	if ((dev->flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) ||
	    netif_is_bridge_master(dev) || is_vlan_dev(dev) ||
	    netif_is_bond_master(dev) || netif_is_macvlan(dev) ||
	    (dev->priv_flags & IFF_EBRIDGE))
		return false;

	n = dev->name;
	/* Never match ZTE wired/optical interfaces */
	if (!strncmp(n, "eth", 3) || !strncmp(n, "lan", 3) ||
	    !strncmp(n, "wan", 3) || !strncmp(n, "pon", 3) ||
	    !strncmp(n, "br-", 3))
		return false;

	/* mtkfeeds mtwifi DBDC 5GHz / secondary band prefixes -> odd vport */
	if (zx279133_wifi_match_prefix_digits(n, "rax", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "rai", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "apclix", 7) ||
	    zx279133_wifi_match_prefix_digits(n, "apclii", 7) ||
	    zx279133_wifi_match_prefix_digits(n, "wdsx", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "wdsi", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "meshx", 7)) {
		if (band_hint)
			*band_hint = 1U;
		if (bss_hint)
			*bss_hint = 0U;
		return true;
	}

	/* mtkfeeds mtwifi 2.4GHz / primary band prefixes -> even vport */
	if (zx279133_wifi_match_prefix_digits(n, "ra", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "rae", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "apcli", 7) ||
	    zx279133_wifi_match_prefix_digits(n, "apclie", 7) ||
	    zx279133_wifi_match_prefix_digits(n, "wds", 15) ||
	    zx279133_wifi_match_prefix_digits(n, "mesh", 7)) {
		if (band_hint)
			*band_hint = 0U;
		if (bss_hint)
			*bss_hint = 0U;
		return true;
	}

	/* Standard cfg80211 / mac80211 fallback (wlan*, phy*-ap*, phy*-sta*) */
	if (
#if IS_ENABLED(CONFIG_CFG80211)
	    dev->ieee80211_ptr ||
#endif
	    (dev->dev.type && dev->dev.type->name &&
	     !strcmp(dev->dev.type->name, "wlan"))) {
		u8 b = 0U;

#if IS_ENABLED(CONFIG_CFG80211)
		/* Keep 802.11s MESH_POINT (mesh0) under SW bridge STP/HWMP control */
		if (dev->ieee80211_ptr &&
		    dev->ieee80211_ptr->iftype == NL80211_IFTYPE_MESH_POINT)
			return false;
		if (dev->ieee80211_ptr && dev->ieee80211_ptr->wiphy) {
			struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;

			if (!wiphy->bands[NL80211_BAND_2GHZ] &&
			    (wiphy->bands[NL80211_BAND_5GHZ] ||
			     wiphy->bands[NL80211_BAND_6GHZ]))
				b = 1U;
		}
#endif
		/*
		 * Distinguish 5GHz/6GHz secondary band on mac80211/mt76 across
		 * multi-phy (phy1-ap*, wlan1*), single-wiphy multi-radio
		 * (phy0.1-ap*, dev_port & 1), and multi-BSS (wlan1-1) naming.
		 */
		if (strstr(n, "phy1") || strstr(n, "phy2") ||
		    strstr(n, ".1-") || strstr(n, ".2-") ||
		    !strncmp(n, "wlan1", 5) || !strncmp(n, "wlan2", 5) ||
		    (dev->dev_port & 1U))
			b = 1U;
		if (band_hint)
			*band_hint = b;
		if (bss_hint)
			*bss_hint = 0U;
		return true;
	}

	return false;
}

static bool zx279133_wifi_dev_is_sta(const struct net_device *dev)
{
	if (!dev)
		return false;
	if (dev->ieee80211_ptr)
		return dev->ieee80211_ptr->iftype == NL80211_IFTYPE_STATION;
	return !strncmp(dev->name, "apcli", 5);
}

bool zx279133_wifi_wmm_qos_enabled(void)
{
	return READ_ONCE(wifi_wmm_qos) && zx279133_qos_split_enabled();
}

bool zx279133_wifi_compute_is_wan(struct net_device *dev)
{
	bool wan = false;

	if (!dev)
		return false;
	if (netif_is_bridge_port(dev))
		return false;

	/*
	 * Routed AP VAPs (e.g. L3 Guest Wi-Fi) remain LAN role so Guest->WAN
	 * NAT offload is allowed; only PPPoE uppers or STA uplink interfaces
	 * (apcli* / NL80211_IFTYPE_STATION) terminating L3 become WAN.
	 */
	rcu_read_lock();
	if (zx279133_dev_has_pppoe_upper_rcu(dev) ||
	    (zx279133_wifi_dev_is_sta(dev) &&
	     zx279133_dev_terminates_l3_rcu(dev)))
		wan = true;
	rcu_read_unlock();
	return wan;
}

static struct zx279133_wifi_slot *
zx279133_wifi_find_slot_by_dev_rcu(const struct zx279133_eth *eth,
				   const struct net_device *dev)
{
	unsigned int i;

	if (!eth || !dev)
		return NULL;
	for (i = 0; i < ZX279133_WIFI_VPORT_COUNT; i++) {
		const struct zx279133_wifi_slot *s = &eth->wifi_slots[i];

		if (READ_ONCE(s->used) &&
		    rcu_access_pointer(s->ndev) == dev)
			return (struct zx279133_wifi_slot *)s;
	}
	return NULL;
}

static int zx279133_mtk_slot_dev_vport(const struct zx279133_eth *eth,
				       const struct net_device *dev,
				       u8 *vport, bool *is_wan)
{
	const struct net_device *cur = dev;
	const struct zx279133_wifi_slot *s;
	unsigned int depth;

	if (!eth || !dev)
		return -ENODEV;
	for (depth = 0; cur && is_vlan_dev(cur) && depth < 4; depth++)
		cur = vlan_dev_real_dev(cur);
	if (!cur)
		return -ENODEV;

	rcu_read_lock();
	s = zx279133_wifi_find_slot_by_dev_rcu(eth, cur);
	if (!s || READ_ONCE(s->is_usb)) {
		rcu_read_unlock();
		return -ENODEV;
	}
	if (vport)
		*vport = s->vport;
	if (is_wan)
		*is_wan = READ_ONCE(s->is_wan);
	rcu_read_unlock();
	return 0;
}

static int zx279133_mtk_woe_dev_vport(const struct zx279133_eth *eth,
				      const struct net_device *dev,
				      u8 *vport, bool *is_wan)
{
	if (!eth || READ_ONCE(eth->woe_ops) != &zx279133_mtk_woe_ops ||
	    (!READ_ONCE(eth->wifi_woe_hw_active) && !READ_ONCE(wifi_d15_en)))
		return -ENODEV;
	return zx279133_mtk_slot_dev_vport(eth, dev, vport, is_wan);
}

int zx279133_wifi_dev_vport(const struct zx279133_eth *eth,
			    const struct net_device *dev,
			    u8 *vport, bool *is_wan)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (!ops || !ops->dev_vport)
		return -ENODEV;
	return ops->dev_vport(eth, dev, vport, is_wan);
}

static bool zx279133_mtk_woe_dev_owned(const struct zx279133_eth *eth,
				       const struct net_device *dev)
{
	return zx279133_mtk_woe_dev_vport(eth, dev, NULL, NULL) == 0;
}

bool zx279133_wifi_dev_owned(const struct zx279133_eth *eth,
			     const struct net_device *dev)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (!ops || !ops->dev_owned)
		return false;
	return ops->dev_owned(eth, dev);
}

bool zx279133_wifi_dev_tun_lan_vport(const struct zx279133_eth *eth,
				     const struct net_device *dev,
				     u8 *vport_out)
{
	const struct zx279133_wifi_slot *sl;
	bool is_wan = true;
	u8 vp = 0;

	if (!eth || !dev || READ_ONCE(eth->woe_ops) != &zx279133_mtk_woe_ops)
		return false;
	if (zx279133_mtk_slot_dev_vport(eth, dev, &vp, &is_wan) || is_wan ||
	    vp < ZX279133_WIFI_VPORT_BASE || vp > ZX279133_WIFI_VPORT_MAX)
		return false;
	sl = &eth->wifi_slots[vp - ZX279133_WIFI_VPORT_BASE];
	if (!READ_ONCE(sl->up) || READ_ONCE(sl->isolate) ||
	    (netif_is_bridge_port(dev) &&
	     br_port_flag_is_set(dev, BR_ISOLATED)))
		return false;
	if (vport_out)
		*vport_out = vp;
	return true;
}

static struct net_device *
zx279133_mtk_woe_vport_ndev_rcu(const struct zx279133_eth *eth, u8 vport)
{
	unsigned int idx;

	if (!eth || vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_DYN_VPORT_MAX)
		return NULL;
	idx = vport - ZX279133_WIFI_VPORT_BASE;
	if (!READ_ONCE(eth->wifi_slots[idx].used) ||
	    READ_ONCE(eth->wifi_slots[idx].is_usb) ||
	    !READ_ONCE(eth->wifi_slots[idx].up))
		return NULL;
	return rcu_dereference_bh(eth->wifi_slots[idx].ndev);
}

struct net_device *zx279133_wifi_vport_ndev_rcu(const struct zx279133_eth *eth,
						u8 vport)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (!ops || !ops->vport_ndev_rcu)
		return NULL;
	return ops->vport_ndev_rcu(eth, vport);
}

/*
 * Check whether a non-PPPoE unicast Ethernet frame arriving on @dev targets a
 * local L3 gateway MAC (unbridged VAP MAC, bridge master MAC, or VLAN/macvlan
 * SVI upper MAC). Pure L2 intra-bridge frames addressed to peer LAN/Wi-Fi
 * hosts must stay on Linux br-lan when hardware Wi-Fi L2 offload (zfp-l2b-wifi / WOE)
 * is inactive; steering them into zfp-wifi-rx causes 100% PPU My-MAC/FDB miss and
 * cross-CPU IDM punt reordering.
 */
static bool zx279133_wifi_dmac_is_l3_target_rcu(struct net_device *dev,
						const u8 *dmac)
{
	struct net_device *br_dev, *upper;
	struct list_head *iter;

	if (ether_addr_equal(dmac, dev->dev_addr))
		return true;

	if (netif_is_bridge_port(dev)) {
		br_dev = netdev_master_upper_dev_get_rcu(dev);
		if (!br_dev)
			return false;
		if (ether_addr_equal(dmac, br_dev->dev_addr))
			return true;
		netdev_for_each_upper_dev_rcu(br_dev, upper, iter) {
			if (ether_addr_equal(dmac, upper->dev_addr))
				return true;
		}
		return false;
	}

	netdev_for_each_upper_dev_rcu(dev, upper, iter) {
		if (ether_addr_equal(dmac, upper->dev_addr))
			return true;
		if (netif_is_bridge_port(upper)) {
			br_dev = netdev_master_upper_dev_get_rcu(upper);
			if (br_dev && ether_addr_equal(dmac, br_dev->dev_addr))
				return true;
		}
	}
	return false;
}

/*
 * Fast upstream ingress check in __netif_receive_skb_core().
 * Only steers L3-destined unicast non-SYN/FIN/RST IPv4/IPv6/PPPoE TCP/UDP data
 * frames into PPU when hardware flowtable offload is active (zfp-l2b only
 * accelerates wired/PON ports 0..6 when zfp-l2b-wifi WOE is off); pure L2 intra-bridge
 * traffic and control frames stay on the native Linux stack in-order.
 */
static bool zx279133_wifi_offload_rx_cb(struct sk_buff *skb)
{
	struct zx279133_eth *eth;
	struct zx279133_wifi_slot *slot;
	const struct ethhdr *eh;
	const u8 *l3;
	unsigned int l3_avail;
	__be16 proto;
	u32 pkt_bytes;

	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (unlikely(!eth || !READ_ONCE(eth->tx_prepared) ||
		     !READ_ONCE(eth->rx_running) ||
		     READ_ONCE(eth->tx_stopping)))
		return false;

	if (!zx279133_flow_offload_rx_active(eth))
		return false;

	slot = zx279133_wifi_find_slot_by_dev_rcu(eth, skb->dev);
	if (likely(!slot) || unlikely(!READ_ONCE(slot->up)))
		return false;

	/* Under active HW WOE (zfp-woe-mtk/qca), non-MTK backend, or zfp-wifi opt-out, Wi-Fi SKBs stay on Linux stack */
	if (!READ_ONCE(slot->is_usb) &&
	    (READ_ONCE(eth->woe_ops) != &zx279133_mtk_woe_ops ||
	     READ_ONCE(eth->wifi_woe_hw_active) ||
	     !READ_ONCE(wifi_d15_en)))
		return false;

	if (unlikely(skb->pkt_type != PACKET_HOST &&
		     skb->pkt_type != PACKET_OTHERHOST))
		return false;
	if (unlikely(skb_vlan_tag_present(skb) || !skb_mac_header_was_set(skb)))
		return false;
	if (unlikely(skb->data - skb_mac_header(skb) != ETH_HLEN ||
		     skb->len < 28U ||
		     skb->len + ETH_HLEN > ZX279133_IDM_RX_FRAME_LIMIT))
		return false;
	if (unlikely(skb_is_gso(skb) ||
		     skb->ip_summed == CHECKSUM_PARTIAL ||
		     !skb_frags_readable(skb)))
		return false;
	if (READ_ONCE(slot->is_usb)) {
		if (!netif_running(skb->dev) ||
		    netif_is_bridge_port(skb->dev) ||
		    !READ_ONCE(eth->usb.smac0_active))
			return false;
	}
	if (unlikely(skb_is_nonlinear(skb) && skb_headlen(skb) < 64U &&
		     skb_linearize(skb)))
		return false;

	eh = eth_hdr(skb);
	if (unlikely(is_multicast_ether_addr(eh->h_dest) ||
		     is_multicast_ether_addr(eh->h_source) ||
		     is_zero_ether_addr(eh->h_source)))
		return false;

	proto = eh->h_proto;
	l3 = skb->data;
	l3_avail = skb->len;
	if (proto == htons(ETH_P_8021Q)) {
		if (unlikely(l3_avail < VLAN_HLEN + 20U))
			return false;
		proto = *(__be16 *)(l3 + 2);
		l3 += VLAN_HLEN;
		l3_avail -= VLAN_HLEN;
	}

	if (proto != htons(ETH_P_PPP_SES) &&
	    !zx279133_wifi_dmac_is_l3_target_rcu(skb->dev, eh->h_dest))
		return false;

	if (proto == htons(ETH_P_PPP_SES)) {
		__be16 ppp_proto;

		if (unlikely(l3_avail < PPPOE_SES_HLEN + 20U))
			return false;
		ppp_proto = *(__be16 *)(l3 + 6);
		if (ppp_proto == htons(0x0021)) {
			proto = htons(ETH_P_IP);
			l3 += PPPOE_SES_HLEN;
			l3_avail -= PPPOE_SES_HLEN;
		} else if (ppp_proto == htons(0x0057)) {
			proto = htons(ETH_P_IPV6);
			l3 += PPPOE_SES_HLEN;
			l3_avail -= PPPOE_SES_HLEN;
		} else {
			return false;
		}
	}

	if (proto == htons(ETH_P_IP)) {
		const struct iphdr *iph = (const struct iphdr *)l3;
		unsigned int ihl;

		if (unlikely(l3_avail < sizeof(*iph) || iph->version != 4))
			return false;
		ihl = (unsigned int)iph->ihl * 4U;
		if (unlikely(ihl < sizeof(*iph) || l3_avail < ihl))
			return false;
		if (ipv4_is_multicast(iph->daddr) || ipv4_is_lbcast(iph->daddr))
			return false;
		if (iph->frag_off & htons(IP_MF | IP_OFFSET))
			return false;
		if (!READ_ONCE(slot->is_wan)) {
			const struct zx279133_tun_ctx *tun_ctx =
				rcu_dereference(eth->tun_ctx);

			if (tun_ctx && tun_ctx->fakeip_idx >= 0 &&
			    tun_ctx->fakeip4_mask_be &&
			    (get_unaligned(&iph->daddr) &
			     tun_ctx->fakeip4_mask_be) ==
			    tun_ctx->fakeip4_net_be) {
				atomic64_inc(&slot->up_fakeip_bypass_packets);
				return false;
			}
		}
		if (iph->protocol == IPPROTO_TCP) {
			if (unlikely(l3_avail < ihl + sizeof(struct tcphdr)))
				return false;
			if (l3[ihl + 13] & 0x07U) /* SYN | FIN | RST */
				return false;
		} else if (iph->protocol != IPPROTO_UDP) {
			return false;
		}
	} else if (proto == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6h = (const struct ipv6hdr *)l3;

		if (unlikely(l3_avail < sizeof(*ip6h) || ip6h->version != 6))
			return false;
		if (ipv6_addr_is_multicast(&ip6h->daddr) ||
		    (ntohs(ip6h->daddr.s6_addr16[0]) & 0xffc0U) == 0xfe80U)
			return false;
		if (!READ_ONCE(slot->is_wan)) {
			const struct zx279133_tun_ctx *tun_ctx =
				rcu_dereference(eth->tun_ctx);

			if (tun_ctx && tun_ctx->fakeip_idx >= 0 &&
			    tun_ctx->fakeip6_mask_hi_be &&
			    (get_unaligned((const __be64 *)&ip6h->daddr.s6_addr[0]) &
			     tun_ctx->fakeip6_mask_hi_be) ==
			    tun_ctx->fakeip6_net_hi_be) {
				atomic64_inc(&slot->up_fakeip_bypass_packets);
				return false;
			}
		}
		if (ip6h->nexthdr == IPPROTO_TCP) {
			if (unlikely(l3_avail < sizeof(*ip6h) + sizeof(struct tcphdr)))
				return false;
			if (l3[sizeof(*ip6h) + 13] & 0x07U)
				return false;
		} else if (ip6h->nexthdr != IPPROTO_UDP) {
			return false;
		}
	} else {
		return false;
	}

	pkt_bytes = skb->len + ETH_HLEN;
	{
		unsigned int orig_len = skb->len;
		unsigned int pad = pkt_bytes < ETH_ZLEN ?
				   ETH_ZLEN - pkt_bytes : 0U;

		if (unlikely(skb_is_nonlinear(skb) && skb_linearize(skb)))
			return false;
		if (unlikely(skb_cloned(skb) ||
			     (pad && skb_tailroom(skb) < pad))) {
			if (pskb_expand_head(skb, 0, pad, GFP_ATOMIC))
				return false;
		}
		if (pad) {
			memset(__skb_put(skb, pad), 0, pad);
			pkt_bytes = ETH_ZLEN;
		}
		__skb_push(skb, ETH_HLEN);
		if (unlikely(zx279133_idm_wifi_xmit_ppu(eth, skb,
							slot->vport))) {
			__skb_pull(skb, ETH_HLEN);
			if (skb->len != orig_len)
				__skb_trim(skb, orig_len);
			return false;
		}
	}

	atomic64_inc(&slot->up_ppu_packets);
	atomic64_add(pkt_bytes, &slot->up_ppu_bytes);
	return true;
}

void zx279133_wifi_idm_egress_xmit(struct zx279133_eth *eth,
				   struct sk_buff *skb, u8 vport)
{
	struct zx279133_wifi_slot *slot;
	struct net_device *wifi_ndev;
	unsigned int idx;
	unsigned int pkt_len;

	if (unlikely(!eth || vport < ZX279133_WIFI_VPORT_BASE ||
		     vport > ZX279133_WIFI_VPORT_MAX)) {
		dev_kfree_skb_any(skb);
		return;
	}

	idx = vport - ZX279133_WIFI_VPORT_BASE;
	slot = &eth->wifi_slots[idx];
	wifi_ndev = zx279133_wifi_vport_ndev_rcu(eth, vport);
	if (unlikely(!wifi_ndev || !netif_running(wifi_ndev) ||
		     !netif_carrier_ok(wifi_ndev))) {
		atomic64_inc(&slot->dn_drop_packets);
		dev_kfree_skb_any(skb);
		return;
	}

	if (unlikely(!pskb_may_pull(skb, ETH_HLEN))) {
		atomic64_inc(&slot->dn_drop_packets);
		dev_kfree_skb_any(skb);
		return;
	}
	{
		unsigned int hroom = READ_ONCE(wifi_ndev->needed_headroom);
		unsigned int troom = READ_ONCE(wifi_ndev->needed_tailroom);
		unsigned int nhoff = ETH_HLEN;
		__be16 proto;

		if (unlikely(skb_headroom(skb) < hroom ||
			     skb_tailroom(skb) < troom ||
			     skb_cloned(skb))) {
			unsigned int add_head = skb_headroom(skb) < hroom ?
						hroom - skb_headroom(skb) : 0U;
			unsigned int add_tail = skb_tailroom(skb) < troom ?
						troom - skb_tailroom(skb) : 0U;

			if (pskb_expand_head(skb, add_head, add_tail,
					     GFP_ATOMIC)) {
				atomic64_inc(&slot->dn_drop_packets);
				dev_kfree_skb_any(skb);
				return;
			}
		}

		pkt_len = skb->len;
		skb->dev = wifi_ndev;
		skb->pkt_type = PACKET_HOST;
		skb->ip_summed = CHECKSUM_NONE;
		skb->zte_wifi_punted = 1;
		skb_reset_mac_header(skb);
		proto = eth_hdr(skb)->h_proto;
		{
			__be16 inner_proto = proto;

			if (proto == htons(ETH_P_8021Q) ||
			    proto == htons(ETH_P_8021AD)) {
				struct vlan_hdr _vh;
				const struct vlan_hdr *vh;

				vh = skb_header_pointer(skb, ETH_HLEN,
							sizeof(_vh), &_vh);
				if (vh) {
					nhoff = VLAN_ETH_HLEN;
					inner_proto =
						vh->h_vlan_encapsulated_proto;
					if (!skb->priority)
						skb->priority =
							ntohs(vh->h_vlan_TCI) >>
							VLAN_PRIO_SHIFT;
				}
			}
			skb_set_network_header(skb, nhoff);
			skb_reset_mac_len(skb);
			skb->protocol = proto;
			if (!skb->priority) {
				if (inner_proto == htons(ETH_P_IP)) {
					struct iphdr _iph;
					const struct iphdr *iph;

					iph = skb_header_pointer(skb, nhoff,
								 sizeof(_iph),
								 &_iph);
					if (iph)
						skb->priority =
							(iph->tos >> 5) & 0x7U;
				} else if (inner_proto == htons(ETH_P_IPV6)) {
					u8 _v6_b0;
					const u8 *v6_b0;

					v6_b0 = skb_header_pointer(
						skb, nhoff, sizeof(_v6_b0),
						&_v6_b0);
					if (v6_b0)
						skb->priority =
							(*v6_b0 >> 1) & 0x7U;
				}
			}
		}
	}

	if (likely(!net_xmit_eval(dev_queue_xmit(skb)))) {
		atomic64_inc(&slot->dn_xmit_packets);
		atomic64_add(pkt_len, &slot->dn_xmit_bytes);
	} else {
		atomic64_inc(&slot->dn_drop_packets);
	}
}

void zx279133_wifi_note_punt(struct zx279133_eth *eth, u8 vport)
{
	if (!eth || vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return;
	atomic64_inc(&eth->wifi_slots[vport - ZX279133_WIFI_VPORT_BASE].up_punt_packets);
}

void zx279133_wifi_note_tun_xmit(struct zx279133_eth *eth, u8 vport,
				 unsigned int len)
{
	struct zx279133_wifi_slot *sl;

	if (!eth || vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return;
	sl = &eth->wifi_slots[vport - ZX279133_WIFI_VPORT_BASE];
	atomic64_inc(&sl->up_tun_packets);
	atomic64_add(len, &sl->up_tun_bytes);
}

static void zx279133_mtk_woe_sync_global_locked(struct zx279133_eth *eth)
{
	bool woe_hw;
	bool wmm_en;
	bool mc2uc_en;

	if (!eth || !eth->hardware_prepared)
		return;
	lockdep_assert_held(&eth->datapath_lock);
	woe_hw = zte_woe_any_enabled();
	if (!woe_hw)
		return;
	wmm_en = zx279133_wifi_wmm_qos_enabled();
	mc2uc_en = zx279133_wifi_any_mc2uc(eth);
	(void)zx279133_np_wltbl_init_locked(eth, true, wmm_en, mc2uc_en);
}

void zx279133_wifi_sync_global_locked(struct zx279133_eth *eth)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (ops && ops->sync_global_locked)
		ops->sync_global_locked(eth);
}

static void zx279133_mtk_woe_hw_reprogram_locked(struct zx279133_eth *eth)
{
	bool woe_hw = zte_woe_any_enabled();
	bool wmm_en = woe_hw && zx279133_wifi_wmm_qos_enabled();
	bool mc2uc_en = woe_hw && zx279133_wifi_any_mc2uc(eth);
	unsigned long flags;
	unsigned int i, b, t;
	bool any_sta_dirty = false;

	if (!eth || !eth->hardware_prepared)
		return;

	lockdep_assert_held(&eth->datapath_lock);
	WRITE_ONCE(eth->wifi_woe_hw_active, woe_hw);
	/*
	 * Zero-touch fast exit on non-Wi-Fi boards (SR1010 / SG350H / F7005MV3
	 * / F7015UV3b / SK-D840N): skip all WLTBL ERAM, SPA, PPU, and TM RED
	 * accesses when WOE is absent/unarmed and no Wi-Fi VAP is registered.
	 */
	if (!woe_hw && !READ_ONCE(eth->wifi_woe_ppu_armed) &&
	    !zte_woe_available()) {
		bool any_slot = false;

		for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
			if (READ_ONCE(eth->wifi_slots[i].used) &&
			    !READ_ONCE(eth->wifi_slots[i].is_usb)) {
				any_slot = true;
				break;
			}
		}
		if (!any_slot)
			return;
	}
	/*
	 * Race-free zfp-wmm sequencing: keep mul_to_uni_dis=1 until PPU zfp-wmm
	 * (PC 4878 safe trap) is armed; on disable, zero SDT 0x64 before
	 * disarming zfp-wmm hooks.
	 */
	(void)zx279133_np_wltbl_init_locked(eth, woe_hw, false, false);
	(void)zx279133_np_wifi_woe_mode_sync_locked(eth, woe_hw);
	(void)zx279133_np_l2br_runtime_sync(eth);
	if (woe_hw && (wmm_en || mc2uc_en))
		(void)zx279133_np_wltbl_init_locked(eth, true, wmm_en, mc2uc_en);
	(void)zx279133_tm_woe_red_relax_locked(eth, woe_hw);

	/* Program MC/BC reserved SDT 0x67 TID slots (148..149 -> 1184..1199) */
	for (b = 0; b < 2U; b++) {
		u16 base = ZX279133_WIFI_MC_TID_SLOT(b) * 8U;

		for (t = 0; t < 8U; t++)
			(void)zx279133_np_wltbl_tid_write_locked(
				eth, base + t, b, 0, false, woe_hw);
	}

	for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
		struct zx279133_wifi_slot *s = &eth->wifi_slots[i];

		if (!READ_ONCE(s->used) || READ_ONCE(s->is_usb))
			continue;
		if (!zx279133_np_wifi_port_setup(eth, s->vport,
						 READ_ONCE(s->is_wan))) {
			(void)zx279133_np_wltbl_bssid_write_locked(
				eth, s->vport, s->bssid, s->band_idx,
				s->bss_idx, zx279133_wifi_slot_policy_flags(s),
				READ_ONCE(s->up));
			WRITE_ONCE(s->hw_programmed, true);
		}
	}

	/* Re-queue active STAs to refresh SDT 0x6e ZCAM & SDT 0x67 TIDs */
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++) {
		if (eth->wifi_stas[i].valid || eth->wifi_stas[i].hw_programmed) {
			eth->wifi_stas[i].dirty = true;
			any_sta_dirty = true;
		}
	}
	for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
		if ((eth->wifi_bas[b].valid &&
		     (!eth->wifi_bas[b].hw_programmed ||
		      eth->wifi_bas[b].setup_pending)) ||
		    (!eth->wifi_bas[b].valid &&
		     (eth->wifi_bas[b].hw_programmed ||
		      eth->wifi_bas[b].dual_slot))) {
			eth->wifi_bas[b].dirty = true;
			any_sta_dirty = true;
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	if (any_sta_dirty)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
}

void zx279133_wifi_hw_reprogram_locked(struct zx279133_eth *eth)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (ops && ops->hw_reprogram_locked)
		ops->hw_reprogram_locked(eth);
}

static void zx279133_mtk_woe_quiesce_locked(struct zx279133_eth *eth)
{
	u32 i;

	if (!eth)
		return;
	lockdep_assert_held(&eth->datapath_lock);
	if (!READ_ONCE(eth->wifi_woe_hw_active) &&
	    !READ_ONCE(eth->wifi_woe_ppu_armed))
		return;

	WRITE_ONCE(eth->wifi_woe_hw_active, false);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++)
		(void)woe_enable(i, 0);
	(void)zx279133_np_wltbl_init_locked(eth, false, false, false);
	(void)zx279133_np_wifi_woe_mode_sync_locked(eth, false);
	(void)zx279133_np_l2br_runtime_sync(eth);
	(void)zx279133_tm_woe_red_relax_locked(eth, false);
}

void zx279133_wifi_hw_quiesce_locked(struct zx279133_eth *eth)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (ops && ops->quiesce_locked)
		ops->quiesce_locked(eth);
}

static bool zx279133_mtk_woe_sta_present(const struct zx279133_eth *eth,
					 const struct net_device *dev,
					 const u8 *mac)
{
	u8 vport = 0;
	unsigned long flags;
	unsigned int i;
	bool found = false;

	if (!eth || !dev || !mac || !READ_ONCE(eth->wifi_woe_hw_active))
		return false;
	if (zx279133_mtk_woe_dev_vport(eth, dev, &vport, NULL))
		return false;

	spin_lock_irqsave((spinlock_t *)&eth->wifi_sta_lock, flags);
	for_each_set_bit(i, eth->wifi_wcid_valid, ZX279133_WIFI_MAX_WCIDS) {
		if (eth->wifi_stas[i].valid &&
		    eth->wifi_stas[i].vport == vport &&
		    ether_addr_equal(eth->wifi_stas[i].mac, mac)) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore((spinlock_t *)&eth->wifi_sta_lock, flags);
	return found;
}

bool zx279133_wifi_sta_present(const struct zx279133_eth *eth,
			       const struct net_device *dev, const u8 *mac)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	return ops && ops->sta_present ? ops->sta_present(eth, dev, mac) : false;
}

void zx279133_wifi_note_sta_active(struct zx279133_eth *eth, const u8 *mac)
{
	struct net_device *ndev, *br_dev;
	unsigned long flags, now;
	unsigned int i;
	u8 vport = 0;

	if (!eth || !mac || !READ_ONCE(eth->wifi_woe_hw_active))
		return;

	now = jiffies;
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for_each_set_bit(i, eth->wifi_wcid_valid, ZX279133_WIFI_MAX_WCIDS) {
		if (eth->wifi_stas[i].valid &&
		    ether_addr_equal(eth->wifi_stas[i].mac, mac)) {
			WRITE_ONCE(eth->wifi_stas[i].last_hw_active, now);
			vport = eth->wifi_stas[i].vport;
			break;
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);

	if (vport >= ZX279133_WIFI_VPORT_BASE &&
	    vport <= ZX279133_WIFI_VPORT_MAX) {
		rcu_read_lock();
		ndev = zx279133_wifi_vport_ndev_rcu(eth, vport);
		br_dev = ndev ? netdev_master_upper_dev_get_rcu(ndev) : NULL;
		if (br_dev) {
			u16 vid = 0;

			if (!br_vlan_enabled(br_dev) ||
			    (!br_vlan_get_pvid_rcu(ndev, &vid) && vid > 0))
				br_fdb_refresh_offload_rcu(br_dev, mac, vid);
		}
		rcu_read_unlock();
	}
}

bool zte_wifi_sta_is_hw_active(const u8 *mac, unsigned long max_age_jiffies)
{
	struct zx279133_eth *eth;
	unsigned long flags, now, last = 0;
	unsigned int i;
	bool found = false;

	if (!mac)
		return false;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth && READ_ONCE(eth->wifi_woe_hw_active)) {
		spin_lock_irqsave(&eth->wifi_sta_lock, flags);
		for_each_set_bit(i, eth->wifi_wcid_valid,
				 ZX279133_WIFI_MAX_WCIDS) {
			if (eth->wifi_stas[i].valid &&
			    ether_addr_equal(eth->wifi_stas[i].mac, mac)) {
				last = READ_ONCE(eth->wifi_stas[i].last_hw_active);
				found = true;
				break;
			}
		}
		spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	}
	rcu_read_unlock();

	if (!found || !last)
		return false;
	now = jiffies;
	return time_before_eq(now, last + max_age_jiffies);
}
EXPORT_SYMBOL_GPL(zte_wifi_sta_is_hw_active);

static unsigned int
zx279133_mtk_woe_sta_snapshot(const struct zx279133_eth *eth,
			      struct zx279133_wifi_sta_snap *out,
			      unsigned int max_entries)
{
	unsigned long flags;
	unsigned int i, cnt = 0;

	if (!eth || !out || !max_entries ||
	    !READ_ONCE(eth->wifi_woe_hw_active))
		return 0;

	spin_lock_irqsave((spinlock_t *)&eth->wifi_sta_lock, flags);
	for_each_set_bit(i, eth->wifi_wcid_valid, ZX279133_WIFI_MAX_WCIDS) {
		const struct zx279133_wifi_sta_entry *sta = &eth->wifi_stas[i];

		if (cnt >= max_entries)
			break;
		if (!sta->valid || !is_valid_ether_addr(sta->mac) ||
		    sta->vport < ZX279133_WIFI_VPORT_BASE ||
		    sta->vport > ZX279133_WIFI_VPORT_MAX)
			continue;
		ether_addr_copy(out[cnt].mac, sta->mac);
		out[cnt].vport = sta->vport;
		cnt++;
	}
	spin_unlock_irqrestore((spinlock_t *)&eth->wifi_sta_lock, flags);
	return cnt;
}

unsigned int zx279133_wifi_sta_snapshot(const struct zx279133_eth *eth,
					struct zx279133_wifi_sta_snap *out,
					unsigned int max_entries)
{
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	return ops && ops->sta_snapshot ?
	       ops->sta_snapshot(eth, out, max_entries) : 0U;
}

bool zx279133_wifi_sta_on_vport(const struct zx279133_eth *eth,
				u16 vport, const u8 *mac)
{
	unsigned long flags;
	unsigned int i;
	bool found = false;

	if (!eth || !mac || !is_valid_ether_addr(mac) ||
	    !READ_ONCE(eth->wifi_woe_hw_active) ||
	    vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return false;

	if (!eth->woe_ext_desc_32b) {
		spin_lock_irqsave((spinlock_t *)&eth->wifi_sta_lock, flags);
		for_each_set_bit(i, eth->wifi_wcid_valid,
				 ZX279133_WIFI_MAX_WCIDS) {
			const struct zx279133_wifi_sta_entry *sta =
				&eth->wifi_stas[i];

			if (sta->valid && sta->vport == vport &&
			    ether_addr_equal(sta->mac, mac)) {
				found = true;
				break;
			}
		}
		spin_unlock_irqrestore((spinlock_t *)&eth->wifi_sta_lock,
				       flags);
		return found;
	}

	{
		struct zx279133_wifi_sta_snap *snaps;
		unsigned int cnt;

		snaps = kcalloc(ZX279133_WIFI_MAX_STA_SLOTS, sizeof(*snaps),
				GFP_KERNEL);
		if (!snaps)
			return false;
		cnt = zx279133_wifi_sta_snapshot(eth, snaps,
						 ZX279133_WIFI_MAX_STA_SLOTS);
		for (i = 0; i < cnt; i++) {
			if (snaps[i].vport == vport &&
			    ether_addr_equal(snaps[i].mac, mac)) {
				found = true;
				break;
			}
		}
		kfree(snaps);
	}
	return found;
}

static int zx279133_wifi_bind_dev(struct zx279133_eth *eth,
				  struct net_device *dev,
				  u8 bss_idx, u8 band_idx, bool explicit_reg);

static void zx279133_wifi_sync_gro_rtnl(struct zx279133_eth *eth,
					bool force_restore)
{
	bool want_no_gro;
	unsigned int i;

	ASSERT_RTNL();
	want_no_gro = !force_restore && READ_ONCE(wifi_d15_en) &&
		      !zte_woe_any_enabled() &&
		      READ_ONCE(eth->woe_ops) == &zx279133_mtk_woe_ops;

	for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
		struct zx279133_wifi_slot *sl = &eth->wifi_slots[i];
		struct net_device *ndev = NULL;
		netdev_features_t saved = 0;
		bool do_disable = false;
		bool do_restore = false;

		mutex_lock(&zx279133_wifi_reg_lock);
		if (sl->used && !sl->is_usb) {
			ndev = rcu_dereference_protected(
				sl->ndev,
				lockdep_is_held(&zx279133_wifi_reg_lock));
			if (ndev && ndev->reg_state == NETREG_REGISTERED) {
				if (want_no_gro && !sl->gro_disabled) {
					sl->gro_lro_saved =
						ndev->wanted_features &
						(NETIF_F_GRO | NETIF_F_LRO);
					sl->gro_disabled = true;
					do_disable = true;
				} else if (!want_no_gro && sl->gro_disabled) {
					saved = sl->gro_lro_saved;
					sl->gro_lro_saved = 0;
					sl->gro_disabled = false;
					do_restore = true;
				}
			}
		}
		mutex_unlock(&zx279133_wifi_reg_lock);

		if (do_disable) {
			ndev->wanted_features &= ~(NETIF_F_GRO | NETIF_F_LRO);
			netdev_update_features(ndev);
		} else if (do_restore) {
			ndev->wanted_features =
				(ndev->wanted_features &
				 ~(NETIF_F_GRO | NETIF_F_LRO)) |
				saved;
			netdev_update_features(ndev);
		}
	}
}

static void zx279133_wifi_sync_work_fn(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(work, struct zx279133_eth, wifi_sync_work);

	if (READ_ONCE(eth->woe_ops) == &zx279133_mtk_woe_ops) {
		rtnl_lock();
		if (READ_ONCE(wifi_d15_en)) {
			struct net_device *dev;

			for_each_netdev(&init_net, dev) {
				u8 band = 0, bss = 0;

				if (zx279133_wifi_classify_netdev(dev, &band,
								  &bss) &&
				    zx279133_mtk_slot_dev_vport(eth, dev, NULL,
								NULL))
					(void)zx279133_wifi_bind_dev(
						eth, dev, bss, band, false);
			}
		}
		zx279133_wifi_sync_gro_rtnl(eth, false);
		rtnl_unlock();
	}

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared)
		zx279133_wifi_hw_reprogram_locked(eth);
	mutex_unlock(&eth->datapath_lock);

	if (eth->flow_offload)
		(void)zx279133_nppt_topology_reset(eth->flow_offload);
	zx279133_tun_schedule_refresh(eth);
}

void zx279133_wifi_notify_woe_mode(bool woe_hw_active)
{
	struct zx279133_eth *eth;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth &&
	    (READ_ONCE(eth->wifi_woe_hw_active) != woe_hw_active ||
	     (woe_hw_active && !READ_ONCE(eth->wifi_woe_ppu_armed)))) {
		WRITE_ONCE(eth->wifi_woe_hw_active, woe_hw_active);
		queue_work(system_percpu_wq, &eth->wifi_sync_work);
	}
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zx279133_wifi_notify_woe_mode);

static int zx279133_wifi_bind_dev(struct zx279133_eth *eth,
				  struct net_device *dev,
				  u8 bss_idx, u8 band_idx, bool explicit_reg)
{
	struct zx279133_wifi_slot *slot = NULL;
	unsigned int i, want_parity;
	bool was_up, now_up, now_wan;

	mutex_lock(&zx279133_wifi_reg_lock);
	for (i = 0; i < ZX279133_WIFI_VPORT_COUNT; i++) {
		if (eth->wifi_slots[i].used &&
		    rcu_access_pointer(eth->wifi_slots[i].ndev) == dev) {
			slot = &eth->wifi_slots[i];
			break;
		}
	}

	if (slot && slot->is_usb) {
		mutex_unlock(&zx279133_wifi_reg_lock);
		return -EBUSY;
	}
	if (!slot) {
		want_parity = band_idx & 1U;
		for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
			if (!eth->wifi_slots[i].used && (i & 1U) == want_parity) {
				slot = &eth->wifi_slots[i];
				break;
			}
		}
		if (!slot) {
			for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
				if (!eth->wifi_slots[i].used) {
					slot = &eth->wifi_slots[i];
					break;
				}
			}
		}
		if (!slot) {
			mutex_unlock(&zx279133_wifi_reg_lock);
			return -ENOSPC;
		}
		memset(slot, 0, sizeof(*slot));
		slot->vport = (u8)(ZX279133_WIFI_VPORT_BASE +
				   (slot - &eth->wifi_slots[0]));
		slot->band_idx = band_idx;
	{
		bool mesh_bh = !strncmp(dev->name, "wds", 3);
#if IS_ENABLED(CONFIG_CFG80211)
		if (dev->ieee80211_ptr &&
		    dev->ieee80211_ptr->iftype == NL80211_IFTYPE_AP_VLAN)
			mesh_bh = true;
#endif
		WRITE_ONCE(slot->is_mesh_backhaul, mesh_bh);
	}
		slot->bss_idx = bss_idx;
		slot->explicit_reg = explicit_reg;
		slot->ifindex = dev->ifindex;
		strscpy(slot->ifname, dev->name, sizeof(slot->ifname));
		ether_addr_copy(slot->bssid, dev->dev_addr);
		slot->is_wan = zx279133_wifi_compute_is_wan(dev);
		slot->up = netif_running(dev);
		if (netif_is_bridge_port(dev)) {
			slot->isolate = br_port_flag_is_set(dev, BR_ISOLATED);
			slot->hairpin_cpu = br_port_flag_is_set(dev, BR_HAIRPIN_MODE);
			slot->mc2uc = br_port_flag_is_set(dev,
							  BR_MULTICAST_TO_UNICAST);
		}
		rcu_assign_pointer(slot->ndev, dev);
		WRITE_ONCE(slot->used, true);
		if (slot->up &&
		    atomic_inc_return(&zx279133_wifi_static_key_refs) == 1)
			static_branch_enable(&zte_wifi_offload_needed_key);
		dev_info(eth->dev,
			 "WiFi offload: bound %s (ifindex=%d, band=%u) -> vport %u (%s)\n",
			 dev->name, dev->ifindex, band_idx, slot->vport,
			 slot->is_wan ? "WAN" : "LAN");
	} else {
		if (explicit_reg) {
			if (!slot->explicit_reg &&
			    ((slot->vport & 1U) != (band_idx & 1U))) {
				struct zx279133_wifi_slot *ns = NULL;

				want_parity = band_idx & 1U;
				for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
					if (!eth->wifi_slots[i].used &&
					    (i & 1U) == want_parity) {
						ns = &eth->wifi_slots[i];
						break;
					}
				}
				if (ns) {
					*ns = *slot;
					ns->vport = (u8)(ZX279133_WIFI_VPORT_BASE +
							 (ns - &eth->wifi_slots[0]));
					ns->hw_programmed = false;
					rcu_assign_pointer(ns->ndev, dev);
					WRITE_ONCE(ns->used, true);
					slot->gro_disabled = false;
					slot->gro_lro_saved = 0;
					WRITE_ONCE(slot->used, false);
					RCU_INIT_POINTER(slot->ndev, NULL);
					slot = ns;
				}
			}
			slot->band_idx = band_idx;
			slot->bss_idx = bss_idx;
			slot->explicit_reg = true;
		}
		was_up = slot->up;
		now_up = netif_running(dev);
		now_wan = zx279133_wifi_compute_is_wan(dev);
		strscpy(slot->ifname, dev->name, sizeof(slot->ifname));
		ether_addr_copy(slot->bssid, dev->dev_addr);
		WRITE_ONCE(slot->is_wan, now_wan);
		WRITE_ONCE(slot->up, now_up);
		if (netif_is_bridge_port(dev)) {
			WRITE_ONCE(slot->isolate,
				   br_port_flag_is_set(dev, BR_ISOLATED));
			WRITE_ONCE(slot->hairpin_cpu,
				   br_port_flag_is_set(dev, BR_HAIRPIN_MODE));
			WRITE_ONCE(slot->mc2uc,
				   br_port_flag_is_set(dev,
						       BR_MULTICAST_TO_UNICAST));
		}
		if (!was_up && now_up &&
		    atomic_inc_return(&zx279133_wifi_static_key_refs) == 1)
			static_branch_enable(&zte_wifi_offload_needed_key);
		else if (was_up && !now_up &&
			 atomic_dec_and_test(&zx279133_wifi_static_key_refs))
			static_branch_disable(&zte_wifi_offload_needed_key);
	}
	u8 assigned_vport = slot->vport;

	mutex_unlock(&zx279133_wifi_reg_lock);

	queue_work(system_percpu_wq, &eth->wifi_sync_work);
	return assigned_vport;
}

static void zx279133_wifi_unbind_dev(struct zx279133_eth *eth,
				     struct net_device *dev)
{
	struct zx279133_wifi_slot *slot = NULL;
	netdev_features_t saved_gro = 0;
	bool restore_gro = false;
	unsigned int i;
	bool was_up = false;
	u8 vport = 0;

	mutex_lock(&zx279133_wifi_reg_lock);
	for (i = 0; i < ZX279133_WIFI_VPORT_COUNT; i++) {
		if (eth->wifi_slots[i].used &&
		    rcu_access_pointer(eth->wifi_slots[i].ndev) == dev) {
			slot = &eth->wifi_slots[i];
			break;
		}
	}
	if (!slot || slot->is_usb) {
		mutex_unlock(&zx279133_wifi_reg_lock);
		return;
	}

	was_up = slot->up;
	vport = slot->vport;
	if (slot->gro_disabled) {
		saved_gro = slot->gro_lro_saved;
		slot->gro_lro_saved = 0;
		slot->gro_disabled = false;
		restore_gro = true;
	}
	WRITE_ONCE(slot->up, false);
	WRITE_ONCE(slot->used, false);
	RCU_INIT_POINTER(slot->ndev, NULL);
	if (was_up && atomic_dec_and_test(&zx279133_wifi_static_key_refs))
		static_branch_disable(&zte_wifi_offload_needed_key);
	mutex_unlock(&zx279133_wifi_reg_lock);

	if (restore_gro && rtnl_is_locked() &&
	    dev->reg_state == NETREG_REGISTERED) {
		dev->wanted_features =
			(dev->wanted_features & ~(NETIF_F_GRO | NETIF_F_LRO)) |
			saved_gro;
		netdev_update_features(dev);
	}

	synchronize_rcu();
	dev_info(eth->dev, "WiFi offload: unbound %s from vport %u\n",
		 dev->name, vport);
	queue_work(system_percpu_wq, &eth->wifi_sync_work);
}

int zx279133_wifi_bind_usb_vport(struct zx279133_eth *eth,
				 struct net_device *ndev, u8 *vport)
{
	struct zx279133_wifi_slot *slot;
	unsigned int idx = ZX279133_USB_WAN_VPORT - ZX279133_WIFI_VPORT_BASE;

	lockdep_assert_held(&eth->datapath_lock);
	mutex_lock(&zx279133_wifi_reg_lock);
	slot = &eth->wifi_slots[idx];
	if (slot->used) {
		mutex_unlock(&zx279133_wifi_reg_lock);
		return -ENOSPC;
	}
	memset(slot, 0, sizeof(*slot));
	slot->vport = ZX279133_USB_WAN_VPORT;
	slot->ifindex = ndev->ifindex;
	slot->is_wan = true;
	slot->is_usb = true;
	slot->up = false;
	strscpy(slot->ifname, ndev->name, sizeof(slot->ifname));
	rcu_assign_pointer(slot->ndev, ndev);
	WRITE_ONCE(slot->used, true);
	*vport = ZX279133_USB_WAN_VPORT;
	mutex_unlock(&zx279133_wifi_reg_lock);
	return 0;
}

void zx279133_wifi_set_usb_slot_up(struct zx279133_eth *eth, bool up)
{
	struct zx279133_wifi_slot *slot =
		&eth->wifi_slots[ZX279133_USB_WAN_VPORT - ZX279133_WIFI_VPORT_BASE];

	lockdep_assert_held(&eth->datapath_lock);
	mutex_lock(&zx279133_wifi_reg_lock);
	if (slot->used && slot->is_usb && slot->up != up) {
		WRITE_ONCE(slot->up, up);
		WRITE_ONCE(slot->hw_programmed, up);
		if (up) {
			if (atomic_inc_return(&zx279133_wifi_static_key_refs) == 1)
				static_branch_enable(&zte_wifi_offload_needed_key);
		} else {
			if (atomic_dec_and_test(&zx279133_wifi_static_key_refs))
				static_branch_disable(&zte_wifi_offload_needed_key);
		}
	}
	mutex_unlock(&zx279133_wifi_reg_lock);
}

void zx279133_wifi_sync_usb_ifname(struct zx279133_eth *eth,
				   struct net_device *ndev)
{
	struct zx279133_wifi_slot *slot =
		&eth->wifi_slots[ZX279133_USB_WAN_VPORT - ZX279133_WIFI_VPORT_BASE];

	lockdep_assert_held(&eth->datapath_lock);
	mutex_lock(&zx279133_wifi_reg_lock);
	if (slot->used && slot->is_usb &&
	    rcu_access_pointer(slot->ndev) == ndev)
		strscpy(slot->ifname, ndev->name, sizeof(slot->ifname));
	mutex_unlock(&zx279133_wifi_reg_lock);
}

void zx279133_wifi_unbind_usb_vport(struct zx279133_eth *eth,
				    struct net_device *ndev)
{
	struct zx279133_wifi_slot *slot =
		&eth->wifi_slots[ZX279133_USB_WAN_VPORT - ZX279133_WIFI_VPORT_BASE];

	lockdep_assert_held(&eth->datapath_lock);
	mutex_lock(&zx279133_wifi_reg_lock);
	if (slot->used && slot->is_usb &&
	    rcu_access_pointer(slot->ndev) == ndev) {
		if (slot->up) {
			WRITE_ONCE(slot->up, false);
			if (atomic_dec_and_test(&zx279133_wifi_static_key_refs))
				static_branch_disable(&zte_wifi_offload_needed_key);
		}
		WRITE_ONCE(slot->hw_programmed, false);
		RCU_INIT_POINTER(slot->ndev, NULL);
		synchronize_rcu();
		WRITE_ONCE(slot->is_usb, false);
		WRITE_ONCE(slot->used, false);
	}
	mutex_unlock(&zx279133_wifi_reg_lock);
}

int zte_wifi_vport_register(struct net_device *dev, u8 bss_idx, u8 band_idx)
{
	struct zx279133_eth *eth;

	if (!dev || zx279133_usb_is_candidate_dev(dev))
		return -EINVAL;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (!eth)
		return -EPROBE_DEFER;
	return zx279133_wifi_bind_dev(eth, dev, bss_idx, band_idx, true);
}
EXPORT_SYMBOL_GPL(zte_wifi_vport_register);

void zte_wifi_vport_unregister(struct net_device *dev)
{
	struct zx279133_eth *eth;

	if (!dev)
		return;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (eth)
		zx279133_wifi_unbind_dev(eth, dev);
}
EXPORT_SYMBOL_GPL(zte_wifi_vport_unregister);

int zte_wifi_get_vport(struct net_device *dev)
{
	struct zx279133_eth *eth;
	u8 vport = 0;
	int ret;

	if (!dev)
		return -EINVAL;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return -ENODEV;
	}
	ret = zx279133_wifi_dev_vport(eth, dev, &vport, NULL);
	rcu_read_unlock();
	return ret ? ret : vport;
}
EXPORT_SYMBOL_GPL(zte_wifi_get_vport);

void __iomem *zx279133_wifi_get_nppt_base(void)
{
	struct zx279133_eth *eth;
	void __iomem *base = NULL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		base = eth->base;
	rcu_read_unlock();
	return base;
}

int zte_wifi_register_rx_trap_cb(zte_wifi_rx_trap_cb_t cb, void *priv)
{
	struct zx279133_eth *eth;

	if (!cb)
		return -EINVAL;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return -ENODEV;
	}
	WRITE_ONCE(eth->wifi_rx_trap_priv, priv);
	rcu_assign_pointer(eth->wifi_rx_trap_cb, cb);
	rcu_read_unlock();
	return 0;
}
EXPORT_SYMBOL_GPL(zte_wifi_register_rx_trap_cb);

void zte_wifi_unregister_rx_trap_cb(void)
{
	struct zx279133_eth *eth;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		RCU_INIT_POINTER(eth->wifi_rx_trap_cb, NULL);
	rcu_read_unlock();
	synchronize_rcu();
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		WRITE_ONCE(eth->wifi_rx_trap_priv, NULL);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zte_wifi_unregister_rx_trap_cb);

int zte_wifi_register_rx_recycle_cb(u32 woe_id, zte_wifi_rx_recycle_cb_t cb,
				    void *priv)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	bool was_set;

	if (!cb || woe_id >= ZX279133_WIFI_MAX_RLS_RINGS)
		return -EINVAL;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return -ENODEV;
	}
	spin_lock_irqsave(&eth->wifi_rx_rls_lock[woe_id], flags);
	was_set = !!eth->wifi_rx_rls_cb[woe_id];
	eth->wifi_rx_rls_priv[woe_id] = priv;
	eth->wifi_rx_rls_cb[woe_id] = cb;
	if (!was_set)
		atomic_inc(&eth->wifi_rx_rls_active);
	spin_unlock_irqrestore(&eth->wifi_rx_rls_lock[woe_id], flags);
	zx279133_idm_sync_rls_irq(eth);
	rcu_read_unlock();
	return 0;
}
EXPORT_SYMBOL_GPL(zte_wifi_register_rx_recycle_cb);

void zte_wifi_unregister_rx_recycle_cb(u32 woe_id)
{
	struct zx279133_eth *eth;
	unsigned long flags;

	if (woe_id >= ZX279133_WIFI_MAX_RLS_RINGS)
		return;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth) {
		spin_lock_irqsave(&eth->wifi_rx_rls_lock[woe_id], flags);
		if (eth->wifi_rx_rls_cb[woe_id]) {
			eth->wifi_rx_rls_cb[woe_id] = NULL;
			eth->wifi_rx_rls_priv[woe_id] = NULL;
			atomic_dec(&eth->wifi_rx_rls_active);
		}
		spin_unlock_irqrestore(&eth->wifi_rx_rls_lock[woe_id], flags);
		zx279133_idm_sync_rls_irq(eth);
	}
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zte_wifi_unregister_rx_recycle_cb);

void zx279133_wifi_sync_rls_irq(void)
{
	struct zx279133_eth *eth;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		zx279133_idm_sync_rls_irq(eth);
	rcu_read_unlock();
}

void zte_wifi_poll_rx_recycle(u32 woe_id)
{
	struct zx279133_eth *eth;

	if (woe_id >= ZX279133_WIFI_MAX_RLS_RINGS)
		return;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth)
		zx279133_idm_poll_wifi_rls_ring(eth, woe_id);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zte_wifi_poll_rx_recycle);

static int zx279133_wifi_vport_set_flag(struct net_device *dev, u32 flag_bit,
					bool enable)
{
	struct zx279133_eth *eth;
	unsigned int i;
	int ret = -ENODEV;
	bool changed = false;
	u8 target_vport = 0;

	if (!dev)
		return -EINVAL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth) {
		for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
			struct zx279133_wifi_slot *sl = &eth->wifi_slots[i];

			if (!READ_ONCE(sl->used) || READ_ONCE(sl->is_usb) ||
			    rcu_dereference(sl->ndev) != dev)
				continue;
			ret = 0;
			target_vport = sl->vport;
			switch (flag_bit) {
			case ZX279133_WIFI_VPORT_F_ISOLATE:
				if (READ_ONCE(sl->isolate) != enable) {
					WRITE_ONCE(sl->isolate, enable);
					changed = true;
				}
				break;
			case ZX279133_WIFI_VPORT_F_HAIRPIN_CPU:
				if (READ_ONCE(sl->hairpin_cpu) != enable) {
					WRITE_ONCE(sl->hairpin_cpu, enable);
					changed = true;
				}
				break;
			case ZX279133_WIFI_VPORT_F_MC2UC:
				if (READ_ONCE(sl->mc2uc) != enable) {
					WRITE_ONCE(sl->mc2uc, enable);
					changed = true;
				}
				break;
			default:
				ret = -EINVAL;
				break;
			}
			break;
		}
		if (changed) {
			queue_work(system_percpu_wq, &eth->wifi_sync_work);
			if (flag_bit == ZX279133_WIFI_VPORT_F_MC2UC) {
				unsigned long flags;
				bool any_sta = false;

				spin_lock_irqsave(&eth->wifi_sta_lock, flags);
				for_each_set_bit(i, eth->wifi_wcid_valid,
						 ZX279133_WIFI_MAX_WCIDS) {
					if (eth->wifi_stas[i].valid &&
					    eth->wifi_stas[i].vport ==
						    target_vport) {
						eth->wifi_stas[i].dirty = true;
						any_sta = true;
					}
				}
				spin_unlock_irqrestore(&eth->wifi_sta_lock,
						       flags);
				if (any_sta)
					mod_delayed_work(system_percpu_wq,
							 &eth->wifi_sta_work, 0);
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

int zte_wifi_vport_set_isolate(struct net_device *dev, bool isolate)
{
	return zx279133_wifi_vport_set_flag(
		dev, ZX279133_WIFI_VPORT_F_ISOLATE, isolate);
}
EXPORT_SYMBOL_GPL(zte_wifi_vport_set_isolate);

int zte_wifi_vport_set_hairpin_cpu(struct net_device *dev, bool cpu_punt)
{
	return zx279133_wifi_vport_set_flag(
		dev, ZX279133_WIFI_VPORT_F_HAIRPIN_CPU, cpu_punt);
}
EXPORT_SYMBOL_GPL(zte_wifi_vport_set_hairpin_cpu);

int zte_wifi_vport_set_mc2uc(struct net_device *dev, bool enable)
{
	return zx279133_wifi_vport_set_flag(
		dev, ZX279133_WIFI_VPORT_F_MC2UC, enable);
}
EXPORT_SYMBOL_GPL(zte_wifi_vport_set_mc2uc);

int zte_wltbl_sta_set_dl_plcr(u16 wcid, u8 vport, u8 plcr_bucket, bool enable)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	bool dirty = false;
	int ret = -ENODEV;

	if (wcid >= ZX279133_WIFI_MAX_WCIDS ||
	    vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX || plcr_bucket >= 128U)
		return -EINVAL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (eth) {
		struct zx279133_wifi_sta_entry *sta = &eth->wifi_stas[wcid];

		spin_lock_irqsave(&eth->wifi_sta_lock, flags);
		if (sta->valid && sta->vport == vport) {
			if (sta->dl_plcr_en != enable ||
			    sta->dl_plcr_bucket != plcr_bucket) {
				sta->dl_plcr_en = enable;
				sta->dl_plcr_bucket = plcr_bucket;
				sta->dirty = true;
				dirty = true;
			}
			ret = 0;
		} else {
			ret = -ENOENT;
		}
		spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
		if (dirty)
			mod_delayed_work(system_percpu_wq,
					 &eth->wifi_sta_work, 0);
	}
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(zte_wltbl_sta_set_dl_plcr);

int zte_wltbl_bssid_update(u8 vport, const u8 *bssid, u8 band_idx, bool valid)
{
	struct zx279133_eth *eth;
	struct zx279133_wifi_slot *sl;
	u8 bss_idx = 0;
	u32 extra_flags;
	int ret = -ENODEV;

	if (vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_DYN_VPORT_MAX)
		return -EINVAL;
	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (!eth)
		return -ENODEV;

	sl = &eth->wifi_slots[vport - ZX279133_WIFI_VPORT_BASE];
	bss_idx = READ_ONCE(sl->bss_idx);
	extra_flags = zx279133_wifi_slot_policy_flags(sl);
	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared)
		ret = zx279133_np_wltbl_bssid_write_locked(eth, vport, bssid,
							   band_idx, bss_idx,
							   extra_flags, valid);
	mutex_unlock(&eth->datapath_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_wltbl_bssid_update);

/*
 * Build 256-bit (8-word) SE Hash SDT 0x6e (staid) ZCAM entry:
 *   bytes[31]     = 0xc0 (width=2, age=0, hash_id=0)
 *   bytes[25..30] = 6B MAC reversed LSB-first ({mac[5]..mac[0]})
 *   bytes[21..24] = r44 LE: dl_plcr_en[26] | dl_plcr_bucket[25:19] |
 *                   wcid[18:8] | vport[7:2] (HW sets BIT(31)=1 on hit)
 *   bytes[17..20] = r45 LE: tid_addr[31:16] | wifi_bss_idx[7:0]
 *   bytes[9..16]  = r46, r47 (0)
 */
static void zx279133_wifi_staid_zcam_build(u32 words[8], const u8 *mac,
					   u16 wcid, u8 vport, u16 tid_addr,
					   u8 bss_idx, bool dl_plcr_en,
					   u8 dl_plcr_bucket)
{
	u8 *bytes = (u8 *)words;
	u32 r44 = (((u32)(wcid & 0x7ffU)) << 8) |
		  (((u32)(vport & 0x3fU)) << 2);
	u32 r45 = (((u32)tid_addr) << 16) | (u32)bss_idx;

	if (dl_plcr_en)
		r44 |= BIT(26) | (((u32)(dl_plcr_bucket & 0x7fU)) << 19);

	memset(words, 0, 8 * sizeof(u32));
	bytes[31] = ZX279133_WLTBL_STAID_FOOTER;
	bytes[30] = mac[0];
	bytes[29] = mac[1];
	bytes[28] = mac[2];
	bytes[27] = mac[3];
	bytes[26] = mac[4];
	bytes[25] = mac[5];
	bytes[21] = r44 & 0xffU;
	bytes[22] = (r44 >> 8) & 0xffU;
	bytes[23] = (r44 >> 16) & 0xffU;
	bytes[24] = (r44 >> 24) & 0xffU;
	bytes[17] = r45 & 0xffU;
	bytes[18] = (r45 >> 8) & 0xffU;
	bytes[19] = (r45 >> 16) & 0xffU;
	bytes[20] = (r45 >> 24) & 0xffU;
}

/*
 * Build 128-bit (4-word) SE Hash SDT 0x6f (tm_wifi_mul) ZCAM entry:
 *   bytes[15]     = 0xa7 (valid=1, width=1, age=0, hash_id=7)
 *   bytes[11..14] = 4B mul_port key ({wcid[18:8] | vport[5:0]})
 *   bytes[7..10]  = r40 LE: vport[23:18] | mac[0..1][15:0] (HW sets BIT(31)=1)
 *   bytes[3..6]   = r41 LE: mac[2..5][31:0]
 */
static void zx279133_wifi_mul_zcam_build(u32 words[4], const u8 *mac,
					 u16 wcid, u8 vport)
{
	u8 *bytes = (u8 *)words;
	u32 mp = (((u32)(wcid & 0x7ffU)) << 8) | ((u32)(vport & 0x3fU));
	u32 r40 = (((u32)(vport & 0x3fU)) << 18) |
		  ((u32)mac[0] << 8) | (u32)mac[1];
	u32 r41 = ((u32)mac[2] << 24) | ((u32)mac[3] << 16) |
		  ((u32)mac[4] << 8) | (u32)mac[5];

	memset(words, 0, 4 * sizeof(u32));
	bytes[15] = ZX279133_WLTBL_MUL_FOOTER;
	bytes[14] = (mp >> 24) & 0xffU;
	bytes[13] = (mp >> 16) & 0xffU;
	bytes[12] = (mp >> 8) & 0xffU;
	bytes[11] = mp & 0xffU;
	bytes[7] = r40 & 0xffU;
	bytes[8] = (r40 >> 8) & 0xffU;
	bytes[9] = (r40 >> 16) & 0xffU;
	bytes[10] = (r40 >> 24) & 0xffU;
	bytes[3] = r41 & 0xffU;
	bytes[4] = (r41 >> 8) & 0xffU;
	bytes[5] = (r41 >> 16) & 0xffU;
	bytes[6] = (r41 >> 24) & 0xffU;
}

static void zx279133_wifi_sta_work_fn(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(to_delayed_work(work), struct zx279133_eth,
			     wifi_sta_work);
	struct zte_nppt *np = READ_ONCE(eth->flow_offload);
	static const u32 zeros[8] = {};
	bool retry = false, sta_changed = false;
	unsigned int i;

	if (!np)
		return;
	if (zte_nppt_begin(np))
		return;

	/*
	 * Two-pass STA sync: Pass 0 deletes/evicts stale entries first so a
	 * cross-band roaming client always releases its old ZCAM slot before
	 * Pass 1 allocates and programs the new WCID's ZCAM slot.
	 */
	for (unsigned int pass = 0; pass < 2U; pass++) {
		for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++) {
			struct zx279133_wifi_sta_entry snap;
			u8 tid_baid[8] = {};
			bool tid_ba_valid[8] = {};
			unsigned long flags;
			u8 key16[16] = {};
			u32 words[8];
			u8 zb, zc, za;
			unsigned int t, b;
			int ret;

			spin_lock_irqsave(&eth->wifi_sta_lock, flags);
			if (!eth->wifi_stas[i].dirty ||
			    (pass == 0U && eth->wifi_stas[i].valid) ||
			    (pass == 1U && !eth->wifi_stas[i].valid)) {
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
				continue;
			}
			snap = eth->wifi_stas[i];
			eth->wifi_stas[i].dirty = false;
			eth->wifi_stas[i].zcam_valid = false;
			eth->wifi_stas[i].mul_zcam_valid = false;
			sta_changed = true;
			if (snap.valid) {
				for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
					if (eth->wifi_bas[b].valid &&
					    eth->wifi_bas[b].hw_programmed &&
					    !eth->wifi_bas[b].setup_pending &&
					    eth->wifi_bas[b].wcid == snap.wcid &&
					    eth->wifi_bas[b].vport == snap.vport) {
						u8 tid = eth->wifi_bas[b].tid & 7U;

						tid_baid[tid] = (u8)b;
						tid_ba_valid[tid] = true;
					}
				}
			}
			spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);

			/* Unconditionally release transferred ZCAM slot ownership first */
			if (snap.zcam_valid) {
				(void)zte_nppt_zcam_write(np, snap.zblock, snap.zcell,
							  snap.zaddr, zeros, 8);
				zte_nppt_zcam_release(np, snap.zblock, snap.zcell,
						      snap.zaddr);
				snap.zcam_valid = false;
			}
			if (snap.mul_zcam_valid) {
				(void)zte_nppt_zcam_write(np, snap.mul_zblock,
							  snap.mul_zcell,
							  snap.mul_zaddr, zeros, 4);
				zte_nppt_zcam_release(np, snap.mul_zblock,
						      snap.mul_zcell,
						      snap.mul_zaddr);
				snap.mul_zcam_valid = false;
			}

			if (!snap.valid) {
				if (snap.hw_programmed &&
				    snap.sta_slot < ZX279133_WIFI_MAX_STA_SLOTS) {
					u16 base = snap.sta_slot * 8U;

					for (t = 0; t < 8U; t++)
						(void)zx279133_np_wltbl_tid_write_locked(
							eth, base + t, snap.band_idx,
							0, false, false);
				}
				spin_lock_irqsave(&eth->wifi_sta_lock, flags);
				if (!eth->wifi_stas[i].valid && !eth->wifi_stas[i].dirty) {
					if (eth->wifi_stas[i].sta_slot <
					    ZX279133_WIFI_MAX_STA_SLOTS)
						clear_bit(eth->wifi_stas[i].sta_slot,
							  eth->wifi_sta_slot_used);
					eth->wifi_stas[i].sta_slot =
						ZX279133_WIFI_MAX_STA_SLOTS;
					eth->wifi_stas[i].zcam_valid = false;
					eth->wifi_stas[i].mul_zcam_valid = false;
					eth->wifi_stas[i].dl_plcr_en = false;
					eth->wifi_stas[i].dl_plcr_bucket = 0;
					eth->wifi_stas[i].hw_programmed = false;
				}
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
				continue;
			}

			if (!is_valid_ether_addr(snap.mac) ||
			    snap.sta_slot >= ZX279133_WIFI_MAX_STA_SLOTS)
				continue;

			key16[0] = snap.mac[5];
			key16[1] = snap.mac[4];
			key16[2] = snap.mac[3];
			key16[3] = snap.mac[2];
			key16[4] = snap.mac[1];
			key16[5] = snap.mac[0];
			ret = zte_nppt_zcam_alloc(np, key16,
						  ZX279133_WLTBL_STAID_SELECTOR,
						  &zb, &zc, &za);
			if (ret == -EAGAIN) {
				spin_lock_irqsave(&eth->wifi_sta_lock, flags);
				eth->wifi_stas[i].zcam_valid = false;
				eth->wifi_stas[i].mul_zcam_valid = false;
				eth->wifi_stas[i].dirty = true;
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
				retry = true;
				continue;
			}
			if (ret)
				continue;

			zx279133_wifi_staid_zcam_build(words, snap.mac, snap.wcid,
						       snap.vport, snap.sta_slot * 8U,
						       snap.bss_idx,
						       snap.dl_plcr_en,
						       snap.dl_plcr_bucket);
			ret = zte_nppt_zcam_write(np, zb, zc, za, words, 8);
			if (ret) {
				zte_nppt_zcam_release(np, zb, zc, za);
				continue;
			}

			/* Maintain SDT 0x6f (tm_wifi_mul) only when VAP mc2uc is enabled */
			{
				u8 mzb = 0, mzc = 0, mza = 0;
				bool mul_ok = false;
				bool want_mul =
					snap.vport >= ZX279133_WIFI_VPORT_BASE &&
					snap.vport <= ZX279133_WIFI_DYN_VPORT_MAX &&
					READ_ONCE(eth->wifi_slots[snap.vport -
						ZX279133_WIFI_VPORT_BASE].mc2uc);

				if (want_mul) {
					u8 mkey16[16] = {};
					u32 mwords[4];
					u32 mp = (((u32)(snap.wcid & 0x7ffU)) << 8) |
						 ((u32)(snap.vport & 0x3fU));

					mkey16[0] = mp & 0xffU;
					mkey16[1] = (mp >> 8) & 0xffU;
					mkey16[2] = (mp >> 16) & 0xffU;
					mkey16[3] = (mp >> 24) & 0xffU;
					if (!zte_nppt_zcam_alloc(
						    np, mkey16,
						    ZX279133_WLTBL_MUL_SELECTOR,
						    &mzb, &mzc, &mza)) {
						zx279133_wifi_mul_zcam_build(
							mwords, snap.mac,
							snap.wcid, snap.vport);
						if (!zte_nppt_zcam_write(
							    np, mzb, mzc, mza,
							    mwords, 4))
							mul_ok = true;
						else
							zte_nppt_zcam_release(
								np, mzb, mzc, mza);
					}
				}

				/* Preserve active BAID bindings in SDT 0x67 across STA reprograms */
				for (t = 0; t < 8U; t++)
					(void)zx279133_np_wltbl_tid_write_locked(
						eth, snap.sta_slot * 8U + t,
						snap.band_idx, tid_baid[t],
						tid_ba_valid[t], true);

				spin_lock_irqsave(&eth->wifi_sta_lock, flags);
				eth->wifi_stas[i].zblock = zb;
				eth->wifi_stas[i].zcell = zc;
				eth->wifi_stas[i].zaddr = za;
				eth->wifi_stas[i].zcam_valid = true;
				eth->wifi_stas[i].mul_zblock = mzb;
				eth->wifi_stas[i].mul_zcell = mzc;
				eth->wifi_stas[i].mul_zaddr = mza;
				eth->wifi_stas[i].mul_zcam_valid = mul_ok;
				eth->wifi_stas[i].hw_programmed = true;
				if (!eth->wifi_stas[i].valid ||
				    eth->wifi_stas[i].dirty) {
					eth->wifi_stas[i].dirty = true;
					retry = true;
				}
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
			}
		}
	}

	zte_nppt_end(np);

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared) {
		unsigned int b;

		for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
			struct zx279133_wifi_ba_entry bsnap;
			unsigned long flags;
			u16 sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
			u8 band_idx = 0;
			bool sta_owned = false;

			spin_lock_irqsave(&eth->wifi_sta_lock, flags);
			if (!eth->wifi_bas[b].dirty && !eth->wifi_bas[b].bar_dirty) {
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
				continue;
			}
			bsnap = eth->wifi_bas[b];
			eth->wifi_bas[b].dirty = false;
			eth->wifi_bas[b].bar_dirty = false;
			if (bsnap.wcid < ZX279133_WIFI_MAX_WCIDS &&
			    eth->wifi_stas[bsnap.wcid].valid &&
			    eth->wifi_stas[bsnap.wcid].vport == bsnap.vport &&
			    eth->wifi_stas[bsnap.wcid].sta_slot <
			    ZX279133_WIFI_MAX_STA_SLOTS) {
				sta_slot = eth->wifi_stas[bsnap.wcid].sta_slot;
				band_idx = eth->wifi_stas[bsnap.wcid].band_idx;
				sta_owned = true;
			}
			spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);

			if (!bsnap.valid) {
				if (bsnap.hw_programmed) {
					if (sta_owned)
						(void)zx279133_np_wltbl_tid_write_locked(
							eth,
							sta_slot * 8U + (bsnap.tid & 7U),
							band_idx, 0, false, true);
					(void)zx279133_np_wltbl_baid_update_locked(
						eth, (u8)b, bsnap.wcid,
						bsnap.vport, bsnap.tid, false);
					if (eth->wifi_reorder_enabled)
						(void)zx279133_np_reorder_ba_cmd_locked(
							eth, (u8)b,
							ZTE_REORDER_CMD_DELETE,
							0, 0, 0);
				}
				spin_lock_irqsave(&eth->wifi_sta_lock, flags);
				if (!eth->wifi_bas[b].valid && !eth->wifi_bas[b].dirty) {
					eth->wifi_bas[b].hw_programmed = false;
					eth->wifi_bas[b].setup_pending = false;
					if (eth->wifi_bas[b].dual_slot) {
						eth->wifi_bas[b].dual_slot = false;
						if (b + 1U < ZTE_WOE_REORDER_MAX_BAIDS)
							eth->wifi_bas[b + 1U].companion_reserved = false;
					}
				}
				spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
				continue;
			}

			if (!eth->wifi_reorder_enabled ||
			    b >= eth->wifi_reorder_max_baids ||
			    (bsnap.dual_slot &&
			     b + 1U >= eth->wifi_reorder_max_baids) ||
			    !sta_owned)
				continue;

			if (!bsnap.hw_programmed || bsnap.setup_pending) {
				if (bsnap.hw_programmed) {
					(void)zx279133_np_wltbl_tid_write_locked(
						eth,
						sta_slot * 8U + (bsnap.tid & 7U),
						band_idx, 0, false, true);
					(void)zx279133_np_wltbl_baid_update_locked(
						eth, (u8)b, bsnap.wcid,
						bsnap.vport, bsnap.tid, false);
					(void)zx279133_np_reorder_ba_cmd_locked(
						eth, (u8)b,
						ZTE_REORDER_CMD_DELETE,
						0, 0, 0);
					spin_lock_irqsave(&eth->wifi_sta_lock, flags);
					eth->wifi_bas[b].hw_programmed = false;
					spin_unlock_irqrestore(&eth->wifi_sta_lock,
							       flags);
				}
				if (!zx279133_np_reorder_ba_cmd_locked(
					    eth, (u8)b, ZTE_REORDER_CMD_SETUP,
					    bsnap.win_size, bsnap.ssn,
					    bsnap.max_amsdu)) {
					(void)zx279133_np_wltbl_baid_update_locked(
						eth, (u8)b, bsnap.wcid,
						bsnap.vport, bsnap.tid, true);
					(void)zx279133_np_wltbl_tid_write_locked(
						eth,
						sta_slot * 8U + (bsnap.tid & 7U),
						band_idx, (u8)b, true, true);
					if (bsnap.bar_dirty)
						(void)zx279133_np_reorder_ba_cmd_locked(
							eth, (u8)b,
							ZTE_REORDER_CMD_BAR_SSN,
							0, bsnap.bar_ssn, 0);
					spin_lock_irqsave(&eth->wifi_sta_lock, flags);
					if (eth->wifi_bas[b].valid) {
						eth->wifi_bas[b].hw_programmed = true;
						eth->wifi_bas[b].setup_pending = false;
					} else {
						eth->wifi_bas[b].hw_programmed = true;
						eth->wifi_bas[b].dirty = true;
						retry = true;
					}
					spin_unlock_irqrestore(&eth->wifi_sta_lock,
							       flags);
				}
			} else if (bsnap.bar_dirty) {
				(void)zx279133_np_reorder_ba_cmd_locked(
					eth, (u8)b, ZTE_REORDER_CMD_BAR_SSN,
					0, bsnap.bar_ssn, 0);
			}
		}
	}
	mutex_unlock(&eth->datapath_lock);

	if (sta_changed && READ_ONCE(eth->wifi_woe_hw_active)) {
		zx279133_nppt_queue_l2_fdb_sync(np);
		zx279133_flow_offload_resync(eth);
	}

	if (retry)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work,
				 msecs_to_jiffies(10));
}

/*
 * P0 Guardrail #5: Roaming-safe STA/WCID ownership tracker (SDT 0x6e + 0x67).
 * During 2.4G <-> 5G roaming, the old band frequently fires a delayed sta_del
 * after the client has already associated on the new band. Reject deletes whose
 * (wcid, vport) tuple does not match the current active owner.
 * Atomic-safe: defers ZCAM/ERAM hardware writes to wifi_sta_work.
 */
int zte_wltbl_sta_update(u16 wcid, u8 vport, const u8 *mac, bool valid)
{
	struct zx279133_eth *eth;
	struct zx279133_wifi_sta_entry *sta;
	struct zx279133_wifi_slot *vslot;
	unsigned long flags;
	bool need_work = false;

	if (wcid >= ZX279133_WIFI_MAX_WCIDS ||
	    vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return -EINVAL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return -ENODEV;
	}

	vslot = &eth->wifi_slots[vport - ZX279133_WIFI_VPORT_BASE];
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	sta = &eth->wifi_stas[wcid];
	if (valid) {
		unsigned int j, b;

		/*
		 * Cross-band roaming eviction: if this MAC already has an
		 * active entry under another WCID (e.g. 2.4G <-> 5G roam before
		 * delayed sta_del), immediately mark the old WCID & its BAs
		 * invalid so Pass 0 clears its ZCAM slot before Pass 1 inserts.
		 */
		if (mac && is_valid_ether_addr(mac)) {
			for_each_set_bit(j, eth->wifi_wcid_valid,
					 ZX279133_WIFI_MAX_WCIDS) {
				struct zx279133_wifi_sta_entry *other =
					&eth->wifi_stas[j];

				if (j == wcid || !other->valid ||
				    !ether_addr_equal(other->mac, mac))
					continue;
				other->valid = false;
				__clear_bit(j, eth->wifi_wcid_valid);
				other->dirty = true;
				for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
					if (eth->wifi_bas[b].valid &&
					    eth->wifi_bas[b].wcid == j &&
					    eth->wifi_bas[b].vport == other->vport) {
						eth->wifi_bas[b].valid = false;
						eth->wifi_bas[b].dirty = true;
					}
				}
			}
		}

		/* Tear down stale BAs if same WCID is reassigned without sta_del */
		if (sta->valid &&
		    (sta->vport != vport ||
		     (mac && !ether_addr_equal(sta->mac, mac)))) {
			for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
				if (eth->wifi_bas[b].valid &&
				    eth->wifi_bas[b].wcid == wcid) {
					eth->wifi_bas[b].valid = false;
					eth->wifi_bas[b].dirty = true;
				}
			}
		}

		if (sta->sta_slot >= ZX279133_WIFI_MAX_STA_SLOTS) {
			unsigned long slot = find_first_zero_bit(
				eth->wifi_sta_slot_used,
				ZX279133_WIFI_MAX_STA_SLOTS);

			if (slot < ZX279133_WIFI_MAX_STA_SLOTS) {
				set_bit(slot, eth->wifi_sta_slot_used);
				sta->sta_slot = (u16)slot;
			} else {
				sta->sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
			}
		}
		sta->wcid = wcid;
		sta->vport = vport;
		sta->bss_idx = READ_ONCE(vslot->bss_idx);
		sta->band_idx = READ_ONCE(vslot->band_idx);
		if (mac)
			ether_addr_copy(sta->mac, mac);
		else
			eth_zero_addr(sta->mac);
		WRITE_ONCE(sta->last_hw_active, jiffies);
		sta->valid = true;
		__set_bit(wcid, eth->wifi_wcid_valid);
		sta->dirty = true;
		need_work = true;
	} else {
		if (sta->valid && sta->wcid == wcid && sta->vport == vport) {
			unsigned int b;

			sta->valid = false;
			__clear_bit(wcid, eth->wifi_wcid_valid);
			sta->dirty = true;
			need_work = true;
			/* Tear down all HW BA sessions owned by this STA */
			for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
				if (eth->wifi_bas[b].valid &&
				    eth->wifi_bas[b].wcid == wcid &&
				    eth->wifi_bas[b].vport == vport) {
					eth->wifi_bas[b].valid = false;
					eth->wifi_bas[b].dirty = true;
				}
			}
		} else if (sta->valid) {
			atomic64_inc(&eth->wifi_roam_stale_del_ignored);
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	if (need_work)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
	rcu_read_unlock();
	return 0;
}
EXPORT_SYMBOL_GPL(zte_wltbl_sta_update);

int zte_wltbl_baid_update(u8 baid, u16 wcid, u8 vport, u8 tid, bool valid)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	u16 sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	u8 band_idx = 0;
	bool sta_owned = false;
	int ret = -ENODEV;

	if (baid >= ZX279133_WIFI_MAX_BAIDS ||
	    vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return -EINVAL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (!eth)
		return -ENODEV;

	if (wcid < ZX279133_WIFI_MAX_WCIDS) {
		spin_lock_irqsave(&eth->wifi_sta_lock, flags);
		if (eth->wifi_stas[wcid].valid &&
		    eth->wifi_stas[wcid].vport == vport &&
		    eth->wifi_stas[wcid].sta_slot < ZX279133_WIFI_MAX_STA_SLOTS) {
			sta_slot = eth->wifi_stas[wcid].sta_slot;
			band_idx = eth->wifi_stas[wcid].band_idx;
			sta_owned = true;
		}
		spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	}

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared) {
		ret = zx279133_np_wltbl_baid_update_locked(eth, baid, wcid,
							   vport, tid, valid);
		if (!ret && sta_owned)
			(void)zx279133_np_wltbl_tid_write_locked(
				eth, sta_slot * 8U + (tid & 7U), band_idx,
				baid, valid, true);
	}
	mutex_unlock(&eth->datapath_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_wltbl_baid_update);

static inline bool
zx279133_wifi_ba_slot_free(const struct zx279133_wifi_ba_entry *e)
{
	return !e->valid && !e->hw_programmed && !e->companion_reserved;
}

/*
 * Atomic-safe Hardware BA Reorder allocator & session controller.
 * Safe to invoke from mt_wifi RxReRingLock spinlock / softirq or mt7915
 * ampdu_action: allocates a 0..max_baids-1 slot under wifi_sta_lock and
 * defers NPPT+0x18038 BA_CMD + SDT 0x66/0x67 updates to wifi_sta_work.
 * Aligns OEM wltbl.ko:wlGetBaId @ 0x46f4: win_size >= 256 (HE160 win_code=5)
 * allocates an even-odd pair (2k, 2k+1) and reserves companion slot 2k+1.
 */
int zte_woe_ba_alloc_and_setup(u16 wcid, u8 vport, u8 tid, u16 win_size,
			       u16 ssn, u8 max_amsdu)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	unsigned int b, cap;
	u16 eff_win = win_size ? win_size : 64U;
	bool need_dual = eff_win >= 256U;
	bool need_work = false;
	int found = -1;

	if (wcid >= ZX279133_WIFI_MAX_WCIDS ||
	    vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX ||
	    tid >= 8U)
		return -EINVAL;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth || !READ_ONCE(eth->wifi_reorder_enabled)) {
		rcu_read_unlock();
		return -ENODEV;
	}

	cap = min_t(u32, READ_ONCE(eth->wifi_reorder_max_baids),
		    ZTE_WOE_REORDER_MAX_BAIDS);
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (b = 0; b < cap; b++) {
		if (eth->wifi_bas[b].valid &&
		    eth->wifi_bas[b].wcid == wcid &&
		    eth->wifi_bas[b].vport == vport &&
		    eth->wifi_bas[b].tid == tid) {
			if (need_dual) {
				if (!(b & 1U) && b + 1U < cap &&
				    (eth->wifi_bas[b].dual_slot ||
				     zx279133_wifi_ba_slot_free(&eth->wifi_bas[b + 1U]))) {
					if (!eth->wifi_bas[b].dual_slot) {
						eth->wifi_bas[b].dual_slot = true;
						eth->wifi_bas[b + 1U].companion_reserved = true;
					}
					found = (int)b;
				} else {
					eth->wifi_bas[b].valid = false;
					eth->wifi_bas[b].setup_pending = false;
					eth->wifi_bas[b].dirty = true;
					need_work = true;
				}
			} else {
				if (eth->wifi_bas[b].dual_slot &&
				    !eth->wifi_bas[b].hw_programmed) {
					eth->wifi_bas[b].dual_slot = false;
					if (b + 1U < ZTE_WOE_REORDER_MAX_BAIDS)
						eth->wifi_bas[b + 1U].companion_reserved = false;
				}
				found = (int)b;
			}
			break;
		}
	}
	if (found < 0) {
		if (need_dual) {
			for (b = 0; b + 1U < cap; b += 2U) {
				if (zx279133_wifi_ba_slot_free(&eth->wifi_bas[b]) &&
				    zx279133_wifi_ba_slot_free(&eth->wifi_bas[b + 1U])) {
					found = (int)b;
					eth->wifi_bas[b].dual_slot = true;
					eth->wifi_bas[b + 1U].companion_reserved = true;
					break;
				}
			}
		} else {
			for (b = 0; b < cap; b++) {
				unsigned int mate = b ^ 1U;

				if (!zx279133_wifi_ba_slot_free(&eth->wifi_bas[b]))
					continue;
				if (mate >= cap ||
				    !zx279133_wifi_ba_slot_free(&eth->wifi_bas[mate])) {
					found = (int)b;
					break;
				}
			}
			if (found < 0) {
				for (b = cap; b > 0; b--) {
					if (zx279133_wifi_ba_slot_free(&eth->wifi_bas[b - 1U])) {
						found = (int)(b - 1U);
						break;
					}
				}
			}
		}
	}
	if (found >= 0) {
		struct zx279133_wifi_ba_entry *e = &eth->wifi_bas[found];

		e->wcid = wcid;
		e->vport = vport;
		e->tid = tid;
		e->win_size = eff_win;
		e->ssn = ssn & 0xfffU;
		e->max_amsdu = max_amsdu ? max_amsdu : 0xb1U;
		e->valid = true;
		e->setup_pending = true;
		e->dirty = true;
		e->bar_dirty = false;
		need_work = true;
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	if (need_work)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
	rcu_read_unlock();
	return found >= 0 ? found : -ENOSPC;
}
EXPORT_SYMBOL_GPL(zte_woe_ba_alloc_and_setup);

void zte_woe_ba_delete(u16 wcid, u8 vport, u8 tid)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	unsigned int b;
	bool need_work = false;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return;
	}
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
		if (eth->wifi_bas[b].valid &&
		    eth->wifi_bas[b].wcid == wcid &&
		    eth->wifi_bas[b].vport == vport &&
		    eth->wifi_bas[b].tid == tid) {
			eth->wifi_bas[b].valid = false;
			eth->wifi_bas[b].dirty = true;
			need_work = true;
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	if (need_work)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zte_woe_ba_delete);

void zte_woe_ba_bar_ssn_update(u16 wcid, u8 vport, u8 tid, u16 ssn)
{
	struct zx279133_eth *eth;
	unsigned long flags;
	unsigned int b;
	int sync_baid = -1;
	bool need_work = false;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	if (!eth) {
		rcu_read_unlock();
		return;
	}
	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
		if (eth->wifi_bas[b].valid &&
		    eth->wifi_bas[b].wcid == wcid &&
		    eth->wifi_bas[b].vport == vport &&
		    eth->wifi_bas[b].tid == tid) {
			eth->wifi_bas[b].bar_ssn = ssn & 0xfffU;
			if (eth->wifi_bas[b].hw_programmed &&
			    !eth->wifi_bas[b].setup_pending &&
			    !eth->wifi_bas[b].dirty) {
				eth->wifi_bas[b].bar_dirty = false;
				sync_baid = (int)b;
			} else {
				eth->wifi_bas[b].bar_dirty = true;
				need_work = true;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
	if (sync_baid >= 0)
		(void)zx279133_np_reorder_bar_ssn_sync(eth, (u8)sync_baid,
						       ssn & 0xfffU);
	else if (need_work)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zte_woe_ba_bar_ssn_update);

int zte_woe_tm_red_relax(bool enable)
{
	struct zx279133_eth *eth;
	int ret = -ENODEV;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (!eth)
		return -ENODEV;

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared)
		ret = zx279133_tm_woe_red_relax_locked(eth, enable);
	mutex_unlock(&eth->datapath_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_woe_tm_red_relax);

int zte_woe_reorder_init(bool enable, u32 max_active_baids)
{
	struct zx279133_eth *eth;
	int ret = -ENODEV;

	rcu_read_lock();
	eth = rcu_dereference(zx279133_wifi_primary_eth);
	rcu_read_unlock();
	if (!eth)
		return -ENODEV;

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared) {
		ret = zx279133_np_reorder_init_locked(eth, enable,
						      max_active_baids);
		if (!ret) {
			unsigned long flags;
			unsigned int b;
			bool need_work = false;

			spin_lock_irqsave(&eth->wifi_sta_lock, flags);
			for (b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {
				eth->wifi_bas[b].hw_programmed = false;
				if (enable && eth->wifi_bas[b].valid) {
					eth->wifi_bas[b].setup_pending = true;
					eth->wifi_bas[b].dirty = true;
					need_work = true;
				} else if (!enable && !eth->wifi_bas[b].valid &&
					   eth->wifi_bas[b].dual_slot) {
					eth->wifi_bas[b].dual_slot = false;
					if (b + 1U < ZTE_WOE_REORDER_MAX_BAIDS)
						eth->wifi_bas[b + 1U].companion_reserved = false;
				}
			}
			spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);
			if (need_work)
				mod_delayed_work(system_percpu_wq,
						 &eth->wifi_sta_work, 0);
		}
	}
	mutex_unlock(&eth->datapath_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_woe_reorder_init);

static void zx279133_mtk_woe_netdev_event(struct zx279133_eth *eth,
					  unsigned long event,
					  struct net_device *dev)
{
	u8 band = 0, bss = 0;

	switch (event) {
	case NETDEV_REGISTER:
	case NETDEV_UP:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEUPPER:
	case NETDEV_CHANGENAME:
		if (!READ_ONCE(wifi_d15_en) && !zte_woe_any_enabled())
			break;
		if (zx279133_wifi_classify_netdev(dev, &band, &bss) ||
		    zx279133_mtk_slot_dev_vport(eth, dev, NULL, NULL) == 0)
			(void)zx279133_wifi_bind_dev(eth, dev, bss, band, false);
		break;
	case NETDEV_DOWN:
		if (zx279133_mtk_slot_dev_vport(eth, dev, NULL, NULL) == 0)
			(void)zx279133_wifi_bind_dev(eth, dev, 0, 0, false);
		break;
	case NETDEV_UNREGISTER:
		zx279133_wifi_unbind_dev(eth, dev);
		break;
	default:
		break;
	}
}

static int zx279133_wifi_netdev_event(struct notifier_block *nb,
				      unsigned long event, void *ptr)
{
	struct zx279133_eth *eth =
		container_of(nb, struct zx279133_eth, wifi_netdev_nb);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	const struct zte_woe_ops *ops = READ_ONCE(eth->woe_ops);

	if (!dev || !net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;
	if (zx279133_usb_is_candidate_dev(dev) ||
	    zx279133_usb_dev_owned(eth, dev))
		return NOTIFY_DONE;
	if (ops && ops->netdev_event)
		ops->netdev_event(eth, event, dev);
	return NOTIFY_DONE;
}

static void zx279133_mtk_woe_switchdev_event(struct zx279133_eth *eth,
					     unsigned long event, void *ptr)
{
	struct switchdev_notifier_port_attr_info *attr = ptr;
	struct net_device *dev;

	if (event != SWITCHDEV_PORT_ATTR_SET || !attr || !attr->attr ||
	    attr->attr->id != SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS)
		return;

	dev = switchdev_notifier_info_to_dev(&attr->info);
	if (!dev || zx279133_mtk_slot_dev_vport(eth, dev, NULL, NULL))
		return;

	if (attr->attr->u.brport_flags.mask & BR_ISOLATED)
		(void)zte_wifi_vport_set_isolate(
			dev, !!(attr->attr->u.brport_flags.val & BR_ISOLATED));
	if (attr->attr->u.brport_flags.mask & BR_HAIRPIN_MODE)
		(void)zte_wifi_vport_set_hairpin_cpu(
			dev, !!(attr->attr->u.brport_flags.val &
				BR_HAIRPIN_MODE));
	if (attr->attr->u.brport_flags.mask & BR_MULTICAST_TO_UNICAST)
		(void)zte_wifi_vport_set_mc2uc(
			dev, !!(attr->attr->u.brport_flags.val &
				BR_MULTICAST_TO_UNICAST));
}

static int zx279133_wifi_switchdev_event(struct notifier_block *nb,
					 unsigned long event, void *ptr)
{
	struct zx279133_eth *eth =
		container_of(nb, struct zx279133_eth, wifi_switchdev_nb);
	const struct zte_woe_ops *ops = READ_ONCE(eth->woe_ops);

	if (ops && ops->switchdev_event)
		ops->switchdev_event(eth, event, ptr);
	return NOTIFY_DONE;
}

#ifdef CONFIG_DEBUG_FS
static void zx279133_mtk_woe_debugfs_show(struct seq_file *s,
					  struct zx279133_eth *eth)
{
	unsigned long flags;
	unsigned int i, active_stas = 0, zcam_stas = 0, mul_stas = 0;
	unsigned int active_bas = 0, dual_bas = 0;
	u32 t62_info = READ_ONCE(eth->wifi_trap62_last_info);

	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++) {
		if (eth->wifi_stas[i].valid)
			active_stas++;
		if (eth->wifi_stas[i].zcam_valid)
			zcam_stas++;
		if (eth->wifi_stas[i].mul_zcam_valid)
			mul_stas++;
	}
	for (i = 0; i < ZTE_WOE_REORDER_MAX_BAIDS; i++) {
		if (eth->wifi_bas[i].valid && eth->wifi_bas[i].hw_programmed) {
			active_bas++;
			if (eth->wifi_bas[i].dual_slot)
				dual_bas++;
		}
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);

	{
		u32 reo_en = 0, reo_tu = 0, reo_age0 = 0, reo_age1 = 0;
		s64 fakeip_bp = 0, tun_pkts = 0, tun_bytes = 0;
		unsigned long rflags;

		for (i = 0; i < ZX279133_WIFI_VPORT_COUNT; i++) {
			fakeip_bp += atomic64_read(
				&eth->wifi_slots[i].up_fakeip_bypass_packets);
			tun_pkts += atomic64_read(
				&eth->wifi_slots[i].up_tun_packets);
			tun_bytes += atomic64_read(
				&eth->wifi_slots[i].up_tun_bytes);
		}

		spin_lock_irqsave(&eth->wifi_reorder_lock, rflags);
		if (READ_ONCE(eth->hardware_prepared) &&
		    eth->wifi_reorder_enabled) {
			/*
			 * OEM np.ko:reorder_get_ba_aging_state @ 0x41df0 reads
			 * direct Reorder MMIO status registers without toggling
			 * shared NPPT+0x00b8 BIT(3) (owned by np_ind_lock).
			 */
			reo_en = readl(eth->base + ZTE_REORDER_EN);
			reo_tu = readl(eth->base + ZTE_REORDER_TU_TIME) & 0xffffU;
			reo_age0 = readl(eth->base + ZTE_REORDER_AGING_31_0);
			reo_age1 = readl(eth->base + ZTE_REORDER_AGING_63_32);
		}
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);

		seq_printf(s,
			   "soc=%s mode=%s d15=%u d16=%u d17=%u d21=%u wmm_qos=%u woe_present=%u woe_enabled=%u static_key=%u red_relaxed=%u reorder=%u(active=%u,dual=%u/cap=%u,en=%#x,tu=%#x,age=%#x/%#x,bar=%lld/%lld) stas=%u(zcam=%u,mul=%u) trap62=%lld(p49=%lld,p51=%lld,r14=%lld,last_reason=0x%02x,port=%u) trap63=%lld trap_short=%lld trap_lp13b=%lld q16_23=%lld(irqs=%lld) trap64_tx=%lld rls_recycled=%lld roam_stale_del_ignored=%lld tun_xmit=%lld(%lldB) fakeip_bypass=%lld\n",
			   eth->is_zx279132 ? "zx279132" : "zx279133",
			   zte_woe_any_enabled() ? "zfp-woe-mtk" : (READ_ONCE(wifi_d15_en) ? "zfp-wifi" : "linux-sw-only"),
			   eth->ppu_wifi_d15_loaded ? 1U : 0U,
			   eth->ppu_wifi_d16_loaded ? 1U : 0U,
			   eth->ppu_wifi_d17_loaded ? 1U : 0U,
			   READ_ONCE(eth->ppu_l2br_d21_active) ? 1U : 0U,
			   zx279133_wifi_wmm_qos_enabled() ? 1U : 0U,
			   zte_woe_available() ? 1U : 0U,
			   zte_woe_any_enabled() ? 1U : 0U,
			   static_branch_unlikely(&zte_wifi_offload_needed_key) ? 1U : 0U,
			   eth->wifi_red_relaxed ? 1U : 0U,
			   eth->wifi_reorder_enabled ? 1U : 0U,
			   active_bas, dual_bas, eth->wifi_reorder_max_baids,
			   reo_en, reo_tu, reo_age0, reo_age1,
			   (long long)atomic64_read(&eth->wifi_bar_sync_updates),
			   (long long)atomic64_read(&eth->wifi_bar_stale_ignored),
			   active_stas, zcam_stas, mul_stas,
			   (long long)atomic64_read(&eth->wifi_trap62_rx_packets),
			   (long long)atomic64_read(&eth->wifi_trap62_p49_packets),
			   (long long)atomic64_read(&eth->wifi_trap62_p51_packets),
			   (long long)atomic64_read(&eth->wifi_trap62_r14_packets),
			   (t62_info >> 8) & 0xffU, (t62_info >> 16) & 0x3fU,
			   (long long)atomic64_read(&eth->wifi_trap63_rx_packets),
			   (long long)atomic64_read(&eth->wifi_short_rx_packets),
			   (long long)atomic64_read(&eth->wifi_lowpower_rx_packets),
			   (long long)atomic64_read(&eth->wifi_q16_23_rx_packets),
			   (long long)atomic64_read(&eth->idm_wifi_irq_count),
			   (long long)atomic64_read(&eth->wifi_trap64_tx_packets),
			   (long long)atomic64_read(&eth->wifi_rls_recycled_packets),
			   (long long)atomic64_read(&eth->wifi_roam_stale_del_ignored),
			   (long long)tun_pkts, (long long)tun_bytes,
			   (long long)fakeip_bp);
	}
	if (eth->red_prepared) {
		u32 enq0, prob0, pass0, tail0, enq1, prob1, pass1, tail1;

		zx279133_tm_woe_red_stats(eth, 0, &enq0, &prob0, &pass0, &tail0);
		zx279133_tm_woe_red_stats(eth, 1, &enq1, &prob1, &pass1, &tail1);
		seq_printf(s,
			   "tm_red_%s(woe0): enq=%u prob=%u pass=%u tail=%u\n"
			   "tm_red_%s(woe1): enq=%u prob=%u pass=%u tail=%u\n",
			   eth->is_zx279132 ? "q377" : "q391",
			   enq0, prob0, pass0, tail0,
			   eth->is_zx279132 ? "q378" : "q393",
			   enq1, prob1, pass1, tail1);
	}
	seq_puts(s, "vport\tifname\tband\trole\tup\tflags\tbssid\tup_ppu_pkts\tup_ppu_bytes\tup_punt_pkts\tdn_xmit_pkts\tdn_xmit_bytes\tdn_drops\n");

	mutex_lock(&zx279133_wifi_reg_lock);
	for (i = 0; i < ZX279133_WIFI_DYN_VPORT_COUNT; i++) {
		const struct zx279133_wifi_slot *sl = &eth->wifi_slots[i];

		if (!sl->used || sl->is_usb)
			continue;
		seq_printf(s, "%u\t%s\t%s\t%s\t%u\t%c%c%c%c\t%pM\t%lld\t%lld\t%lld\t%lld\t%lld\t%lld\n",
			   sl->vport, sl->ifname,
			   sl->band_idx ? "5g/6g" : "2.4g",
			   sl->is_wan ? "WAN" : "LAN",
			   sl->up ? 1U : 0U,
			   READ_ONCE(sl->isolate) ? 'I' : '-',
			   READ_ONCE(sl->hairpin_cpu) ? 'H' : '-',
			   READ_ONCE(sl->mc2uc) ? 'M' : '-',
			   READ_ONCE(sl->is_mesh_backhaul) ? 'B' : '-',
			   sl->bssid,
			   (long long)atomic64_read(&sl->up_ppu_packets),
			   (long long)atomic64_read(&sl->up_ppu_bytes),
			   (long long)atomic64_read(&sl->up_punt_packets),
			   (long long)atomic64_read(&sl->dn_xmit_packets),
			   (long long)atomic64_read(&sl->dn_xmit_bytes),
			   (long long)atomic64_read(&sl->dn_drop_packets));
	}
	mutex_unlock(&zx279133_wifi_reg_lock);
}

static int zx279133_wifi_debugfs_show(struct seq_file *s, void *unused)
{
	struct zx279133_eth *eth = s->private;
	const struct zte_woe_ops *ops = eth ? READ_ONCE(eth->woe_ops) : NULL;

	if (ops && ops->debugfs_show)
		ops->debugfs_show(s, eth);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_wifi_debugfs);
#endif

static bool zx279133_mtk_woe_available(struct zx279133_eth *eth)
{
	(void)eth;
	return zte_woe_available();
}

static bool zx279133_mtk_woe_any_enabled(struct zx279133_eth *eth)
{
	(void)eth;
	return zte_woe_any_enabled();
}

const struct zte_woe_ops zx279133_mtk_woe_ops = {
	.name = "mtk-woe",
	.available = zx279133_mtk_woe_available,
	.any_enabled = zx279133_mtk_woe_any_enabled,
	.sync_global_locked = zx279133_mtk_woe_sync_global_locked,
	.hw_reprogram_locked = zx279133_mtk_woe_hw_reprogram_locked,
	.quiesce_locked = zx279133_mtk_woe_quiesce_locked,
	.dev_owned = zx279133_mtk_woe_dev_owned,
	.dev_vport = zx279133_mtk_woe_dev_vport,
	.vport_ndev_rcu = zx279133_mtk_woe_vport_ndev_rcu,
	.sta_present = zx279133_mtk_woe_sta_present,
	.sta_snapshot = zx279133_mtk_woe_sta_snapshot,
	.netdev_event = zx279133_mtk_woe_netdev_event,
	.switchdev_event = zx279133_mtk_woe_switchdev_event,
#ifdef CONFIG_DEBUG_FS
	.debugfs_show = zx279133_mtk_woe_debugfs_show,
#endif
};

static void zx279133_wifi_cleanup_action(void *data)
{
	struct zx279133_eth *eth = data;
	unsigned int i;

	unregister_switchdev_notifier(&eth->wifi_switchdev_nb);
	unregister_netdevice_notifier(&eth->wifi_netdev_nb);
	zte_wifi_offload_clear_rx_hook(zx279133_wifi_offload_rx_cb);
	if (rcu_access_pointer(zx279133_wifi_primary_eth) == eth) {
		RCU_INIT_POINTER(zx279133_wifi_primary_eth, NULL);
		synchronize_rcu();
	}
	cancel_work_sync(&eth->wifi_sync_work);
	cancel_delayed_work_sync(&eth->wifi_sta_work);
	rtnl_lock();
	zx279133_wifi_sync_gro_rtnl(eth, true);
	rtnl_unlock();
	mutex_lock(&zx279133_wifi_reg_lock);
	for (i = 0; i < ZX279133_WIFI_VPORT_COUNT; i++) {
		if (eth->wifi_slots[i].used && eth->wifi_slots[i].up) {
			if (atomic_dec_and_test(&zx279133_wifi_static_key_refs))
				static_branch_disable(&zte_wifi_offload_needed_key);
		}
		eth->wifi_slots[i].gro_disabled = false;
		eth->wifi_slots[i].gro_lro_saved = 0;
		eth->wifi_slots[i].up = false;
		eth->wifi_slots[i].used = false;
		RCU_INIT_POINTER(eth->wifi_slots[i].ndev, NULL);
	}
	mutex_unlock(&zx279133_wifi_reg_lock);
	if (eth->flow_offload && !zte_nppt_begin(eth->flow_offload)) {
		static const u32 zeros[8] = {};

		for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++) {
			if (eth->wifi_stas[i].zcam_valid) {
				(void)zte_nppt_zcam_write(
					eth->flow_offload,
					eth->wifi_stas[i].zblock,
					eth->wifi_stas[i].zcell,
					eth->wifi_stas[i].zaddr, zeros, 8);
				zte_nppt_zcam_release(
					eth->flow_offload,
					eth->wifi_stas[i].zblock,
					eth->wifi_stas[i].zcell,
					eth->wifi_stas[i].zaddr);
				eth->wifi_stas[i].zcam_valid = false;
			}
			if (eth->wifi_stas[i].mul_zcam_valid) {
				(void)zte_nppt_zcam_write(
					eth->flow_offload,
					eth->wifi_stas[i].mul_zblock,
					eth->wifi_stas[i].mul_zcell,
					eth->wifi_stas[i].mul_zaddr, zeros, 4);
				zte_nppt_zcam_release(
					eth->flow_offload,
					eth->wifi_stas[i].mul_zblock,
					eth->wifi_stas[i].mul_zcell,
					eth->wifi_stas[i].mul_zaddr);
				eth->wifi_stas[i].mul_zcam_valid = false;
			}
		}
		zte_nppt_end(eth->flow_offload);
	}
#ifdef CONFIG_DEBUG_FS
	debugfs_remove(eth->wifi_debugfs);
#endif
}


u32 zx279133_wifi_roam_flush_mac(struct zx279133_eth *eth, const u8 *mac,
				 bool all_backhaul)
{
	unsigned long flags;
	unsigned int i;
	u32 flushed = 0;

	if (!eth)
		return 0;

	spin_lock_irqsave(&eth->wifi_sta_lock, flags);
	for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++) {
		struct zx279133_wifi_sta_entry *sta = &eth->wifi_stas[i];

		if (!sta->valid && !sta->hw_programmed)
			continue;
		if (!all_backhaul && (!mac || !ether_addr_equal(sta->mac, mac)))
			continue;
		sta->valid = false;
		__clear_bit(i, eth->wifi_wcid_valid);
		sta->dirty = true;
		flushed++;
	}
	spin_unlock_irqrestore(&eth->wifi_sta_lock, flags);

	if (flushed)
		mod_delayed_work(system_percpu_wq, &eth->wifi_sta_work, 0);
	return flushed;
}
EXPORT_SYMBOL_GPL(zx279133_wifi_roam_flush_mac);

int zx279133_wifi_init(struct zx279133_eth *eth)
{
	unsigned int i;
	int ret;

	if (!eth->woe_ops)
		WRITE_ONCE(eth->woe_ops, &zx279133_mtk_woe_ops);
	spin_lock_init(&eth->wifi_sta_lock);
	spin_lock_init(&eth->wifi_reorder_lock);
	for (i = 0; i < ZX279133_WIFI_MAX_RLS_RINGS; i++)
		spin_lock_init(&eth->wifi_rx_rls_lock[i]);
	atomic_set(&eth->wifi_rx_rls_active, 0);
	bitmap_zero(eth->wifi_sta_slot_used, ZX279133_WIFI_MAX_STA_SLOTS);
	bitmap_zero(eth->wifi_wcid_valid, ZX279133_WIFI_MAX_WCIDS);
	for (i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++)
		eth->wifi_stas[i].sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	INIT_WORK(&eth->wifi_sync_work, zx279133_wifi_sync_work_fn);
	INIT_DELAYED_WORK(&eth->wifi_sta_work, zx279133_wifi_sta_work_fn);
	rcu_assign_pointer(zx279133_wifi_primary_eth, eth);

	ret = zte_wifi_offload_set_rx_hook(zx279133_wifi_offload_rx_cb);
	if (ret) {
		RCU_INIT_POINTER(zx279133_wifi_primary_eth, NULL);
		return ret;
	}

	eth->wifi_netdev_nb.notifier_call = zx279133_wifi_netdev_event;
	ret = register_netdevice_notifier(&eth->wifi_netdev_nb);
	if (ret) {
		zte_wifi_offload_clear_rx_hook(zx279133_wifi_offload_rx_cb);
		RCU_INIT_POINTER(zx279133_wifi_primary_eth, NULL);
		return ret;
	}

	eth->wifi_switchdev_nb.notifier_call = zx279133_wifi_switchdev_event;
	ret = register_switchdev_notifier(&eth->wifi_switchdev_nb);
	if (ret) {
		unregister_netdevice_notifier(&eth->wifi_netdev_nb);
		zte_wifi_offload_clear_rx_hook(zx279133_wifi_offload_rx_cb);
		RCU_INIT_POINTER(zx279133_wifi_primary_eth, NULL);
		return ret;
	}

#ifdef CONFIG_DEBUG_FS
	eth->wifi_debugfs = debugfs_create_file(
		"zx279133_wifi", 0400, NULL, eth, &zx279133_wifi_debugfs_fops);
#endif

	return devm_add_action_or_reset(eth->dev, zx279133_wifi_cleanup_action,
					eth);
}
