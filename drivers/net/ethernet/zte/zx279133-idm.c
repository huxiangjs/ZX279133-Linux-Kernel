// SPDX-License-Identifier: GPL-2.0-only

#include <linux/dma-mapping.h>
#include <linux/bpf_trace.h>
#include <linux/etherdevice.h>
#include <linux/filter.h>
#include <linux/hash.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_vlan.h>
#include <linux/io.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/interrupt.h>
#include <linux/jiffies.h>
#include <linux/prefetch.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/unaligned.h>

#include <net/ip.h>
#include <net/ip_fib.h>
#include <net/ip6_route.h>
#include <net/route.h>
#include <net/page_pool/helpers.h>
#include <net/xdp.h>
#include <net/xdp_sock_drv.h>

#include "zx279133.h"

void zx279133_idm_set_masked(struct zx279133_eth *eth, u32 mask, bool masked)
{
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	u32 value = eth->idm_int_mask;

	if (masked)
		value |= mask;
	else
		value &= ~mask;
	WRITE_ONCE(eth->idm_int_mask, value);
	writel(value, idm + ZX279133_IDM_INT_MASK);
}

static u32 zx279133_idm_rx_count(struct zx279133_eth *eth,
				 unsigned int queue)
{
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	u32 first, second;

	first = readl(idm + 4 * ((queue >> 1) + 49));
	second = readl(idm + 4 * ((queue >> 1) + 53));
	if (queue & 1)
		return (second & GENMASK(31, 16)) | (first >> 16);
	return (second << 16) | (first & GENMASK(15, 0));
}

static u32 zx279133_idm_rx_page_key(dma_addr_t dma)
{
	return lower_32_bits(dma);
}

static unsigned int zx279133_idm_rx_page_slot(u32 key)
{
	return hash_32(key, ZX279133_IDM_RX_PAGE_MAP_BITS);
}

static void zx279133_idm_rx_prefetch_payload(struct page *page)
{
	u8 *data = page_address(page) + ZX279133_IDM_RX_PAYLOAD_OFFSET;

	prefetch(data);
	prefetch(data + L1_CACHE_BYTES);
	prefetch(data + 2 * L1_CACHE_BYTES);
}

static struct page_pool *zx279133_rx_page_pool(struct page *page)
{
	return netmem_get_pp(page_to_netmem(page));
}

static void zx279133_rx_recycle_page(struct page *page)
{
	page_pool_put_full_page(zx279133_rx_page_pool(page), page, false);
}

static int zx279133_idm_rx_track_page(struct zx279133_eth *eth,
				      struct page *page)
{
	dma_addr_t dma = page_pool_get_dma_addr(page) +
			 ZX279133_IDM_RX_PAYLOAD_OFFSET;
	u32 key;
	unsigned int slot;
	unsigned int i;

	if (upper_32_bits(dma))
		return -ERANGE;
	if (WARN_ON(eth->rx_page_map_count >= ZX279133_IDM_RX_BUFFER_COUNT))
		return -ENOSPC;

	key = zx279133_idm_rx_page_key(dma);
	slot = zx279133_idm_rx_page_slot(key);
	for (i = 0; i < ZX279133_IDM_RX_PAGE_MAP_SIZE; i++) {
		struct zx279133_rx_page_entry *entry = &eth->rx_page_map[slot];

		if (!entry->page) {
			entry->key = key;
			entry->page = page;
			entry->xsk = false;
			eth->rx_page_map_count++;
			if (eth->rx_page_map_count > eth->rx_page_map_high_water)
				eth->rx_page_map_high_water = eth->rx_page_map_count;
			return 0;
		}
		if (WARN_ON(entry->key == key))
			return -EBUSY;
		slot = (slot + 1) & (ZX279133_IDM_RX_PAGE_MAP_SIZE - 1);
	}

	return -ENOSPC;
}

static void zx279133_idm_rx_remove_page(struct zx279133_eth *eth,
					unsigned int hole)
{
	const unsigned int mask = ZX279133_IDM_RX_PAGE_MAP_SIZE - 1;
	unsigned int scan = (hole + 1) & mask;

	while (eth->rx_page_map[scan].page) {
		u32 key = eth->rx_page_map[scan].key;
		unsigned int ideal = zx279133_idm_rx_page_slot(key);

		if (((scan - ideal) & mask) >= ((scan - hole) & mask)) {
			eth->rx_page_map[hole] = eth->rx_page_map[scan];
			hole = scan;
		}
		scan = (scan + 1) & mask;
	}
	eth->rx_page_map[hole].page = NULL;
	eth->rx_page_map[hole].key = 0;
	eth->rx_page_map[hole].xsk = false;
	eth->rx_page_map_count--;
}

static int zx279133_idm_rx_track_xsk(struct zx279133_eth *eth,
				     struct xdp_buff *xdp)
{
	dma_addr_t dma = xsk_buff_xdp_get_dma(xdp);
	u32 key;
	unsigned int slot;
	unsigned int i;

	if (upper_32_bits(dma))
		return -ERANGE;
	if (WARN_ON(eth->rx_page_map_count >= ZX279133_IDM_RX_BUFFER_COUNT))
		return -ENOSPC;

	key = zx279133_idm_rx_page_key(dma);
	slot = zx279133_idm_rx_page_slot(key);
	for (i = 0; i < ZX279133_IDM_RX_PAGE_MAP_SIZE; i++) {
		struct zx279133_rx_page_entry *entry = &eth->rx_page_map[slot];

		if (!entry->page) {
			entry->key = key;
			entry->xdp = xdp;
			entry->xsk = true;
			eth->rx_page_map_count++;
			if (eth->rx_page_map_count > eth->rx_page_map_high_water)
				eth->rx_page_map_high_water = eth->rx_page_map_count;
			return 0;
		}
		if (WARN_ON(entry->key == key))
			return -EBUSY;
		slot = (slot + 1) & (ZX279133_IDM_RX_PAGE_MAP_SIZE - 1);
	}

	return -ENOSPC;
}

static int __zx279133_idm_rx_post_page(struct zx279133_eth *eth,
				       struct page *page)
{
	dma_addr_t dma = page_pool_get_dma_addr(page) +
			 ZX279133_IDM_RX_PAYLOAD_OFFSET;
	int ret;

	ret = zx279133_idm_rx_track_page(eth, page);
	if (ret)
		return ret;
	WRITE_ONCE(eth->rx_normal_bp[eth->rx_bp_prod],
		   cpu_to_be32(lower_32_bits(dma)));
	eth->rx_bp_prod = (eth->rx_bp_prod + 1) &
			  (ZX279133_IDM_BP_RING_SIZE - 1);
	return 0;
}

static int __zx279133_idm_rx_post_xsk(struct zx279133_eth *eth,
				      struct xdp_buff *xdp)
{
	dma_addr_t dma = xsk_buff_xdp_get_dma(xdp);
	int ret;

	ret = zx279133_idm_rx_track_xsk(eth, xdp);
	if (ret)
		return ret;
	WRITE_ONCE(eth->rx_normal_bp[eth->rx_bp_prod],
		   cpu_to_be32(lower_32_bits(dma)));
	eth->rx_bp_prod = (eth->rx_bp_prod + 1) &
			  (ZX279133_IDM_BP_RING_SIZE - 1);
	return 0;
}

static int zx279133_idm_rx_post_page(struct zx279133_eth *eth,
				     struct page *page)
{
	int ret;

	spin_lock_bh(&eth->rx_buffer_lock);
	ret = __zx279133_idm_rx_post_page(eth, page);
	if (!ret)
		eth->rx_refill_pending++;
	spin_unlock_bh(&eth->rx_buffer_lock);
	return ret;
}

static int zx279133_idm_rx_post_xsk(struct zx279133_eth *eth,
				    struct xdp_buff *xdp)
{
	int ret;

	spin_lock_bh(&eth->rx_buffer_lock);
	ret = __zx279133_idm_rx_post_xsk(eth, xdp);
	if (!ret)
		eth->rx_refill_pending++;
	spin_unlock_bh(&eth->rx_buffer_lock);
	return ret;
}

static unsigned int zx279133_idm_rx_flush_refill(struct zx279133_eth *eth)
{
	unsigned int count;

	spin_lock_bh(&eth->rx_buffer_lock);
	count = eth->rx_refill_pending;
	if (count) {
		dma_wmb();
		writel(count, eth->base + ZX279133_IDM_BASE + ZX279133_IDM_BP_REFILL);
		eth->rx_refill_pending = 0;
	}
	spin_unlock_bh(&eth->rx_buffer_lock);
	return count;
}

static void
zx279133_idm_rx_sync_xsk_for_device(struct zx279133_eth *eth, struct xdp_buff *xdp)
{
	struct xsk_buff_pool *pool = eth->xsk_pool;
	dma_addr_t dma = xsk_buff_xdp_get_dma(xdp);
	u32 size = xsk_pool_get_rx_frame_size(pool);

	xsk_buff_raw_dma_sync_for_device(pool, dma, size);
}

static bool
__zx279133_idm_rx_take_buffer(struct zx279133_eth *eth, dma_addr_t dma,
			      struct zx279133_rx_page_entry *buffer)
{
	u32 key;
	unsigned int slot;
	unsigned int i;

	key = zx279133_idm_rx_page_key(dma);
	slot = zx279133_idm_rx_page_slot(key);
	for (i = 0; i < ZX279133_IDM_RX_PAGE_MAP_SIZE; i++) {
		struct zx279133_rx_page_entry *entry = &eth->rx_page_map[slot];

		if (!entry->page)
			return false;
		if (entry->key == key) {
			*buffer = *entry;
			zx279133_idm_rx_remove_page(eth, slot);
			if (buffer->xsk) {
				if (dma == xsk_buff_xdp_get_dma(buffer->xdp))
					return true;
				xsk_buff_free(buffer->xdp);
			} else if (dma == page_pool_get_dma_addr(buffer->page) +
					  ZX279133_IDM_RX_PAYLOAD_OFFSET) {
				return true;
			} else {
				zx279133_rx_recycle_page(buffer->page);
			}
			/* The buffer is released; the caller must not use it. */
			WARN_ON_ONCE(1);
			memset(buffer, 0, sizeof(*buffer));
			return false;
		}
		slot = (slot + 1) & (ZX279133_IDM_RX_PAGE_MAP_SIZE - 1);
	}

	return false;
}

static bool zx279133_idm_rx_take_buffer(struct zx279133_eth *eth,
					dma_addr_t dma,
					struct zx279133_rx_page_entry *buffer)
{
	bool found;

	spin_lock_bh(&eth->rx_buffer_lock);
	found = __zx279133_idm_rx_take_buffer(eth, dma, buffer);
	spin_unlock_bh(&eth->rx_buffer_lock);
	return found;
}

unsigned int zx279133_idm_tx_reclaim_locked(struct zx279133_eth *eth);

static void zx279133_idm_rx_put_vlan(struct sk_buff *skb, u16 vid)
{
	__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), vid);
}

/*
 * The source port the PPU reports in descriptor word 1. For a LAN frame the
 * entry program (PC 10) reports the logical port, which is the frame's
 * RTL8372N transport VID, and has removed the tag itself; 0 otherwise.
 */
static u16 zx279133_idm_rx_lan_vport(u32 word1)
{
	u16 port = (word1 >> 16) & 0x3f;

	return port >= ZX279133_LAN_TRANSPORT_VID_MIN &&
	       port <= ZX279133_LAN_TRANSPORT_VID_MAX ? port : 0;
}

/* Whether word 1 names the port of a frame the PPU parsed for this side. */
static bool zx279133_idm_rx_parsed(struct zx279133_eth *eth, u32 word1, bool lan_source)
{
	u16 port = (word1 >> 16) & 0x3f;

	if (eth->multi_port_mode)
		return port == 0 || (port >= 1 && port <= 6) ||
		       (eth->zx201_tagging && port == ZX279133_ZX201_UNI_PORT);

	if (lan_source)
		return port == ZX279133_LAN_TX_PORT ||
		       zx279133_idm_rx_lan_vport(word1);
	return port == zx279133_tx_port;
}

static u16 zx279133_idm_rx_restore_lan_l2(struct sk_buff *skb, u32 metadata0)
{
	u16 l3_prefix = metadata0 >> 16;
	u16 protocol;

	if ((l3_prefix & 0xf000) == 0x4000) {
		protocol = ETH_P_IP;
	} else if ((l3_prefix & 0xf000) == 0x6000) {
		protocol = ETH_P_IPV6;
	} else if (l3_prefix == ARPHRD_ETHER &&
		   get_unaligned_be16(skb->data + 2 * ETH_ALEN) == ETH_P_IP &&
		   skb->data[2 * ETH_ALEN + 2] == ETH_ALEN &&
		   skb->data[2 * ETH_ALEN + 3] == 4) {
		protocol = ETH_P_ARP;
	} else {
		return 0;
	}

	if (likely(skb_headroom(skb) >= VLAN_HLEN && !skb_header_cloned(skb))) {
		__skb_push(skb, VLAN_HLEN);
		memmove(skb->data, skb->data + VLAN_HLEN, 2 * ETH_ALEN);
	} else {
		skb_put(skb, VLAN_HLEN);
		memmove(skb->data + 2 * ETH_ALEN + VLAN_HLEN,
			skb->data + 2 * ETH_ALEN,
			skb->len - 2 * ETH_ALEN - VLAN_HLEN);
	}
	put_unaligned_be16(protocol, skb->data + 2 * ETH_ALEN);
	put_unaligned_be16(l3_prefix,
			   skb->data + 2 * ETH_ALEN + sizeof(protocol));

	return VLAN_HLEN;
}

static bool zx279133_idm_rx_preserve_dsa_vlan(struct vlan_ethhdr *vhdr, u16 transport_vid)
{
	u16 ingress_vid;
	u16 tci;

	if (!eth_type_vlan(vhdr->h_vlan_proto))
		return false;

	tci = ntohs(vhdr->h_vlan_TCI);
	ingress_vid = tci & VLAN_VID_MASK;
	if (ingress_vid >= ZX279133_LAN_TRANSPORT_VID_MIN &&
	    ingress_vid <= ZX279133_LAN_TRANSPORT_VID_MAX)
		return true;

	/* A parsed descriptor identifies the removed service tag. Any remaining
	 * tag, including VID 1, belongs to the customer and needs its own outer
	 * DSA tag. Do not mistake it for a port or overwrite its VID/PCP/DEI.
	 */
	if (transport_vid || ingress_vid != ZX279133_LAN_INGRESS_VID)
		return false;

	/* Retain the old VID1 format only for descriptors without a vport. */
	tci = (tci & ~VLAN_VID_MASK) | ZX279133_LAN_VID;
	vhdr->h_vlan_TCI = htons(tci);

	return true;
}

static void zx279133_idm_rx_prepare_dsa(struct sk_buff *skb, u32 word1)
{
	u16 transport_vid = zx279133_idm_rx_lan_vport(word1);
	bool dsa_header = false;

	if (skb->len >= ETH_HLEN &&
	    ((struct ethhdr *)skb->data)->h_proto == htons(ETH_P_REALTEK))
		dsa_header = true;
	else if (skb->len >= sizeof(struct vlan_ethhdr)) {
		struct vlan_ethhdr *vhdr = (void *)skb->data;

		dsa_header = zx279133_idm_rx_preserve_dsa_vlan(vhdr, transport_vid);
	}
	/* Customer VLAN headers are not DSA headers. Rebuild only the removed
	 * service tag in metadata, leaving all customer bytes untouched.
	 */
	if (!dsa_header)
		zx279133_idm_rx_put_vlan(skb, transport_vid ?: ZX279133_LAN_VID);
}

static void zx279133_idm_rx_sync_for_device(struct zx279133_eth *eth,
					    struct page *page, u16 len)
{
	dma_addr_t dma = page_pool_get_dma_addr(page);

	dma_sync_single_range_for_device(eth->dev, dma,
					 ZX279133_IDM_RX_PAYLOAD_OFFSET, len,
					 DMA_BIDIRECTIONAL);
}

/* XMAC IPC rejects checksum errors before IDM. Its protocol metadata alone
 * does not report checksum validity. Trust only the tested unfragmented
 * TCP/UDP formats; tunnels, extension headers and XDP-modified packets keep
 * software validation. The MAC error filter remains enabled when RXCSUM is
 * off, which disables only the stack's use of this validation result.
 */
static bool zx279133_idm_rx_l4_valid(struct sk_buff *skb)
{
	__be16 proto = ((struct ethhdr *)skb->data)->h_proto;
	unsigned int offset = ETH_HLEN;
	unsigned int payload_len;
	u8 ip_proto;

	if (eth_type_vlan(proto)) {
		const struct vlan_ethhdr *vhdr = (void *)skb->data;

		if (skb->len < sizeof(*vhdr))
			return false;
		proto = vhdr->h_vlan_encapsulated_proto;
		offset += VLAN_HLEN;
	}
	if (proto == htons(ETH_P_IP)) {
		const struct iphdr *iph = (void *)(skb->data + offset);

		if (skb->len < offset + sizeof(*iph) || iph->version != 4 ||
		    iph->ihl != 5 || (iph->frag_off & htons(IP_MF | IP_OFFSET)) ||
		    ntohs(iph->tot_len) < sizeof(*iph) ||
		    ntohs(iph->tot_len) > skb->len - offset)
			return false;
		payload_len = ntohs(iph->tot_len) - sizeof(*iph);
		ip_proto = iph->protocol;
		offset += sizeof(*iph);
	} else if (proto == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6h = (void *)(skb->data + offset);

		if (skb->len < offset + sizeof(*ip6h) || ip6h->version != 6)
			return false;
		payload_len = ntohs(ip6h->payload_len);
		ip_proto = ip6h->nexthdr;
		offset += sizeof(*ip6h);
		if (payload_len > skb->len - offset)
			return false;
	} else {
		return false;
	}
	if (ip_proto == IPPROTO_TCP) {
		const struct tcphdr *th = (void *)(skb->data + offset);

		return payload_len >= sizeof(*th) && th->doff >= 5 &&
		       th->doff * 4 <= payload_len;
	}
	if (ip_proto == IPPROTO_UDP) {
		const struct udphdr *uh = (void *)(skb->data + offset);

		return payload_len >= sizeof(*uh) && uh->check &&
		       ntohs(uh->len) == payload_len;
	}
	return false;
}

static bool zx279133_idm_rx_esp_valid(const struct sk_buff *skb)
{
	__be16 proto = ((const struct ethhdr *)skb->data)->h_proto;
	unsigned int offset = ETH_HLEN;
	unsigned int payload_len;
	u8 ip_proto;

	if (eth_type_vlan(proto)) {
		const struct vlan_ethhdr *vhdr = (const void *)skb->data;

		if (skb->len < sizeof(*vhdr))
			return false;
		proto = vhdr->h_vlan_encapsulated_proto;
		offset += VLAN_HLEN;
	}
	if (proto == htons(ETH_P_IP)) {
		const struct iphdr *iph = (const void *)(skb->data + offset);

		if (skb->len < offset + sizeof(*iph) || iph->version != 4 ||
		    iph->ihl != 5 || (iph->frag_off & htons(IP_MF | IP_OFFSET)) ||
		    ntohs(iph->tot_len) < sizeof(*iph) ||
		    ntohs(iph->tot_len) > skb->len - offset)
			return false;
		payload_len = ntohs(iph->tot_len) - sizeof(*iph);
		ip_proto = iph->protocol;
	} else if (proto == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6h = (const void *)(skb->data + offset);

		if (skb->len < offset + sizeof(*ip6h) || ip6h->version != 6)
			return false;
		payload_len = ntohs(ip6h->payload_len);
		ip_proto = ip6h->nexthdr;
		if (payload_len > skb->len - offset - sizeof(*ip6h))
			return false;
	} else {
		return false;
	}

	return ip_proto == IPPROTO_ESP && payload_len >= 8;
}

static inline bool zx279133_idm_tun_dev_ok(const struct net_device *dev)
{
	return dev && netif_running(dev) && dev->type == ARPHRD_NONE &&
	       (READ_ONCE(dev->xdp_features) & NETDEV_XDP_ACT_NDO_XMIT) &&
	       dev->netdev_ops && dev->netdev_ops->ndo_xdp_xmit;
}

static inline struct net_device *
zx279133_idm_tun_match_dev(const struct zx279133_tun_ctx *ctx,
			   const struct net_device *dev)
{
	u8 i;

	if (!dev)
		return NULL;
	for (i = 0; i < ctx->dev_count; i++) {
		if (ctx->devs[i] == dev)
			return ctx->devs[i];
	}
	return NULL;
}

static inline bool
zx279133_idm_tun_is_local_v4(const struct zx279133_tun_ctx *ctx, __be32 addr_be)
{
	u8 i;

	for (i = 0; i < ctx->local_v4_cnt; i++) {
		if (ctx->local_v4[i] == addr_be)
			return true;
	}
	return false;
}

static inline bool
zx279133_idm_tun_bypass_ip4(const struct zx279133_tun_ctx *ctx,
			    __be32 saddr_be, __be32 daddr_be)
{
	u8 i;

	for (i = 0; i < ctx->bypass_ip_cnt; i++) {
		const struct zx279133_tun_ip4_cidr *ic = &ctx->bypass_ips[i];

		if ((saddr_be & ic->mask_be) == ic->net_be ||
		    (daddr_be & ic->mask_be) == ic->net_be)
			return true;
	}
	return false;
}

static inline bool
zx279133_idm_tun_bypass_port(const struct zx279133_tun_ctx *ctx,
			     u8 proto, u16 sport, u16 dport)
{
	u8 pbit = proto == IPPROTO_TCP ? ZX279133_TUN_PROTO_TCP :
		  proto == IPPROTO_UDP ? ZX279133_TUN_PROTO_UDP : 0;
	u8 i;

	if (!pbit)
		return false;
	for (i = 0; i < ctx->bypass_port_cnt; i++) {
		const struct zx279133_tun_port_range *pr = &ctx->bypass_ports[i];

		if (!(pr->proto_mask & pbit))
			continue;
		if ((sport >= pr->start && sport <= pr->end) ||
		    (dport >= pr->start && dport <= pr->end))
			return true;
	}
	return false;
}

static struct net_device *
zx279133_idm_tun_lookup_v4(const struct zx279133_tun_ctx *ctx,
			   __be32 saddr_be, __be32 daddr_be)
{
	struct flowi4 fl4 = {
		.saddr = saddr_be,
		.daddr = daddr_be,
	};
	struct fib_result res;

	if (fib_lookup(&init_net, &fl4, &res, FIB_LOOKUP_NOREF))
		return NULL;
	if (res.type != RTN_UNICAST || !FIB_RES_NHC(res))
		return NULL;
	return zx279133_idm_tun_match_dev(ctx, FIB_RES_DEV(res));
}

static struct net_device *
zx279133_idm_tun_lookup_v6(struct zx279133_eth *eth,
			   const struct zx279133_tun_ctx *ctx,
			   bool secondary,
			   const u8 *saddr_raw, const u8 *daddr_raw)
{
#if IS_ENABLED(CONFIG_IPV6)
	u64 d_lo = get_unaligned((const u64 *)(daddr_raw + 8));
	u64 s_lo = get_unaligned((const u64 *)(saddr_raw + 8));
	unsigned int cslot = hash_64(d_lo ^ rol64(s_lo, 17), 4);
	int genid = rt_genid_ipv6(&init_net);
	struct flowi6 fl6 = {};
	struct dst_entry *dst;
	struct net_device *out_dev = NULL;

	if (likely(eth->tun_v6_rt_cache[secondary][cslot].valid &&
		   eth->tun_v6_rt_cache[secondary][cslot].ctx == ctx &&
		   eth->tun_v6_rt_cache[secondary][cslot].genid == genid &&
		   !memcmp(eth->tun_v6_rt_cache[secondary][cslot].daddr,
			   daddr_raw, 16) &&
		   !memcmp(eth->tun_v6_rt_cache[secondary][cslot].saddr,
			   saddr_raw, 16)))
		return eth->tun_v6_rt_cache[secondary][cslot].dev;

	memcpy(fl6.saddr.s6_addr, saddr_raw, 16);
	memcpy(fl6.daddr.s6_addr, daddr_raw, 16);
	dst = ip6_route_output_flags(&init_net, NULL, &fl6, 0);
	if (dst) {
		if (!dst->error && !(dst_rt6_info(dst)->rt6i_flags & RTF_LOCAL))
			out_dev = zx279133_idm_tun_match_dev(ctx, dst->dev);
		dst_release(dst);
	}
	memcpy(eth->tun_v6_rt_cache[secondary][cslot].saddr, saddr_raw, 16);
	memcpy(eth->tun_v6_rt_cache[secondary][cslot].daddr, daddr_raw, 16);
	eth->tun_v6_rt_cache[secondary][cslot].ctx = ctx;
	eth->tun_v6_rt_cache[secondary][cslot].dev = out_dev;
	eth->tun_v6_rt_cache[secondary][cslot].genid = genid;
	eth->tun_v6_rt_cache[secondary][cslot].valid = true;
	return out_dev;
#else
	return NULL;
#endif
}

static void zx279133_idm_tun_flush(struct zx279133_eth *eth,
				   unsigned int group,
				   struct zx279133_rx_stats *stats)
{
	struct xdp_frame **batch = eth->tun_xdp_batch[group];
	struct net_device *tun_dev = eth->tun_xdp_dev[group];
	unsigned int cnt = eth->tun_xdp_cnt[group];
	struct xdp_frame_bulk bq;
	unsigned int i;
	int sent = 0;

	if (!cnt)
		return;
	eth->tun_xdp_cnt[group] = 0;
	eth->tun_xdp_dev[group] = NULL;

	if (likely(zx279133_idm_tun_dev_ok(tun_dev)))
		sent = tun_dev->netdev_ops->ndo_xdp_xmit(tun_dev, cnt, batch,
							 XDP_XMIT_FLUSH);
	if (unlikely(sent < 0))
		sent = 0;
	if (unlikely((unsigned int)sent < cnt)) {
		xdp_frame_bulk_init(&bq);
		for (i = (unsigned int)sent; i < cnt; i++)
			xdp_return_frame_bulk(batch[i], &bq);
		xdp_flush_frame_bulk(&bq);
		u64_stats_add(&stats->rx_tun_ring_drops, cnt - (unsigned int)sent);
	}
}

static bool zx279133_idm_rx_try_tun(struct zx279133_eth *eth,
				    const struct zx279133_tun_ctx *ctx,
				    bool secondary, unsigned int queue,
				    struct page *page, void *data, u16 len,
				    u32 word1, const struct zx279133_idm_desc *desc,
				    struct zx279133_rx_stats *stats)
{
	u32 meta3 = le32_to_cpu(READ_ONCE(desc->metadata[3]));
	u32 hint_mask = ZX279133_PPU_META3_TUN_HINT |
			(ctx->route_fib ? (ZX279133_PPU_META3_HASH_VALID |
					   ZX279133_PPU_META3_L3_UNFRAG) : 0U);
	struct net_device *rx_ndev = NULL;
	struct net_device *target_dev = NULL;
	const u8 *l3_tail;
	u8 *hard_start, *l3_ptr;
	struct xdp_frame *xdpf;
	struct xdp_buff xdp;
	unsigned int l3_offset, avail_len, ip_len, payload_len;
	int headroom;
	u16 meta0_hi;
	u8 raw_port = (word1 >> 16) & 0x3fU;
	u8 trap_type = le32_to_cpu(READ_ONCE(desc->metadata[0])) & 0xffU;
	bool wifi_vport = !(word1 & BIT(29)) &&
			  raw_port >= ZX279133_WIFI_VPORT_BASE &&
			  raw_port <= ZX279133_WIFI_VPORT_MAX &&
			  (ctx->lan_port_mask & BIT_ULL(raw_port));
	bool is_v6, csum_valid = false, route_hit = false;
	bool has_tun_hint = !!(meta3 & ZX279133_PPU_META3_TUN_HINT);

	if (unlikely(queue >= ZX279133_IDM_CPU_RX_QUEUES || len < ETH_HLEN))
		return false;
	if (likely(!(meta3 & hint_mask) &&
		   !(wifi_vport && trap_type == ZX279133_PPU_TRAP_WIFI_RX)) ||
	    unlikely(!ctx->dev_count))
		return false;

	if (wifi_vport) {
		u16 eth_proto;

		rx_ndev = zx279133_wifi_vport_ndev_rcu(eth, raw_port);
		if (!rx_ndev || !netif_running(rx_ndev) ||
		    len < ETH_HLEN + 28)
			return false;
		eth_proto = get_unaligned_be16((const u8 *)data + 12);
		if (eth_proto == ETH_P_IP)
			is_v6 = false;
		else if (eth_proto == ETH_P_IPV6)
			is_v6 = true;
		else
			return false;
		meta0_hi = get_unaligned_be16((const u8 *)data + ETH_HLEN);
		l3_offset = ETH_HLEN;
	} else if (eth->multi_port_mode) {
		u8 source_port = (word1 >> 16) & 0x3f;
		u16 eth_proto;

		if (eth->zx201_tagging &&
		    (source_port == ZX279133_ZX201_UNI_PORT ||
		     source_port == ZX279133_ZX201_RJ45_RX_PORT))
			source_port = eth->primary_hw_port;
		if ((source_port == 0) || source_port >= 32 ||
		    !(ctx->lan_port_mask & BIT(source_port)) ||
		    zx279133_is_pon_hw_port(eth, source_port) ||
		    (READ_ONCE(eth->multi_wan_ports) & BIT(source_port)))
			return false;
		if (source_port == eth->primary_hw_port)
			rx_ndev = eth->ndev;
		else if (source_port == 4)
			rx_ndev = eth->phys_ports[0].ndev;
		else if (source_port == 3)
			rx_ndev = eth->phys_ports[1].ndev;
		else if (source_port == 2)
			rx_ndev = eth->phys_ports[2].ndev;
		else if (source_port == 1)
			rx_ndev = eth->phys_ports[3].ndev;
		if (!rx_ndev || rx_ndev == READ_ONCE(eth->pon_ndev) ||
		    !netif_running(rx_ndev) || len < ETH_HLEN + 28)
			return false;
		eth_proto = get_unaligned_be16((const u8 *)data + 12);
		if (eth_proto == ETH_P_IP)
			is_v6 = false;
		else if (eth_proto == ETH_P_IPV6)
			is_v6 = true;
		else
			return false;
		meta0_hi = get_unaligned_be16((const u8 *)data + ETH_HLEN);
		l3_offset = ETH_HLEN;
	} else {
		u16 vport = zx279133_idm_rx_lan_vport(word1);

		if (queue >= ZX279133_LAN_RX_QUEUE_COUNT || !vport ||
		    !(ctx->dsa_vport_mask &
		      BIT(vport - ZX279133_LAN_TRANSPORT_VID_MIN)) ||
		    test_bit(vport - ZX279133_LAN_TRANSPORT_VID_MIN,
			     &eth->lan_wan_vports) ||
		    !READ_ONCE(eth->lan_dsa_active) || !eth->lan_ndev ||
		    !netif_running(eth->lan_ndev) || len < 10 + 28)
			return false;
		rx_ndev = eth->lan_ndev;
		meta0_hi = (u16)(le32_to_cpu(READ_ONCE(desc->metadata[0])) >> 16);
		if ((meta0_hi & 0xf000U) == 0x4000U)
			is_v6 = false;
		else if ((meta0_hi & 0xf000U) == 0x6000U)
			is_v6 = true;
		else
			return false;
		l3_offset = 10;
	}

	if (unlikely(is_multicast_ether_addr(data) || !is_valid_ether_addr(data)))
		return false;
	if (unlikely(ctx->has_lan_gw_mac &&
		     !ether_addr_equal(data, ctx->lan_gw_mac) &&
		     !ether_addr_equal(data, rx_ndev->dev_addr)))
		goto out_maybe_fallback;

	avail_len = len - l3_offset;
	l3_tail = (const u8 *)data + l3_offset + 2;

	if (!is_v6) {
		__be32 saddr_be, daddr_be;
		u16 frag, sport, dport;
		u8 ttl, proto;

		if (unlikely(avail_len < sizeof(struct iphdr) + 8 ||
			     (meta0_hi >> 8) != 0x45U))
			goto out_maybe_fallback;
		if (unlikely(wifi_vport &&
			     !(meta3 & ZX279133_PPU_META3_HASH_VALID) &&
			     ip_fast_csum((const u8 *)data + l3_offset, 5) != 0))
			goto out_maybe_fallback;
		ip_len = get_unaligned_be16(l3_tail);
		if (unlikely(ip_len < sizeof(struct iphdr) + 8 ||
			     ip_len > avail_len))
			goto out_maybe_fallback;
		frag = get_unaligned_be16(l3_tail + 4);
		ttl = l3_tail[6];
		proto = l3_tail[7];
		if (unlikely((frag & (IP_MF | IP_OFFSET)) || ttl <= 1 ||
			     (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
			      !(ctx->route_fib && proto == IPPROTO_ICMP))))
			goto out_maybe_fallback;
		saddr_be = get_unaligned((const __be32 *)(l3_tail + 10));
		daddr_be = get_unaligned((const __be32 *)(l3_tail + 14));
		if (unlikely((ctx->lan_mask_be &&
			      (daddr_be & ctx->lan_mask_be) == ctx->lan_net_be) ||
			     ipv4_is_multicast(daddr_be) ||
			     ipv4_is_lbcast(daddr_be) ||
			     ipv4_is_loopback(daddr_be) ||
			     ipv4_is_linklocal_169(daddr_be) ||
			     zx279133_idm_tun_is_local_v4(ctx, daddr_be)))
			goto out_maybe_fallback;
		if (unlikely(ctx->bypass_ip_cnt &&
			     zx279133_idm_tun_bypass_ip4(ctx, saddr_be,
							 daddr_be))) {
			u64_stats_inc(&stats->rx_tun_bypass_hits);
			return false;
		}
		payload_len = ip_len - sizeof(struct iphdr);
		if (proto == IPPROTO_TCP) {
			u8 doff;

			if (unlikely(payload_len < sizeof(struct tcphdr)))
				goto out_maybe_fallback;
			doff = l3_tail[18 + 12] >> 4;
			if (unlikely(doff < 5 ||
				     (unsigned int)doff * 4 > payload_len))
				goto out_maybe_fallback;
			sport = get_unaligned_be16(l3_tail + 18);
			dport = get_unaligned_be16(l3_tail + 20);
			if (unlikely(ctx->bypass_port_cnt &&
				     zx279133_idm_tun_bypass_port(ctx, proto,
								  sport,
								  dport))) {
				u64_stats_inc(&stats->rx_tun_bypass_hits);
				return false;
			}
			csum_valid = !!(meta3 & ZX279133_PPU_META3_HASH_VALID);
		} else if (proto == IPPROTO_UDP) {
			u16 uh_len = get_unaligned_be16(l3_tail + 18 + 4);
			u16 uh_check = get_unaligned_be16(l3_tail + 18 + 6);

			if (unlikely(payload_len < sizeof(struct udphdr) ||
				     uh_len != payload_len))
				goto out_maybe_fallback;
			sport = get_unaligned_be16(l3_tail + 18);
			dport = get_unaligned_be16(l3_tail + 20);
			if (unlikely(ctx->bypass_port_cnt &&
				     zx279133_idm_tun_bypass_port(ctx, proto,
								  sport,
								  dport))) {
				u64_stats_inc(&stats->rx_tun_bypass_hits);
				return false;
			}
			csum_valid = (meta3 & ZX279133_PPU_META3_HASH_VALID) &&
				     uh_check != 0;
		} else {
			if (unlikely(payload_len < sizeof(struct icmphdr)))
				goto out_maybe_fallback;
			csum_valid = false;
		}
		if (ctx->fakeip_idx >= 0 && ctx->fakeip4_mask_be &&
		    (daddr_be & ctx->fakeip4_mask_be) == ctx->fakeip4_net_be) {
			target_dev = ctx->devs[ctx->fakeip_idx];
		} else if (ctx->route_fib) {
			target_dev = zx279133_idm_tun_lookup_v4(ctx, saddr_be,
								daddr_be);
			if (target_dev)
				route_hit = true;
		}
		if (!target_dev)
			goto out_maybe_fallback;
	} else {
		__be64 daddr_hi_be;
		u16 daddr_hi16, sport, dport;
		u8 nexthdr, hop_limit;

		if (unlikely(avail_len < sizeof(struct ipv6hdr) + 8 ||
			     ((meta0_hi >> 12) & 0xfU) != 6U))
			goto out_maybe_fallback;
		payload_len = get_unaligned_be16(l3_tail + 2);
		ip_len = sizeof(struct ipv6hdr) + payload_len;
		if (unlikely(payload_len < 8 || ip_len > avail_len))
			goto out_maybe_fallback;
		nexthdr = l3_tail[4];
		hop_limit = l3_tail[5];
		if (unlikely(hop_limit <= 1 ||
			     (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP &&
			      !(ctx->route_fib && nexthdr == IPPROTO_ICMPV6))))
			goto out_maybe_fallback;
		daddr_hi_be = get_unaligned((const __be64 *)(l3_tail + 22));
		daddr_hi16 = get_unaligned_be16(l3_tail + 22);
		if (unlikely((daddr_hi16 & 0xff00U) == 0xff00U ||
			     (daddr_hi16 & 0xffc0U) == 0xfe80U ||
			     daddr_hi_be == 0))
			goto out_maybe_fallback;
		if (nexthdr == IPPROTO_TCP) {
			u8 doff;

			if (unlikely(payload_len < sizeof(struct tcphdr)))
				goto out_maybe_fallback;
			doff = l3_tail[38 + 12] >> 4;
			if (unlikely(doff < 5 ||
				     (unsigned int)doff * 4 > payload_len))
				goto out_maybe_fallback;
			sport = get_unaligned_be16(l3_tail + 38);
			dport = get_unaligned_be16(l3_tail + 40);
			if (unlikely(ctx->bypass_port_cnt &&
				     zx279133_idm_tun_bypass_port(ctx, nexthdr,
								  sport,
								  dport))) {
				u64_stats_inc(&stats->rx_tun_bypass_hits);
				return false;
			}
			csum_valid = !!(meta3 & ZX279133_PPU_META3_HASH_VALID);
		} else if (nexthdr == IPPROTO_UDP) {
			u16 uh_len = get_unaligned_be16(l3_tail + 38 + 4);
			u16 uh_check = get_unaligned_be16(l3_tail + 38 + 6);

			if (unlikely(payload_len < sizeof(struct udphdr) ||
				     uh_len != payload_len || !uh_check))
				goto out_maybe_fallback;
			sport = get_unaligned_be16(l3_tail + 38);
			dport = get_unaligned_be16(l3_tail + 40);
			if (unlikely(ctx->bypass_port_cnt &&
				     zx279133_idm_tun_bypass_port(ctx, nexthdr,
								  sport,
								  dport))) {
				u64_stats_inc(&stats->rx_tun_bypass_hits);
				return false;
			}
			csum_valid = !!(meta3 & ZX279133_PPU_META3_HASH_VALID);
		} else {
			if (unlikely(payload_len < sizeof(struct icmp6hdr)))
				goto out_maybe_fallback;
			csum_valid = false;
		}
		if (ctx->fakeip_idx >= 0 && ctx->fakeip6_mask_hi_be &&
		    (daddr_hi_be & ctx->fakeip6_mask_hi_be) ==
		    ctx->fakeip6_net_hi_be) {
			target_dev = ctx->devs[ctx->fakeip_idx];
		} else if (ctx->route_fib) {
			target_dev = zx279133_idm_tun_lookup_v6(eth, ctx,
								secondary,
								l3_tail + 6,
								l3_tail + 22);
			if (target_dev)
				route_hit = true;
		}
		if (!target_dev)
			goto out_maybe_fallback;
	}

	if (unlikely(!zx279133_idm_tun_dev_ok(target_dev) ||
		     ip_len > READ_ONCE(target_dev->mtu)))
		goto fallback;

	hard_start = page_address(page);
	l3_ptr = (u8 *)data + l3_offset;
	headroom = l3_ptr - hard_start;
	if (unlikely(headroom < (int)(sizeof(struct xdp_frame) + sizeof(u32)) ||
		     l3_ptr + ip_len >
		     hard_start + ZX279133_RX_PAGE_SIZE -
		     SKB_DATA_ALIGN(sizeof(struct skb_shared_info))))
		goto fallback;

	/* Safe point of no return: commit 2B L3 header (10B DSA) and decrement TTL. */
	if (l3_offset != ETH_HLEN)
		put_unaligned_be16(meta0_hi, l3_ptr);
	if (!is_v6) {
		u32 check = get_unaligned_be16(l3_ptr + 10);

		check += 0x0100U;
		if (unlikely(check >= 0xffffU))
			check -= 0xffffU;
		l3_ptr[8]--;
		put_unaligned_be16((u16)check, l3_ptr + 10);
	} else {
		l3_ptr[7]--;
	}

	xdp_init_buff(&xdp, ZX279133_RX_PAGE_SIZE,
		      &eth->xdp_rxq[(queue & 7) >> 2]);
	xdp_prepare_buff(&xdp, hard_start, headroom, ip_len, true);
	if (csum_valid &&
	    (((wifi_vport ? eth->ndev : rx_ndev)->features) & NETIF_F_RXCSUM)) {
		xdp.data_meta = xdp.data - sizeof(u32);
		put_unaligned(TUN_XDP_META_CSUM_VALID_MAGIC,
			      (u32 *)xdp.data_meta);
		u64_stats_inc(&stats->rx_tun_csum_valid);
	}
	xdpf = xdp_convert_buff_to_frame(&xdp);
	if (unlikely(!xdpf)) {
		zx279133_rx_recycle_page(page);
		if (!wifi_vport)
			zx279133_stats_rx_dropped(eth, rx_ndev);
		return true;
	}

	if (!wifi_vport) {
		dev_sw_netstats_rx_add(rx_ndev, len);
	} else {
		if (rx_ndev->pcpu_stat_type == NETDEV_PCPU_STAT_TSTATS &&
		    rx_ndev->tstats)
			dev_sw_netstats_rx_add(rx_ndev, len);
		zx279133_wifi_note_tun_xmit(eth, raw_port, len);
	}
	if (wifi_vport || ctx->lan_br_dev) {
		const u8 *smac = (const u8 *)data + ETH_ALEN;
		u64 sta_key = ether_addr_to_u64(smac) | ((u64)raw_port << 48);
		unsigned int cslot = hash_64(sta_key, 4);
		unsigned long now = jiffies;

		if (eth->tun_sta_cache[secondary][cslot].key != sta_key ||
		    time_after_eq(now,
				  eth->tun_sta_cache[secondary][cslot].stamp + HZ)) {
			eth->tun_sta_cache[secondary][cslot].key = sta_key;
			eth->tun_sta_cache[secondary][cslot].stamp = now;
			if (wifi_vport)
				zx279133_wifi_note_sta_active(eth, smac);
			if (ctx->lan_br_dev)
				br_fdb_refresh_offload_rcu(ctx->lan_br_dev,
							   smac, ctx->lan_vid);
		}
	}
	u64_stats_inc(&stats->rx_tun_xmit_packets);
	u64_stats_add(&stats->rx_tun_xmit_bytes, ip_len);
	if (route_hit)
		u64_stats_inc(&stats->rx_tun_route_hits);
	if (eth->tun_xdp_cnt[secondary] &&
	    eth->tun_xdp_dev[secondary] != target_dev)
		zx279133_idm_tun_flush(eth, secondary, stats);
	eth->tun_xdp_dev[secondary] = target_dev;
	eth->tun_xdp_batch[secondary][eth->tun_xdp_cnt[secondary]++] = xdpf;
	if (eth->tun_xdp_cnt[secondary] == ZX279133_TUN_BATCH_MAX)
		zx279133_idm_tun_flush(eth, secondary, stats);
	return true;

out_maybe_fallback:
	if (!has_tun_hint)
		return false;
fallback:
	u64_stats_inc(&stats->rx_tun_fallbacks);
	return false;
}

static int zx279133_idm_rx_process_queue(struct zx279133_eth *eth,
					 struct napi_struct *napi,
					 const struct zx279133_tun_ctx *tun_ctx,
					 unsigned int queue, u16 count,
					 bool *xdp_tx, bool *xdp_redirect)
{
	bool secondary = napi == &eth->lan_napi;
	struct zx279133_rx_stats *stats = &eth->rx_stats[secondary];
	struct page_pool *pool = secondary ? eth->lan_rx_page_pool : eth->rx_page_pool;
	struct net_device *ndev = eth->ndev;
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	u16 refill = 0;
	u16 rx_work = 0;

	while (rx_work < count) {
		struct zx279133_idm_desc *desc;
		struct zx279133_rx_page_entry buffer = {};
		struct page *replacement = NULL;
		struct page *page = NULL;
		struct sk_buff *skb = NULL;
		void *data;
		dma_addr_t dma;
		u32 word1;
		u16 desc_index = eth->rx_cons[queue];
		u16 refill_before = refill;
		u16 len;
		bool lan_source;
		bool valid_dma;
		bool xdp_ran = false;
		bool usb_frame;

		desc = eth->rx_descs + queue * ZX279133_IDM_RX_RING_SIZE +
			desc_index;
		dma = le32_to_cpu(READ_ONCE(desc->address));
		if (!dma) {
			u64_stats_inc(&stats->rx_desc_not_ready);
			break;
		}
		eth->rx_cons[queue] = (eth->rx_cons[queue] + 1) &
					      (ZX279133_IDM_RX_RING_SIZE - 1);
		dma_rmb();
		usb_frame = (le32_to_cpu(READ_ONCE(desc->metadata[3])) &
			     ZX279133_PPU_META3_USB_MASK) ==
			    ZX279133_PPU_META3_USB_MAGIC;
		valid_dma = eth->xsk_pool ||
			    (dma >= ZX279133_IDM_RX_PAYLOAD_OFFSET &&
			     IS_ALIGNED(dma - ZX279133_IDM_RX_PAYLOAD_OFFSET,
					PAGE_SIZE));
		if (likely(valid_dma)) {
			u32 key = zx279133_idm_rx_page_key(dma);

			prefetch(&eth->rx_page_map[zx279133_idm_rx_page_slot(key)]);
		}
		word1 = le32_to_cpu(READ_ONCE(desc->length_flags));
		len = word1 & GENMASK(13, 0);
		if (unlikely(!valid_dma)) {
			u64_stats_inc(&stats->rx_invalid_dma);
		} else if (!zx279133_idm_rx_take_buffer(eth, dma, &buffer)) {
			u64_stats_inc(&stats->rx_page_lookup_misses);
		}

		if (!buffer.page) {
			zx279133_stats_rx_error(eth, ndev);
			if (net_ratelimit())
				netdev_warn(ndev,
					    "RX queue %u descriptor %u has unknown DMA %pad (word1 %#x, tracked %u)\n",
					    queue, desc_index, &dma, word1,
					    eth->rx_page_map_count);
			goto release_desc;
		}
		if (!buffer.xsk) {
			page = buffer.page;
			if (zx279133_rx_page_pool(page) != pool)
				u64_stats_inc(&stats->foreign_pages);
		}

		if (word1 & BIT(14)) {
			u64_stats_inc(&stats->rx_jumbo_drops);
			zx279133_stats_rx_dropped(eth, ndev);
			zx279133_stats_rx_error(eth, ndev);
			goto reuse_buffer;
		}
		if (word1 & BIT(15)) {
			void (*omci_rx)(const u8 *data, unsigned int len,
					u32 word1) =
				READ_ONCE(zx279133_pon_rx_omci_hook);

			if (omci_rx && len >= 14 &&
			    len <= ZX279133_IDM_RX_FRAME_LIMIT) {
				if (buffer.xsk) {
					xsk_buff_set_size(buffer.xdp, len);
					xsk_buff_dma_sync_for_cpu(buffer.xdp);
					omci_rx(buffer.xdp->data, len, word1);
					zx279133_idm_rx_sync_xsk_for_device(
						eth, buffer.xdp);
				} else {
					page_pool_dma_sync_for_cpu(
						zx279133_rx_page_pool(page),
						page, 0, len);
					data = page_address(page) +
					       ZX279133_IDM_RX_PAYLOAD_OFFSET;
					omci_rx(data, len, word1);
					zx279133_idm_rx_sync_for_device(eth,
									page,
									len);
				}
				goto reuse_buffer;
			}
			u64_stats_inc(&stats->rx_descriptor_flag_drops);
			zx279133_stats_rx_dropped(eth, ndev);
			goto reuse_buffer;
		}
		bool is_short_wifi_trap = false;

		if (unlikely(len >= 12U && len < ETH_HLEN &&
			     !eth->woe_ext_desc_32b &&
			     (READ_ONCE(eth->wifi_woe_hw_active) ||
			      READ_ONCE(eth->wifi_woe_ppu_armed)))) {
			u8 trap_s = le32_to_cpu(READ_ONCE(desc->metadata[0])) & 0xffU;
			u8 src_s = (word1 >> 16) & 0x3fU;

			if (trap_s == ZX279133_PPU_TRAP_WIFI_RX_ERR ||
			    trap_s == ZX279133_PPU_TRAP_WIFI_RX_NOBA ||
			    (word1 & BIT(29)) ||
			    (queue == 15U && len == 13U &&
			     src_s >= 49U && src_s <= 54U))
				is_short_wifi_trap = true;
		}
		if ((!is_short_wifi_trap && len < ETH_HLEN) ||
		    len > ZX279133_IDM_RX_FRAME_LIMIT +
			  (eth->zx201_tagging ? ZX279133_ZX201_TAG_LEN : 0)) {
			zx279133_stats_rx_error(eth, ndev);
			zx279133_stats_rx_length_error(eth, ndev);
			goto reuse_buffer;
		}
		if (unlikely(eth->woe_ext_desc_32b &&
			     (READ_ONCE(eth->wifi_woe_hw_active) ||
			      READ_ONCE(eth->wifi_woe_ppu_armed) ||
			      rcu_access_pointer(eth->woe_rx_client) != NULL))) {
			u32 meta0_qca = le32_to_cpu(READ_ONCE(desc->metadata[0]));
			u8 trap_qca = meta0_qca & 0xffU;
			u8 src_qca = (word1 >> 16) & 0x3fU;

			if (trap_qca == ZX279133_PPU_TRAP_WIFI_RX_ERR) {
				atomic64_inc(&eth->wifi_trap62_rx_packets);
				if (src_qca >= 49U && src_qca <= 54U &&
				    len >= 32U) {
					if (buffer.xsk) {
						xsk_buff_set_size(buffer.xdp, len);
						xsk_buff_dma_sync_for_cpu(buffer.xdp);
						(void)zx279133_qca_woe_rx_raw_trap(
							eth,
							(const __le32 *)buffer.xdp->data);
						zx279133_idm_rx_sync_xsk_for_device(
							eth, buffer.xdp);
					} else {
						page_pool_dma_sync_for_cpu(
							zx279133_rx_page_pool(page),
							page, 0, len);
						data = page_address(page) +
						       ZX279133_IDM_RX_PAYLOAD_OFFSET;
						(void)zx279133_qca_woe_rx_raw_trap(
							eth,
							(const __le32 *)data);
						zx279133_idm_rx_sync_for_device(
							eth, page, len);
					}
				}
				goto reuse_buffer;
			}
		}
		/*
		 * A LAN port switched to WAN-type hands its frames for the CPU
		 * to the WAN queues, whole, with its transport VID in word 1.
		 */
		lan_source = !eth->multi_port_mode &&
			     (queue < ZX279133_LAN_RX_QUEUE_COUNT ||
			      zx279133_idm_rx_lan_vport(word1));

		if (buffer.xsk) {
			struct xdp_buff *replacement_xsk;
			struct xdp_buff *xdp = buffer.xdp;
			struct bpf_prog *xdp_prog = NULL;
			u32 act = XDP_PASS;

			replacement_xsk = xsk_buff_alloc(eth->xsk_pool);
			if (replacement_xsk) {
				if (zx279133_idm_rx_post_xsk(eth, replacement_xsk)) {
					u64_stats_inc(&stats->rx_refill_post_failures);
					xsk_buff_free(replacement_xsk);
					replacement_xsk = NULL;
				} else {
					refill++;
				}
			} else {
				u64_stats_inc(&stats->rx_page_alloc_failures);
			}

			xsk_buff_set_size(xdp, len);
			xsk_buff_dma_sync_for_cpu(xdp);
			data = xdp->data;
			if (!lan_source && !usb_frame &&
			    ((word1 >> 16) & 0x3fU) < ZX279133_WIFI_VPORT_BASE)
				xdp_prog = rcu_dereference_bh(eth->xdp_prog);
			if (xdp_prog) {
				xdp_ran = true;
				act = bpf_prog_run_xdp(xdp_prog, xdp);
			}

			switch (act) {
			case XDP_PASS:
				if (xdp_prog)
					u64_stats_inc(&stats->xdp_pass);
				data = xdp->data;
				len = xdp->data_end - xdp->data;
				break;
			case XDP_TX:
				if (!zx279133_xsk_rx_enqueue(eth, xdp)) {
					u64_stats_inc(&stats->xdp_tx);
					*xdp_tx = true;
					goto release_desc;
				}
				u64_stats_inc(&stats->xdp_aborted);
				trace_xdp_exception(ndev, xdp_prog, act);
				goto xsk_recycle;
			case XDP_REDIRECT:
				if (!xdp_do_redirect(ndev, xdp, xdp_prog)) {
					u64_stats_inc(&stats->xdp_redirect);
					*xdp_redirect = true;
					goto release_desc;
				}
				u64_stats_inc(&stats->xdp_aborted);
				trace_xdp_exception(ndev, xdp_prog, act);
				goto xsk_recycle;
			case XDP_ABORTED:
				u64_stats_inc(&stats->xdp_aborted);
				trace_xdp_exception(ndev, xdp_prog, act);
				goto xsk_recycle;
			case XDP_DROP:
				u64_stats_inc(&stats->xdp_drop);
				goto xsk_recycle;
			default:
				u64_stats_inc(&stats->xdp_aborted);
				bpf_warn_invalid_xdp_action(ndev, xdp_prog, act);
				trace_xdp_exception(ndev, xdp_prog, act);
				goto xsk_recycle;
			}

			skb = napi_alloc_skb(napi, len + VLAN_HLEN + NET_IP_ALIGN);
			if (skb) {
				skb_reserve(skb, NET_IP_ALIGN);
				memcpy(skb_put(skb, len), data, len);
			} else {
				u64_stats_inc(&stats->rx_skb_alloc_failures);
				zx279133_stats_rx_dropped(eth, ndev);
			}

xsk_recycle:
			if (replacement_xsk) {
				xsk_buff_free(xdp);
			} else {
				zx279133_idm_rx_sync_xsk_for_device(eth, xdp);
				if (zx279133_idm_rx_post_xsk(eth, xdp)) {
					u64_stats_inc(&stats->rx_refill_post_failures);
					xsk_buff_free(xdp);
					zx279133_stats_rx_error(eth, ndev);
				} else {
					refill++;
				}
			}
			goto deliver_skb;
		}

		replacement = page_pool_dev_alloc_pages(pool);
		if (!replacement) {
			u64_stats_inc(&stats->rx_page_alloc_failures);
		} else if (zx279133_idm_rx_post_page(eth, replacement)) {
			u64_stats_inc(&stats->rx_refill_post_failures);
			zx279133_rx_recycle_page(replacement);
			replacement = NULL;
		}
		if (replacement) {
			refill++;
		}
		page_pool_dma_sync_for_cpu(zx279133_rx_page_pool(page), page, 0, len);
		zx279133_idm_rx_prefetch_payload(page);
		data = page_address(page) + ZX279133_IDM_RX_PAYLOAD_OFFSET;

		if (!lan_source && !usb_frame &&
		    ((word1 >> 16) & 0x3fU) < ZX279133_WIFI_VPORT_BASE) {
			struct bpf_prog *xdp_prog =
				rcu_dereference_bh(eth->xdp_prog);

			if (xdp_prog &&
			    queue < ZX279133_IDM_CPU_RX_QUEUES &&
			    !is_short_wifi_trap) {
				struct xdp_buff xdp;
				u32 act;

				xdp_init_buff(&xdp, ZX279133_RX_PAGE_SIZE,
					      &eth->xdp_rxq[(queue & 7) >> 2]);
				xdp_prepare_buff(&xdp, page_address(page),
						 ZX279133_IDM_RX_PAYLOAD_OFFSET,
						 len, false);
				xdp_ran = true;
				act = bpf_prog_run_xdp(xdp_prog, &xdp);
				switch (act) {
				case XDP_PASS:
					u64_stats_inc(&stats->xdp_pass);
					data = xdp.data;
					len = xdp.data_end - xdp.data;
					break;
				case XDP_TX: {
					struct xdp_frame *xdpf;

					xdpf = xdp_convert_buff_to_frame(&xdp);
					if (xdpf && !zx279133_xdp_enqueue(eth, xdpf)) {
						u64_stats_inc(&stats->xdp_tx);
						*xdp_tx = true;
						goto release_desc;
					}
					u64_stats_inc(&stats->xdp_aborted);
					trace_xdp_exception(ndev, xdp_prog, act);
					if (xdpf) {
						xdp_return_frame(xdpf);
						goto release_desc;
					}
					goto xdp_recycle;
				}
				case XDP_REDIRECT:
					if (!xdp_do_redirect(ndev, &xdp, xdp_prog)) {
						u64_stats_inc(&stats->xdp_redirect);
						*xdp_redirect = true;
						goto release_desc;
					}
					u64_stats_inc(&stats->xdp_aborted);
					trace_xdp_exception(ndev, xdp_prog, act);
					goto xdp_recycle;
				case XDP_ABORTED:
					u64_stats_inc(&stats->xdp_aborted);
					trace_xdp_exception(ndev, xdp_prog, act);
					goto xdp_recycle;
				case XDP_DROP:
					u64_stats_inc(&stats->xdp_drop);
					goto xdp_recycle;
				default:
					u64_stats_inc(&stats->xdp_aborted);
					bpf_warn_invalid_xdp_action(ndev, xdp_prog,
								    act);
					trace_xdp_exception(ndev, xdp_prog, act);
					goto xdp_recycle;
				}
			}
		}

		if (replacement) {
			bool wifi_rx_active =
				static_branch_unlikely(&zte_wifi_offload_needed_key) ||
				READ_ONCE(eth->wifi_woe_hw_active) ||
				READ_ONCE(eth->wifi_woe_ppu_armed) ||
				rcu_access_pointer(eth->woe_rx_client) != NULL;
			bool skip_tun_wifi = false;

			if (unlikely(wifi_rx_active) && !xdp_ran && tun_ctx) {
				u32 m3_wifi = le32_to_cpu(READ_ONCE(desc->metadata[3]));
				u8 trap_wifi = le32_to_cpu(READ_ONCE(desc->metadata[0])) & 0xffU;
				u8 src_wifi = (word1 >> 16) & 0x3fU;

				if (trap_wifi == ZX279133_PPU_TRAP_WIFI_TX ||
				    trap_wifi == ZX279133_PPU_TRAP_WIFI_RX_ERR ||
				    trap_wifi == ZX279133_PPU_TRAP_WIFI_RX_NOBA ||
				    (word1 & BIT(29)) ||
				    (((word1 >> 16) & 0x3fU) >= 49U &&
				     ((word1 >> 16) & 0x3fU) <= 54U) ||
				    (m3_wifi & ZX279133_PPU_META3_WIFI_MASK) ==
				    ZX279133_PPU_META3_WIFI_MAGIC ||
				    (eth->woe_ext_desc_32b &&
				     ((src_wifi >= 49U && src_wifi <= 54U) ||
				      (src_wifi >= ZX279133_WIFI_VPORT_BASE &&
				       src_wifi <= ZX279133_WIFI_DYN_VPORT_MAX))))
					skip_tun_wifi = true;
			}

			if (!xdp_ran && tun_ctx && !skip_tun_wifi && !usb_frame &&
			    zx279133_idm_rx_try_tun(eth, tun_ctx, secondary,
						    queue, page, data, len,
						    word1, desc, stats))
				goto release_desc;

			skb = napi_build_skb(page_address(page),
					     ZX279133_RX_PAGE_SIZE);
			if (!skb) {
				u64_stats_inc(&stats->rx_skb_alloc_failures);
				zx279133_stats_rx_dropped(eth, ndev);
				zx279133_rx_recycle_page(page);
				goto release_desc;
			}
			skb_mark_for_recycle(skb);
			skb_reserve(skb, data - page_address(page));
			skb_put(skb, len);
		} else {
			u64_stats_inc(&stats->rx_copy_fallbacks);
			skb = napi_alloc_skb(napi, len + VLAN_HLEN + NET_IP_ALIGN);
			if (skb) {
				skb_reserve(skb, NET_IP_ALIGN);
				memcpy(skb_put(skb, len), data, len);
			} else {
				u64_stats_inc(&stats->rx_skb_alloc_failures);
				zx279133_stats_rx_dropped(eth, ndev);
			}
			zx279133_idm_rx_sync_for_device(eth, page, len);
			if (zx279133_idm_rx_post_page(eth, page)) {
				u64_stats_inc(&stats->rx_refill_post_failures);
				zx279133_rx_recycle_page(page);
				zx279133_stats_rx_error(eth, ndev);
			} else {
				refill++;
			}
		}

deliver_skb:
		if (skb) {
			struct net_device *rx_ndev = ndev;
			bool lan_dsa_active;
			u8 source_port = (word1 >> 16) & 0x3f;
			bool woe_active = unlikely(
				READ_ONCE(eth->wifi_woe_hw_active) ||
				READ_ONCE(eth->wifi_woe_ppu_armed) ||
				rcu_access_pointer(eth->woe_rx_client) != NULL);

			if (unlikely(usb_frame)) {
				if (READ_ONCE(eth->usb.smac0_active)) {
					zx279133_usb_idm_egress_xmit(eth, skb);
				} else {
					atomic64_inc(&eth->usb.dn_drop);
					dev_kfree_skb_any(skb);
				}
				goto release_desc;
			}

			if (static_branch_unlikely(&zte_wifi_offload_needed_key) ||
			    woe_active) {
				u32 meta0_wifi = le32_to_cpu(READ_ONCE(desc->metadata[0]));
				u8 trap_type = meta0_wifi & 0xffU;
				u8 trap_reason = (meta0_wifi >> 8) & 0xffU;
				bool reorder_flag = !!(word1 & BIT(29));
				u32 meta3_wifi = le32_to_cpu(READ_ONCE(desc->metadata[3]));

				if ((meta3_wifi & ZX279133_PPU_META3_WIFI_MASK) ==
				    ZX279133_PPU_META3_WIFI_MAGIC &&
				    (meta3_wifi & 0x3fU) == source_port) {
					zx279133_wifi_idm_egress_xmit(
						eth, skb, source_port);
					goto release_desc;
				}

				/*
				 * P0 Guardrail #4: NP2 trap_type == 0x64 is a
				 * downlink Wi-Fi TX trap (SDT 110/111 miss or
				 * MTU exceed), NOT an RX punt.
				 */
				if (woe_active &&
				    trap_type == ZX279133_PPU_TRAP_WIFI_TX &&
				    !reorder_flag) {
					u8 dst_port = (meta0_wifi >> 16) & 0x3fU;

					if (dst_port < ZX279133_WIFI_VPORT_BASE ||
					    dst_port > ZX279133_WIFI_VPORT_MAX)
						dst_port = (word1 >> 23) & 0x3fU;
					if (dst_port < ZX279133_WIFI_VPORT_BASE ||
					    dst_port > ZX279133_WIFI_VPORT_MAX)
						dst_port = source_port;
					atomic64_inc(&eth->wifi_trap64_tx_packets);
					zx279133_wifi_idm_egress_xmit(
						eth, skb, dst_port);
					goto release_desc;
				}

				bool low_power_flag =
					(queue == 15U && !reorder_flag &&
					 trap_type != ZX279133_PPU_TRAP_WIFI_RX_ERR &&
					 trap_type != ZX279133_PPU_TRAP_WIFI_RX_NOBA &&
					 trap_type != ZX279133_PPU_TRAP_WIFI_TX &&
					 trap_type != ZX279133_PPU_TRAP_WIFI_RX &&
					 source_port >= 49U && source_port <= 54U &&
					 len == 13U);

				if (queue >= ZX279133_IDM_WIFI_RX_QUEUE_BASE)
					atomic64_inc(&eth->wifi_q16_23_rx_packets);

				/*
				 * zfp-woe-mtk-rx WOE RX punt traps carry DDR physical
				 * pointers to MT7916 RX buffers (0x62/0x63,
				 * word1 BIT(29), or Queue 15 13B low-power RX_DMAD).
				 * Strictly gated on woe_active so non-Wi-Fi boards
				 * can never drop frames.
				 */
				if (woe_active && !eth->woe_ext_desc_32b &&
				    (reorder_flag || low_power_flag ||
				     trap_type == ZX279133_PPU_TRAP_WIFI_RX_ERR ||
				     trap_type == ZX279133_PPU_TRAP_WIFI_RX_NOBA)) {
					zte_wifi_rx_trap_cb_t trap_cb;

					if (is_short_wifi_trap)
						atomic64_inc(&eth->wifi_short_rx_packets);
					if (low_power_flag) {
						atomic64_inc(&eth->wifi_lowpower_rx_packets);
					} else if (!reorder_flag &&
						   trap_type == ZX279133_PPU_TRAP_WIFI_RX_ERR) {
						atomic64_inc(&eth->wifi_trap62_rx_packets);
						if (source_port == 49U)
							atomic64_inc(&eth->wifi_trap62_p49_packets);
						else if (source_port == 51U)
							atomic64_inc(&eth->wifi_trap62_p51_packets);
						if (trap_reason == 0x14U)
							atomic64_inc(&eth->wifi_trap62_r14_packets);
						WRITE_ONCE(eth->wifi_trap62_last_info,
							   ((u32)source_port << 16) |
							   ((u32)trap_reason << 8) |
							   trap_type);
					} else {
						atomic64_inc(&eth->wifi_trap63_rx_packets);
					}

					void *trap_priv;

					trap_cb = rcu_dereference(eth->wifi_rx_trap_cb);
					trap_priv = READ_ONCE(eth->wifi_rx_trap_priv);
					if (trap_cb && trap_priv) {
						struct zte_wifi_rx_trap_info tinfo = {
							.trap_type = trap_type,
							.trap_reason = trap_reason,
							.source_port = source_port,
							.reorder_flag = reorder_flag ? 1U : 0U,
							.low_power_flag = low_power_flag ? 1U : 0U,
						};

						trap_cb(trap_priv, &tinfo, skb);
					} else {
						dev_kfree_skb_any(skb);
					}
					goto release_desc;
				}
				if (unlikely(skb->len < ETH_HLEN)) {
					dev_kfree_skb_any(skb);
					goto release_desc;
				}
			}

			bool zx201_sw_stripped = false;
			bool companion_rcu_held = false;

			if (source_port >= 49U && source_port <= 54U) {
				dev_kfree_skb_any(skb);
				goto release_desc;
			}

			if (source_port == ZX279133_USB_WAN_VPORT) {
				struct zx279133_wifi_slot *uslot =
					&eth->wifi_slots[ZX279133_USB_WAN_VPORT -
							 ZX279133_WIFI_VPORT_BASE];

				rx_ndev = rcu_dereference_bh(eth->usb.usb_ndev);
				if (!rx_ndev || !netif_running(rx_ndev) ||
				    !READ_ONCE(eth->usb.smac0_active)) {
					dev_kfree_skb_any(skb);
					goto release_desc;
				}
				skb->zte_wifi_punted = 1;
				atomic64_inc(&uslot->up_punt_packets);
			} else if (source_port >= ZX279133_WIFI_VPORT_BASE &&
				   source_port <= ZX279133_WIFI_DYN_VPORT_MAX) {
				if (eth->woe_ext_desc_32b) {
					if (!zx279133_qca_woe_rx_copy(eth, napi,
								      desc, skb))
						dev_kfree_skb_any(skb);
					goto release_desc;
				}
				rx_ndev = zx279133_wifi_vport_ndev_rcu(
					eth, source_port);
				if (!rx_ndev || !netif_running(rx_ndev)) {
					dev_kfree_skb_any(skb);
					goto release_desc;
				}
				skb->zte_wifi_punted = 1;
				zx279133_wifi_note_punt(eth, source_port);
			} else if (eth->multi_port_mode) {
				bool zx201_rx = eth->zx201_tagging &&
					(source_port == eth->primary_hw_port ||
					 source_port == ZX279133_ZX201_UNI_PORT ||
					 source_port == ZX279133_ZX201_RJ45_RX_PORT);

				if (zx201_rx &&
				    rcu_access_pointer(eth->miniolt_ndev) &&
				    skb->len >= VLAN_ETH_HLEN &&
				    get_unaligned_be16(skb->data + 2 * ETH_ALEN) ==
				    ZX279133_ZX201_OMCI_TPID) {
					struct net_device *miniolt;

					rcu_read_lock();
					miniolt = rcu_dereference(eth->miniolt_ndev);
					if (miniolt && netif_running(miniolt)) {
						dev_sw_netstats_rx_add(miniolt,
								       skb->len);
						skb->protocol = eth_type_trans(skb,
									       miniolt);
						netif_receive_skb(skb);
					} else {
						dev_kfree_skb_any(skb);
					}
					rcu_read_unlock();
					goto release_desc;
				}
				/* 57 = vendor UNI7 (2.5G RJ45), plus pre-D19 SPA traps on
				 * primary_hw_port carrying 0x0703 VID 0. 58 is the 9132
				 * peer-link port and must not be stolen here.
				 */
				if ((source_port == ZX279133_ZX201_UNI_PORT ||
				     (eth->zx201_tagging &&
				      source_port == eth->primary_hw_port &&
				      skb->len >= VLAN_ETH_HLEN &&
				      get_unaligned_be16(skb->data + 2 * ETH_ALEN) ==
				      ZX279133_ZX201_TAG_TPID &&
				      !(get_unaligned_be16(skb->data + 2 * ETH_ALEN + 2) &
					VLAN_VID_MASK))) &&
				    rcu_access_pointer(eth->companion_lan_ndev) &&
				    !(skb->len >= VLAN_ETH_HLEN &&
				      get_unaligned_be16(skb->data + 2 * ETH_ALEN) ==
				      ZX279133_ZX201_OMCI_TPID)) {
					struct net_device *cndev;

					rcu_read_lock();
					cndev = rcu_dereference(eth->companion_lan_ndev);
					if (!cndev || !netif_running(cndev)) {
						rcu_read_unlock();
						dev_kfree_skb_any(skb);
						goto release_desc;
					}
					if (skb->len >= VLAN_ETH_HLEN &&
					    get_unaligned_be16(skb->data + 2 * ETH_ALEN) ==
					    ZX279133_ZX201_TAG_TPID) {
						memmove(skb->data + ZX279133_ZX201_TAG_LEN,
							skb->data, 2 * ETH_ALEN);
						skb_pull(skb, ZX279133_ZX201_TAG_LEN);
						zx201_sw_stripped = true;
					}
					len = skb->len;
					rx_ndev = cndev;
					companion_rcu_held = true;
				} else if (source_port == eth->primary_hw_port || zx201_rx) {
					rx_ndev = eth->ndev;
					if (zx201_rx && skb->len >= VLAN_ETH_HLEN &&
					    get_unaligned_be16(skb->data + 2 * ETH_ALEN) ==
					    ZX279133_ZX201_TAG_TPID) {
						memmove(skb->data + ZX279133_ZX201_TAG_LEN,
							skb->data, 2 * ETH_ALEN);
						skb_pull(skb, ZX279133_ZX201_TAG_LEN);
						len = skb->len;
						zx201_sw_stripped = true;
					}
				} else if (source_port == 4) {
					rx_ndev = eth->phys_ports[0].ndev;
				} else if (source_port == 3) {
					rx_ndev = eth->phys_ports[1].ndev;
				} else if (source_port == 2) {
					rx_ndev = eth->phys_ports[2].ndev;
				} else if (source_port == 1) {
					rx_ndev = eth->phys_ports[3].ndev;
				} else if (source_port == 6 || source_port == 0) {
					void (*rx_fixup)(struct sk_buff *skb) =
						READ_ONCE(zx279133_pon_rx_fixup_hook);

					rx_ndev = READ_ONCE(eth->pon_ndev);
					if (unlikely(rx_fixup) && rx_ndev &&
					    netif_running(rx_ndev)) {
						rx_fixup(skb);
						len = skb->len;
					}
				} else {
					rx_ndev = eth->ndev;
				}

				if (!rx_ndev || !netif_running(rx_ndev)) {
					if (rx_ndev)
						zx279133_stats_rx_dropped(eth, rx_ndev);
					if (companion_rcu_held)
						rcu_read_unlock();
					dev_kfree_skb_any(skb);
					goto release_desc;
				}
			} else {
				lan_dsa_active = READ_ONCE(eth->lan_dsa_active);
				/* Factory CPU RX queues 0..7 belong to external switch */
				if (queue < ZX279133_LAN_RX_QUEUE_COUNT)
					len += zx279133_idm_rx_restore_lan_l2(
						skb, le32_to_cpu(READ_ONCE(desc->metadata[0])));
				if (lan_source && !lan_dsa_active) {
					if (eth->lan_ndev)
						zx279133_stats_rx_dropped(eth, eth->lan_ndev);
					dev_kfree_skb_any(skb);
					goto release_desc;
				}
				if (lan_dsa_active && lan_source && eth->lan_ndev) {
					rx_ndev = eth->lan_ndev;
					zx279133_idm_rx_prepare_dsa(skb, word1);
				}
			}
			if (!xdp_ran && !zx201_sw_stripped &&
			    (rx_ndev->features & NETIF_F_RXCSUM) &&
			    zx279133_idm_rx_parsed(eth, word1, lan_source) &&
			    zx279133_idm_rx_l4_valid(skb)) {
				skb->ip_summed = CHECKSUM_UNNECESSARY;
				u64_stats_inc(&stats->rx_hw_csum_packets);
			}
			/* The terminal PPU program marks only parsed transport tuples
			 * (including behind SPA-configured 0x0702/0x0703 companion tags).
			 * XDP may have changed that tuple before XDP_PASS delivery.
			 */
			if (!xdp_ran && eth->rx_hash_active) {
				u32 meta3 = le32_to_cpu(READ_ONCE(desc->metadata[3]));
				bool l4_valid = zx279133_idm_rx_l4_valid(skb);
				bool esp_valid = !l4_valid &&
						 READ_ONCE(eth->rx_hash_esp_active) &&
						 zx279133_idm_rx_esp_valid(skb);

				if ((meta3 & ZX279133_PPU_META3_HASH_VALID) &&
				    (l4_valid || esp_valid)) {
					if (rx_ndev->features & NETIF_F_RXHASH) {
						skb_set_hash(skb,
							     le32_to_cpu(READ_ONCE(desc->metadata[2])),
							     PKT_HASH_TYPE_L4);
						u64_stats_inc(&stats->rx_hw_hash_packets);
						if (esp_valid)
							atomic64_inc(&eth->rx_esp_hash_packets);
					}
				}
			}
			skb_record_rx_queue(skb, eth->xsk_pool ? 0 : (queue & 7) >> 2);
			if (unlikely(READ_ONCE(eth->l2br_active_count) > 0))
				zx279133_nppt_l2br_observe_skb(eth, rx_ndev,
							       skb);
			skb->protocol = eth_type_trans(skb, rx_ndev);
			napi_gro_receive(napi, skb);
			if ((source_port < ZX279133_WIFI_VPORT_BASE ||
			     companion_rcu_held) &&
			    rx_ndev->tstats)
				dev_sw_netstats_rx_add(rx_ndev, len);
			if (companion_rcu_held)
				rcu_read_unlock();
		}
		goto release_desc;

xdp_recycle:
		if (replacement) {
			zx279133_rx_recycle_page(page);
			goto release_desc;
		}
		zx279133_idm_rx_sync_for_device(eth, page, len);

reuse_buffer:
		if (buffer.xsk) {
			if (zx279133_idm_rx_post_xsk(eth, buffer.xdp)) {
				u64_stats_inc(&stats->rx_refill_post_failures);
				xsk_buff_free(buffer.xdp);
				zx279133_stats_rx_error(eth, ndev);
			} else {
				refill++;
			}
			goto release_desc;
		}

		if (zx279133_idm_rx_post_page(eth, page)) {
			u64_stats_inc(&stats->rx_refill_post_failures);
			zx279133_rx_recycle_page(page);
			zx279133_stats_rx_error(eth, ndev);
		} else {
			refill++;
		}

release_desc:
		if (refill == refill_before) {
			spin_lock_bh(&eth->rx_buffer_lock);
			u64_stats_inc(&stats->rx_refill_shortfalls);
			if (WARN_ON_ONCE(eth->rx_refill_deficit >=
					 ZX279133_IDM_RX_BUFFER_COUNT)) {
				eth->rx_refill_deficit =
					ZX279133_IDM_RX_BUFFER_COUNT;
			} else {
				eth->rx_refill_deficit++;
				if (eth->rx_refill_deficit >
				    eth->rx_refill_deficit_high_water)
					eth->rx_refill_deficit_high_water =
						eth->rx_refill_deficit;
			}
			spin_unlock_bh(&eth->rx_buffer_lock);
		}
		WRITE_ONCE(desc->address, 0);
		rx_work++;
	}

	if (rx_work) {
		dma_wmb();
		writel(rx_work | (queue << 12), idm + ZX279133_IDM_RX_RELEASE);
		u64_stats_add(&stats->rx_release_published, rx_work);
		u64_stats_add(&stats->rx_queue_descs[queue], rx_work);
		u64_stats_add(&stats->rx_refill_published,
			      zx279133_idm_rx_flush_refill(eth));
	}

	return rx_work;
}

static int zx279133_idm_rx_alloc_post(struct zx279133_eth *eth)
{
	struct xdp_buff *xdp;
	struct page *page;
	int ret;

	if (eth->xsk_pool) {
		xdp = xsk_buff_alloc(eth->xsk_pool);
		if (!xdp)
			return -ENOMEM;
		ret = zx279133_idm_rx_post_xsk(eth, xdp);
		if (ret)
			xsk_buff_free(xdp);
		return ret;
	}

	page = page_pool_dev_alloc_pages(eth->rx_page_pool);
	if (!page)
		return -ENOMEM;
	ret = zx279133_idm_rx_post_page(eth, page);
	if (ret)
		zx279133_rx_recycle_page(page);
	return ret;
}

static unsigned int zx279133_idm_rx_recover_refill(struct zx279133_eth *eth)
{
	struct zx279133_rx_stats *stats = &eth->rx_stats[0];
	unsigned int recovered = 0;

	if (!READ_ONCE(eth->rx_refill_deficit))
		return 0;
	u64_stats_inc(&stats->rx_refill_recovery_attempts);
	while (recovered < ZX279133_RX_REFILL_RECOVERY_BATCH) {
		spin_lock_bh(&eth->rx_buffer_lock);
		if (!eth->rx_refill_deficit) {
			spin_unlock_bh(&eth->rx_buffer_lock);
			break;
		}
		if (eth->rx_page_map_count >= ZX279133_IDM_RX_BUFFER_COUNT) {
			spin_unlock_bh(&eth->rx_buffer_lock);
			u64_stats_inc(&stats->rx_refill_recovery_failures);
			break;
		}
		eth->rx_refill_deficit--;
		spin_unlock_bh(&eth->rx_buffer_lock);
		if (zx279133_idm_rx_alloc_post(eth)) {
			spin_lock_bh(&eth->rx_buffer_lock);
			eth->rx_refill_deficit++;
			spin_unlock_bh(&eth->rx_buffer_lock);
			u64_stats_inc(&stats->rx_page_alloc_failures);
			u64_stats_inc(&stats->rx_refill_recovery_failures);
			break;
		}
		recovered++;
	}
	u64_stats_add(&stats->rx_refill_published,
		      zx279133_idm_rx_flush_refill(eth));
	u64_stats_add(&stats->rx_refill_recovery_pages, recovered);
	if (eth->xsk_pool && xsk_uses_need_wakeup(eth->xsk_pool)) {
		if (READ_ONCE(eth->rx_refill_deficit))
			xsk_set_rx_need_wakeup(eth->xsk_pool);
		else
			xsk_clear_rx_need_wakeup(eth->xsk_pool);
	}
	return recovered;
}

void zx279133_idm_rx_refill_work(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(to_delayed_work(work), struct zx279133_eth,
			     rx_refill_work);

	if (!READ_ONCE(eth->rx_running) || !READ_ONCE(eth->napi_enabled) ||
	    !READ_ONCE(eth->rx_refill_deficit))
		return;

	atomic64_inc(&eth->rx_refill_retry_work_runs);
	napi_schedule(&eth->napi);
}

static const u8 zx279133_idm_rx_poll_order[ZX279133_IDM_CPU_RX_QUEUES] = {
	7, 15, 6, 14, 5, 13, 4, 12, 3, 11, 2, 10, 1, 9, 0, 8,
};

void zx279133_idm_poll_wifi_rls_ring(struct zx279133_eth *eth, u32 ring)
{
	static const u32 ring_offs[ZX279133_WIFI_MAX_RLS_RINGS] = {
		ZX279133_IDM_FREE_RING2,
		ZX279133_IDM_FREE_RING3,
		ZX279133_IDM_FREE_RING4,
	};
	static const u32 cnt_regs[ZX279133_WIFI_MAX_RLS_RINGS] = {
		ZX_IDM_REORDER_RLS_CNT0,
		ZX_IDM_REORDER_RLS_CNT1,
		ZX_IDM_REORDER_RLS_CNT2,
	};
	void __iomem *idm;
	void __iomem *ring_mem;
	zte_wifi_rx_recycle_cb_t cb;
	void *priv;
	unsigned long flags;
	u32 cnt, idx, i, pass, max_rings;

	if (!eth || !eth->idm_mem)
		return;
	max_rings = eth->is_zx279132 ? 2U : ZX279133_WIFI_MAX_RLS_RINGS;
	if (ring >= max_rings)
		return;

	spin_lock_irqsave(&eth->wifi_rx_rls_lock[ring], flags);
	cb = eth->wifi_rx_rls_cb[ring];
	priv = eth->wifi_rx_rls_priv[ring];
	if (!cb && !zte_woe_rx_slab_any_active()) {
		spin_unlock_irqrestore(&eth->wifi_rx_rls_lock[ring], flags);
		return;
	}

	idm = eth->base + ZX279133_IDM_BASE;
	ring_mem = eth->idm_mem + ring_offs[ring];

	for (pass = 0; pass < 4U; pass++) {
		cnt = readl(idm + cnt_regs[ring]) & 0xffffU;
		if (!cnt)
			break;
		if (cnt > ZX_IDM_REORDER_RLS_POLL_CAP)
			cnt = ZX_IDM_REORDER_RLS_POLL_CAP;

		dma_rmb();
		idx = eth->wifi_rx_rls_idx[ring] &
		      (ZX_IDM_REORDER_RLS_RING_DEPTH - 1U);
		if (unlikely(cb)) {
			for (i = 0; i < cnt; i++) {
				u32 pa = be32_to_cpu((__force __be32)
						     readl_relaxed(ring_mem + idx * 4U));

				idx = (idx + 1U) &
				      (ZX_IDM_REORDER_RLS_RING_DEPTH - 1U);
				cb(priv, ring, pa);
			}
		} else {
			u32 batch[64];
			u32 n = 0;

			for (i = 0; i < cnt; i++) {
				batch[n++] = be32_to_cpu((__force __be32)
							 readl_relaxed(ring_mem + idx * 4U));
				idx = (idx + 1U) &
				      (ZX_IDM_REORDER_RLS_RING_DEPTH - 1U);
				if (n == ARRAY_SIZE(batch)) {
					zte_woe_rx_slab_recycle_batch(ring, batch, n);
					n = 0;
				}
			}
			if (n)
				zte_woe_rx_slab_recycle_batch(ring, batch, n);
		}
		dma_rmb();
		eth->wifi_rx_rls_idx[ring] = idx;

		if (ring == 0U)
			writel(cnt, idm + ZX_IDM_REORDER_RLS_ACK01);
		else if (ring == 1U)
			writel(cnt << 16, idm + ZX_IDM_REORDER_RLS_ACK01);
		else
			writel(cnt, idm + ZX_IDM_REORDER_RLS_ACK2);

		atomic64_add(cnt, &eth->wifi_rls_recycled_packets);
		if (cnt < ZX_IDM_REORDER_RLS_POLL_CAP)
			break;
	}
	spin_unlock_irqrestore(&eth->wifi_rx_rls_lock[ring], flags);
}

static int zx279133_idm_rx_poll_group(struct zx279133_eth *eth,
				      struct napi_struct *napi,
				      unsigned int group, int budget)
{
	struct zx279133_rx_stats *stats = &eth->rx_stats[group];
	bool xdp_redirect = false;
	bool xdp_tx = false;
	bool xsk = !!eth->xsk_pool;
	u32 mask = xsk ? ZX279133_IDM_NAPI_MASK :
		   group ? ZX279133_IDM_DIRECT_RX_MASK : ZX279133_IDM_LOCAL_MASK;
	u32 unmask = group ? mask : (mask | ZX279133_IDM_WIFI_MASK);
	unsigned int cpu = raw_smp_processor_id();
	u8 cursor = eth->rx_poll_cursor[group];
	int work = 0;
	int scanned;

	if (unlikely(!budget)) {
		spin_lock_bh(&eth->tx_lock);
		zx279133_idm_tx_reclaim_locked(eth);
		spin_unlock_bh(&eth->tx_lock);
		if (!group)
			zx279133_xsk_tx(eth);
		return 0;
	}

	u64_stats_update_begin(&stats->syncp);
	u64_stats_inc(&stats->rx_napi_polls);
	if (cpu < ARRAY_SIZE(stats->cpu_polls))
		u64_stats_inc(&stats->cpu_polls[cpu]);
	if (atomic_fetch_or(BIT(group), &eth->rx_poll_active) & BIT(!group))
		u64_stats_inc(&stats->overlaps);
	/* A common hardware supply can deliver a page from the other pool. */
	xdp_set_return_frame_no_direct();
	rcu_read_lock();
	{
		const struct zx279133_tun_ctx *tun_ctx =
			eth->is_zx279132 ? NULL : rcu_dereference(eth->tun_ctx);

		if (!group) {
			void __iomem *idm = eth->base + ZX279133_IDM_BASE;
			int wifi_cap = max_t(int, budget >> 1, 1);
			unsigned int pair;

			for (pair = 0;
			     pair < ZX279133_IDM_WIFI_RX_QUEUES / 2 &&
			     work < wifi_cap;
			     pair++) {
				u32 reg = readl(idm +
						ZX279133_IDM_RX_WIFI_PAIR_BASE +
						pair * sizeof(u32));
				u16 c0 = reg & 0xffffU;
				u16 c1 = reg >> 16;

				if (c0) {
					c0 = min_t(u16, c0, wifi_cap - work);
					work += zx279133_idm_rx_process_queue(
						eth, napi, NULL,
						ZX279133_IDM_WIFI_RX_QUEUE_BASE +
						pair * 2U,
						c0, &xdp_tx, &xdp_redirect);
				}
				if (c1 && work < wifi_cap) {
					c1 = min_t(u16, c1, wifi_cap - work);
					work += zx279133_idm_rx_process_queue(
						eth, napi, NULL,
						ZX279133_IDM_WIFI_RX_QUEUE_BASE +
						pair * 2U + 1U,
						c1, &xdp_tx, &xdp_redirect);
				}
			}
		}

		for (scanned = 0;
		     scanned < ARRAY_SIZE(zx279133_idm_rx_poll_order) &&
		     work < budget;
		     scanned++) {
			u8 queue = zx279133_idm_rx_poll_order[cursor];
			u32 packed;
			u16 count;

			cursor = (cursor + 1) &
				 (ARRAY_SIZE(zx279133_idm_rx_poll_order) - 1);
			if (!(mask & BIT(queue)))
				continue;
			packed = zx279133_idm_rx_count(eth, queue & 7);
			count = queue < 8 ? packed & 0xffff : packed >> 16;
			count = min_t(u16, count, budget - work);
			if (count)
				work += zx279133_idm_rx_process_queue(
					eth, napi, tun_ctx, queue, count,
					&xdp_tx, &xdp_redirect);
		}
		if (!group && work < budget) {
			void __iomem *idm = eth->base + ZX279133_IDM_BASE;
			unsigned int pair;

			for (pair = 0;
			     pair < ZX279133_IDM_WIFI_RX_QUEUES / 2 &&
			     work < budget;
			     pair++) {
				u32 reg = readl(idm +
						ZX279133_IDM_RX_WIFI_PAIR_BASE +
						pair * sizeof(u32));
				u16 c0 = reg & 0xffffU;
				u16 c1 = reg >> 16;

				if (c0) {
					c0 = min_t(u16, c0, budget - work);
					work += zx279133_idm_rx_process_queue(
						eth, napi, NULL,
						ZX279133_IDM_WIFI_RX_QUEUE_BASE +
						pair * 2U,
						c0, &xdp_tx, &xdp_redirect);
				}
				if (c1 && work < budget) {
					c1 = min_t(u16, c1, budget - work);
					work += zx279133_idm_rx_process_queue(
						eth, napi, NULL,
						ZX279133_IDM_WIFI_RX_QUEUE_BASE +
						pair * 2U + 1U,
						c1, &xdp_tx, &xdp_redirect);
				}
			}
		}
		if (eth->tun_xdp_cnt[group])
			zx279133_idm_tun_flush(eth, group, stats);
	}
	rcu_read_unlock();
	eth->rx_poll_cursor[group] = cursor;
	if (xdp_tx)
		zx279133_xdp_flush(eth);
	if (xdp_redirect)
		xdp_do_flush();
	xdp_clear_return_frame_no_direct();

	spin_lock_bh(&eth->tx_lock);
	zx279133_idm_tx_reclaim_locked(eth);
	spin_unlock_bh(&eth->tx_lock);
	if (!group) {
		zx279133_xsk_tx(eth);
		zx279133_idm_rx_recover_refill(eth);
	}
	if (READ_ONCE(eth->rx_refill_deficit) &&
	    READ_ONCE(eth->rx_page_map_count) < ZX279133_IDM_RX_BUFFER_COUNT &&
	    READ_ONCE(eth->rx_running))
		mod_delayed_work(system_dfl_wq, &eth->rx_refill_work,
				 msecs_to_jiffies(ZX279133_RX_REFILL_RETRY_MS));

	u64_stats_add(&stats->rx_napi_work, work);
	if (work >= budget)
		u64_stats_inc(&stats->rx_napi_budget_exhaustions);
	atomic_andnot(BIT(group), &eth->rx_poll_active);
	u64_stats_update_end(&stats->syncp);
	if (work < budget && napi_complete_done(napi, work)) {
		unsigned long flags;

		spin_lock_irqsave(&eth->irq_lock, flags);
		if (eth->rx_running)
			zx279133_idm_set_masked(eth, unmask, false);
		spin_unlock_irqrestore(&eth->irq_lock, flags);
	}
	return work;
}

int zx279133_idm_rx_poll(struct napi_struct *napi, int budget)
{
	struct zx279133_eth *eth = container_of(napi, struct zx279133_eth, napi);

	return zx279133_idm_rx_poll_group(eth, napi, 0, budget);
}

int zx279133_idm_lan_rx_poll(struct napi_struct *napi, int budget)
{
	struct zx279133_eth *eth = container_of(napi, struct zx279133_eth,
					       lan_napi);

	return zx279133_idm_rx_poll_group(eth, napi, 1, budget);
}

int zx279133_idm_rls_poll(struct napi_struct *napi, int budget)
{
	struct zx279133_eth *eth = container_of(napi, struct zx279133_eth,
					       rls_napi);
	static const u32 cnt_regs[ZX279133_WIFI_MAX_RLS_RINGS] = {
		ZX_IDM_REORDER_RLS_CNT0,
		ZX_IDM_REORDER_RLS_CNT1,
		ZX_IDM_REORDER_RLS_CNT2,
	};
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	u32 r, max_r = eth->is_zx279132 ? 2U : ZX279133_WIFI_MAX_RLS_RINGS;
	bool more = false;
	int work = 0;

	if (unlikely(!budget))
		return 0;

	if (zx279133_idm_rls_wanted(eth)) {
		for (r = 0; r < max_r; r++) {
			zx279133_idm_poll_wifi_rls_ring(eth, r);
			if (readl(idm + cnt_regs[r]) & 0xffffU)
				more = true;
		}
	}
	if (more)
		return budget;

	if (napi_complete_done(napi, work)) {
		unsigned long flags;

		spin_lock_irqsave(&eth->irq_lock, flags);
		if (eth->rx_running && zx279133_idm_rls_wanted(eth))
			zx279133_idm_set_masked(eth,
						zx279133_idm_rls_mask(eth),
						false);
		spin_unlock_irqrestore(&eth->irq_lock, flags);
	}
	return work;
}

irqreturn_t zx279133_idm_rx_irq(int irq, void *data)
{
	struct zx279133_eth *eth = data;
	unsigned long flags;
	bool running;

	atomic64_inc(&eth->rx_irq_count);
	spin_lock_irqsave(&eth->irq_lock, flags);
	running = eth->rx_running;
	zx279133_idm_set_masked(eth, ZX279133_IDM_DIRECT_RX_MASK, true);
	spin_unlock_irqrestore(&eth->irq_lock, flags);

	if (running)
		napi_schedule_irqoff(eth->xsk_pool ? &eth->napi : &eth->lan_napi);

	return IRQ_HANDLED;
}

irqreturn_t zx279133_idm_local_irq(int irq, void *data)
{
	struct zx279133_eth *eth = data;
	unsigned long flags;
	bool running;

	atomic64_inc(&eth->idm_local_irq_count);
	spin_lock_irqsave(&eth->irq_lock, flags);
	running = eth->rx_running;
	zx279133_idm_set_masked(eth, ZX279133_IDM_LOCAL_MASK, true);
	spin_unlock_irqrestore(&eth->irq_lock, flags);

	if (running)
		napi_schedule_irqoff(&eth->napi);

	return IRQ_HANDLED;
}

bool zx279133_idm_rls_wanted(const struct zx279133_eth *eth)
{
	if (eth->woe_ext_desc_32b)
		return false;
	return atomic_read(&eth->wifi_rx_rls_active) > 0 ||
	       zte_woe_rx_slab_any_active();
}

void zx279133_idm_sync_rls_irq(struct zx279133_eth *eth)
{
	unsigned long flags;
	bool kick = false;

	if (!eth || !eth->idm_mem)
		return;

	spin_lock_irqsave(&eth->irq_lock, flags);
	if (!eth->rx_running || !zx279133_idm_rls_wanted(eth))
		zx279133_idm_set_masked(eth, zx279133_idm_rls_mask(eth), true);
	else
		kick = true;
	spin_unlock_irqrestore(&eth->irq_lock, flags);

	if (kick && READ_ONCE(eth->napi_enabled))
		napi_schedule(&eth->rls_napi);
}

irqreturn_t zx279133_idm_wifi_irq(int irq, void *data)
{
	struct zx279133_eth *eth = data;
	unsigned long flags;
	bool running;

	(void)irq;
	atomic64_inc(&eth->idm_wifi_irq_count);
	spin_lock_irqsave(&eth->irq_lock, flags);
	running = eth->rx_running;
	zx279133_idm_set_masked(eth, ZX279133_IDM_WIFI_MASK, true);
	spin_unlock_irqrestore(&eth->irq_lock, flags);

	if (running)
		napi_schedule_irqoff(&eth->napi);

	return IRQ_HANDLED;
}

irqreturn_t zx279133_idm_rls_irq(int irq, void *data)
{
	struct zx279133_eth *eth = data;
	unsigned long flags;
	bool running;

	(void)irq;
	spin_lock_irqsave(&eth->irq_lock, flags);
	running = eth->rx_running;
	zx279133_idm_set_masked(eth, zx279133_idm_rls_mask(eth), true);
	spin_unlock_irqrestore(&eth->irq_lock, flags);

	if (running)
		napi_schedule_irqoff(&eth->rls_napi);

	return IRQ_HANDLED;
}

static void zx279133_idm_rx_put_active_pages(struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ZX279133_IDM_RX_PAGE_MAP_SIZE; i++) {
		struct zx279133_rx_page_entry *entry = &eth->rx_page_map[i];

		if (!entry->page)
			continue;
		if (entry->xsk)
			xsk_buff_free(entry->xdp);
		else
			zx279133_rx_recycle_page(entry->page);
		entry->page = NULL;
		entry->key = 0;
		entry->xsk = false;
	}
	eth->rx_page_map_count = 0;
}

int zx279133_idm_rx_prepare(struct zx279133_eth *eth)
{
	size_t desc_size = sizeof(struct zx279133_idm_desc) *
			   ZX279133_IDM_RX_QUEUES * ZX279133_IDM_RX_RING_SIZE;
	unsigned int i;
	int ret;

	if (WARN_ON(eth->rx_page_map_count))
		zx279133_idm_rx_put_active_pages(eth);
	memset(eth->rx_descs, 0, desc_size);
	memset(eth->rx_normal_bp, 0, ZX279133_IDM_FREE_RING_SIZE);
	memset(eth->rx_cons, 0, sizeof(eth->rx_cons));
	eth->rx_bp_prod = 0;
	memset(eth->rx_poll_cursor, 0, sizeof(eth->rx_poll_cursor));
	eth->rx_refill_pending = 0;
	eth->rx_refill_deficit = 0;

	for (i = 0; i < ZX279133_IDM_RX_BUFFER_COUNT; i++) {
		ret = zx279133_idm_rx_alloc_post(eth);
		if (!ret)
			continue;
		if (!eth->xsk_pool)
			goto err_put_pages;
		break;
	}

	zx279133_idm_rx_flush_refill(eth);
	eth->rx_refill_deficit = ZX279133_IDM_RX_BUFFER_COUNT - i;
	if (eth->rx_refill_deficit > eth->rx_refill_deficit_high_water)
		eth->rx_refill_deficit_high_water = eth->rx_refill_deficit;
	if (eth->xsk_pool && xsk_uses_need_wakeup(eth->xsk_pool)) {
		if (eth->rx_refill_deficit)
			xsk_set_rx_need_wakeup(eth->xsk_pool);
		else
			xsk_clear_rx_need_wakeup(eth->xsk_pool);
	}
	eth->rx_prepared = true;
	return 0;

err_put_pages:
	zx279133_idm_rx_put_active_pages(eth);
	return ret;
}

void zx279133_idm_rx_release(struct zx279133_eth *eth)
{
	cancel_delayed_work_sync(&eth->rx_refill_work);
	zx279133_idm_rx_put_active_pages(eth);
	eth->rx_prepared = false;
}

void zx279133_idm_tx_flush_queue_locked(struct zx279133_eth *eth,
					unsigned int queue)
{
	struct zx279133_tx_ring *tx = &eth->tx[queue];
	u32 count = tx->notify_pending;

	if (!count)
		return;
	/* Vendor idm_cpu_nb_tx_update() requires DSB ST before publication. */
	wmb();
	writel(count << ZX279133_IDM_TX_DOORBELL_COUNT_SHIFT,
	       eth->base + ZX279133_IDM_BASE +
	       zx279133_idm_tx_doorbell_reg(ZX279133_IDM_CPU_TX_FIRST + queue));
	tx->notify_pending = 0;
	tx->submitted += count;
	eth->tx_doorbell_writes++;
	eth->tx_doorbell_descs += count;
}

void zx279133_idm_tx_flush_locked(struct zx279133_eth *eth)
{
	int i;

	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++)
		zx279133_idm_tx_flush_queue_locked(eth, i);
}

/*
 * Report TX completions once per reclaim round, as netdev_tx_completed_queue()
 * requires: reporting every packet separately hides a fully drained queue from
 * dql_completed(), so BQL never sees the queue empty and its byte limit stays
 * at the two-frame minimum.  A queue shared by two flows is then stopped after
 * three frames and only restarted by the next completion, which this driver
 * polls from the send path, RX NAPI and a 10 ms work item.
 */
static void zx279133_idm_tx_complete_bql(struct net_device *ndev,
					 unsigned int queue, u32 bytes,
					 u32 packets)
{
	if (!bytes || queue >= ndev->num_tx_queues)
		return;
	netdev_tx_completed_queue(netdev_get_tx_queue(ndev, queue),
				  packets, bytes);
}

unsigned int zx279133_idm_tx_reclaim_queue_locked(struct zx279133_eth *eth,
						  unsigned int queue)
{
	struct zx279133_tx_ring *tx = &eth->tx[queue];
	u32 done_reg = zx279133_idm_tx_done_reg(ZX279133_IDM_CPU_TX_FIRST + queue);
	u16 done = readl(eth->base + ZX279133_IDM_BASE + done_reg) & 0xffff;
	u16 completed = done - tx->done;
	u16 reclaimed;
	struct {
		struct net_device *ndev;
		u32 bytes;
		u32 packets;
	} bql[8] = {};
	unsigned int bql_next = 0;
	unsigned int b;
	u16 xsk_completed = 0;

	eth->tx_reclaim_polls++;
	if (completed > tx->pending) {
		if (net_ratelimit())
			netdev_warn(eth->ndev,
				    "TX queue %u: invalid completion delta %u (pending %u)\n",
				    queue, completed, tx->pending);
		completed = tx->pending;
	}
	tx->done = done;
	reclaimed = completed;

	while (completed--) {
		struct zx279133_tx_slot *slot =
			&tx->slots[tx->consumer];

		if (slot->skb) {
			struct net_device *ndev = slot->ndev;

			if (slot->dma_mapped)
				dma_unmap_single(eth->dev, slot->dma, slot->len,
						 DMA_TO_DEVICE);
			if (ndev) {
				dev_sw_netstats_tx_add(ndev, 1, slot->len);
				for (b = 0; b < ARRAY_SIZE(bql); b++)
					if (bql[b].ndev == ndev)
						break;
				if (b == ARRAY_SIZE(bql)) {
					b = bql_next++ & (ARRAY_SIZE(bql) - 1);
					if (bql[b].ndev)
						zx279133_idm_tx_complete_bql(
							bql[b].ndev, queue,
							bql[b].bytes,
							bql[b].packets);
					bql[b].ndev = ndev;
					bql[b].bytes = 0;
					bql[b].packets = 0;
				}
				bql[b].bytes += slot->len;
				bql[b].packets++;
			}
			dev_consume_skb_any(slot->skb);
		} else if (slot->xdpf) {
			if (slot->dma_mapped)
				dma_unmap_single(eth->dev, slot->dma, slot->len,
						 DMA_TO_DEVICE);
			dev_sw_netstats_tx_add(eth->ndev, 1, slot->len);
			xdp_return_frame(slot->xdpf);
		} else if (slot->xsk_rx) {
			dev_sw_netstats_tx_add(eth->ndev, 1, slot->len);
			xsk_buff_free(slot->xsk_rx);
		} else if (slot->xsk_tx) {
			dev_sw_netstats_tx_add(eth->ndev, 1, slot->len);
			xsk_completed++;
		}
		memset(slot, 0, sizeof(*slot));
		tx->consumer = (tx->consumer + 1) &
					   (ZX279133_IDM_TX_DEPTH - 1);
		tx->pending--;
	}

	for (b = 0; b < ARRAY_SIZE(bql); b++)
		if (bql[b].ndev)
			zx279133_idm_tx_complete_bql(bql[b].ndev, queue,
						     bql[b].bytes,
						     bql[b].packets);

	tx->completed += reclaimed;
	if (xsk_completed)
		xsk_tx_completed(eth->xsk_pool, xsk_completed);

	if (!READ_ONCE(eth->tx_stopping) &&
	    tx->pending < ZX279133_IDM_TX_DEPTH - 1) {
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		struct net_device *miniolt;
		int p;

		if (__netif_subqueue_stopped(eth->ndev, queue))
			netif_wake_subqueue(eth->ndev, queue);
		if ((READ_ONCE(eth->datapath_users) &
		     ZX279133_DATAPATH_USER_LAN) &&
		    READ_ONCE(eth->lan_datapath_ready) && eth->lan_ndev &&
		    netif_running(eth->lan_ndev) &&
		    __netif_subqueue_stopped(eth->lan_ndev, queue))
			netif_wake_subqueue(eth->lan_ndev, queue);
		if (pon && queue < pon->num_tx_queues && netif_running(pon) &&
		    __netif_subqueue_stopped(pon, queue))
			netif_wake_subqueue(pon, queue);
		rcu_read_lock();
		miniolt = rcu_dereference(eth->miniolt_ndev);
		if (miniolt && queue < miniolt->num_tx_queues &&
		    netif_running(miniolt) &&
		    __netif_subqueue_stopped(miniolt, queue))
			netif_wake_subqueue(miniolt, queue);
		rcu_read_unlock();
		for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
			struct net_device *pdev = READ_ONCE(eth->phys_ports[p].ndev);

			if (pdev && queue < pdev->num_tx_queues &&
			    netif_running(pdev) &&
			    __netif_subqueue_stopped(pdev, queue))
				netif_wake_subqueue(pdev, queue);
		}
	}

	return reclaimed;
}

unsigned int zx279133_idm_tx_reclaim_locked(struct zx279133_eth *eth)
{
	unsigned int reclaimed = 0;
	int i;

	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++)
		reclaimed += zx279133_idm_tx_reclaim_queue_locked(eth, i);
	return reclaimed;
}

void zx279133_idm_tx_reclaim_work(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(to_delayed_work(work), struct zx279133_eth,
			     tx_reclaim_work);
	unsigned int reclaimed = 0;
	bool rearm = false;

	spin_lock_bh(&eth->tx_lock);
	if (!READ_ONCE(eth->tx_stopping) && eth->tx_prepared &&
	    READ_ONCE(eth->hardware_prepared)) {
		eth->tx_reclaim_work_runs++;
		zx279133_idm_tx_flush_locked(eth);
		reclaimed = zx279133_idm_tx_reclaim_locked(eth);
		eth->tx_reclaim_work_packets += reclaimed;
		rearm = zx279133_idm_tx_pending(eth);
	}
	spin_unlock_bh(&eth->tx_lock);
	zx279133_xsk_tx(eth);

	if (rearm && !READ_ONCE(eth->tx_stopping))
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));
}

bool zx279133_idm_tx_drain(struct zx279133_eth *eth)
{
	unsigned long timeout = jiffies + msecs_to_jiffies(100);

	do {
		spin_lock_bh(&eth->tx_lock);
		zx279133_idm_tx_flush_locked(eth);
		zx279133_idm_tx_reclaim_locked(eth);
		if (!zx279133_idm_tx_pending(eth)) {
			spin_unlock_bh(&eth->tx_lock);
			return true;
		}
		spin_unlock_bh(&eth->tx_lock);
		usleep_range(100, 200);
	} while (time_before(jiffies, timeout));

	return false;
}

static const u32 zx279133_idm_cfg_offsets[] = {
	0x0000, 0x0008, 0x000c, 0x0010,
	0x0014, 0x0018, 0x001c, 0x0020, 0x0024,
	0x0028, 0x002c, 0x0030, 0x0034, 0x0038,
	0x0054, 0x0058, 0x005c, 0x0060,
	0x0070, 0x0074,
	0x0090, 0x0094,
	0x00c0, 0x0124,
	0x03fc, 0x05c0,
	/* Buffer pools, free rings, and interrupt-group configuration. */
	0x0040, 0x0044, 0x0048, 0x004c, 0x0050,
	0x006c,
	0x0104, 0x0108, 0x0118, 0x011c, 0x0408,
	0x010c, 0x0110, 0x040c,
};

/*
 * Exact CPU133 vendor-Linux idm_init() register image, recovered from
 * plat_132.ko disassembly and kernel-2b5.elf data:
 *  - control word RMW: |= 0xf0000, (v & 0xf00fffff) | 0xf00000, |= 0x3000,
 *    then = (v & 0x8fffffff) | (uIDM_RX_CFG_DEPTH << 28)
 *  - fixed: 0x054..0x060 watermarks, 0x014..0x034 = 0x800080,
 *    0x038 = 50000, 0x010 = 128, 0x090 = 20, 0x094 = 1,
 *    0x3fc = 0x0f49, 0x074 = 0x210, 0x070 = RX depth - 1,
 *    0x0c0 = descriptor mode, 0x00c = TX config depth << 16, 0x124 = 0,
 *    and the CPU133-only 0x5c0 = 7.
 */

static bool zx279132_idm_skip_reg(u32 off)
{
	return off == 0x05c0 || off == 0x006c ||
	       off == 0x0408 || off == 0x040c;
}

static void zx279133_idm_tx_configure(struct zx279133_eth *eth)
{
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	u32 value;
	int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_idm_cfg_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279132_idm_skip_reg(zx279133_idm_cfg_offsets[i])) {
			eth->idm_cfg_saved[i] = 0;
			continue;
		}
		eth->idm_cfg_saved[i] = readl(idm + zx279133_idm_cfg_offsets[i]);
	}

	/*
	 * Match vendor plat_132.ko:idm_init() cold-boot register ordering:
	 * program the base control/watermark registers first, then configure
	 * the buffer-pool depth/enable registers (0x010c/0x0110/0x040c) BEFORE
	 * writing the free-ring base addresses (0x0104..0x0408), and finally
	 * program descriptor mode, RX ring depth/base, and interrupt masks.
	 * On cold NAND boot (when U-Boot skips tftpboot/eth_init), writing
	 * 0x0104 while 0x010c is still reset-zero leaves the normal BP ring
	 * unlatched and causes IDM to fetch garbage DMA addresses on RX.
	 */
	value = eth->idm_cfg_saved[0];
	/*
	 * Bootloaders that cleanly quiesce IDM DMA before Linux handoff
	 * write 0 to IDM+0x0000, clearing the hardware-default low enable
	 * bits [2:0] (0x7) and stalling IDM TX indefinitely.
	 */
	if (eth->is_zx279132)
		value |= 0x00000007;
	value |= 0x000f0000;
	value = (value & 0xf00fffff) | 0x00f00000;
	value |= 0x00003000;
	writel(value, idm + 0x0000);

	writel(0x06060606, idm + 0x0054);
	writel(0x00060606, idm + 0x0058);
	writel(0x07070707, idm + 0x005c);
	writel(0x07070707, idm + 0x0060);
	if (!eth->is_zx279132)
		writel(7, idm + 0x05c0);
	writel(20, idm + 0x0090);
	writel(1, idm + 0x0094);
	writel(0x00000f49, idm + 0x03fc);
	writel(0x00000210, idm + 0x0074);
	for (i = 0x14; i <= 0x34; i += 4)
		writel(0x00800080, idm + i);
	writel(50000, idm + 0x0038);
	writel(128, idm + 0x0010);

	writel(0, idm + 0x0124);
	writel(0x00003d00, idm + 0x010c);
	writel(0x00003d00, idm + 0x0110);
	if (!eth->is_zx279132)
		writel(0x00003d00, idm + 0x040c);

	writel(lower_32_bits(eth->rx_normal_bp_dma), idm + 0x0104);
	writel(lower_32_bits(eth->idm_base + ZX279133_IDM_FREE_RING1),
	       idm + 0x0108);
	writel(lower_32_bits(eth->idm_base + ZX279133_IDM_FREE_RING2),
	       idm + 0x0118);
	writel(lower_32_bits(eth->idm_base + ZX279133_IDM_FREE_RING3),
	       idm + 0x011c);
	if (!eth->is_zx279132)
		writel(lower_32_bits(eth->idm_base + ZX279133_IDM_FREE_RING4),
		       idm + 0x0408);

	writel(ZX279133_IDM_DESC_MODE, idm + 0x00c0);
	value = (value & 0x8fffffff) | (ZX279133_IDM_RX_CFG_DEPTH << 28);
	if (zx279133_idm_cfg_bit24)
		value |= BIT(24);
	writel(value, idm + 0x0000);
	writel(ZX279133_IDM_RX_QUEUE_DESC_DEPTH - 1, idm + 0x0070);
	writel(lower_32_bits(eth->rx_descs_dma), idm + 0x0008);
	writel(ZX279133_IDM_TX_CFG_DEPTH << 16, idm + 0x000c);

	/*
	 * Remaining vendor idm_init()/idm_cfg_int() register image: the
	 * interrupt mask/info words and normal buffer length.
	 */
	eth->idm_int_mask = eth->is_zx279132 ? 0x03ffffffU : 0x07ffffffU;
	writel(eth->idm_int_mask, idm + 0x0040);
	writel(ZX279133_IDM_DIRECT_RX_MASK, idm + 0x0044);
	writel(0x00ff0000, idm + 0x0048);
	/* Route FREE_RING2..4 (133) / FREE_RING2..3 (132) to buffer-release IRQ. */
	writel(zx279133_idm_rls_mask(eth), idm + 0x004c);
	writel(ZX279133_IDM_LOCAL_MASK, idm + 0x0050);
	if (!eth->is_zx279132)
		writel(0x000007c1, idm + 0x006c);
}

static void zx279133_idm_tx_deconfigure(struct zx279133_eth *eth)
{
	void __iomem *idm = eth->base + ZX279133_IDM_BASE;
	int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_idm_cfg_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279132_idm_skip_reg(zx279133_idm_cfg_offsets[i]))
			continue;
		if (zx279133_idm_cfg_offsets[i] == ZX279133_IDM_INT_MASK)
			eth->idm_int_mask = eth->idm_cfg_saved[i];
		writel(eth->idm_cfg_saved[i], idm + zx279133_idm_cfg_offsets[i]);
	}
}

int zx279133_idm_tx_prepare(struct zx279133_eth *eth)
{
	size_t size = sizeof(*eth->tx_descs) * ZX279133_IDM_TX_QUEUES *
		      ZX279133_IDM_TX_DEPTH;
	u32 ready;
	int i;

	ready = readl(eth->base + ZX279133_NP_READY);
	if ((ready & ZX279133_NP_READY_MASK) != ZX279133_NP_READY_MASK)
		return dev_err_probe(eth->dev, -EIO,
				     "NPPT handoff is not ready: %#x\n", ready);

	memset(eth->tx_descs, 0, size);

	eth->idm_tx_base_saved = readl(eth->base + ZX279133_IDM_BASE +
					ZX279133_IDM_TX_BASE);
	eth->omci_tx_done = readl(eth->base + ZX279133_IDM_BASE +
				  zx279133_idm_tx_done_reg(0)) & 0xffff;
	eth->omci_tx_sub = eth->omci_tx_done;
	eth->omci_tx_prod = eth->omci_tx_done & (ZX279133_IDM_TX_DEPTH - 1);
	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++) {
		struct zx279133_tx_ring *tx = &eth->tx[i];

		tx->done = readl(eth->base + ZX279133_IDM_BASE +
				zx279133_idm_tx_done_reg(ZX279133_IDM_CPU_TX_FIRST + i)) &
			   0xffff;
		tx->producer = tx->done & (ZX279133_IDM_TX_DEPTH - 1);
		tx->consumer = tx->producer;
		tx->pending = 0;
		tx->notify_pending = 0;
		memset(tx->slots, 0, sizeof(*tx->slots) * ZX279133_IDM_TX_DEPTH);
		netdev_tx_reset_queue(netdev_get_tx_queue(eth->ndev, i));
		if (eth->lan_ndev && i < eth->lan_ndev->num_tx_queues)
			netdev_tx_reset_queue(netdev_get_tx_queue(eth->lan_ndev, i));
		{
			struct net_device *pon = READ_ONCE(eth->pon_ndev);
			int p;

			if (pon && i < pon->num_tx_queues)
				netdev_tx_reset_queue(netdev_get_tx_queue(pon, i));
			for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
				struct net_device *pdev = READ_ONCE(eth->phys_ports[p].ndev);

				if (pdev && i < pdev->num_tx_queues)
					netdev_tx_reset_queue(netdev_get_tx_queue(pdev, i));
			}
		}
	}
	zx279133_idm_tx_configure(eth);
	writel(lower_32_bits(eth->tx_descs_dma),
	       eth->base + ZX279133_IDM_BASE + ZX279133_IDM_TX_BASE);
	eth->tx_prepared = true;

	return 0;
}

void zx279133_idm_tx_deactivate(struct zx279133_eth *eth)
{
	writel(eth->idm_tx_base_saved,
	       eth->base + ZX279133_IDM_BASE + ZX279133_IDM_TX_BASE);
	zx279133_idm_tx_deconfigure(eth);
}

static void zx279133_idm_tx_release_queue(struct zx279133_eth *eth,
					  unsigned int queue)
{
	struct zx279133_tx_ring *tx = &eth->tx[queue];
	u32 completed_bytes[2] = {};
	u16 completed_packets[2] = {};
	u16 xsk_completed = 0;

	tx->notify_pending = 0;
	while (tx->pending) {
		struct zx279133_tx_slot *slot =
			&tx->slots[tx->consumer];
		struct zx279133_tx_slot owner = *slot;

		memset(slot, 0, sizeof(*slot));
		tx->consumer = (tx->consumer + 1) &
					   (ZX279133_IDM_TX_DEPTH - 1);
		tx->pending--;
		spin_unlock_bh(&eth->tx_lock);

		if (owner.skb) {
			struct net_device *ndev = owner.ndev;

			if (owner.dma_mapped)
				dma_unmap_single(eth->dev, owner.dma, owner.len,
						 DMA_TO_DEVICE);
			if (ndev) {
				zx279133_stats_tx_dropped(eth, ndev);
				if (ndev == eth->ndev) {
					completed_packets[0]++;
					completed_bytes[0] += owner.len;
				} else if (eth->lan_ndev && ndev == eth->lan_ndev) {
					completed_packets[1]++;
					completed_bytes[1] += owner.len;
				} else if (queue < ndev->num_tx_queues) {
					netdev_tx_completed_queue(netdev_get_tx_queue(ndev, queue),
								  1, owner.len);
				}
			}
			dev_kfree_skb_any(owner.skb);
		} else if (owner.xdpf) {
			if (owner.dma_mapped)
				dma_unmap_single(eth->dev, owner.dma, owner.len,
						 DMA_TO_DEVICE);
			xdp_return_frame(owner.xdpf);
		} else if (owner.xsk_rx) {
			xsk_buff_free(owner.xsk_rx);
		} else if (owner.xsk_tx) {
			zx279133_stats_tx_dropped(eth, eth->ndev);
			xsk_completed++;
		}
		spin_lock_bh(&eth->tx_lock);
	}
	if (completed_packets[0])
		netdev_tx_completed_queue(netdev_get_tx_queue(eth->ndev, queue),
					  completed_packets[0], completed_bytes[0]);
	if (completed_packets[1] && eth->lan_ndev)
		netdev_tx_completed_queue(netdev_get_tx_queue(eth->lan_ndev, queue),
					  completed_packets[1], completed_bytes[1]);
	if (xsk_completed)
		xsk_tx_completed(eth->xsk_pool, xsk_completed);
}

void zx279133_idm_tx_release(struct zx279133_eth *eth, bool hardware_alive)
{
	int i;

	if (!eth->tx_prepared)
		return;

	spin_lock_bh(&eth->tx_lock);
	if (hardware_alive) {
		zx279133_idm_tx_flush_locked(eth);
		zx279133_idm_tx_reclaim_locked(eth);
	}
	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++)
		zx279133_idm_tx_release_queue(eth, i);
	spin_unlock_bh(&eth->tx_lock);

	if (hardware_alive)
		zx279133_idm_tx_deactivate(eth);
	eth->tx_prepared = false;
}

/*
 * Hardware upstream OMCI injection via IDM TX Queue 0 on mcode_intel.bin
 * (v0x10001.0x1, plat_132.ko:cpu_net_tx @ 0xdc04 -> PC 1 -> PC 3934..3955):
 *  - Queue 0 occupies eth->tx_descs[0 .. ZX279133_IDM_TX_DEPTH - 1],
 *    doorbell idm + 0x0080, completion counter idm + 0x0084;
 *  - length_flags = (wire_len << 1) | (0x0f << 24);
 *  - metadata[0] = ZX279133_IDM_TX_CONTROL | BIT(0) (0x00400001);
 *  - metadata[4] = (7 << 16) | omcc_gem_id (0x00070000 | omcc_gem_id ->
 *                  USCH Q7 -> UOPC T-CONT 0).
 */
int zx279133_idm_omci_xmit_ppu(struct zx279133_eth *eth, const void *data,
			       size_t len, u16 omcc_gem_id, bool add_ppu_hdr)
{
	void __iomem *idm;
	struct zx279133_idm_desc *desc;
	dma_addr_t slot_dma;
	size_t total_len, wire_len;
	u8 *slot_buf;
	u16 done, slot_idx;

	if (!eth || !data || len < 14 || len > 1984)
		return -EINVAL;

	total_len = add_ppu_hdr ? (len + 16) : len;
	if (total_len > ZX279133_OMCI_TX_BUF_SIZE)
		return -EMSGSIZE;

	idm = eth->base + ZX279133_IDM_BASE;
	spin_lock_bh(&eth->tx_lock);
	if (!eth->tx_prepared || READ_ONCE(eth->tx_stopping) ||
	    !eth->omci_tx_buf) {
		eth->omci_tx_drops++;
		spin_unlock_bh(&eth->tx_lock);
		return -ENETDOWN;
	}

	done = readl(idm + zx279133_idm_tx_done_reg(0)) & 0xffff;
	eth->omci_tx_done = done;
	if ((u16)(eth->omci_tx_sub - done) >= ZX279133_OMCI_TX_SLOTS) {
		eth->omci_tx_drops++;
		spin_unlock_bh(&eth->tx_lock);
		return -EBUSY;
	}

	slot_idx = eth->omci_tx_prod & (ZX279133_OMCI_TX_SLOTS - 1);
	slot_buf = eth->omci_tx_buf +
		   (size_t)slot_idx * ZX279133_OMCI_TX_BUF_SIZE;
	slot_dma = eth->omci_tx_dma +
		   (dma_addr_t)slot_idx * ZX279133_OMCI_TX_BUF_SIZE;

	wire_len = max_t(size_t, total_len, 15);
	if (add_ppu_hdr) {
		memset(slot_buf, 0, 16);
		slot_buf[0] = 0x80;
		slot_buf[1] = 0x81;
		slot_buf[2] = (u8)(omcc_gem_id >> 8);
		slot_buf[3] = (u8)(omcc_gem_id & 0xff);
		memcpy(slot_buf + 16, data, len);
	} else {
		memcpy(slot_buf, data, len);
	}
	if (wire_len > total_len)
		memset(slot_buf + total_len, 0, wire_len - total_len);

	/*
	 * mcode_intel.bin (v0x10001.0x1, plat_132.ko:cpu_net_tx @ 0xdc04):
	 * bare-OMCI frames entering PC 1 -> PC 3934..3955 require metadata[4]
	 * bits [31:25] = 0 (0x00070000 | omcc_gem_id), NOT mcode_133.bin's
	 * 0x1e070000 | omcc_gem_id which corrupts spr[10]/spr[23] at PC 3948.
	 */
	desc = &eth->tx_descs[eth->omci_tx_prod];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(slot_dma));
	desc->length_flags = cpu_to_le32(((u32)wire_len << 1) |
					 (add_ppu_hdr ? BIT(15) :
					  ((u32)zx279133_tx_selector << 24)));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL |
					(add_ppu_hdr ? 0U : BIT(0)));
	desc->metadata[4] = cpu_to_le32((add_ppu_hdr ?
					 ((u32)zx279133_tx_selector << 25) : 0U) |
					(7U << 16) | (omcc_gem_id & 0xffffU));

	eth->omci_tx_prod = (eth->omci_tx_prod + 1) &
			    (ZX279133_IDM_TX_DEPTH - 1);
	eth->omci_tx_sub++;
	eth->omci_tx_packets++;

	wmb();
	writel(1U << ZX279133_IDM_TX_DOORBELL_COUNT_SHIFT,
	       idm + zx279133_idm_tx_doorbell_reg(0));
	spin_unlock_bh(&eth->tx_lock);
	return 0;
}
EXPORT_SYMBOL_GPL(zx279133_idm_omci_xmit_ppu);

int zx279133_idm_usb_smac0_xmit(struct zx279133_eth *eth,
				struct sk_buff *skb, u8 hw_q)
{
	unsigned int queue = raw_smp_processor_id() % ZX279133_CPU_TX_QUEUES;
	struct zx279133_tx_ring *tx;
	struct zx279133_idm_desc *desc;
	struct zx279133_tx_slot *slot;
	bool arm_reclaim;
	dma_addr_t dma;
	u16 producer;
	int ret;

	if (!eth || !skb || skb->len < ETH_HLEN || skb_is_gso(skb))
		return -EINVAL;
	if (skb->len > ZX279133_IDM_RX_FRAME_LIMIT)
		return -EMSGSIZE;
	if (!READ_ONCE(eth->usb.smac0_active))
		return -ENETDOWN;
	ret = skb_linearize(skb);
	if (ret)
		return ret;
	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		if (skb_cloned(skb)) {
			ret = pskb_expand_head(skb, 0, 0, GFP_ATOMIC);
			if (ret)
				return ret;
		}
		ret = skb_checksum_help(skb);
		if (ret)
			return ret;
	}
	if (skb->len < ETH_ZLEN) {
		unsigned int pad = ETH_ZLEN - skb->len;

		if (skb_cloned(skb) || skb_tailroom(skb) < pad) {
			ret = pskb_expand_head(skb, 0, pad, GFP_ATOMIC);
			if (ret)
				return ret;
		}
		memset(__skb_put(skb, pad), 0, pad);
	}
	dma = dma_map_single(eth->dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(eth->dev, dma))
		return -ENOMEM;

	tx = &eth->tx[queue];
	spin_lock_bh(&eth->tx_lock);
	ret = -ENETDOWN;
	if (!eth->tx_prepared || READ_ONCE(eth->tx_stopping) ||
	    !READ_ONCE(eth->usb.smac0_active))
		goto unmap;
	if (tx->pending >= ZX279133_IDM_TX_DEPTH - 1)
		zx279133_idm_tx_reclaim_queue_locked(eth, queue);
	ret = -EBUSY;
	if (tx->pending >= ZX279133_IDM_TX_DEPTH - 1) {
		zx279133_idm_tx_flush_queue_locked(eth, queue);
		goto unmap;
	}
	producer = tx->producer;
	desc = eth->tx_descs + (ZX279133_IDM_CPU_TX_FIRST + queue) *
	       ZX279133_IDM_TX_DEPTH + producer;
	slot = &tx->slots[producer];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(dma));
	desc->length_flags = cpu_to_le32((skb->len << 1) |
					 ((zx279133_tx_selector & 0xffU) << 24));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL | (1U << 16));
	desc->metadata[4] = cpu_to_le32(0x08000000U | ((u32)(hw_q & 7U) << 16));
	slot->skb = skb;
	slot->ndev = NULL;
	slot->dma = dma;
	slot->len = skb->len;
	slot->dma_mapped = true;
	arm_reclaim = !tx->pending;
	tx->producer = (producer + 1) & (ZX279133_IDM_TX_DEPTH - 1);
	tx->pending++;
	tx->notify_pending++;
	zx279133_idm_tx_flush_queue_locked(eth, queue);
	spin_unlock_bh(&eth->tx_lock);
	if (arm_reclaim)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));
	return 0;

unmap:
	spin_unlock_bh(&eth->tx_lock);
	dma_unmap_single(eth->dev, dma, skb->len, DMA_TO_DEVICE);
	return ret;
}

int zx279133_idm_wifi_xmit_ppu(struct zx279133_eth *eth, struct sk_buff *skb,
			       u8 vport)
{
	unsigned int queue = raw_smp_processor_id() % ZX279133_CPU_TX_QUEUES;
	struct zx279133_tx_ring *tx = &eth->tx[queue];
	struct zx279133_idm_desc *desc;
	struct zx279133_tx_slot *slot;
	bool arm_reclaim;
	dma_addr_t dma;
	u16 producer;

	if (unlikely(!eth || !skb || skb->len < ETH_HLEN ||
		     vport < ZX279133_WIFI_VPORT_BASE ||
		     vport > ZX279133_WIFI_VPORT_MAX))
		return -EINVAL;

	dma = dma_map_single(eth->dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(eth->dev, dma)))
		return -ENOMEM;

	spin_lock_bh(&eth->tx_lock);
	if (unlikely(!eth->tx_prepared || READ_ONCE(eth->tx_stopping))) {
		spin_unlock_bh(&eth->tx_lock);
		dma_unmap_single(eth->dev, dma, skb->len, DMA_TO_DEVICE);
		return -ENETDOWN;
	}
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1))
		zx279133_idm_tx_reclaim_queue_locked(eth, queue);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1)) {
		zx279133_idm_tx_flush_queue_locked(eth, queue);
		spin_unlock_bh(&eth->tx_lock);
		dma_unmap_single(eth->dev, dma, skb->len, DMA_TO_DEVICE);
		return -EBUSY;
	}

	producer = tx->producer;
	desc = eth->tx_descs + (ZX279133_IDM_CPU_TX_FIRST + queue) *
	       ZX279133_IDM_TX_DEPTH + producer;
	slot = &tx->slots[producer];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(dma));
	desc->length_flags = cpu_to_le32((skb->len << 1) |
					 ((zx279133_tx_selector & 0xffU) << 24));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL);
	desc->metadata[1] = cpu_to_le32(ZX279133_IDM_TX_META1_WIFI_UP |
					((u32)(vport & 0x3fU) << 16));
	if (vport == ZX279133_USB_WAN_VPORT &&
	    READ_ONCE(eth->usb.smac0_active))
		desc->metadata[4] = cpu_to_le32(ZX279133_IDM_TX_META4_USB_DN |
						((u32)vport << 16));
	else
		desc->metadata[4] = cpu_to_le32(0x08000000U);

	slot->skb = skb;
	slot->ndev = NULL;
	slot->dma = dma;
	slot->len = skb->len;
	slot->dma_mapped = true;

	arm_reclaim = !tx->pending;
	tx->producer = (producer + 1) & (ZX279133_IDM_TX_DEPTH - 1);
	tx->pending++;
	tx->notify_pending++;
	zx279133_idm_tx_flush_queue_locked(eth, queue);
	spin_unlock_bh(&eth->tx_lock);

	if (arm_reclaim)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));
	return 0;
}

/*
 * Transmit an EPON / 10G-EPON Slow-Protocol OAM (0x8809) frame on IDM Ring 0
 * matching OEM plat_132.ko:cpu_net_tx() + idm_omci_tx():
 *  - Zero-pad Ethernet frame to >= 64 bytes, plus 4-byte FCS slot (wire_len)
 *  - metadata[0] = IDM_TX_CONTROL | BIT(0) (PKT_TYPE 1 -> PC 1 -> PC 3934)
 *  - metadata[4] = (((llid & 7) << 4) | 8) << 16 | (llid & 0xff)
 *    (dedicated OAM queue Q8, no BIT(27), bypasses Q0..Q7 data shaper)
 */
int zx279133_idm_epon_oam_xmit(struct zx279133_eth *eth, const void *data,
			       size_t len, u16 llid)
{
	void __iomem *idm;
	struct zx279133_idm_desc *desc;
	dma_addr_t slot_dma;
	size_t padded_len, wire_len;
	u8 *slot_buf;
	u16 done, slot_idx;

	if (!eth || !data || len < ETH_HLEN || len > 1518)
		return -EINVAL;

	padded_len = max_t(size_t, len, 64);
	wire_len = padded_len + 4;
	if (wire_len > ZX279133_OMCI_TX_BUF_SIZE)
		return -EMSGSIZE;

	idm = eth->base + ZX279133_IDM_BASE;
	spin_lock_bh(&eth->tx_lock);
	if (!eth->tx_prepared || READ_ONCE(eth->tx_stopping) ||
	    !eth->omci_tx_buf) {
		eth->omci_tx_drops++;
		spin_unlock_bh(&eth->tx_lock);
		return -ENETDOWN;
	}

	done = readl(idm + zx279133_idm_tx_done_reg(0)) & 0xffff;
	eth->omci_tx_done = done;
	if ((u16)(eth->omci_tx_sub - done) >= ZX279133_OMCI_TX_SLOTS) {
		eth->omci_tx_drops++;
		spin_unlock_bh(&eth->tx_lock);
		return -EBUSY;
	}

	slot_idx = eth->omci_tx_prod & (ZX279133_OMCI_TX_SLOTS - 1);
	slot_buf = eth->omci_tx_buf +
		   (size_t)slot_idx * ZX279133_OMCI_TX_BUF_SIZE;
	slot_dma = eth->omci_tx_dma +
		   (dma_addr_t)slot_idx * ZX279133_OMCI_TX_BUF_SIZE;

	memcpy(slot_buf, data, len);
	if (wire_len > len)
		memset(slot_buf + len, 0, wire_len - len);

	desc = &eth->tx_descs[eth->omci_tx_prod];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(slot_dma));
	desc->length_flags = cpu_to_le32(((u32)wire_len << 1) |
					 ((u32)zx279133_tx_selector << 24));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL | BIT(0));
	desc->metadata[4] = cpu_to_le32(((((u32)(llid & 7U) << 4) | 8U) << 16) |
					(llid & 0xffU));

	eth->omci_tx_prod = (eth->omci_tx_prod + 1) &
			    (ZX279133_IDM_TX_DEPTH - 1);
	eth->omci_tx_sub++;
	eth->omci_tx_packets++;

	wmb();
	writel(1U << ZX279133_IDM_TX_DOORBELL_COUNT_SHIFT,
	       idm + zx279133_idm_tx_doorbell_reg(0));
	spin_unlock_bh(&eth->tx_lock);
	return 0;
}
EXPORT_SYMBOL_GPL(zx279133_idm_epon_oam_xmit);
