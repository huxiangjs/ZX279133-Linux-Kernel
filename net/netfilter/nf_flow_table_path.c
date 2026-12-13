// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/etherdevice.h>
#include <linux/netlink.h>
#include <linux/netfilter.h>
#include <linux/spinlock.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_tables.h>
#include <net/ip.h>
#include <net/ip6_route.h>
#include <net/inet_dscp.h>
#include <net/rtnetlink.h>
#include <net/netfilter/nf_tables.h>
#include <net/netfilter/nf_tables_core.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <net/netfilter/nf_flow_table.h>

static enum flow_offload_xmit_type nft_xmit_type(struct dst_entry *dst)
{
	if (dst_xfrm(dst))
		return FLOW_OFFLOAD_XMIT_XFRM;

	return FLOW_OFFLOAD_XMIT_NEIGH;
}

static void nft_default_forward_path(struct nf_flow_route *route,
				     struct dst_entry *dst_cache,
				     enum ip_conntrack_dir dir)
{
	route->tuple[!dir].in.ifindex	= dst_cache->dev->ifindex;
	route->tuple[dir].dst		= dst_cache;
	route->tuple[dir].xmit_type	= nft_xmit_type(dst_cache);
}

static bool nft_is_valid_ether_device(const struct net_device *dev)
{
	if (!dev || (dev->flags & IFF_LOOPBACK) || dev->type != ARPHRD_ETHER ||
	    dev->addr_len != ETH_ALEN || !is_valid_ether_addr(dev->dev_addr))
		return false;

	return true;
}

static void nft_flow_build_ct_fl(const struct nf_conn *ct,
				 enum ip_conntrack_dir dir, u32 mark,
				 struct flowi *fl)
{
	const struct nf_conntrack_tuple *egress = &ct->tuplehash[!dir].tuple;

	memset(fl, 0, sizeof(*fl));
	switch (egress->src.l3num) {
	case NFPROTO_IPV4:
		fl->u.ip4.saddr = egress->dst.u3.ip;
		fl->u.ip4.daddr = egress->src.u3.ip;
		fl->u.ip4.flowi4_proto = egress->dst.protonum;
		fl->u.ip4.flowi4_mark = mark;
		if (egress->dst.protonum == IPPROTO_TCP ||
		    egress->dst.protonum == IPPROTO_UDP) {
			fl->u.ip4.fl4_sport = egress->dst.u.all;
			fl->u.ip4.fl4_dport = egress->src.u.all;
		}
		break;
	case NFPROTO_IPV6:
		fl->u.ip6.saddr = egress->dst.u3.in6;
		fl->u.ip6.daddr = egress->src.u3.in6;
		fl->u.ip6.flowi6_proto = egress->dst.protonum;
		fl->u.ip6.flowi6_mark = mark;
		if (egress->dst.protonum == IPPROTO_TCP ||
		    egress->dst.protonum == IPPROTO_UDP) {
			fl->u.ip6.fl6_sport = egress->dst.u.all;
			fl->u.ip6.fl6_dport = egress->src.u.all;
		}
		break;
	}
}

static int nft_dev_fill_forward_path(const struct dst_entry *dst_cache,
				     const void *daddr, __be16 ether_type,
				     const struct flowi *fl, u8 *ha,
				     struct net_device_path_stack *stack)
{
	struct net_device *dev = dst_cache->dev;
	struct net_device_path_ctx ctx = {
		.dev = dev,
		.ether_type = ether_type,
		.dst = dst_cache,
		.fl = fl,
		.ieee80211 = true,
	};
	struct neighbour *n;
	u8 nud_state;

	if (!nft_is_valid_ether_device(dev)) {
		eth_zero_addr(ha);
		goto out;
	}

	n = dst_neigh_lookup(dst_cache, daddr);
	if (!n)
		return -1;

	read_lock_bh(&n->lock);
	nud_state = n->nud_state;
	ether_addr_copy(ha, n->ha);
	read_unlock_bh(&n->lock);
	neigh_release(n);

	if (!(nud_state & NUD_VALID))
		return -1;

out:
	ether_addr_copy(ctx.daddr, ha);

	return dev_fill_forward_path(&ctx, stack);
}

struct nft_forward_info {
	const struct net_device *dev;
	struct id {
		__u16	id;
		__be16	proto;
	} encap[NF_FLOW_TABLE_ENCAP_MAX];
	u8 encap_pcp[NF_FLOW_TABLE_ENCAP_MAX];
	u8 num_encaps;
	struct flow_offload_tunnel in_tun;
	struct flow_offload_out_tunnel out_tun;
	struct dst_entry *tun_dst;
	u8 num_tuns;
	u8 ingress_vlans;
	u8 h_source[ETH_ALEN];
	u8 h_dest[ETH_ALEN];
	bool needs_gso_segment;
	enum flow_offload_xmit_type xmit_type;
};

static bool nft_flowtable_find_dev(const struct net_device *dev,
				   struct nft_flowtable *ft);

static int nft_dev_path_info(struct net_device_path_stack *stack,
			     struct nft_forward_info *info,
			     unsigned char *ha, struct nft_flowtable *ft,
			     u32 skb_prio)
{
	const struct net_device_path *path;
	int i;

	memcpy(info->h_dest, ha, ETH_ALEN);

	for (i = 0; i < stack->num_paths; i++) {
		path = &stack->path[i];
		switch (path->type) {
		case DEV_PATH_ETHERNET:
		case DEV_PATH_IEEE80211:
		case DEV_PATH_DSA:
		case DEV_PATH_VLAN:
		case DEV_PATH_PPPOE:
		case DEV_PATH_TUN:
			info->dev = path->dev;
			if (is_zero_ether_addr(info->h_source) &&
			    path->dev->addr_len == ETH_ALEN)
				memcpy(info->h_source, path->dev->dev_addr, ETH_ALEN);

			if (path->type == DEV_PATH_ETHERNET ||
			    path->type == DEV_PATH_IEEE80211 ||
			    path->type == DEV_PATH_DSA)
				break;

			/* DEV_PATH_VLAN, DEV_PATH_PPPOE and DEV_PATH_TUN */
			if (path->type == DEV_PATH_TUN) {
				if (info->tun_dst || info->num_tuns)
					goto err_out;

				if (path->tun.l3_proto != NFPROTO_UNSPEC ||
				    !path->tun.dst || !dst_xfrm(path->tun.dst))
					goto err_out;

				info->tun_dst = path->tun.dst;
				info->xmit_type = FLOW_OFFLOAD_XMIT_XFRM;
			} else {
				if (info->num_encaps >= NF_FLOW_TABLE_ENCAP_MAX)
					goto err_out;

				info->encap[info->num_encaps].id =
					path->encap.id;
				info->encap[info->num_encaps].proto =
					path->encap.proto;
				if (path->type == DEV_PATH_VLAN &&
				    is_vlan_dev(path->dev))
					info->encap_pcp[info->num_encaps] =
						(vlan_dev_get_egress_qos_mask(
							(struct net_device *)path->dev,
							skb_prio) >>
						 VLAN_PRIO_SHIFT) & 0x7U;
				else
					info->encap_pcp[info->num_encaps] = 0;
				info->num_encaps++;
			}
			if (path->type == DEV_PATH_PPPOE) {
				memcpy(info->h_dest, path->encap.h_dest, ETH_ALEN);
				info->xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;
				info->needs_gso_segment = 1;
			}
			break;
		case DEV_PATH_BRIDGE:
			if (is_zero_ether_addr(info->h_source))
				memcpy(info->h_source, path->dev->dev_addr, ETH_ALEN);

			switch (path->bridge.vlan_mode) {
			case DEV_PATH_BR_VLAN_UNTAG_HW:
				if (info->num_encaps == 0)
					goto err_out;

				info->ingress_vlans |= BIT(info->num_encaps - 1);
				break;
			case DEV_PATH_BR_VLAN_TAG:
				if (info->num_encaps >= NF_FLOW_TABLE_ENCAP_MAX)
					goto err_out;

				info->encap[info->num_encaps].id = path->bridge.vlan_id;
				info->encap[info->num_encaps].proto = path->bridge.vlan_proto;
				info->encap_pcp[info->num_encaps] = 0;
				info->num_encaps++;
				break;
			case DEV_PATH_BR_VLAN_UNTAG:
				if (info->num_encaps == 0)
					goto err_out;

				info->num_encaps--;
				break;
			case DEV_PATH_BR_VLAN_KEEP:
				break;
			}
			info->xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;
			break;
		default:
			goto err_out;
		}
	}

	/* User-space /dev/net/tun interfaces (ZeroTier zt* IFF_TAP, EasyTier
	 * tun0/et* IFF_TUN, OpenVPN) rely on dynamic peer MTU/MSS clamping,
	 * fwmark policy routing, and stateful NAT/conntrack in user space;
	 * keep them on the standard kernel forwarding path.
	 */
	if (info->dev && info->dev->rtnl_link_ops &&
	    !strcmp(info->dev->rtnl_link_ops->kind, "tun"))
		goto err_out;

	if (info->xmit_type == FLOW_OFFLOAD_XMIT_UNSPEC && info->dev &&
	    info->dev->type == ARPHRD_NONE && (info->dev->flags & IFF_NOARP))
		info->xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;

	if (nf_flowtable_hw_offload(&ft->data) &&
	    nft_is_valid_ether_device(info->dev))
		info->xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;

	if (!nft_flowtable_find_dev(info->dev, ft))
		goto err_out;

	return 0;
err_out:
	dev_fill_forward_path_release(stack);

	return -1;
}

static bool nft_flowtable_find_dev(const struct net_device *dev,
				   struct nft_flowtable *ft)
{
	struct nft_hook *hook;
	bool found = false;

	list_for_each_entry_rcu(hook, &ft->hook_list, list) {
		if (!nft_hook_find_ops_rcu(hook, dev))
			continue;

		found = true;
		break;
	}

	return found;
}

static int nft_dev_forward_path(const struct nft_pktinfo *pkt,
				struct nf_flow_route *route,
				const struct nf_conn *ct,
				enum ip_conntrack_dir dir,
				struct nft_flowtable *ft,
				u32 skb_prio)
{
	const struct dst_entry *dst = route->tuple[dir].dst;
	const void *daddr = &ct->tuplehash[!dir].tuple.src.u3;
	u32 orig_ifindex = dst->dev->ifindex;
	struct net_device_path_stack stack;
	struct nft_forward_info info = {};
	unsigned char ha[ETH_ALEN];
	struct flowi fl;
	int i;

	nft_flow_build_ct_fl(ct, dir, pkt->skb->mark, &fl);
	if (nft_dev_fill_forward_path(dst, daddr, pkt->ethertype, &fl, ha,
				      &stack) < 0)
		return -ENOENT;

	/* Two-stage resolution: resolve physical WAN nexthop ND/ARP & VLAN/PPPoE
	 * stack using the outer tunnel dst returned by Stage 1.
	 */
	if (stack.num_paths == 1 && stack.path[0].type == DEV_PATH_TUN &&
	    stack.path[0].tun.l3_proto != NFPROTO_UNSPEC) {
		struct net_device_path tun_path = stack.path[0];
		struct dst_entry *tun_dst = tun_path.tun.dst;
		const void *tun_daddr;
		__be16 tun_ethertype;

		if (!tun_dst)
			return -ENOENT;

		struct flowi tun_fl = {};

		if (tun_path.tun.l3_proto == NFPROTO_IPV6) {
			tun_ethertype = htons(ETH_P_IPV6);
			tun_daddr = &tun_path.tun.dst_v6;
			tun_fl.u.ip6.saddr = tun_path.tun.src_v6;
			tun_fl.u.ip6.daddr = tun_path.tun.dst_v6;
			tun_fl.u.ip6.flowi6_proto = tun_path.tun.inner_proto;
			tun_fl.u.ip6.flowi6_mark = pkt->skb->mark;
		} else {
			tun_ethertype = htons(ETH_P_IP);
			tun_daddr = &tun_path.tun.dst_v4;
			tun_fl.u.ip4.saddr = tun_path.tun.src_v4.s_addr;
			tun_fl.u.ip4.daddr = tun_path.tun.dst_v4.s_addr;
			tun_fl.u.ip4.flowi4_proto = tun_path.tun.inner_proto;
			tun_fl.u.ip4.flowi4_mark = pkt->skb->mark;
		}

		if (nft_dev_fill_forward_path(tun_dst, tun_daddr, tun_ethertype,
					      &tun_fl, ha, &stack) < 0 ||
		    nft_dev_path_info(&stack, &info, ha, ft, skb_prio) < 0) {
			dst_release(tun_dst);
			return -ENOENT;
		}

		if (info.num_tuns || info.tun_dst) {
			if (info.tun_dst)
				dst_release(info.tun_dst);
			dst_release(tun_dst);
			return -ENOENT;
		}

		info.tun_dst = tun_dst;
		info.num_tuns = 1;
		info.needs_gso_segment = true;
		info.out_tun.src_v6 = tun_path.tun.src_v6;
		info.out_tun.dst_v6 = tun_path.tun.dst_v6;
		info.out_tun.label = tun_path.tun.label;
		info.out_tun.gre_key = tun_path.tun.gre_key;
		info.out_tun.gre_flags = tun_path.tun.gre_flags;
		info.out_tun.l3_proto = tun_path.tun.l3_proto;
		info.out_tun.inner_proto = tun_path.tun.inner_proto;
		info.out_tun.tos = tun_path.tun.tos;
		info.out_tun.ttl = tun_path.tun.ttl;
		info.out_tun.active = 1;

		info.in_tun.src_v6 = tun_path.tun.dst_v6;
		info.in_tun.dst_v6 = tun_path.tun.src_v6;
		info.in_tun.key = tun_path.tun.in_gre_key;
		info.in_tun.flags = tun_path.tun.in_gre_flags;
		info.in_tun.l3_proto = tun_path.tun.l3_proto;
		info.in_tun.inner_proto = tun_path.tun.inner_proto;

		if (nft_is_valid_ether_device(info.dev) &&
		    !is_zero_ether_addr(info.h_dest))
			info.xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;
	} else if (nft_dev_path_info(&stack, &info, ha, ft, skb_prio) < 0) {
		return -ENOENT;
	}

	route->tuple[!dir].in.ifindex = info.dev->ifindex;
	route->tuple[dir].out.ifindex = info.dev->ifindex;
	route->tuple[dir].out.hw_ifindex = orig_ifindex;

	for (i = 0; i < info.num_encaps; i++) {
		route->tuple[!dir].in.encap[i].id = info.encap[i].id;
		route->tuple[!dir].in.encap[i].proto = info.encap[i].proto;
		route->tuple[!dir].in.encap_pcp[i] = info.encap_pcp[i];
	}

	if (info.num_tuns) {
		route->tuple[!dir].in.tun = info.in_tun;
		route->tuple[!dir].in.num_tuns = info.num_tuns;
		route->tuple[dir].out.tun = info.out_tun;
	}

	if (info.tun_dst) {
		struct dst_entry *inner_dst = route->tuple[dir].dst;

		switch (inner_dst->ops->family) {
		case AF_INET:
			route->tuple[dir].out.tun_inner_mtu =
				ip_dst_mtu_maybe_forward(inner_dst, true);
			break;
		case AF_INET6:
			route->tuple[dir].out.tun_inner_mtu =
				ip6_dst_mtu_maybe_forward(inner_dst, true);
			break;
		default:
			route->tuple[dir].out.tun_inner_mtu =
				dst_mtu(inner_dst);
			break;
		}
		dst_release(inner_dst);
		route->tuple[dir].dst = info.tun_dst;
	}

	route->tuple[!dir].in.num_encaps = info.num_encaps;
	route->tuple[!dir].in.ingress_vlans = info.ingress_vlans;

	if (info.xmit_type == FLOW_OFFLOAD_XMIT_DIRECT) {
		memcpy(route->tuple[dir].out.h_source, info.h_source, ETH_ALEN);
		memcpy(route->tuple[dir].out.h_dest, info.h_dest, ETH_ALEN);
		route->tuple[dir].xmit_type = info.xmit_type;
	} else if (info.xmit_type == FLOW_OFFLOAD_XMIT_XFRM) {
		route->tuple[dir].xmit_type = FLOW_OFFLOAD_XMIT_XFRM;
	}
	route->tuple[dir].out.needs_gso_segment = info.needs_gso_segment;

	return 0;
}

int nft_flow_route(const struct nft_pktinfo *pkt, const struct nf_conn *ct,
		   struct nf_flow_route *route, enum ip_conntrack_dir dir,
		   struct nft_flowtable *ft)
{
	struct dst_entry *this_dst = skb_dst(pkt->skb);
	struct dst_entry *other_dst = NULL;
	struct flowi fl;

	memset(&fl, 0, sizeof(fl));
	switch (nft_pf(pkt)) {
	case NFPROTO_IPV4:
		fl.u.ip4.daddr = ct->tuplehash[dir].tuple.src.u3.ip;
		fl.u.ip4.saddr = ct->tuplehash[!dir].tuple.src.u3.ip;
		fl.u.ip4.flowi4_oif = nft_in(pkt)->ifindex;
		fl.u.ip4.flowi4_iif = this_dst->dev->ifindex;
		fl.u.ip4.flowi4_dscp = ip4h_dscp(ip_hdr(pkt->skb));
		fl.u.ip4.flowi4_mark = pkt->skb->mark;
		fl.u.ip4.flowi4_flags = FLOWI_FLAG_ANYSRC;
		break;
	case NFPROTO_IPV6:
		fl.u.ip6.daddr = ct->tuplehash[dir].tuple.src.u3.in6;
		fl.u.ip6.saddr = ct->tuplehash[!dir].tuple.src.u3.in6;
		fl.u.ip6.flowi6_oif = nft_in(pkt)->ifindex;
		fl.u.ip6.flowi6_iif = this_dst->dev->ifindex;
		fl.u.ip6.flowlabel = ip6_flowinfo(ipv6_hdr(pkt->skb));
		fl.u.ip6.flowi6_mark = pkt->skb->mark;
		fl.u.ip6.flowi6_flags = FLOWI_FLAG_ANYSRC;
		break;
	}

	if (!dst_hold_safe(this_dst))
		return -ENOENT;

	nf_route(nft_net(pkt), &other_dst, &fl, false, nft_pf(pkt));
	if (!other_dst) {
		dst_release(this_dst);
		return -ENOENT;
	}

	nft_default_forward_path(route, this_dst, dir);
	nft_default_forward_path(route, other_dst, !dir);

	if (route->tuple[dir].xmit_type	== FLOW_OFFLOAD_XMIT_NEIGH &&
	    nft_dev_forward_path(pkt, route, ct, dir, ft,
				 pkt->skb->priority) < 0)
		goto err_dst_release;

	if (route->tuple[!dir].xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
	    nft_dev_forward_path(pkt, route, ct, !dir, ft, 0) < 0)
		goto err_dst_release;

	return 0;

err_dst_release:
	dst_release(route->tuple[dir].dst);
	dst_release(route->tuple[!dir].dst);
	return -ENOENT;
}
EXPORT_SYMBOL_GPL(nft_flow_route);
