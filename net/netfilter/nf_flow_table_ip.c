// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/rhashtable.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netdevice.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <net/gre.h>
#include <net/gso.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/ip6_route.h>
#include <net/ip6_tunnel.h>
#include <net/neighbour.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/netfilter/nf_conntrack_acct.h>
/* For layer 4 checksum field offset. */
#include <linux/tcp.h>
#include <linux/udp.h>

static int nf_flow_state_check(struct flow_offload *flow, int proto,
			       struct sk_buff *skb, unsigned int thoff)
{
	struct tcphdr *tcph;

	if (proto != IPPROTO_TCP)
		return 0;

	tcph = (void *)(skb_network_header(skb) + thoff);
	if (tcph->syn && test_bit(NF_FLOW_CLOSING, &flow->flags)) {
		flow_offload_teardown(flow);
		return -1;
	}

	if ((tcph->fin || tcph->rst) &&
	    !test_bit(NF_FLOW_CLOSING, &flow->flags))
		set_bit(NF_FLOW_CLOSING, &flow->flags);

	return 0;
}

static void nf_flow_nat_ip_tcp(struct sk_buff *skb, unsigned int thoff,
			       __be32 addr, __be32 new_addr)
{
	struct tcphdr *tcph;

	tcph = (void *)(skb_network_header(skb) + thoff);
	inet_proto_csum_replace4(&tcph->check, skb, addr, new_addr, true);
}

static void nf_flow_nat_ip_udp(struct sk_buff *skb, unsigned int thoff,
			       __be32 addr, __be32 new_addr)
{
	struct udphdr *udph;

	udph = (void *)(skb_network_header(skb) + thoff);
	if (udph->check || skb->ip_summed == CHECKSUM_PARTIAL) {
		inet_proto_csum_replace4(&udph->check, skb, addr,
					 new_addr, true);
		if (!udph->check)
			udph->check = CSUM_MANGLED_0;
	}
}

static void nf_flow_nat_ip_l4proto(struct sk_buff *skb, struct iphdr *iph,
				   unsigned int thoff, __be32 addr,
				   __be32 new_addr)
{
	switch (iph->protocol) {
	case IPPROTO_TCP:
		nf_flow_nat_ip_tcp(skb, thoff, addr, new_addr);
		break;
	case IPPROTO_UDP:
		nf_flow_nat_ip_udp(skb, thoff, addr, new_addr);
		break;
	}
}

static void nf_flow_snat_ip(const struct flow_offload *flow,
			    struct sk_buff *skb, struct iphdr *iph,
			    unsigned int thoff, enum flow_offload_tuple_dir dir)
{
	__be32 addr, new_addr;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = iph->saddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_v4.s_addr;
		iph->saddr = new_addr;
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = iph->daddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_v4.s_addr;
		iph->daddr = new_addr;
		break;
	}
	csum_replace4(&iph->check, addr, new_addr);

	nf_flow_nat_ip_l4proto(skb, iph, thoff, addr, new_addr);
}

static void nf_flow_dnat_ip(const struct flow_offload *flow,
			    struct sk_buff *skb, struct iphdr *iph,
			    unsigned int thoff, enum flow_offload_tuple_dir dir)
{
	__be32 addr, new_addr;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = iph->daddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_v4.s_addr;
		iph->daddr = new_addr;
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = iph->saddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_v4.s_addr;
		iph->saddr = new_addr;
		break;
	}
	csum_replace4(&iph->check, addr, new_addr);

	nf_flow_nat_ip_l4proto(skb, iph, thoff, addr, new_addr);
}

static void nf_flow_nat_ip(const struct flow_offload *flow, struct sk_buff *skb,
			  unsigned int thoff, enum flow_offload_tuple_dir dir,
			  struct iphdr *iph)
{
	if (test_bit(NF_FLOW_SNAT, &flow->flags)) {
		nf_flow_snat_port(flow, skb, thoff, iph->protocol, dir);
		nf_flow_snat_ip(flow, skb, iph, thoff, dir);
	}
	if (test_bit(NF_FLOW_DNAT, &flow->flags)) {
		nf_flow_dnat_port(flow, skb, thoff, iph->protocol, dir);
		nf_flow_dnat_ip(flow, skb, iph, thoff, dir);
	}
}

static bool ip_has_options(unsigned int thoff)
{
	return thoff != sizeof(struct iphdr);
}

struct nf_flowtable_ctx {
	const struct net_device	*in;
	__be16			ether_type;
	__be16			orig_ether_type;
	u32			offset;
	u32			hdrsize;
	struct {
		struct flow_offload_tunnel key;
		u32 hdr_size;
	} tun;
};

static void nf_flow_tuple_encap(struct nf_flowtable_ctx *ctx,
				struct sk_buff *skb,
				struct flow_offload_tuple *tuple)
{
	const struct vlan_hdr *vhdr;
	const struct pppoe_hdr *phdr;
	__be16 proto = skb->protocol;
	u32 off = 0;
	int i = 0;

	if (skb_vlan_tag_present(skb)) {
		tuple->encap[i].id = skb_vlan_tag_get_id(skb);
		tuple->encap[i].proto = skb->vlan_proto;
		i++;
	}
	while (i < NF_FLOW_TABLE_ENCAP_MAX) {
		if (proto == htons(ETH_P_8021Q) ||
		    proto == htons(ETH_P_8021AD)) {
			if (!pskb_may_pull(skb, off + VLAN_HLEN))
				break;
			vhdr = (const struct vlan_hdr *)(skb_network_header(skb) + off);
			tuple->encap[i].id = ntohs(vhdr->h_vlan_TCI) & VLAN_VID_MASK;
			tuple->encap[i].proto = proto;
			proto = vhdr->h_vlan_encapsulated_proto;
			off += VLAN_HLEN;
			i++;
		} else if (proto == htons(ETH_P_PPP_SES)) {
			if (!pskb_may_pull(skb, off + PPPOE_SES_HLEN))
				break;
			phdr = (const struct pppoe_hdr *)(skb_network_header(skb) + off);
			tuple->encap[i].id = ntohs(phdr->sid);
			tuple->encap[i].proto = proto;
			i++;
			break;
		} else {
			break;
		}
	}

	if (ctx->tun.hdr_size)
		tuple->tun = ctx->tun.key;
}

static int nf_flow_tuple_ip(struct nf_flowtable_ctx *ctx, struct sk_buff *skb,
			    struct flow_offload_tuple *tuple)
{
	struct flow_ports *ports;
	unsigned int thoff;
	struct iphdr *iph;
	u8 ipproto;

	if (!pskb_may_pull(skb, sizeof(*iph) + ctx->offset))
		return -1;

	iph = (struct iphdr *)(skb_network_header(skb) + ctx->offset);
	thoff = (iph->ihl * 4);

	if (ip_is_fragment(iph) ||
	    unlikely(ip_has_options(thoff)))
		return -1;

	thoff += ctx->offset;

	ipproto = iph->protocol;
	switch (ipproto) {
	case IPPROTO_TCP:
		ctx->hdrsize = sizeof(struct tcphdr);
		break;
	case IPPROTO_UDP:
		ctx->hdrsize = sizeof(struct udphdr);
		break;
#ifdef CONFIG_NF_CT_PROTO_GRE
	case IPPROTO_GRE:
		ctx->hdrsize = sizeof(struct gre_base_hdr);
		break;
#endif
	default:
		return -1;
	}

	if (iph->ttl <= 1)
		return -1;

	if (!pskb_may_pull(skb, thoff + ctx->hdrsize))
		return -1;

	switch (ipproto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		ports = (struct flow_ports *)(skb_network_header(skb) + thoff);
		tuple->src_port		= ports->source;
		tuple->dst_port		= ports->dest;
		break;
	case IPPROTO_GRE: {
		struct gre_base_hdr *greh;

		greh = (struct gre_base_hdr *)(skb_network_header(skb) + thoff);
		if ((greh->flags & GRE_VERSION) != GRE_VERSION_0)
			return -1;
		break;
	}
	}

	iph = (struct iphdr *)(skb_network_header(skb) + ctx->offset);

	tuple->src_v4.s_addr	= iph->saddr;
	tuple->dst_v4.s_addr	= iph->daddr;
	tuple->l3proto		= AF_INET;
	tuple->l4proto		= ipproto;
	tuple->iifidx		= ctx->in->ifindex;
	nf_flow_tuple_encap(ctx, skb, tuple);

	return 0;
}

/* Based on ip_exceeds_mtu(). */
static bool nf_flow_exceeds_mtu(const struct sk_buff *skb, unsigned int mtu)
{
	if (skb->len <= mtu)
		return false;

	if (skb_is_gso(skb) && skb_gso_validate_network_len(skb, mtu))
		return false;

	return true;
}

static unsigned int nf_flow_xmit_xfrm(struct sk_buff *skb,
				      const struct nf_hook_state *state,
				      struct dst_entry *dst)
{
	skb_orphan(skb);
	skb_dst_drop(skb);
	skb_dst_set_noref(skb, dst);
	dst_output(state->net, state->sk, skb);
	return NF_STOLEN;
}

static bool nf_flow_gre_tunnel_proto(struct nf_flowtable_ctx *ctx,
				     struct sk_buff *skb, u32 ip_hlen,
				     __be16 *inner_ether_type,
				     __be16 *gre_flags, __be32 *gre_key,
				     u32 *gre_hlen)
{
	const struct gre_base_hdr *greh;
	u32 hlen = sizeof(*greh);

	if (!pskb_may_pull(skb, ctx->offset + ip_hlen + hlen))
		return false;

	greh = (const struct gre_base_hdr *)(skb_network_header(skb) +
					     ctx->offset + ip_hlen);
	if (greh->flags & ~GRE_KEY)
		return false;
	if (greh->protocol != htons(ETH_P_IP) &&
	    greh->protocol != htons(ETH_P_IPV6))
		return false;

	*inner_ether_type = greh->protocol;
	*gre_flags = greh->flags;
	*gre_key = 0;

	if (greh->flags & GRE_KEY) {
		hlen += sizeof(__be32);
		if (!pskb_may_pull(skb, ctx->offset + ip_hlen + hlen))
			return false;
		greh = (const struct gre_base_hdr *)(skb_network_header(skb) +
						     ctx->offset + ip_hlen);
		*gre_key = *((const __be32 *)(greh + 1));
	}

	*gre_hlen = hlen;
	return true;
}

static bool nf_flow_ip4_tunnel_proto(struct nf_flowtable_ctx *ctx,
				     struct sk_buff *skb)
{
	struct iphdr *iph;
	u16 size;

	if (!pskb_may_pull(skb, sizeof(*iph) + ctx->offset))
		return false;

	iph = (struct iphdr *)(skb_network_header(skb) + ctx->offset);
	if (iph->ihl < 5)
		return false;

	size = iph->ihl << 2;
	if (ip_is_fragment(iph) || unlikely(ip_has_options(size)))
		return false;

	if (iph->ttl <= 1)
		return false;

	switch (iph->protocol) {
	case IPPROTO_IPIP:
		ctx->tun.key.src_v4.s_addr = iph->saddr;
		ctx->tun.key.dst_v4.s_addr = iph->daddr;
		ctx->tun.key.l3_proto = NFPROTO_IPV4;
		ctx->tun.key.inner_proto = IPPROTO_IPIP;
		ctx->tun.hdr_size = size;
		ctx->offset += size;
		ctx->ether_type = htons(ETH_P_IP);
		break;
	case IPPROTO_IPV6:
		ctx->tun.key.src_v4.s_addr = iph->saddr;
		ctx->tun.key.dst_v4.s_addr = iph->daddr;
		ctx->tun.key.l3_proto = NFPROTO_IPV4;
		ctx->tun.key.inner_proto = IPPROTO_IPV6;
		ctx->tun.hdr_size = size;
		ctx->offset += size;
		ctx->ether_type = htons(ETH_P_IPV6);
		break;
	case IPPROTO_GRE: {
		__be16 inner_type, gflags;
		__be32 gkey;
		u32 ghlen;

		if (nf_flow_gre_tunnel_proto(ctx, skb, size, &inner_type,
					     &gflags, &gkey, &ghlen)) {
			iph = (struct iphdr *)(skb_network_header(skb) +
					       ctx->offset);
			ctx->tun.key.src_v4.s_addr = iph->saddr;
			ctx->tun.key.dst_v4.s_addr = iph->daddr;
			ctx->tun.key.key = gkey;
			ctx->tun.key.flags = gflags;
			ctx->tun.key.l3_proto = NFPROTO_IPV4;
			ctx->tun.key.inner_proto = IPPROTO_GRE;
			ctx->tun.hdr_size = size + ghlen;
			ctx->offset += ctx->tun.hdr_size;
			ctx->ether_type = inner_type;
		}
		break;
	}
	default:
		break;
	}

	return true;
}

static bool nf_flow_ip6_tunnel_proto(struct nf_flowtable_ctx *ctx,
				     struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_IPV6)
	struct ipv6hdr *ip6h;

	if (!pskb_may_pull(skb, sizeof(*ip6h) + ctx->offset))
		return false;

	ip6h = (struct ipv6hdr *)(skb_network_header(skb) + ctx->offset);
	if (ip6h->hop_limit <= 1)
		return false;

	switch (ip6h->nexthdr) {
	case IPPROTO_IPIP:
		ctx->tun.key.src_v6 = ip6h->saddr;
		ctx->tun.key.dst_v6 = ip6h->daddr;
		ctx->tun.key.l3_proto = NFPROTO_IPV6;
		ctx->tun.key.inner_proto = IPPROTO_IPIP;
		ctx->tun.hdr_size = sizeof(*ip6h);
		ctx->offset += sizeof(*ip6h);
		ctx->ether_type = htons(ETH_P_IP);
		return true;
	case IPPROTO_IPV6:
		ctx->tun.key.src_v6 = ip6h->saddr;
		ctx->tun.key.dst_v6 = ip6h->daddr;
		ctx->tun.key.l3_proto = NFPROTO_IPV6;
		ctx->tun.key.inner_proto = IPPROTO_IPV6;
		ctx->tun.hdr_size = sizeof(*ip6h);
		ctx->offset += sizeof(*ip6h);
		ctx->ether_type = htons(ETH_P_IPV6);
		return true;
	case IPPROTO_GRE: {
		__be16 inner_type, gflags;
		__be32 gkey;
		u32 ghlen;

		if (nf_flow_gre_tunnel_proto(ctx, skb, sizeof(*ip6h),
					     &inner_type, &gflags, &gkey,
					     &ghlen)) {
			ip6h = (struct ipv6hdr *)(skb_network_header(skb) +
						  ctx->offset);
			ctx->tun.key.src_v6 = ip6h->saddr;
			ctx->tun.key.dst_v6 = ip6h->daddr;
			ctx->tun.key.key = gkey;
			ctx->tun.key.flags = gflags;
			ctx->tun.key.l3_proto = NFPROTO_IPV6;
			ctx->tun.key.inner_proto = IPPROTO_GRE;
			ctx->tun.hdr_size = sizeof(*ip6h) + ghlen;
			ctx->offset += ctx->tun.hdr_size;
			ctx->ether_type = inner_type;
		}
		return true;
	}
	default:
		if (ipv6_ext_hdr(ip6h->nexthdr))
			return false;
		return true;
	}
#else
	return false;
#endif /* IS_ENABLED(CONFIG_IPV6) */
}

static void nf_flow_ip_tunnel_pop(struct nf_flowtable_ctx *ctx,
				  struct sk_buff *skb)
{
	if (!ctx->tun.hdr_size)
		return;

	skb_pull_rcsum(skb, ctx->tun.hdr_size);
	skb_reset_network_header(skb);
	skb_reset_transport_header(skb);
	skb->protocol = ctx->ether_type;
}

static bool nf_flow_skb_encap_protocol(struct nf_flowtable_ctx *ctx,
				       struct sk_buff *skb)
{
	const struct vlan_hdr *vhdr;
	__be16 ether_type = skb->protocol;
	int encaps = skb_vlan_tag_present(skb) ? 1 : 0;

	while (encaps < NF_FLOW_TABLE_ENCAP_MAX &&
	       (ether_type == htons(ETH_P_8021Q) ||
		ether_type == htons(ETH_P_8021AD))) {
		if (!pskb_may_pull(skb, ctx->offset + VLAN_HLEN))
			return false;

		vhdr = (const struct vlan_hdr *)(skb_network_header(skb) +
						 ctx->offset);
		ether_type = vhdr->h_vlan_encapsulated_proto;
		ctx->offset += VLAN_HLEN;
		encaps++;
	}

	if (ether_type == htons(ETH_P_PPP_SES)) {
		if (encaps >= NF_FLOW_TABLE_ENCAP_MAX ||
		    !nf_flow_pppoe_proto_off(skb, ctx->offset, &ether_type))
			return false;

		ctx->offset += PPPOE_SES_HLEN;
		encaps++;
	}

	ctx->ether_type = ether_type;
	ctx->orig_ether_type = ether_type;
	switch (ctx->ether_type) {
	case htons(ETH_P_IP):
		return nf_flow_ip4_tunnel_proto(ctx, skb);
	case htons(ETH_P_IPV6):
		return nf_flow_ip6_tunnel_proto(ctx, skb);
	default:
		return false;
	}
}

static void nf_flow_encap_pop(struct nf_flowtable_ctx *ctx,
			      struct sk_buff *skb,
			      struct flow_offload_tuple_rhash *tuplehash)
{
	struct vlan_hdr *vlan_hdr;
	int i;

	for (i = 0; i < tuplehash->tuple.encap_num; i++) {
		if (skb_vlan_tag_present(skb)) {
			__vlan_hwaccel_clear_tag(skb);
			continue;
		}
		switch (skb->protocol) {
		case htons(ETH_P_8021Q):
		case htons(ETH_P_8021AD):
			vlan_hdr = (struct vlan_hdr *)skb->data;
			skb_pull_rcsum(skb, VLAN_HLEN);
			vlan_set_encap_proto(skb, vlan_hdr);
			skb_reset_network_header(skb);
			break;
		case htons(ETH_P_PPP_SES):
			skb->protocol = __nf_flow_pppoe_proto(skb);
			skb_pull_rcsum(skb, PPPOE_SES_HLEN);
			skb_reset_network_header(skb);
			break;
		}
	}

	if (skb->protocol == htons(ETH_P_IP) ||
	    skb->protocol == htons(ETH_P_IPV6))
		nf_flow_ip_tunnel_pop(ctx, skb);
}

static struct flow_offload_tuple_rhash *
nf_flow_offload_lookup(struct nf_flowtable_ctx *ctx,
		       struct nf_flowtable *flow_table, struct sk_buff *skb)
{
	struct flow_offload_tuple tuple;

	memset(&tuple, 0, offsetof(struct flow_offload_tuple, __hash));
	if (nf_flow_tuple_ip(ctx, skb, &tuple) < 0)
		return NULL;

	return flow_offload_lookup(flow_table, &tuple);
}

static int nf_flow_offload_forward(struct nf_flowtable_ctx *ctx,
				   struct nf_flowtable *flow_table,
				   struct flow_offload_tuple_rhash *tuplehash,
				   struct sk_buff *skb)
{
	enum flow_offload_tuple_dir dir;
	struct flow_offload *flow;
	unsigned int thoff, mtu;
	struct iphdr *iph;

	dir = tuplehash->tuple.dir;
	flow = container_of(tuplehash, struct flow_offload, tuplehash[dir]);

	mtu = tuplehash->tuple.mtu + ctx->offset;
	if (unlikely(nf_flow_exceeds_mtu(skb, mtu)))
		return 0;

	iph = (struct iphdr *)(skb_network_header(skb) + ctx->offset);
	thoff = (iph->ihl * 4) + ctx->offset;
	if (nf_flow_state_check(flow, iph->protocol, skb, thoff))
		return 0;

	if (!nf_flow_dst_check(&tuplehash->tuple)) {
		flow_offload_teardown(flow);
		return 0;
	}

	if (skb_ensure_writable(skb, thoff + ctx->hdrsize))
		return -1;

	flow_offload_refresh(flow_table, flow, false);

	nf_flow_encap_pop(ctx, skb, tuplehash);
	thoff -= ctx->offset;
	skb_set_transport_header(skb, thoff);

	iph = ip_hdr(skb);
	nf_flow_nat_ip(flow, skb, thoff, dir, iph);

	ip_decrease_ttl(iph);
	skb_clear_tstamp(skb);

	if (flow_table->flags & NF_FLOWTABLE_COUNTER)
		nf_ct_acct_update(flow->ct, tuplehash->tuple.dir, skb->len);
	nf_flow_clients_account(flow, dir, skb->len, false);
	nf_flow_sqm_account(flow, dir, 1, skb->len, false);
	nf_flow_sqm_stamp_skb(flow, dir, skb);
	/* Sending through the upper device counts there, receiving does not. */
	if (tuplehash->tuple.encap_num || tuplehash->tuple.tun_num)
		nf_flow_encap_rx_acct(flow, dir, 1, skb->len);
	if (unlikely(tuplehash->tuple.out_tun.active))
		nf_flow_encap_tx_acct(flow, dir, 1, skb->len);

	return 1;
}

/* Similar to skb_vlan_push. */
static int nf_flow_vlan_push(struct sk_buff *skb, __be16 proto, u16 id,
			     u32 needed_headroom)
{
	if (skb_vlan_tag_present(skb)) {
		struct vlan_hdr *vhdr;

		if (skb_cow_head(skb, needed_headroom + VLAN_HLEN))
			return -1;

		__skb_push(skb, VLAN_HLEN);
		if (skb_mac_header_was_set(skb))
			skb->mac_header -= VLAN_HLEN;

		vhdr = (struct vlan_hdr *)skb->data;
		skb->network_header -= VLAN_HLEN;
		vhdr->h_vlan_TCI = htons(skb_vlan_tag_get(skb));
		vhdr->h_vlan_encapsulated_proto = skb->protocol;
		skb->protocol = skb->vlan_proto;
		skb_postpush_rcsum(skb, skb->data, VLAN_HLEN);
	}
	__vlan_hwaccel_put_tag(skb, proto, id);

	return 0;
}

static int nf_flow_pppoe_push(struct sk_buff *skb, u16 id,
			      u32 needed_headroom)
{
	int data_len = skb->len + sizeof(__be16);
	struct ppp_hdr {
		struct pppoe_hdr hdr;
		__be16 proto;
	} *ph;
	__be16 proto;

	if (skb_cow_head(skb, needed_headroom + PPPOE_SES_HLEN))
		return -1;

	switch (skb->protocol) {
	case htons(ETH_P_IP):
		proto = htons(PPP_IP);
		break;
	case htons(ETH_P_IPV6):
		proto = htons(PPP_IPV6);
		break;
	default:
		return -1;
	}

	__skb_push(skb, PPPOE_SES_HLEN);
	skb_reset_network_header(skb);

	ph = (struct ppp_hdr *)(skb->data);
	ph->hdr.ver	= 1;
	ph->hdr.type	= 1;
	ph->hdr.code	= 0;
	ph->hdr.sid	= htons(id);
	ph->hdr.length	= htons(data_len);
	ph->proto	= proto;
	skb->protocol	= htons(ETH_P_PPP_SES);

	return 0;
}

static void nf_flow_gre_push(struct sk_buff *skb,
			     const struct flow_offload_out_tunnel *out_tun,
			     __be16 inner_proto)
{
	IP_TUNNEL_DECLARE_FLAGS(tflags) = { };
	int ghlen = 4;

	if (out_tun->gre_flags & GRE_KEY) {
		__set_bit(IP_TUNNEL_KEY_BIT, tflags);
		ghlen = 8;
	}
	gre_build_header(skb, ghlen, tflags, inner_proto, out_tun->gre_key, 0);
}

static int nf_flow_tunnel_v4_encap_push(struct net *net, struct sk_buff *skb,
					const struct flow_offload_out_tunnel *out_tun,
					struct dst_entry *dst, __be16 inner_proto,
					__be32 *ip_daddr)
{
	u32 headroom = sizeof(struct iphdr);
	__be16 frag_off = htons(IP_DF);
	struct iphdr *iph;
	int err;

	if (inner_proto == htons(ETH_P_IP)) {
		iph = ip_hdr(skb);
		if (out_tun->inner_proto == IPPROTO_IPIP)
			frag_off = (dst && ip_mtu_locked(dst)) ? 0 :
				   (iph->frag_off & htons(IP_DF));
	}

	if (out_tun->inner_proto == IPPROTO_GRE) {
		headroom += (out_tun->gre_flags & GRE_KEY) ? 8 : 4;
		err = iptunnel_handle_offloads(skb, SKB_GSO_GRE);
	} else {
		err = iptunnel_handle_offloads(skb, SKB_GSO_IPXIP4);
		if (!err)
			skb_set_inner_ipproto(skb, out_tun->inner_proto);
	}
	if (err)
		return err;

	if (dst && dst->dev)
		headroom += LL_RESERVED_SPACE(dst->dev) + dst->header_len;
	err = skb_cow_head(skb, headroom);
	if (err)
		return err;

	{
		u32 saved_mark = skb->mark;
		u32 saved_prio = skb->priority;

		skb_scrub_packet(skb, false);
		skb->mark = saved_mark;
		skb->priority = saved_prio;
	}
	skb_clear_hash_if_not_l4(skb);

	if (out_tun->inner_proto == IPPROTO_GRE)
		nf_flow_gre_push(skb, out_tun, inner_proto);

	skb_push(skb, sizeof(*iph));
	skb_reset_network_header(skb);

	iph = ip_hdr(skb);
	iph->version	= 4;
	iph->ihl	= sizeof(*iph) >> 2;
	iph->tos	= out_tun->tos;
	iph->tot_len	= htons(skb->len);
	iph->frag_off	= frag_off;
	iph->ttl	= out_tun->ttl;
	iph->protocol	= out_tun->inner_proto;
	iph->saddr	= out_tun->src_v4.s_addr;
	iph->daddr	= out_tun->dst_v4.s_addr;
	__ip_select_ident(net, iph, skb_shinfo(skb)->gso_segs ?: 1);
	ip_send_check(iph);
	skb->protocol	= htons(ETH_P_IP);

	*ip_daddr = out_tun->dst_v4.s_addr;
	return 0;
}

static int nf_flow_tunnel_v6_encap_push(struct sk_buff *skb,
					const struct flow_offload_out_tunnel *out_tun,
					struct dst_entry *dst, __be16 inner_proto,
					const struct in6_addr **ip6_daddr)
{
	u32 headroom = sizeof(struct ipv6hdr);
	struct ipv6hdr *ip6h;
	int err;

	if (out_tun->inner_proto == IPPROTO_GRE) {
		headroom += (out_tun->gre_flags & GRE_KEY) ? 8 : 4;
		err = iptunnel_handle_offloads(skb, SKB_GSO_GRE);
	} else {
		err = iptunnel_handle_offloads(skb, SKB_GSO_IPXIP6);
		if (!err)
			skb_set_inner_ipproto(skb, out_tun->inner_proto);
	}
	if (err)
		return err;

	if (dst && dst->dev)
		headroom += LL_RESERVED_SPACE(dst->dev) + dst->header_len;
	err = skb_cow_head(skb, headroom);
	if (err)
		return err;

	{
		u32 saved_mark = skb->mark;
		u32 saved_prio = skb->priority;

		skb_scrub_packet(skb, false);
		skb->mark = saved_mark;
		skb->priority = saved_prio;
	}
	skb_clear_hash_if_not_l4(skb);

	if (out_tun->inner_proto == IPPROTO_GRE)
		nf_flow_gre_push(skb, out_tun, inner_proto);

	skb_push(skb, sizeof(*ip6h));
	skb_reset_network_header(skb);

	ip6h = ipv6_hdr(skb);
	*(__be32 *)ip6h = out_tun->flow_word;
	ip6h->payload_len = htons(skb->len - sizeof(*ip6h));
	ip6h->nexthdr = out_tun->inner_proto;
	ip6h->hop_limit = out_tun->ttl;
	ip6h->saddr = out_tun->src_v6;
	ip6h->daddr = out_tun->dst_v6;
	IP6CB(skb)->nhoff = offsetof(struct ipv6hdr, nexthdr);
	skb->protocol = htons(ETH_P_IPV6);

	*ip6_daddr = &out_tun->dst_v6;
	return 0;
}

static int nf_flow_encap_push(struct sk_buff *skb,
			      struct flow_offload_tuple *tuple,
			      struct net_device *outdev)
{
	u32 needed_headroom = LL_RESERVED_SPACE(outdev);
	int i;

	for (i = tuple->encap_num - 1; i >= 0; i--) {
		switch (tuple->encap[i].proto) {
		case htons(ETH_P_8021Q):
		case htons(ETH_P_8021AD): {
			u16 tci = (tuple->encap[i].id & VLAN_VID_MASK) |
				  (((u16)(tuple->encap_pcp[i] & 0x7U)) <<
				   VLAN_PRIO_SHIFT);

			if (nf_flow_vlan_push(skb, tuple->encap[i].proto,
					      tci, needed_headroom) < 0)
				return -1;
			break;
		}
		case htons(ETH_P_PPP_SES):
			if (nf_flow_pppoe_push(skb, tuple->encap[i].id,
					       needed_headroom) < 0)
				return -1;
			break;
		}
	}

	return 0;
}

struct nf_flow_xmit {
	const void		*dest;
	const void		*source;
	struct net_device	*outdev;
	struct flow_offload_tuple *tuple;
	bool			needs_gso_segment;
};

static void __nf_flow_queue_xmit(struct net *net, struct sk_buff *skb,
				 struct nf_flow_xmit *xmit)
{
	struct net_device *dev = xmit->outdev;
	unsigned int hh_len = LL_RESERVED_SPACE(dev);

	if (dev->header_ops) {
		if (unlikely(skb_cow_head(skb, hh_len))) {
			kfree_skb(skb);
			return;
		}
		skb->dev = dev;
		dev_hard_header(skb, dev, ntohs(skb->protocol),
				xmit->dest, xmit->source, skb->len);
		skb_reset_mac_header(skb);
	} else {
		if (unlikely(skb_vlan_tag_present(skb)))
			__vlan_hwaccel_clear_tag(skb);
		skb_reset_mac_header(skb);
		skb_reset_mac_len(skb);
		skb->dev = dev;
	}
	dev_queue_xmit(skb);
}

static unsigned int nf_flow_encap_gso_xmit(struct net *net, struct sk_buff *skb,
					   struct nf_flow_xmit *xmit)
{
	struct sk_buff *segs, *nskb;

	segs = skb_gso_segment(skb, 0);
	if (IS_ERR(segs))
		return NF_DROP;

	if (segs)
		consume_skb(skb);
	else
		segs = skb;

	skb_list_walk_safe(segs, segs, nskb) {
		skb_mark_not_on_list(segs);

		if (nf_flow_encap_push(segs, xmit->tuple, xmit->outdev) < 0) {
			kfree_skb(segs);
			kfree_skb_list(nskb);
			return NF_STOLEN;
		}
		__nf_flow_queue_xmit(net, segs, xmit);
	}

	return NF_STOLEN;
}

static unsigned int nf_flow_queue_xmit(struct net *net, struct sk_buff *skb,
				       struct nf_flow_xmit *xmit)
{
	if (xmit->tuple->encap_num) {
		if (skb_is_gso(skb) && xmit->needs_gso_segment)
			return nf_flow_encap_gso_xmit(net, skb, xmit);

		if (nf_flow_encap_push(skb, xmit->tuple, xmit->outdev) < 0)
			return NF_DROP;
	}

	__nf_flow_queue_xmit(net, skb, xmit);

	return NF_STOLEN;
}

static unsigned int nf_flow_xmit_v6(struct sk_buff *skb,
				    struct flow_offload_tuple_rhash *tuplehash,
				    const struct nf_hook_state *state,
				    const struct in6_addr *ip6_daddr);

static unsigned int nf_flow_xmit_v4(struct sk_buff *skb,
				    struct flow_offload_tuple_rhash *tuplehash,
				    const struct nf_hook_state *state,
				    __be32 ip_daddr)
{
	enum flow_offload_tuple_dir dir = tuplehash->tuple.dir;
	struct flow_offload *flow =
		container_of(tuplehash, struct flow_offload, tuplehash[dir]);
	struct flow_offload_tuple *other_tuple = &flow->tuplehash[!dir].tuple;
	struct nf_flow_xmit xmit = {};
	struct neighbour *neigh;
	struct rtable *rt;

	switch (tuplehash->tuple.xmit_type) {
	case FLOW_OFFLOAD_XMIT_NEIGH:
		rt = dst_rtable(tuplehash->tuple.dst_cache);
		xmit.outdev = dev_get_by_index_rcu(state->net, tuplehash->tuple.ifidx);
		if (!xmit.outdev) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		neigh = ip_neigh_gw4(rt->dst.dev, rt_nexthop(rt, ip_daddr));
		if (IS_ERR(neigh)) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		xmit.dest = neigh->ha;
		skb_dst_drop(skb);
		skb_dst_set_noref(skb, &rt->dst);
		break;
	case FLOW_OFFLOAD_XMIT_DIRECT:
		xmit.outdev = dev_get_by_index_rcu(state->net, tuplehash->tuple.out.ifidx);
		if (!xmit.outdev) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		xmit.dest = tuplehash->tuple.out.h_dest;
		xmit.source = tuplehash->tuple.out.h_source;
		break;
	default:
		WARN_ON_ONCE(1);
		return NF_DROP;
	}
	xmit.tuple = other_tuple;
	xmit.needs_gso_segment = tuplehash->tuple.needs_gso_segment;

	return nf_flow_queue_xmit(state->net, skb, &xmit);
}

static unsigned int nf_flow_queue_xmit4_one(struct sk_buff *skb,
					    struct flow_offload_tuple_rhash *tuplehash,
					    const struct nf_hook_state *state)
{
	enum flow_offload_tuple_dir dir = tuplehash->tuple.dir;
	struct flow_offload *flow =
		container_of(tuplehash, struct flow_offload, tuplehash[dir]);
	__be32 ip_daddr = flow->tuplehash[!dir].tuple.src_v4.s_addr;

	if (unlikely(tuplehash->tuple.out_tun.active)) {
		const struct flow_offload_out_tunnel *out_tun =
			&tuplehash->tuple.out_tun;

		if (out_tun->l3_proto == NFPROTO_IPV6) {
			const struct in6_addr *ip6_daddr;

			if (nf_flow_tunnel_v6_encap_push(skb, out_tun,
							 tuplehash->tuple.dst_cache,
							 htons(ETH_P_IP),
							 &ip6_daddr) < 0)
				return NF_DROP;
			return nf_flow_xmit_v6(skb, tuplehash, state, ip6_daddr);
		}
		if (nf_flow_tunnel_v4_encap_push(state->net, skb, out_tun,
						 tuplehash->tuple.dst_cache,
						 htons(ETH_P_IP), &ip_daddr) < 0)
			return NF_DROP;
	}

	return nf_flow_xmit_v4(skb, tuplehash, state, ip_daddr);
}

static unsigned int nf_flow_queue_xmit4(struct sk_buff *skb,
					struct flow_offload_tuple_rhash *tuplehash,
					const struct nf_hook_state *state)
{
	if (unlikely(tuplehash->tuple.xmit_type == FLOW_OFFLOAD_XMIT_XFRM)) {
		memset(skb->cb, 0, sizeof(struct inet_skb_parm));
		IPCB(skb)->iif = skb->dev->ifindex;
		IPCB(skb)->flags = IPSKB_FORWARDED;
		return nf_flow_xmit_xfrm(skb, state, tuplehash->tuple.dst_cache);
	}

	if (unlikely(tuplehash->tuple.out_tun.active &&
		     skb_is_gso(skb) && tuplehash->tuple.needs_gso_segment)) {
		struct sk_buff *segs, *nskb;

		segs = skb_gso_segment(skb, 0);
		if (IS_ERR(segs))
			return NF_DROP;
		if (segs) {
			consume_skb(skb);
			skb_list_walk_safe(segs, segs, nskb) {
				skb_mark_not_on_list(segs);
				if (nf_flow_queue_xmit4_one(segs, tuplehash,
							    state) == NF_DROP)
					kfree_skb(segs);
			}
			return NF_STOLEN;
		}
	}

	return nf_flow_queue_xmit4_one(skb, tuplehash, state);
}

static unsigned int
nf_flow_offload_ipv6_process(struct nf_flowtable_ctx *ctx,
			     struct nf_flowtable *flow_table,
			     struct sk_buff *skb,
			     const struct nf_hook_state *state);

static unsigned int
nf_flow_offload_ip_process(struct nf_flowtable_ctx *ctx,
			   struct nf_flowtable *flow_table,
			   struct sk_buff *skb,
			   const struct nf_hook_state *state)
{
	struct flow_offload_tuple_rhash *tuplehash;
	int ret;

	tuplehash = nf_flow_offload_lookup(ctx, flow_table, skb);
	if (!tuplehash && unlikely(ctx->tun.key.inner_proto == IPPROTO_GRE)) {
		ctx->offset -= ctx->tun.hdr_size;
		memset(&ctx->tun, 0, sizeof(ctx->tun));
		ctx->ether_type = ctx->orig_ether_type;
		if (ctx->ether_type == htons(ETH_P_IPV6))
			return nf_flow_offload_ipv6_process(ctx, flow_table,
							    skb, state);
		tuplehash = nf_flow_offload_lookup(ctx, flow_table, skb);
	}
	if (!tuplehash)
		return NF_ACCEPT;

	ret = nf_flow_offload_forward(ctx, flow_table, tuplehash, skb);
	if (ret < 0)
		return NF_DROP;
	else if (ret == 0)
		return NF_ACCEPT;

	return nf_flow_queue_xmit4(skb, tuplehash, state);
}

unsigned int
nf_flow_offload_ip_hook(void *priv, struct sk_buff *skb,
			const struct nf_hook_state *state)
{
	struct nf_flowtable *flow_table = priv;
	struct nf_flowtable_ctx ctx = {
		.in	= state->in,
	};

	if (!nf_flow_skb_encap_protocol(&ctx, skb))
		return NF_ACCEPT;

	if (ctx.ether_type == htons(ETH_P_IP))
		return nf_flow_offload_ip_process(&ctx, flow_table, skb, state);
	if (ctx.ether_type == htons(ETH_P_IPV6))
		return nf_flow_offload_ipv6_process(&ctx, flow_table, skb, state);

	return NF_ACCEPT;
}
EXPORT_SYMBOL_GPL(nf_flow_offload_ip_hook);

static void nf_flow_nat_ipv6_tcp(struct sk_buff *skb, unsigned int thoff,
				 struct in6_addr *addr,
				 struct in6_addr *new_addr,
				 struct ipv6hdr *ip6h)
{
	struct tcphdr *tcph;

	tcph = (void *)(skb_network_header(skb) + thoff);
	inet_proto_csum_replace16(&tcph->check, skb, addr->s6_addr32,
				  new_addr->s6_addr32, true);
}

static void nf_flow_nat_ipv6_udp(struct sk_buff *skb, unsigned int thoff,
				 struct in6_addr *addr,
				 struct in6_addr *new_addr)
{
	struct udphdr *udph;

	udph = (void *)(skb_network_header(skb) + thoff);
	if (udph->check || skb->ip_summed == CHECKSUM_PARTIAL) {
		inet_proto_csum_replace16(&udph->check, skb, addr->s6_addr32,
					  new_addr->s6_addr32, true);
		if (!udph->check)
			udph->check = CSUM_MANGLED_0;
	}
}

static void nf_flow_nat_ipv6_l4proto(struct sk_buff *skb, struct ipv6hdr *ip6h,
				     unsigned int thoff, struct in6_addr *addr,
				     struct in6_addr *new_addr)
{
	switch (ip6h->nexthdr) {
	case IPPROTO_TCP:
		nf_flow_nat_ipv6_tcp(skb, thoff, addr, new_addr, ip6h);
		break;
	case IPPROTO_UDP:
		nf_flow_nat_ipv6_udp(skb, thoff, addr, new_addr);
		break;
	}
}

static void nf_flow_snat_ipv6(const struct flow_offload *flow,
			      struct sk_buff *skb, struct ipv6hdr *ip6h,
			      unsigned int thoff,
			      enum flow_offload_tuple_dir dir)
{
	struct in6_addr addr, new_addr;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = ip6h->saddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_v6;
		ip6h->saddr = new_addr;
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = ip6h->daddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_v6;
		ip6h->daddr = new_addr;
		break;
	}

	nf_flow_nat_ipv6_l4proto(skb, ip6h, thoff, &addr, &new_addr);
}

static void nf_flow_dnat_ipv6(const struct flow_offload *flow,
			      struct sk_buff *skb, struct ipv6hdr *ip6h,
			      unsigned int thoff,
			      enum flow_offload_tuple_dir dir)
{
	struct in6_addr addr, new_addr;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = ip6h->daddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_v6;
		ip6h->daddr = new_addr;
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = ip6h->saddr;
		new_addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_v6;
		ip6h->saddr = new_addr;
		break;
	}

	nf_flow_nat_ipv6_l4proto(skb, ip6h, thoff, &addr, &new_addr);
}

static void nf_flow_nat_ipv6(const struct flow_offload *flow,
			     struct sk_buff *skb,
			     enum flow_offload_tuple_dir dir,
			     struct ipv6hdr *ip6h)
{
	unsigned int thoff = sizeof(*ip6h);

	if (test_bit(NF_FLOW_SNAT, &flow->flags)) {
		nf_flow_snat_port(flow, skb, thoff, ip6h->nexthdr, dir);
		nf_flow_snat_ipv6(flow, skb, ip6h, thoff, dir);
	}
	if (test_bit(NF_FLOW_DNAT, &flow->flags)) {
		nf_flow_dnat_port(flow, skb, thoff, ip6h->nexthdr, dir);
		nf_flow_dnat_ipv6(flow, skb, ip6h, thoff, dir);
	}
}

static int nf_flow_tuple_ipv6(struct nf_flowtable_ctx *ctx, struct sk_buff *skb,
			      struct flow_offload_tuple *tuple)
{
	struct flow_ports *ports;
	struct ipv6hdr *ip6h;
	unsigned int thoff;
	u8 nexthdr;

	thoff = sizeof(*ip6h) + ctx->offset;
	if (!pskb_may_pull(skb, thoff))
		return -1;

	ip6h = (struct ipv6hdr *)(skb_network_header(skb) + ctx->offset);

	nexthdr = ip6h->nexthdr;
	switch (nexthdr) {
	case IPPROTO_TCP:
		ctx->hdrsize = sizeof(struct tcphdr);
		break;
	case IPPROTO_UDP:
		ctx->hdrsize = sizeof(struct udphdr);
		break;
#ifdef CONFIG_NF_CT_PROTO_GRE
	case IPPROTO_GRE:
		ctx->hdrsize = sizeof(struct gre_base_hdr);
		break;
#endif
	default:
		return -1;
	}

	if (ip6h->hop_limit <= 1)
		return -1;

	if (!pskb_may_pull(skb, thoff + ctx->hdrsize))
		return -1;

	switch (nexthdr) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		ports = (struct flow_ports *)(skb_network_header(skb) + thoff);
		tuple->src_port		= ports->source;
		tuple->dst_port		= ports->dest;
		break;
	case IPPROTO_GRE: {
		struct gre_base_hdr *greh;

		greh = (struct gre_base_hdr *)(skb_network_header(skb) + thoff);
		if ((greh->flags & GRE_VERSION) != GRE_VERSION_0)
			return -1;
		break;
	}
	}

	ip6h = (struct ipv6hdr *)(skb_network_header(skb) + ctx->offset);

	tuple->src_v6		= ip6h->saddr;
	tuple->dst_v6		= ip6h->daddr;
	tuple->l3proto		= AF_INET6;
	tuple->l4proto		= nexthdr;
	tuple->iifidx		= ctx->in->ifindex;
	nf_flow_tuple_encap(ctx, skb, tuple);

	return 0;
}

static int nf_flow_offload_ipv6_forward(struct nf_flowtable_ctx *ctx,
					struct nf_flowtable *flow_table,
					struct flow_offload_tuple_rhash *tuplehash,
					struct sk_buff *skb)
{
	enum flow_offload_tuple_dir dir;
	struct flow_offload *flow;
	unsigned int thoff, mtu;
	struct ipv6hdr *ip6h;

	dir = tuplehash->tuple.dir;
	flow = container_of(tuplehash, struct flow_offload, tuplehash[dir]);

	mtu = tuplehash->tuple.mtu + ctx->offset;
	if (unlikely(nf_flow_exceeds_mtu(skb, mtu)))
		return 0;

	ip6h = (struct ipv6hdr *)(skb_network_header(skb) + ctx->offset);
	thoff = sizeof(*ip6h) + ctx->offset;
	if (nf_flow_state_check(flow, ip6h->nexthdr, skb, thoff))
		return 0;

	if (!nf_flow_dst_check(&tuplehash->tuple)) {
		flow_offload_teardown(flow);
		return 0;
	}

	if (skb_ensure_writable(skb, thoff + ctx->hdrsize))
		return -1;

	flow_offload_refresh(flow_table, flow, false);

	nf_flow_encap_pop(ctx, skb, tuplehash);
	skb_set_transport_header(skb, sizeof(*ip6h));

	ip6h = ipv6_hdr(skb);
	nf_flow_nat_ipv6(flow, skb, dir, ip6h);

	ip6h->hop_limit--;
	skb_clear_tstamp(skb);

	if (flow_table->flags & NF_FLOWTABLE_COUNTER)
		nf_ct_acct_update(flow->ct, tuplehash->tuple.dir, skb->len);
	nf_flow_clients_account(flow, dir, skb->len, false);
	nf_flow_sqm_account(flow, dir, 1, skb->len, false);
	nf_flow_sqm_stamp_skb(flow, dir, skb);
	/* Sending through the upper device counts there, receiving does not. */
	if (tuplehash->tuple.encap_num || tuplehash->tuple.tun_num)
		nf_flow_encap_rx_acct(flow, dir, 1, skb->len);
	if (unlikely(tuplehash->tuple.out_tun.active))
		nf_flow_encap_tx_acct(flow, dir, 1, skb->len);

	return 1;
}

static struct flow_offload_tuple_rhash *
nf_flow_offload_ipv6_lookup(struct nf_flowtable_ctx *ctx,
			    struct nf_flowtable *flow_table,
			    struct sk_buff *skb)
{
	struct flow_offload_tuple tuple;

	memset(&tuple, 0, offsetof(struct flow_offload_tuple, __hash));
	if (nf_flow_tuple_ipv6(ctx, skb, &tuple) < 0)
		return NULL;

	return flow_offload_lookup(flow_table, &tuple);
}

static unsigned int nf_flow_xmit_v6(struct sk_buff *skb,
				    struct flow_offload_tuple_rhash *tuplehash,
				    const struct nf_hook_state *state,
				    const struct in6_addr *ip6_daddr)
{
	enum flow_offload_tuple_dir dir = tuplehash->tuple.dir;
	struct flow_offload *flow =
		container_of(tuplehash, struct flow_offload, tuplehash[dir]);
	struct flow_offload_tuple *other_tuple = &flow->tuplehash[!dir].tuple;
	struct nf_flow_xmit xmit = {};
	struct neighbour *neigh;
	struct rt6_info *rt;

	switch (tuplehash->tuple.xmit_type) {
	case FLOW_OFFLOAD_XMIT_NEIGH:
		rt = dst_rt6_info(tuplehash->tuple.dst_cache);
		xmit.outdev = dev_get_by_index_rcu(state->net, tuplehash->tuple.ifidx);
		if (!xmit.outdev) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		neigh = ip_neigh_gw6(rt->dst.dev, rt6_nexthop(rt, ip6_daddr));
		if (IS_ERR(neigh)) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		xmit.dest = neigh->ha;
		skb_dst_drop(skb);
		skb_dst_set_noref(skb, &rt->dst);
		break;
	case FLOW_OFFLOAD_XMIT_DIRECT:
		xmit.outdev = dev_get_by_index_rcu(state->net, tuplehash->tuple.out.ifidx);
		if (!xmit.outdev) {
			flow_offload_teardown(flow);
			return NF_DROP;
		}
		xmit.dest = tuplehash->tuple.out.h_dest;
		xmit.source = tuplehash->tuple.out.h_source;
		break;
	default:
		WARN_ON_ONCE(1);
		return NF_DROP;
	}
	xmit.tuple = other_tuple;
	xmit.needs_gso_segment = tuplehash->tuple.needs_gso_segment;

	return nf_flow_queue_xmit(state->net, skb, &xmit);
}

static unsigned int nf_flow_queue_xmit6_one(struct sk_buff *skb,
					    struct flow_offload_tuple_rhash *tuplehash,
					    const struct nf_hook_state *state)
{
	enum flow_offload_tuple_dir dir = tuplehash->tuple.dir;
	struct flow_offload *flow =
		container_of(tuplehash, struct flow_offload, tuplehash[dir]);
	const struct in6_addr *ip6_daddr = &flow->tuplehash[!dir].tuple.src_v6;

	if (unlikely(tuplehash->tuple.out_tun.active)) {
		const struct flow_offload_out_tunnel *out_tun =
			&tuplehash->tuple.out_tun;

		if (out_tun->l3_proto == NFPROTO_IPV4) {
			__be32 ip_daddr;

			if (nf_flow_tunnel_v4_encap_push(state->net, skb,
							 out_tun,
							 tuplehash->tuple.dst_cache,
							 htons(ETH_P_IPV6),
							 &ip_daddr) < 0)
				return NF_DROP;
			return nf_flow_xmit_v4(skb, tuplehash, state, ip_daddr);
		}
		if (nf_flow_tunnel_v6_encap_push(skb, out_tun,
						 tuplehash->tuple.dst_cache,
						 htons(ETH_P_IPV6),
						 &ip6_daddr) < 0)
			return NF_DROP;
	}

	return nf_flow_xmit_v6(skb, tuplehash, state, ip6_daddr);
}

static unsigned int nf_flow_queue_xmit6(struct sk_buff *skb,
					struct flow_offload_tuple_rhash *tuplehash,
					const struct nf_hook_state *state)
{
	if (unlikely(tuplehash->tuple.xmit_type == FLOW_OFFLOAD_XMIT_XFRM)) {
		memset(skb->cb, 0, sizeof(struct inet6_skb_parm));
		IP6CB(skb)->iif = skb->dev->ifindex;
		IP6CB(skb)->flags = IP6SKB_FORWARDED;
		return nf_flow_xmit_xfrm(skb, state, tuplehash->tuple.dst_cache);
	}

	if (unlikely(tuplehash->tuple.out_tun.active &&
		     skb_is_gso(skb) && tuplehash->tuple.needs_gso_segment)) {
		struct sk_buff *segs, *nskb;

		segs = skb_gso_segment(skb, 0);
		if (IS_ERR(segs))
			return NF_DROP;
		if (segs) {
			consume_skb(skb);
			skb_list_walk_safe(segs, segs, nskb) {
				skb_mark_not_on_list(segs);
				if (nf_flow_queue_xmit6_one(segs, tuplehash,
							    state) == NF_DROP)
					kfree_skb(segs);
			}
			return NF_STOLEN;
		}
	}

	return nf_flow_queue_xmit6_one(skb, tuplehash, state);
}

static unsigned int
nf_flow_offload_ipv6_process(struct nf_flowtable_ctx *ctx,
			     struct nf_flowtable *flow_table,
			     struct sk_buff *skb,
			     const struct nf_hook_state *state)
{
	struct flow_offload_tuple_rhash *tuplehash;
	int ret;

	tuplehash = nf_flow_offload_ipv6_lookup(ctx, flow_table, skb);
	if (!tuplehash && unlikely(ctx->tun.key.inner_proto == IPPROTO_GRE)) {
		ctx->offset -= ctx->tun.hdr_size;
		memset(&ctx->tun, 0, sizeof(ctx->tun));
		ctx->ether_type = ctx->orig_ether_type;
		if (ctx->ether_type == htons(ETH_P_IP))
			return nf_flow_offload_ip_process(ctx, flow_table,
							  skb, state);
		tuplehash = nf_flow_offload_ipv6_lookup(ctx, flow_table, skb);
	}
	if (!tuplehash)
		return NF_ACCEPT;

	ret = nf_flow_offload_ipv6_forward(ctx, flow_table, tuplehash, skb);
	if (ret < 0)
		return NF_DROP;
	else if (ret == 0)
		return NF_ACCEPT;

	return nf_flow_queue_xmit6(skb, tuplehash, state);
}

unsigned int
nf_flow_offload_ipv6_hook(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state)
{
	struct nf_flowtable *flow_table = priv;
	struct nf_flowtable_ctx ctx = {
		.in	= state->in,
	};

	if (!nf_flow_skb_encap_protocol(&ctx, skb))
		return NF_ACCEPT;

	if (ctx.ether_type == htons(ETH_P_IPV6))
		return nf_flow_offload_ipv6_process(&ctx, flow_table, skb, state);
	if (ctx.ether_type == htons(ETH_P_IP))
		return nf_flow_offload_ip_process(&ctx, flow_table, skb, state);

	return NF_ACCEPT;
}
EXPORT_SYMBOL_GPL(nf_flow_offload_ipv6_hook);
