// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/jhash.h>
#include <linux/seq_file.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/rhashtable.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/tc_act/tc_csum.h>
#include <net/flow_offload.h>
#include <net/ip_tunnels.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/netfilter/nf_tables.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_tuple.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <net/dsa.h>

#define NF_FLOW_RULE_ACTION_MAX	32
#define NF_FLOW_HW_RETRY_MAX_SHIFT 5

struct nf_flow_hw_result {
	int error;
	char reason[NF_FLOW_HW_REASON_LEN];
};

#define NF_FLOW_OFFLOAD_SHARDS	4

static struct workqueue_struct *nf_flow_offload_shard_wq[NF_FLOW_OFFLOAD_SHARDS];
static struct workqueue_struct *nf_flow_offload_stats_wq;

struct flow_offload_work {
	struct list_head	list;
	enum flow_cls_command	cmd;
	struct nf_flowtable	*flowtable;
	struct flow_offload	*flow;
	struct work_struct	work;
};

#define NF_FLOW_DISSECTOR(__match, __type, __field)	\
	(__match)->dissector.offset[__type] =		\
		offsetof(struct nf_flow_key, __field)

static void nf_flow_rule_lwt_match(struct nf_flow_match *match,
				   struct ip_tunnel_info *tun_info)
{
	struct nf_flow_key *mask = &match->mask;
	struct nf_flow_key *key = &match->key;
	unsigned long long enc_keys;

	if (!tun_info || !(tun_info->mode & IP_TUNNEL_INFO_TX))
		return;

	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_ENC_CONTROL, enc_control);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_ENC_KEYID, enc_key_id);
	key->enc_key_id.keyid = tunnel_id_to_key32(tun_info->key.tun_id);
	mask->enc_key_id.keyid = 0xffffffff;
	enc_keys = BIT_ULL(FLOW_DISSECTOR_KEY_ENC_KEYID) |
		   BIT_ULL(FLOW_DISSECTOR_KEY_ENC_CONTROL);

	if (ip_tunnel_info_af(tun_info) == AF_INET) {
		NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_ENC_IPV4_ADDRS,
				  enc_ipv4);
		key->enc_ipv4.src = tun_info->key.u.ipv4.dst;
		key->enc_ipv4.dst = tun_info->key.u.ipv4.src;
		if (key->enc_ipv4.src)
			mask->enc_ipv4.src = 0xffffffff;
		if (key->enc_ipv4.dst)
			mask->enc_ipv4.dst = 0xffffffff;
		enc_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_ENC_IPV4_ADDRS);
		key->enc_control.addr_type = FLOW_DISSECTOR_KEY_IPV4_ADDRS;
	} else {
		memcpy(&key->enc_ipv6.src, &tun_info->key.u.ipv6.dst,
		       sizeof(struct in6_addr));
		memcpy(&key->enc_ipv6.dst, &tun_info->key.u.ipv6.src,
		       sizeof(struct in6_addr));
		if (memcmp(&key->enc_ipv6.src, &in6addr_any,
			   sizeof(struct in6_addr)))
			memset(&mask->enc_ipv6.src, 0xff,
			       sizeof(struct in6_addr));
		if (memcmp(&key->enc_ipv6.dst, &in6addr_any,
			   sizeof(struct in6_addr)))
			memset(&mask->enc_ipv6.dst, 0xff,
			       sizeof(struct in6_addr));
		enc_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_ENC_IPV6_ADDRS);
		key->enc_control.addr_type = FLOW_DISSECTOR_KEY_IPV6_ADDRS;
	}

	match->dissector.used_keys |= enc_keys;
}

static void nf_flow_rule_vlan_match(struct flow_dissector_key_vlan *key,
				    struct flow_dissector_key_vlan *mask,
				    u16 vlan_id, __be16 proto)
{
	key->vlan_id = vlan_id;
	mask->vlan_id = VLAN_VID_MASK;
	key->vlan_tpid = proto;
	mask->vlan_tpid = 0xffff;
}

static inline int nf_flow_tuple_iifidx(const struct flow_offload_tuple *tuple)
{
	return tuple->xmit_type == FLOW_OFFLOAD_XMIT_TC ?
	       tuple->tc.iifidx : tuple->iifidx;
}

/*
 * When a DSA switch preserves inner 802.1Q tags toward its CPU port
 * (!ds->untag_vlan_aware_bridge_pvid) and TC_SETUP_FT offloads to the
 * conduit/NPU behind that CPU port, packets for untagged bridge-VLAN ports
 * still carry that inner C-VLAN tag on the CPU trunk in both directions.
 */
static bool nf_flow_dsa_keeps_ingress_vlan(struct net *net, int ifindex)
{
#if IS_REACHABLE(CONFIG_NET_DSA)
	struct net_device *dev;
	struct dsa_port *dp;
	bool keep = false;

	rcu_read_lock();
	dev = dev_get_by_index_rcu(net, ifindex);
	if (dev && dsa_user_dev_check(dev)) {
		dp = dsa_port_from_netdev(dev);
		if (!IS_ERR(dp) && dp->ds &&
		    !dp->ds->untag_vlan_aware_bridge_pvid)
			keep = true;
	}
	rcu_read_unlock();
	return keep;
#else
	return false;
#endif
}

static int nf_flow_rule_match(struct net *net, struct nf_flow_match *match,
			      const struct flow_offload_tuple *tuple,
			      struct dst_entry *other_dst)
{
	struct nf_flow_key *mask = &match->mask;
	struct nf_flow_key *key = &match->key;
	struct ip_tunnel_info *tun_info;
	bool vlan_encap = false;
	bool keep_in_vlan;

	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_META, meta);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_CONTROL, control);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_BASIC, basic);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_IPV4_ADDRS, ipv4);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_IPV6_ADDRS, ipv6);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_TCP, tcp);
	NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_PORTS, tp);

	if (other_dst && other_dst->lwtstate) {
		tun_info = lwt_tun_info(other_dst->lwtstate);
		nf_flow_rule_lwt_match(match, tun_info);
	}

	key->meta.ingress_ifindex = nf_flow_tuple_iifidx(tuple);

	mask->meta.ingress_ifindex = 0xffffffff;

	keep_in_vlan = tuple->in_vlan_ingress &&
		       nf_flow_dsa_keeps_ingress_vlan(net,
						      key->meta.ingress_ifindex);

	if (tuple->encap_num > 0 &&
	    (keep_in_vlan || !(tuple->in_vlan_ingress & BIT(0))) &&
	    eth_type_vlan(tuple->encap[0].proto)) {
		NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_VLAN, vlan);
		match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_VLAN);
		nf_flow_rule_vlan_match(&key->vlan, &mask->vlan,
					tuple->encap[0].id,
					tuple->encap[0].proto);
		vlan_encap = true;
	}

	if (tuple->encap_num > 1 &&
	    (keep_in_vlan || !(tuple->in_vlan_ingress & BIT(1))) &&
	    eth_type_vlan(tuple->encap[1].proto)) {
		if (vlan_encap) {
			NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_CVLAN,
					  cvlan);
			match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_CVLAN);
			nf_flow_rule_vlan_match(&key->cvlan, &mask->cvlan,
						tuple->encap[1].id,
						tuple->encap[1].proto);
		} else {
			NF_FLOW_DISSECTOR(match, FLOW_DISSECTOR_KEY_VLAN,
					  vlan);
			match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_VLAN);
			nf_flow_rule_vlan_match(&key->vlan, &mask->vlan,
						tuple->encap[1].id,
						tuple->encap[1].proto);
		}
	}

	switch (tuple->l3proto) {
	case AF_INET:
		key->control.addr_type = FLOW_DISSECTOR_KEY_IPV4_ADDRS;
		key->basic.n_proto = htons(ETH_P_IP);
		key->ipv4.src = tuple->src_v4.s_addr;
		mask->ipv4.src = 0xffffffff;
		key->ipv4.dst = tuple->dst_v4.s_addr;
		mask->ipv4.dst = 0xffffffff;
		break;
       case AF_INET6:
		key->control.addr_type = FLOW_DISSECTOR_KEY_IPV6_ADDRS;
		key->basic.n_proto = htons(ETH_P_IPV6);
		key->ipv6.src = tuple->src_v6;
		memset(&mask->ipv6.src, 0xff, sizeof(mask->ipv6.src));
		key->ipv6.dst = tuple->dst_v6;
		memset(&mask->ipv6.dst, 0xff, sizeof(mask->ipv6.dst));
		break;
	default:
		return -EOPNOTSUPP;
	}
	mask->control.addr_type = 0xffff;
	match->dissector.used_keys |= BIT_ULL(key->control.addr_type);
	mask->basic.n_proto = 0xffff;

	switch (tuple->l4proto) {
	case IPPROTO_TCP:
		key->tcp.flags = 0;
		mask->tcp.flags = cpu_to_be16(be32_to_cpu(TCP_FLAG_RST | TCP_FLAG_FIN) >> 16);
		match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_TCP);
		break;
	case IPPROTO_UDP:
	case IPPROTO_GRE:
		break;
	default:
		return -EOPNOTSUPP;
	}

	key->basic.ip_proto = tuple->l4proto;
	mask->basic.ip_proto = 0xff;

	match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_META) |
				      BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
				      BIT_ULL(FLOW_DISSECTOR_KEY_BASIC);

	switch (tuple->l4proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		key->tp.src = tuple->src_port;
		mask->tp.src = 0xffff;
		key->tp.dst = tuple->dst_port;
		mask->tp.dst = 0xffff;

		match->dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
		break;
	}

	return 0;
}

static void flow_offload_mangle(struct flow_action_entry *entry,
				enum flow_action_mangle_base htype, u32 offset,
				const __be32 *value, const __be32 *mask)
{
	entry->id = FLOW_ACTION_MANGLE;
	entry->mangle.htype = htype;
	entry->mangle.offset = offset;
	memcpy(&entry->mangle.mask, mask, sizeof(u32));
	memcpy(&entry->mangle.val, value, sizeof(u32));
}

static inline struct flow_action_entry *
flow_action_entry_next(struct nf_flow_rule *flow_rule)
{
	int i;

	if (unlikely(flow_rule->rule->action.num_entries >= NF_FLOW_RULE_ACTION_MAX))
		return NULL;

	i = flow_rule->rule->action.num_entries++;

	return &flow_rule->rule->action.entries[i];
}

static int flow_offload_eth_src(struct net *net,
				const struct flow_offload *flow,
				enum flow_offload_tuple_dir dir,
				struct nf_flow_rule *flow_rule)
{
	struct flow_action_entry *entry0 = flow_action_entry_next(flow_rule);
	struct flow_action_entry *entry1 = flow_action_entry_next(flow_rule);
	const struct flow_offload_tuple *other_tuple, *this_tuple;
	struct net_device *dev = NULL;
	const unsigned char *addr;
	u32 mask, val;
	u16 val16;

	if (!entry0 || !entry1)
		return -E2BIG;

	this_tuple = &flow->tuplehash[dir].tuple;

	switch (this_tuple->xmit_type) {
	case FLOW_OFFLOAD_XMIT_DIRECT:
		addr = this_tuple->out.h_source;
		break;
	case FLOW_OFFLOAD_XMIT_NEIGH:
		other_tuple = &flow->tuplehash[!dir].tuple;
		dev = dev_get_by_index(net, other_tuple->iifidx);
		if (!dev)
			return -ENOENT;

		addr = dev->dev_addr;
		break;
	default:
		return -EOPNOTSUPP;
	}

	mask = ~0xffff0000;
	memcpy(&val16, addr, 2);
	val = val16 << 16;
	flow_offload_mangle(entry0, FLOW_ACT_MANGLE_HDR_TYPE_ETH, 4,
			    &val, &mask);

	mask = ~0xffffffff;
	memcpy(&val, addr + 2, 4);
	flow_offload_mangle(entry1, FLOW_ACT_MANGLE_HDR_TYPE_ETH, 8,
			    &val, &mask);

	dev_put(dev);

	return 0;
}

static int flow_offload_eth_dst(struct net *net,
				const struct flow_offload *flow,
				enum flow_offload_tuple_dir dir,
				struct nf_flow_rule *flow_rule)
{
	struct flow_action_entry *entry0 = flow_action_entry_next(flow_rule);
	struct flow_action_entry *entry1 = flow_action_entry_next(flow_rule);
	const struct flow_offload_tuple *other_tuple, *this_tuple;
	const struct dst_entry *dst_cache;
	unsigned char ha[ETH_ALEN];
	struct neighbour *n;
	const void *daddr;
	u32 mask, val;
	u8 nud_state;
	u16 val16;

	if (!entry0 || !entry1)
		return -E2BIG;

	this_tuple = &flow->tuplehash[dir].tuple;

	switch (this_tuple->xmit_type) {
	case FLOW_OFFLOAD_XMIT_DIRECT:
		ether_addr_copy(ha, this_tuple->out.h_dest);
		break;
	case FLOW_OFFLOAD_XMIT_NEIGH:
		other_tuple = &flow->tuplehash[!dir].tuple;
		daddr = &other_tuple->src_v4;
		dst_cache = this_tuple->dst_cache;
		n = dst_neigh_lookup(dst_cache, daddr);
		if (!n)
			return -ENOENT;

		read_lock_bh(&n->lock);
		nud_state = n->nud_state;
		ether_addr_copy(ha, n->ha);
		read_unlock_bh(&n->lock);
		neigh_release(n);

		if (!(nud_state & NUD_VALID))
			return -ENOENT;
		break;
	default:
		return -EOPNOTSUPP;
	}

	mask = ~0xffffffff;
	memcpy(&val, ha, 4);
	flow_offload_mangle(entry0, FLOW_ACT_MANGLE_HDR_TYPE_ETH, 0,
			    &val, &mask);

	mask = ~0x0000ffff;
	memcpy(&val16, ha + 4, 2);
	val = val16;
	flow_offload_mangle(entry1, FLOW_ACT_MANGLE_HDR_TYPE_ETH, 4,
			    &val, &mask);

	return 0;
}

static int flow_offload_ipv4_snat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	struct flow_action_entry *entry = flow_action_entry_next(flow_rule);
	u32 mask = ~htonl(0xffffffff);
	__be32 addr;
	u32 offset;

	if (!entry)
		return -E2BIG;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_v4.s_addr;
		offset = offsetof(struct iphdr, saddr);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_v4.s_addr;
		offset = offsetof(struct iphdr, daddr);
		break;
	default:
		return -EOPNOTSUPP;
	}

	flow_offload_mangle(entry, FLOW_ACT_MANGLE_HDR_TYPE_IP4, offset,
			    &addr, &mask);
	return 0;
}

static int flow_offload_ipv4_dnat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	struct flow_action_entry *entry = flow_action_entry_next(flow_rule);
	u32 mask = ~htonl(0xffffffff);
	__be32 addr;
	u32 offset;

	if (!entry)
		return -E2BIG;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_v4.s_addr;
		offset = offsetof(struct iphdr, daddr);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_v4.s_addr;
		offset = offsetof(struct iphdr, saddr);
		break;
	default:
		return -EOPNOTSUPP;
	}

	flow_offload_mangle(entry, FLOW_ACT_MANGLE_HDR_TYPE_IP4, offset,
			    &addr, &mask);
	return 0;
}

static int flow_offload_ipv6_mangle(struct nf_flow_rule *flow_rule,
				     unsigned int offset,
				     const __be32 *addr, const __be32 *mask)
{
	struct flow_action_entry *entry;
	int i;

	for (i = 0; i < sizeof(struct in6_addr) / sizeof(u32); i++) {
		entry = flow_action_entry_next(flow_rule);
		if (!entry)
			return -E2BIG;

		flow_offload_mangle(entry, FLOW_ACT_MANGLE_HDR_TYPE_IP6,
				    offset + i * sizeof(u32), &addr[i], mask);
	}

	return 0;
}

static int flow_offload_ipv6_snat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	u32 mask = ~htonl(0xffffffff);
	const __be32 *addr;
	u32 offset;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_v6.s6_addr32;
		offset = offsetof(struct ipv6hdr, saddr);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_v6.s6_addr32;
		offset = offsetof(struct ipv6hdr, daddr);
		break;
	default:
		return -EOPNOTSUPP;
	}

	return flow_offload_ipv6_mangle(flow_rule, offset, addr, &mask);
}

static int flow_offload_ipv6_dnat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	u32 mask = ~htonl(0xffffffff);
	const __be32 *addr;
	u32 offset;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_v6.s6_addr32;
		offset = offsetof(struct ipv6hdr, daddr);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		addr = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_v6.s6_addr32;
		offset = offsetof(struct ipv6hdr, saddr);
		break;
	default:
		return -EOPNOTSUPP;
	}

	return flow_offload_ipv6_mangle(flow_rule, offset, addr, &mask);
}

static int flow_offload_l4proto(const struct flow_offload *flow)
{
	u8 protonum = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.l4proto;
	u8 type = 0;

	switch (protonum) {
	case IPPROTO_TCP:
		type = FLOW_ACT_MANGLE_HDR_TYPE_TCP;
		break;
	case IPPROTO_UDP:
		type = FLOW_ACT_MANGLE_HDR_TYPE_UDP;
		break;
	default:
		break;
	}

	return type;
}

static int flow_offload_port_snat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	u8 proto = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.l4proto;
	struct flow_action_entry *entry;
	u32 mask, port;
	u32 offset;

	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return (flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_port !=
			flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_port) ?
		       -EOPNOTSUPP : 0;

	entry = flow_action_entry_next(flow_rule);
	if (!entry)
		return -E2BIG;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		port = ntohs(flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.dst_port);
		offset = 0; /* offsetof(struct tcphdr, source); */
		port = htonl(port << 16);
		mask = ~htonl(0xffff0000);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		port = ntohs(flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.src_port);
		offset = 0; /* offsetof(struct tcphdr, dest); */
		port = htonl(port);
		mask = ~htonl(0xffff);
		break;
	default:
		return -EOPNOTSUPP;
	}

	flow_offload_mangle(entry, flow_offload_l4proto(flow), offset,
			    &port, &mask);
	return 0;
}

static int flow_offload_port_dnat(struct net *net,
				  const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_rule *flow_rule)
{
	u8 proto = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.l4proto;
	struct flow_action_entry *entry;
	u32 mask, port;
	u32 offset;

	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return (flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_port !=
			flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_port) ?
		       -EOPNOTSUPP : 0;

	entry = flow_action_entry_next(flow_rule);
	if (!entry)
		return -E2BIG;

	switch (dir) {
	case FLOW_OFFLOAD_DIR_ORIGINAL:
		port = ntohs(flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple.src_port);
		offset = 0; /* offsetof(struct tcphdr, dest); */
		port = htonl(port);
		mask = ~htonl(0xffff);
		break;
	case FLOW_OFFLOAD_DIR_REPLY:
		port = ntohs(flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.dst_port);
		offset = 0; /* offsetof(struct tcphdr, source); */
		port = htonl(port << 16);
		mask = ~htonl(0xffff0000);
		break;
	default:
		return -EOPNOTSUPP;
	}

	flow_offload_mangle(entry, flow_offload_l4proto(flow), offset,
			    &port, &mask);
	return 0;
}

static int flow_offload_ipv4_checksum(struct net *net,
				      const struct flow_offload *flow,
				      struct nf_flow_rule *flow_rule)
{
	u8 protonum = flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple.l4proto;
	struct flow_action_entry *entry = flow_action_entry_next(flow_rule);

	if (!entry)
		return -E2BIG;

	entry->id = FLOW_ACTION_CSUM;
	entry->csum_flags = TCA_CSUM_UPDATE_FLAG_IPV4HDR;

	switch (protonum) {
	case IPPROTO_TCP:
		entry->csum_flags |= TCA_CSUM_UPDATE_FLAG_TCP;
		break;
	case IPPROTO_UDP:
		entry->csum_flags |= TCA_CSUM_UPDATE_FLAG_UDP;
		break;
	}

	return 0;
}

static int flow_offload_redirect(struct net *net,
				 const struct flow_offload *flow,
				 enum flow_offload_tuple_dir dir,
				 struct nf_flow_rule *flow_rule)
{
	const struct flow_offload_tuple *this_tuple, *other_tuple;
	struct flow_action_entry *entry;
	struct net_device *dev;
	int ifindex;

	this_tuple = &flow->tuplehash[dir].tuple;
	switch (this_tuple->xmit_type) {
	case FLOW_OFFLOAD_XMIT_DIRECT:
		this_tuple = &flow->tuplehash[dir].tuple;
		ifindex = this_tuple->out.ifidx;
		break;
	case FLOW_OFFLOAD_XMIT_NEIGH:
		other_tuple = &flow->tuplehash[!dir].tuple;
		ifindex = other_tuple->iifidx;
		break;
	default:
		return -EOPNOTSUPP;
	}

	dev = dev_get_by_index(net, ifindex);
	if (!dev)
		return -ENODEV;

	entry = flow_action_entry_next(flow_rule);
	if (!entry) {
		dev_put(dev);
		return -E2BIG;
	}

	entry->id = FLOW_ACTION_REDIRECT;
	entry->dev = dev;

	return 0;
}

static int flow_offload_encap_tunnel(const struct flow_offload *flow,
				     enum flow_offload_tuple_dir dir,
				     struct nf_flow_rule *flow_rule)
{
	const struct flow_offload_tuple *this_tuple;
	struct flow_action_entry *entry;
	struct dst_entry *dst;

	this_tuple = &flow->tuplehash[dir].tuple;
	if (this_tuple->out_tun.active) {
		if (this_tuple->out_tun.l3_proto != NFPROTO_IPV6 ||
		    this_tuple->out_tun.inner_proto != IPPROTO_IPIP)
			return -EOPNOTSUPP;

		memset(&flow_rule->tun_info, 0, sizeof(flow_rule->tun_info));
		flow_rule->tun_info.mode = IP_TUNNEL_INFO_TX |
					   IP_TUNNEL_INFO_IPV6;
		flow_rule->tun_info.key.u.ipv6.src = this_tuple->out_tun.src_v6;
		flow_rule->tun_info.key.u.ipv6.dst = this_tuple->out_tun.dst_v6;
		flow_rule->tun_info.key.tos = this_tuple->out_tun.tos;
		flow_rule->tun_info.key.ttl = this_tuple->out_tun.ttl;
		flow_rule->tun_info.key.label = this_tuple->out_tun.label;

		entry = flow_action_entry_next(flow_rule);
		if (!entry)
			return -E2BIG;
		entry->id = FLOW_ACTION_TUNNEL_ENCAP;
		entry->tunnel = &flow_rule->tun_info;
		return 0;
	}

	if (this_tuple->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT)
		return 0;

	dst = this_tuple->dst_cache;
	if (dst && dst->lwtstate) {
		struct ip_tunnel_info *tun_info;

		tun_info = lwt_tun_info(dst->lwtstate);
		if (tun_info && (tun_info->mode & IP_TUNNEL_INFO_TX)) {
			entry = flow_action_entry_next(flow_rule);
			if (!entry)
				return -E2BIG;
			entry->id = FLOW_ACTION_TUNNEL_ENCAP;
			entry->tunnel = tun_info;
		}
	}

	return 0;
}

static int flow_offload_decap_tunnel(const struct flow_offload *flow,
				     enum flow_offload_tuple_dir dir,
				     struct nf_flow_rule *flow_rule)
{
	const struct flow_offload_tuple *this_tuple, *other_tuple;
	struct flow_action_entry *entry;
	struct dst_entry *dst;

	this_tuple = &flow->tuplehash[dir].tuple;
	if (this_tuple->tun_num == 1) {
		if (this_tuple->tun.l3_proto != NFPROTO_IPV6 ||
		    this_tuple->tun.inner_proto != IPPROTO_IPIP)
			return -EOPNOTSUPP;

		entry = flow_action_entry_next(flow_rule);
		if (!entry)
			return -E2BIG;
		entry->id = FLOW_ACTION_TUNNEL_DECAP;
		return 0;
	}

	other_tuple = &flow->tuplehash[!dir].tuple;
	if (other_tuple->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT)
		return 0;

	dst = other_tuple->dst_cache;
	if (dst && dst->lwtstate) {
		struct ip_tunnel_info *tun_info;

		tun_info = lwt_tun_info(dst->lwtstate);
		if (tun_info && (tun_info->mode & IP_TUNNEL_INFO_TX)) {
			entry = flow_action_entry_next(flow_rule);
			if (!entry)
				return -E2BIG;
			entry->id = FLOW_ACTION_TUNNEL_DECAP;
		}
	}

	return 0;
}

static int
nf_flow_rule_route_common(struct net *net, const struct flow_offload *flow,
			  enum flow_offload_tuple_dir dir,
			  struct nf_flow_rule *flow_rule)
{
	const struct flow_offload_tuple *other_tuple;
	const struct flow_offload_tuple *tuple;
	bool keep_in_vlan, keep_out_vlan;
	int i;

	if (flow_offload_decap_tunnel(flow, dir, flow_rule) < 0 ||
	    flow_offload_encap_tunnel(flow, dir, flow_rule) < 0)
		return -1;

	if (flow_offload_eth_src(net, flow, dir, flow_rule) < 0 ||
	    flow_offload_eth_dst(net, flow, dir, flow_rule) < 0)
		return -1;

	tuple = &flow->tuplehash[dir].tuple;
	keep_in_vlan = tuple->in_vlan_ingress &&
		       nf_flow_dsa_keeps_ingress_vlan(net,
						      nf_flow_tuple_iifidx(tuple));

	for (i = 0; i < tuple->encap_num; i++) {
		struct flow_action_entry *entry;

		if (!keep_in_vlan && (tuple->in_vlan_ingress & BIT(i)))
			continue;

		if (eth_type_vlan(tuple->encap[i].proto)) {
			entry = flow_action_entry_next(flow_rule);
			if (!entry)
				return -E2BIG;
			entry->id = FLOW_ACTION_VLAN_POP;
		}
	}

	other_tuple = &flow->tuplehash[!dir].tuple;
	keep_out_vlan = other_tuple->in_vlan_ingress &&
			nf_flow_dsa_keeps_ingress_vlan(net,
						       nf_flow_tuple_iifidx(other_tuple));

	for (i = 0; i < other_tuple->encap_num; i++) {
		struct flow_action_entry *entry;
		__be16 enc_proto = other_tuple->encap[i].proto;

		if (!keep_out_vlan && (other_tuple->in_vlan_ingress & BIT(i)))
			continue;

		if (enc_proto != htons(ETH_P_PPP_SES) &&
		    !eth_type_vlan(enc_proto))
			return -EOPNOTSUPP;

		entry = flow_action_entry_next(flow_rule);
		if (!entry)
			return -E2BIG;

		if (enc_proto == htons(ETH_P_PPP_SES)) {
			entry->id = FLOW_ACTION_PPPOE_PUSH;
			entry->pppoe.sid = other_tuple->encap[i].id;
		} else {
			entry->id = FLOW_ACTION_VLAN_PUSH;
			entry->vlan.vid = other_tuple->encap[i].id;
			entry->vlan.proto = enc_proto;
			entry->vlan.prio = other_tuple->encap_pcp[i];
		}
	}

	if (nf_flow_sqm_rule_actions(net, flow, dir, flow_rule) < 0)
		return -1;

	return 0;
}

int nf_flow_rule_route_ipv4(struct net *net, struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir,
			    struct nf_flow_rule *flow_rule)
{
	int err;

	err = nf_flow_rule_route_common(net, flow, dir, flow_rule);
	if (err < 0)
		return err;

	if (test_bit(NF_FLOW_SNAT, &flow->flags)) {
		err = flow_offload_ipv4_snat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
		err = flow_offload_port_snat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
	}
	if (test_bit(NF_FLOW_DNAT, &flow->flags)) {
		err = flow_offload_ipv4_dnat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
		err = flow_offload_port_dnat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
	}
	if (test_bit(NF_FLOW_SNAT, &flow->flags) ||
	    test_bit(NF_FLOW_DNAT, &flow->flags)) {
		err = flow_offload_ipv4_checksum(net, flow, flow_rule);
		if (err < 0)
			return err;
	}

	if (flow_offload_redirect(net, flow, dir, flow_rule) < 0)
		return -1;

	return 0;
}
EXPORT_SYMBOL_GPL(nf_flow_rule_route_ipv4);

int nf_flow_rule_route_ipv6(struct net *net, struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir,
			    struct nf_flow_rule *flow_rule)
{
	int err;

	err = nf_flow_rule_route_common(net, flow, dir, flow_rule);
	if (err < 0)
		return err;

	if (test_bit(NF_FLOW_SNAT, &flow->flags)) {
		err = flow_offload_ipv6_snat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
		err = flow_offload_port_snat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
	}
	if (test_bit(NF_FLOW_DNAT, &flow->flags)) {
		err = flow_offload_ipv6_dnat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
		err = flow_offload_port_dnat(net, flow, dir, flow_rule);
		if (err < 0)
			return err;
	}

	if (flow_offload_redirect(net, flow, dir, flow_rule) < 0)
		return -1;

	return 0;
}
EXPORT_SYMBOL_GPL(nf_flow_rule_route_ipv6);

struct nf_flow_rule_scratch {
	atomic_t busy;
	struct nf_flow_rule flow_rule;
	u8 rule_buf[struct_size_t(struct flow_rule, action.entries,
				  NF_FLOW_RULE_ACTION_MAX)]
		__aligned(__alignof__(struct flow_rule));
};

static struct nf_flow_rule_scratch __percpu *nf_flow_rule_scratch;

static void nf_flow_rule_free(struct nf_flow_rule *flow_rule)
{
	if (likely(nf_flow_rule_scratch)) {
		struct nf_flow_rule_scratch *s =
			raw_cpu_ptr(nf_flow_rule_scratch);
		int cpu;

		if (likely(flow_rule == &s->flow_rule)) {
			atomic_set_release(&s->busy, 0);
			return;
		}
		for_each_possible_cpu(cpu) {
			s = per_cpu_ptr(nf_flow_rule_scratch, cpu);
			if (flow_rule == &s->flow_rule) {
				atomic_set_release(&s->busy, 0);
				return;
			}
		}
	}
	kfree(flow_rule->rule);
	kfree(flow_rule);
}

static struct nf_flow_rule *
nf_flow_offload_rule_alloc(struct net *net,
			   const struct flow_offload_work *offload,
			   enum flow_offload_tuple_dir dir,
			   struct nf_flow_hw_result *result)
{
	const struct nf_flowtable *flowtable = offload->flowtable;
	const struct flow_offload_tuple *tuple, *other_tuple;
	struct flow_offload *flow = offload->flow;
	struct nf_flow_rule_scratch *scratch;
	struct dst_entry *other_dst = NULL;
	struct nf_flow_rule *flow_rule = NULL;
	int err = -ENOMEM;

	strscpy(result->reason, "cannot allocate hardware rule", sizeof(result->reason));
	if (likely(nf_flow_rule_scratch)) {
		scratch = raw_cpu_ptr(nf_flow_rule_scratch);
		if (likely(atomic_cmpxchg(&scratch->busy, 0, 1) == 0)) {
			flow_rule = &scratch->flow_rule;
			memset(flow_rule, 0, sizeof(*flow_rule));
			flow_rule->rule = (struct flow_rule *)scratch->rule_buf;
			memset(flow_rule->rule, 0, sizeof(*flow_rule->rule));
		}
	}
	if (unlikely(!flow_rule)) {
		flow_rule = kzalloc_obj(*flow_rule);
		if (!flow_rule)
			goto err_flow;

		flow_rule->rule = flow_rule_alloc(NF_FLOW_RULE_ACTION_MAX);
		if (!flow_rule->rule) {
			kfree(flow_rule);
			goto err_flow;
		}
	}

	flow_rule->rule->match.dissector = &flow_rule->match.dissector;
	flow_rule->rule->match.mask = &flow_rule->match.mask;
	flow_rule->rule->match.key = &flow_rule->match.key;

	tuple = &flow->tuplehash[dir].tuple;
	other_tuple = &flow->tuplehash[!dir].tuple;
	if (other_tuple->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH)
		other_dst = other_tuple->dst_cache;

	err = nf_flow_rule_match(net, &flow_rule->match, tuple, other_dst);
	if (err < 0) {
		strscpy(result->reason, "cannot construct hardware match",
			sizeof(result->reason));
		goto err_flow_match;
	}

	flow_rule->rule->action.num_entries = 0;
	err = flowtable->type->action(net, flow, dir, flow_rule);
	if (err < 0) {
		/* Some route builders return -1 for unresolved neighbour data. */
		if (err == -1)
			err = -EAGAIN;
		strscpy(result->reason, "cannot resolve hardware actions",
			sizeof(result->reason));
		goto err_flow_match;
	}

	return flow_rule;

err_flow_match:
	nf_flow_rule_free(flow_rule);
err_flow:
	result->error = err;
	return ERR_PTR(err);
}

static void __nf_flow_offload_destroy(struct nf_flow_rule *flow_rule)
{
	struct flow_action_entry *entry;
	int i;

	for (i = 0; i < flow_rule->rule->action.num_entries; i++) {
		entry = &flow_rule->rule->action.entries[i];
		if (entry->id != FLOW_ACTION_REDIRECT)
			continue;

		dev_put(entry->dev);
	}
	nf_flow_rule_free(flow_rule);
}

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
static void nf_flow_stats_scope_get(const struct flow_stats_scope *scope)
{
	nf_flow_clients_scope_get(scope->owner);
	__module_get(THIS_MODULE);
}

static void nf_flow_stats_scope_put(const struct flow_stats_scope *scope)
{
	nf_flow_clients_scope_put(scope->owner);
	module_put(THIS_MODULE);
}

static bool nf_flow_hw_lower_tstats_dev(struct net_device *dev)
{
	struct list_head *iter;

	if (!dev || dev->pcpu_stat_type != NETDEV_PCPU_STAT_TSTATS)
		return false;
	if (dev->type != ARPHRD_ETHER || (dev->flags & IFF_LOOPBACK))
		return false;
	if (netif_is_bridge_master(dev) || is_vlan_dev(dev) ||
	    (dev->priv_flags & (IFF_MACVLAN | IFF_BONDING)))
		return false;
	iter = &dev->adj_list.lower;
	return !netdev_next_lower_dev_rcu(dev, &iter);
}

static void nf_flow_stats_scope_account(const struct flow_stats_scope *scope,
				      u64 packets, u64 bytes)
{
	struct net *net;
	u32 path0 = scope->path[0] & 0x0000ffffU;
	u32 path1 = scope->path[1] & 0x0000ffffU;
	u32 path2 = scope->path[2] & 0x0000ffffU;
	u32 path3 = scope->path[3] & 0x0000ffffU;
	int d;

	/* Aggregate endpoint bytes never enter an arbitrary Conntrack record. */
	nf_flow_clients_account_scope(scope->src, scope->dst, bytes);

	rcu_read_lock();
	net = nf_flow_clients_scope_net(scope->owner);
	if (net)
		nf_flow_sqm_account_scope(net, scope->path, packets, bytes);

	if (!net)
		goto unlock;
	for (d = 0; d < 2; d++) {
		u32 lower = d ? path2 : path0;
		u32 upper = d ? path3 : path1;
		u32 ifidxs[2] = { lower, (upper && upper != lower) ? upper : 0 };
		int k;

		for (k = 0; k < 2; k++) {
			struct pcpu_sw_netstats *tstats;
			struct net_device *dev;

			if (!ifidxs[k])
				continue;
			dev = dev_get_by_index_rcu(net, ifidxs[k]);
			if (k == 0 ? !nf_flow_hw_lower_tstats_dev(dev) :
				     (!dev || dev->pcpu_stat_type != NETDEV_PCPU_STAT_TSTATS))
				continue;
			local_bh_disable();
			tstats = this_cpu_ptr(dev->tstats);
			u64_stats_update_begin(&tstats->syncp);
			if (!d) {
				u64_stats_add(&tstats->tx_packets, packets);
				u64_stats_add(&tstats->tx_bytes, bytes);
			} else {
				u64_stats_add(&tstats->rx_packets, packets);
				u64_stats_add(&tstats->rx_bytes, bytes);
			}
			u64_stats_update_end(&tstats->syncp);
			local_bh_enable();
		}
	}
unlock:
	rcu_read_unlock();
}
#endif

static void nf_flow_offload_init(struct flow_cls_offload *cls_flow,
				 __be16 proto, int priority,
				 enum flow_cls_command cmd,
				 const struct flow_offload_tuple *tuple,
				 struct netlink_ext_ack *extack)
{
	cls_flow->common.protocol = proto;
	cls_flow->common.prio = priority;
	cls_flow->common.extack = extack;
	cls_flow->command = cmd;
	cls_flow->cookie = (unsigned long)tuple;
	cls_flow->mtu = tuple ? tuple->mtu : 0;
}

static bool nf_flow_hw_dir_due(const struct nf_flow_hw_dir *hw)
{
	u8 state = READ_ONCE(hw->state);

	return state == NF_FLOW_HW_UNTRIED ||
	       (state == NF_FLOW_HW_RETRY &&
		nf_flow_timeout_delta(READ_ONCE(hw->retry_at)) <= 0);
}

static bool nf_flow_hw_add_needed(struct nf_flowtable *flowtable,
				  struct flow_offload *flow)
{
	struct net *net = read_pnet(&flowtable->net);
	bool bidir = test_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags);
	u8 wanted = 0;
	bool needed = false;

	if (nf_flow_sqm_sync_needed(net, flow))
		return true;

	if (nf_flow_sqm_dir_allow_hw(net, flow, FLOW_OFFLOAD_DIR_ORIGINAL)) {
		wanted |= BIT(FLOW_OFFLOAD_DIR_ORIGINAL);
		needed |= nf_flow_hw_dir_due(&flow->hw[FLOW_OFFLOAD_DIR_ORIGINAL]);
	} else if (READ_ONCE(flow->hw_mask) & BIT(FLOW_OFFLOAD_DIR_ORIGINAL)) {
		return true;
	}

	if (bidir) {
		if (nf_flow_sqm_dir_allow_hw(net, flow, FLOW_OFFLOAD_DIR_REPLY)) {
			wanted |= BIT(FLOW_OFFLOAD_DIR_REPLY);
			needed |= nf_flow_hw_dir_due(&flow->hw[FLOW_OFFLOAD_DIR_REPLY]);
		} else if (READ_ONCE(flow->hw_mask) & BIT(FLOW_OFFLOAD_DIR_REPLY)) {
			return true;
		}
	}

	if (READ_ONCE(flow->hw_mask) == wanted)
		return false;
	return needed;
}

static void nf_flow_hw_record(struct flow_offload *flow, int dir,
			      const struct nf_flow_hw_result *result,
			      bool add_attempt)
{
	struct nf_flow_hw_dir *hw = &flow->hw[dir];
	u32 delay;

	spin_lock_bh(&flow->hw_lock);
	if (add_attempt && hw->attempts != U32_MAX)
		hw->attempts++;
	if (add_attempt)
		hw->stats_error = 0;
	hw->error = result->error;
	strscpy(hw->reason, result->reason, sizeof(hw->reason));
	if (!result->error) {
		WRITE_ONCE(hw->state, NF_FLOW_HW_INSTALLED);
		hw->failures = 0;
		WRITE_ONCE(hw->retry_at, 0);
		hw->stats_error = 0;
	} else {
		hw->failures = min_t(u8, hw->failures + 1, NF_FLOW_HW_RETRY_MAX_SHIFT + 1);
		if (result->error == -EOPNOTSUPP) {
			/* Cached only until this flow is destroyed/re-admitted. */
			WRITE_ONCE(hw->state, NF_FLOW_HW_UNSUPPORTED);
			WRITE_ONCE(hw->retry_at, 0);
		} else {
			WRITE_ONCE(hw->state, NF_FLOW_HW_RETRY);
			delay = HZ << (hw->failures - 1);
			WRITE_ONCE(hw->retry_at, nf_flowtable_time_stamp + delay);
		}
	}
	if (hw->state == NF_FLOW_HW_INSTALLED)
		WRITE_ONCE(flow->hw_mask, flow->hw_mask | BIT(dir));
	else
		WRITE_ONCE(flow->hw_mask, flow->hw_mask & ~BIT(dir));
	spin_unlock_bh(&flow->hw_lock);
}

/* Called from offload workqueue context, never from the packet datapath. */
static void nf_flow_hw_sync(struct flow_offload *flow)
{
	u8 mask = 0;
	int dir;

	spin_lock_bh(&flow->hw_lock);
	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++)
		if (flow->hw[dir].state == NF_FLOW_HW_INSTALLED)
			mask |= BIT(dir);
	WRITE_ONCE(flow->hw_mask, mask);
	spin_unlock_bh(&flow->hw_lock);
	/* Preserve the existing ABI: HW_OFFLOAD means at least one direction. */
	if (mask)
		set_bit(IPS_HW_OFFLOAD_BIT, &flow->ct->status);
	else
		clear_bit(IPS_HW_OFFLOAD_BIT, &flow->ct->status);
	nf_flow_clients_hw(flow, mask);
}

static const char *nf_flow_hw_error_message(int error)
{
	switch (error) {
	case -EOPNOTSUPP:
		return "hardware does not support this rule";
	case -ENOSPC:
		return "hardware resources exhausted";
	case -ENOMEM:
		return "hardware backend allocation failed";
	case -EAGAIN:
		return "hardware dependency not ready";
	case -EEXIST:
		return "conflicting hardware rule";
	case -ENETDOWN:
		return "hardware datapath not ready";
	case -ENOENT:
		return "hardware rule not found";
	default:
		return "hardware callback failed";
	}
}

static int nf_flow_offload_tuple(struct nf_flowtable *flowtable,
				 struct flow_offload *flow,
				 struct nf_flow_rule *flow_rule,
				 enum flow_offload_tuple_dir dir,
				 int priority, int cmd,
				 struct flow_stats *stats,
				 struct list_head *block_cb_list,
				 struct nf_flow_hw_result *result)
{
	struct flow_cls_offload cls_flow = {};
	struct netlink_ext_ack extack = {};
	struct flow_block_cb *block_cb;
	__be16 proto = ETH_P_ALL;
	struct nf_flow_hw_result failure = {
		.error = -ENODEV,
		.reason = "no hardware offload callback",
	};
	bool had_error = false;
	int err, i = 0;

	nf_flow_offload_init(&cls_flow, proto, priority, cmd,
			     &flow->tuplehash[dir].tuple, &extack);
	if (cmd == FLOW_CLS_REPLACE)
		cls_flow.rule = flow_rule->rule;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	/* Endpoint records live until netns teardown; drivers only compare tokens.
	 * Do not group different flowtables, endpoint directions or PPP devices.
	 * Suspect high-port flows holding an SQM probe use a dedicated counter.
	 */
	if (
#ifdef CONFIG_NF_FLOW_TABLE_SQM
	    !READ_ONCE(flow->sqm_hw_probe) &&
#endif
	    true) {
		struct net *ft_net = read_pnet(&flowtable->net);

		cls_flow.stats_scope.src = flow->client_ip[!dir] ?: flow->client[!dir];
		cls_flow.stats_scope.dst = flow->client_ip[dir] ?: flow->client[dir];
		if (cls_flow.stats_scope.src || cls_flow.stats_scope.dst) {
			int d;

			cls_flow.stats_scope.owner = nf_flow_clients_scope_owner(ft_net);
			cls_flow.stats_scope.domain = flowtable;
			cls_flow.stats_scope.get = nf_flow_stats_scope_get;
			cls_flow.stats_scope.put = nf_flow_stats_scope_put;
			cls_flow.stats_scope.account = nf_flow_stats_scope_account;
			for (d = 0; d < FLOW_OFFLOAD_DIR_MAX; d++) {
				const struct flow_offload_tuple *t = &flow->tuplehash[d ^ dir].tuple;

				if (t->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT) {
					cls_flow.stats_scope.path[d * 2] = t->out.ifidx;
					cls_flow.stats_scope.path[d * 2 + 1] = t->out.encap_ifidx;
				} else if (t->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
					   t->dst_cache && t->dst_cache->dev) {
					cls_flow.stats_scope.path[d * 2] = t->dst_cache->dev->ifindex;
				}
			}
			nf_flow_sqm_pack_scope(ft_net, flow, dir,
					       cls_flow.stats_scope.path);
		}
	}
#endif

	down_read(&flowtable->flow_block_lock);
	list_for_each_entry(block_cb, block_cb_list, list) {
		/* Extack belongs to this invocation, not the preceding callback. */
		memset(&extack, 0, sizeof(extack));
		err = block_cb->cb(TC_SETUP_CLSFLOWER, &cls_flow,
				   block_cb->cb_priv);
		if (err < 0) {
			/*
			 * One transiently unavailable backend must not be hidden
			 * by another backend's permanent EOPNOTSUPP.
			 */
			if (!had_error ||
			    (failure.error == -EOPNOTSUPP && err != -EOPNOTSUPP)) {
				failure.error = err;
				strscpy(failure.reason,
					extack._msg ?: nf_flow_hw_error_message(err),
					sizeof(failure.reason));
			}
			had_error = true;
			continue;
		}

		i++;
	}
	up_read(&flowtable->flow_block_lock);

	if (stats)
		memcpy(stats, &cls_flow.stats, sizeof(*stats));

	if (result) {
		if (i)
			memset(result, 0, sizeof(*result));
		else
			*result = failure;
	}
	return i ?: failure.error;
}

static int flow_offload_tuple_add(struct flow_offload_work *offload,
				  struct nf_flow_rule *flow_rule,
				  enum flow_offload_tuple_dir dir,
				  struct nf_flow_hw_result *result,
				  struct flow_stats *stats)
{
	return nf_flow_offload_tuple(offload->flowtable, offload->flow,
				     flow_rule, dir,
				     offload->flowtable->priority,
				     FLOW_CLS_REPLACE, stats,
				     &offload->flowtable->flow_block.cb_list, result);
}

static int flow_offload_tuple_del(struct flow_offload_work *offload,
				  enum flow_offload_tuple_dir dir,
				  struct flow_stats *stats,
				  struct nf_flow_hw_result *result)
{
	return nf_flow_offload_tuple(offload->flowtable, offload->flow, NULL, dir,
			      offload->flowtable->priority,
			      FLOW_CLS_DESTROY, stats,
			      &offload->flowtable->flow_block.cb_list, result);
}

static void nf_flow_hw_lower_acct(const struct flow_offload *flow,
				  enum flow_offload_tuple_dir dir,
				  u64 packets, u64 bytes)
{
	struct net *net = nf_ct_net(flow->ct);
	int d;

	if (!net)
		return;
	rcu_read_lock();
	for (d = 0; d < 2; d++) {
		const struct flow_offload_tuple *t =
			&flow->tuplehash[d ? !dir : dir].tuple;
		struct pcpu_sw_netstats *tstats;
		struct net_device *dev;
		u32 ifidx = 0;

		if (t->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT)
			ifidx = t->out.ifidx;
		else if (t->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
			 t->dst_cache && t->dst_cache->dev)
			ifidx = t->dst_cache->dev->ifindex;
		if (!ifidx)
			continue;
		dev = dev_get_by_index_rcu(net, ifidx);
		if (!nf_flow_hw_lower_tstats_dev(dev))
			continue;
		local_bh_disable();
		tstats = this_cpu_ptr(dev->tstats);
		u64_stats_update_begin(&tstats->syncp);
		if (!d) {
			u64_stats_add(&tstats->tx_packets, packets);
			u64_stats_add(&tstats->tx_bytes, bytes);
		} else {
			u64_stats_add(&tstats->rx_packets, packets);
			u64_stats_add(&tstats->rx_bytes, bytes);
		}
		u64_stats_update_end(&tstats->syncp);
		local_bh_enable();
	}
	rcu_read_unlock();
}

static void flow_offload_stats_account(struct flow_offload_work *offload,
				       int dir, const struct flow_stats *stats)
{
	if (!stats->pkts)
		return;
	if (offload->flowtable->flags & NF_FLOWTABLE_COUNTER)
		nf_ct_acct_add(offload->flow->ct, dir, stats->pkts, stats->bytes);
	nf_flow_clients_account(offload->flow, dir, stats->bytes, true);
	nf_flow_sqm_account(offload->flow, dir, stats->pkts, stats->bytes, true);
	nf_flow_encap_tx_acct(offload->flow, dir, stats->pkts, stats->bytes);
	nf_flow_encap_rx_acct(offload->flow, dir, stats->pkts, stats->bytes);
	nf_flow_hw_lower_acct(offload->flow, dir, stats->pkts, stats->bytes);
}

static void flow_offload_work_add(struct flow_offload_work *offload)
{
	struct net *net = read_pnet(&offload->flowtable->net);
	struct flow_offload *flow = offload->flow;
	struct nf_flow_hw_result result;
	struct nf_flow_rule *rule;
	struct flow_stats stats;
	u32 want_tok, cur_tok = 0;
	bool qos_sync, all_settled = true;
	int dir;

	if (nf_flow_sqm_should_teardown(net, flow))
		flow_offload_teardown(flow);

	if (nf_flowtable_closing(offload->flowtable) ||
	    test_bit(NF_FLOW_TEARDOWN, &flow->flags) ||
	    test_bit(NF_FLOW_CLOSING, &flow->flags) ||
	    test_bit(NF_FLOW_WANT_DEL, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DYING, &flow->flags))
		return;

	want_tok = nf_flow_sqm_qos_token(net, flow);
#ifdef CONFIG_NF_FLOW_TABLE_SQM
	cur_tok = READ_ONCE(flow->sqm_qos_token);
#endif
	qos_sync = want_tok != cur_tok;

	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++) {
		u8 state;

		if (dir == FLOW_OFFLOAD_DIR_REPLY &&
		    !test_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags))
			break;

		state = READ_ONCE(flow->hw[dir].state);
		if (!nf_flow_sqm_dir_allow_hw(net, flow, dir)) {
			if (state == NF_FLOW_HW_INSTALLED) {
				int ret;

				memset(&stats, 0, sizeof(stats));
				memset(&result, 0, sizeof(result));
				ret = flow_offload_tuple_del(offload, dir,
							     &stats, &result);
				flow_offload_stats_account(offload, dir, &stats);
				spin_lock_bh(&flow->hw_lock);
				if (ret < 0 && ret != -ENOENT && ret != -ENODEV) {
					flow->hw[dir].error = ret;
					strscpy(flow->hw[dir].reason, result.reason,
						sizeof(flow->hw[dir].reason));
					WRITE_ONCE(flow->hw[dir].state,
						   NF_FLOW_HW_QUARANTINED);
					all_settled = false;
				} else {
					flow->hw[dir].error = 0;
					strscpy(flow->hw[dir].reason,
						"SQM software fallback",
						sizeof(flow->hw[dir].reason));
					WRITE_ONCE(flow->hw[dir].state,
						   NF_FLOW_HW_REMOVED);
					WRITE_ONCE(flow->hw_mask,
						   flow->hw_mask & ~BIT(dir));
				}
				WRITE_ONCE(flow->hw[dir].retry_at, 0);
				spin_unlock_bh(&flow->hw_lock);
			}
			continue;
		}

		if (!nf_flow_hw_dir_due(&flow->hw[dir]) &&
		    !(qos_sync && (state == NF_FLOW_HW_INSTALLED ||
				   state == NF_FLOW_HW_REMOVED)))
			continue;

		memset(&result, 0, sizeof(result));
		rule = nf_flow_offload_rule_alloc(net, offload, dir, &result);
		if (!IS_ERR(rule)) {
			memset(&stats, 0, sizeof(stats));
			flow_offload_tuple_add(offload, rule, dir, &result, &stats);
			flow_offload_stats_account(offload, dir, &stats);
			__nf_flow_offload_destroy(rule);
		}
		nf_flow_hw_record(flow, dir, &result, true);
		if (dir != FLOW_OFFLOAD_DIR_ORIGINAL &&
		    READ_ONCE(flow->hw[dir].state) == NF_FLOW_HW_RETRY)
			all_settled = false;
	}
	if (READ_ONCE(flow->hw[FLOW_OFFLOAD_DIR_ORIGINAL].state) ==
	    NF_FLOW_HW_RETRY) {
		if (test_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags) &&
		    READ_ONCE(flow->hw[FLOW_OFFLOAD_DIR_REPLY].state) ==
		    NF_FLOW_HW_INSTALLED &&
		    nf_flow_sqm_dir_allow_hw(net, flow,
					     FLOW_OFFLOAD_DIR_ORIGINAL)) {
			memset(&result, 0, sizeof(result));
			rule = nf_flow_offload_rule_alloc(
				net, offload, FLOW_OFFLOAD_DIR_ORIGINAL, &result);
			if (!IS_ERR(rule)) {
				memset(&stats, 0, sizeof(stats));
				flow_offload_tuple_add(
					offload, rule,
					FLOW_OFFLOAD_DIR_ORIGINAL,
					&result, &stats);
				flow_offload_stats_account(
					offload, FLOW_OFFLOAD_DIR_ORIGINAL,
					&stats);
				__nf_flow_offload_destroy(rule);
			}
			nf_flow_hw_record(flow, FLOW_OFFLOAD_DIR_ORIGINAL,
					  &result, true);
		}
		if (READ_ONCE(flow->hw[FLOW_OFFLOAD_DIR_ORIGINAL].state) ==
		    NF_FLOW_HW_RETRY)
			all_settled = false;
	}
#ifdef CONFIG_NF_FLOW_TABLE_SQM
	if (all_settled)
		WRITE_ONCE(flow->sqm_qos_token, want_tok);
#endif
	nf_flow_hw_sync(flow);
}

static int flow_offload_tuple_stats(struct flow_offload_work *offload,
				     enum flow_offload_tuple_dir dir,
				     struct flow_stats *stats,
				     struct nf_flow_hw_result *result)
{
	return nf_flow_offload_tuple(offload->flowtable, offload->flow, NULL, dir,
				    offload->flowtable->priority,
				    FLOW_CLS_STATS, stats,
				    &offload->flowtable->flow_block.cb_list, result);
}

static void flow_offload_work_stats(struct flow_offload_work *offload)
{
	struct flow_stats stats[FLOW_OFFLOAD_DIR_MAX] = {};
	struct flow_offload *flow = offload->flow;
	struct nf_flow_hw_result result;
	int dir;
	int ret;
	u64 lastused;

	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++) {
		/* A software-only direction is not a missing hardware counter. */
		if (!(READ_ONCE(flow->hw_mask) & BIT(dir)))
			continue;
		ret = flow_offload_tuple_stats(offload, dir, &stats[dir], &result);
		spin_lock_bh(&flow->hw_lock);
		flow->hw[dir].stats_error = ret < 0 ? ret : 0;
		if (ret < 0)
			strscpy(flow->hw[dir].reason, result.reason,
				sizeof(flow->hw[dir].reason));
		else
			flow->hw[dir].reason[0] = '\0';
		spin_unlock_bh(&flow->hw_lock);
		if (ret >= 0)
			continue;
		/* A disappearing rule is normal; a final valid sample may follow it. */
		if (ret != -ENOENT || !stats[dir].used_hw_stats_valid)
			memset(&stats[dir], 0, sizeof(stats[dir]));
		if (ret != -ENOENT)
			nf_flow_clients_stats_error(flow);
		/* ENOENT confirms absence; I/O errors do not prove rule removal. */
		if (ret == -ENOENT)
			nf_flow_hw_record(flow, dir, &result, false);
	}
	nf_flow_hw_sync(flow);

	{
		u64 best_lastused = 0;
		bool have_lastused = false;

		for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++) {
			if (!stats[dir].lastused)
				continue;
			if (!have_lastused ||
			    time_after64(stats[dir].lastused, best_lastused)) {
				best_lastused = stats[dir].lastused;
				have_lastused = true;
			}
		}
		if (have_lastused) {
			u32 cand = (u32)best_lastused +
				   flow_offload_get_timeout(offload->flow);
			u32 cur = READ_ONCE(offload->flow->timeout);

			if ((s32)(cand - cur) > 0)
				WRITE_ONCE(offload->flow->timeout, cand);
		}
		(void)lastused;
	}

	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++)
		flow_offload_stats_account(offload, dir, &stats[dir]);
}

static void flow_offload_work_del(struct flow_offload_work *offload)
{
	struct flow_offload *flow = offload->flow;
	struct nf_flow_hw_result result;
	struct flow_stats stats;
	int dir, ret;

	/* Ordinary drivers may settle counters only through STATS. */
	flow_offload_work_stats(offload);
	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++) {
		if (dir == FLOW_OFFLOAD_DIR_REPLY &&
		    !test_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags))
			break;
		memset(&stats, 0, sizeof(stats));
		/* Also discard any backend bookkeeping for refused rules. */
		ret = flow_offload_tuple_del(offload, dir, &stats, &result);
		flow_offload_stats_account(offload, dir, &stats);
		spin_lock_bh(&flow->hw_lock);
		if (ret < 0 && ret != -ENOENT && ret != -ENODEV) {
			/* The backend must quarantine its uncertain allocations. */
			flow->hw[dir].error = ret;
			strscpy(flow->hw[dir].reason, result.reason,
				sizeof(flow->hw[dir].reason));
			WRITE_ONCE(flow->hw[dir].state, NF_FLOW_HW_QUARANTINED);
		} else {
			flow->hw[dir].error = 0;
			flow->hw[dir].reason[0] = '\0';
			WRITE_ONCE(flow->hw[dir].state, NF_FLOW_HW_REMOVED);
		}
		WRITE_ONCE(flow->hw[dir].retry_at, 0);
		spin_unlock_bh(&flow->hw_lock);
	}
	nf_flow_hw_sync(flow);
	/* Software teardown is complete; quarantined resources belong to driver. */
	set_bit(NF_FLOW_HW_DEAD, &flow->flags);
}

static void flow_offload_queue_work(struct flow_offload_work *offload);

static void flow_offload_work_handler(struct work_struct *work)
{
	struct flow_offload_work *offload;
	struct nf_flowtable *flowtable;
	struct net *net;
	bool kick_gc;

	offload = container_of(work, struct flow_offload_work, work);
	flowtable = offload->flowtable;
	net = read_pnet(&flowtable->net);
	switch (offload->cmd) {
		case FLOW_CLS_REPLACE:
			flow_offload_work_add(offload);
			NF_FLOW_TABLE_STAT_DEC_ATOMIC(net, count_wq_add);
			break;
		case FLOW_CLS_DESTROY:
			flow_offload_work_del(offload);
			NF_FLOW_TABLE_STAT_DEC_ATOMIC(net, count_wq_del);
			break;
		case FLOW_CLS_STATS:
			flow_offload_work_stats(offload);
			NF_FLOW_TABLE_STAT_DEC_ATOMIC(net, count_wq_stats);
			break;
		default:
			WARN_ON_ONCE(1);
	}
	kick_gc = (offload->cmd == FLOW_CLS_DESTROY) ||
		  test_bit(NF_FLOW_TEARDOWN, &offload->flow->flags);
	for (;;) {
		if (offload->cmd != FLOW_CLS_DESTROY &&
		    !test_bit(NF_FLOW_HW_DEAD, &offload->flow->flags) &&
		    test_and_clear_bit(NF_FLOW_WANT_DEL,
				       &offload->flow->flags)) {
			set_bit(NF_FLOW_HW_DYING, &offload->flow->flags);
			if (offload->cmd == FLOW_CLS_STATS) {
				offload->cmd = FLOW_CLS_DESTROY;
				INIT_WORK(&offload->work,
					  flow_offload_work_handler);
				flow_offload_queue_work(offload);
				return;
			}
			flow_offload_work_del(offload);
			kick_gc = true;
		}
		smp_mb__before_atomic();
		clear_bit(NF_FLOW_PENDING, &offload->flow->flags);
		smp_mb__after_atomic();
		if (offload->cmd == FLOW_CLS_DESTROY ||
		    test_bit(NF_FLOW_HW_DEAD, &offload->flow->flags) ||
		    !test_bit(NF_FLOW_WANT_DEL, &offload->flow->flags) ||
		    test_and_set_bit(NF_FLOW_PENDING, &offload->flow->flags))
			break;
	}
	if (kick_gc && !nf_flowtable_closing(flowtable))
		mod_delayed_work(system_power_efficient_wq,
				 &flowtable->gc_work, 0);

	kfree(offload);
}

static unsigned int nf_flow_offload_shard(const struct flow_offload *flow)
{
	const struct flow_offload_tuple *t =
		&flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple;
	u32 v = ((u32)t->l3proto << 16) ^ t->l4proto ^
		((__force u16)t->src_port ^ (__force u16)t->dst_port);

	if (t->l3proto == NFPROTO_IPV4) {
		v ^= (__force u32)(t->src_v4.s_addr ^ t->dst_v4.s_addr);
	} else if (t->l3proto == NFPROTO_IPV6) {
		v ^= (__force u32)(t->src_v6.s6_addr32[0] ^ t->dst_v6.s6_addr32[0] ^
				   t->src_v6.s6_addr32[1] ^ t->dst_v6.s6_addr32[1] ^
				   t->src_v6.s6_addr32[2] ^ t->dst_v6.s6_addr32[2] ^
				   t->src_v6.s6_addr32[3] ^ t->dst_v6.s6_addr32[3]);
	}
	return jhash_1word(v, 0x46545751U) & (NF_FLOW_OFFLOAD_SHARDS - 1);
}

static void flow_offload_queue_work(struct flow_offload_work *offload)
{
	struct net *net = read_pnet(&offload->flowtable->net);
	unsigned int shard;

	if (offload->cmd == FLOW_CLS_REPLACE) {
		shard = nf_flow_offload_shard(offload->flow);
		NF_FLOW_TABLE_STAT_INC_ATOMIC(net, count_wq_add);
		queue_work(nf_flow_offload_shard_wq[shard], &offload->work);
	} else if (offload->cmd == FLOW_CLS_DESTROY) {
		shard = nf_flow_offload_shard(offload->flow);
		NF_FLOW_TABLE_STAT_INC_ATOMIC(net, count_wq_del);
		queue_work(nf_flow_offload_shard_wq[shard], &offload->work);
	} else {
		NF_FLOW_TABLE_STAT_INC_ATOMIC(net, count_wq_stats);
		queue_work(nf_flow_offload_stats_wq, &offload->work);
	}
}

static struct flow_offload_work *
nf_flow_offload_work_alloc(struct nf_flowtable *flowtable,
			   struct flow_offload *flow, unsigned int cmd)
{
	struct flow_offload_work *offload;

	if (test_and_set_bit(NF_FLOW_PENDING, &flow->flags))
		return NULL;

	offload = kmalloc_obj(struct flow_offload_work, GFP_ATOMIC);
	if (!offload) {
		clear_bit(NF_FLOW_PENDING, &flow->flags);
		return NULL;
	}

	offload->cmd = cmd;
	offload->flow = flow;
	offload->flowtable = flowtable;
	INIT_WORK(&offload->work, flow_offload_work_handler);

	return offload;
}

static bool nf_flow_offload_tuple_tun_supported(const struct flow_offload_tuple *t)
{
	if (t->xmit_type == FLOW_OFFLOAD_XMIT_XFRM)
		return false;
	if (t->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT &&
	    is_zero_ether_addr(t->out.h_dest))
		return false;
	if (t->tun_num > 1)
		return false;
	if (t->tun_num == 1 &&
	    !(t->tun.l3_proto == NFPROTO_IPV6 &&
	      t->tun.inner_proto == IPPROTO_IPIP))
		return false;
	if (t->out_tun.active &&
	    !(t->out_tun.l3_proto == NFPROTO_IPV6 &&
	      t->out_tun.inner_proto == IPPROTO_IPIP))
		return false;
	return true;
}

static bool nf_flow_offload_unsupported(struct flow_offload *flow)
{
	if (!nf_flow_offload_tuple_tun_supported(&flow->tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple) ||
	    !nf_flow_offload_tuple_tun_supported(&flow->tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple))
		return true;

	return false;
}

void nf_flow_offload_refresh(struct nf_flowtable *flowtable,
			     struct flow_offload *flow)
{
	struct flow_offload_work *offload;

	if (nf_flowtable_closing(flowtable) ||
	    test_bit(NF_FLOW_TEARDOWN, &flow->flags) ||
	    test_bit(NF_FLOW_CLOSING, &flow->flags) ||
	    test_bit(NF_FLOW_WANT_DEL, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DYING, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DEAD, &flow->flags) ||
	    test_bit(NF_FLOW_PENDING, &flow->flags) ||
	    !nf_flow_hw_add_needed(flowtable, flow))
		return;

	offload = nf_flow_offload_work_alloc(flowtable, flow, FLOW_CLS_REPLACE);
	if (!offload)
		return;

	flow_offload_queue_work(offload);
}

void nf_flow_offload_add(struct nf_flowtable *flowtable,
			 struct flow_offload *flow)
{
	if (nf_flowtable_closing(flowtable) ||
	    nf_flow_offload_unsupported(flow))
		return;

	set_bit(NF_FLOW_HW, &flow->flags);
	nf_flow_offload_refresh(flowtable, flow);
}

void nf_flow_offload_del(struct nf_flowtable *flowtable,
			 struct flow_offload *flow)
{
	struct flow_offload_work *offload;

	if (test_bit(NF_FLOW_HW_DYING, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DEAD, &flow->flags))
		return;

	set_bit(NF_FLOW_WANT_DEL, &flow->flags);
	smp_mb__after_atomic();

	offload = nf_flow_offload_work_alloc(flowtable, flow, FLOW_CLS_DESTROY);
	if (!offload)
		return;

	clear_bit(NF_FLOW_WANT_DEL, &flow->flags);
	set_bit(NF_FLOW_HW_DYING, &flow->flags);
	flow_offload_queue_work(offload);
}

void nf_flow_offload_stats(struct nf_flowtable *flowtable,
			   struct flow_offload *flow)
{
	struct flow_offload_work *offload;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	u64 now = get_jiffies_64(), interval = 0;
#endif
	__s32 delta;

	if (nf_flowtable_closing(flowtable) ||
	    test_bit(NF_FLOW_TEARDOWN, &flow->flags) ||
	    test_bit(NF_FLOW_WANT_DEL, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DYING, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DEAD, &flow->flags) ||
	    !nf_flow_offload_has_hw(flow))
		return;

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	if (flowtable->clients_aggregate_stats) {
		u64 next = READ_ONCE(flow->hw_stats_next);
		unsigned long timeout = flow_offload_get_timeout(flow);

		/* A busy software fallback refreshes flow->timeout too. Basing
		 * this check on that timeout hides an invalidated HW rule forever.
		 */
		interval = max_t(u64, 1, timeout >= 10 * HZ ?
				 timeout / 2 : timeout / 10);
#ifdef CONFIG_NF_FLOW_TABLE_SQM
		if (READ_ONCE(flow->sqm_hw_probe))
			interval = min_t(u64, interval, HZ);
#endif
		if (!next) {
			/* Fresh rules already have an installation timestamp. Avoid
			 * an immediate age transaction for every short-lived BT flow.
			 */
			WRITE_ONCE(flow->hw_stats_next, now + interval);
			return;
		}
		if (time_before64(now, next))
			return;
	} else
#endif
	{
		delta = nf_flow_timeout_delta(flow->timeout);
		if (delta >= (9 * flow_offload_get_timeout(flow)) / 10)
			return;
	}

	offload = nf_flow_offload_work_alloc(flowtable, flow, FLOW_CLS_STATS);
	if (!offload)
		return;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	if (interval)
		WRITE_ONCE(flow->hw_stats_next, now + interval);
#endif
	flow_offload_queue_work(offload);
}

void nf_flow_offload_stats_force(struct nf_flowtable *table, struct flow_offload *flow)
{
	struct flow_offload_work *offload;

	if (nf_flowtable_closing(table) ||
	    test_bit(NF_FLOW_TEARDOWN, &flow->flags) ||
	    test_bit(NF_FLOW_WANT_DEL, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DYING, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DEAD, &flow->flags) ||
	    !nf_flow_offload_has_hw(flow))
		return;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	WRITE_ONCE(flow->hw_stats_next, 1);
#endif
	offload = nf_flow_offload_work_alloc(table, flow, FLOW_CLS_STATS);
	if (offload)
		flow_offload_queue_work(offload);
}

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
bool nf_flow_offload_stats_aggregate(struct nf_flowtable *table)
{
	struct flow_cls_offload cls = { .command = FLOW_CLS_STATS_AGGREGATE };
	struct flow_block_cb *cb;
	bool supported = true, found = false;

	if (nf_flowtable_closing(table))
		return false;

	cls.stats_scope.domain = table;
	down_read(&table->flow_block_lock);
	list_for_each_entry(cb, &table->flow_block.cb_list, list) {
		int ret;

		cls.aggregate_stats_supported = false;
		ret = cb->cb(TC_SETUP_CLSFLOWER, &cls, cb->cb_priv);
		found = true;
		supported &= cls.aggregate_stats_supported;
		/* A failed supported batch must not create a per-rule read storm. */
		if (ret < 0 && cls.aggregate_stats_supported)
			nf_flow_clients_batch_error(read_pnet(&table->net));
	}
	up_read(&table->flow_block_lock);
	return found && supported;
}

void nf_flow_offload_stats_flush(void)
{
	flush_workqueue(nf_flow_offload_stats_wq);
}
#endif

void nf_flow_table_offload_flush_cleanup(struct nf_flowtable *flowtable)
{
	if (nf_flowtable_hw_offload(flowtable)) {
		unsigned int i;

		for (i = 0; i < NF_FLOW_OFFLOAD_SHARDS; i++)
			flush_workqueue(nf_flow_offload_shard_wq[i]);
		nf_flow_table_gc_run(flowtable);
	}
}

#ifdef CONFIG_NF_FLOW_TABLE_PROCFS
static const char *nf_flow_hw_state_name(u8 state)
{
	switch (state) {
	case NF_FLOW_HW_INSTALLED:
		return "installed";
	case NF_FLOW_HW_RETRY:
		return "retry";
	case NF_FLOW_HW_UNSUPPORTED:
		return "unsupported";
	case NF_FLOW_HW_REMOVED:
		return "removed";
	case NF_FLOW_HW_QUARANTINED:
		return "quarantined";
	default:
		return "untried";
	}
}

void nf_flow_offload_hw_show(struct seq_file *seq, struct nf_flowtable *table,
			     struct flow_offload *flow)
{
	struct nf_flow_hw_dir hw[FLOW_OFFLOAD_DIR_MAX];
	const struct flow_offload_tuple *tuple;
	bool requested = test_bit(NF_FLOW_HW, &flow->flags);
	u8 mask;
	int dir;

	spin_lock_bh(&flow->hw_lock);
	memcpy(hw, flow->hw, sizeof(hw));
	mask = flow->hw_mask;
	spin_unlock_bh(&flow->hw_lock);
	for (dir = 0; dir < FLOW_OFFLOAD_DIR_MAX; dir++) {
		bool eligible = requested && (!dir ||
			test_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags));
		s32 delta = nf_flow_timeout_delta(hw[dir].retry_at);
		u32 retry_ms = hw[dir].state == NF_FLOW_HW_RETRY && delta > 0 ?
				jiffies_to_msecs(delta) : 0;

		tuple = &flow->tuplehash[dir].tuple;
		seq_printf(seq, "priority=%d dir=%s iif=%d family=%u proto=%u ",
			   table->priority, dir ? "reply" : "original",
			   tuple->iifidx, tuple->l3proto, tuple->l4proto);
		if (tuple->l3proto == NFPROTO_IPV4)
			seq_printf(seq, "src=%pI4 dst=%pI4 ",
				   &tuple->src_v4, &tuple->dst_v4);
		else if (tuple->l3proto == NFPROTO_IPV6)
			seq_printf(seq, "src=%pI6c dst=%pI6c ",
				   &tuple->src_v6, &tuple->dst_v6);
		seq_printf(seq, "sport=%u dport=%u hw_mask=%u state=%s errno=%d stats_errno=%d attempts=%u failures=%u retry_ms=%u pending=%d dying=%d closing=%d teardown=%d reason=\"",
			   ntohs(tuple->src_port), ntohs(tuple->dst_port), mask,
			   eligible ? nf_flow_hw_state_name(hw[dir].state) : "disabled",
			   hw[dir].error, hw[dir].stats_error, hw[dir].attempts,
			   hw[dir].failures, retry_ms,
			   test_bit(NF_FLOW_PENDING, &flow->flags),
			   test_bit(NF_FLOW_HW_DYING, &flow->flags),
			   test_bit(NF_FLOW_CLOSING, &flow->flags),
			   test_bit(NF_FLOW_TEARDOWN, &flow->flags));
		seq_escape(seq, hw[dir].reason, "\\\"\n\r\t");
		seq_puts(seq, "\"\n");
	}
}
#endif

void nf_flow_table_offload_flush(struct nf_flowtable *flowtable)
{
	if (nf_flowtable_hw_offload(flowtable)) {
		unsigned int i;

		for (i = 0; i < NF_FLOW_OFFLOAD_SHARDS; i++)
			flush_workqueue(nf_flow_offload_shard_wq[i]);
		flush_workqueue(nf_flow_offload_stats_wq);
	}
}

static int nf_flow_table_block_setup(struct nf_flowtable *flowtable,
				     struct flow_block_offload *bo,
				     enum flow_block_command cmd)
{
	struct flow_block_cb *block_cb, *next;
	int err = 0;

	down_write(&flowtable->flow_block_lock);
	switch (cmd) {
	case FLOW_BLOCK_BIND:
		list_splice(&bo->cb_list, &flowtable->flow_block.cb_list);
		break;
	case FLOW_BLOCK_UNBIND:
		list_for_each_entry_safe(block_cb, next, &bo->cb_list, list) {
			list_del(&block_cb->list);
			flow_block_cb_free(block_cb);
		}
		break;
	default:
		WARN_ON_ONCE(1);
		err = -EOPNOTSUPP;
	}
	up_write(&flowtable->flow_block_lock);

	return err;
}

static void nf_flow_table_block_offload_init(struct flow_block_offload *bo,
					     struct net *net,
					     enum flow_block_command cmd,
					     struct nf_flowtable *flowtable,
					     struct netlink_ext_ack *extack)
{
	memset(bo, 0, sizeof(*bo));
	bo->net		= net;
	bo->block	= &flowtable->flow_block;
	bo->command	= cmd;
	bo->binder_type	= FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS;
	bo->extack	= extack;
	bo->cb_list_head = &flowtable->flow_block.cb_list;
	INIT_LIST_HEAD(&bo->cb_list);
}

static void nf_flow_table_indr_cleanup(struct flow_block_cb *block_cb)
{
	struct nf_flowtable *flowtable = block_cb->indr.data;
	struct net_device *dev = block_cb->indr.dev;

	nf_flow_table_gc_cleanup(flowtable, dev);
	down_write(&flowtable->flow_block_lock);
	list_del(&block_cb->list);
	list_del(&block_cb->driver_list);
	flow_block_cb_free(block_cb);
	up_write(&flowtable->flow_block_lock);
}

static int nf_flow_table_indr_offload_cmd(struct flow_block_offload *bo,
					  struct nf_flowtable *flowtable,
					  struct net_device *dev,
					  enum flow_block_command cmd,
					  struct netlink_ext_ack *extack)
{
	nf_flow_table_block_offload_init(bo, dev_net(dev), cmd, flowtable,
					 extack);

	return flow_indr_dev_setup_offload(dev, NULL, TC_SETUP_FT, flowtable, bo,
					   nf_flow_table_indr_cleanup);
}

static int nf_flow_table_offload_cmd(struct flow_block_offload *bo,
				     struct nf_flowtable *flowtable,
				     struct net_device *dev,
				     enum flow_block_command cmd,
				     struct netlink_ext_ack *extack)
{
	int err;

	nf_flow_table_block_offload_init(bo, dev_net(dev), cmd, flowtable,
					 extack);
	down_write(&flowtable->flow_block_lock);
	err = dev->netdev_ops->ndo_setup_tc(dev, TC_SETUP_FT, bo);
	up_write(&flowtable->flow_block_lock);
	if (err < 0)
		return err;

	return 0;
}

int nf_flow_table_offload_setup(struct nf_flowtable *flowtable,
				struct net_device *dev,
				enum flow_block_command cmd)
{
	struct netlink_ext_ack extack = {};
	struct flow_block_offload bo;
	int err;

	if (!nf_flowtable_hw_offload(flowtable))
		return nf_flow_offload_xdp_setup(flowtable, dev, cmd);

	/*
	 * Drain while callbacks still exist: the last UNBIND otherwise makes
	 * final DESTROY/STATS unreachable. Serialize via gc_work inside
	 * nf_flow_table_gc_cleanup() rather than calling nf_flow_table_gc_run()
	 * concurrently with gc_work.
	 */
	if (cmd == FLOW_BLOCK_UNBIND)
		nf_flow_table_gc_cleanup(flowtable, NULL);
	if (dev->netdev_ops->ndo_setup_tc) {
		err = nf_flow_table_offload_cmd(&bo, flowtable, dev, cmd,
						&extack);
		/*
		 * Allow indirect hardware flowtable offload (e.g. ZTE NPU WiFi
		 * fastpath) to bind cfg80211/mac80211/mt76 netdevs whose
		 * ndo_setup_tc returns -EOPNOTSUPP when no WED/TC driver is
		 * attached.
		 */
		if (err == -EOPNOTSUPP)
			err = nf_flow_table_indr_offload_cmd(&bo, flowtable,
							     dev, cmd, &extack);
	} else {
		err = nf_flow_table_indr_offload_cmd(&bo, flowtable, dev, cmd,
						     &extack);
	}
	if (err < 0)
		return err;

	return nf_flow_table_block_setup(flowtable, &bo, cmd);
}
EXPORT_SYMBOL_GPL(nf_flow_table_offload_setup);

int nf_flow_table_offload_init(void)
{
	unsigned int i;

	nf_flow_rule_scratch = alloc_percpu(struct nf_flow_rule_scratch);
	if (!nf_flow_rule_scratch)
		return -ENOMEM;

	for (i = 0; i < NF_FLOW_OFFLOAD_SHARDS; i++) {
		nf_flow_offload_shard_wq[i] =
			alloc_ordered_workqueue("nf_ft_hw_%u", WQ_SYSFS, i);
		if (!nf_flow_offload_shard_wq[i])
			goto err_shard_wq;
	}

	nf_flow_offload_stats_wq  = alloc_workqueue("nf_ft_offload_stats",
						    WQ_UNBOUND | WQ_SYSFS, 1);
	if (!nf_flow_offload_stats_wq)
		goto err_shard_wq;

	return 0;

err_shard_wq:
	while (i--) {
		destroy_workqueue(nf_flow_offload_shard_wq[i]);
		nf_flow_offload_shard_wq[i] = NULL;
	}
	free_percpu(nf_flow_rule_scratch);
	nf_flow_rule_scratch = NULL;
	return -ENOMEM;
}

void nf_flow_table_offload_exit(void)
{
	unsigned int i;

	for (i = 0; i < NF_FLOW_OFFLOAD_SHARDS; i++) {
		destroy_workqueue(nf_flow_offload_shard_wq[i]);
		nf_flow_offload_shard_wq[i] = NULL;
	}
	destroy_workqueue(nf_flow_offload_stats_wq);
	free_percpu(nf_flow_rule_scratch);
	nf_flow_rule_scratch = NULL;
}
