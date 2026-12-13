#ifndef _NF_FLOW_TABLE_H
#define _NF_FLOW_TABLE_H

#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netdevice.h>
#include <linux/rhashtable-types.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_tuple_common.h>
#include <net/flow_offload.h>
#include <net/dst.h>
#include <net/ip_tunnels.h>
#include <linux/if_pppox.h>
#include <linux/ppp_defs.h>

struct nf_flow_client;
struct nf_conn;
struct sk_buff;
struct file;
struct seq_file;
struct nf_flowtable;
struct nf_flow_rule;
struct flow_offload;
enum flow_offload_tuple_dir;

struct nf_flow_key {
	struct flow_dissector_key_meta			meta;
	struct flow_dissector_key_control		control;
	struct flow_dissector_key_control		enc_control;
	struct flow_dissector_key_basic			basic;
	struct flow_dissector_key_vlan			vlan;
	struct flow_dissector_key_vlan			cvlan;
	union {
		struct flow_dissector_key_ipv4_addrs	ipv4;
		struct flow_dissector_key_ipv6_addrs	ipv6;
	};
	struct flow_dissector_key_keyid			enc_key_id;
	union {
		struct flow_dissector_key_ipv4_addrs	enc_ipv4;
		struct flow_dissector_key_ipv6_addrs	enc_ipv6;
	};
	struct flow_dissector_key_tcp			tcp;
	struct flow_dissector_key_ports			tp;
} __aligned(BITS_PER_LONG / 8); /* Ensure that we can do comparisons as longs. */

struct nf_flow_match {
	struct flow_dissector	dissector;
	struct nf_flow_key	key;
	struct nf_flow_key	mask;
};

struct nf_flow_rule {
	struct nf_flow_match	match;
	struct flow_rule	*rule;
	struct ip_tunnel_info	tun_info;
};

struct nf_flowtable_type {
	struct list_head		list;
	int				family;
	int				(*init)(struct nf_flowtable *ft);
	bool				(*gc)(const struct flow_offload *flow);
	int				(*setup)(struct nf_flowtable *ft,
						 struct net_device *dev,
						 enum flow_block_command cmd);
	int				(*action)(struct net *net,
						  struct flow_offload *flow,
						  enum flow_offload_tuple_dir dir,
						  struct nf_flow_rule *flow_rule);
	void				(*free)(struct nf_flowtable *ft);
	void				(*get)(struct nf_flowtable *ft);
	void				(*put)(struct nf_flowtable *ft);
	nf_hookfn			*hook;
	struct module			*owner;
};

enum nf_flowtable_flags {
	NF_FLOWTABLE_HW_OFFLOAD		= 0x1,	/* NFT_FLOWTABLE_HW_OFFLOAD */
	NF_FLOWTABLE_COUNTER		= 0x2,	/* NFT_FLOWTABLE_COUNTER */
};

enum nf_flowtable_state {
	NF_FLOWTABLE_CLOSING = 0,
};

struct nf_flowtable {
	unsigned int			flags;		/* readonly in datapath */
	int				priority;	/* control path (padding hole) */
	struct rhashtable		rhashtable;	/* datapath, read-mostly members come first */

	struct list_head		list;		/* slowpath parts */
	const struct nf_flowtable_type	*type;
	struct delayed_work		gc_work;
	bool				hw_resync_pending;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	u64 clients_polled_ms;
	bool clients_aggregate_stats;
#endif
	struct flow_block		flow_block;
	struct rw_semaphore		flow_block_lock; /* Guards flow_block */
	possible_net_t			net;
	unsigned long			state;
};

static inline bool nf_flowtable_hw_offload(struct nf_flowtable *flowtable)
{
	return flowtable->flags & NF_FLOWTABLE_HW_OFFLOAD;
}

static inline bool nf_flowtable_closing(const struct nf_flowtable *flowtable)
{
	return test_bit(NF_FLOWTABLE_CLOSING, &flowtable->state);
}

enum flow_offload_tuple_dir {
	FLOW_OFFLOAD_DIR_ORIGINAL = IP_CT_DIR_ORIGINAL,
	FLOW_OFFLOAD_DIR_REPLY = IP_CT_DIR_REPLY,
};
#define FLOW_OFFLOAD_DIR_MAX	IP_CT_DIR_MAX

enum flow_offload_xmit_type {
	FLOW_OFFLOAD_XMIT_UNSPEC	= 0,
	FLOW_OFFLOAD_XMIT_NEIGH,
	FLOW_OFFLOAD_XMIT_XFRM,
	FLOW_OFFLOAD_XMIT_DIRECT,
	FLOW_OFFLOAD_XMIT_TC,
};

#define NF_FLOW_TABLE_ENCAP_MAX		2

struct flow_offload_tunnel {
	union {
		struct in_addr	src_v4;
		struct in6_addr	src_v6;
	};
	union {
		struct in_addr	dst_v4;
		struct in6_addr	dst_v6;
	};
	__be32	key;
	__be16	flags;
	u8	l3_proto;
	u8	inner_proto;
};

struct flow_offload_out_tunnel {
	union {
		struct in_addr	src_v4;
		struct in6_addr	src_v6;
	};
	union {
		struct in_addr	dst_v4;
		struct in6_addr	dst_v6;
	};
	__be32	flow_word;
	__be32	label;
	__be32	gre_key;
	__be16	gre_flags;
	u8	l3_proto;
	u8	inner_proto;
	u8	tos;
	u8	ttl;
	u8	active;
};

struct flow_offload_tuple {
	union {
		struct in_addr		src_v4;
		struct in6_addr		src_v6;
	};
	union {
		struct in_addr		dst_v4;
		struct in6_addr		dst_v6;
	};
	struct {
		__be16			src_port;
		__be16			dst_port;
	};

	int				iifidx;

	u8				l3proto;
	u8				l4proto;
	struct {
		u16			id;
		__be16			proto;
	} encap[NF_FLOW_TABLE_ENCAP_MAX];

	struct flow_offload_tunnel	tun;

	/* All members above are keys for lookups, see flow_offload_hash(). */
	struct { }			__hash;

	u16				dir:2,
					xmit_type:3,
					encap_num:2,
					needs_gso_segment:1,
					tun_num:2,
					in_vlan_ingress:2;
	u16				mtu;
	u8				encap_pcp[NF_FLOW_TABLE_ENCAP_MAX];
	u32				dst_cookie;
	struct dst_entry		*dst_cache;

	union {
		struct {
			u32		ifidx;
		};
		struct {
			u32		ifidx;
			u32		encap_ifidx; /* upper device bypassed by DIRECT TX */
			u8		h_source[ETH_ALEN];
			u8		h_dest[ETH_ALEN];
		} out;
		struct {
			u32		iifidx;
		} tc;
	};
	struct flow_offload_out_tunnel	out_tun;
};

struct flow_offload_tuple_rhash {
	struct rhash_head		node;
	struct flow_offload_tuple	tuple;
};

enum nf_flow_flags {
	NF_FLOW_SNAT,
	NF_FLOW_DNAT,
	NF_FLOW_CLOSING,
	NF_FLOW_TEARDOWN,
	NF_FLOW_PENDING,
	NF_FLOW_HW,
	NF_FLOW_HW_DYING,
	NF_FLOW_WANT_DEL,
	NF_FLOW_HW_DEAD,
	NF_FLOW_HW_BIDIRECTIONAL,
	NF_FLOW_HW_ESTABLISHED,
};

enum flow_offload_type {
	NF_FLOW_OFFLOAD_UNSPEC	= 0,
	NF_FLOW_OFFLOAD_ROUTE,
};

#define NF_FLOW_HW_REASON_LEN 64

enum nf_flow_hw_state {
	NF_FLOW_HW_UNTRIED,
	NF_FLOW_HW_INSTALLED,
	NF_FLOW_HW_RETRY,
	NF_FLOW_HW_UNSUPPORTED,
	NF_FLOW_HW_REMOVED,
	NF_FLOW_HW_QUARANTINED,
};

/* Control-plane state only; the packet path never takes hw_lock. */
struct nf_flow_hw_dir {
	u32 retry_at;
	u32 attempts;
	int error;
	int stats_error;
	u8 state;
	u8 failures;
	char reason[NF_FLOW_HW_REASON_LEN];
};

struct flow_offload {
	struct flow_offload_tuple_rhash		tuplehash[FLOW_OFFLOAD_DIR_MAX];
	struct nf_conn				*ct;
	unsigned long				flags;
	u16					type;
	u32					timeout;
	struct rcu_head				rcu_head;
	/* Protects worker updates and diagnostic snapshots, not packet hints. */
	spinlock_t				hw_lock;
	struct nf_flow_hw_dir			hw[FLOW_OFFLOAD_DIR_MAX];
	u8					hw_mask;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	/* Independent of timeout: software forwarding must not defer HW repair. */
	u64 hw_stats_next;
	struct nf_flow_client *client[FLOW_OFFLOAD_DIR_MAX];
	struct nf_flow_client *client_ip[FLOW_OFFLOAD_DIR_MAX];
	u8 client_hw_mask;
	bool client_active;
#endif
#ifdef CONFIG_NF_FLOW_TABLE_SQM
	u32 sqm_qos_token;
	atomic64_t sqm_bytes[FLOW_OFFLOAD_DIR_MAX];
	atomic64_t sqm_pkts[FLOW_OFFLOAD_DIR_MAX];
	atomic64_t sqm_pend_bytes[FLOW_OFFLOAD_DIR_MAX];
	atomic64_t sqm_pend_pkts[FLOW_OFFLOAD_DIR_MAX];
	unsigned long sqm_mac_flush_ts;
	unsigned long sqm_probe_ts;
	u16 sqm_cap_cookie;
	u8 sqm_bound_queue;
	u8 sqm_probe_polls;
	u8 sqm_mac_slot;
	u8 sqm_cat_id;
	u16 sqm_app_id;
	u16 sqm_cap_id;
	u16 sqm_mac_gen;
	u32 sqm_pre_pol_mark;
	u8 sqm_mac_pol_applied;
	bool sqm_bound;
	bool sqm_hw_probe;
	bool sqm_web_probe;
	bool sqm_ack_demote;
#endif
};

static inline bool nf_flow_offload_has_hw(const struct flow_offload *flow)
{
	return READ_ONCE(flow->hw_mask) != 0;
}

#define NF_FLOW_TIMEOUT (30 * HZ)
#define nf_flowtable_time_stamp	(u32)jiffies

unsigned long flow_offload_get_timeout(struct flow_offload *flow);

static inline __s32 nf_flow_timeout_delta(unsigned int timeout)
{
	return (__s32)(timeout - nf_flowtable_time_stamp);
}

struct nf_flow_route {
	struct {
		struct dst_entry		*dst;
		struct {
			u32			ifindex;
			struct {
				u16		id;
				__be16		proto;
			} encap[NF_FLOW_TABLE_ENCAP_MAX];
			u8			encap_pcp[NF_FLOW_TABLE_ENCAP_MAX];
			struct flow_offload_tunnel tun;
			u8			num_encaps:2,
						num_tuns:2,
						ingress_vlans:2;
		} in;
		struct {
			u32			ifindex;
			u32			hw_ifindex;
			u16			tun_inner_mtu;
			u8			h_source[ETH_ALEN];
			u8			h_dest[ETH_ALEN];
			u8			needs_gso_segment:1;
			struct flow_offload_out_tunnel tun;
		} out;
		enum flow_offload_xmit_type	xmit_type;
	} tuple[FLOW_OFFLOAD_DIR_MAX];
};

struct flow_offload *flow_offload_alloc(struct nf_conn *ct);
void flow_offload_free(struct flow_offload *flow);

struct nft_flowtable;
struct nft_pktinfo;
int nft_flow_route(const struct nft_pktinfo *pkt, const struct nf_conn *ct,
		   struct nf_flow_route *route, enum ip_conntrack_dir dir,
		   struct nft_flowtable *ft);

static inline int
nf_flow_table_offload_add_cb(struct nf_flowtable *flow_table,
			     flow_setup_cb_t *cb, void *cb_priv)
{
	struct flow_block *block = &flow_table->flow_block;
	struct flow_block_cb *block_cb;
	int err = 0;

	down_write(&flow_table->flow_block_lock);
	block_cb = flow_block_cb_lookup(block, cb, cb_priv);
	if (block_cb) {
		err = -EEXIST;
		goto unlock;
	}

	block_cb = flow_block_cb_alloc(cb, cb_priv, cb_priv, NULL);
	if (IS_ERR(block_cb)) {
		err = PTR_ERR(block_cb);
		goto unlock;
	}

	list_add_tail(&block_cb->list, &block->cb_list);
	up_write(&flow_table->flow_block_lock);

	if (flow_table->type->get)
		flow_table->type->get(flow_table);
	return 0;

unlock:
	up_write(&flow_table->flow_block_lock);
	return err;
}

static inline void
nf_flow_table_offload_del_cb(struct nf_flowtable *flow_table,
			     flow_setup_cb_t *cb, void *cb_priv)
{
	struct flow_block *block = &flow_table->flow_block;
	struct flow_block_cb *block_cb;

	down_write(&flow_table->flow_block_lock);
	block_cb = flow_block_cb_lookup(block, cb, cb_priv);
	if (block_cb) {
		list_del(&block_cb->list);
		flow_block_cb_free(block_cb);
	} else {
		WARN_ON(true);
	}
	up_write(&flow_table->flow_block_lock);

	if (flow_table->type->put)
		flow_table->type->put(flow_table);
}

void flow_offload_route_init(struct flow_offload *flow,
			     struct nf_flow_route *route);

int flow_offload_add(struct nf_flowtable *flow_table, struct flow_offload *flow);
void flow_offload_refresh(struct nf_flowtable *flow_table,
			  struct flow_offload *flow, bool force);

static inline bool nf_flow_dst_check(struct flow_offload_tuple *tuple)
{
	if (!tuple->dst_cache)
		return true;

	return dst_check(tuple->dst_cache, tuple->dst_cookie);
}

void nf_flow_encap_tx_acct(const struct flow_offload *flow,
			   enum flow_offload_tuple_dir dir,
			   u64 packets, u64 bytes);
void nf_flow_encap_rx_acct(const struct flow_offload *flow,
			   enum flow_offload_tuple_dir dir,
			   u64 packets, u64 bytes);

struct flow_offload_tuple_rhash *flow_offload_lookup(struct nf_flowtable *flow_table,
						     struct flow_offload_tuple *tuple);
void nf_flow_table_gc_run(struct nf_flowtable *flow_table);
void nf_flow_table_kick_gc(struct net *net);
void nf_flow_table_hw_resync(struct net *net);
void nf_flow_offload_stats_force(struct nf_flowtable *table,
				 struct flow_offload *flow);
void nf_flow_table_gc_cleanup(struct nf_flowtable *flowtable,
			      struct net_device *dev);
void nf_flow_table_cleanup(struct net_device *dev);

int nf_flow_table_init(struct nf_flowtable *flow_table);
void nf_flow_table_free(struct nf_flowtable *flow_table);

void flow_offload_teardown(struct flow_offload *flow);

void nf_flow_snat_port(const struct flow_offload *flow,
		       struct sk_buff *skb, unsigned int thoff,
		       u8 protocol, enum flow_offload_tuple_dir dir);
void nf_flow_dnat_port(const struct flow_offload *flow,
		       struct sk_buff *skb, unsigned int thoff,
		       u8 protocol, enum flow_offload_tuple_dir dir);

struct flow_ports {
	__be16 source, dest;
};

struct nf_flowtable *nf_flowtable_by_dev(const struct net_device *dev);
int nf_flow_offload_xdp_setup(struct nf_flowtable *flowtable,
			      struct net_device *dev,
			      enum flow_block_command cmd);

unsigned int nf_flow_offload_ip_hook(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state);
unsigned int nf_flow_offload_ipv6_hook(void *priv, struct sk_buff *skb,
				       const struct nf_hook_state *state);

#if (IS_BUILTIN(CONFIG_NF_FLOW_TABLE) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF)) || \
    (IS_MODULE(CONFIG_NF_FLOW_TABLE) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF_MODULES))
extern int nf_flow_register_bpf(void);
#else
static inline int nf_flow_register_bpf(void)
{
	return 0;
}
#endif

#define MODULE_ALIAS_NF_FLOWTABLE(family)	\
	MODULE_ALIAS("nf-flowtable-" __stringify(family))

void nf_flow_offload_add(struct nf_flowtable *flowtable,
			 struct flow_offload *flow);
void nf_flow_offload_refresh(struct nf_flowtable *flowtable,
			     struct flow_offload *flow);
void nf_flow_offload_del(struct nf_flowtable *flowtable,
			 struct flow_offload *flow);
void nf_flow_offload_stats(struct nf_flowtable *flowtable,
			   struct flow_offload *flow);

void nf_flow_table_offload_flush(struct nf_flowtable *flowtable);
void nf_flow_table_offload_flush_cleanup(struct nf_flowtable *flowtable);

int nf_flow_table_offload_setup(struct nf_flowtable *flowtable,
				struct net_device *dev,
				enum flow_block_command cmd);
int nf_flow_rule_route_ipv4(struct net *net, struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir,
			    struct nf_flow_rule *flow_rule);
int nf_flow_rule_route_ipv6(struct net *net, struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir,
			    struct nf_flow_rule *flow_rule);

int nf_flow_table_offload_init(void);
void nf_flow_table_offload_exit(void);

static inline __be16 __nf_flow_pppoe_proto_off(const struct sk_buff *skb,
					       u32 offset)
{
	__be16 proto;

	proto = *((const __be16 *)(skb_network_header(skb) + offset +
				   sizeof(struct pppoe_hdr)));
	switch (proto) {
	case htons(PPP_IP):
		return htons(ETH_P_IP);
	case htons(PPP_IPV6):
		return htons(ETH_P_IPV6);
	}

	return 0;
}

static inline __be16 __nf_flow_pppoe_proto(const struct sk_buff *skb)
{
	return __nf_flow_pppoe_proto_off(skb, 0);
}

static inline bool nf_flow_pppoe_proto_off(struct sk_buff *skb, u32 offset,
					   __be16 *inner_proto)
{
	if (!pskb_may_pull(skb, offset + PPPOE_SES_HLEN))
		return false;

	*inner_proto = __nf_flow_pppoe_proto_off(skb, offset);

	return *inner_proto != 0;
}

static inline bool nf_flow_pppoe_proto(struct sk_buff *skb, __be16 *inner_proto)
{
	return nf_flow_pppoe_proto_off(skb, 0, inner_proto);
}

#define NF_FLOW_TABLE_STAT_INC(net, count) __this_cpu_inc((net)->ft.stat->count)
#define NF_FLOW_TABLE_STAT_DEC(net, count) __this_cpu_dec((net)->ft.stat->count)
#define NF_FLOW_TABLE_STAT_INC_ATOMIC(net, count)	\
	this_cpu_inc((net)->ft.stat->count)
#define NF_FLOW_TABLE_STAT_DEC_ATOMIC(net, count)	\
	this_cpu_dec((net)->ft.stat->count)

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
void nf_flow_clients_bind(struct flow_offload *flow);
void nf_flow_clients_hw(struct flow_offload *flow, u8 hw_mask);
void nf_flow_clients_deactivate(struct flow_offload *flow);
void *nf_flow_clients_scope_owner(struct net *net);
void nf_flow_clients_scope_get(const void *owner);
void nf_flow_clients_scope_put(const void *owner);
struct net *nf_flow_clients_scope_net(const void *owner);
void nf_flow_clients_account_scope(const void *source, const void *dest, u64 bytes);
void nf_flow_clients_account(struct flow_offload *flow, int dir, u64 bytes, bool hw);
int nf_flow_clients_init_net(struct net *net);
void nf_flow_clients_free_net(struct net *net);
void nf_flow_clients_sample(struct net *net, u64 elapsed_ms);
void nf_flow_clients_summary(struct seq_file *seq, struct net *net);
int nf_flow_summary_seq_show(struct seq_file *seq, void *v);
void nf_flow_clients_show(struct seq_file *seq, struct net *net);
u32 nf_flow_clients_errors(struct net *net);
void nf_flow_clients_stats_error(struct flow_offload *flow);
void nf_flow_clients_batch_error(struct net *net);
int nf_flow_clients_seq_show(struct seq_file *seq, void *v);
bool nf_flow_offload_stats_aggregate(struct nf_flowtable *table);
void nf_flow_offload_stats_flush(void);
#else
static inline void nf_flow_clients_bind(struct flow_offload *f) {}
static inline void nf_flow_clients_hw(struct flow_offload *f, u8 hw_mask) {}
static inline void nf_flow_clients_deactivate(struct flow_offload *f) {}
static inline void nf_flow_clients_stats_error(struct flow_offload *f) {}
static inline void nf_flow_clients_account(struct flow_offload *f, int d, u64 b, bool h) {}
static inline int nf_flow_clients_init_net(struct net *n) { return 0; }
static inline void nf_flow_clients_free_net(struct net *n) {}
#endif

#define NF_SQM_SKB_PRIO_MASK	0xfffffff8U
#define NF_SQM_SKB_PRIO_MAGIC	0x53510000U

static inline u32 nf_sqm_encode_skb_prio(u8 q)
{
	return NF_SQM_SKB_PRIO_MAGIC | (q & 7U);
}

#ifdef CONFIG_NF_FLOW_TABLE_SQM
bool nf_flow_sqm_observe(struct net *net, struct sk_buff *skb,
			 struct nf_conn *ct, enum ip_conntrack_dir dir,
			 const struct net_device *indev,
			 const struct net_device *outdev,
			 unsigned int thoff);
void nf_flow_sqm_stamp_ct_skb(struct net *net, const struct nf_conn *ct,
			      struct sk_buff *skb);
void nf_flow_sqm_flow_bind(struct nf_flowtable *flowtable,
			   struct flow_offload *flow);
void nf_flow_sqm_flow_deactivate(struct flow_offload *flow);
void nf_flow_sqm_account(struct flow_offload *flow, int dir,
			 u64 pkts, u64 bytes, bool hw);
void nf_flow_sqm_stamp_skb(struct flow_offload *flow, int dir,
			   struct sk_buff *skb);
void nf_flow_sqm_account_queue(struct net *net, u8 queue, u64 pkts, u64 bytes);
void nf_flow_sqm_pack_scope(struct net *net, const struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir, u32 path[4]);
void nf_flow_sqm_account_scope(struct net *net, const u32 path[4],
			       u64 pkts, u64 bytes);
void nf_flow_sqm_scope_set_queue(struct flow_stats_scope *scope, u8 queue);
void nf_flow_sqm_flow_set_queue(struct flow_offload *flow,
				enum flow_offload_tuple_dir dir, u8 queue);
u8 nf_flow_sqm_stats_tag(struct net *net, const struct flow_offload *flow);
u32 nf_flow_sqm_qos_token(struct net *net, const struct flow_offload *flow);
bool nf_flow_sqm_should_teardown(struct net *net, struct flow_offload *flow);
bool nf_flow_sqm_sync_needed(struct net *net, struct flow_offload *flow);
bool nf_flow_sqm_dir_allow_hw(struct net *net, const struct flow_offload *flow,
			      enum flow_offload_tuple_dir dir);
int nf_flow_sqm_rule_actions(struct net *net, const struct flow_offload *flow,
			     enum flow_offload_tuple_dir dir,
			     struct nf_flow_rule *flow_rule);
struct nf_sqm_hw_accel_ops {
	void (*sync_port_hint)(u16 port, u8 hint);
	u32 (*cap_buckets_max)(void);
	u32 (*seddr_mb)(void);
	u64 (*port_hw_hits)(void);
};

struct nf_sqm_wl_rec {
	u8  family;
	u8  prefixlen;
	u16 pad;
	u8  addr[16];
};

struct nf_sqm_app_hit_rec {
	u8   kind;	/* 0 = sni, 1 = sig, 2 = hw_dpi */
	u8   queue;
	u16  app_id;
	u32  hits;
	char name[64];
};

struct nf_sqm_flow_cap_rec {
	u32 id;
	u32 flows;
	u32 ttl_s;
	u8  scope;	/* 0 = flow, 1 = group */
	u8  family;	/* 0 = dual-stack L7/MAC, AF_INET, AF_INET6 */
	u8  proto;
	u8  has_peer;	/* bit0 = peer_ip, bit1 = any_lan, bit2 = has_mac */
	u16 lport;
	u16 pport;
	u8  cat_id;
	u8  pad0;
	u16 app_id;
	u8  mac[6];
	u16 pad1;
	u8  lan_addr[16];
	u8  peer_addr[16];
	u64 up_kbps;
	u64 down_kbps;
};

struct nf_sqm_client_rec {
	u8  family;
	u8  active;
	u8  reason;
	u8  pad;
	u16 fanout;
	u16 pad2;
	u32 bt_hits;
	u32 ttl_s;
	u8  addr[16];
};

struct nf_sqm_port_rec {
	u8  family;
	u8  source;
	u16 port;
	u32 hits;
	u32 ttl_s;
	u32 pad;
	u8  addr[16];
};

struct nf_sqm_qstat_rec {
	s32 flows;
	u32 pad;
	u64 pkts;
	u64 bytes;
};

struct nf_sqm_snap_kreq {
	u8  enabled;
	u8  sensitivity;
	u8  ds_bt_mode;
	u8  ds_bt_active;
	u8  trust_dscp;
	u8  wash_dscp_up;
	u8  wash_dscp_down;
	u8  hi_prio_level;
	u32 obs_pkts;
	u32 fanout_thresh;
	u32 port_ttl;
	u32 p2p_ttl;
	u32 udp_game_max_pps;
	u32 ack_demote_ratio;
	u32 domain_rules;
	u32 sig_rules;
	s32 active_probes;
	u32 whitelist_count;
	u32 learned_ports;
	u32 active_p2p_clients;
	u32 policy_gen;
	u32 flow_caps;
	u32 cap_buckets;
	u32 cap_buckets_max;
	u32 seddr_mb;
	u32 probes_max;
	u32 custom_rules;
	u64 ds_bt_rate_kbps;
	u64 ds_bulk_rate_kbps;
	u64 elephant_mb;
	u64 port_hw_hits;
	char wan_dev[16];
	u64 counters[16];
	struct nf_sqm_qstat_rec queues[8];

	u32 max_whitelist;
	u32 out_whitelist;
	struct nf_sqm_wl_rec *whitelist;

	u32 max_app_hits;
	u32 out_app_hits;
	struct nf_sqm_app_hit_rec *app_hits;

	u32 max_flow_caps;
	u32 out_flow_caps;
	struct nf_sqm_flow_cap_rec *flow_caps_out;

	u32 max_clients;
	u32 out_clients;
	struct nf_sqm_client_rec *clients;

	u32 max_ports;
	u32 out_ports;
	struct nf_sqm_port_rec *ports;
};

int nf_flow_sqm_init_net(struct net *net);
void nf_flow_sqm_free_net(struct net *net);
void nf_flow_sqm_set_hw_ops(const struct nf_sqm_hw_accel_ops *ops);
int nf_flow_sqm_ctl_cmd(struct net *net, const char *buf, size_t size);
bool nf_flow_sqm_enforce_l7(struct net *net, struct nf_conn *ct);
struct nf_sqm_mac_app_rec {
	u8  cat_id;
	u8  queue;
	u16 app_id;
	u32 hits;
	u32 active_sec;
	u32 pad;
	u64 bytes;
};

struct nf_sqm_mac_rec {
	u8  mac[6];
	u8  policy_state;
	u8  is_p2p;	/* bit0 = p2p, bit1 = pcdn, bit2 = quota_hit */
	u32 ipv4_be;
	u32 idle_sec;
	u64 rx_bytes;
	u64 tx_bytes;
	u64 rx_pkts;
	u64 tx_pkts;
	u64 slot_bytes[48];
	struct nf_sqm_mac_app_rec apps[24];
};

struct nf_sqm_mac_rule_rec {
	u8  mac[6];
	u8  action;	/* 1=block, 2=low, 3=vip, 4=queue */
	u8  days_mask;
	u16 start_min;
	u16 end_min;
	u8  active_now;
	u8  flags;
	u16 cat_mask;
	u16 app_ids[8];
	u32 quota_min;
	u32 quota_mb;
	u32 used_sec;
	u32 used_mb;
	u64 up_kbps;
	u64 down_kbps;
};

struct nf_sqm_audit_rec {
	u32 age_sec;
	u8  mac[6];
	u8  event;
	u8  cat_id;
	u16 app_id;
	u16 action_val;
	u64 bytes_or_lim;
};

struct nf_sqm_mac_snap_kreq {
	s32 tz_offset_min;
	u16 cur_slot;
	u16 cur_wday;
	u32 cur_min_of_day;
	u32 max_macs;
	u32 out_macs;
	struct nf_sqm_mac_rec *macs;
	u32 max_rules;
	u32 out_rules;
	struct nf_sqm_mac_rule_rec *rules;
	u32 max_audits;
	u32 out_audits;
	struct nf_sqm_audit_rec *audits;
};

static inline bool nf_flow_sqm_mark_is_fast(u32 mark)
{
	return (mark & 0xffff0000U) == 0x53510000U &&
	       (mark & 0xc0U) == 0xc0U;
}

int nf_flow_sqm_fill_snap(struct net *net, struct nf_sqm_snap_kreq *kreq);
int nf_flow_sqm_fill_mac_snap(struct net *net,
			      struct nf_sqm_mac_snap_kreq *kreq);
#ifdef CONFIG_NF_FLOW_TABLE_PROCFS
int nf_flow_sqm_seq_show(struct seq_file *seq, void *v);
int nf_flow_sqm_proc_write(struct file *file, char *buf, size_t size);
#endif
#else
struct nf_sqm_hw_accel_ops;
struct nf_sqm_snap_kreq;
struct nf_sqm_mac_snap_kreq;
static inline bool nf_flow_sqm_mark_is_fast(u32 mark) { return false; }
static inline void nf_flow_sqm_set_hw_ops(const struct nf_sqm_hw_accel_ops *ops) {}
static inline int nf_flow_sqm_ctl_cmd(struct net *net, const char *buf, size_t size)
{
	return -EOPNOTSUPP;
}
static inline int nf_flow_sqm_fill_snap(struct net *net, struct nf_sqm_snap_kreq *kreq)
{
	return -EOPNOTSUPP;
}
static inline int nf_flow_sqm_fill_mac_snap(struct net *net,
					    struct nf_sqm_mac_snap_kreq *kreq)
{
	return -EOPNOTSUPP;
}
static inline bool nf_flow_sqm_enforce_l7(struct net *net, struct nf_conn *ct)
{
	return true;
}
static inline bool nf_flow_sqm_observe(struct net *net, struct sk_buff *skb,
				       struct nf_conn *ct,
				       enum ip_conntrack_dir dir,
				       const struct net_device *indev,
				       const struct net_device *outdev,
				       unsigned int thoff)
{
	return true;
}
static inline void nf_flow_sqm_flow_bind(struct nf_flowtable *ft,
					 struct flow_offload *f) {}
static inline void nf_flow_sqm_flow_deactivate(struct flow_offload *f) {}
static inline void nf_flow_sqm_stamp_ct_skb(struct net *net,
					    const struct nf_conn *ct,
					    struct sk_buff *skb) {}
static inline void nf_flow_sqm_account(struct flow_offload *f, int d,
				       u64 p, u64 b, bool hw) {}
static inline void nf_flow_sqm_stamp_skb(struct flow_offload *f, int d,
					 struct sk_buff *skb) {}
static inline void nf_flow_sqm_account_queue(struct net *n, u8 q,
					     u64 p, u64 b) {}
static inline void nf_flow_sqm_pack_scope(struct net *n,
					  const struct flow_offload *f,
					  enum flow_offload_tuple_dir d,
					  u32 path[4]) {}
static inline void nf_flow_sqm_account_scope(struct net *n, const u32 path[4],
					     u64 p, u64 b) {}
static inline void nf_flow_sqm_scope_set_queue(struct flow_stats_scope *s,
					       u8 q) {}
static inline void nf_flow_sqm_flow_set_queue(struct flow_offload *f,
					      enum flow_offload_tuple_dir d,
					      u8 q) {}
static inline u8 nf_flow_sqm_stats_tag(struct net *n,
				       const struct flow_offload *f)
{
	return 0;
}
static inline u32 nf_flow_sqm_qos_token(struct net *n,
					const struct flow_offload *f)
{
	return 0;
}
static inline bool nf_flow_sqm_should_teardown(struct net *n,
					       struct flow_offload *f)
{
	return false;
}
static inline bool nf_flow_sqm_sync_needed(struct net *n,
					   struct flow_offload *f)
{
	return false;
}
static inline bool nf_flow_sqm_dir_allow_hw(struct net *n,
					    const struct flow_offload *f,
					    enum flow_offload_tuple_dir d)
{
	return true;
}
static inline int nf_flow_sqm_rule_actions(struct net *n,
					   const struct flow_offload *f,
					   enum flow_offload_tuple_dir d,
					   struct nf_flow_rule *r)
{
	return 0;
}
static inline int nf_flow_sqm_init_net(struct net *n) { return 0; }
static inline void nf_flow_sqm_free_net(struct net *n) {}
#endif

#ifdef CONFIG_NF_FLOW_TABLE_PROCFS
int nf_flow_hw_seq_show(struct seq_file *seq, void *v);
void nf_flow_offload_hw_show(struct seq_file *seq, struct nf_flowtable *table,
			     struct flow_offload *flow);
int nf_flow_table_init_proc(struct net *net);
void nf_flow_table_fini_proc(struct net *net);
#else
static inline int nf_flow_table_init_proc(struct net *net)
{
	return 0;
}

static inline void nf_flow_table_fini_proc(struct net *net)
{
}
#endif /* CONFIG_NF_FLOW_TABLE_PROCFS */

#endif /* _NF_FLOW_TABLE_H */
