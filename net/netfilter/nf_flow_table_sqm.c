// SPDX-License-Identifier: GPL-2.0-only
/*
 * NPU-SQM v5: 1000-slot PPU SRAM L3/L4/L7 DPI integration (D-07 + D-11),
 * OAF SNI/URI/Signature engine with mandatory custom-rule override, 3-stage
 * work-conserving Q5/Q6/Q7 bandwidth borrowing, swarm-aware P2P vs cloud
 * upload learning, zero-NAND 256-MAC behavior pie/timeline tracker, and
 * time-scheduled MAC block / low-rate / VIP hardware enforcement.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/capability.h>
#include <linux/ctype.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#include <linux/hex.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inet.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/seq_file_net.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/tcp.h>
#include <linux/timekeeping.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/unaligned.h>
#include <net/dsfield.h>
#include <net/dst.h>
#include <net/flow_offload.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/neighbour.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_flow_table.h>

#define NF_SQM_QUEUES			8
#define NF_SQM_MAX_WHITELIST		128
#define NF_SQM_MAX_LEARNED_PORTS	384
#define NF_SQM_MAX_CLIENTS		128
#define NF_SQM_FANOUT_SLOTS		64
#define NF_SQM_MAX_HW_PROBES		512
#define NF_SQM_MAX_DOMAINS		1536
#define NF_SQM_DOMAIN_LEN		64
#define NF_SQM_MAX_SIGS			512
#define NF_SQM_SIG_NAME_LEN		24
#define NF_SQM_SIG_REQ_LEN		32
#define NF_SQM_SIG_HOST_LEN		32
#define NF_SQM_SIG_PREDS		4
#define NF_SQM_MAX_FLOW_CAPS		256
#define NF_SQM_MAX_CAP_HW_DIRS		512

#define NF_SQM_MAX_MACS			128
#define NF_SQM_MAC_TOP_APPS		24
#define NF_SQM_MAC_SCOPE_APPS		6
#define NF_SQM_MAC_SLOTS_48		48
#define NF_SQM_MAX_MAC_RULES		64
#define NF_SQM_RULE_APPS_MAX		8
#define NF_SQM_MAX_AUDIT_RING		64
#define NF_SQM_EP_CACHE_SLOTS		128
#define NF_SQM_HW_DPI_MAX_CODE		32
#define NF_SQM_MARK_L7_DROP		0x5351fffeU

#define NF_SQM_RULE_F_QMASK		0x07U
#define NF_SQM_RULE_F_QUIC_DROP		BIT(3)
#define NF_SQM_RULE_F_GUARD_DOH		BIT(4)
#define NF_SQM_RULE_F_QUOTA_HIT		BIT(5)

#define NF_SQM_HW_HINT13_MASK		0x1fffU
#define NF_SQM_HW_HINT_VALID		BIT(12)
#define NF_SQM_HW_HINT_SMALL_CTRL	BIT(8)
#define NF_SQM_HW_HINT_L7_CONF		BIT(7)
#define NF_SQM_HW_HINT_P2P_SWARM	BIT(6)

#define NF_SQM_RULE_ACT_LIMIT		32
#define NF_SQM_DPI_BYTES		64
#define NF_SQM_TLS_BYTES		512
#define NF_SQM_UDP_SIG_MAX		NF_SQM_TLS_BYTES
#define NF_SQM_LINEAR_TLS_MAX		1500U
#define NF_SQM_MAX_PORTS_PER_CLIENT	8U

/* Unified Category IDs (1..12) shared with OAF DB & LuCI */
enum nf_sqm_cat_id {
	NF_SQM_CAT_UNKNOWN	= 0,
	NF_SQM_CAT_GAME		= 1,	/* 游戏对战 */
	NF_SQM_CAT_REALTIME	= 2,	/* 实时通话 */
	NF_SQM_CAT_LIVE		= 3,	/* 直播互动 */
	NF_SQM_CAT_VIDEO	= 4,	/* 影音流媒 */
	NF_SQM_CAT_SOCIAL	= 5,	/* 社交通讯 */
	NF_SQM_CAT_WEB		= 6,	/* 网页资讯 */
	NF_SQM_CAT_WORK		= 7,	/* 办公协作 */
	NF_SQM_CAT_CLOUD	= 8,	/* 云盘同步 */
	NF_SQM_CAT_DOWN		= 9,	/* 高速下载 */
	NF_SQM_CAT_PROXY	= 10,	/* 代理隧道 */
	NF_SQM_CAT_P2P		= 11,	/* P2P雷区 */
	NF_SQM_CAT_SYS		= 12,	/* 系统控制 */
};

#define NF_SQM_APP_UNKNOWN		0U

enum nf_sqm_mac_pol_action {
	NF_SQM_MAC_POL_NONE	= 0,
	NF_SQM_MAC_POL_BLOCK	= 1,
	NF_SQM_MAC_POL_LOW	= 2,
	NF_SQM_MAC_POL_VIP	= 3,
	NF_SQM_MAC_POL_QUEUE	= 4,
};

enum nf_sqm_audit_event {
	NF_SQM_AUDIT_APP_BLOCK	= 1,
	NF_SQM_AUDIT_APP_LIMIT	= 2,
	NF_SQM_AUDIT_QUOTA_HIT	= 3,
	NF_SQM_AUDIT_DOH_GUARD	= 4,
	NF_SQM_AUDIT_PCDN_ALERT	= 5,
};

/*
 * 32-bit ct->mark layout when owned by SQM:
 *   Legacy static pin: 0x53514d00..0x53514d07 (low bits 7..3 == 0)
 *   Active SQM mark:   0x53510000 | meta_bits | flags | queue
 */
#define NF_SQM_MARK_PREFIX_MASK		0xffff0000U
#define NF_SQM_MARK_PREFIX		0x53510000U
#define NF_SQM_LEGACY_MASK		0xfffffff8U
#define NF_SQM_LEGACY_PREFIX		0x53514d00U

#define NF_SQM_QUEUE_MASK		0x07U
#define NF_SQM_F_EXEMPT			BIT(3)
#define NF_SQM_F_PINNED			BIT(4)
#define NF_SQM_F_BT			BIT(5)
#define NF_SQM_F_FAST			BIT(6)
#define NF_SQM_F_FINAL			BIT(7)
#define NF_SQM_FLAGS_MASK		0xf8U

#define NF_SQM_PKT_SHIFT		8
#define NF_SQM_PKT_MAX			63U
#define NF_SQM_M_CANDIDATE		BIT(14)
#define NF_SQM_M_UTP_HINT		BIT(15)

#define NF_SQM_FIN_ECT			BIT(8)
#define NF_SQM_FIN_UDP_PROBE		BIT(9)
#define NF_SQM_FIN_BULK			BIT(10)
#define NF_SQM_FIN_TAG_SHIFT		11
#define NF_SQM_FIN_TAG_MASK		(0x7U << NF_SQM_FIN_TAG_SHIFT)
#define NF_SQM_FIN_WEB_PROBE		BIT(15)
#define NF_SQM_FIN_META_MASK		0xff00U

enum nf_sqm_origin_tag {
	NF_SQM_TAG_DEFAULT	= 0,
	NF_SQM_TAG_CONTROL	= 1,
	NF_SQM_TAG_DSCP		= 2,
	NF_SQM_TAG_SNI		= 3,
	NF_SQM_TAG_SIG		= 4,
	NF_SQM_TAG_GAME_UDP	= 5,
	NF_SQM_TAG_BT_DPI	= 6,
	NF_SQM_TAG_LEARNED	= 7,
};

#define NF_SQM_TAG_BITS(t)	(((u16)((t) & 0x7U)) << NF_SQM_FIN_TAG_SHIFT)

/*
 * Downstream BT & Bulk work-conserving modes (sqm->ds_bt_mode):
 *   0 = OFF      (pure NPU hardware DWRR, never attach downstream shared PLCR)
 *   1 = POLICE   (always police Q7 BT; Q6 Bulk policed under heavy foreground)
 *   2 = SOFTWARE (strip downstream HW offload for BT; Q6 policed under heavy FG)
 *   3 = AUTO     (3-stage work-conserving borrowing across Q0..Q4 foreground:
 *                 Stage 0 IDLE     -> Q5, Q6, Q7 100% uncapped wire speed
 *                 Stage 1 LIGHT_FG -> Q7 BT policed; Q5 & Q6 remain uncapped
 *                 Stage 2 HEAVY_FG -> both Q7 BT & Q6 Bulk policed)
 */
enum nf_sqm_ds_mode {
	NF_SQM_DS_OFF		= 0,
	NF_SQM_DS_POLICE	= 1,
	NF_SQM_DS_SOFTWARE	= 2,
	NF_SQM_DS_BULK_POLICE	= 3,
	NF_SQM_DS_AUTO		= 3,
};

enum nf_sqm_hi_stage {
	NF_SQM_HI_IDLE		= 0,
	NF_SQM_HI_LIGHT		= 1,
	NF_SQM_HI_HEAVY		= 2,
};

#define NF_SQM_HI_LIGHT_MIN_BPS		262144ULL	/* 256 KiB/s (~2 Mbps) */
#define NF_SQM_HI_HEAVY_MIN_BPS		2097152ULL	/* 2 MiB/s (~16 Mbps) */
#define NF_SQM_HI_LIGHT_PPS		80ULL
#define NF_SQM_HI_LIGHT_RT_PPS		25ULL
#define NF_SQM_HI_HEAVY_RT_PPS		120ULL
#define NF_SQM_HI_HOLD_JIFFIES		((3 * HZ) / 2)	/* 1.5s fast release */

enum nf_sqm_sensitivity {
	NF_SQM_SENS_CONSERVATIVE = 0,
	NF_SQM_SENS_MEDIUM	 = 1,
	NF_SQM_SENS_HIGH	 = 2,
};

enum nf_sqm_learn_src {
	NF_SQM_SRC_NONE		= 0,
	NF_SQM_SRC_BT_HANDSHAKE	= 1,
	NF_SQM_SRC_BT_DHT	= 2,
	NF_SQM_SRC_BT_TRACKER	= 3,
	NF_SQM_SRC_UTP		= 4,
	NF_SQM_SRC_FANOUT	= 5,
	NF_SQM_SRC_ELEPHANT	= 6,
	NF_SQM_SRC_SNI_SIG	= 7,
};

#define NF_SQM_SIG_F_BT		BIT(0)
#define NF_SQM_SIG_F_BULK	BIT(1)
#define NF_SQM_SIG_F_GAME	BIT(2)

struct nf_sqm_addr {
	union {
		__be32		v4;
		struct in6_addr	v6;
	};
};

struct nf_sqm_whitelist_entry {
	u8			family;
	u8			prefixlen;
	bool			used;
	struct nf_sqm_addr	addr;
};

struct nf_sqm_port_entry {
	struct hlist_node	hnode;
	struct list_head	lru;
	struct nf_sqm_addr	ip;
	u16			port;
	u8			family;
	u8			source;
	bool			active;
	u32			hits;
	unsigned long		expires;
};

struct nf_sqm_client_entry {
	struct hlist_node	hnode;
	struct list_head	lru;
	struct nf_sqm_addr	ip;
	u8			family;
	u8			reason;
	bool			active;
	u16			fanout_count;
	u32			bt_hits;
	u32			unlearned_gen;
	unsigned long		window_start;
	unsigned long		p2p_until;
	unsigned long		bt_expire;
	unsigned long		last_seen;
	u32			peer_hashes[NF_SQM_FANOUT_SLOTS];
};

struct nf_sqm_domain_entry {
	struct hlist_node	hnode;
	char			pattern[NF_SQM_DOMAIN_LEN];
	u8			len;
	u8			queue;
	u8			flags;
	u8			custom;
	u8			cat_id;
	bool			used;
	bool			substring;
	u16			app_id;
	u32			hits;
};

struct nf_sqm_byte_pred {
	u16			offset;
	u8			mask;
	u8			val;
};

enum nf_sqm_cap_scope {
	NF_SQM_CAP_FLOW		= 0,
	NF_SQM_CAP_GROUP	= 1,
};

struct nf_sqm_sig_entry {
	struct hlist_node	dport_node;
	struct list_head	wild_list;
	char			name[NF_SQM_SIG_NAME_LEN];
	char			req[NF_SQM_SIG_REQ_LEN];
	char			host[NF_SQM_SIG_HOST_LEN];
	u8			req_len;
	u8			host_len;
	u8			used;
	u8			in_dport_ht;
	u8			l4proto;
	u8			queue;
	u8			flags;
	u8			custom;
	u8			cat_id;
	u8			pred_count;
	u16			app_id;
	u16			sport_min;
	u16			sport_max;
	u16			dport_min;
	u16			dport_max;
	struct nf_sqm_byte_pred	preds[NF_SQM_SIG_PREDS];
	u32			hits;
};

struct nf_sqm_flow_cap {
	bool			used;
	bool			auto_mac_pol;
	bool			any_lan;
	bool			has_mac;
	u8			scope;
	u8			family;
	u8			l4proto;
	bool			has_peer_ip;
	u8			cat_id;
	u8			mac[ETH_ALEN];
	u16			app_id;
	u16			cookie;
	u16			lan_port;
	u16			peer_port;
	struct nf_sqm_addr	lan_ip;
	struct nf_sqm_addr	peer_ip;
	u64			up_rate_bytes_ps;
	u64			down_rate_bytes_ps;
	u32			gen;
	u32			bound_flows;
	u32			idle_ttl_sec;
	unsigned long		last_active;
};

struct nf_sqm_ep_cache_entry {
	u8			used;
	u8			family;
	u8			cat_id;
	u8			queue;
	u8			flags;
	u8			custom;
	u16			app_id;
	u16			peer_port;
	u16			meta;
	u32			lru_seq;
	struct nf_sqm_addr	lan_ip;
	struct nf_sqm_addr	peer_ip;
	unsigned long		expires;
};

struct nf_sqm_mac_app_slot {
	u8			cat_id;
	u8			queue;
	u16			app_id;
	u32			hits;
	u64			bytes;
	u32			last_sec;
	u32			active_sec;
};

struct nf_sqm_mac_entry {
	struct hlist_node		hnode;
	u8				mac[ETH_ALEN];
	u8				slot_id;	/* 1..NF_SQM_MAX_MACS */
	bool				used;
	__be32				last_ipv4;
	u32				gen;
	unsigned long			last_seen;
	s64				slot_day;
	u16				scope_apps[NF_SQM_MAC_SCOPE_APPS];
	u64				rx_bytes;
	u64				tx_bytes;
	u64				rx_pkts;
	u64				tx_pkts;
	u64				slot_bytes[NF_SQM_MAC_SLOTS_48];
	struct nf_sqm_mac_app_slot	apps[NF_SQM_MAC_TOP_APPS];
};

struct nf_sqm_mac_policy_rule {
	bool			used;
	u8			mac[ETH_ALEN];
	u8			action;		/* NF_SQM_MAC_POL_* */
	u8			days_mask;	/* bit 0=Sun .. bit 6=Sat */
	u8			flags;		/* NF_SQM_RULE_F_* */
	u16			start_min;	/* 0..1440 */
	u16			end_min;	/* 0..1440 */
	u16			cat_mask;	/* BIT(1..12), 0 = whole MAC */
	u16			app_ids[NF_SQM_RULE_APPS_MAX];
	u32			quota_min;
	u32			quota_mb;
	u32			day_sec;
	u32			last_quota_sec;
	s64			quota_day;
	u64			day_bytes;
	u64			up_kbps;
	u64			down_kbps;
};

struct nf_sqm_audit_entry {
	u32			ts_sec;
	u8			mac[ETH_ALEN];
	u8			event;
	u8			cat_id;
	u16			app_id;
	u16			action_val;
	u64			bytes_or_lim;
};

struct nf_sqm_queue_stats {
	atomic_t		flows;
	atomic64_t		pkts;
	atomic64_t		bytes;
};

/* On-demand kvzalloc() staging buffer for atomic OAF reload (0 B permanent RAM) */
struct nf_sqm_oaf_stage {
	u32				domains_count;
	u32				custom_domains_count;
	struct nf_sqm_domain_entry	domains[NF_SQM_MAX_DOMAINS];
	u32				sigs_count;
	u32				custom_sigs_count;
	struct nf_sqm_sig_entry		sigs[NF_SQM_MAX_SIGS];
};

struct nf_sqm_net {
	spinlock_t			lock;
	struct work_struct		gc_kick_work;

	/* Runtime configuration */
	u8				enabled;
	u8				sensitivity;
	u8				ds_bt_mode;
	u8				trust_dscp;	/* 0=off, 1=whitelist, 2=all_lan */
	u8				wash_dscp_up;
	u8				wash_dscp_down;
	s32				tz_offset_min;
	u32				obs_pkts;
	u32				fanout_thresh;
	u32				udp_game_max_pps;
	u32				ack_demote_ratio;
	u64				bw_up_bytes_ps;
	u64				bw_down_bytes_ps;
	u64				ds_bt_rate_bytes_ps;
	u64				ds_bulk_rate_bytes_ps;
	u64				elephant_bytes;
	u32				port_ttl_sec;
	u32				p2p_ttl_sec;
	u32				policy_gen;
	u32				plcr_gen;
	u32				global_unlearn_gen;
	u32				mac_policy_mask_hash;
	int				wan_ifindex;
	unsigned long			wan_resolved_at;
	char				wan_ifname[IFNAMSIZ];
	unsigned long			cached_clk_jiffies;
	s64				cached_clk_day;
	u16				cached_clk_wday;
	u16				cached_clk_slot48;
	u32				cached_clk_min;
	bool				cached_clk_valid;
	bool				cached_clk_ok;

	atomic_t			active_probes;
	struct nf_sqm_queue_stats	qstats[NF_SQM_QUEUES];

	/* 3-Stage Work-conserving Q0..Q4 contention detector */
	atomic64_t			hi_window_pkts;
	atomic64_t			hi_window_bytes;
	atomic64_t			hi_rt_window_pkts;
	unsigned long			hi_sample_jiffies;
	unsigned long			hi_busy_until;
	u8				hi_prio_busy;	/* 0, 1=LIGHT, 2=HEAVY */

	/* Diagnostic & learning counters */
	atomic64_t			dpi_bt_handshake;
	atomic64_t			dpi_bt_dht;
	atomic64_t			dpi_bt_tracker;
	atomic64_t			dpi_utp;
	atomic64_t			dpi_stun;
	atomic64_t			dpi_web;
	atomic64_t			dpi_sni;
	atomic64_t			dpi_sig;
	atomic64_t			fanout_triggers;
	atomic64_t			demotions_elephant;
	atomic64_t			demotions_retroactive;
	atomic64_t			demotions_bulk;
	atomic64_t			demotions_pps;
	atomic64_t			demotions_ack;
	atomic64_t			whitelist_hits;
	atomic64_t			hw_port_hints;
	atomic_t			hw_dpi_code_hits[NF_SQM_HW_DPI_MAX_CODE];

	/* Preallocated bounded tables (right-sized for 256-512 MiB routers) */
	u32				whitelist_count;
	struct nf_sqm_whitelist_entry	whitelist[NF_SQM_MAX_WHITELIST];

	DECLARE_HASHTABLE(domains_ht, 9);
	struct hlist_head		substr_domains[2];
	u32				domains_count;
	u32				substr_domains_count;
	u32				custom_domains_count;
	struct nf_sqm_domain_entry	domains[NF_SQM_MAX_DOMAINS];

	DECLARE_HASHTABLE(sigs_dport_ht, 8);
	struct list_head		sigs_wild[2][3];
	u32				sigs_count;
	u32				custom_sigs_count;
	u32				ep_lru_seq;
	u16				udp_sig_bytes;
	struct nf_sqm_sig_entry		sigs[NF_SQM_MAX_SIGS];

	u32				cap_active_count;
	u32				cap_hw_dirs_used;
	u32				cap_alloc_seq;
	struct nf_sqm_flow_cap		flow_caps[NF_SQM_MAX_FLOW_CAPS];

	DECLARE_HASHTABLE(ports_ht, 9);
	struct list_head		ports_free;
	struct list_head		ports_lru;
	u32				ports_used;
	struct nf_sqm_port_entry	ports_pool[NF_SQM_MAX_LEARNED_PORTS];

	DECLARE_HASHTABLE(clients_ht, 7);
	struct list_head		clients_free;
	struct list_head		clients_lru;
	u32				clients_used;
	struct nf_sqm_client_entry	clients_pool[NF_SQM_MAX_CLIENTS];

	struct nf_sqm_ep_cache_entry	ep_cache[NF_SQM_EP_CACHE_SLOTS];

	DECLARE_HASHTABLE(macs_ht, 7);
	u32				macs_used;
	struct nf_sqm_mac_entry		macs_pool[NF_SQM_MAX_MACS];

	u32				mac_rules_count;
	struct nf_sqm_mac_policy_rule	mac_rules[NF_SQM_MAX_MAC_RULES];

	u32				audit_head;
	u32				audit_count;
	struct nf_sqm_audit_entry	audit_ring[NF_SQM_MAX_AUDIT_RING];

	struct nf_sqm_oaf_stage		*oaf_stage;
};
static_assert(sizeof(struct nf_sqm_net) <= 500000);
static_assert(NF_SQM_UDP_SIG_MAX <= NF_SQM_TLS_BYTES);

static const struct nf_sqm_hw_accel_ops __rcu *nf_sqm_hw_ops __read_mostly;
static DEFINE_MUTEX(nf_sqm_hw_ops_lock);
static DEFINE_MUTEX(nf_sqm_ctl_mutex);
static DEFINE_PER_CPU(u8[NF_SQM_TLS_BYTES], nf_sqm_tls_scratch);

static inline bool nf_sqm_split_active(const struct nf_sqm_net *sqm)
{
	return sqm && READ_ONCE(sqm->enabled) &&
	       (READ_ONCE(sqm->domains_count) > 0U ||
		READ_ONCE(sqm->sigs_count) > 0U);
}

static inline bool nf_sqm_mark_is_explicit(u32 raw_mark, u8 flags)
{
	if ((raw_mark & NF_SQM_LEGACY_MASK) == NF_SQM_LEGACY_PREFIX)
		return true;
	return (flags & (NF_SQM_F_PINNED | NF_SQM_F_FAST | NF_SQM_F_BT)) != 0U;
}

static u8 nf_sqm_ct_hash_q8(const struct nf_conn *ct)
{
	const struct nf_conntrack_tuple *t;
	u32 h;

	if (!ct)
		return 4U;
	t = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	h = jhash2((const u32 *)&t->src.u3, 4,
		   ((__force u32)t->src.u.all << 16) ^
		   (__force u32)t->dst.u.all ^ t->dst.protonum);
	return (u8)(h & 7U);
}

static __maybe_unused void nf_sqm_hw_sync_port(u16 port, u8 hint)
{
	(void)port;
	(void)hint;
	if (0) {
	}
}

static u32 nf_sqm_hw_cap_limit(void)
{
	const struct nf_sqm_hw_accel_ops *ops;
	u32 lim = 24U;

	rcu_read_lock();
	ops = rcu_dereference(nf_sqm_hw_ops);
	if (ops && ops->cap_buckets_max) {
		u32 raw = ops->cap_buckets_max();

		lim = raw > 32U ? min_t(u32, raw - 8U, NF_SQM_MAX_CAP_HW_DIRS) : 24U;
	}
	rcu_read_unlock();
	return lim;
}

static u32 nf_sqm_hw_seddr_mb(void)
{
	const struct nf_sqm_hw_accel_ops *ops;
	u32 mb = 0;

	rcu_read_lock();
	ops = rcu_dereference(nf_sqm_hw_ops);
	if (ops && ops->seddr_mb)
		mb = ops->seddr_mb();
	rcu_read_unlock();
	return mb;
}

static void nf_sqm_local_clock_raw(s32 tz_offset_min, s64 *out_day,
				   u16 *out_wday, u32 *out_min, u16 *out_slot48,
				   bool *out_clock_valid)
{
	time64_t utc = ktime_get_real_seconds();
	s64 local_sec;
	s32 rem = 0;
	s64 days;
	u32 min_of_day;

	*out_clock_valid = (utc >= 1700000000LL);
	local_sec = (s64)utc + (s64)tz_offset_min * 60LL;
	days = div_s64_rem(local_sec, 86400, &rem);
	if (rem < 0) {
		rem += 86400;
		days--;
	}
	min_of_day = (u32)(rem / 60);
	if (min_of_day >= 1440U)
		min_of_day = 1439U;
	*out_day = days;
	*out_wday = (u16)((((days % 7) + 7) + 4) % 7); /* 0=Sun .. 6=Sat */
	*out_min = min_of_day;
	*out_slot48 = (u16)(min_of_day / 30U);
}

/* Caller holds sqm->lock. */
static void nf_sqm_local_clock_cached(struct nf_sqm_net *sqm, s64 *day_out,
				      u16 *wday_out, u32 *min_out,
				      u16 *slot48_out, bool *clk_ok_out)
{
	unsigned long now = jiffies;

	if (!sqm->cached_clk_valid ||
	    time_after_eq(now, sqm->cached_clk_jiffies + HZ / 4)) {
		nf_sqm_local_clock_raw(sqm->tz_offset_min,
				       &sqm->cached_clk_day,
				       &sqm->cached_clk_wday,
				       &sqm->cached_clk_min,
				       &sqm->cached_clk_slot48,
				       &sqm->cached_clk_ok);
		sqm->cached_clk_jiffies = now;
		sqm->cached_clk_valid = true;
	}
	*day_out = sqm->cached_clk_day;
	*wday_out = sqm->cached_clk_wday;
	*min_out = sqm->cached_clk_min;
	*slot48_out = sqm->cached_clk_slot48;
	*clk_ok_out = sqm->cached_clk_ok;
}

static bool nf_sqm_mac_rule_time_match(const struct nf_sqm_mac_policy_rule *r,
				       u16 wday, u32 min_of_day, bool clk_ok)
{
	u8 mask = r->days_mask ? r->days_mask : 0x7fU;

	if (!r->used || !r->action)
		return false;
	if (r->start_min == r->end_min ||
	    (r->start_min == 0 && r->end_min >= 1440U)) {
		if (mask == 0x7fU)
			return true;
		return clk_ok && !!(mask & BIT(wday));
	}
	if (!clk_ok)
		return false;
	if (r->start_min < r->end_min)
		return (mask & BIT(wday)) &&
		       min_of_day >= r->start_min &&
		       min_of_day < r->end_min;
	/* Cross-midnight window (e.g. 23:00 - 07:00) */
	return ((mask & BIT(wday)) && min_of_day >= r->start_min) ||
	       ((mask & BIT((wday + 6U) % 7U)) && min_of_day < r->end_min);
}

static inline u32 nf_sqm_mono_sec(void)
{
	u32 s = (u32)ktime_get_seconds();

	return s ? s : 1U;
}

static void nf_sqm_audit_push_locked(struct nf_sqm_net *sqm,
				     const u8 mac[ETH_ALEN], u8 event,
				     u8 cat_id, u16 app_id, u16 action_val,
				     u64 bytes_or_lim)
{
	u32 now_sec = nf_sqm_mono_sec();
	u32 check = min_t(u32, sqm->audit_count, 16U);
	u32 k;
	struct nf_sqm_audit_entry *ae;

	for (k = 0; k < check; k++) {
		u32 idx = (sqm->audit_head + NF_SQM_MAX_AUDIT_RING - 1U - k) &
			  (NF_SQM_MAX_AUDIT_RING - 1U);
		ae = &sqm->audit_ring[idx];
		if (ae->event == event && ae->app_id == app_id &&
		    ae->cat_id == cat_id && ether_addr_equal(ae->mac, mac) &&
		    now_sec <= ae->ts_sec + 15U) {
			ae->ts_sec = now_sec;
			ae->action_val = action_val;
			ae->bytes_or_lim = bytes_or_lim;
			return;
		}
	}

	ae = &sqm->audit_ring[sqm->audit_head];
	ae->ts_sec = now_sec;
	ether_addr_copy(ae->mac, mac);
	ae->event = event;
	ae->cat_id = cat_id;
	ae->app_id = app_id;
	ae->action_val = action_val;
	ae->bytes_or_lim = bytes_or_lim;
	sqm->audit_head = (sqm->audit_head + 1U) & (NF_SQM_MAX_AUDIT_RING - 1U);
	if (sqm->audit_count < NF_SQM_MAX_AUDIT_RING)
		sqm->audit_count++;
}

static inline bool nf_sqm_rule_has_l7_filter(const struct nf_sqm_mac_policy_rule *r)
{
	return r->cat_mask != 0U || r->app_ids[0] != 0U;
}

static bool nf_sqm_rule_l7_matches(const struct nf_sqm_mac_policy_rule *r,
				   u8 cat_id, u16 app_id)
{
	unsigned int k;

	if (!nf_sqm_rule_has_l7_filter(r))
		return true;
	if (cat_id >= 1U && cat_id <= 12U && (r->cat_mask & BIT(cat_id)))
		return true;
	if (app_id > 0U) {
		for (k = 0; k < NF_SQM_RULE_APPS_MAX; k++) {
			if (!r->app_ids[k])
				break;
			if (r->app_ids[k] == app_id)
				return true;
		}
	}
	return false;
}

static bool nf_sqm_rule_quota_ready(const struct nf_sqm_mac_policy_rule *r,
				    s64 day, bool clk_ok, bool *is_quota_hit)
{
	u32 used_s;
	u64 used_b;

	if (is_quota_hit)
		*is_quota_hit = false;
	if (!r->quota_min && !r->quota_mb)
		return true;
	if (clk_ok && r->quota_day != day)
		return false;
	used_s = r->day_sec;
	used_b = r->day_bytes;
	if ((r->quota_min && (u64)used_s >= (u64)r->quota_min * 60ULL) ||
	    (r->quota_mb && used_b >= ((u64)r->quota_mb << 20))) {
		if (is_quota_hit)
			*is_quota_hit = true;
		return true;
	}
	return false;
}

static inline bool nf_sqm_ct_is_udp443(const struct nf_conn *ct)
{
	const struct nf_conntrack_tuple *t;

	if (!ct)
		return false;
	t = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	return t->dst.protonum == IPPROTO_UDP &&
	       (t->dst.u.udp.port == htons(443) ||
		t->src.u.udp.port == htons(443));
}

/* Caller holds sqm->lock. Evaluates whole-MAC active policy only. */
static u8 nf_sqm_mac_eval_policy_locked(struct nf_sqm_net *sqm,
					const u8 mac[ETH_ALEN],
					u64 *up_kbps_out, u64 *down_kbps_out,
					u8 *target_q_out)
{
	s64 day;
	u16 wday, slot48;
	u32 min_of_day, i;
	bool clk_ok;
	u8 best = NF_SQM_MAC_POL_NONE, best_q = 1U;
	u64 best_up = 0, best_dn = 0;

	if (up_kbps_out)
		*up_kbps_out = 0;
	if (down_kbps_out)
		*down_kbps_out = 0;
	if (target_q_out)
		*target_q_out = 1U;
	if (!sqm->mac_rules_count || !is_valid_ether_addr(mac))
		return NF_SQM_MAC_POL_NONE;

	nf_sqm_local_clock_cached(sqm, &day, &wday, &min_of_day,
				  &slot48, &clk_ok);
	for (i = 0; i < sqm->mac_rules_count; i++) {
		const struct nf_sqm_mac_policy_rule *r = &sqm->mac_rules[i];

		if (!r->used || nf_sqm_rule_has_l7_filter(r) ||
		    !ether_addr_equal(r->mac, mac))
			continue;
		if (!nf_sqm_mac_rule_time_match(r, wday, min_of_day, clk_ok))
			continue;
		if (!nf_sqm_rule_quota_ready(r, day, clk_ok, NULL))
			continue;
		/* Precedence: BLOCK (1) > LOW (2, stricter wins) > VIP/QUEUE (3/4, lower q wins) */
		if (r->action == NF_SQM_MAC_POL_BLOCK)
			return NF_SQM_MAC_POL_BLOCK;
		if (r->action == NF_SQM_MAC_POL_LOW) {
			u64 rup = r->up_kbps ? r->up_kbps : 128ULL;
			u64 rdn = r->down_kbps ? r->down_kbps : 128ULL;

			if (best != NF_SQM_MAC_POL_LOW ||
			    rdn < best_dn || (rdn == best_dn && rup < best_up)) {
				best = NF_SQM_MAC_POL_LOW;
				best_up = rup;
				best_dn = rdn;
			}
		} else if ((r->action == NF_SQM_MAC_POL_VIP ||
			    r->action == NF_SQM_MAC_POL_QUEUE) &&
			   best != NF_SQM_MAC_POL_LOW) {
			u8 rq = (r->action == NF_SQM_MAC_POL_QUEUE) ?
				(r->flags & NF_SQM_RULE_F_QMASK) :
				((r->flags & NF_SQM_RULE_F_QMASK) ?
				 (r->flags & NF_SQM_RULE_F_QMASK) : 1U);

			if (best == NF_SQM_MAC_POL_NONE || rq < best_q) {
				best = r->action;
				best_q = rq;
			}
		}
	}
	if (up_kbps_out)
		*up_kbps_out = best_up;
	if (down_kbps_out)
		*down_kbps_out = best_dn;
	if (target_q_out)
		*target_q_out = best_q;
	return best;
}

/* Caller holds sqm->lock. Evaluates fine-grained L7 + anti-evasion + quota policy. */
static u8 nf_sqm_mac_eval_l7_locked(struct nf_sqm_net *sqm,
				    const u8 mac[ETH_ALEN],
				    u8 cat_id, u16 app_id, bool is_udp443,
				    u64 *up_kbps_out, u64 *down_kbps_out,
				    u8 *target_q_out, u8 *audit_ev_out,
				    u8 *cap_cat_out, u16 *cap_app_out)
{
	s64 day;
	u16 wday, slot48;
	u32 min_of_day, i;
	bool clk_ok, best_is_l7 = false;
	u8 best = NF_SQM_MAC_POL_NONE, best_q = 1U, best_ev = 0U, best_cc = 0U;
	u16 best_ca = 0U;
	u64 best_up = 0, best_dn = 0;

	if (up_kbps_out)
		*up_kbps_out = 0;
	if (down_kbps_out)
		*down_kbps_out = 0;
	if (target_q_out)
		*target_q_out = 1U;
	if (audit_ev_out)
		*audit_ev_out = 0U;
	if (cap_cat_out)
		*cap_cat_out = 0U;
	if (cap_app_out)
		*cap_app_out = 0U;
	if (!sqm->mac_rules_count || !is_valid_ether_addr(mac))
		return NF_SQM_MAC_POL_NONE;

	nf_sqm_local_clock_cached(sqm, &day, &wday, &min_of_day,
				  &slot48, &clk_ok);
	for (i = 0; i < sqm->mac_rules_count; i++) {
		const struct nf_sqm_mac_policy_rule *r = &sqm->mac_rules[i];
		bool qhit = false, r_is_l7;

		if (!r->used || !ether_addr_equal(r->mac, mac))
			continue;
		if (!nf_sqm_mac_rule_time_match(r, wday, min_of_day, clk_ok))
			continue;
		if ((r->flags & NF_SQM_RULE_F_GUARD_DOH) &&
		    cat_id == NF_SQM_CAT_PROXY) {
			if (audit_ev_out)
				*audit_ev_out = NF_SQM_AUDIT_DOH_GUARD;
			return NF_SQM_MAC_POL_BLOCK;
		}
		if ((r->flags & NF_SQM_RULE_F_QUIC_DROP) && is_udp443) {
			if (audit_ev_out)
				*audit_ev_out = NF_SQM_AUDIT_APP_BLOCK;
			return NF_SQM_MAC_POL_BLOCK;
		}
		if (!nf_sqm_rule_l7_matches(r, cat_id, app_id))
			continue;
		if (!nf_sqm_rule_quota_ready(r, day, clk_ok, &qhit))
			continue;

		if (r->action == NF_SQM_MAC_POL_BLOCK) {
			if (audit_ev_out)
				*audit_ev_out = qhit ? NF_SQM_AUDIT_QUOTA_HIT :
						       NF_SQM_AUDIT_APP_BLOCK;
			return NF_SQM_MAC_POL_BLOCK;
		}
		r_is_l7 = nf_sqm_rule_has_l7_filter(r);
		if (r->action == NF_SQM_MAC_POL_LOW) {
			u64 rup = r->up_kbps ? r->up_kbps : 256ULL;
			u64 rdn = r->down_kbps ? r->down_kbps : 512ULL;
			bool take = (best != NF_SQM_MAC_POL_LOW) ||
				    (r_is_l7 && !best_is_l7) ||
				    (r_is_l7 == best_is_l7 &&
				     (rdn < best_dn ||
				      (rdn == best_dn && rup < best_up)));

			if (take) {
				best = NF_SQM_MAC_POL_LOW;
				best_is_l7 = r_is_l7;
				best_up = rup;
				best_dn = rdn;
				best_ev = qhit ? NF_SQM_AUDIT_QUOTA_HIT :
						 NF_SQM_AUDIT_APP_LIMIT;
				best_ca = 0U;
				best_cc = 0U;
				if (r_is_l7) {
					bool matched_app = false;

					if (app_id > 0U) {
						unsigned int k;

						for (k = 0; k < NF_SQM_RULE_APPS_MAX &&
							    r->app_ids[k]; k++) {
							if (r->app_ids[k] == app_id) {
								matched_app = true;
								break;
							}
						}
					}
					if (matched_app)
						best_ca = app_id;
					else
						best_cc = cat_id;
				}
			}
		} else if ((r->action == NF_SQM_MAC_POL_VIP ||
			    r->action == NF_SQM_MAC_POL_QUEUE) &&
			   best != NF_SQM_MAC_POL_LOW) {
			u8 rq = (r->action == NF_SQM_MAC_POL_QUEUE) ?
				(r->flags & NF_SQM_RULE_F_QMASK) :
				((r->flags & NF_SQM_RULE_F_QMASK) ?
				 (r->flags & NF_SQM_RULE_F_QMASK) : 1U);
			bool take = (best == NF_SQM_MAC_POL_NONE) ||
				    (r_is_l7 && !best_is_l7) ||
				    (r_is_l7 == best_is_l7 && rq < best_q);

			if (take) {
				best = r->action;
				best_is_l7 = r_is_l7;
				best_q = rq;
			}
		}
	}
	if (up_kbps_out)
		*up_kbps_out = best_up;
	if (down_kbps_out)
		*down_kbps_out = best_dn;
	if (target_q_out)
		*target_q_out = best_q;
	if (audit_ev_out)
		*audit_ev_out = best_ev;
	if (cap_cat_out)
		*cap_cat_out = best_cc;
	if (cap_app_out)
		*cap_app_out = best_ca;
	return best;
}

static inline u32 nf_sqm_mac_hash(const u8 mac[ETH_ALEN])
{
	return jhash(mac, ETH_ALEN, 0x53514d77U);
}

/* Caller holds sqm->lock. Returns 1..NF_SQM_MAX_MACS or 0. */
static u8 nf_sqm_mac_get_slot_locked(struct nf_sqm_net *sqm,
				     const u8 mac[ETH_ALEN],
				     __be32 ipv4_be, bool create,
				     unsigned long now, u16 *gen_out)
{
	struct nf_sqm_mac_entry *m;
	u32 h, i, lru_idx = 0, next_gen;
	unsigned long oldest = now;

	if (gen_out)
		*gen_out = 0;
	if (!mac || !is_valid_ether_addr(mac))
		return 0;
	h = nf_sqm_mac_hash(mac);
	hash_for_each_possible(sqm->macs_ht, m, hnode, h) {
		if (m->used && ether_addr_equal(m->mac, mac)) {
			m->last_seen = now;
			if (ipv4_be)
				m->last_ipv4 = ipv4_be;
			if (gen_out)
				*gen_out = (u16)m->gen;
			return m->slot_id;
		}
	}
	if (!create)
		return 0;

	if (sqm->macs_used < NF_SQM_MAX_MACS) {
		for (i = 0; i < NF_SQM_MAX_MACS; i++) {
			if (!sqm->macs_pool[i].used) {
				lru_idx = i;
				sqm->macs_used++;
				goto init_slot;
			}
		}
	}
	for (i = 0; i < NF_SQM_MAX_MACS; i++) {
		if (i == 0 || time_before(sqm->macs_pool[i].last_seen, oldest)) {
			oldest = sqm->macs_pool[i].last_seen;
			lru_idx = i;
		}
	}
	if (sqm->macs_pool[lru_idx].used)
		hash_del(&sqm->macs_pool[lru_idx].hnode);

init_slot:
	m = &sqm->macs_pool[lru_idx];
	next_gen = m->gen + 1U;
	if ((u16)next_gen == 0U)
		next_gen++;
	memset(m, 0, sizeof(*m));
	ether_addr_copy(m->mac, mac);
	m->slot_id = (u8)(lru_idx + 1U);
	m->used = true;
	m->last_ipv4 = ipv4_be;
	m->gen = next_gen;
	m->last_seen = now;
	m->slot_day = -1;
	hash_add(sqm->macs_ht, &m->hnode, h);
	if (gen_out)
		*gen_out = (u16)m->gen;
	return m->slot_id;
}

static inline bool nf_sqm_mac_slot_valid_locked(const struct nf_sqm_net *sqm,
						u8 slot, u16 gen)
{
	const struct nf_sqm_mac_entry *m;

	if (!slot || slot > NF_SQM_MAX_MACS)
		return false;
	m = &sqm->macs_pool[slot - 1U];
	return m->used && (!gen || (u16)m->gen == gen);
}

static inline u8 nf_sqm_sig_flags_to_mark(u8 sig_flags)
{
	return (sig_flags & NF_SQM_SIG_F_BT) ? NF_SQM_F_BT : 0;
}

static u8 nf_sqm_default_cat_for_queue(u8 q, u8 flags)
{
	if (flags & NF_SQM_F_BT)
		return NF_SQM_CAT_P2P;
	switch (q & 7U) {
	case 0:
		return NF_SQM_CAT_REALTIME;
	case 1:
		return NF_SQM_CAT_GAME;
	case 2:
		return NF_SQM_CAT_SOCIAL;
	case 3:
		return NF_SQM_CAT_WEB;
	case 4:
	case 5:
		return NF_SQM_CAT_VIDEO;
	case 6:
		return NF_SQM_CAT_DOWN;
	default:
		return NF_SQM_CAT_P2P;
	}
}

/* Caller holds sqm->lock. Accounts bytes/pkts into MAC timeline & Top-12 apps. */
static void nf_sqm_mac_acct_locked(struct nf_sqm_net *sqm, u8 mac_slot,
				   bool is_dl, u8 q, u8 cat_id, u16 app_id,
				   u64 pkts, u64 bytes, bool count_hit,
				   unsigned long now)
{
	struct nf_sqm_mac_entry *m;
	s64 day;
	u16 wday, slot48;
	u32 min_of_day, i, min_idx = 0;
	u64 min_bytes = U64_MAX;
	bool clk_ok;

	if (!mac_slot || mac_slot > NF_SQM_MAX_MACS)
		return;
	m = &sqm->macs_pool[mac_slot - 1U];
	if (!m->used)
		return;

	m->last_seen = now;
	if (is_dl) {
		m->rx_bytes += bytes;
		m->rx_pkts += pkts;
	} else {
		m->tx_bytes += bytes;
		m->tx_pkts += pkts;
	}

	nf_sqm_local_clock_cached(sqm, &day, &wday, &min_of_day,
				  &slot48, &clk_ok);
	if (clk_ok && m->slot_day != day) {
		if (m->slot_day >= 0)
			memset(m->slot_bytes, 0, sizeof(m->slot_bytes));
		m->slot_day = day;
	}
	if (slot48 < NF_SQM_MAC_SLOTS_48)
		m->slot_bytes[slot48] += bytes;

	if (!cat_id)
		cat_id = nf_sqm_default_cat_for_queue(q, q == 7 ? NF_SQM_F_BT : 0);

	{
		u32 now_sec = nf_sqm_mono_sec();
		u32 r_idx;

		for (r_idx = 0; r_idx < sqm->mac_rules_count; r_idx++) {
			struct nf_sqm_mac_policy_rule *r = &sqm->mac_rules[r_idx];

			if (!r->used || (!r->quota_min && !r->quota_mb) ||
			    !ether_addr_equal(r->mac, m->mac))
				continue;
			if (clk_ok && r->quota_day != day) {
				r->quota_day = day;
				r->day_bytes = 0;
				r->day_sec = 0;
				r->last_quota_sec = 0;
			}
			if (!nf_sqm_mac_rule_time_match(r, wday, min_of_day, clk_ok))
				continue;
			if (!nf_sqm_rule_l7_matches(r, cat_id, app_id))
				continue;
			r->day_bytes += bytes;
			if (bytes > 0) {
				if (!r->last_quota_sec)
					r->day_sec += 1U;
				else if (now_sec > r->last_quota_sec) {
					u32 dt = now_sec - r->last_quota_sec;

					r->day_sec += (dt <= 15U) ? min_t(u32, dt, 5U) : 1U;
				}
				r->last_quota_sec = now_sec;
			}
		}

		for (i = 0; i < NF_SQM_MAC_TOP_APPS; i++) {
			struct nf_sqm_mac_app_slot *as = &m->apps[i];

			if (as->cat_id == cat_id && as->app_id == app_id &&
			    (as->bytes > 0 || as->hits > 0)) {
				as->bytes += bytes;
				as->queue = q & 7U;
				if (bytes > 0) {
					if (!as->last_sec)
						as->active_sec += 1U;
					else if (now_sec > as->last_sec) {
						u32 dt = now_sec - as->last_sec;

						as->active_sec += (dt <= 15U) ?
							min_t(u32, dt, 5U) : 1U;
					}
					as->last_sec = now_sec;
				}
				if (count_hit && as->hits < U32_MAX)
					as->hits++;
				return;
			}
		}

		{
			u32 stale_idx = NF_SQM_MAC_TOP_APPS;
			u64 stale_bytes = U64_MAX;

			for (i = 0; i < NF_SQM_MAC_TOP_APPS; i++) {
				if (!m->apps[i].bytes && !m->apps[i].hits) {
					min_idx = i;
					goto fill_app;
				}
				if (now_sec >= m->apps[i].last_sec &&
				    (now_sec - m->apps[i].last_sec) > 300U &&
				    m->apps[i].bytes < stale_bytes) {
					stale_bytes = m->apps[i].bytes;
					stale_idx = i;
				}
				if (m->apps[i].bytes < min_bytes) {
					min_bytes = m->apps[i].bytes;
					min_idx = i;
				}
			}
			if (stale_idx < NF_SQM_MAC_TOP_APPS) {
				min_idx = stale_idx;
				goto fill_app;
			}
			if (bytes <= min_bytes)
				return;
		}

fill_app:
		m->apps[min_idx].cat_id = cat_id;
		m->apps[min_idx].queue = q & 7U;
		m->apps[min_idx].app_id = app_id;
		m->apps[min_idx].hits = count_hit ? 1U : 0U;
		m->apps[min_idx].bytes = bytes;
		m->apps[min_idx].last_sec = now_sec;
		m->apps[min_idx].active_sec = bytes > 0 ? 1U : 0U;
	}
}

static void nf_sqm_ct_tag_invalidate(struct nf_sqm_net *sqm,
				     const struct nf_conn *ct)
{
	struct nf_conn *wct = (struct nf_conn *)ct;

	(void)sqm;
	if (!wct)
		return;
	WRITE_ONCE(wct->sqm_mac_slot, 0);
	WRITE_ONCE(wct->sqm_mac_gen, 0);
	WRITE_ONCE(wct->sqm_cat_id, 0);
	WRITE_ONCE(wct->sqm_app_id, 0);
}

static void nf_sqm_ct_tag_save(struct nf_sqm_net *sqm, const struct nf_conn *ct,
			       u8 mac_slot, u16 mac_gen, u8 cat_id, u16 app_id)
{
	struct nf_conn *wct = (struct nf_conn *)ct;

	(void)sqm;
	if (!wct || (!mac_slot && !cat_id && !app_id))
		return;
	if (mac_slot) {
		WRITE_ONCE(wct->sqm_mac_slot, mac_slot);
		WRITE_ONCE(wct->sqm_mac_gen, mac_gen);
	}
	if (cat_id)
		WRITE_ONCE(wct->sqm_cat_id, cat_id);
	if (app_id)
		WRITE_ONCE(wct->sqm_app_id, app_id);
}

static void nf_sqm_ct_tag_load(struct nf_sqm_net *sqm,
			       const struct nf_conn *ct,
			       u8 *mac_slot, u16 *mac_gen,
			       u8 *cat_id, u16 *app_id)
{
	(void)sqm;
	if (!ct) {
		*mac_slot = 0;
		*mac_gen = 0;
		*cat_id = 0;
		*app_id = 0;
		return;
	}
	*mac_slot = READ_ONCE(ct->sqm_mac_slot);
	*mac_gen = READ_ONCE(ct->sqm_mac_gen);
	*cat_id = READ_ONCE(ct->sqm_cat_id);
	*app_id = READ_ONCE(ct->sqm_app_id);
}

/* Caller holds sqm->lock. Recomputes O(1) L4 port hint (custom overrides built-in). */
static void nf_sqm_refresh_port_fast_locked(struct nf_sqm_net *sqm, u16 port)
{
	struct nf_sqm_sig_entry *sig, *best = NULL;
	struct nf_sqm_port_entry *pe;
	unsigned long now = jiffies;
	u8 hint = 0;

	if (!port)
		return;

	hash_for_each_possible(sqm->sigs_dport_ht, sig, dport_node,
			       jhash_1word(port, 0x53514d20U)) {
		if (!sig->used || sig->dport_min != port || sig->dport_max != port)
			continue;
		if (sig->sport_min != 0 ||
		    (sig->sport_max != 0 && sig->sport_max != 65535) ||
		    sig->req_len || sig->host_len || sig->pred_count ||
		    sig->l4proto != 0)
			continue;
		if (!best || (sig->custom && !best->custom))
			best = sig;
		if (best && best->custom)
			break;
	}
	if (best)
		hint = BIT(7) | BIT(6) | ((best->flags & 0x07U) << 3) |
		       (best->queue & 0x07U);

	if (!hint && port >= 1024U) {
		list_for_each_entry(pe, &sqm->ports_lru, lru) {
			if (pe->active && pe->port == port &&
			    time_before(now, pe->expires)) {
				hint = BIT(7) | ((u8)NF_SQM_TAG_LEARNED << 3) | 7U;
				break;
			}
		}
	}

	nf_sqm_hw_sync_port(port, hint);
}

static __maybe_unused const char *nf_sqm_src_name(u8 src)
{
	switch (src) {
	case NF_SQM_SRC_BT_HANDSHAKE:
		return "bt_handshake";
	case NF_SQM_SRC_BT_DHT:
		return "bt_dht";
	case NF_SQM_SRC_BT_TRACKER:
		return "bt_tracker";
	case NF_SQM_SRC_UTP:
		return "utp";
	case NF_SQM_SRC_FANOUT:
		return "fanout";
	case NF_SQM_SRC_ELEPHANT:
		return "elephant";
	case NF_SQM_SRC_SNI_SIG:
		return "sni_sig";
	default:
		return "none";
	}
}

static inline bool nf_sqm_addr_equal(u8 family, const struct nf_sqm_addr *a,
				     const struct nf_sqm_addr *b)
{
	if (family == NFPROTO_IPV4)
		return a->v4 == b->v4;
	return ipv6_addr_equal(&a->v6, &b->v6);
}

static inline u32 nf_sqm_addr_hash(u8 family, const struct nf_sqm_addr *a)
{
	if (family == NFPROTO_IPV4)
		return jhash_1word((__force u32)a->v4, 0x53514d01U);
	return jhash2((const u32 *)a->v6.s6_addr32, 4, 0x53514d01U);
}

static inline u32 nf_sqm_ep_pair_hash(u8 family, const struct nf_sqm_addr *lan,
				      const struct nf_sqm_addr *peer)
{
	if (family == NFPROTO_IPV4)
		return jhash_2words((__force u32)lan->v4,
				    (__force u32)peer->v4, 0x53514d55U);
	return jhash2((const u32 *)lan->v6.s6_addr32, 4,
		      jhash2((const u32 *)peer->v6.s6_addr32, 4, 0x53514d55U));
}

static inline u32 nf_sqm_next_ep_lru(struct nf_sqm_net *sqm)
{
	u32 seq = ++sqm->ep_lru_seq;

	return seq ? seq : ++sqm->ep_lru_seq;
}

/* Caller holds sqm->lock. Caches SNI/L7 app identity for parallel CDN/QUIC streams. */
static noinline void nf_sqm_ep_cache_put_locked(struct nf_sqm_net *sqm, u8 family,
				       const struct nf_sqm_addr *lan_ip,
				       const struct nf_sqm_addr *peer_ip,
				       u16 peer_port, u8 cat_id, u16 app_id,
				       u8 q, u8 flags, u16 meta,
				       u8 custom, unsigned long now)
{
	u32 base, step, victim, seq;
	bool found_free = false, found_non_custom = false;
	u32 oldest_nc_seq = 0, oldest_any_seq = 0;
	u32 oldest_nc_idx = 0, oldest_any_idx = 0;

	if (!app_id)
		return;
	seq = nf_sqm_next_ep_lru(sqm);
	base = nf_sqm_ep_pair_hash(family, lan_ip, peer_ip) &
	       (NF_SQM_EP_CACHE_SLOTS - 1U);
	victim = base;
	oldest_any_idx = base;

	for (step = 0; step < 4U; step++) {
		u32 idx = (base + step) & (NF_SQM_EP_CACHE_SLOTS - 1U);
		struct nf_sqm_ep_cache_entry *e = &sqm->ep_cache[idx];

		if (e->used && time_before(now, e->expires) &&
		    e->family == family &&
		    nf_sqm_addr_equal(family, &e->lan_ip, lan_ip) &&
		    nf_sqm_addr_equal(family, &e->peer_ip, peer_ip) &&
		    (custom || e->custom || e->peer_port == peer_port)) {
			if (e->custom && !custom)
				return;
			victim = idx;
			found_free = true;
			break;
		}
		if (!e->used || time_after_eq(now, e->expires)) {
			if (!found_free) {
				victim = idx;
				found_free = true;
			}
			continue;
		}
		if (step == 0 || (s32)(e->lru_seq - oldest_any_seq) < 0) {
			oldest_any_seq = e->lru_seq;
			oldest_any_idx = idx;
		}
		if (!e->custom &&
		    (!found_non_custom || (s32)(e->lru_seq - oldest_nc_seq) < 0)) {
			oldest_nc_seq = e->lru_seq;
			oldest_nc_idx = idx;
			found_non_custom = true;
		}
	}
	if (!found_free)
		victim = found_non_custom ? oldest_nc_idx : oldest_any_idx;

	{
		struct nf_sqm_ep_cache_entry *ve = &sqm->ep_cache[victim];

		ve->used = 1;
		ve->family = family;
		ve->cat_id = cat_id;
		ve->queue = q & 7U;
		ve->flags = flags;
		ve->custom = custom;
		ve->app_id = app_id;
		ve->peer_port = peer_port;
		ve->meta = meta & NF_SQM_FIN_BULK;
		ve->lru_seq = seq;
		ve->lan_ip = *lan_ip;
		ve->peer_ip = *peer_ip;
		ve->expires = now + 180UL * HZ;
	}
}

static const struct nf_sqm_ep_cache_entry *
nf_sqm_ep_cache_get_locked(struct nf_sqm_net *sqm, u8 family,
			   const struct nf_sqm_addr *lan_ip,
			   const struct nf_sqm_addr *peer_ip,
			   u16 peer_port, unsigned long now)
{
	u32 base = nf_sqm_ep_pair_hash(family, lan_ip, peer_ip) &
		   (NF_SQM_EP_CACHE_SLOTS - 1U);
	u32 step;

	for (step = 0; step < 4U; step++) {
		u32 idx = (base + step) & (NF_SQM_EP_CACHE_SLOTS - 1U);
		struct nf_sqm_ep_cache_entry *e = &sqm->ep_cache[idx];

		if (!e->used)
			continue;
		if (time_after_eq(now, e->expires)) {
			e->used = 0;
			continue;
		}
		if (e->family == family &&
		    nf_sqm_addr_equal(family, &e->lan_ip, lan_ip) &&
		    nf_sqm_addr_equal(family, &e->peer_ip, peer_ip) &&
		    (e->custom || !e->peer_port || e->peer_port == peer_port)) {
			e->lru_seq = nf_sqm_next_ep_lru(sqm);
			return e;
		}
	}
	return NULL;
}

static inline u32 nf_sqm_port_hash(u8 family, const struct nf_sqm_addr *a,
				   u16 port)
{
	if (family == NFPROTO_IPV4)
		return jhash_2words((__force u32)a->v4, port, 0x53514d02U);
	return jhash2((const u32 *)a->v6.s6_addr32, 4,
		      0x53514d02U ^ ((u32)port << 16));
}

static inline u32 nf_sqm_str_hash(const char *s, unsigned int len)
{
	return jhash(s, len, 0x53514d09U);
}

static inline u32 nf_sqm_peer_subnet_hash(u8 family,
					  const struct nf_sqm_addr *peer)
{
	if (family == NFPROTO_IPV4) {
		u32 net24 = ntohl(peer->v4) & 0xffffff00U;

		return jhash_1word(net24, 0x53514d03U) | 1U;
	}
	return jhash_2words((__force u32)peer->v6.s6_addr32[0],
			    (__force u32)(peer->v6.s6_addr32[1] &
					  htonl(0xffff0000U)),
			    0x53514d03U) | 1U;
}

/* Caller holds sqm->lock. Allocates non-zero monotonic sequence & 16-bit cookie. */
static inline u32 nf_sqm_next_cap_seq_locked(struct nf_sqm_net *sqm,
					     u16 *cookie_out)
{
	u32 seq = ++sqm->cap_alloc_seq;
	u16 ck;

	if (!seq)
		seq = ++sqm->cap_alloc_seq;
	if (cookie_out) {
		ck = (u16)(seq & 0xffffU);
		*cookie_out = ck ? ck : 1U;
	}
	return seq;
}

static inline void nf_sqm_bump_policy_locked(struct nf_sqm_net *sqm)
{
	if (++sqm->policy_gen == 0)
		sqm->policy_gen = 1;
}

static u32 nf_sqm_encode_obs_mark(u8 queue, u8 flags, u8 pkts, u16 obs_meta)
{
	u8 safe_pkts = min_t(u8, pkts, NF_SQM_PKT_MAX);
	u32 val = NF_SQM_MARK_PREFIX |
		  (obs_meta & (NF_SQM_M_CANDIDATE | NF_SQM_M_UTP_HINT)) |
		  ((u32)(safe_pkts & 0x3fU) << NF_SQM_PKT_SHIFT) |
		  (flags & (NF_SQM_FLAGS_MASK & ~NF_SQM_F_FINAL)) |
		  (queue & NF_SQM_QUEUE_MASK);

	if ((val & NF_SQM_LEGACY_MASK) == NF_SQM_LEGACY_PREFIX)
		val += (1U << NF_SQM_PKT_SHIFT);
	return val;
}

static u32 nf_sqm_encode_final_mark(u8 queue, u8 flags, u16 fin_meta)
{
	return NF_SQM_MARK_PREFIX |
	       (fin_meta & NF_SQM_FIN_META_MASK) |
	       ((flags | NF_SQM_F_FINAL) & NF_SQM_FLAGS_MASK) |
	       (queue & NF_SQM_QUEUE_MASK);
}

static bool nf_sqm_decode_mark(u32 mark, u8 *queue, u8 *flags,
			       u8 *pkts, u16 *meta_bits)
{
	if ((mark & NF_SQM_LEGACY_MASK) == NF_SQM_LEGACY_PREFIX) {
		*queue = mark & NF_SQM_QUEUE_MASK;
		*flags = NF_SQM_F_PINNED | NF_SQM_F_FAST | NF_SQM_F_FINAL;
		*pkts = NF_SQM_PKT_MAX;
		*meta_bits = NF_SQM_TAG_BITS(NF_SQM_TAG_LEARNED);
		return true;
	}
	if ((mark & NF_SQM_MARK_PREFIX_MASK) != NF_SQM_MARK_PREFIX)
		return false;

	*queue = mark & NF_SQM_QUEUE_MASK;
	*flags = mark & NF_SQM_FLAGS_MASK;
	if (*flags & NF_SQM_F_FINAL) {
		*pkts = NF_SQM_PKT_MAX;
		*meta_bits = mark & NF_SQM_FIN_META_MASK;
	} else {
		*pkts = (mark >> NF_SQM_PKT_SHIFT) & 0x3fU;
		*meta_bits = mark & (NF_SQM_M_CANDIDATE | NF_SQM_M_UTP_HINT);
	}
	return true;
}

static __maybe_unused u8 nf_sqm_web_queue_ct(const struct nf_conn *ct)
{
	const struct nf_conntrack_tuple *t =
		&ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	u32 ports = ((u32)(__force u16)t->src.u.all << 16) |
		    (u32)(__force u16)t->dst.u.all;
	u32 h;

	if (t->src.l3num == NFPROTO_IPV4)
		h = jhash_3words((__force u32)t->src.u3.ip,
				 (__force u32)t->dst.u3.ip,
				 ports, 0x53514d10U);
	else
		h = jhash2((const u32 *)t->src.u3.ip6, 4,
			   jhash2((const u32 *)t->dst.u3.ip6, 4, ports));
	return 3 + (h % 3);
}

static noinline int nf_sqm_resolve_wan_ifindex(struct net *net, struct nf_sqm_net *sqm)
{
	unsigned long now, resolved_at;
	struct net_device *dev;
	char ifname[IFNAMSIZ];
	int ifidx;

	if (READ_ONCE(sqm->wan_ifname[0]) == '\0')
		return 0;

	now = jiffies;
	ifidx = READ_ONCE(sqm->wan_ifindex);
	resolved_at = READ_ONCE(sqm->wan_resolved_at);
	if (resolved_at && time_before(now, resolved_at + 2 * HZ))
		return ifidx > 0 ? ifidx : 0;

	spin_lock_bh(&sqm->lock);
	strscpy(ifname, sqm->wan_ifname, sizeof(ifname));
	spin_unlock_bh(&sqm->lock);

	if (!ifname[0] || !strcmp(ifname, "auto"))
		return 0;

	rcu_read_lock();
	dev = dev_get_by_name_rcu(net, ifname);
	ifidx = dev ? dev->ifindex : 0;
	rcu_read_unlock();

	WRITE_ONCE(sqm->wan_ifindex, ifidx);
	WRITE_ONCE(sqm->wan_resolved_at, now ? now : 1UL);
	return ifidx;
}

static bool nf_sqm_netdev_matches_ifidx(const struct net_device *dev,
					int wan_ifidx)
{
	if (!dev || wan_ifidx <= 0)
		return false;
	if (dev->ifindex == wan_ifidx)
		return true;
#if IS_ENABLED(CONFIG_VLAN_8021Q)
	if (is_vlan_dev(dev)) {
		const struct net_device *real = vlan_dev_real_dev(dev);

		if (real && real->ifindex == wan_ifidx)
			return true;
	}
#endif
	return false;
}

static inline bool nf_sqm_dev_is_tunnel(const struct net_device *dev)
{
	return dev && (dev->type == ARPHRD_NONE ||
		       (dev->flags & IFF_POINTOPOINT));
}

static inline bool nf_sqm_dev_name_is_wan(const struct net_device *dev)
{
	return dev->type == ARPHRD_PPP ||
	       !strncmp(dev->name, "pppoe-", 6) ||
	       !strncmp(dev->name, "wan", 3) ||
	       !strcmp(dev->name, "pon") ||
	       !strncmp(dev->name, "pon.", 4);
}

static bool nf_sqm_dev_is_wan(struct net *net, struct nf_sqm_net *sqm,
			      const struct net_device *dev)
{
	int wan_ifidx;

	if (!dev)
		return false;
	wan_ifidx = nf_sqm_resolve_wan_ifindex(net, sqm);
	if (wan_ifidx > 0 && nf_sqm_netdev_matches_ifidx(dev, wan_ifidx))
		return true;
	/* Also match dual-stack native IPv6 WAN (wan or pon) alongside pppoe-wan */
	return nf_sqm_dev_name_is_wan(dev);
}

static bool nf_sqm_dev_matches_wan_idx(const struct net_device *dev,
				       int wan_ifidx)
{
	if (!dev)
		return false;
	if (wan_ifidx > 0 && nf_sqm_netdev_matches_ifidx(dev, wan_ifidx))
		return true;
	return nf_sqm_dev_name_is_wan(dev);
}

static bool nf_sqm_tuple_matches_tunnel(struct net *net,
					const struct flow_offload_tuple *t)
{
	struct net_device *dev;
	bool matched = false;

	if (t->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT) {
		rcu_read_lock();
		if (t->out.encap_ifidx) {
			dev = dev_get_by_index_rcu(net, t->out.encap_ifidx);
			if (nf_sqm_dev_is_tunnel(dev))
				matched = true;
		}
		if (!matched && t->out.ifidx &&
		    t->out.ifidx != t->out.encap_ifidx) {
			dev = dev_get_by_index_rcu(net, t->out.ifidx);
			if (nf_sqm_dev_is_tunnel(dev))
				matched = true;
		}
		rcu_read_unlock();
		return matched;
	}
	if ((t->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH ||
	     t->xmit_type == FLOW_OFFLOAD_XMIT_XFRM) &&
	    t->dst_cache && nf_sqm_dev_is_tunnel(t->dst_cache->dev))
		return true;
	return false;
}

static bool nf_sqm_tuple_matches_wan(struct net *net,
				     const struct flow_offload_tuple *t,
				     int wan_ifidx)
{
	struct net_device *dev;
	bool matched = false;

	if (t->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT) {
		if (wan_ifidx > 0 &&
		    ((int)t->out.ifidx == wan_ifidx ||
		     (int)t->out.encap_ifidx == wan_ifidx))
			return true;
		rcu_read_lock();
		if (t->out.encap_ifidx) {
			dev = dev_get_by_index_rcu(net, t->out.encap_ifidx);
			if (nf_sqm_dev_matches_wan_idx(dev, wan_ifidx))
				matched = true;
		}
		if (!matched && t->out.ifidx &&
		    t->out.ifidx != t->out.encap_ifidx) {
			dev = dev_get_by_index_rcu(net, t->out.ifidx);
			if (nf_sqm_dev_matches_wan_idx(dev, wan_ifidx))
				matched = true;
		}
		rcu_read_unlock();
		return matched;
	}

	if (t->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH ||
	    t->xmit_type == FLOW_OFFLOAD_XMIT_XFRM) {
		if (wan_ifidx > 0 && (int)t->ifidx == wan_ifidx)
			return true;
		if (t->dst_cache &&
		    nf_sqm_dev_matches_wan_idx(t->dst_cache->dev, wan_ifidx))
			return true;
	}

	return false;
}

static bool nf_sqm_tuple_egress_is_wan(struct net *net, struct nf_sqm_net *sqm,
				       const struct flow_offload *flow,
				       enum flow_offload_tuple_dir dir)
{
	enum flow_offload_tuple_dir other;
	const struct flow_offload_tuple *t;
	int wan_ifidx;

	if (unlikely(!net || !sqm || !flow ||
		     (unsigned int)dir >= (unsigned int)FLOW_OFFLOAD_DIR_MAX))
		return dir == FLOW_OFFLOAD_DIR_ORIGINAL;

	t = &flow->tuplehash[dir].tuple;
	wan_ifidx = nf_sqm_resolve_wan_ifindex(net, sqm);

	if (nf_sqm_tuple_matches_wan(net, t, wan_ifidx))
		return true;

	other = (dir == FLOW_OFFLOAD_DIR_ORIGINAL) ?
		FLOW_OFFLOAD_DIR_REPLY : FLOW_OFFLOAD_DIR_ORIGINAL;
	if (nf_sqm_tuple_matches_wan(net, &flow->tuplehash[other].tuple,
				     wan_ifidx))
		return false;

	if (wan_ifidx > 0 && (int)t->iifidx == wan_ifidx)
		return false;

	if (test_bit(NF_FLOW_SNAT, &flow->flags) &&
	    !test_bit(NF_FLOW_DNAT, &flow->flags))
		return dir == FLOW_OFFLOAD_DIR_ORIGINAL;
	if (test_bit(NF_FLOW_DNAT, &flow->flags) &&
	    !test_bit(NF_FLOW_SNAT, &flow->flags))
		return dir == FLOW_OFFLOAD_DIR_REPLY;

	/* UnNATed VPN (WireGuard/TUN) fallback: treat tunnel egress as WAN side */
	if (nf_sqm_tuple_matches_tunnel(net, t))
		return true;
	if (nf_sqm_tuple_matches_tunnel(net, &flow->tuplehash[other].tuple))
		return false;

	return dir == FLOW_OFFLOAD_DIR_ORIGINAL;
}

static void nf_sqm_extract_endpoints_ct(const struct nf_conn *ct,
					bool lan_initiated,
					u8 *family,
					struct nf_sqm_addr *lan_ip,
					u16 *lan_port,
					struct nf_sqm_addr *peer_ip,
					u16 *peer_port,
					u8 *l4proto)
{
	const struct nf_conntrack_tuple *orig =
		&ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	const struct nf_conntrack_tuple *repl =
		&ct->tuplehash[IP_CT_DIR_REPLY].tuple;

	*family = orig->src.l3num;
	*l4proto = orig->dst.protonum;
	memset(lan_ip, 0, sizeof(*lan_ip));
	memset(peer_ip, 0, sizeof(*peer_ip));

	if (lan_initiated) {
		if (*family == NFPROTO_IPV4) {
			lan_ip->v4 = orig->src.u3.ip;
			peer_ip->v4 = orig->dst.u3.ip;
		} else {
			lan_ip->v6 = orig->src.u3.in6;
			peer_ip->v6 = orig->dst.u3.in6;
		}
		*lan_port = ntohs(orig->src.u.all);
		*peer_port = ntohs(orig->dst.u.all);
	} else {
		if (*family == NFPROTO_IPV4) {
			lan_ip->v4 = repl->src.u3.ip;
			peer_ip->v4 = orig->src.u3.ip;
		} else {
			lan_ip->v6 = repl->src.u3.in6;
			peer_ip->v6 = orig->src.u3.in6;
		}
		*lan_port = ntohs(repl->src.u.all);
		*peer_port = ntohs(orig->src.u.all);
	}
}

static bool nf_sqm_extract_skb_lan_mac(const struct sk_buff *skb,
				       bool pkt_from_lan, u8 mac_out[ETH_ALEN])
{
	const struct ethhdr *eth;

	/*
	 * Called in NF_INET_FORWARD before neigh_output() rewrites L2 headers:
	 * only LAN->WAN frames carry the client's MAC in eth->h_source;
	 * WAN->LAN frames still hold the router's own WAN MAC in eth->h_dest.
	 */
	if (!pkt_from_lan || !skb || !skb_mac_header_was_set(skb))
		return false;
	if (skb->dev && skb->dev->type != ARPHRD_ETHER)
		return false;
	eth = eth_hdr(skb);
	if (!eth)
		return false;
	ether_addr_copy(mac_out, eth->h_source);
	return is_valid_ether_addr(mac_out);
}

static bool nf_sqm_cidr_match(u8 family, const struct nf_sqm_addr *ip,
			      const struct nf_sqm_whitelist_entry *w)
{
	if (!w->used || w->family != family)
		return false;
	if (family == NFPROTO_IPV4) {
		u32 mask = w->prefixlen ? (~0U << (32 - w->prefixlen)) : 0;

		return ((ntohl(ip->v4) ^ ntohl(w->addr.v4)) & mask) == 0;
	}
	return ipv6_prefix_equal(&ip->v6, &w->addr.v6, w->prefixlen);
}

/* Caller holds sqm->lock. */
static bool nf_sqm_is_whitelisted_locked(const struct nf_sqm_net *sqm,
					 u8 family,
					 const struct nf_sqm_addr *lan_ip)
{
	u32 i;

	for (i = 0; i < sqm->whitelist_count; i++) {
		if (nf_sqm_cidr_match(family, lan_ip, &sqm->whitelist[i]))
			return true;
	}
	return false;
}

/* Caller holds sqm->lock. */
static __maybe_unused struct nf_sqm_port_entry *
nf_sqm_port_lookup_locked(struct nf_sqm_net *sqm, u8 family,
			  const struct nf_sqm_addr *lan_ip, u16 port,
			  unsigned long now)
{
	struct nf_sqm_port_entry *e;
	struct hlist_node *tmp;
	u32 hash;

	if (!port)
		return NULL;
	hash = nf_sqm_port_hash(family, lan_ip, port);
	hash_for_each_possible_safe(sqm->ports_ht, e, tmp, hnode, hash) {
		if (time_after_eq(now, e->expires)) {
			u16 exp_port = e->port;

			hash_del(&e->hnode);
			list_move_tail(&e->lru, &sqm->ports_free);
			e->active = false;
			if (sqm->ports_used > 0)
				sqm->ports_used--;
			nf_sqm_refresh_port_fast_locked(sqm, exp_port);
			continue;
		}
		if (e->family == family && e->port == port &&
		    nf_sqm_addr_equal(family, &e->ip, lan_ip)) {
			list_move_tail(&e->lru, &sqm->ports_lru);
			return e;
		}
	}
	return NULL;
}

/* Caller holds sqm->lock. */
static __maybe_unused void nf_sqm_port_learn_locked(struct nf_sqm_net *sqm, u8 family,
				     const struct nf_sqm_addr *lan_ip,
				     u16 port, bool lan_init, u8 source,
				     unsigned long now)
{
	unsigned long ttl = (unsigned long)clamp_t(u32, sqm->port_ttl_sec,
						   30U, 86400U) * HZ;
	struct nf_sqm_port_entry *e, *pe, *oldest_client_pe = NULL;
	u32 hash, client_ports = 0;

	if (port < 1024U || (lan_init && port >= 32768U))
		return;

	e = nf_sqm_port_lookup_locked(sqm, family, lan_ip, port, now);
	if (e) {
		e->expires = now + ttl;
		if (e->hits < U32_MAX)
			e->hits++;
		if (source != NF_SQM_SRC_NONE)
			e->source = source;
		return;
	}

	list_for_each_entry(pe, &sqm->ports_lru, lru) {
		if (!pe->active || time_after_eq(now, pe->expires))
			continue;
		if (pe->family == family &&
		    nf_sqm_addr_equal(family, &pe->ip, lan_ip)) {
			if (!oldest_client_pe)
				oldest_client_pe = pe;
			client_ports++;
		}
	}

	if (client_ports >= NF_SQM_MAX_PORTS_PER_CLIENT && oldest_client_pe) {
		u16 old_port = oldest_client_pe->port;

		e = oldest_client_pe;
		hash_del(&e->hnode);
		e->active = false;
		nf_sqm_refresh_port_fast_locked(sqm, old_port);
	} else if (!list_empty(&sqm->ports_free)) {
		e = list_first_entry(&sqm->ports_free,
				     struct nf_sqm_port_entry, lru);
		sqm->ports_used++;
	} else if (!list_empty(&sqm->ports_lru)) {
		u16 old_port;

		e = list_first_entry(&sqm->ports_lru,
				     struct nf_sqm_port_entry, lru);
		old_port = e->port;
		hash_del(&e->hnode);
		e->active = false;
		nf_sqm_refresh_port_fast_locked(sqm, old_port);
	} else {
		return;
	}

	e->family = family;
	e->ip = *lan_ip;
	e->port = port;
	e->source = source;
	e->hits = 1;
	e->active = true;
	e->expires = now + ttl;
	hash = nf_sqm_port_hash(family, lan_ip, port);
	hash_add(sqm->ports_ht, &e->hnode, hash);
	list_move_tail(&e->lru, &sqm->ports_lru);
	nf_sqm_refresh_port_fast_locked(sqm, port);
}

/* Caller holds sqm->lock. */
static struct nf_sqm_client_entry *
nf_sqm_client_get_locked(struct nf_sqm_net *sqm, u8 family,
			 const struct nf_sqm_addr *lan_ip, bool create,
			 unsigned long now)
{
	struct nf_sqm_client_entry *c;
	u32 hash = nf_sqm_addr_hash(family, lan_ip);

	hash_for_each_possible(sqm->clients_ht, c, hnode, hash) {
		if (c->family == family &&
		    nf_sqm_addr_equal(family, &c->ip, lan_ip)) {
			c->last_seen = now;
			list_move_tail(&c->lru, &sqm->clients_lru);
			return c;
		}
	}
	if (!create)
		return NULL;

	if (!list_empty(&sqm->clients_free)) {
		c = list_first_entry(&sqm->clients_free,
				     struct nf_sqm_client_entry, lru);
		list_del(&c->lru);
		sqm->clients_used++;
	} else if (!list_empty(&sqm->clients_lru)) {
		c = list_first_entry(&sqm->clients_lru,
				     struct nf_sqm_client_entry, lru);
		list_del(&c->lru);
		hash_del(&c->hnode);
	} else {
		return NULL;
	}

	memset(c, 0, sizeof(*c));
	c->family = family;
	c->ip = *lan_ip;
	c->active = true;
	c->window_start = now;
	c->last_seen = now;
	hash_add(sqm->clients_ht, &c->hnode, hash);
	list_add_tail(&c->lru, &sqm->clients_lru);
	return c;
}

/* Caller holds sqm->lock. */
static __maybe_unused void nf_sqm_client_mark_bt_locked(struct nf_sqm_net *sqm,
					 u8 family,
					 const struct nf_sqm_addr *lan_ip,
					 u8 reason, unsigned long now)
{
	unsigned long ttl = (unsigned long)clamp_t(u32, sqm->p2p_ttl_sec,
						   30U, 86400U) * HZ;
	struct nf_sqm_client_entry *c;

	c = nf_sqm_client_get_locked(sqm, family, lan_ip, true, now);
	if (!c)
		return;
	if (c->bt_hits &&
	    ((c->p2p_until && time_after_eq(now, c->p2p_until)) ||
	     (c->bt_expire && time_after_eq(now, c->bt_expire)))) {
		c->bt_hits = 0;
		c->p2p_until = 0;
	}
	if (c->bt_hits < U32_MAX)
		c->bt_hits++;
	c->bt_expire = now + ttl;
	c->reason = reason;
	if (c->bt_hits >= 2 || reason == NF_SQM_SRC_BT_DHT ||
	    reason == NF_SQM_SRC_FANOUT || reason == NF_SQM_SRC_SNI_SIG)
		c->p2p_until = now + ttl;
}

static __maybe_unused bool nf_sqm_is_web_port(u16 p)
{
	return p == 80 || p == 443 || p == 8080 || p == 8443;
}

static __maybe_unused bool nf_sqm_is_control_port(u16 p)
{
	return p == 53 || p == 123 || p == 67 || p == 68 ||
	       p == 546 || p == 547 || p == 853;
}

static bool nf_sqm_is_excluded_fanout_port(u16 p)
{
	return p < 1024 || nf_sqm_is_web_port(p) ||
	       p == 3478 || p == 5349 || p == 19302 || p == 19305 ||
	       p == 3389 || p == 5222 || p == 5223 || p == 5228 ||
	       p == 51820 || p == 1194 || p == 41641 ||
	       p == 500 || p == 4500 || p == 1701;
}

static __maybe_unused bool nf_sqm_client_record_fanout_locked(struct nf_sqm_net *sqm,
					       u8 family,
					       const struct nf_sqm_addr *lan_ip,
					       const struct nf_sqm_addr *peer_ip,
					       u16 lan_port, u16 peer_port,
					       unsigned long now)
{
	struct nf_sqm_client_entry *c;
	u32 p_hash, idx, step;
	bool inserted = false;

	c = nf_sqm_client_get_locked(sqm, family, lan_ip, true, now);
	if (!c)
		return false;

	if (time_after(now, c->window_start + 30 * HZ)) {
		memset(c->peer_hashes, 0, sizeof(c->peer_hashes));
		c->fanout_count = 0;
		c->window_start = now;
	}

	if (!nf_sqm_is_excluded_fanout_port(peer_port) && lan_port >= 1024) {
		p_hash = nf_sqm_peer_subnet_hash(family, peer_ip);
		idx = p_hash & (NF_SQM_FANOUT_SLOTS - 1);
		for (step = 0; step < 8; step++) {
			u32 slot = (idx + step) & (NF_SQM_FANOUT_SLOTS - 1);

			if (c->peer_hashes[slot] == p_hash) {
				inserted = true;
				break;
			}
			if (!c->peer_hashes[slot]) {
				c->peer_hashes[slot] = p_hash;
				c->fanout_count++;
				inserted = true;
				break;
			}
		}
		/* Window full: never falsely inflate fanout_count on unverified slot */
		(void)inserted;

		if (c->fanout_count >= sqm->fanout_thresh) {
			unsigned long ttl = (unsigned long)clamp_t(
				u32, sqm->p2p_ttl_sec, 30U, 86400U) * HZ;

			if (!time_before(now, c->p2p_until))
				atomic64_inc(&sqm->fanout_triggers);
			c->p2p_until = now + ttl;
			c->reason = NF_SQM_SRC_FANOUT;
		}
	}

	if (c->bt_hits && c->p2p_until && time_after_eq(now, c->p2p_until)) {
		c->bt_hits = 0;
		c->p2p_until = 0;
	}
	return time_before(now, c->p2p_until);
}

static bool nf_sqm_mem_contains(const u8 *hay, unsigned int hay_len,
				const char *needle, unsigned int needle_len)
{
	unsigned int i;

	if (!hay || !needle || hay_len < needle_len || !needle_len)
		return false;
	for (i = 0; i <= hay_len - needle_len; i++) {
		if (hay[i] == (u8)needle[0] &&
		    !memcmp(hay + i, needle, needle_len))
			return true;
	}
	return false;
}

static u8 nf_sqm_extract_dsfield(const struct sk_buff *skb, u8 l3num)
{
	if (unlikely(!skb))
		return 0;
	if (l3num == NFPROTO_IPV4 ||
	    (!l3num && skb->protocol == htons(ETH_P_IP))) {
		struct iphdr _iph, *iph;

		iph = skb_header_pointer(skb, skb_network_offset(skb),
					 sizeof(_iph), &_iph);
		return (iph && iph->version == 4) ? ipv4_get_dsfield(iph) : 0;
	}
	if (l3num == NFPROTO_IPV6 ||
	    (!l3num && skb->protocol == htons(ETH_P_IPV6))) {
		struct ipv6hdr _ip6h, *ip6h;

		ip6h = skb_header_pointer(skb, skb_network_offset(skb),
					  sizeof(_ip6h), &_ip6h);
		return (ip6h && ip6h->version == 6) ? ipv6_get_dsfield(ip6h) : 0;
	}
	return 0;
}

static bool nf_sqm_dscp_to_queue(u8 dscp, u8 *q, u8 *flags, u16 *meta)
{
	switch (dscp) {
	case 46: /* EF: VoIP / ultra-low-latency voice */
	case 48: /* CS6: network control */
	case 56: /* CS7 */
		*q = 0U;
		*flags = NF_SQM_F_FAST;
		*meta = NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	case 40: /* CS5 */
	case 44: /* VOICE-ADMIT */
	case 34: /* AF41 */
	case 36: /* AF42 */
	case 38: /* AF43 */
		*q = 1U;
		*flags = NF_SQM_F_FAST;
		*meta = NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	case 32: /* CS4 */
	case 26: /* AF31 */
	case 28: /* AF32 */
	case 30: /* AF33 */
		*q = 2U;
		*flags = NF_SQM_F_FAST;
		*meta = NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	case 18: /* AF21 */
	case 20: /* AF22 */
	case 22: /* AF23 */
	case 24: /* CS3 */
		*q = 3U;
		*flags = NF_SQM_F_FAST;
		*meta = NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	case 10: /* AF11 */
	case 12: /* AF12 */
	case 14: /* AF13 */
		*q = 6U;
		*flags = NF_SQM_F_FAST;
		*meta = NF_SQM_FIN_BULK | NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	case 8:  /* CS1 */
	case 1:  /* LE (RFC 8622 Lower Effort) */
		*q = 7U;
		*flags = NF_SQM_F_FAST | NF_SQM_F_BT;
		*meta = NF_SQM_TAG_BITS(NF_SQM_TAG_DSCP);
		return true;
	default:
		return false;
	}
}

static unsigned int nf_sqm_copy_host_tail(const u8 *raw, unsigned int raw_len,
					  char *out, unsigned int out_sz)
{
	unsigned int i, start = 0, w = 0;
	bool has_non_ipv4 = false;

	if (!raw || !raw_len || out_sz < 4)
		return 0;
	while (raw_len > 0 && raw[raw_len - 1] == '.')
		raw_len--;
	if (!raw_len || raw_len > 253 || raw[0] == '.')
		return 0;

	for (i = 0; i < raw_len; i++) {
		u8 c = raw[i];

		if (c == '.' && i + 1 < raw_len && raw[i + 1] == '.')
			return 0;
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    c == '-' || c == '_') {
			has_non_ipv4 = true;
		} else if (!((c >= '0' && c <= '9') || c == '.')) {
			return 0;
		}
	}
	if (!has_non_ipv4)
		return 0;

	if (raw_len >= out_sz) {
		start = raw_len - (out_sz - 1);
		if (start > 0 && raw[start - 1] != '.') {
			while (start < raw_len && raw[start] != '.')
				start++;
			if (start < raw_len && raw[start] == '.')
				start++;
		}
		if (raw_len <= start)
			return 0;
	}

	for (i = start; i < raw_len && w < out_sz - 1; i++) {
		u8 c = raw[i];

		if (c >= 'A' && c <= 'Z')
			c = (u8)(c + ('a' - 'A'));
		out[w++] = (char)c;
	}
	out[w] = '\0';
	return w;
}

static unsigned int nf_sqm_parse_tls_sni(const u8 *p, unsigned int len,
					 char *out, unsigned int out_sz,
					 bool *out_truncated)
{
	unsigned int pos, rec_end, hs_end, msg_end, end, ext_tot;

	if (out_truncated)
		*out_truncated = false;
	if (!p || len < 6 || out_sz < 4)
		return 0;
	if (p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04 || p[5] != 0x01)
		return 0;

	rec_end = 5U + get_unaligned_be16(p + 3);
	if (len < 9U) {
		if (out_truncated)
			*out_truncated = true;
		return 0;
	}
	hs_end = 9U + (((unsigned int)p[6] << 16) |
		       ((unsigned int)p[7] << 8) | p[8]);
	if (len < hs_end || len < rec_end) {
		if (out_truncated)
			*out_truncated = true;
	}
	if (len < 44U)
		return 0;

	msg_end = min3(len, rec_end, hs_end);
	pos = 43U;
	if (pos + 1U > msg_end)
		return 0;
	pos += 1U + p[pos];

	if (pos + 2U > msg_end)
		return 0;
	pos += 2U + get_unaligned_be16(p + pos);

	if (pos + 1U > msg_end)
		return 0;
	pos += 1U + p[pos];

	if (pos + 2U > msg_end)
		return 0;
	ext_tot = get_unaligned_be16(p + pos);
	pos += 2U;
	end = min_t(unsigned int, msg_end, pos + ext_tot);

	while (pos + 4U <= end) {
		u16 ext_type = get_unaligned_be16(p + pos);
		u16 ext_len = get_unaligned_be16(p + pos + 2U);

		pos += 4U;
		if (ext_type == 0x0000) {
			unsigned int sni_end, list_len, cur;

			if (ext_len < 5U || pos + 2U > end)
				return 0;
			list_len = get_unaligned_be16(p + pos);
			sni_end = min3(end, pos + (unsigned int)ext_len,
				       pos + 2U + list_len);
			cur = pos + 2U;
			while (cur + 3U <= sni_end) {
				u8 name_type = p[cur];
				u16 name_len = get_unaligned_be16(p + cur + 1U);

				if (cur + 3U + name_len > sni_end)
					break;
				if (name_type == 0x00 && name_len > 0)
					return nf_sqm_copy_host_tail(
						p + cur + 3U, name_len,
						out, out_sz);
				cur += 3U + name_len;
			}
			return 0;
		}
		if (pos + ext_len > end)
			break;
		pos += ext_len;
	}
	return 0;
}

static bool nf_sqm_parse_http_req(const u8 *p, unsigned int len,
				  char *uri_out, unsigned int uri_sz,
				  unsigned int *uri_len_out,
				  char *host_out, unsigned int host_sz,
				  unsigned int *host_len_out)
{
	unsigned int k = 0, uw = 0, i, line_end = 0, hdr_end;
	unsigned int fb_hs = 0, fb_hl = 0;
	bool is_connect = false;

	*uri_len_out = 0;
	*host_len_out = 0;
	if (!p || len < 14)
		return false;
	if (!memcmp(p, "GET ", 4) || !memcmp(p, "PUT ", 4)) {
		k = 4;
	} else if (!memcmp(p, "POST ", 5) || !memcmp(p, "HEAD ", 5)) {
		k = 5;
	} else if (!memcmp(p, "PATCH ", 6)) {
		k = 6;
	} else if (!memcmp(p, "DELETE ", 7)) {
		k = 7;
	} else if (!memcmp(p, "CONNECT ", 8)) {
		k = 8;
		is_connect = true;
	} else if (!memcmp(p, "OPTIONS ", 8)) {
		k = 8;
	} else {
		return false;
	}

	while (line_end < len && p[line_end] != '\r' && p[line_end] != '\n')
		line_end++;
	if (line_end < k + 7 ||
	    !nf_sqm_mem_contains(p + k, line_end - k, " HTTP/", 6))
		return false;

	while (k < line_end && p[k] == ' ')
		k++;
	if (is_connect) {
		fb_hs = k;
		while (k < line_end && p[k] != ' ' && p[k] != ':' && p[k] != '\t')
			k++;
		fb_hl = k - fb_hs;
	} else if (k + 7 < line_end &&
		   (!strncasecmp((const char *)(p + k), "http://", 7) ||
		    (k + 8 < line_end &&
		     !strncasecmp((const char *)(p + k), "https://", 8)))) {
		k += (p[k + 4] == ':' || p[k + 4] == 's' || p[k + 4] == 'S') ?
		     ((p[k + 4] == ':') ? 7U : 8U) : 7U;
		fb_hs = k;
		while (k < line_end && p[k] != '/' && p[k] != ':' &&
		       p[k] != '?' && p[k] != ' ' && p[k] != '\t')
			k++;
		fb_hl = k - fb_hs;
		while (k < line_end && p[k] != '/' && p[k] != ' ' && p[k] != '\t')
			k++;
	}

	if (k < line_end && (p[k] == '/' || p[k] == '*') && uri_sz >= 4) {
		while (k < line_end && uw < uri_sz - 1) {
			u8 c = p[k++];

			if (c == ' ' || c == '\r' || c == '\n' || c == '\t')
				break;
			if (c < 0x21 || c > 0x7e) {
				uw = 0;
				break;
			}
			if (c >= 'A' && c <= 'Z')
				c = (u8)(c + ('a' - 'A'));
			uri_out[uw++] = (char)c;
		}
		uri_out[uw] = '\0';
		*uri_len_out = uw;
	}

	hdr_end = len;
	for (i = line_end; i + 1 < len; i++) {
		if (p[i] == '\n' && p[i + 1] == '\n') {
			hdr_end = i + 1;
			break;
		}
		if (i + 3 < len && p[i] == '\r' && p[i + 1] == '\n' &&
		    p[i + 2] == '\r' && p[i + 3] == '\n') {
			hdr_end = i + 2;
			break;
		}
	}

	if (host_sz >= 4) {
		for (i = line_end; i + 6 < hdr_end; i++) {
			if (p[i] == '\n' &&
			    (p[i + 1] == 'H' || p[i + 1] == 'h') &&
			    (p[i + 2] == 'O' || p[i + 2] == 'o') &&
			    (p[i + 3] == 'S' || p[i + 3] == 's') &&
			    (p[i + 4] == 'T' || p[i + 4] == 't') &&
			    p[i + 5] == ':') {
				unsigned int hs = i + 6, he, pe;
				bool delim_ok = true;

				while (hs < hdr_end && (p[hs] == ' ' || p[hs] == '\t'))
					hs++;
				he = hs;
				while (he < hdr_end && p[he] != '\r' &&
				       p[he] != '\n' && p[he] != ':' &&
				       p[he] != ' ' && p[he] != '\t')
					he++;
				if (he < hdr_end && p[he] == ':') {
					pe = he + 1;
					if (pe >= hdr_end || p[pe] < '0' || p[pe] > '9')
						delim_ok = false;
					while (pe < hdr_end && p[pe] >= '0' && p[pe] <= '9')
						pe++;
					if (pe < hdr_end && p[pe] != '\r' &&
					    p[pe] != '\n' && p[pe] != ' ' && p[pe] != '\t')
						delim_ok = false;
				}
				if (delim_ok && he > hs)
					*host_len_out = nf_sqm_copy_host_tail(
						p + hs, he - hs,
						host_out, host_sz);
				break;
			}
		}
		if (!*host_len_out && fb_hl > 0)
			*host_len_out = nf_sqm_copy_host_tail(
				p + fb_hs, fb_hl, host_out, host_sz);
	}
	return true;
}

static bool nf_sqm_glob_match(const char *str, unsigned int slen,
			      const char *pat, unsigned int plen)
{
	unsigned int si = 0, pi = 0, star_pi = UINT_MAX, star_si = 0;

	while (si < slen) {
		if (pi < plen && pat[pi] == '*') {
			star_pi = pi++;
			star_si = si;
		} else if (pi < plen && pat[pi] == str[si]) {
			pi++;
			si++;
		} else if (star_pi != UINT_MAX) {
			pi = star_pi + 1U;
			si = ++star_si;
		} else {
			return false;
		}
	}
	while (pi < plen && pat[pi] == '*')
		pi++;
	return pi == plen;
}

static bool nf_sqm_wildcard_domain_match(const char *host, unsigned int host_len,
					 const char *pat, unsigned int pat_len)
{
	unsigned int off = 0;

	if (!host_len || !pat_len)
		return false;
	if (!memchr(pat, '*', pat_len))
		return nf_sqm_mem_contains((const u8 *)host, host_len,
					   pat, pat_len);
	if (pat[0] == '*')
		return nf_sqm_glob_match(host, host_len, pat, pat_len);

	while (off < host_len) {
		if (nf_sqm_glob_match(host + off, host_len - off, pat, pat_len))
			return true;
		while (off < host_len && host[off] != '.')
			off++;
		if (off < host_len && host[off] == '.')
			off++;
	}
	return false;
}

static bool nf_sqm_host_label_match(const char *host, unsigned int host_len,
				    const char *pat, unsigned int pat_len)
{
	if (!host_len || !pat_len)
		return false;
	if (memchr(pat, '*', pat_len))
		return nf_sqm_wildcard_domain_match(host, host_len, pat, pat_len);
	if (memchr(pat, '.', pat_len)) {
		if (host_len < pat_len)
			return false;
		if (memcmp(host + (host_len - pat_len), pat, pat_len) != 0)
			return false;
		return host_len == pat_len ||
		       host[host_len - pat_len - 1U] == '.';
	}
	/* Single-label host token: require label boundaries on both sides */
	{
		unsigned int i = 0;

		while (i + pat_len <= host_len) {
			if (!memcmp(host + i, pat, pat_len) &&
			    (i == 0 || host[i - 1U] == '.') &&
			    (i + pat_len == host_len || host[i + pat_len] == '.'))
				return true;
			i++;
		}
	}
	return false;
}

/*
 * Caller holds sqm->lock. Custom rules (d->custom == 1) strictly override
 * built-in rules (d->custom == 0) across both suffix hash and substring matches.
 */
static struct nf_sqm_domain_entry *
nf_sqm_domain_match_pass_locked(struct nf_sqm_net *sqm, const char *host,
				unsigned int host_len, u8 want_custom)
{
	struct nf_sqm_domain_entry *d;
	unsigned int off = 0;
	unsigned int cidx = want_custom ? 1U : 0U;

	while (off < host_len) {
		unsigned int rem = host_len - off;
		u32 h = nf_sqm_str_hash(host + off, rem);

		hash_for_each_possible(sqm->domains_ht, d, hnode, h) {
			if (d->used && d->custom == want_custom &&
			    !d->substring && d->len == rem &&
			    !memcmp(d->pattern, host + off, rem)) {
				if (d->hits < U32_MAX)
					d->hits++;
				return d;
			}
		}
		while (off < host_len && host[off] != '.')
			off++;
		if (off < host_len && host[off] == '.')
			off++;
	}

	hlist_for_each_entry(d, &sqm->substr_domains[cidx], hnode) {
		if (d->used &&
		    nf_sqm_wildcard_domain_match(host, host_len,
						 d->pattern, d->len)) {
			if (d->hits < U32_MAX)
				d->hits++;
			return d;
		}
	}
	return NULL;
}

static __maybe_unused struct nf_sqm_domain_entry *
nf_sqm_domain_match_locked(struct nf_sqm_net *sqm, const char *host,
			   unsigned int host_len)
{
	struct nf_sqm_domain_entry *d;

	if (!host_len || !sqm->domains_count)
		return NULL;
	if (sqm->custom_domains_count) {
		d = nf_sqm_domain_match_pass_locked(sqm, host, host_len, 1);
		if (d)
			return d;
	}
	return nf_sqm_domain_match_pass_locked(sqm, host, host_len, 0);
}

static bool nf_sqm_sig_entry_eval(const struct nf_sqm_sig_entry *s,
				  u8 l4proto, u16 lan_port, u16 peer_port,
				  const u8 *payload, unsigned int payload_len,
				  const char *host, unsigned int host_len,
				  const char *uri, unsigned int uri_len)
{
	u8 k;

	if (!s->used)
		return false;
	if (s->l4proto && s->l4proto != l4proto)
		return false;
	if (s->sport_max &&
	    (lan_port < s->sport_min || lan_port > s->sport_max))
		return false;
	if (s->dport_max &&
	    (peer_port < s->dport_min || peer_port > s->dport_max))
		return false;
	if (s->host_len > 0) {
		if (!host_len ||
		    !nf_sqm_host_label_match(host, host_len,
					     s->host, s->host_len))
			return false;
	}
	if (s->req_len > 0) {
		if (!uri_len ||
		    !nf_sqm_mem_contains((const u8 *)uri, uri_len,
					 s->req, s->req_len))
			return false;
	}
	if (s->pred_count > 0 && !payload)
		return false;
	for (k = 0; k < s->pred_count; k++) {
		const struct nf_sqm_byte_pred *pr = &s->preds[k];

		if (pr->offset >= payload_len ||
		    ((payload[pr->offset] & pr->mask) != (pr->val & pr->mask)))
			return false;
	}
	return true;
}

static inline unsigned int nf_sqm_proto_wild_idx(u8 l4proto)
{
	if (l4proto == IPPROTO_TCP)
		return 1U;
	if (l4proto == IPPROTO_UDP)
		return 2U;
	return 0U;
}

static struct nf_sqm_sig_entry *
nf_sqm_sig_match_pass_locked(struct nf_sqm_net *sqm, u8 l4proto,
			     u16 lan_port, u16 peer_port,
			     const u8 *payload, unsigned int payload_len,
			     const char *host, unsigned int host_len,
			     const char *uri, unsigned int uri_len,
			     u8 want_custom)
{
	struct nf_sqm_sig_entry *s;
	unsigned int cidx = want_custom ? 1U : 0U;
	unsigned int pidx = nf_sqm_proto_wild_idx(l4proto);

	if (peer_port) {
		u32 h = jhash_1word(peer_port, 0x53514d20U);

		hash_for_each_possible(sqm->sigs_dport_ht, s, dport_node, h) {
			if (s->custom == want_custom &&
			    nf_sqm_sig_entry_eval(s, l4proto, lan_port,
						  peer_port, payload,
						  payload_len, host, host_len,
						  uri, uri_len)) {
				if (s->hits < U32_MAX)
					s->hits++;
				return s;
			}
		}
	}
	if (pidx != 0U) {
		list_for_each_entry(s, &sqm->sigs_wild[cidx][pidx], wild_list) {
			if (nf_sqm_sig_entry_eval(s, l4proto, lan_port, peer_port,
						  payload, payload_len, host,
						  host_len, uri, uri_len)) {
				if (s->hits < U32_MAX)
				s->hits++;
				return s;
			}
		}
	}
	list_for_each_entry(s, &sqm->sigs_wild[cidx][0], wild_list) {
		if (nf_sqm_sig_entry_eval(s, l4proto, lan_port, peer_port,
					  payload, payload_len, host, host_len,
					  uri, uri_len)) {
			if (s->hits < U32_MAX)
				s->hits++;
			return s;
		}
	}
	return NULL;
}

/* Caller holds sqm->lock. Custom sigs (s->custom == 1) strictly override built-in. */
static __maybe_unused struct nf_sqm_sig_entry *
nf_sqm_sig_match_locked(struct nf_sqm_net *sqm, u8 l4proto,
			u16 lan_port, u16 peer_port,
			const u8 *payload, unsigned int payload_len,
			const char *host, unsigned int host_len,
			const char *uri, unsigned int uri_len)
{
	struct nf_sqm_sig_entry *s;

	if (sqm->custom_sigs_count) {
		s = nf_sqm_sig_match_pass_locked(sqm, l4proto, lan_port,
						 peer_port, payload, payload_len,
						 host, host_len, uri, uri_len, 1);
		if (s)
			return s;
	}
	return nf_sqm_sig_match_pass_locked(sqm, l4proto, lan_port, peer_port,
					    payload, payload_len, host, host_len,
					    uri, uri_len, 0);
}

/* Check if any loaded OAF L7 signature could match this tuple once payload arrives. */
static bool nf_sqm_sig_needs_l7_match(const struct nf_sqm_sig_entry *s,
				      u8 l4proto, u16 lan_port, u16 peer_port,
				      bool custom_only)
{
	if (!s->used || (custom_only && !s->custom))
		return false;
	if (!s->pred_count && !s->req_len && !s->host_len)
		return false;
	if (s->l4proto && s->l4proto != l4proto)
		return false;
	if (s->sport_max && (lan_port < s->sport_min || lan_port > s->sport_max))
		return false;
	if (s->dport_max && (peer_port < s->dport_min || peer_port > s->dport_max))
		return false;
	return true;
}

static bool nf_sqm_has_pending_l7_locked(struct nf_sqm_net *sqm,
					 u8 l4proto, u16 lan_port,
					 u16 peer_port, bool custom_only)
{
	struct nf_sqm_sig_entry *s;
	unsigned int pidx, cidx;
	u32 doms = custom_only ? sqm->custom_domains_count : sqm->domains_count;
	u32 sigs = custom_only ? sqm->custom_sigs_count : sqm->sigs_count;

	if (doms > 0 && l4proto == IPPROTO_TCP)
		return true;
	if (!sigs)
		return false;

	if (peer_port) {
		hash_for_each_possible(sqm->sigs_dport_ht, s, dport_node,
				       jhash_1word(peer_port, 0x53514d20U)) {
			if (nf_sqm_sig_needs_l7_match(s, l4proto, lan_port,
						      peer_port, custom_only))
				return true;
		}
	}
	pidx = nf_sqm_proto_wild_idx(l4proto);
	for (cidx = custom_only ? 1U : 0U; cidx <= 1U; cidx++) {
		if (pidx != 0U) {
			list_for_each_entry(s, &sqm->sigs_wild[cidx][pidx], wild_list) {
				if (nf_sqm_sig_needs_l7_match(s, l4proto, lan_port,
							      peer_port, custom_only))
					return true;
			}
		}
		list_for_each_entry(s, &sqm->sigs_wild[cidx][0], wild_list) {
			if (nf_sqm_sig_needs_l7_match(s, l4proto, lan_port,
						      peer_port, custom_only))
				return true;
		}
	}
	return false;
}

static inline u32 nf_sqm_cap_dirs(u64 up_bps, u64 down_bps)
{
	return (up_bps ? 1U : 0U) + (down_bps ? 1U : 0U);
}

static void nf_sqm_reap_caps_locked(struct nf_sqm_net *sqm, unsigned long now)
{
	u32 i;

	if (!sqm->cap_active_count)
		return;
	for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
		struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];
		u32 dirs;

		if (!c->used || c->bound_flows > 0 || !c->idle_ttl_sec)
			continue;
		if (time_after_eq(now, c->last_active +
				       (unsigned long)c->idle_ttl_sec * HZ)) {
			dirs = nf_sqm_cap_dirs(c->up_rate_bytes_ps,
					       c->down_rate_bytes_ps);
			if (sqm->cap_hw_dirs_used >= dirs)
				sqm->cap_hw_dirs_used -= dirs;
			else
				sqm->cap_hw_dirs_used = 0;
			if (sqm->cap_active_count > 0)
				sqm->cap_active_count--;
			memset(c, 0, sizeof(*c));
		}
	}
}

/* Caller holds sqm->lock. Auto-provisions a per-MAC shared GROUP PLCR cap for whole-MAC LOW policy. */
static void nf_sqm_ensure_mac_low_cap_locked(struct nf_sqm_net *sqm,
					     const u8 mac[ETH_ALEN],
					     u64 up_kbps, u64 down_kbps,
					     unsigned long now)
{
	u64 up_bps = div_u64(clamp_t(u64, up_kbps ?: 128ULL, 64ULL,
				     2500000ULL) * 1000ULL, 8ULL);
	u64 dn_bps = div_u64(clamp_t(u64, down_kbps ?: 128ULL, 64ULL,
				     2500000ULL) * 1000ULL, 8ULL);
	int free_idx = -1;
	u32 i, new_dirs = nf_sqm_cap_dirs(up_bps, dn_bps);

	if (!mac || !is_valid_ether_addr(mac))
		return;
	nf_sqm_reap_caps_locked(sqm, now);
	for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
		struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];

		if (!c->used) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (c->scope == NF_SQM_CAP_GROUP && c->any_lan && c->has_mac &&
		    !c->l4proto && !c->lan_port && !c->peer_port &&
		    !c->has_peer_ip && !c->cat_id && !c->app_id &&
		    ether_addr_equal(c->mac, mac)) {
			if (!c->auto_mac_pol)
				return; /* Respect explicit user MAC flow-cap */
			if (c->up_rate_bytes_ps != up_bps ||
			    c->down_rate_bytes_ps != dn_bps) {
				u32 old_dirs = nf_sqm_cap_dirs(c->up_rate_bytes_ps,
							       c->down_rate_bytes_ps);

				if (new_dirs > old_dirs &&
				    sqm->cap_hw_dirs_used + (new_dirs - old_dirs) >
				    nf_sqm_hw_cap_limit()) {
					c->last_active = now;
					return;
				}
				if (sqm->cap_hw_dirs_used >= old_dirs)
					sqm->cap_hw_dirs_used =
						sqm->cap_hw_dirs_used - old_dirs +
						new_dirs;
				else
					sqm->cap_hw_dirs_used = new_dirs;
				c->up_rate_bytes_ps = up_bps;
				c->down_rate_bytes_ps = dn_bps;
				c->gen = nf_sqm_next_cap_seq_locked(sqm, NULL);
				nf_sqm_bump_policy_locked(sqm);
			}
			c->last_active = now;
			return;
		}
	}
	if (free_idx < 0 ||
	    sqm->cap_hw_dirs_used + new_dirs > nf_sqm_hw_cap_limit())
		return;
	{
		struct nf_sqm_flow_cap *nc = &sqm->flow_caps[free_idx];
		u16 cookie = 0;
		u32 seq = nf_sqm_next_cap_seq_locked(sqm, &cookie);

		memset(nc, 0, sizeof(*nc));
		nc->used = true;
		nc->auto_mac_pol = true;
		nc->any_lan = true;
		nc->has_mac = true;
		ether_addr_copy(nc->mac, mac);
		nc->scope = NF_SQM_CAP_GROUP;
		nc->family = 0;
		nc->cookie = cookie;
		nc->up_rate_bytes_ps = up_bps;
		nc->down_rate_bytes_ps = dn_bps;
		nc->gen = seq;
		nc->idle_ttl_sec = 90U;
		nc->last_active = now;
		sqm->cap_active_count++;
		sqm->cap_hw_dirs_used += new_dirs;
		nf_sqm_bump_policy_locked(sqm);
	}
}

static void nf_sqm_ensure_l7_low_cap_locked(struct nf_sqm_net *sqm,
					    const u8 mac[ETH_ALEN],
					    u8 cat_id, u16 app_id,
					    u64 up_kbps, u64 down_kbps,
					    unsigned long now)
{
	u64 up_bps = up_kbps ? div_u64(clamp_t(u64, up_kbps, 64ULL,
					       2500000ULL) * 1000ULL, 8ULL) : 0;
	u64 dn_bps = down_kbps ? div_u64(clamp_t(u64, down_kbps, 64ULL,
						 2500000ULL) * 1000ULL, 8ULL) : 0;
	int free_idx = -1;
	u32 i, new_dirs = nf_sqm_cap_dirs(up_bps, dn_bps);

	if (!new_dirs || (!cat_id && !app_id))
		return;
	nf_sqm_reap_caps_locked(sqm, now);
	for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
		struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];

		if (!c->used) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (c->scope == NF_SQM_CAP_GROUP && c->any_lan && c->has_mac &&
		    ether_addr_equal(c->mac, mac) &&
		    c->cat_id == cat_id && c->app_id == app_id) {
			if (!c->auto_mac_pol)
				return;
			if (c->up_rate_bytes_ps != up_bps ||
			    c->down_rate_bytes_ps != dn_bps) {
				u32 old_dirs = nf_sqm_cap_dirs(c->up_rate_bytes_ps,
							       c->down_rate_bytes_ps);

				if (new_dirs > old_dirs &&
				    sqm->cap_hw_dirs_used + (new_dirs - old_dirs) >
				    nf_sqm_hw_cap_limit()) {
					c->last_active = now;
					return;
				}
				if (sqm->cap_hw_dirs_used >= old_dirs)
					sqm->cap_hw_dirs_used =
						sqm->cap_hw_dirs_used - old_dirs +
						new_dirs;
				else
					sqm->cap_hw_dirs_used = new_dirs;
				c->up_rate_bytes_ps = up_bps;
				c->down_rate_bytes_ps = dn_bps;
				c->gen = nf_sqm_next_cap_seq_locked(sqm, NULL);
				nf_sqm_bump_policy_locked(sqm);
			}
			c->last_active = now;
			return;
		}
	}
	if (free_idx < 0 ||
	    sqm->cap_hw_dirs_used + new_dirs > nf_sqm_hw_cap_limit())
		return;
	{
		struct nf_sqm_flow_cap *nc = &sqm->flow_caps[free_idx];
		u16 cookie = 0;
		u32 seq = nf_sqm_next_cap_seq_locked(sqm, &cookie);

		memset(nc, 0, sizeof(*nc));
		nc->used = true;
		nc->auto_mac_pol = true;
		nc->any_lan = true;
		nc->has_mac = true;
		ether_addr_copy(nc->mac, mac);
		nc->cat_id = cat_id;
		nc->app_id = app_id;
		nc->scope = NF_SQM_CAP_GROUP;
		nc->family = 0;
		nc->cookie = cookie;
		nc->up_rate_bytes_ps = up_bps;
		nc->down_rate_bytes_ps = dn_bps;
		nc->gen = seq;
		nc->idle_ttl_sec = 300U;
		nc->last_active = now;
		sqm->cap_active_count++;
		sqm->cap_hw_dirs_used += new_dirs;
		nf_sqm_bump_policy_locked(sqm);
	}
}

/* Caller holds sqm->lock. Specificity order: FLOW > MAC+App > MAC+Cat > IP > Global App > Global Cat > Group. */
static u16 nf_sqm_match_flow_cap_locked(struct nf_sqm_net *sqm,
				       u8 family, u8 l4proto,
				       const struct nf_sqm_addr *lan_ip,
				       u16 lan_port,
				       const struct nf_sqm_addr *peer_ip,
				       u16 peer_port,
				       const u8 *mac_opt,
				       u8 cat_id, u16 app_id,
				       u8 mac_pol_state,
				       unsigned long now,
				       u16 *cookie_out)
{
	u16 best_hit = 0;
	u16 best_cookie = 0;
	u32 best_score = 0;
	u32 i;

	*cookie_out = 0;
	if (!sqm->cap_active_count)
		return 0;
	nf_sqm_reap_caps_locked(sqm, now);
	for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
		const struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];
		u32 score = 10U;

		if (!c->used)
			continue;
		if (!c->any_lan && c->family != family)
			continue;
		if (c->auto_mac_pol && mac_pol_state != NF_SQM_MAC_POL_LOW)
			continue;
		if (c->l4proto && c->l4proto != l4proto)
			continue;
		if (!c->any_lan && !nf_sqm_addr_equal(family, &c->lan_ip, lan_ip))
			continue;
		if (c->has_mac) {
			if (!mac_opt || !ether_addr_equal(c->mac, mac_opt))
				continue;
			score += 25U;
		}
		if (c->app_id) {
			if (c->app_id != app_id)
				continue;
			score += 45U;
		}
		if (c->cat_id) {
			if (c->cat_id != cat_id)
				continue;
			score += 35U;
		}
		if (c->has_peer_ip &&
		    !nf_sqm_addr_equal(family, &c->peer_ip, peer_ip))
			continue;
		if (c->lan_port && c->lan_port != lan_port)
			continue;
		if (c->peer_port && c->peer_port != peer_port)
			continue;
		if (!c->any_lan)
			score += 15U;
		if (c->scope == NF_SQM_CAP_FLOW) {
			*cookie_out = c->cookie;
			return (u16)(i + 1U);
		}
		if (score > best_score) {
			best_score = score;
			best_hit = (u16)(i + 1U);
			best_cookie = c->cookie;
		}
	}
	*cookie_out = best_cookie;
	return best_hit;
}

static void nf_sqm_flow_sync_cap(struct net *net, struct nf_sqm_net *sqm,
				 struct flow_offload *flow)
{
	bool orig_is_wan, swapped = false;
	struct nf_sqm_addr lan_ip, peer_ip;
	u16 lan_port = 0, peer_port = 0;
	u16 new_cookie = 0, prev_cookie = 0;
	u16 new_id = 0, prev_id = 0;
	u16 flow_app = 0, tag_app = 0, tag_mgen = 0, mac_gen = 0, cap_app = 0;
	u8 family = 0, l4proto = 0, mac_slot = 0, mac_pol = NF_SQM_MAC_POL_NONE;
	u8 flow_cat = 0, tag_cat = 0, tag_mslot = 0, cap_cat = 0;
	const u8 *mac_ptr = NULL;
	u64 low_up = 0, low_dn = 0;
	unsigned long now = jiffies;

	if (unlikely(!net || !sqm || !flow || !flow->ct))
		return;
	if (!READ_ONCE(flow->sqm_cap_id) && !READ_ONCE(sqm->cap_active_count) &&
	    !READ_ONCE(sqm->mac_rules_count))
		return;

	nf_sqm_ct_tag_load(sqm, flow->ct, &tag_mslot, &tag_mgen,
			   &tag_cat, &tag_app);

	spin_lock_bh(&flow->hw_lock);
	if (!flow->sqm_bound) {
		spin_unlock_bh(&flow->hw_lock);
		return;
	}
	if (tag_cat && !flow->sqm_cat_id)
		flow->sqm_cat_id = tag_cat;
	if (tag_app && flow->sqm_app_id != tag_app) {
		flow->sqm_app_id = tag_app;
		if (tag_cat)
			flow->sqm_cat_id = tag_cat;
	}
	if (tag_mslot && !flow->sqm_mac_slot) {
		flow->sqm_mac_slot = tag_mslot;
		flow->sqm_mac_gen = tag_mgen;
	}
	mac_slot = flow->sqm_mac_slot;
	mac_gen = flow->sqm_mac_gen;
	flow_cat = flow->sqm_cat_id;
	flow_app = flow->sqm_app_id;
	spin_unlock_bh(&flow->hw_lock);

	orig_is_wan = nf_sqm_tuple_egress_is_wan(net, sqm, flow,
						 FLOW_OFFLOAD_DIR_ORIGINAL);
	nf_sqm_extract_endpoints_ct(flow->ct, orig_is_wan, &family,
				    &lan_ip, &lan_port,
				    &peer_ip, &peer_port, &l4proto);

	/*
	 * Lock order: sqm->lock -> flow->hw_lock (matches flow_deactivate) so
	 * cap slot swapping and bound_flows accounting stay strictly atomic.
	 */
	spin_lock_bh(&sqm->lock);
	if (nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen)) {
		mac_ptr = sqm->macs_pool[mac_slot - 1U].mac;
		mac_pol = nf_sqm_mac_eval_l7_locked(
			sqm, mac_ptr, flow_cat, flow_app,
			nf_sqm_ct_is_udp443(flow->ct),
			&low_up, &low_dn, NULL, NULL, &cap_cat, &cap_app);
		if (mac_pol == NF_SQM_MAC_POL_LOW) {
			if (cap_cat || cap_app)
				nf_sqm_ensure_l7_low_cap_locked(
					sqm, mac_ptr, cap_cat, cap_app,
					low_up, low_dn, now);
			else
				nf_sqm_ensure_mac_low_cap_locked(
					sqm, mac_ptr, low_up, low_dn, now);
		}
	}
	new_id = nf_sqm_match_flow_cap_locked(sqm, family, l4proto,
					      &lan_ip, lan_port,
					      &peer_ip, peer_port,
					      mac_ptr, flow_cat, flow_app,
					      mac_pol, now, &new_cookie);

	spin_lock_bh(&flow->hw_lock);
	if (flow->sqm_bound) {
		prev_id = flow->sqm_cap_id;
		prev_cookie = flow->sqm_cap_cookie;
		if (prev_id != new_id || prev_cookie != new_cookie) {
			WRITE_ONCE(flow->sqm_cap_id, new_id);
			WRITE_ONCE(flow->sqm_cap_cookie, new_cookie);
			swapped = true;
		}
	}
	spin_unlock_bh(&flow->hw_lock);

	if (swapped) {
		if (prev_id > 0 && prev_id <= NF_SQM_MAX_FLOW_CAPS) {
			struct nf_sqm_flow_cap *oc = &sqm->flow_caps[prev_id - 1];

			if (oc->used && oc->cookie == prev_cookie) {
				if (oc->bound_flows > 0)
					oc->bound_flows--;
				oc->last_active = now;
			}
		}
		if (new_id > 0 && new_id <= NF_SQM_MAX_FLOW_CAPS) {
			struct nf_sqm_flow_cap *nc = &sqm->flow_caps[new_id - 1];

			if (nc->used && nc->cookie == new_cookie) {
				if (nc->bound_flows < U32_MAX)
					nc->bound_flows++;
				nc->last_active = now;
			}
		}
	}
	spin_unlock_bh(&sqm->lock);
}

static void nf_sqm_apply_mac_pol_mark(u8 mac_pol, u8 mac_pol_q,
				      u8 *q, u8 *flags, u16 *meta)
{
	if (mac_pol == NF_SQM_MAC_POL_VIP) {
		if (*q > 1U)
			*q = 1U;
		*flags = (*flags & ~NF_SQM_F_BT) |
			 NF_SQM_F_EXEMPT | NF_SQM_F_PINNED | NF_SQM_F_FAST;
		*meta &= ~(NF_SQM_FIN_BULK | NF_SQM_M_CANDIDATE |
			   NF_SQM_FIN_UDP_PROBE | NF_SQM_FIN_WEB_PROBE);
	} else if (mac_pol == NF_SQM_MAC_POL_QUEUE) {
		*q = mac_pol_q & 7U;
		*flags = (*flags & ~NF_SQM_F_BT) |
			 NF_SQM_F_EXEMPT | NF_SQM_F_PINNED | NF_SQM_F_FAST;
		*meta &= ~(NF_SQM_FIN_BULK | NF_SQM_M_CANDIDATE |
			   NF_SQM_FIN_UDP_PROBE | NF_SQM_FIN_WEB_PROBE);
	} else if (mac_pol == NF_SQM_MAC_POL_LOW) {
		*q = 7U;
		*flags = (*flags & ~(NF_SQM_F_EXEMPT | NF_SQM_F_PINNED)) |
			 NF_SQM_F_BT | NF_SQM_F_FAST;
	}
}

/*
 * Slow-path packet classifier & learner invoked from nft_flow_offload_eval().
 * Returns true when the flow is ready to enter nf_flow_table / NPU offload,
 * or false to keep observing in slow path for a few more packets.
 */
static bool __nf_flow_sqm_observe(struct net *net, struct sk_buff *skb,
			 struct nf_conn *ct, enum ip_conntrack_dir dir,
			 const struct net_device *indev,
			 const struct net_device *outdev,
			 unsigned int thoff)
{
	struct nf_sqm_net *sqm;
	struct nf_sqm_addr lan_ip, peer_ip;
	u16 lan_port = 0, peer_port = 0, meta_bits = 0, ect_flag = 0;
	u16 app_id = 0, mac_gen = 0;
	u8 family = 0, l4proto = 0, q = 4U, flags = 0, pkts = 0, dsfield = 0;
	u8 mac_addr[ETH_ALEN], mac_slot = 0, cat_id = 0;
	u8 mac_pol = NF_SQM_MAC_POL_NONE, mac_pol_q = 1U;
	unsigned int payload_off = 0, avail = 0, inspect_len = 0, cap_bytes;
	unsigned int host_len = 0, uri_len = 0;
	char host_buf[NF_SQM_DOMAIN_LEN];
	char uri_buf[NF_SQM_SIG_REQ_LEN];
	bool pkt_from_lan = false, has_mac = false, lan_init, had_mark;
	bool sq_en, split_en, pending_custom_l7 = false, pending_any_l7 = false;
	bool tls_truncated = false;
	bool is_http = false;
	u8 *buf = this_cpu_ptr(nf_sqm_tls_scratch);
	const u8 *p = NULL;
	unsigned long now;
	u32 raw_mark;

	if (unlikely(!net || !skb || !ct))
		return true;
	if (skb->zte_sqm_hint)
		skb->zte_sqm_hint = 0;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return true;

	sq_en = !!READ_ONCE(sqm->enabled);
	split_en = nf_sqm_split_active(sqm);
	if (!sq_en && !READ_ONCE(sqm->mac_rules_count)) {
		if (READ_ONCE(ct->mark) == NF_SQM_MARK_L7_DROP)
			WRITE_ONCE(ct->mark, 0U);
		return true;
	}

	{
		bool in_wan = nf_sqm_dev_is_wan(net, sqm, indev);
		bool out_wan = nf_sqm_dev_is_wan(net, sqm, outdev);

		now = jiffies;
		if (!in_wan && !out_wan && !(ct->status & IPS_NAT_MASK)) {
			bool in_tun = nf_sqm_dev_is_tunnel(indev);
			bool out_tun = nf_sqm_dev_is_tunnel(outdev);

			if (in_tun == out_tun)
				return true;
			lan_init = (dir == IP_CT_DIR_ORIGINAL) ? out_tun : in_tun;
		} else {
			if (dir == IP_CT_DIR_ORIGINAL)
				lan_init = out_wan || !in_wan;
			else
				lan_init = in_wan || !out_wan;
			if ((ct->status & IPS_DST_NAT) && !(ct->status & IPS_SRC_NAT))
				lan_init = false;
			else if ((ct->status & IPS_SRC_NAT) && !(ct->status & IPS_DST_NAT))
				lan_init = true;
		}

		pkt_from_lan = (dir == IP_CT_DIR_ORIGINAL) ? lan_init : !lan_init;
		nf_sqm_extract_endpoints_ct(ct, lan_init, &family, &lan_ip,
					    &lan_port, &peer_ip, &peer_port,
					    &l4proto);
		if (family != NFPROTO_IPV4 && family != NFPROTO_IPV6)
			return true;

		if (sq_en &&
		    (split_en || READ_ONCE(sqm->wash_dscp_up) ||
		     READ_ONCE(sqm->wash_dscp_down))) {
			dsfield = nf_sqm_extract_dsfield(skb, family);
			if (dsfield & INET_ECN_MASK)
				ect_flag = NF_SQM_FIN_ECT;
		}

		raw_mark = READ_ONCE(ct->mark);
		if (raw_mark == NF_SQM_MARK_L7_DROP &&
		    !READ_ONCE(sqm->mac_rules_count)) {
			WRITE_ONCE(ct->mark, 0U);
			raw_mark = 0U;
		}
		had_mark = (raw_mark != NF_SQM_MARK_L7_DROP) &&
			   nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts,
					      &meta_bits);
		if (had_mark || raw_mark == NF_SQM_MARK_L7_DROP)
			nf_sqm_ct_tag_load(sqm, ct, &mac_slot, &mac_gen,
					   &cat_id, &app_id);
		else if (!raw_mark && sq_en)
			nf_sqm_ct_tag_invalidate(sqm, ct);

		has_mac = nf_sqm_extract_skb_lan_mac(skb, pkt_from_lan, mac_addr);
		if (!has_mac && !mac_slot && !pkt_from_lan &&
		    family == NFPROTO_IPV6 &&
		    READ_ONCE(sqm->mac_rules_count) > 0 && skb_dst(skb)) {
			struct neighbour *neigh = dst_neigh_lookup(skb_dst(skb),
								   &lan_ip.v6);
			if (neigh) {
				if ((neigh->nud_state & NUD_VALID) &&
				    is_valid_ether_addr(neigh->ha)) {
					ether_addr_copy(mac_addr, neigh->ha);
					has_mac = true;
				}
				neigh_release(neigh);
			}
		}

		if (has_mac || mac_slot ||
		    (family == NFPROTO_IPV4 && lan_ip.v4 &&
		     READ_ONCE(sqm->mac_rules_count) > 0)) {
			u64 low_up = 0, low_dn = 0;

			spin_lock_bh(&sqm->lock);
			if (has_mac) {
				mac_slot = nf_sqm_mac_get_slot_locked(
					sqm, mac_addr,
					family == NFPROTO_IPV4 ? lan_ip.v4 : 0,
					true, now, &mac_gen);
			} else if (mac_slot &&
				   !nf_sqm_mac_slot_valid_locked(sqm, mac_slot,
								 mac_gen)) {
				mac_slot = 0;
				mac_gen = 0;
			}
			if (!mac_slot && family == NFPROTO_IPV4 && lan_ip.v4 &&
			    sqm->mac_rules_count > 0) {
				u32 mi;

				for (mi = 0; mi < NF_SQM_MAX_MACS; mi++) {
					if (sqm->macs_pool[mi].used &&
					    sqm->macs_pool[mi].last_ipv4 == lan_ip.v4) {
						mac_slot = (u8)(mi + 1U);
						mac_gen = (u16)sqm->macs_pool[mi].gen;
						break;
					}
				}
			}
			if (mac_slot > 0) {
				mac_pol = nf_sqm_mac_eval_policy_locked(
					sqm, sqm->macs_pool[mac_slot - 1U].mac,
					&low_up, &low_dn, &mac_pol_q);
				if (sq_en && mac_pol == NF_SQM_MAC_POL_LOW)
					nf_sqm_ensure_mac_low_cap_locked(
						sqm, sqm->macs_pool[mac_slot - 1U].mac,
						low_up, low_dn, now);
			}
			spin_unlock_bh(&sqm->lock);
		}

		if (mac_pol == NF_SQM_MAC_POL_BLOCK ||
		    raw_mark == NF_SQM_MARK_L7_DROP) {
			if (mac_slot)
				nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen,
						   cat_id, app_id);
			return false;
		}
		/*
		 * Strict Dual Gate: when SQM is disabled OR zero OAF rules are
		 * loaded (!split_en), never perform L7 observation or built-in
		 * queue classification; admit immediately on packet 1.
		 * If hardware DSCP wash is enabled, only stamp NF_SQM_FIN_ECT
		 * (flags=0, non-explicit) on ECN-capable flows so wash skips them.
		 */
		if (!split_en || (raw_mark && !had_mark)) {
			if (!split_en && !raw_mark && ect_flag && sq_en &&
			    (READ_ONCE(sqm->wash_dscp_up) ||
			     READ_ONCE(sqm->wash_dscp_down)))
				WRITE_ONCE(ct->mark,
					   nf_sqm_encode_final_mark(
						   nf_sqm_ct_hash_q8(ct), 0U,
						   NF_SQM_FIN_ECT));
			if (mac_slot) {
				if (sq_en) {
					spin_lock_bh(&sqm->lock);
					nf_sqm_mac_acct_locked(
						sqm, mac_slot, !pkt_from_lan,
						nf_sqm_ct_hash_q8(ct), cat_id,
						app_id, 1ULL, skb->len, false, now);
					spin_unlock_bh(&sqm->lock);
				}
				nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen,
						   cat_id, app_id);
			}
			return true;
		}
	}

	if (had_mark && (flags & (NF_SQM_F_FINAL | NF_SQM_F_FAST |
				  NF_SQM_F_PINNED | NF_SQM_F_EXEMPT))) {
		if (ect_flag && (flags & NF_SQM_F_FINAL) &&
		    !(meta_bits & NF_SQM_FIN_ECT))
			WRITE_ONCE(ct->mark, raw_mark | NF_SQM_FIN_ECT);
		if (mac_slot) {
			spin_lock_bh(&sqm->lock);
			nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
					       q, cat_id, app_id, 1ULL,
					       skb->len, false, now);
			spin_unlock_bh(&sqm->lock);
			nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
		}
		return true;
	}

	if (!had_mark && READ_ONCE(sqm->whitelist_count) > 0) {
		bool wl_hit;

		spin_lock_bh(&sqm->lock);
		wl_hit = nf_sqm_is_whitelisted_locked(sqm, family, &lan_ip);
		if (wl_hit && mac_slot)
			nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
					       nf_sqm_ct_hash_q8(ct), cat_id,
					       app_id, 1ULL, skb->len, false, now);
		spin_unlock_bh(&sqm->lock);
		if (wl_hit) {
			u8 wq = nf_sqm_ct_hash_q8(ct), wf = NF_SQM_F_EXEMPT;
			u16 wm = ect_flag;
			u8 td = READ_ONCE(sqm->trust_dscp);

			if (pkt_from_lan && td >= 1U) {
				u8 dq = 4U, df = 0U;
				u16 dm = 0U;

				if (nf_sqm_dscp_to_queue(dsfield >> 2, &dq, &df, &dm)) {
					wq = dq;
					wf = NF_SQM_F_EXEMPT | NF_SQM_F_FAST;
					wm = dm | ect_flag;
				}
			}
			atomic64_inc(&sqm->whitelist_hits);
			if (mac_slot)
				nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen,
						   cat_id, app_id);
			WRITE_ONCE(ct->mark,
				   nf_sqm_encode_final_mark(wq, wf, wm));
			return true;
		}
	}

	if (pkts < NF_SQM_PKT_MAX)
		pkts++;

	if (thoff < skb->len) {
		if (l4proto == IPPROTO_TCP) {
			struct tcphdr _tcph, *tcph;

			tcph = skb_header_pointer(skb, thoff, sizeof(_tcph), &_tcph);
			if (tcph && tcph->doff >= 5 &&
			    thoff + (unsigned int)tcph->doff * 4 <= skb->len)
				payload_off = thoff + (unsigned int)tcph->doff * 4;
		} else if (l4proto == IPPROTO_UDP &&
			   skb->len - thoff >= sizeof(struct udphdr)) {
			payload_off = thoff + sizeof(struct udphdr);
		}
	}

	if (payload_off && skb->len > payload_off) {
		unsigned int head_avail = skb_headlen(skb) > payload_off ?
					  skb_headlen(skb) - payload_off : 0U;

		avail = skb->len - payload_off;
		if (l4proto == IPPROTO_TCP && pkts <= 4U) {
			if (head_avail >= min_t(unsigned int, avail, NF_SQM_LINEAR_TLS_MAX) ||
			    head_avail > NF_SQM_TLS_BYTES) {
				inspect_len = min_t(unsigned int, head_avail,
						    NF_SQM_LINEAR_TLS_MAX);
				p = skb->data + payload_off;
			} else {
				inspect_len = min_t(unsigned int, avail, NF_SQM_TLS_BYTES);
				p = skb_header_pointer(skb, payload_off, inspect_len, buf);
			}
		} else {
			cap_bytes = (l4proto == IPPROTO_UDP) ?
				    max_t(unsigned int, NF_SQM_DPI_BYTES,
					  READ_ONCE(sqm->udp_sig_bytes)) :
				    NF_SQM_DPI_BYTES;
			inspect_len = min_t(unsigned int, avail, cap_bytes);
			if (head_avail >= inspect_len)
				p = skb->data + payload_off;
			else
				p = skb_header_pointer(skb, payload_off, inspect_len, buf);
		}
	}

	if (l4proto == IPPROTO_TCP && p && pkts <= 4U) {
		if (inspect_len >= 6 && p[0] == 0x16 && p[1] == 0x03 &&
		    p[2] <= 0x04 && p[5] == 0x01) {
			host_len = nf_sqm_parse_tls_sni(p, inspect_len,
							host_buf, sizeof(host_buf),
							&tls_truncated);
		} else if (inspect_len >= 14 && p[0] != 0x16) {
			is_http = nf_sqm_parse_http_req(
				p, inspect_len, uri_buf, sizeof(uri_buf), &uri_len,
				host_buf, sizeof(host_buf), &host_len);
		}
	}

	/*
	 * Pure OAF Rule Matching (custom pass 1 -> external DB pass 0):
	 *   - Zero built-in port, packet-size, DSCP, fanout, or BT/STUN rules.
	 *   - Matched flows receive NF_SQM_F_PINNED | NF_SQM_F_FAST | q.
	 *   - Unmatched flows release immediately on first payload packet
	 *     (Negative-Match Fast-Release, max 4 pkts) with NF_SQM_F_FINAL
	 *     only so fnoffload hashes them across default_qmask.
	 */
	spin_lock_bh(&sqm->lock);
	if (host_len > 0 && sqm->domains_count > 0) {
		struct nf_sqm_domain_entry *de =
			nf_sqm_domain_match_locked(sqm, host_buf, host_len);

		if (de) {
			u8 dq = de->queue & 7U;
			u8 df = NF_SQM_F_FAST | NF_SQM_F_PINNED;
			u16 dm = NF_SQM_TAG_BITS(NF_SQM_TAG_SNI);

			cat_id = de->cat_id ?: nf_sqm_default_cat_for_queue(
				dq, nf_sqm_sig_flags_to_mark(de->flags));
			app_id = de->app_id;
			if (de->flags & NF_SQM_SIG_F_BT)
				df |= NF_SQM_F_BT;
			if ((de->flags & NF_SQM_SIG_F_BULK) || dq == 6U)
				dm |= NF_SQM_FIN_BULK;
			nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &dq, &df, &dm);
			nf_sqm_ep_cache_put_locked(sqm, family, &lan_ip, &peer_ip,
						   peer_port, cat_id, app_id,
						   dq, df, dm, de->custom, now);
			if (mac_slot)
				nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
						       dq, cat_id, app_id, 1ULL,
						       skb->len, true, now);
			spin_unlock_bh(&sqm->lock);
			nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
			if (is_http)
				atomic64_inc(&sqm->dpi_web);
			else
				atomic64_inc(&sqm->dpi_sni);
			WRITE_ONCE(ct->mark,
				   nf_sqm_encode_final_mark(dq, df, dm | ect_flag));
			return true;
		}
	}

	if (sqm->custom_sigs_count > 0 && (p || pkts == 1U)) {
		struct nf_sqm_sig_entry *csig = nf_sqm_sig_match_pass_locked(
			sqm, l4proto, lan_port, peer_port, p, inspect_len,
			host_len ? host_buf : NULL, host_len,
			uri_len ? uri_buf : NULL, uri_len, 1);

		if (csig) {
			u8 sq = csig->queue & 7U;
			u8 sf = NF_SQM_F_FAST | NF_SQM_F_PINNED;
			u16 sm = NF_SQM_TAG_BITS(NF_SQM_TAG_SIG);

			cat_id = csig->cat_id ?: nf_sqm_default_cat_for_queue(
				sq, nf_sqm_sig_flags_to_mark(csig->flags));
			app_id = csig->app_id;
			if (csig->flags & NF_SQM_SIG_F_BT)
				sf |= NF_SQM_F_BT;
			if ((csig->flags & NF_SQM_SIG_F_BULK) || sq == 6U)
				sm |= NF_SQM_FIN_BULK;
			nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &sq, &sf, &sm);
			nf_sqm_ep_cache_put_locked(sqm, family, &lan_ip, &peer_ip,
						   peer_port, cat_id, app_id,
						   sq, sf, sm, 1, now);
			if (mac_slot)
				nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
						       sq, cat_id, app_id, 1ULL,
						       skb->len, true, now);
			spin_unlock_bh(&sqm->lock);
			nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
			atomic64_inc(&sqm->dpi_sig);
			WRITE_ONCE(ct->mark,
				   nf_sqm_encode_final_mark(sq, sf, sm | ect_flag));
			return true;
		}
	}

	if (!p && pkts < 4U)
		pending_custom_l7 = nf_sqm_has_pending_l7_locked(
			sqm, l4proto, lan_port, peer_port, true);

	if (!pending_custom_l7 &&
	    sqm->sigs_count > sqm->custom_sigs_count &&
	    (p || pkts == 1U)) {
		struct nf_sqm_sig_entry *sig = nf_sqm_sig_match_pass_locked(
			sqm, l4proto, lan_port, peer_port, p, inspect_len,
			host_len ? host_buf : NULL, host_len,
			uri_len ? uri_buf : NULL, uri_len, 0);

		if (sig) {
			u8 sq = sig->queue & 7U;
			u8 sf = NF_SQM_F_FAST | NF_SQM_F_PINNED;
			u16 sm = NF_SQM_TAG_BITS(NF_SQM_TAG_SIG);

			cat_id = sig->cat_id ?: nf_sqm_default_cat_for_queue(
				sq, nf_sqm_sig_flags_to_mark(sig->flags));
			app_id = sig->app_id;
			if (sig->flags & NF_SQM_SIG_F_BT)
				sf |= NF_SQM_F_BT;
			if ((sig->flags & NF_SQM_SIG_F_BULK) || sq == 6U)
				sm |= NF_SQM_FIN_BULK;
			nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &sq, &sf, &sm);
			nf_sqm_ep_cache_put_locked(sqm, family, &lan_ip, &peer_ip,
						   peer_port, cat_id, app_id,
						   sq, sf, sm, 0, now);
			if (mac_slot)
				nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
						       sq, cat_id, app_id, 1ULL,
						       skb->len, true, now);
			spin_unlock_bh(&sqm->lock);
			nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
			atomic64_inc(&sqm->dpi_sig);
			WRITE_ONCE(ct->mark,
				   nf_sqm_encode_final_mark(sq, sf, sm | ect_flag));
			return true;
		}
	}

	if (!p && pkts < 4U)
		pending_any_l7 = pending_custom_l7 ||
				 nf_sqm_has_pending_l7_locked(
					 sqm, l4proto, lan_port, peer_port, false);

	if (!host_len && (p || !pending_any_l7)) {
		const struct nf_sqm_ep_cache_entry *ep =
			nf_sqm_ep_cache_get_locked(sqm, family, &lan_ip,
						   &peer_ip, peer_port, now);

		if (ep) {
			u8 eq = ep->queue & 7U;
			u8 ef = NF_SQM_F_FAST | NF_SQM_F_PINNED |
				(ep->flags & NF_SQM_F_BT);
			u16 em = ep->meta;

			cat_id = ep->cat_id;
			app_id = ep->app_id;
			nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &eq, &ef, &em);
			if (mac_slot)
				nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
						       eq, cat_id, app_id, 1ULL,
						       skb->len, true, now);
			spin_unlock_bh(&sqm->lock);
			nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
			WRITE_ONCE(ct->mark,
				   nf_sqm_encode_final_mark(eq, ef, em | ect_flag));
			return true;
		}
	}

	/* Hold in slowpath ONLY while waiting for first L7 payload (max 4 pkts). */
	if (pkts < 4U &&
	    ((!p && pending_any_l7) ||
	     (l4proto == IPPROTO_TCP && p && !host_len && tls_truncated &&
	      sqm->domains_count > 0U))) {
		u8 obs_q = 4U, obs_f = 0U;
		u16 obs_m = 0U;

		nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &obs_q, &obs_f, &obs_m);
		if (mac_slot)
			nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
					       obs_q, cat_id, app_id, 1ULL,
					       skb->len, false, now);
		spin_unlock_bh(&sqm->lock);
		nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
		WRITE_ONCE(ct->mark,
			   nf_sqm_encode_obs_mark(obs_q, obs_f, pkts, obs_m));
		return false;
	}

	/*
	 * Negative-Match Fast-Release: no OAF rule matched. When trust_dscp==2
	 * (Trust All LAN DSCP), honor valid LAN DSCP marks without forging
	 * built-in app_id/cat_id; otherwise mark NF_SQM_F_FINAL non-explicit so
	 * hardware flow offload admits immediately into default_qmask pool.
	 */
	{
		u8 def_q = 4U, def_f = 0U;
		u16 def_m = NF_SQM_TAG_BITS(NF_SQM_TAG_DEFAULT);

		if (pkt_from_lan && READ_ONCE(sqm->trust_dscp) == 2U)
			nf_sqm_dscp_to_queue(dsfield >> 2, &def_q, &def_f, &def_m);
		def_m |= ect_flag;
		nf_sqm_apply_mac_pol_mark(mac_pol, mac_pol_q, &def_q, &def_f, &def_m);
		if (mac_slot)
			nf_sqm_mac_acct_locked(sqm, mac_slot, !pkt_from_lan,
					       def_q, cat_id, app_id, 1ULL,
					       skb->len, false, now);
		spin_unlock_bh(&sqm->lock);
		nf_sqm_ct_tag_save(sqm, ct, mac_slot, mac_gen, cat_id, app_id);
		WRITE_ONCE(ct->mark, nf_sqm_encode_final_mark(def_q, def_f, def_m));
	}
	return true;
}

void nf_flow_sqm_stamp_ct_skb(struct net *net,
			      const struct nf_conn *ct,
			      struct sk_buff *skb)
{
	struct nf_sqm_net *sqm;
	u32 raw_mark;
	u8 q = 4U, flags = 0U, pkts = 0U;
	u16 meta_bits = 0U;

	if (unlikely(!net || !ct || !skb))
		return;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!nf_sqm_split_active(sqm))
		return;
	raw_mark = READ_ONCE(ct->mark);
	if (raw_mark != NF_SQM_MARK_L7_DROP &&
	    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta_bits) &&
	    nf_sqm_mark_is_explicit(raw_mark, flags))
		skb->priority = nf_sqm_encode_skb_prio(q);
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_stamp_ct_skb);

bool nf_flow_sqm_observe(struct net *net, struct sk_buff *skb,
			 struct nf_conn *ct, enum ip_conntrack_dir dir,
			 const struct net_device *indev,
			 const struct net_device *outdev,
			 unsigned int thoff)
{
	bool ready;

	local_bh_disable();
	ready = __nf_flow_sqm_observe(net, skb, ct, dir, indev, outdev, thoff);
	local_bh_enable();
	nf_flow_sqm_stamp_ct_skb(net, ct, skb);
	return ready;
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_observe);

bool nf_flow_sqm_enforce_l7(struct net *net, struct nf_conn *ct)
{
	struct nf_sqm_net *sqm;
	u8 mac_slot = 0, cat_id = 0, l7_pol, target_q = 1U, ev_code = 0U;
	u8 cap_cat = 0U, q = 4U, flags = 0U, pkts = 0U;
	u16 mac_gen = 0, app_id = 0, cap_app = 0U, meta = 0U;
	u64 low_up = 0, low_dn = 0;
	u32 raw_mark;
	bool was_dropped, is_udp443;

	if (unlikely(!net || !ct))
		return true;
	raw_mark = READ_ONCE(ct->mark);
	was_dropped = (raw_mark == NF_SQM_MARK_L7_DROP);
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm || !READ_ONCE(sqm->mac_rules_count)) {
		if (was_dropped)
			WRITE_ONCE(ct->mark, 0U);
		return true;
	}

	nf_sqm_ct_tag_load(sqm, ct, &mac_slot, &mac_gen, &cat_id, &app_id);
	if (!mac_slot || mac_slot > NF_SQM_MAX_MACS)
		return !was_dropped;

	is_udp443 = nf_sqm_ct_is_udp443(ct);
	spin_lock_bh(&sqm->lock);
	if (!nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen)) {
		spin_unlock_bh(&sqm->lock);
		if (was_dropped)
			WRITE_ONCE(ct->mark, 0U);
		return true;
	}
	l7_pol = nf_sqm_mac_eval_l7_locked(
		sqm, sqm->macs_pool[mac_slot - 1U].mac,
		cat_id, app_id, is_udp443, &low_up, &low_dn,
		&target_q, &ev_code, &cap_cat, &cap_app);
	if (l7_pol == NF_SQM_MAC_POL_BLOCK) {
		if (!was_dropped)
			nf_sqm_audit_push_locked(
				sqm, sqm->macs_pool[mac_slot - 1U].mac,
				ev_code ? ev_code : NF_SQM_AUDIT_APP_BLOCK,
				cat_id, app_id, 0U, 0ULL);
		spin_unlock_bh(&sqm->lock);
		if (!was_dropped)
			WRITE_ONCE(ct->mark, NF_SQM_MARK_L7_DROP);
		return false;
	}
	if (was_dropped) {
		/* Policy unblocked or time window ended: clear sticky L7 drop mark */
		WRITE_ONCE(ct->mark, 0U);
		raw_mark = 0U;
	}
	if (l7_pol == NF_SQM_MAC_POL_LOW && (cap_cat || cap_app)) {
		nf_sqm_ensure_l7_low_cap_locked(
			sqm, sqm->macs_pool[mac_slot - 1U].mac,
			cap_cat, cap_app, low_up, low_dn, jiffies);
		nf_sqm_audit_push_locked(
			sqm, sqm->macs_pool[mac_slot - 1U].mac,
			ev_code ? ev_code : NF_SQM_AUDIT_APP_LIMIT,
			cat_id, app_id, 7U, low_dn);
	}
	spin_unlock_bh(&sqm->lock);

	if (l7_pol == NF_SQM_MAC_POL_LOW &&
	    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta) &&
	    (flags & NF_SQM_F_FINAL) && q != 7U) {
		WRITE_ONCE(ct->mark,
			   nf_sqm_encode_final_mark(
				   7U, (flags & ~(NF_SQM_F_EXEMPT | NF_SQM_F_PINNED)) |
				   NF_SQM_F_BT | NF_SQM_F_FAST, meta));
	} else if ((l7_pol == NF_SQM_MAC_POL_VIP ||
		    l7_pol == NF_SQM_MAC_POL_QUEUE) &&
		   nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta) &&
		   (flags & NF_SQM_F_FINAL) &&
		   q != (target_q & 7U)) {
		WRITE_ONCE(ct->mark,
			   nf_sqm_encode_final_mark(
				   target_q & 7U,
				   (flags & ~NF_SQM_F_BT) |
				   NF_SQM_F_EXEMPT | NF_SQM_F_PINNED | NF_SQM_F_FAST,
				   meta & ~(NF_SQM_FIN_BULK | NF_SQM_M_CANDIDATE)));
	}
	return true;
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_enforce_l7);

static u8 nf_sqm_flow_queue(const struct nf_sqm_net *sqm,
			    const struct flow_offload *flow,
			    u8 *out_flags, u16 *out_meta)
{
	u8 q = 4, flags = 0, pkts = 0;
	u16 meta = 0;
	u32 raw_mark;

	if (flow && flow->ct) {
		raw_mark = READ_ONCE(flow->ct->mark);
		if (nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta)) {
			if (out_flags)
				*out_flags = flags;
			if (out_meta)
				*out_meta = meta;
			if (nf_sqm_split_active(sqm) &&
			    nf_sqm_mark_is_explicit(raw_mark, flags))
				return q & 7U;
			/*
			 * Pre-offload hint only. Unclassified flows are spread by
			 * the NPU over the isoweight default qmask and the offload
			 * driver re-tags their stats scope and bound queue with
			 * the queue it picked, so this value must not be treated
			 * as the hardware queue.
			 */
			return nf_sqm_split_active(sqm) ? 4U : nf_sqm_ct_hash_q8(flow->ct);
		}
	}
	if (out_flags)
		*out_flags = 0;
	if (out_meta)
		*out_meta = 0;
	return (flow && flow->ct && !nf_sqm_split_active(sqm)) ?
	       nf_sqm_ct_hash_q8(flow->ct) : 4U;
}

static void nf_sqm_flow_update_bound_queue(struct nf_sqm_net *sqm,
					   struct flow_offload *flow,
					   u8 new_q)
{
	u8 old_q = 0;

	spin_lock_bh(&flow->hw_lock);
	if (flow->sqm_bound && flow->sqm_bound_queue != new_q) {
		old_q = flow->sqm_bound_queue;
		flow->sqm_bound_queue = new_q;
		/* Counter moves stay inside the lock: deactivate() and the
		 * driver-driven correction take the same lock, so a flow can
		 * never be moved twice or dropped from both buckets.
		 */
		atomic_dec(&sqm->qstats[old_q & 7].flows);
		atomic_inc(&sqm->qstats[new_q & 7].flows);
	}
	spin_unlock_bh(&flow->hw_lock);
}

/*
 * Driver-driven queue correction: the NPU decides the hardware egress queue
 * after the flowtable has already booked its per-queue flow count through
 * nf_sqm_flow_queue() (both in split mode across the isoweight default qmask
 * and in uniform mode where the driver hashes the 5-tuple flower key). Move
 * the counter onto the queue the offload really programmed; the WAN-egress
 * direction owns the single counter because the two directions may be hashed
 * onto different queues.
 */
void nf_flow_sqm_flow_set_queue(struct flow_offload *flow,
				enum flow_offload_tuple_dir dir, u8 queue)
{
	struct nf_sqm_net *sqm;
	struct net *net;
	u8 new_q = queue & 7U;

	if (!flow || !flow->ct || (unsigned int)dir >= FLOW_OFFLOAD_DIR_MAX)
		return;
	net = nf_ct_net(flow->ct);
	if (!net)
		return;
	rcu_read_lock();
	sqm = rcu_dereference(net->ft.sqm);
	if (!sqm)
		goto unlock;
	if (!nf_sqm_tuple_egress_is_wan(net, sqm, flow, dir))
		goto unlock;
	spin_lock_bh(&flow->hw_lock);
	if (flow->sqm_bound && flow->sqm_bound_queue != new_q) {
		u8 old_q = flow->sqm_bound_queue;

		flow->sqm_bound_queue = new_q;
		atomic_dec(&sqm->qstats[old_q & 7].flows);
		atomic_inc(&sqm->qstats[new_q].flows);
	}
	spin_unlock_bh(&flow->hw_lock);
unlock:
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_flow_set_queue);

static __maybe_unused void nf_sqm_flow_release_probe(struct nf_sqm_net *sqm,
				      struct flow_offload *flow)
{
	bool had_probe = false;

	spin_lock_bh(&flow->hw_lock);
	if (flow->sqm_hw_probe) {
		flow->sqm_hw_probe = false;
		flow->sqm_web_probe = false;
		had_probe = true;
	}
	spin_unlock_bh(&flow->hw_lock);

	if (had_probe)
		atomic_dec(&sqm->active_probes);
}

void nf_flow_sqm_flow_bind(struct nf_flowtable *flowtable,
			   struct flow_offload *flow)
{
	struct net *net;
	struct nf_sqm_net *sqm;
	u8 q, flags = 0, mac_slot = 0, cat_id = 0;
	u16 meta = 0, app_id = 0, mac_gen = 0;
	bool want_probe = false, web_probe = false, added_probe = false;
	bool orig_is_wan;

	if (unlikely(!flowtable || !flow))
		return;
	net = read_pnet(&flowtable->net);
	sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;
	if (!sqm)
		return;

	q = nf_sqm_flow_queue(sqm, flow, &flags, &meta);
	if (flow->ct) {
		nf_sqm_ct_tag_load(sqm, flow->ct, &mac_slot, &mac_gen, &cat_id, &app_id);
		if (mac_slot) {
			spin_lock_bh(&sqm->lock);
			if (!nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen)) {
				mac_slot = 0;
				mac_gen = 0;
			}
			spin_unlock_bh(&sqm->lock);
		}
	}

	orig_is_wan = nf_sqm_tuple_egress_is_wan(net, sqm, flow,
						 FLOW_OFFLOAD_DIR_ORIGINAL);
	if (!mac_slot) {
		enum flow_offload_tuple_dir lan_dir =
			orig_is_wan ? FLOW_OFFLOAD_DIR_REPLY :
				      FLOW_OFFLOAD_DIR_ORIGINAL;
		const struct flow_offload_tuple *lt =
			&flow->tuplehash[lan_dir].tuple;
		struct nf_sqm_addr lan_ip = {};
		struct nf_sqm_addr peer_ip = {};
		u8 resolved_mac[ETH_ALEN];
		bool have_mac = false;
		u16 lp = 0, pp = 0;
		u8 fam = 0, l4p = 0;

		if (flow->ct)
			nf_sqm_extract_endpoints_ct(
				flow->ct, orig_is_wan, &fam, &lan_ip,
				&lp, &peer_ip, &pp, &l4p);

		if (lt->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT &&
		    is_valid_ether_addr(lt->out.h_dest)) {
			ether_addr_copy(resolved_mac, lt->out.h_dest);
			have_mac = true;
		} else if (lt->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
			   lt->dst_cache &&
			   (fam == NFPROTO_IPV4 || fam == NFPROTO_IPV6)) {
			const void *daddr = (fam == NFPROTO_IPV4) ?
				(const void *)&lan_ip.v4 :
				(const void *)&lan_ip.v6;
			struct neighbour *n;

			rcu_read_lock();
			n = dst_neigh_lookup(lt->dst_cache, daddr);
			if (n) {
				read_lock_bh(&n->lock);
				if ((n->nud_state & NUD_VALID) && n->dev &&
				    n->dev->addr_len == ETH_ALEN &&
				    is_valid_ether_addr(n->ha)) {
					ether_addr_copy(resolved_mac, n->ha);
					have_mac = true;
				}
				read_unlock_bh(&n->lock);
				neigh_release(n);
			}
			rcu_read_unlock();
		}

		if (have_mac || (fam == NFPROTO_IPV4 && lan_ip.v4)) {
			spin_lock_bh(&sqm->lock);
			if (have_mac) {
				mac_slot = nf_sqm_mac_get_slot_locked(
					sqm, resolved_mac,
					fam == NFPROTO_IPV4 ? lan_ip.v4 : 0,
					true, jiffies, &mac_gen);
			} else {
				u32 mi;

				for (mi = 0; mi < NF_SQM_MAX_MACS; mi++) {
					if (sqm->macs_pool[mi].used &&
					    sqm->macs_pool[mi].last_ipv4 == lan_ip.v4) {
						mac_slot = (u8)(mi + 1U);
						mac_gen = (u16)sqm->macs_pool[mi].gen;
						break;
					}
				}
			}
			spin_unlock_bh(&sqm->lock);
		}
	}
	if (!cat_id)
		cat_id = nf_sqm_default_cat_for_queue(q, flags);

	{
		u8 init_mac_pol = NF_SQM_MAC_POL_NONE;

		if (mac_slot > 0 && mac_slot <= NF_SQM_MAX_MACS &&
		    READ_ONCE(sqm->mac_rules_count) > 0) {
			spin_lock_bh(&sqm->lock);
			if (nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen))
				init_mac_pol = nf_sqm_mac_eval_policy_locked(
					sqm, sqm->macs_pool[mac_slot - 1U].mac,
					NULL, NULL, NULL);
			spin_unlock_bh(&sqm->lock);
		}
		if (init_mac_pol == NF_SQM_MAC_POL_BLOCK) {
			flow_offload_teardown(flow);
			schedule_work(&sqm->gc_kick_work);
		} else if (READ_ONCE(sqm->enabled) &&
			   (init_mac_pol == NF_SQM_MAC_POL_VIP ||
			    init_mac_pol == NF_SQM_MAC_POL_QUEUE ||
			    init_mac_pol == NF_SQM_MAC_POL_LOW)) {
			WRITE_ONCE(flow->sqm_mac_pol_applied, init_mac_pol);
			WRITE_ONCE(flow->sqm_pre_pol_mark, 0U);
		}
	}

	(void)meta;

	spin_lock_bh(&flow->hw_lock);
	if (!flow->sqm_bound) {
		flow->sqm_bound = true;
		flow->sqm_bound_queue = q;
		flow->sqm_mac_slot = mac_slot;
		flow->sqm_mac_gen = mac_gen;
		flow->sqm_cat_id = cat_id;
		flow->sqm_app_id = app_id;
		flow->sqm_mac_flush_ts = jiffies;
		atomic_inc(&sqm->qstats[q].flows);
	}
	if (want_probe && !flow->sqm_hw_probe) {
		flow->sqm_hw_probe = true;
		flow->sqm_web_probe = web_probe;
		flow->sqm_probe_polls = 0;
		flow->sqm_probe_ts = jiffies;
		added_probe = true;
	}
	spin_unlock_bh(&flow->hw_lock);

	if (want_probe && !added_probe)
		atomic_dec(&sqm->active_probes);

	if (READ_ONCE(sqm->cap_active_count) > 0 ||
	    READ_ONCE(sqm->mac_rules_count) > 0)
		nf_sqm_flow_sync_cap(net, sqm, flow);
}

static void nf_sqm_flush_flow_mac_pend(struct net *net, struct nf_sqm_net *sqm,
				       struct flow_offload *flow, u8 q)
{
	u8 mac_slot = READ_ONCE(flow->sqm_mac_slot);
	u16 mac_gen = READ_ONCE(flow->sqm_mac_gen);
	u64 b0, b1, p0, p1;
	bool orig_is_wan;
	unsigned long now;

	if (!mac_slot)
		return;
	b0 = (u64)atomic64_xchg(&flow->sqm_pend_bytes[FLOW_OFFLOAD_DIR_ORIGINAL], 0);
	p0 = (u64)atomic64_xchg(&flow->sqm_pend_pkts[FLOW_OFFLOAD_DIR_ORIGINAL], 0);
	b1 = (u64)atomic64_xchg(&flow->sqm_pend_bytes[FLOW_OFFLOAD_DIR_REPLY], 0);
	p1 = (u64)atomic64_xchg(&flow->sqm_pend_pkts[FLOW_OFFLOAD_DIR_REPLY], 0);
	if (!b0 && !b1)
		return;

	orig_is_wan = nf_sqm_tuple_egress_is_wan(net, sqm, flow,
						 FLOW_OFFLOAD_DIR_ORIGINAL);
	now = jiffies;
	WRITE_ONCE(flow->sqm_mac_flush_ts, now);

	spin_lock_bh(&sqm->lock);
	if (!nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen)) {
		WRITE_ONCE(flow->sqm_mac_slot, 0);
		WRITE_ONCE(flow->sqm_mac_gen, 0);
		spin_unlock_bh(&sqm->lock);
		return;
	}
	if (b0)
		nf_sqm_mac_acct_locked(sqm, mac_slot, !orig_is_wan, q,
				       READ_ONCE(flow->sqm_cat_id),
				       READ_ONCE(flow->sqm_app_id),
				       p0, b0, false, now);
	if (b1)
		nf_sqm_mac_acct_locked(sqm, mac_slot, orig_is_wan, q,
				       READ_ONCE(flow->sqm_cat_id),
				       READ_ONCE(flow->sqm_app_id),
				       p1, b1, false, now);
	spin_unlock_bh(&sqm->lock);
}

void nf_flow_sqm_flow_deactivate(struct flow_offload *flow)
{
	struct net *net;
	struct nf_sqm_net *sqm;
	bool was_bound = false, had_probe = false;
	u8 q = 0;
	u16 cap_id = 0, cap_cookie = 0;

	if (!flow || !flow->ct)
		return;
	net = nf_ct_net(flow->ct);
	sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;
	if (!sqm)
		return;

	/* Lock order: sqm->lock -> flow->hw_lock (matches nf_sqm_flow_sync_cap). */
	spin_lock_bh(&sqm->lock);
	spin_lock_bh(&flow->hw_lock);
	if (flow->sqm_bound) {
		flow->sqm_bound = false;
		q = flow->sqm_bound_queue;
		cap_id = flow->sqm_cap_id;
		cap_cookie = flow->sqm_cap_cookie;
		flow->sqm_cap_id = 0;
		flow->sqm_cap_cookie = 0;
		atomic_dec(&sqm->qstats[q & 7].flows);
		was_bound = true;
	}
	if (flow->sqm_hw_probe) {
		flow->sqm_hw_probe = false;
		flow->sqm_web_probe = false;
		had_probe = true;
	}
	spin_unlock_bh(&flow->hw_lock);

	if (cap_id > 0 && cap_id <= NF_SQM_MAX_FLOW_CAPS) {
		if (sqm->flow_caps[cap_id - 1].used &&
		    sqm->flow_caps[cap_id - 1].cookie == cap_cookie) {
			if (sqm->flow_caps[cap_id - 1].bound_flows > 0)
				sqm->flow_caps[cap_id - 1].bound_flows--;
			sqm->flow_caps[cap_id - 1].last_active = jiffies;
		}
	}
	spin_unlock_bh(&sqm->lock);

	if (was_bound)
		nf_sqm_flush_flow_mac_pend(net, sqm, flow, q & 7);
	if (had_probe)
		atomic_dec(&sqm->active_probes);
}

/*
 * 3-Stage Bandwidth-Aware Work-Conserving Contention Detector:
 *   - Monitors ONLY Q0..Q4 foreground traffic (Q5/Q6/Q7 NEVER trigger self-throttle!)
 *   - Stage 0 (IDLE):     Q5, Q6, Q7 100% uncapped wire speed
 *   - Stage 1 (LIGHT_FG): Q7 BT policed; Q5 & Q6 large HTTP/Steam/CDN uncapped
 *   - Stage 2 (HEAVY_FG): Q7 BT & Q6 Bulk policed to protect 4K video + gaming
 *   - Also checks scheduled MAC policy time-window transitions once per second!
 */
static void nf_sqm_refresh_hi_busy_locked(struct nf_sqm_net *sqm,
					  bool force_attack)
{
	unsigned long now = jiffies;
	unsigned long prev = sqm->hi_sample_jiffies;
	u64 pkts, bytes, rt_pkts, bps_sec, pps_sec, rt_pps_sec;
	u64 bw_dn = sqm->bw_down_bytes_ps ?: (62500000ULL); /* 500 Mbps default */
	u64 light_bps = max_t(u64, NF_SQM_HI_LIGHT_MIN_BPS,
			      div_u64(bw_dn * 3ULL, 100ULL));
	u64 heavy_bps = max_t(u64, NF_SQM_HI_HEAVY_MIN_BPS,
			      div_u64(bw_dn * 20ULL, 100ULL));
	unsigned int dt_ms;
	u8 new_stage = NF_SQM_HI_IDLE, cur_stage = READ_ONCE(sqm->hi_prio_busy);

	if (!force_attack && time_before(now, prev + HZ / 2))
		return;

	pkts = (u64)atomic64_xchg(&sqm->hi_window_pkts, 0);
	bytes = (u64)atomic64_xchg(&sqm->hi_window_bytes, 0);
	rt_pkts = (u64)atomic64_xchg(&sqm->hi_rt_window_pkts, 0);
	sqm->hi_sample_jiffies = now;

	if (force_attack && time_before(now, prev + HZ / 2)) {
		bps_sec = bytes * 2ULL;
		pps_sec = pkts * 2ULL;
		rt_pps_sec = rt_pkts * 2ULL;
	} else {
		dt_ms = max_t(unsigned int, jiffies_to_msecs(now - prev), 250U);
		bps_sec = div_u64(bytes * 1000ULL, dt_ms);
		pps_sec = div_u64(pkts * 1000ULL, dt_ms);
		rt_pps_sec = div_u64(rt_pkts * 1000ULL, dt_ms);
	}

	if (bps_sec >= heavy_bps || rt_pps_sec >= NF_SQM_HI_HEAVY_RT_PPS)
		new_stage = NF_SQM_HI_HEAVY;
	else if (bps_sec >= light_bps || pps_sec >= NF_SQM_HI_LIGHT_PPS ||
		 rt_pps_sec >= NF_SQM_HI_LIGHT_RT_PPS)
		new_stage = NF_SQM_HI_LIGHT;

	if (!nf_sqm_split_active(sqm)) {
		if (cur_stage > NF_SQM_HI_IDLE)
			WRITE_ONCE(sqm->hi_prio_busy, NF_SQM_HI_IDLE);
	} else if (new_stage > NF_SQM_HI_IDLE) {
		if (new_stage >= cur_stage) {
			sqm->hi_busy_until = now + NF_SQM_HI_HOLD_JIFFIES;
			WRITE_ONCE(sqm->hi_prio_busy, new_stage);
		} else if (time_after_eq(now, sqm->hi_busy_until)) {
			sqm->hi_busy_until = now + NF_SQM_HI_HOLD_JIFFIES;
			WRITE_ONCE(sqm->hi_prio_busy, new_stage);
		}
	} else if (cur_stage > NF_SQM_HI_IDLE &&
		   time_after_eq(now, sqm->hi_busy_until)) {
		WRITE_ONCE(sqm->hi_prio_busy, NF_SQM_HI_IDLE);
	}

	/* Detect scheduled MAC policy window transitions within <= 1s */
	if (sqm->mac_rules_count) {
		s64 day;
		u16 wday, slot48;
		u32 min_of_day, i, mask_h = 1U;
		bool clk_ok;

		nf_sqm_local_clock_raw(sqm->tz_offset_min, &day, &wday,
				       &min_of_day, &slot48, &clk_ok);
		for (i = 0; i < sqm->mac_rules_count; i++) {
			if (nf_sqm_mac_rule_time_match(&sqm->mac_rules[i], wday,
						       min_of_day, clk_ok))
				mask_h = jhash_1word(i + 1U, mask_h);
		}
		if (sqm->mac_policy_mask_hash != mask_h) {
			sqm->mac_policy_mask_hash = mask_h;
			nf_sqm_bump_policy_locked(sqm);
			schedule_work(&sqm->gc_kick_work);
		}
	}
}

static void nf_sqm_refresh_hi_busy(struct nf_sqm_net *sqm, bool force_attack)
{
	unsigned long now = jiffies;

	if (!force_attack &&
	    time_before(now, READ_ONCE(sqm->hi_sample_jiffies) + HZ / 2))
		return;
	if (!spin_trylock_bh(&sqm->lock))
		return;
	nf_sqm_refresh_hi_busy_locked(sqm, force_attack);
	spin_unlock_bh(&sqm->lock);
}

static inline void nf_sqm_note_hi_traffic(struct nf_sqm_net *sqm, u8 q,
					  u64 pkts, u64 bytes)
{
	bool fast_attack = false;

	/* ONLY Q0..Q2 (DNS/VIP/Gaming/VoIP/Live) count as foreground; Q3..Q7 never self-suppress! */
	if (q <= 2U) {
		u64 b = (u64)atomic64_add_return(bytes, &sqm->hi_window_bytes);
		u64 p = (u64)atomic64_add_return(pkts, &sqm->hi_window_pkts);
		u64 rp = (u64)atomic64_add_return(pkts, &sqm->hi_rt_window_pkts);

		if (READ_ONCE(sqm->hi_prio_busy) < NF_SQM_HI_HEAVY &&
		    (b >= NF_SQM_HI_LIGHT_MIN_BPS ||
		     p >= NF_SQM_HI_LIGHT_PPS ||
		     rp >= NF_SQM_HI_LIGHT_RT_PPS))
			fast_attack = true;
	}
	nf_sqm_refresh_hi_busy(sqm, fast_attack);
}

static inline bool nf_sqm_ds_bt_plcr_active(const struct nf_sqm_net *sqm,
					    u8 mode)
{
	return mode == NF_SQM_DS_POLICE ||
	       (mode == NF_SQM_DS_AUTO &&
		READ_ONCE(sqm->hi_prio_busy) >= NF_SQM_HI_LIGHT);
}

static inline bool nf_sqm_ds_bulk_plcr_active(const struct nf_sqm_net *sqm,
					      u8 mode)
{
	return mode == NF_SQM_DS_POLICE ||
	       (mode == NF_SQM_DS_AUTO &&
		READ_ONCE(sqm->hi_prio_busy) >= NF_SQM_HI_HEAVY);
}

void nf_flow_sqm_stamp_skb(struct flow_offload *flow, int dir,
			   struct sk_buff *skb)
{
	struct net *net;
	struct nf_sqm_net *sqm;
	u32 raw_mark;
	u8 q = 4U, flags = 0U, pkts = 0U;
	u16 meta = 0U;

	(void)dir;
	if (unlikely(!flow || !flow->ct || !skb))
		return;
	net = nf_ct_net(flow->ct);
	sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;
	if (!nf_sqm_split_active(sqm))
		return;

	raw_mark = READ_ONCE(flow->ct->mark);
	if (raw_mark != NF_SQM_MARK_L7_DROP &&
	    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta) &&
	    nf_sqm_mark_is_explicit(raw_mark, flags))
		skb->priority = nf_sqm_encode_skb_prio(q & 7U);
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_stamp_skb);

void nf_flow_sqm_account(struct flow_offload *flow, int dir,
			 u64 pkts, u64 bytes, bool hw)
{
	struct net *net;
	struct nf_sqm_net *sqm;
	u8 q, mac_slot;

	if (!pkts && !bytes)
		return;
	if (!flow || !flow->ct)
		return;

	net = nf_ct_net(flow->ct);
	sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;
	if (!sqm)
		return;

	q = nf_sqm_flow_queue(sqm, flow, NULL, NULL);
	atomic64_add(pkts, &sqm->qstats[q].pkts);
	atomic64_add(bytes, &sqm->qstats[q].bytes);
	if (nf_sqm_split_active(sqm))
		nf_sqm_note_hi_traffic(sqm, q, pkts, bytes);
	else if (READ_ONCE(sqm->mac_rules_count) > 0)
		nf_sqm_refresh_hi_busy(sqm, false);

	if (dir >= 0 && dir < FLOW_OFFLOAD_DIR_MAX) {
		atomic64_add(bytes, &flow->sqm_bytes[dir]);
		atomic64_add(pkts, &flow->sqm_pkts[dir]);
		mac_slot = READ_ONCE(flow->sqm_mac_slot);
		if (mac_slot > 0 && bytes > 0 &&
		    (READ_ONCE(sqm->enabled) || READ_ONCE(sqm->mac_rules_count) > 0)) {
			s64 pend_p;

			atomic64_add(bytes, &flow->sqm_pend_bytes[dir]);
			pend_p = atomic64_add_return((s64)pkts,
						     &flow->sqm_pend_pkts[dir]);
			if (hw || pend_p >= 16 ||
			    time_after_eq(jiffies,
					  READ_ONCE(flow->sqm_mac_flush_ts) + HZ / 4))
				nf_sqm_flush_flow_mac_pend(net, sqm, flow, q);
		}
	}
}

void nf_flow_sqm_account_queue(struct net *net, u8 queue, u64 pkts, u64 bytes)
{
	struct nf_sqm_net *sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;

	if (!sqm || (!pkts && !bytes))
		return;
	atomic64_add(pkts, &sqm->qstats[queue & 7U].pkts);
	atomic64_add(bytes, &sqm->qstats[queue & 7U].bytes);
	if (nf_sqm_split_active(sqm))
		nf_sqm_note_hi_traffic(sqm, queue & 7U, pkts, bytes);
}

/*
 * Pack SQM queue, direction, MAC slot, category, and bounded Top-6 app_id into
 * upper 16 bits of stats_scope.path[0..2] so 100% of NPU ZCAM fastpath traffic
 * feeds per-MAC pie charts and 24h time-slot bars via SDT29 batch reads!
 */
void nf_flow_sqm_pack_scope(struct net *net, const struct flow_offload *flow,
			    enum flow_offload_tuple_dir dir, u32 path[4])
{
	struct nf_sqm_net *sqm;
	u8 q, mac_slot, cat_id, mac_gen7 = 0;
	u16 app_id, scope_app = 0, mac_gen;
	bool egress_wan;

	if (unlikely(!net || !flow || !path))
		return;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm || !READ_ONCE(sqm->enabled))
		return;

	q = nf_sqm_flow_queue(sqm, flow, NULL, NULL) & 7U;
	egress_wan = nf_sqm_tuple_egress_is_wan(net, sqm, flow, dir);
	mac_slot = READ_ONCE(flow->sqm_mac_slot);
	mac_gen = READ_ONCE(flow->sqm_mac_gen);
	cat_id = READ_ONCE(flow->sqm_cat_id) & 0x0fU;
	app_id = READ_ONCE(flow->sqm_app_id);

	if (mac_slot > 0 && mac_slot <= NF_SQM_MAX_MACS) {
		unsigned int i, j;

		spin_lock_bh(&sqm->lock);
		if (nf_sqm_mac_slot_valid_locked(sqm, mac_slot, mac_gen)) {
			struct nf_sqm_mac_entry *m = &sqm->macs_pool[mac_slot - 1U];

			mac_gen7 = (u8)(mac_gen & 0x7fU);
			if (app_id > 0) {
				u16 *sa = m->scope_apps;

				for (i = 0; i < NF_SQM_MAC_SCOPE_APPS; i++) {
					if (sa[i] == app_id) {
						scope_app = app_id;
						break;
					}
					if (!sa[i]) {
						sa[i] = app_id;
						scope_app = app_id;
						break;
					}
				}
				if (!scope_app) {
					int victim = -1;
					u64 victim_score = U64_MAX;
					u64 new_bytes = 0;

					for (j = 0; j < NF_SQM_MAC_TOP_APPS; j++) {
						if (m->apps[j].app_id == app_id) {
							new_bytes = m->apps[j].bytes;
							break;
						}
					}
					for (i = 0; i < NF_SQM_MAC_SCOPE_APPS; i++) {
						u16 cur_id = sa[i];
						u64 score = 1ULL;

						for (j = 0; j < NF_SQM_MAC_TOP_APPS; j++) {
							if (m->apps[j].app_id == cur_id) {
								if (nf_sqm_mono_sec() > m->apps[j].last_sec + 120U)
									score = 1ULL;
								else
									score = 16ULL + m->apps[j].bytes;
								break;
							}
						}
						if (score < victim_score) {
							victim_score = score;
							victim = (int)i;
						}
					}
					if (victim >= 0 &&
					    (victim_score < 16ULL ||
					     (new_bytes > 0 && new_bytes + 16ULL > victim_score))) {
						sa[victim] = app_id;
						scope_app = app_id;
					}
				}
			}
		} else {
			mac_slot = 0;
		}
		spin_unlock_bh(&sqm->lock);
	} else {
		mac_slot = 0;
	}

	path[0] = (path[0] & 0x0000ffffU) |
		  ((u32)(q + 1U) << 24) |
		  (egress_wan ? 0U : BIT(28)) |
		  ((u32)((mac_gen7 >> 4) & 0x07U) << 29);
	path[1] = (path[1] & 0x0000ffffU) |
		  ((u32)mac_slot << 16) |
		  ((u32)cat_id << 24) |
		  ((u32)(mac_gen7 & 0x0fU) << 28);
	path[2] = (path[2] & 0x0000ffffU) |
		  ((u32)scope_app << 16);
}

/*
 * Re-tag a packed stats scope with the egress queue the datapath really uses.
 * nf_flow_sqm_pack_scope() runs before the offload driver resolves a flow: in
 * split mode the NPU hashes unclassified flows across the isoweight default
 * qmask, so the scope would otherwise book every default flow into the Q4
 * bucket. Drivers that know the final queue call this before handing the scope
 * to their counter groups. The queue stays part of the scope key, so a
 * client's flows on different queues keep separate accounting groups. A zero
 * tag means SQM accounting is disabled for this flow and is left untouched.
 */
void nf_flow_sqm_scope_set_queue(struct flow_stats_scope *scope, u8 queue)
{
	if (!scope || !((scope->path[0] >> 24) & 0x0fU))
		return;
	scope->path[0] = (scope->path[0] & ~(0x0fU << 24)) |
			 ((u32)((queue & 7U) + 1U) << 24);
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_scope_set_queue);

void nf_flow_sqm_account_scope(struct net *net, const u32 path[4],
			       u64 pkts, u64 bytes)
{
	struct nf_sqm_net *sqm;
	u8 q_tag, q, mac_slot, cat_id, mac_gen7;
	u16 app_id;
	bool is_dl;

	if (unlikely(!net || !path || (!pkts && !bytes)))
		return;
	q_tag = (path[0] >> 24) & 0x0fU;
	if (!q_tag)
		return;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return;

	q = (q_tag - 1U) & 7U;
	is_dl = !!(path[0] & BIT(28));
	mac_slot = (path[1] >> 16) & 0xffU;
	cat_id = (path[1] >> 24) & 0x0fU;
	mac_gen7 = (u8)(((path[1] >> 28) & 0x0fU) |
			(((path[0] >> 29) & 0x07U) << 4));
	app_id = (u16)(path[2] >> 16);

	atomic64_add(pkts, &sqm->qstats[q].pkts);
	atomic64_add(bytes, &sqm->qstats[q].bytes);
	nf_sqm_note_hi_traffic(sqm, q, pkts, bytes);

	if (mac_slot > 0 && mac_slot <= NF_SQM_MAX_MACS && bytes > 0) {
		spin_lock_bh(&sqm->lock);
		if (sqm->macs_pool[mac_slot - 1U].used &&
		    ((u8)(sqm->macs_pool[mac_slot - 1U].gen & 0x7fU) == mac_gen7))
			nf_sqm_mac_acct_locked(sqm, mac_slot, is_dl, q, cat_id,
					       app_id, pkts, bytes, false, jiffies);
		spin_unlock_bh(&sqm->lock);
	}
}

u8 nf_flow_sqm_stats_tag(struct net *net, const struct flow_offload *flow)
{
	struct nf_sqm_net *sqm;

	if (unlikely(!net || !flow))
		return 0;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm || !READ_ONCE(sqm->enabled))
		return 0;
	return (nf_sqm_flow_queue(sqm, flow, NULL, NULL) & 7U) + 1U;
}

/*
 * 32-bit qos_token layout (zero overlapping bitfields):
 *   [2:0]   egress queue (0..7)
 *   [3]     dedicated SDT29 hw_probe flag
 *   [5:4]   downstream shared PLCR / SW action (0..3)
 *   [16:6]  per-flow / group cap_id (0..1024)
 *   [20:17] cap_gen & 0xf
 *   [21]    upstream pure-ACK demotion flag
 *   [23:22] hardware DSCP wash up/down bits
 *   [24]    cap_cookie parity bit
 *   [30:25] policy_gen & 0x3f
 *   [31]    active token marker
 */
u32 nf_flow_sqm_qos_token(struct net *net, const struct flow_offload *flow)
{
	struct nf_sqm_net *sqm;
	u8 q = 0, flags = 0, ds_act = 0;
	u16 meta = 0, cap_id, cap_cookie;
	u32 gen, wash_bits = 0, cap_bits = 0;
	bool sq_en, split_en, mark_ok = false, mark_explicit = false;
	u8 pkts = 0U;

	if (unlikely(!net || !flow))
		return 0;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return 0;

	sq_en = READ_ONCE(sqm->enabled) != 0;
	cap_id = READ_ONCE(flow->sqm_cap_id);
	cap_cookie = READ_ONCE(flow->sqm_cap_cookie);
	if (!sq_en && !cap_id)
		return 0;
	if (cap_id > 0 && cap_id <= NF_SQM_MAX_FLOW_CAPS) {
		const struct nf_sqm_flow_cap *c = &sqm->flow_caps[cap_id - 1];

		if (READ_ONCE(c->used) && READ_ONCE(c->cookie) == cap_cookie) {
			u32 cgen = READ_ONCE(c->gen) & 0xfU;

			cap_bits = (((u32)cap_id & 0x7ffU) << 6) |
				   (cgen << 17) |
				   (((u32)cap_cookie & 1U) << 24);
		}
	}

	split_en = nf_sqm_split_active(sqm);
	if (flow->ct) {
		u32 raw_mark = READ_ONCE(flow->ct->mark);

		if (raw_mark != NF_SQM_MARK_L7_DROP &&
		    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta)) {
			mark_ok = true;
			mark_explicit = nf_sqm_mark_is_explicit(raw_mark, flags);
		}
	}
	if (sq_en &&
	    (READ_ONCE(sqm->wash_dscp_up) || READ_ONCE(sqm->wash_dscp_down)) &&
	    (!mark_ok ||
	     (!(meta & NF_SQM_FIN_ECT) && !(flags & NF_SQM_F_EXEMPT))))
		wash_bits |= BIT(21);

	if (split_en) {
		wash_bits |= BIT(22);
		if (mark_explicit) {
			wash_bits |= BIT(23);
			if (!(flags & NF_SQM_F_EXEMPT)) {
				u8 ds_mode = READ_ONCE(sqm->ds_bt_mode);
				bool is_bt = ((flags & NF_SQM_F_BT) != 0U ||
					      q == 7U);
				bool is_bulk = !is_bt &&
					       (((meta & NF_SQM_FIN_BULK) != 0U) ||
						q == 6U);

				if (ds_mode == NF_SQM_DS_SOFTWARE && is_bt)
					ds_act = 3U;
				else if (is_bt &&
					 nf_sqm_ds_bt_plcr_active(sqm, ds_mode) &&
					 READ_ONCE(sqm->ds_bt_rate_bytes_ps) > 0)
					ds_act = 1U;
				else if (is_bulk &&
					 nf_sqm_ds_bulk_plcr_active(sqm, ds_mode) &&
					 READ_ONCE(sqm->ds_bulk_rate_bytes_ps) > 0)
					ds_act = 2U;
			}
		} else {
			q = nf_sqm_flow_queue(sqm, flow, NULL, NULL);
		}
	} else {
		q = nf_sqm_flow_queue(sqm, flow, NULL, NULL);
	}
	gen = READ_ONCE(sqm->policy_gen) & 0x3fU;

	return BIT(31) | (gen << 25) | wash_bits | cap_bits |
	       (((u32)(ds_act & 0x3U)) << 4) | (q & 7U);
}

bool nf_flow_sqm_should_teardown(struct net *net, struct flow_offload *flow)
{
	struct nf_sqm_net *sqm;
	u8 mac_slot, mac_pol = NF_SQM_MAC_POL_NONE;

	if (unlikely(!net || !flow))
		return false;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm || !READ_ONCE(sqm->mac_rules_count))
		return false;

	nf_sqm_refresh_hi_busy(sqm, false);
	mac_slot = READ_ONCE(flow->sqm_mac_slot);
	if (mac_slot == 0) {
		bool orig_is_wan = nf_sqm_tuple_egress_is_wan(
			net, sqm, flow, FLOW_OFFLOAD_DIR_ORIGINAL);
		enum flow_offload_tuple_dir lan_dir =
			orig_is_wan ? FLOW_OFFLOAD_DIR_REPLY :
				      FLOW_OFFLOAD_DIR_ORIGINAL;
		const struct flow_offload_tuple *lt =
			&flow->tuplehash[lan_dir].tuple;
		struct nf_sqm_addr lan_ip = {}, peer_ip = {};
		u8 resolved_mac[ETH_ALEN];
		bool have_mac = false;
		u16 lp = 0, pp = 0, gen = 0;
		u8 fam = 0, l4p = 0;

		if (flow->ct)
			nf_sqm_extract_endpoints_ct(flow->ct, orig_is_wan,
						    &fam, &lan_ip, &lp,
						    &peer_ip, &pp, &l4p);
		if (lt->xmit_type == FLOW_OFFLOAD_XMIT_DIRECT &&
		    is_valid_ether_addr(lt->out.h_dest)) {
			ether_addr_copy(resolved_mac, lt->out.h_dest);
			have_mac = true;
		} else if (lt->xmit_type == FLOW_OFFLOAD_XMIT_NEIGH &&
			   lt->dst_cache &&
			   (fam == NFPROTO_IPV4 || fam == NFPROTO_IPV6)) {
			const void *daddr = (fam == NFPROTO_IPV4) ?
				(const void *)&lan_ip.v4 :
				(const void *)&lan_ip.v6;
			struct neighbour *n;

			rcu_read_lock();
			n = dst_neigh_lookup(lt->dst_cache, daddr);
			if (n) {
				read_lock_bh(&n->lock);
				if ((n->nud_state & NUD_VALID) && n->dev &&
				    n->dev->addr_len == ETH_ALEN &&
				    is_valid_ether_addr(n->ha)) {
					ether_addr_copy(resolved_mac, n->ha);
					have_mac = true;
				}
				read_unlock_bh(&n->lock);
				neigh_release(n);
			}
			rcu_read_unlock();
		}
		if (have_mac) {
			spin_lock_bh(&sqm->lock);
			mac_slot = nf_sqm_mac_get_slot_locked(
				sqm, resolved_mac,
				fam == NFPROTO_IPV4 ? lan_ip.v4 : 0,
				true, jiffies, &gen);
			spin_unlock_bh(&sqm->lock);
			if (mac_slot) {
				WRITE_ONCE(flow->sqm_mac_gen, gen);
				WRITE_ONCE(flow->sqm_mac_slot, mac_slot);
			}
		}
	}
	if (mac_slot == 0 || mac_slot > NF_SQM_MAX_MACS)
		return false;

	{
		u8 tag_ms = 0, tag_cat = 0, ev_code = 0;
		u16 tag_mg = 0, tag_app = 0;
		bool is_udp443 = nf_sqm_ct_is_udp443(flow->ct);
		bool was_dropped = flow->ct &&
				   READ_ONCE(flow->ct->mark) == NF_SQM_MARK_L7_DROP;

		if (flow->ct) {
			nf_sqm_ct_tag_load(sqm, flow->ct, &tag_ms, &tag_mg,
					   &tag_cat, &tag_app);
			if (!tag_cat)
				tag_cat = READ_ONCE(flow->sqm_cat_id);
			if (!tag_app)
				tag_app = READ_ONCE(flow->sqm_app_id);
		}
		spin_lock_bh(&sqm->lock);
		if (nf_sqm_mac_slot_valid_locked(sqm, mac_slot,
						 READ_ONCE(flow->sqm_mac_gen))) {
			mac_pol = nf_sqm_mac_eval_l7_locked(
				sqm, sqm->macs_pool[mac_slot - 1U].mac,
				tag_cat, tag_app, is_udp443, NULL, NULL, NULL,
				&ev_code, NULL, NULL);
			if (mac_pol == NF_SQM_MAC_POL_BLOCK && !was_dropped &&
			    (tag_cat || tag_app || ev_code))
				nf_sqm_audit_push_locked(
					sqm, sqm->macs_pool[mac_slot - 1U].mac,
					ev_code ? ev_code : NF_SQM_AUDIT_APP_BLOCK,
					tag_cat, tag_app, 0U, 0ULL);
		} else {
			WRITE_ONCE(flow->sqm_mac_slot, 0);
			WRITE_ONCE(flow->sqm_mac_gen, 0);
		}
		spin_unlock_bh(&sqm->lock);
		if (mac_pol == NF_SQM_MAC_POL_BLOCK) {
			if (flow->ct && !was_dropped &&
			    (tag_cat || tag_app || ev_code))
				WRITE_ONCE(flow->ct->mark, NF_SQM_MARK_L7_DROP);
			return true;
		}
		if (was_dropped)
			WRITE_ONCE(flow->ct->mark, 0U);
	}
	return false;
}

bool nf_flow_sqm_sync_needed(struct net *net, struct flow_offload *flow)
{
	struct nf_sqm_net *sqm;
	u8 q = 4, flags = 0, mac_slot, mac_pol = NF_SQM_MAC_POL_NONE;
	u8 applied_pol, l7_q = 1U;
	u16 meta = 0, keep_ect;
	u32 cur_tok, want_tok;

	if (unlikely(!net || !flow))
		return false;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return false;

	nf_sqm_refresh_hi_busy(sqm, false);
	mac_slot = READ_ONCE(flow->sqm_mac_slot);
	if (mac_slot > 0 && mac_slot <= NF_SQM_MAX_MACS &&
	    READ_ONCE(sqm->mac_rules_count) > 0) {
		bool is_udp443 = nf_sqm_ct_is_udp443(flow->ct);

		spin_lock_bh(&sqm->lock);
		if (nf_sqm_mac_slot_valid_locked(sqm, mac_slot,
						 READ_ONCE(flow->sqm_mac_gen))) {
			mac_pol = nf_sqm_mac_eval_l7_locked(
				sqm, sqm->macs_pool[mac_slot - 1U].mac,
				READ_ONCE(flow->sqm_cat_id),
				READ_ONCE(flow->sqm_app_id), is_udp443,
				NULL, NULL, &l7_q, NULL, NULL, NULL);
		} else {
			WRITE_ONCE(flow->sqm_mac_slot, 0);
			WRITE_ONCE(flow->sqm_mac_gen, 0);
		}
		spin_unlock_bh(&sqm->lock);
		if (mac_pol == NF_SQM_MAC_POL_BLOCK)
			return READ_ONCE(flow->hw_mask) != 0;
	}

	nf_sqm_flow_sync_cap(net, sqm, flow);
	cur_tok = READ_ONCE(flow->sqm_qos_token);
	if (!READ_ONCE(sqm->enabled)) {
		want_tok = nf_flow_sqm_qos_token(net, flow);
		return want_tok != cur_tok;
	}

	q = nf_sqm_flow_queue(sqm, flow, &flags, &meta);
	keep_ect = meta & NF_SQM_FIN_ECT;
	applied_pol = READ_ONCE(flow->sqm_mac_pol_applied);

	if (flow->ct && mac_pol == NF_SQM_MAC_POL_QUEUE) {
		u8 tq = l7_q & 7U;

		if (applied_pol != NF_SQM_MAC_POL_QUEUE) {
			if (applied_pol == NF_SQM_MAC_POL_NONE)
				WRITE_ONCE(flow->sqm_pre_pol_mark,
					   READ_ONCE(flow->ct->mark));
			WRITE_ONCE(flow->sqm_mac_pol_applied, NF_SQM_MAC_POL_QUEUE);
		}
		if (q != tq || !(flags & NF_SQM_F_PINNED) ||
		    !(flags & NF_SQM_F_EXEMPT)) {
			WRITE_ONCE(flow->ct->mark,
				   nf_sqm_encode_final_mark(
					   tq, NF_SQM_F_EXEMPT | NF_SQM_F_PINNED | NF_SQM_F_FAST,
					   keep_ect | NF_SQM_TAG_BITS(NF_SQM_TAG_LEARNED)));
			nf_sqm_flow_update_bound_queue(sqm, flow, tq);
			nf_sqm_flow_release_probe(sqm, flow);
		}
		goto check_token;
	}
	if (flow->ct && mac_pol == NF_SQM_MAC_POL_VIP) {
		if (applied_pol != NF_SQM_MAC_POL_VIP) {
			if (applied_pol == NF_SQM_MAC_POL_NONE)
				WRITE_ONCE(flow->sqm_pre_pol_mark,
					   READ_ONCE(flow->ct->mark));
			WRITE_ONCE(flow->sqm_mac_pol_applied, NF_SQM_MAC_POL_VIP);
		}
		if (q > 1U || !(flags & NF_SQM_F_EXEMPT)) {
			WRITE_ONCE(flow->ct->mark,
				   nf_sqm_encode_final_mark(
					   1U, NF_SQM_F_EXEMPT | NF_SQM_F_PINNED | NF_SQM_F_FAST,
					   keep_ect | NF_SQM_TAG_BITS(NF_SQM_TAG_LEARNED)));
			nf_sqm_flow_update_bound_queue(sqm, flow, 1U);
			nf_sqm_flow_release_probe(sqm, flow);
		}
		goto check_token;
	}
	if (flow->ct && mac_pol == NF_SQM_MAC_POL_LOW) {
		if (applied_pol != NF_SQM_MAC_POL_LOW) {
			if (applied_pol == NF_SQM_MAC_POL_NONE)
				WRITE_ONCE(flow->sqm_pre_pol_mark,
					   READ_ONCE(flow->ct->mark));
			WRITE_ONCE(flow->sqm_mac_pol_applied, NF_SQM_MAC_POL_LOW);
		}
		if (q != 7U || !(flags & NF_SQM_F_BT)) {
			WRITE_ONCE(flow->ct->mark,
				   nf_sqm_encode_final_mark(
					   7U, NF_SQM_F_BT | NF_SQM_F_FAST,
					   keep_ect | NF_SQM_TAG_BITS(NF_SQM_TAG_LEARNED)));
			nf_sqm_flow_update_bound_queue(sqm, flow, 7U);
		}
		goto check_token;
	}
	if (flow->ct && mac_pol == NF_SQM_MAC_POL_NONE &&
	    applied_pol != NF_SQM_MAC_POL_NONE) {
		u32 prev_mark = READ_ONCE(flow->sqm_pre_pol_mark);
		u8 rq = 4, rf = 0, rp = 0;
		u16 rm = 0;

		WRITE_ONCE(flow->sqm_mac_pol_applied, NF_SQM_MAC_POL_NONE);
		WRITE_ONCE(flow->sqm_pre_pol_mark, 0U);
		if (prev_mark &&
		    nf_sqm_decode_mark(prev_mark, &rq, &rf, &rp, &rm)) {
			WRITE_ONCE(flow->ct->mark, prev_mark);
		} else {
			rq = 4U;
			WRITE_ONCE(flow->ct->mark,
				   nf_sqm_encode_final_mark(rq, 0U, keep_ect));
		}
		nf_sqm_flow_update_bound_queue(sqm, flow, rq);
		goto check_token;
	}

check_token:
	want_tok = nf_flow_sqm_qos_token(net, flow);
	return want_tok != cur_tok;
}

bool nf_flow_sqm_dir_allow_hw(struct net *net, const struct flow_offload *flow,
			      enum flow_offload_tuple_dir dir)
{
	struct nf_sqm_net *sqm;
	u8 flags = 0, mac_slot;

	if (unlikely(!net || !flow))
		return true;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return true;

	if (READ_ONCE(sqm->mac_rules_count) > 0) {
		if (nf_flow_sqm_should_teardown(net, (struct flow_offload *)flow))
			return false;
		mac_slot = READ_ONCE(flow->sqm_mac_slot);
		if (mac_slot > 0 && mac_slot <= NF_SQM_MAX_MACS) {
			u8 pol = NF_SQM_MAC_POL_NONE;

			spin_lock_bh(&sqm->lock);
			if (nf_sqm_mac_slot_valid_locked(
				    sqm, mac_slot, READ_ONCE(flow->sqm_mac_gen)))
				pol = nf_sqm_mac_eval_policy_locked(
					sqm, sqm->macs_pool[mac_slot - 1U].mac,
					NULL, NULL, NULL);
			spin_unlock_bh(&sqm->lock);
			if (pol == NF_SQM_MAC_POL_BLOCK)
				return false;
		}
	}

	if (nf_sqm_split_active(sqm) &&
	    READ_ONCE(sqm->ds_bt_mode) == NF_SQM_DS_SOFTWARE && flow->ct) {
		u32 raw_mark = READ_ONCE(flow->ct->mark);
		u8 q = 0, pkts = 0;
		u16 meta = 0;

		if (raw_mark != NF_SQM_MARK_L7_DROP &&
		    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta) &&
		    nf_sqm_mark_is_explicit(raw_mark, flags) &&
		    !(flags & NF_SQM_F_EXEMPT) &&
		    ((flags & NF_SQM_F_BT) || q == 7U))
			return nf_sqm_tuple_egress_is_wan(net, sqm, flow, dir);
	}

	return true;
}

int nf_flow_sqm_rule_actions(struct net *net, const struct flow_offload *flow,
			     enum flow_offload_tuple_dir dir,
			     struct nf_flow_rule *flow_rule)
{
	struct nf_sqm_net *sqm;
	struct flow_action_entry *act;
	bool sq_en, split_en, egress_wan, want_wash;
	bool mark_ok = false, mark_explicit = false, cap_policed = false;
	u8 q = 0, flags = 0, pkts = 0;
	u16 meta = 0, cap_id, cap_cookie;

	if (unlikely(!net || !flow || !flow_rule || !flow_rule->rule ||
		     (unsigned int)dir >= (unsigned int)FLOW_OFFLOAD_DIR_MAX))
		return 0;
	sqm = rcu_dereference_raw(net->ft.sqm);
	if (!sqm)
		return 0;

	sq_en = READ_ONCE(sqm->enabled) != 0;
	split_en = nf_sqm_split_active(sqm);
	cap_id = READ_ONCE(flow->sqm_cap_id);
	cap_cookie = READ_ONCE(flow->sqm_cap_cookie);
	egress_wan = nf_sqm_tuple_egress_is_wan(net, sqm, flow, dir);
	want_wash = sq_en && (egress_wan ? READ_ONCE(sqm->wash_dscp_up) :
					   READ_ONCE(sqm->wash_dscp_down));
	if (!split_en && !cap_id && !want_wash)
		return 0;

	if (flow->ct) {
		u32 raw_mark = READ_ONCE(flow->ct->mark);

		if (raw_mark != NF_SQM_MARK_L7_DROP &&
		    nf_sqm_decode_mark(raw_mark, &q, &flags, &pkts, &meta)) {
			mark_ok = true;
			mark_explicit = nf_sqm_mark_is_explicit(raw_mark, flags);
		}
	}

	/*
	 * Emit FLOW_ACTION_PRIORITY strictly when SQM is active AND OAF rules
	 * are loaded (split_en) AND the flow matched an explicit OAF/MAC/DSCP
	 * rule. Unmatched flows omit FLOW_ACTION_PRIORITY so fnoffload hashes
	 * them across the isoweight default_qmask pool.
	 */
	if (split_en && mark_explicit) {
		if (flow_rule->rule->action.num_entries >=
		    NF_SQM_RULE_ACT_LIMIT)
			return -E2BIG;
		act = &flow_rule->rule->action.entries[
			flow_rule->rule->action.num_entries++];
		memset(act, 0, sizeof(*act));
		act->id = FLOW_ACTION_PRIORITY;
		act->hw_stats = FLOW_ACTION_HW_STATS_ANY;
		act->priority = q & 7U;
	}

	/*
	 * Native NPU hardware DSCP wash (zeroing full 8-bit ToS/TC via
	 * FLOW_ACTION_MANGLE -> NPPT fast[22]). Skip ECN-capable and
	 * whitelisted flows so ECN markings are never clobbered.
	 */
	if (want_wash &&
	    (!mark_ok ||
	     (!(meta & NF_SQM_FIN_ECT) && !(flags & NF_SQM_F_EXEMPT)))) {
		u8 l3proto = flow->tuplehash[dir].tuple.l3proto;

		if (l3proto == NFPROTO_IPV4 || l3proto == NFPROTO_IPV6) {
			if (flow_rule->rule->action.num_entries >=
			    NF_SQM_RULE_ACT_LIMIT)
				return -E2BIG;
			act = &flow_rule->rule->action.entries[
				flow_rule->rule->action.num_entries++];
			memset(act, 0, sizeof(*act));
			act->id = FLOW_ACTION_MANGLE;
			act->hw_stats = FLOW_ACTION_HW_STATS_ANY;
			if (l3proto == NFPROTO_IPV4) {
				act->mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_IP4;
				act->mangle.offset = 0;
				act->mangle.mask = ~htonl(0x00ff0000U);
				act->mangle.val = 0U;
			} else {
				act->mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_IP6;
				act->mangle.offset = 0;
				act->mangle.mask = ~htonl(0x0ff00000U);
				act->mangle.val = 0U;
			}
		}
	}

	if (cap_id > 0 && cap_id <= NF_SQM_MAX_FLOW_CAPS) {
		u64 cap_rate = 0;
		u32 cap_gen = 0;
		u32 slot = (u32)(cap_id - 1U);

		static_assert(NF_SQM_MAX_FLOW_CAPS <= 256);
		spin_lock_bh(&sqm->lock);
		if (sqm->flow_caps[slot].used &&
		    sqm->flow_caps[slot].cookie == cap_cookie) {
			cap_rate = egress_wan ?
				sqm->flow_caps[slot].up_rate_bytes_ps :
				sqm->flow_caps[slot].down_rate_bytes_ps;
			cap_gen = sqm->flow_caps[slot].gen & 0x7fU;
		}
		spin_unlock_bh(&sqm->lock);

		if (cap_rate > 0) {
			u64 burst = clamp_t(u64, cap_rate >> 4,
					    32768ULL, 4194304ULL);
			u32 dir_bit = egress_wan ? 0U : 1U;

			if (flow_rule->rule->action.num_entries >=
			    NF_SQM_RULE_ACT_LIMIT)
				return -E2BIG;
			act = &flow_rule->rule->action.entries[
				flow_rule->rule->action.num_entries++];
			memset(act, 0, sizeof(*act));
			act->id = FLOW_ACTION_POLICE;
			act->hw_stats = FLOW_ACTION_HW_STATS_ANY;
			act->hw_index = 0x53520000U | (cap_gen << 9) |
					((slot & 0xffU) << 1) | dir_bit;
			act->police.rate_bytes_ps = cap_rate;
			act->police.burst = (u32)burst;
			act->police.exceed.act_id = FLOW_ACTION_DROP;
			act->police.notexceed.act_id = FLOW_ACTION_PIPE;
			cap_policed = true;
		}
	}

	/*
	 * Pure OAF-driven shared downstream PLCR-4K policing for explicit Q7
	 * (@bt/@q7) and Q6 (@bulk/@q6) flows when queue splitting is active.
	 */
	if (!cap_policed && split_en && mark_explicit && !egress_wan &&
	    !(flags & NF_SQM_F_EXEMPT)) {
		u8 ds_mode = READ_ONCE(sqm->ds_bt_mode);
		u64 ds_rate = 0;
		u32 bucket_id = 0;
		bool is_bt = ((flags & NF_SQM_F_BT) != 0U || q == 7U);
		bool is_bulk = !is_bt &&
			       (((meta & NF_SQM_FIN_BULK) != 0U) || q == 6U);

		if (is_bt && nf_sqm_ds_bt_plcr_active(sqm, ds_mode)) {
			ds_rate = READ_ONCE(sqm->ds_bt_rate_bytes_ps);
			bucket_id = 1U;
		} else if (is_bulk &&
			   nf_sqm_ds_bulk_plcr_active(sqm, ds_mode)) {
			ds_rate = READ_ONCE(sqm->ds_bulk_rate_bytes_ps);
			bucket_id = 2U;
		}

		if (ds_rate > 0 && bucket_id) {
			u64 burst = clamp_t(u64, ds_rate >> 4,
					    32768ULL, 4194304ULL);
			u32 pgen = READ_ONCE(sqm->plcr_gen) & 0x3fffU;

			if (flow_rule->rule->action.num_entries >=
			    NF_SQM_RULE_ACT_LIMIT)
				return -E2BIG;
			act = &flow_rule->rule->action.entries[
				flow_rule->rule->action.num_entries++];
			memset(act, 0, sizeof(*act));
			act->id = FLOW_ACTION_POLICE;
			act->hw_stats = FLOW_ACTION_HW_STATS_ANY;
			act->hw_index = 0x53510000U | (pgen << 2) |
					(bucket_id & 0x3U);
			act->police.rate_bytes_ps = ds_rate;
			act->police.burst = (u32)burst;
			act->police.exceed.act_id = FLOW_ACTION_DROP;
			act->police.notexceed.act_id = FLOW_ACTION_PIPE;
		}
	}

	return 0;
}

static int nf_sqm_parse_cidr(const char *str, u8 *family,
			     struct nf_sqm_addr *addr, u8 *prefixlen)
{
	const char *slash;
	const char *end = NULL;
	unsigned int plen = 0;

	if (!str || !*str)
		return -EINVAL;
	slash = strchr(str, '/');
	memset(addr, 0, sizeof(*addr));
	if (strchr(str, ':')) {
		if (!in6_pton(str, slash ? (int)(slash - str) : -1,
			      addr->v6.s6_addr, -1, &end) ||
		    end != (slash ? slash : str + strlen(str)))
			return -EINVAL;
		*family = NFPROTO_IPV6;
		plen = 128;
	} else {
		if (!in4_pton(str, slash ? (int)(slash - str) : -1,
			      (u8 *)&addr->v4, -1, &end) ||
		    end != (slash ? slash : str + strlen(str)))
			return -EINVAL;
		*family = NFPROTO_IPV4;
		plen = 32;
	}

	if (slash) {
		if (kstrtouint(slash + 1, 10, &plen))
			return -EINVAL;
		if ((*family == NFPROTO_IPV4 && plen > 32) ||
		    (*family == NFPROTO_IPV6 && plen > 128))
			return -EINVAL;
	}
	*prefixlen = (u8)plen;
	return 0;
}

static int nf_sqm_parse_target(const char *s, u8 *queue, u8 *flags)
{
	if (!s || !*s)
		return -EINVAL;
	*flags = 0;
	if (!strcmp(s, "bt")) {
		*queue = 7;
		*flags = NF_SQM_SIG_F_BT;
		return 0;
	}
	if (!strcmp(s, "bulk")) {
		*queue = 6;
		*flags = NF_SQM_SIG_F_BULK;
		return 0;
	}
	if (!strcmp(s, "game")) {
		*queue = 1;
		*flags = NF_SQM_SIG_F_GAME;
		return 0;
	}
	if ((s[0] == 'q' || s[0] == 'Q') && s[1] >= '0' && s[1] <= '7' && !s[2]) {
		*queue = (u8)(s[1] - '0');
		if (*queue == 6)
			*flags = NF_SQM_SIG_F_BULK;
		return 0;
	}
	return -EINVAL;
}

/* Optional @<custom:0|1>:<cat_id:0..15>:<app_id:0..65535> tag parser */
static int nf_sqm_parse_meta_tag(const char *s, u8 *custom, u8 *cat_id,
				 u16 *app_id)
{
	char buf[32], *p, *t1, *t2;
	unsigned int c_val = 0, cat_val = 0, app_val = 0;

	*custom = 0;
	*cat_id = 0;
	*app_id = 0;
	if (!s || !*s)
		return 0;
	if (s[0] != '@')
		return -EINVAL;
	if (strlen(s + 1) >= sizeof(buf))
		return -EINVAL;
	strscpy(buf, s + 1, sizeof(buf));
	p = buf;
	t1 = strsep(&p, ":");
	t2 = p ? strsep(&p, ":") : NULL;
	if (!t1 || !t2 || !p)
		return -EINVAL;
	if (kstrtouint(t1, 10, &c_val) || c_val > 1U ||
	    kstrtouint(t2, 10, &cat_val) || cat_val > 15U ||
	    kstrtouint(p, 10, &app_val) || app_val > 65535U)
		return -EINVAL;
	*custom = (u8)c_val;
	*cat_id = (u8)cat_val;
	*app_id = (u16)app_val;
	return 0;
}

static int nf_sqm_parse_port_range(const char *s, u16 *pmin, u16 *pmax)
{
	const char *dash;
	unsigned int a = 0, b = 0;

	if (!s || !*s || !strcmp(s, "0") || !strcmp(s, "-") || !strcmp(s, "any")) {
		*pmin = 0;
		*pmax = 0;
		return 0;
	}
	dash = strchr(s, '-');
	if (dash) {
		char buf[16];
		size_t len = (size_t)(dash - s);

		if (!len || len >= sizeof(buf))
			return -EINVAL;
		memcpy(buf, s, len);
		buf[len] = '\0';
		if (kstrtouint(buf, 10, &a) || kstrtouint(dash + 1, 10, &b))
			return -EINVAL;
	} else {
		if (kstrtouint(s, 10, &a))
			return -EINVAL;
		b = a;
	}
	if (!a || a > 65535 || b < a || b > 65535)
		return -EINVAL;
	*pmin = (u16)a;
	*pmax = (u16)b;
	return 0;
}

static int nf_sqm_parse_dict(const char *dict_str,
			     struct nf_sqm_byte_pred *preds, u8 *count)
{
	char buf[96], *cur, *item;
	u8 n = 0;

	*count = 0;
	if (!dict_str || !*dict_str || !strcmp(dict_str, "-"))
		return 0;
	if (strlen(dict_str) >= sizeof(buf))
		return -EINVAL;
	strscpy(buf, dict_str, sizeof(buf));
	cur = buf;

	while ((item = strsep(&cur, "|")) != NULL) {
		char *colon, *slash;
		unsigned int off, val, mask = 0xffU;

		if (!*item)
			continue;
		if (n >= NF_SQM_SIG_PREDS)
			return -ENOSPC;
		colon = strchr(item, ':');
		if (!colon)
			return -EINVAL;
		*colon++ = '\0';
		slash = strchr(colon, '/');
		if (slash) {
			*slash++ = '\0';
			if (kstrtouint(slash, 16, &mask) || mask > 0xffU)
				return -EINVAL;
		}
		if (kstrtouint(item, 16, &off) || off >= NF_SQM_TLS_BYTES ||
		    kstrtouint(colon, 16, &val) || val > 0xffU)
			return -EINVAL;
		preds[n++] = (struct nf_sqm_byte_pred){
			.offset = (u16)off,
			.mask = (u8)mask,
			.val = (u8)val,
		};
	}
	*count = n;
	return 0;
}

static void nf_sqm_apply_sensitivity_locked(struct nf_sqm_net *sqm, u8 sens)
{
	sqm->sensitivity = sens;
	switch (sens) {
	case NF_SQM_SENS_HIGH:
		sqm->fanout_thresh = 20;
		sqm->elephant_bytes = 8ULL << 20;
		sqm->p2p_ttl_sec = 300;
		break;
	case NF_SQM_SENS_CONSERVATIVE:
		sqm->fanout_thresh = 60;
		sqm->elephant_bytes = 32ULL << 20;
		sqm->p2p_ttl_sec = 120;
		break;
	case NF_SQM_SENS_MEDIUM:
	default:
		sqm->sensitivity = NF_SQM_SENS_MEDIUM;
		sqm->fanout_thresh = 36;
		sqm->elephant_bytes = 16ULL << 20;
		sqm->p2p_ttl_sec = 180;
		break;
	}
}

static void nf_sqm_unlearn_all_locked(struct nf_sqm_net *sqm)
{
	struct nf_sqm_port_entry *pe, *ptmp;
	struct nf_sqm_client_entry *ce, *ctmp;

	list_for_each_entry_safe(pe, ptmp, &sqm->ports_lru, lru) {
		u16 old_port = pe->port;

		hash_del(&pe->hnode);
		pe->active = false;
		list_move_tail(&pe->lru, &sqm->ports_free);
		nf_sqm_refresh_port_fast_locked(sqm, old_port);
	}
	sqm->ports_used = 0;

	list_for_each_entry_safe(ce, ctmp, &sqm->clients_lru, lru) {
		hash_del(&ce->hnode);
		ce->active = false;
		list_move_tail(&ce->lru, &sqm->clients_free);
	}
	sqm->clients_used = 0;
	memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
	nf_sqm_bump_policy_locked(sqm);
	sqm->global_unlearn_gen = sqm->policy_gen;
}

static void nf_sqm_unlearn_ip_locked(struct nf_sqm_net *sqm, u8 family,
				     const struct nf_sqm_addr *ip,
				     unsigned long now)
{
	struct nf_sqm_port_entry *pe, *ptmp;
	struct nf_sqm_client_entry *ce;
	u32 i;

	list_for_each_entry_safe(pe, ptmp, &sqm->ports_lru, lru) {
		if (pe->family == family &&
		    nf_sqm_addr_equal(family, &pe->ip, ip)) {
			u16 old_port = pe->port;

			hash_del(&pe->hnode);
			pe->active = false;
			list_move_tail(&pe->lru, &sqm->ports_free);
			if (sqm->ports_used > 0)
				sqm->ports_used--;
			nf_sqm_refresh_port_fast_locked(sqm, old_port);
		}
	}

	for (i = 0; i < NF_SQM_EP_CACHE_SLOTS; i++) {
		if (sqm->ep_cache[i].used && sqm->ep_cache[i].family == family &&
		    nf_sqm_addr_equal(family, &sqm->ep_cache[i].lan_ip, ip))
			sqm->ep_cache[i].used = 0;
	}

	nf_sqm_bump_policy_locked(sqm);

	ce = nf_sqm_client_get_locked(sqm, family, ip, true, now);
	if (ce) {
		memset(ce->peer_hashes, 0, sizeof(ce->peer_hashes));
		ce->fanout_count = 0;
		ce->bt_hits = 0;
		ce->bt_expire = 0;
		ce->p2p_until = now;
		ce->reason = NF_SQM_SRC_NONE;
		ce->unlearned_gen = sqm->policy_gen;
	}
}

static void nf_sqm_unlearn_cidr_locked(struct nf_sqm_net *sqm,
				       const struct nf_sqm_whitelist_entry *w,
				       unsigned long now)
{
	struct nf_sqm_port_entry *pe, *ptmp;
	struct nf_sqm_client_entry *ce;
	u32 i;

	list_for_each_entry_safe(pe, ptmp, &sqm->ports_lru, lru) {
		if (nf_sqm_cidr_match(pe->family, &pe->ip, w)) {
			u16 old_port = pe->port;

			hash_del(&pe->hnode);
			pe->active = false;
			list_move_tail(&pe->lru, &sqm->ports_free);
			if (sqm->ports_used > 0)
				sqm->ports_used--;
			nf_sqm_refresh_port_fast_locked(sqm, old_port);
		}
	}
	for (i = 0; i < NF_SQM_EP_CACHE_SLOTS; i++) {
		if (sqm->ep_cache[i].used &&
		    nf_sqm_cidr_match(sqm->ep_cache[i].family,
				      &sqm->ep_cache[i].lan_ip, w))
			sqm->ep_cache[i].used = 0;
	}
	nf_sqm_bump_policy_locked(sqm);
	list_for_each_entry(ce, &sqm->clients_lru, lru) {
		if (nf_sqm_cidr_match(ce->family, &ce->ip, w)) {
			memset(ce->peer_hashes, 0, sizeof(ce->peer_hashes));
			ce->fanout_count = 0;
			ce->bt_hits = 0;
			ce->bt_expire = 0;
			ce->p2p_until = now;
			ce->reason = NF_SQM_SRC_NONE;
			ce->unlearned_gen = sqm->policy_gen;
		}
	}
}

static void nf_sqm_gc_kick_work_fn(struct work_struct *work)
{
	nf_flow_table_kick_gc(&init_net);
}

static void nf_sqm_init_wild_lists(struct nf_sqm_net *sqm)
{
	unsigned int c, p;

	for (c = 0; c < 2U; c++)
		for (p = 0; p < 3U; p++)
			INIT_LIST_HEAD(&sqm->sigs_wild[c][p]);
}

static void nf_sqm_domains_clear_locked(struct nf_sqm_net *sqm)
{
	u32 i;

	for (i = 0; i < sqm->domains_count; i++) {
		if (sqm->domains[i].used && !hlist_unhashed(&sqm->domains[i].hnode))
			hlist_del_init(&sqm->domains[i].hnode);
	}
	memset(sqm->domains, 0, sizeof(sqm->domains));
	hash_init(sqm->domains_ht);
	INIT_HLIST_HEAD(&sqm->substr_domains[0]);
	INIT_HLIST_HEAD(&sqm->substr_domains[1]);
	sqm->domains_count = 0;
	sqm->substr_domains_count = 0;
	sqm->custom_domains_count = 0;
	memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
}

static void nf_sqm_sig_link_locked(struct nf_sqm_net *sqm,
				   struct nf_sqm_sig_entry *s)
{
	if (s->dport_min > 0 && s->dport_min == s->dport_max) {
		s->in_dport_ht = 1;
		hash_add(sqm->sigs_dport_ht, &s->dport_node,
			 jhash_1word(s->dport_min, 0x53514d20U));
		nf_sqm_refresh_port_fast_locked(sqm, s->dport_min);
	} else {
		s->in_dport_ht = 0;
		list_add_tail(&s->wild_list,
			      &sqm->sigs_wild[s->custom ? 1U : 0U]
					     [nf_sqm_proto_wild_idx(s->l4proto)]);
	}
}

static void nf_sqm_sig_unlink_locked(struct nf_sqm_sig_entry *s)
{
	if (!s->used)
		return;
	if (s->in_dport_ht)
		hash_del(&s->dport_node);
	else
		list_del(&s->wild_list);
}

static void nf_sqm_recompute_udp_sig_bytes_locked(struct nf_sqm_net *sqm)
{
	u16 max_b = NF_SQM_DPI_BYTES;
	u32 i;
	u8 k;

	for (i = 0; i < sqm->sigs_count; i++) {
		const struct nf_sqm_sig_entry *s = &sqm->sigs[i];

		if (!s->used || s->l4proto == IPPROTO_TCP)
			continue;
		for (k = 0; k < s->pred_count; k++) {
			u16 need = (u16)min_t(u32, (u32)s->preds[k].offset + 1U,
					      (u32)NF_SQM_UDP_SIG_MAX);
			if (need > max_b)
				max_b = need;
		}
	}
	WRITE_ONCE(sqm->udp_sig_bytes, max_b);
}

static noinline void nf_sqm_sigs_clear_locked(struct nf_sqm_net *sqm)
{
	u16 dports[64];
	u32 base = 0, i, total = sqm->sigs_count;

	for (i = 0; i < total; i++)
		nf_sqm_sig_unlink_locked(&sqm->sigs[i]);

	hash_init(sqm->sigs_dport_ht);
	nf_sqm_init_wild_lists(sqm);
	sqm->sigs_count = 0;
	sqm->custom_sigs_count = 0;
	WRITE_ONCE(sqm->udp_sig_bytes, NF_SQM_DPI_BYTES);
	memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));

	while (base < total) {
		u32 n = 0;

		for (; base < total && n < ARRAY_SIZE(dports); base++) {
			if (sqm->sigs[base].used && sqm->sigs[base].in_dport_ht)
				dports[n++] = sqm->sigs[base].dport_min;
		}
		for (i = 0; i < n; i++)
			nf_sqm_refresh_port_fast_locked(sqm, dports[i]);
	}
	memset(sqm->sigs, 0, sizeof(sqm->sigs));
}

static void nf_sqm_mac_rules_clear_locked(struct nf_sqm_net *sqm)
{
	u32 i;

	for (i = 0; i < NF_SQM_MAX_MAC_RULES; i++)
		sqm->mac_rules[i].used = false;
	sqm->mac_rules_count = 0;
	sqm->mac_policy_mask_hash = 0;
	for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
		struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];

		if (c->used && c->auto_mac_pol && c->bound_flows == 0) {
			u32 dirs = nf_sqm_cap_dirs(c->up_rate_bytes_ps,
						   c->down_rate_bytes_ps);
			if (sqm->cap_hw_dirs_used >= dirs)
				sqm->cap_hw_dirs_used -= dirs;
			else
				sqm->cap_hw_dirs_used = 0;
			if (sqm->cap_active_count > 0)
				sqm->cap_active_count--;
			memset(c, 0, sizeof(*c));
		}
	}
	nf_sqm_bump_policy_locked(sqm);
}

static u64 nf_sqm_hw_port_hits_read(const struct nf_sqm_net *sqm)
{
	const struct nf_sqm_hw_accel_ops *ops;
	u64 hits = (u64)atomic64_read(&sqm->hw_port_hints);

	rcu_read_lock();
	ops = rcu_dereference(nf_sqm_hw_ops);
	if (ops && ops->port_hw_hits) {
		u64 hw = ops->port_hw_hits();

		if (hw > hits)
			hits = hw;
	}
	rcu_read_unlock();
	return hits;
}

static noinline int nf_sqm_cmd_sig(struct nf_sqm_net *sqm, char *arg)
{
	char *sub = strsep(&arg, " \t");
	char *name, *proto_s, *sp_s, *dp_s, *dict_s, *tgt_s;
	char *req_s = NULL, *host_s = NULL, *meta_s = NULL;
	struct nf_sqm_sig_entry ent = {};
	u32 i;
	int err;

	if (!sub)
		return -EINVAL;
	arg = arg ? strim(arg) : "";
	if (!strcmp(sub, "clear")) {
		if (sqm->oaf_stage) {
			memset(sqm->oaf_stage->sigs, 0, sizeof(sqm->oaf_stage->sigs));
			sqm->oaf_stage->sigs_count = 0;
			sqm->oaf_stage->custom_sigs_count = 0;
			return 0;
		}
		spin_lock_bh(&sqm->lock);
		nf_sqm_sigs_clear_locked(sqm);
		spin_unlock_bh(&sqm->lock);
		return 0;
	}
	if (strcmp(sub, "add"))
		return -EINVAL;

	name = strsep(&arg, " \t");
	proto_s = arg ? strsep(&arg, " \t") : NULL;
	sp_s = arg ? strsep(&arg, " \t") : NULL;
	dp_s = arg ? strsep(&arg, " \t") : NULL;
	dict_s = arg ? strsep(&arg, " \t") : NULL;
	tgt_s = arg ? strsep(&arg, " \t") : NULL;
	while (arg) {
		char *tok;

		arg = strim(arg);
		if (!*arg)
			break;
		tok = strsep(&arg, " \t");
		if (tok[0] == '@') {
			if (meta_s)
				return -EINVAL;
			meta_s = tok;
		} else if (!req_s) {
			req_s = tok;
		} else if (!host_s) {
			host_s = tok;
		} else {
			return -EINVAL;
		}
	}
	if (!name || !*name || !proto_s || !sp_s || !dp_s ||
	    !dict_s || !tgt_s)
		return -EINVAL;

	if (meta_s && nf_sqm_parse_meta_tag(meta_s, &ent.custom,
					    &ent.cat_id, &ent.app_id))
		return -EINVAL;

	strscpy(ent.name, name, sizeof(ent.name));
	if (!strcmp(proto_s, "tcp"))
		ent.l4proto = IPPROTO_TCP;
	else if (!strcmp(proto_s, "udp"))
		ent.l4proto = IPPROTO_UDP;
	else if (!strcmp(proto_s, "any"))
		ent.l4proto = 0;
	else
		return -EINVAL;

	if (nf_sqm_parse_port_range(sp_s, &ent.sport_min, &ent.sport_max) ||
	    nf_sqm_parse_port_range(dp_s, &ent.dport_min, &ent.dport_max) ||
	    nf_sqm_parse_dict(dict_s, ent.preds, &ent.pred_count))
		return -EINVAL;
	if (req_s && *req_s && strcmp(req_s, "-")) {
		unsigned int k, w = 0;

		if (req_s[0] == '@')
			return -EINVAL;
		for (k = 0; req_s[k] && w < sizeof(ent.req) - 1; k++) {
			u8 c = (u8)req_s[k];

			if (c <= 0x20 || c > 0x7e)
				return -EINVAL;
			if (c >= 'A' && c <= 'Z')
				c = (u8)(c + ('a' - 'A'));
			ent.req[w++] = (char)c;
		}
		ent.req[w] = '\0';
		ent.req_len = (u8)w;
	}
	if (host_s && *host_s && strcmp(host_s, "-")) {
		unsigned int k, w = 0, non_wild_non_dot = 0;

		if (host_s[0] == '*' && host_s[1] == '.')
			host_s += 2;
		else if (host_s[0] == '.')
			host_s++;
		if (!*host_s || host_s[0] == '.')
			return -EINVAL;
		for (k = 0; host_s[k] && w < sizeof(ent.host) - 1; k++) {
			u8 c = (u8)tolower((u8)host_s[k]);

			if (c == '*') {
				if (w == 0 || ent.host[w - 1] != '*')
					ent.host[w++] = '*';
				continue;
			}
			if (c == '.') {
				if (w > 0 && ent.host[w - 1] == '.')
					return -EINVAL;
				ent.host[w++] = '.';
				continue;
			}
			if (!((c >= 'a' && c <= 'z') ||
			      (c >= '0' && c <= '9') ||
			      c == '-' || c == '_'))
				return -EINVAL;
			ent.host[w++] = (char)c;
			non_wild_non_dot++;
		}
		if (w > 0 && ent.host[w - 1] == '.')
			return -EINVAL;
		if (non_wild_non_dot < 2 || w < 2)
			return -EINVAL;
		ent.host[w] = '\0';
		ent.host_len = (u8)w;
	}
	err = nf_sqm_parse_target(tgt_s, &ent.queue, &ent.flags);
	if (err)
		return err;
	if (!ent.sport_max && !ent.dport_max && !ent.pred_count &&
	    !ent.req_len && !ent.host_len)
		return -EINVAL;
	ent.used = 1;

	if (sqm->oaf_stage) {
		struct nf_sqm_oaf_stage *st = sqm->oaf_stage;

		for (i = 0; i < st->sigs_count; i++) {
			if (st->sigs[i].used &&
			    !strcmp(st->sigs[i].name, ent.name)) {
				if (st->sigs[i].custom && !ent.custom)
					return 0;
				if (!st->sigs[i].custom && ent.custom)
					st->custom_sigs_count++;
				st->sigs[i] = ent;
				return 0;
			}
		}
		if (st->sigs_count >= NF_SQM_MAX_SIGS)
			return -ENOSPC;
		if (ent.custom)
			st->custom_sigs_count++;
		st->sigs[st->sigs_count++] = ent;
		return 0;
	}

	spin_lock_bh(&sqm->lock);
	for (i = 0; i < sqm->sigs_count; i++) {
		if (sqm->sigs[i].used &&
		    !strcmp(sqm->sigs[i].name, ent.name)) {
			u16 old_dport = sqm->sigs[i].in_dport_ht ?
					sqm->sigs[i].dport_min : 0;

			if (sqm->sigs[i].custom && !ent.custom) {
				spin_unlock_bh(&sqm->lock);
				return 0;
			}
			if (!sqm->sigs[i].custom && ent.custom)
				sqm->custom_sigs_count++;
			ent.hits = sqm->sigs[i].hits;
			nf_sqm_sig_unlink_locked(&sqm->sigs[i]);
			sqm->sigs[i] = ent;
			nf_sqm_sig_link_locked(sqm, &sqm->sigs[i]);
			if (old_dport &&
			    (!sqm->sigs[i].in_dport_ht ||
			     old_dport != sqm->sigs[i].dport_min))
				nf_sqm_refresh_port_fast_locked(sqm, old_dport);
			nf_sqm_recompute_udp_sig_bytes_locked(sqm);
			memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
			spin_unlock_bh(&sqm->lock);
			return 0;
		}
	}
	if (sqm->sigs_count >= NF_SQM_MAX_SIGS) {
		spin_unlock_bh(&sqm->lock);
		return -ENOSPC;
	}
	if (ent.custom)
		sqm->custom_sigs_count++;
	sqm->sigs[sqm->sigs_count] = ent;
	nf_sqm_sig_link_locked(sqm, &sqm->sigs[sqm->sigs_count]);
	sqm->sigs_count++;
	nf_sqm_recompute_udp_sig_bytes_locked(sqm);
	memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
	spin_unlock_bh(&sqm->lock);
	return 0;
}

#ifdef CONFIG_NF_FLOW_TABLE_PROCFS
int nf_flow_sqm_seq_show(struct seq_file *seq, void *v)
{
	struct net *net = seq_file_single_net(seq);
	struct nf_sqm_net *sqm = net ? rcu_dereference_raw(net->ft.sqm) : NULL;
	unsigned long now = jiffies;
	struct nf_sqm_port_entry *pe, *ptmp;
	struct nf_sqm_client_entry *ce;
	u32 active_p2p = 0, i;

	if (!sqm)
		return 0;

	spin_lock_bh(&sqm->lock);
	list_for_each_entry_safe(pe, ptmp, &sqm->ports_lru, lru) {
		if (time_after_eq(now, pe->expires)) {
			u16 exp_port = pe->port;

			hash_del(&pe->hnode);
			pe->active = false;
			list_move_tail(&pe->lru, &sqm->ports_free);
			if (sqm->ports_used > 0)
				sqm->ports_used--;
			nf_sqm_refresh_port_fast_locked(sqm, exp_port);
		}
	}
	nf_sqm_refresh_hi_busy_locked(sqm, false);
	nf_sqm_reap_caps_locked(sqm, now);
	list_for_each_entry(ce, &sqm->clients_lru, lru) {
		if (time_before(now, ce->p2p_until))
			active_p2p++;
	}

	seq_printf(seq,
		   "version=5 enabled=%u sensitivity=%u obs_pkts=%u fanout_thresh=%u "
		   "ds_bt_mode=%u ds_bt_active=%u hi_stage=%u ds_bt_rate_kbps=%llu "
		   "ds_bulk_rate_kbps=%llu elephant_mb=%llu port_ttl=%u p2p_ttl=%u "
		   "trust_dscp=%u wash_dscp_up=%u wash_dscp_down=%u "
		   "udp_game_max_pps=%u ack_demote_ratio=%u domain_rules=%u "
		   "sig_rules=%u custom_rules=%u mac_clients=%u mac_rules=%u "
		   "wan_dev=%s active_probes=%d whitelist_count=%u "
		   "learned_ports=%u active_p2p_clients=%u policy_gen=%u "
		   "flow_caps=%u cap_buckets=%u cap_buckets_max=%u seddr_mb=%u\n",
		   sqm->enabled, sqm->sensitivity, sqm->obs_pkts,
		   sqm->fanout_thresh, sqm->ds_bt_mode,
		   READ_ONCE(sqm->hi_prio_busy) ? 1U : 0U,
		   READ_ONCE(sqm->hi_prio_busy),
		   div_u64(sqm->ds_bt_rate_bytes_ps * 8ULL, 1000ULL),
		   div_u64(sqm->ds_bulk_rate_bytes_ps * 8ULL, 1000ULL),
		   sqm->elephant_bytes >> 20,
		   sqm->port_ttl_sec, sqm->p2p_ttl_sec, sqm->trust_dscp,
		   sqm->wash_dscp_up, sqm->wash_dscp_down,
		   sqm->udp_game_max_pps, sqm->ack_demote_ratio,
		   sqm->domains_count, sqm->sigs_count,
		   sqm->custom_domains_count + sqm->custom_sigs_count,
		   sqm->macs_used, sqm->mac_rules_count,
		   sqm->wan_ifname[0] ? sqm->wan_ifname : "auto",
		   atomic_read(&sqm->active_probes),
		   sqm->whitelist_count, sqm->ports_used,
		   active_p2p, sqm->policy_gen,
		   sqm->cap_active_count, sqm->cap_hw_dirs_used,
		   nf_sqm_hw_cap_limit(), nf_sqm_hw_seddr_mb());

	seq_printf(seq,
		   "counters dpi_bt_handshake=%llu dpi_bt_dht=%llu "
		   "dpi_bt_tracker=%llu dpi_utp=%llu dpi_stun=%llu dpi_web=%llu "
		   "dpi_sni=%llu dpi_sig=%llu fanout_triggers=%llu "
		   "demotions_elephant=%llu demotions_retroactive=%llu "
		   "demotions_bulk=%llu demotions_pps=%llu demotions_ack=%llu "
		   "whitelist_hits=%llu hw_port_hints=%llu\n",
		   (u64)atomic64_read(&sqm->dpi_bt_handshake),
		   (u64)atomic64_read(&sqm->dpi_bt_dht),
		   (u64)atomic64_read(&sqm->dpi_bt_tracker),
		   (u64)atomic64_read(&sqm->dpi_utp),
		   (u64)atomic64_read(&sqm->dpi_stun),
		   (u64)atomic64_read(&sqm->dpi_web),
		   (u64)atomic64_read(&sqm->dpi_sni),
		   (u64)atomic64_read(&sqm->dpi_sig),
		   (u64)atomic64_read(&sqm->fanout_triggers),
		   (u64)atomic64_read(&sqm->demotions_elephant),
		   (u64)atomic64_read(&sqm->demotions_retroactive),
		   (u64)atomic64_read(&sqm->demotions_bulk),
		   (u64)atomic64_read(&sqm->demotions_pps),
		   (u64)atomic64_read(&sqm->demotions_ack),
		   (u64)atomic64_read(&sqm->whitelist_hits),
		   (u64)atomic64_read(&sqm->hw_port_hints));

	for (i = 0; i < NF_SQM_QUEUES; i++) {
		seq_printf(seq, "queue id=%u flows=%d pkts=%llu bytes=%llu\n",
			   i, atomic_read(&sqm->qstats[i].flows),
			   (u64)atomic64_read(&sqm->qstats[i].pkts),
			   (u64)atomic64_read(&sqm->qstats[i].bytes));
	}

	spin_unlock_bh(&sqm->lock);
	return 0;
}
#endif /* CONFIG_NF_FLOW_TABLE_PROCFS */

enum nf_sqm_cfg_bit {
	NF_SQM_CFG_WAN_DEV,
	NF_SQM_CFG_TZ_OFFSET,
	NF_SQM_CFG_ENABLED,
	NF_SQM_CFG_SENSITIVITY,
	NF_SQM_CFG_OBS_PKTS,
	NF_SQM_CFG_FANOUT,
	NF_SQM_CFG_DS_BT_MODE,
	NF_SQM_CFG_BW_UP,
	NF_SQM_CFG_BW_DOWN,
	NF_SQM_CFG_DS_BT_RATE,
	NF_SQM_CFG_DS_BULK_RATE,
	NF_SQM_CFG_ELEPHANT,
	NF_SQM_CFG_PORT_TTL,
	NF_SQM_CFG_P2P_TTL,
	NF_SQM_CFG_TRUST_DSCP,
	NF_SQM_CFG_WASH_UP,
	NF_SQM_CFG_WASH_DOWN,
	NF_SQM_CFG_UDP_GAME_PPS,
	NF_SQM_CFG_ACK_RATIO,
};

struct nf_sqm_cfg_stage {
	u32 mask;
	char wan_ifname[IFNAMSIZ];
	s32 tz_offset_min;
	u8 enabled;
	u8 sensitivity;
	u8 ds_bt_mode;
	u8 trust_dscp;
	u8 wash_dscp_up;
	u8 wash_dscp_down;
	u32 obs_pkts;
	u32 fanout_thresh;
	u32 port_ttl_sec;
	u32 p2p_ttl_sec;
	u32 udp_game_max_pps;
	u32 ack_demote_ratio;
	u64 bw_up_bytes_ps;
	u64 bw_down_bytes_ps;
	u64 ds_bt_rate_bytes_ps;
	u64 ds_bulk_rate_bytes_ps;
	u64 elephant_bytes;
};

static noinline int nf_sqm_cmd_config(struct net *net, struct nf_sqm_net *sqm,
				      char *arg, bool *need_kick)
{
	struct nf_sqm_cfg_stage st = {};
	char *tok;
	bool bump_policy = false, bump_plcr = false, enable_acct = false;

	/* Phase 1: parse & validate all tokens locklessly before mutating sqm */
	while ((tok = strsep(&arg, " \t")) != NULL) {
		char *eq;
		unsigned long long v;

		if (!*tok)
			continue;
		eq = strchr(tok, '=');
		if (!eq)
			return -EINVAL;
		*eq++ = '\0';

		if (!strcmp(tok, "wan_dev")) {
			const char *norm_wan;

			if (!*eq || strlen(eq) >= IFNAMSIZ)
				return -EINVAL;
			norm_wan = !strcmp(eq, "auto") ? "" : eq;
			strscpy(st.wan_ifname, norm_wan, sizeof(st.wan_ifname));
			st.mask |= BIT(NF_SQM_CFG_WAN_DEV);
			continue;
		}
		if (!strcmp(tok, "tz_offset_min")) {
			int tzm;

			if (kstrtoint(eq, 10, &tzm) || tzm < -840 || tzm > 840)
				return -EINVAL;
			st.tz_offset_min = tzm;
			st.mask |= BIT(NF_SQM_CFG_TZ_OFFSET);
			continue;
		}

		if (kstrtoull(eq, 10, &v))
			return -EINVAL;

		if (!strcmp(tok, "enabled")) {
			st.enabled = v ? 1 : 0;
			st.mask |= BIT(NF_SQM_CFG_ENABLED);
		} else if (!strcmp(tok, "sensitivity")) {
			if (v > 2)
				return -EINVAL;
			st.sensitivity = (u8)v;
			st.mask |= BIT(NF_SQM_CFG_SENSITIVITY);
			st.mask &= ~(BIT(NF_SQM_CFG_FANOUT) |
				     BIT(NF_SQM_CFG_ELEPHANT) |
				     BIT(NF_SQM_CFG_P2P_TTL));
		} else if (!strcmp(tok, "obs_pkts")) {
			st.obs_pkts = (u32)clamp_t(u64, v, 3ULL,
						   (u64)NF_SQM_PKT_MAX);
			st.mask |= BIT(NF_SQM_CFG_OBS_PKTS);
		} else if (!strcmp(tok, "fanout_thresh")) {
			st.fanout_thresh = (u32)clamp_t(u64, v, 8ULL,
							(u64)NF_SQM_FANOUT_SLOTS);
			st.mask |= BIT(NF_SQM_CFG_FANOUT);
		} else if (!strcmp(tok, "ds_bt_mode")) {
			if (v > 3)
				return -EINVAL;
			st.ds_bt_mode = (u8)v;
			st.mask |= BIT(NF_SQM_CFG_DS_BT_MODE);
		} else if (!strcmp(tok, "bw_up_kbps")) {
			st.bw_up_bytes_ps = v ?
				div_u64(clamp_t(u64, v, 64ULL, 10000000ULL) *
					1000ULL, 8ULL) : 0ULL;
			st.mask |= BIT(NF_SQM_CFG_BW_UP);
		} else if (!strcmp(tok, "bw_down_kbps")) {
			st.bw_down_bytes_ps = v ?
				div_u64(clamp_t(u64, v, 64ULL, 10000000ULL) *
					1000ULL, 8ULL) : 0ULL;
			st.mask |= BIT(NF_SQM_CFG_BW_DOWN);
		} else if (!strcmp(tok, "ds_bt_rate_kbps")) {
			u64 kv = v ? clamp_t(u64, v, 64ULL, 2500000ULL) : 0ULL;

			st.ds_bt_rate_bytes_ps = div_u64(kv * 1000ULL, 8ULL);
			st.mask |= BIT(NF_SQM_CFG_DS_BT_RATE);
		} else if (!strcmp(tok, "ds_bulk_rate_kbps")) {
			u64 kv = v ? clamp_t(u64, v, 64ULL, 2500000ULL) : 0ULL;

			st.ds_bulk_rate_bytes_ps = div_u64(kv * 1000ULL, 8ULL);
			st.mask |= BIT(NF_SQM_CFG_DS_BULK_RATE);
		} else if (!strcmp(tok, "elephant_mb")) {
			st.elephant_bytes = clamp_t(u64, v, 2ULL, 1024ULL) << 20;
			st.mask |= BIT(NF_SQM_CFG_ELEPHANT);
		} else if (!strcmp(tok, "port_ttl")) {
			st.port_ttl_sec = (u32)clamp_t(u64, v, 30ULL, 86400ULL);
			st.mask |= BIT(NF_SQM_CFG_PORT_TTL);
		} else if (!strcmp(tok, "p2p_ttl")) {
			st.p2p_ttl_sec = (u32)clamp_t(u64, v, 30ULL, 86400ULL);
			st.mask |= BIT(NF_SQM_CFG_P2P_TTL);
		} else if (!strcmp(tok, "trust_dscp")) {
			if (v > 2)
				return -EINVAL;
			st.trust_dscp = (u8)v;
			st.mask |= BIT(NF_SQM_CFG_TRUST_DSCP);
		} else if (!strcmp(tok, "wash_dscp_up")) {
			st.wash_dscp_up = v ? 1 : 0;
			st.mask |= BIT(NF_SQM_CFG_WASH_UP);
		} else if (!strcmp(tok, "wash_dscp_down")) {
			st.wash_dscp_down = v ? 1 : 0;
			st.mask |= BIT(NF_SQM_CFG_WASH_DOWN);
		} else if (!strcmp(tok, "udp_game_max_pps")) {
			st.udp_game_max_pps = (u32)clamp_t(u64, v, 0ULL, 20000ULL);
			st.mask |= BIT(NF_SQM_CFG_UDP_GAME_PPS);
		} else if (!strcmp(tok, "ack_demote_ratio")) {
			st.ack_demote_ratio = (u32)clamp_t(u64, v, 0ULL, 500ULL);
			st.mask |= BIT(NF_SQM_CFG_ACK_RATIO);
		} else {
			return -EINVAL;
		}
	}

	/* Phase 2: commit all validated fields atomically under sqm->lock */
	spin_lock_bh(&sqm->lock);
	if (st.mask & BIT(NF_SQM_CFG_WAN_DEV)) {
		if (strcmp(sqm->wan_ifname, st.wan_ifname)) {
			strscpy(sqm->wan_ifname, st.wan_ifname,
				sizeof(sqm->wan_ifname));
			sqm->wan_ifindex = 0;
			sqm->wan_resolved_at = 0;
			bump_policy = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_TZ_OFFSET)) {
		if (sqm->tz_offset_min != st.tz_offset_min) {
			sqm->tz_offset_min = st.tz_offset_min;
			sqm->cached_clk_valid = false;
			bump_policy = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_ENABLED)) {
		if (sqm->enabled != st.enabled) {
			sqm->enabled = st.enabled;
			if (!st.enabled) {
				WRITE_ONCE(sqm->hi_prio_busy, 0);
				atomic64_set(&sqm->hi_window_pkts, 0);
				atomic64_set(&sqm->hi_window_bytes, 0);
				atomic64_set(&sqm->hi_rt_window_pkts, 0);
			}
			bump_policy = true;
		}
		if (st.enabled)
			enable_acct = true;
	}
	if (st.mask & BIT(NF_SQM_CFG_SENSITIVITY))
		nf_sqm_apply_sensitivity_locked(sqm, st.sensitivity);
	if (st.mask & BIT(NF_SQM_CFG_OBS_PKTS))
		sqm->obs_pkts = st.obs_pkts;
	if (st.mask & BIT(NF_SQM_CFG_FANOUT))
		sqm->fanout_thresh = st.fanout_thresh;
	if (st.mask & BIT(NF_SQM_CFG_DS_BT_MODE)) {
		if (sqm->ds_bt_mode != st.ds_bt_mode) {
			sqm->ds_bt_mode = st.ds_bt_mode;
			WRITE_ONCE(sqm->hi_prio_busy, 0);
			sqm->hi_sample_jiffies = jiffies;
			bump_policy = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_BW_UP))
		sqm->bw_up_bytes_ps = st.bw_up_bytes_ps;
	if (st.mask & BIT(NF_SQM_CFG_BW_DOWN))
		sqm->bw_down_bytes_ps = st.bw_down_bytes_ps;
	if (st.mask & BIT(NF_SQM_CFG_DS_BT_RATE)) {
		if (sqm->ds_bt_rate_bytes_ps != st.ds_bt_rate_bytes_ps) {
			sqm->ds_bt_rate_bytes_ps = st.ds_bt_rate_bytes_ps;
			bump_policy = true;
			bump_plcr = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_DS_BULK_RATE)) {
		if (sqm->ds_bulk_rate_bytes_ps != st.ds_bulk_rate_bytes_ps) {
			sqm->ds_bulk_rate_bytes_ps = st.ds_bulk_rate_bytes_ps;
			bump_policy = true;
			bump_plcr = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_ELEPHANT))
		sqm->elephant_bytes = st.elephant_bytes;
	if (st.mask & BIT(NF_SQM_CFG_PORT_TTL))
		sqm->port_ttl_sec = st.port_ttl_sec;
	if (st.mask & BIT(NF_SQM_CFG_P2P_TTL))
		sqm->p2p_ttl_sec = st.p2p_ttl_sec;
	if (st.mask & BIT(NF_SQM_CFG_TRUST_DSCP))
		sqm->trust_dscp = st.trust_dscp;
	if (st.mask & BIT(NF_SQM_CFG_WASH_UP)) {
		if (sqm->wash_dscp_up != st.wash_dscp_up) {
			sqm->wash_dscp_up = st.wash_dscp_up;
			bump_policy = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_WASH_DOWN)) {
		if (sqm->wash_dscp_down != st.wash_dscp_down) {
			sqm->wash_dscp_down = st.wash_dscp_down;
			bump_policy = true;
		}
	}
	if (st.mask & BIT(NF_SQM_CFG_UDP_GAME_PPS))
		sqm->udp_game_max_pps = st.udp_game_max_pps;
	if (st.mask & BIT(NF_SQM_CFG_ACK_RATIO))
		sqm->ack_demote_ratio = st.ack_demote_ratio;

	if (bump_plcr) {
		if (++sqm->plcr_gen == 0)
			sqm->plcr_gen = 1;
	}
	if (bump_policy) {
		nf_sqm_bump_policy_locked(sqm);
		*need_kick = true;
	}
	spin_unlock_bh(&sqm->lock);
	if (enable_acct)
		nf_ct_set_acct(net, true);
	return 0;
}

static int nf_sqm_handle_cmd(struct net *net, struct nf_sqm_net *sqm,
			     char *line, bool *need_kick)
{
	char *cmd, *arg;

	line = strim(line);
	if (!*line || *line == '#')
		return 0;

	cmd = strsep(&line, " \t");
	arg = line ? strim(line) : "";

	if (!strcmp(cmd, "enable")) {
		unsigned int val;

		if (kstrtouint(arg, 10, &val) || val > 1)
			return -EINVAL;
		if (val)
			nf_ct_set_acct(net, true);
		spin_lock_bh(&sqm->lock);
		if (sqm->enabled != (u8)val) {
			sqm->enabled = (u8)val;
			if (!val) {
				WRITE_ONCE(sqm->hi_prio_busy, 0);
				atomic64_set(&sqm->hi_window_pkts, 0);
				atomic64_set(&sqm->hi_window_bytes, 0);
				atomic64_set(&sqm->hi_rt_window_pkts, 0);
			}
			nf_sqm_bump_policy_locked(sqm);
			*need_kick = true;
		}
		spin_unlock_bh(&sqm->lock);
		return 0;
	}

	if (!strcmp(cmd, "config"))
		return nf_sqm_cmd_config(net, sqm, arg, need_kick);

	if (!strcmp(cmd, "oaf")) {
		char *sub = strsep(&arg, " \t");

		if (!sub)
			return -EINVAL;
		if (!strcmp(sub, "begin")) {
			kvfree(sqm->oaf_stage);
			sqm->oaf_stage = kvzalloc(sizeof(*sqm->oaf_stage),
						  GFP_KERNEL);
			return sqm->oaf_stage ? 0 : -ENOMEM;
		}
		if (!strcmp(sub, "abort")) {
			kvfree(sqm->oaf_stage);
			sqm->oaf_stage = NULL;
			return 0;
		}
		if (!strcmp(sub, "commit")) {
			struct nf_sqm_oaf_stage *st = sqm->oaf_stage;
			u32 i;

			if (!st)
				return -EINVAL;
			spin_lock_bh(&sqm->lock);
			nf_sqm_domains_clear_locked(sqm);
			nf_sqm_sigs_clear_locked(sqm);
			for (i = 0; i < st->domains_count &&
				    i < NF_SQM_MAX_DOMAINS; i++) {
				struct nf_sqm_domain_entry *d =
					&sqm->domains[sqm->domains_count++];

				*d = st->domains[i];
				INIT_HLIST_NODE(&d->hnode);
				if (d->custom)
					sqm->custom_domains_count++;
				if (d->substring) {
					sqm->substr_domains_count++;
					hlist_add_head(&d->hnode,
						       &sqm->substr_domains[d->custom ? 1U : 0U]);
				} else {
					hash_add(sqm->domains_ht, &d->hnode,
						 nf_sqm_str_hash(d->pattern, d->len));
				}
			}
			for (i = 0; i < st->sigs_count &&
				    i < NF_SQM_MAX_SIGS; i++) {
				struct nf_sqm_sig_entry *s =
					&sqm->sigs[sqm->sigs_count++];

				*s = st->sigs[i];
				INIT_HLIST_NODE(&s->dport_node);
				INIT_LIST_HEAD(&s->wild_list);
				if (s->custom)
					sqm->custom_sigs_count++;
				nf_sqm_sig_link_locked(sqm, s);
			}
			nf_sqm_recompute_udp_sig_bytes_locked(sqm);
			memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
			spin_unlock_bh(&sqm->lock);

			kvfree(st);
			sqm->oaf_stage = NULL;
			return 0;
		}
		return -EINVAL;
	}

	if (!strcmp(cmd, "domain")) {
		char *sub = strsep(&arg, " \t");
		char *pat, *tgt, *meta_s;
		char clean[NF_SQM_DOMAIN_LEN];
		unsigned int i, w = 0;
		bool substr = false;
		u8 dq = 4, dflags = 0, custom = 0, cat_id = 0;
		u16 app_id = 0;
		int err;

		if (!sub)
			return -EINVAL;
		arg = arg ? strim(arg) : "";
		if (!strcmp(sub, "clear")) {
			if (sqm->oaf_stage) {
				memset(sqm->oaf_stage->domains, 0,
				       sizeof(sqm->oaf_stage->domains));
				sqm->oaf_stage->domains_count = 0;
				sqm->oaf_stage->custom_domains_count = 0;
				return 0;
			}
			spin_lock_bh(&sqm->lock);
			nf_sqm_domains_clear_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			return 0;
		}
		if (strcmp(sub, "add"))
			return -EINVAL;

		pat = strsep(&arg, " \t");
		arg = arg ? strim(arg) : "";
		tgt = strsep(&arg, " \t");
		meta_s = arg ? strim(arg) : "";
		err = nf_sqm_parse_target(tgt, &dq, &dflags);
		if (err || !pat || !*pat)
			return -EINVAL;
		if (*meta_s && nf_sqm_parse_meta_tag(meta_s, &custom, &cat_id, &app_id))
			return -EINVAL;

		{
			unsigned int non_wild_non_dot = 0;

			if (pat[0] == '*' && pat[1] == '.') {
				pat += 2;
			} else if (pat[0] == '.') {
				pat++;
			} else if (pat[0] == '*') {
				substr = true;
				clean[w++] = '*';
				pat++;
			}
			if (!*pat || pat[0] == '.')
				return -EINVAL;
			for (i = 0; pat[i] && w < sizeof(clean) - 1; i++) {
				u8 c = (u8)pat[i];

				if (c == '*') {
					substr = true;
					if (w == 0 || clean[w - 1] != '*')
						clean[w++] = '*';
					continue;
				}
				if (c == '.') {
					if (w > 0 && clean[w - 1] == '.')
						return -EINVAL;
					clean[w++] = '.';
					continue;
				}
				c = (u8)tolower(c);
				if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				      c == '-' || c == '_'))
					return -EINVAL;
				clean[w++] = (char)c;
				non_wild_non_dot++;
			}
			if (w > 0 && clean[w - 1] == '.')
				return -EINVAL;
			if (non_wild_non_dot < 2 || w < 2)
				return -EINVAL;
			clean[w] = '\0';
		}

		if (sqm->oaf_stage) {
			struct nf_sqm_oaf_stage *st = sqm->oaf_stage;

			for (i = 0; i < st->domains_count; i++) {
				struct nf_sqm_domain_entry *d = &st->domains[i];

				if (d->used && d->substring == substr &&
				    !strcmp(d->pattern, clean)) {
					if (d->custom && !custom)
						return 0;
					if (!d->custom && custom)
						st->custom_domains_count++;
					d->queue = dq;
					d->flags = dflags;
					d->custom = custom;
					if (cat_id)
						d->cat_id = cat_id;
					if (app_id)
						d->app_id = app_id;
					return 0;
				}
			}
			if (st->domains_count >= NF_SQM_MAX_DOMAINS)
				return -ENOSPC;
			{
				struct nf_sqm_domain_entry *d =
					&st->domains[st->domains_count++];

				memset(d, 0, sizeof(*d));
				strscpy(d->pattern, clean, sizeof(d->pattern));
				d->len = (u8)w;
				d->queue = dq;
				d->flags = dflags;
				d->custom = custom;
				d->cat_id = cat_id;
				d->app_id = app_id;
				d->used = true;
				d->substring = substr;
				if (custom)
					st->custom_domains_count++;
			}
			return 0;
		}

		spin_lock_bh(&sqm->lock);
		for (i = 0; i < sqm->domains_count; i++) {
			struct nf_sqm_domain_entry *d = &sqm->domains[i];

			if (d->used && d->substring == substr &&
			    !strcmp(d->pattern, clean)) {
				/* Built-in rule never overwrites custom rule! */
				if (d->custom && !custom) {
					spin_unlock_bh(&sqm->lock);
					return 0;
				}
				if (!d->custom && custom) {
					sqm->custom_domains_count++;
					if (d->substring) {
						hlist_del_init(&d->hnode);
						hlist_add_head(&d->hnode,
							       &sqm->substr_domains[1]);
					}
				}
				d->queue = dq;
				d->flags = dflags;
				d->custom = custom;
				if (cat_id)
					d->cat_id = cat_id;
				if (app_id)
					d->app_id = app_id;
				memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
				spin_unlock_bh(&sqm->lock);
				return 0;
			}
		}
		if (sqm->domains_count >= NF_SQM_MAX_DOMAINS) {
			spin_unlock_bh(&sqm->lock);
			return -ENOSPC;
		}
		{
			struct nf_sqm_domain_entry *d =
				&sqm->domains[sqm->domains_count++];

			memset(d, 0, sizeof(*d));
			strscpy(d->pattern, clean, sizeof(d->pattern));
			d->len = (u8)w;
			d->queue = dq;
			d->flags = dflags;
			d->custom = custom;
			d->cat_id = cat_id;
			d->app_id = app_id;
			d->used = true;
			d->substring = substr;
			if (custom)
				sqm->custom_domains_count++;
			if (substr) {
				sqm->substr_domains_count++;
				hlist_add_head(&d->hnode,
					       &sqm->substr_domains[custom ? 1U : 0U]);
			} else {
				hash_add(sqm->domains_ht, &d->hnode,
					 nf_sqm_str_hash(d->pattern, d->len));
			}
			memset(sqm->ep_cache, 0, sizeof(sqm->ep_cache));
		}
		spin_unlock_bh(&sqm->lock);
		return 0;
	}

	if (!strcmp(cmd, "sig"))
		return nf_sqm_cmd_sig(sqm, arg);

	if (!strcmp(cmd, "mac-policy")) {
		char *sub = strsep(&arg, " \t");

		if (!sub)
			return -EINVAL;
		arg = arg ? strim(arg) : "";
		if (!strcmp(sub, "clear")) {
			spin_lock_bh(&sqm->lock);
			nf_sqm_mac_rules_clear_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		if (!strcmp(sub, "add")) {
			char *mac_s, *act_s, *days_s, *st_s, *en_s, *up_s, *dn_s;
			char *cat_s, *apps_s, *qmin_s, *qmb_s, *flg_s;
			struct nf_sqm_mac_policy_rule mr = {};
			unsigned int days_v = 0x7fU, st_v = 0, en_v = 1440U;
			unsigned int cat_v = 0, flg_v = 0, k;

			mac_s = strsep(&arg, " \t");
			act_s = arg ? strsep(&arg, " \t") : NULL;
			days_s = arg ? strsep(&arg, " \t") : NULL;
			st_s = arg ? strsep(&arg, " \t") : NULL;
			en_s = arg ? strsep(&arg, " \t") : NULL;
			up_s = arg ? strsep(&arg, " \t") : NULL;
			dn_s = arg ? strsep(&arg, " \t") : NULL;
			cat_s = arg ? strsep(&arg, " \t") : NULL;
			apps_s = arg ? strsep(&arg, " \t") : NULL;
			qmin_s = arg ? strsep(&arg, " \t") : NULL;
			qmb_s = arg ? strsep(&arg, " \t") : NULL;
			flg_s = arg ? strim(arg) : NULL;
			if (!mac_s || !act_s || !mac_pton(mac_s, mr.mac) ||
			    !is_valid_ether_addr(mr.mac))
				return -EINVAL;
			if (!strcmp(act_s, "block")) {
				mr.action = NF_SQM_MAC_POL_BLOCK;
			} else if (!strcmp(act_s, "low")) {
				mr.action = NF_SQM_MAC_POL_LOW;
			} else if (!strcmp(act_s, "vip")) {
				mr.action = NF_SQM_MAC_POL_VIP;
				mr.flags = 1U;
			} else if ((act_s[0] == 'q' || act_s[0] == 'Q') &&
				   act_s[1] >= '0' && act_s[1] <= '7' &&
				   act_s[2] == '\0') {
				mr.action = NF_SQM_MAC_POL_QUEUE;
				mr.flags = (u8)(act_s[1] - '0');
			} else if (!strncmp(act_s, "queue:", 6) &&
				   act_s[6] >= '0' && act_s[6] <= '7' &&
				   act_s[7] == '\0') {
				mr.action = NF_SQM_MAC_POL_QUEUE;
				mr.flags = (u8)(act_s[6] - '0');
			} else {
				return -EINVAL;
			}

			if (days_s && *days_s &&
			    (kstrtouint(days_s, 0, &days_v) || days_v > 0x7fU))
				return -EINVAL;
			if (st_s && *st_s &&
			    (kstrtouint(st_s, 10, &st_v) || st_v > 1440U))
				return -EINVAL;
			if (en_s && *en_s &&
			    (kstrtouint(en_s, 10, &en_v) || en_v > 1440U))
				return -EINVAL;
			if (up_s && *up_s && kstrtou64(up_s, 10, &mr.up_kbps))
				return -EINVAL;
			if (dn_s && *dn_s && kstrtou64(dn_s, 10, &mr.down_kbps))
				return -EINVAL;
			if (cat_s && *cat_s && strcmp(cat_s, "-") &&
			    strcmp(cat_s, "0")) {
				if (kstrtouint(cat_s, 0, &cat_v))
					return -EINVAL;
				mr.cat_mask = (u16)(cat_v & 0x1ffeU);
			}
			if (apps_s && *apps_s && strcmp(apps_s, "-") &&
			    strcmp(apps_s, "0")) {
				unsigned int ai = 0;
				char *tok;

				while ((tok = strsep(&apps_s, ",")) != NULL) {
					unsigned int aid;

					if (!*tok)
						continue;
					if (ai >= NF_SQM_RULE_APPS_MAX ||
					    kstrtouint(tok, 10, &aid) ||
					    !aid || aid > 65535U)
						return -EINVAL;
					mr.app_ids[ai++] = (u16)aid;
				}
			}
			if (qmin_s && *qmin_s && strcmp(qmin_s, "-") &&
			    kstrtouint(qmin_s, 10, &mr.quota_min))
				return -EINVAL;
			if (qmb_s && *qmb_s && strcmp(qmb_s, "-") &&
			    kstrtouint(qmb_s, 10, &mr.quota_mb))
				return -EINVAL;
			if (flg_s && *flg_s && strcmp(flg_s, "-")) {
				if (kstrtouint(flg_s, 0, &flg_v))
					return -EINVAL;
				mr.flags |= (u8)(flg_v & (NF_SQM_RULE_F_QUIC_DROP |
							  NF_SQM_RULE_F_GUARD_DOH));
			}

			mr.used = true;
			mr.days_mask = (u8)(days_v ?: 0x7fU);
			mr.start_min = (u16)st_v;
			mr.end_min = (u16)en_v;
			mr.quota_day = -1;

			spin_lock_bh(&sqm->lock);
			if (sqm->mac_rules_count >= NF_SQM_MAX_MAC_RULES) {
				spin_unlock_bh(&sqm->lock);
				return -ENOSPC;
			}
			for (k = 0; k < NF_SQM_MAX_MAC_RULES; k++) {
				struct nf_sqm_mac_policy_rule *old_r = &sqm->mac_rules[k];

				if (old_r->used ||
				    (!old_r->day_sec && !old_r->day_bytes))
					continue;
				if (ether_addr_equal(old_r->mac, mr.mac) &&
				    old_r->cat_mask == mr.cat_mask &&
				    !memcmp(old_r->app_ids, mr.app_ids,
					    sizeof(mr.app_ids))) {
					mr.day_sec = old_r->day_sec;
					mr.day_bytes = old_r->day_bytes;
					mr.quota_day = old_r->quota_day;
					mr.last_quota_sec = old_r->last_quota_sec;
					old_r->day_sec = 0;
					old_r->day_bytes = 0;
					break;
				}
			}
			{
				u32 ins = sqm->mac_rules_count++;
				struct nf_sqm_mac_policy_rule *slot_r = &sqm->mac_rules[ins];

				if (!slot_r->used &&
				    (slot_r->day_sec || slot_r->day_bytes)) {
					for (k = NF_SQM_MAX_MAC_RULES; k > ins + 1U; k--) {
						if (!sqm->mac_rules[k - 1U].used &&
						    !sqm->mac_rules[k - 1U].day_sec &&
						    !sqm->mac_rules[k - 1U].day_bytes) {
							sqm->mac_rules[k - 1U] = *slot_r;
							break;
						}
					}
				}
				*slot_r = mr;
			}
			(void)nf_sqm_mac_get_slot_locked(sqm, mr.mac, 0, true, jiffies, NULL);
			sqm->mac_policy_mask_hash = 0;
			nf_sqm_bump_policy_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		return -EINVAL;
	}

	if (!strcmp(cmd, "mac-stats")) {
		char *sub = strsep(&arg, " \t");

		if (!sub || strcmp(sub, "clear"))
			return -EINVAL;
		arg = arg ? strim(arg) : "";
		spin_lock_bh(&sqm->lock);
		if (*arg && strcmp(arg, "all")) {
			u8 target_mac[ETH_ALEN];
			u8 slot;

			if (!mac_pton(arg, target_mac)) {
				spin_unlock_bh(&sqm->lock);
				return -EINVAL;
			}
			slot = nf_sqm_mac_get_slot_locked(sqm, target_mac, 0,
							  false, jiffies, NULL);
			if (slot > 0 && slot <= NF_SQM_MAX_MACS) {
				struct nf_sqm_mac_entry *m =
					&sqm->macs_pool[slot - 1U];
				m->rx_bytes = 0;
				m->tx_bytes = 0;
				m->rx_pkts = 0;
				m->tx_pkts = 0;
				memset(m->slot_bytes, 0, sizeof(m->slot_bytes));
				memset(m->apps, 0, sizeof(m->apps));
				memset(m->scope_apps, 0, sizeof(m->scope_apps));
			}
		} else {
			u32 i;

			for (i = 0; i < NF_SQM_MAX_MACS; i++) {
				struct nf_sqm_mac_entry *m = &sqm->macs_pool[i];

				if (!m->used)
					continue;
				m->rx_bytes = 0;
				m->tx_bytes = 0;
				m->rx_pkts = 0;
				m->tx_pkts = 0;
				memset(m->slot_bytes, 0, sizeof(m->slot_bytes));
				memset(m->apps, 0, sizeof(m->apps));
				memset(m->scope_apps, 0, sizeof(m->scope_apps));
			}
		}
		spin_unlock_bh(&sqm->lock);
		return 0;
	}

	if (!strcmp(cmd, "flow-cap")) {
		char *sub = strsep(&arg, " \t");

		if (!sub)
			return -EINVAL;
		arg = arg ? strim(arg) : "";
		if (!strcmp(sub, "clear")) {
			u32 i;

			spin_lock_bh(&sqm->lock);
			for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++)
				memset(&sqm->flow_caps[i], 0,
				       sizeof(sqm->flow_caps[i]));
			sqm->cap_active_count = 0;
			sqm->cap_hw_dirs_used = 0;
			nf_sqm_bump_policy_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		if (!strcmp(sub, "del")) {
			unsigned int id;
			u32 dirs;

			if (kstrtouint(arg, 10, &id) || !id ||
			    id > NF_SQM_MAX_FLOW_CAPS)
				return -EINVAL;
			spin_lock_bh(&sqm->lock);
			if (sqm->flow_caps[id - 1].used) {
				dirs = nf_sqm_cap_dirs(
					sqm->flow_caps[id - 1].up_rate_bytes_ps,
					sqm->flow_caps[id - 1].down_rate_bytes_ps);
				if (sqm->cap_hw_dirs_used >= dirs)
					sqm->cap_hw_dirs_used -= dirs;
				else
					sqm->cap_hw_dirs_used = 0;
				if (sqm->cap_active_count > 0)
					sqm->cap_active_count--;
				memset(&sqm->flow_caps[id - 1], 0,
				       sizeof(sqm->flow_caps[0]));
				nf_sqm_bump_policy_locked(sqm);
				*need_kick = true;
			}
			spin_unlock_bh(&sqm->lock);
			return 0;
		}
		if (!strcmp(sub, "clear-l7")) {
			u32 i, dirs;

			spin_lock_bh(&sqm->lock);
			for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
				struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];

				if (!c->used || c->auto_mac_pol ||
				    (!c->cat_id && !c->app_id))
					continue;
				dirs = nf_sqm_cap_dirs(c->up_rate_bytes_ps,
						       c->down_rate_bytes_ps);
				if (sqm->cap_hw_dirs_used >= dirs)
					sqm->cap_hw_dirs_used -= dirs;
				else
					sqm->cap_hw_dirs_used = 0;
				if (sqm->cap_active_count > 0)
					sqm->cap_active_count--;
				memset(c, 0, sizeof(*c));
				*need_kick = true;
			}
			if (*need_kick)
				nf_sqm_bump_policy_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			return 0;
		}
		if (!strcmp(sub, "set")) {
			char *scope_s, *proto_s, *lip_s, *lp_s, *pip_s, *pp_s;
			char *up_s, *dn_s, *opt_s;
			struct nf_sqm_addr lan_ip = {}, peer_ip = {};
			u8 scope, fam = 0, pfam, plen, l4proto = 0, cat_id = 0;
			u8 mac_buf[ETH_ALEN] = {};
			u16 lport = 0, pport = 0, app_id = 0;
			u64 up_k = 0, dn_k = 0, up_bps = 0, dn_bps = 0;
			u32 ttl_sec = 0, new_dirs, i;
			int free_idx = -1, match_idx = -1;
			bool has_peer = false, any_lan = false, has_mac = false;
			bool ttl_set = false;
			unsigned int tmp_p;
			unsigned long now = jiffies;

			scope_s = strsep(&arg, " \t");
			proto_s = arg ? strsep(&arg, " \t") : NULL;
			lip_s = arg ? strsep(&arg, " \t") : NULL;
			lp_s = arg ? strsep(&arg, " \t") : NULL;
			pip_s = arg ? strsep(&arg, " \t") : NULL;
			pp_s = arg ? strsep(&arg, " \t") : NULL;
			up_s = arg ? strsep(&arg, " \t") : NULL;
			dn_s = arg ? strsep(&arg, " \t") : NULL;
			if (!scope_s || !proto_s || !lip_s || !lp_s ||
			    !pip_s || !pp_s || !up_s || !dn_s)
				return -EINVAL;

			if (!strcmp(scope_s, "flow"))
				scope = NF_SQM_CAP_FLOW;
			else if (!strcmp(scope_s, "group"))
				scope = NF_SQM_CAP_GROUP;
			else
				return -EINVAL;

			if (!strcmp(proto_s, "tcp"))
				l4proto = IPPROTO_TCP;
			else if (!strcmp(proto_s, "udp"))
				l4proto = IPPROTO_UDP;
			else if (!strcmp(proto_s, "any"))
				l4proto = 0;
			else
				return -EINVAL;

			if (!strcmp(lip_s, "any") || !strcmp(lip_s, "*") ||
			    !strcmp(lip_s, "-")) {
				any_lan = true;
				fam = 0;
			} else if (!strncmp(lip_s, "mac:", 4)) {
				if (!mac_pton(lip_s + 4, mac_buf) ||
				    !is_valid_ether_addr(mac_buf))
					return -EINVAL;
				any_lan = true;
				has_mac = true;
				fam = 0;
			} else if (strlen(lip_s) == 17 && lip_s[2] == ':' &&
				   lip_s[5] == ':' && mac_pton(lip_s, mac_buf) &&
				   is_valid_ether_addr(mac_buf)) {
				any_lan = true;
				has_mac = true;
				fam = 0;
			} else {
				if (nf_sqm_parse_cidr(lip_s, &fam, &lan_ip, &plen))
					return -EINVAL;
				if ((fam == NFPROTO_IPV4 && plen != 32) ||
				    (fam == NFPROTO_IPV6 && plen != 128))
					return -EINVAL;
			}

			if (!strcmp(lp_s, "any") || !strcmp(lp_s, "-"))
				tmp_p = 0;
			else if (kstrtouint(lp_s, 10, &tmp_p) || tmp_p > 65535)
				return -EINVAL;
			lport = (u16)tmp_p;

			if (strcmp(pip_s, "any") && strcmp(pip_s, "-") &&
			    strcmp(pip_s, "0")) {
				if (any_lan)
					return -EINVAL;
				if (nf_sqm_parse_cidr(pip_s, &pfam, &peer_ip,
						      &plen) || pfam != fam)
					return -EINVAL;
				if ((pfam == NFPROTO_IPV4 && plen != 32) ||
				    (pfam == NFPROTO_IPV6 && plen != 128))
					return -EINVAL;
				has_peer = true;
			}

			if (!strcmp(pp_s, "any") || !strcmp(pp_s, "-"))
				tmp_p = 0;
			else if (kstrtouint(pp_s, 10, &tmp_p) || tmp_p > 65535)
				return -EINVAL;
			pport = (u16)tmp_p;

			while (arg && (opt_s = strsep(&arg, " \t")) != NULL) {
				unsigned int v;

				if (!*opt_s)
					continue;
				if (!strncmp(opt_s, "app:", 4)) {
					if (kstrtouint(opt_s + 4, 10, &v) ||
					    !v || v > 65535U)
						return -EINVAL;
					app_id = (u16)v;
				} else if (!strncmp(opt_s, "cat:", 4)) {
					if (kstrtouint(opt_s + 4, 10, &v) ||
					    !v || v > 12U)
						return -EINVAL;
					cat_id = (u8)v;
				} else {
					if (kstrtouint(opt_s, 10, &ttl_sec))
						return -EINVAL;
					ttl_set = true;
					if (ttl_sec > 0)
						ttl_sec = clamp_t(u32, ttl_sec,
								  30U, 86400U);
				}
			}

			if (scope == NF_SQM_CAP_FLOW &&
			    (any_lan || !has_peer || !lport || !pport || !l4proto))
				return -EINVAL;
			if (any_lan && !has_mac && !app_id && !cat_id &&
			    !lport && !pport && !l4proto)
				return -EINVAL;

			if (kstrtou64(up_s, 10, &up_k) ||
			    kstrtou64(dn_s, 10, &dn_k))
				return -EINVAL;
			if (up_k > 0)
				up_bps = div_u64(clamp_t(u64, up_k, 64ULL,
							 2500000ULL) * 1000ULL, 8ULL);
			if (dn_k > 0)
				dn_bps = div_u64(clamp_t(u64, dn_k, 64ULL,
							 2500000ULL) * 1000ULL, 8ULL);
			new_dirs = nf_sqm_cap_dirs(up_bps, dn_bps);

			if (!ttl_set && scope == NF_SQM_CAP_FLOW)
				ttl_sec = 120U;

			spin_lock_bh(&sqm->lock);
			nf_sqm_reap_caps_locked(sqm, now);
			for (i = 0; i < NF_SQM_MAX_FLOW_CAPS; i++) {
				const struct nf_sqm_flow_cap *c = &sqm->flow_caps[i];

				if (!c->used) {
					if (free_idx < 0)
						free_idx = (int)i;
					continue;
				}
				if (c->scope == scope &&
				    c->any_lan == any_lan &&
				    c->has_mac == has_mac &&
				    (!has_mac || ether_addr_equal(c->mac, mac_buf)) &&
				    c->cat_id == cat_id &&
				    c->app_id == app_id &&
				    (any_lan || c->family == fam) &&
				    c->l4proto == l4proto &&
				    c->lan_port == lport &&
				    c->peer_port == pport &&
				    c->has_peer_ip == has_peer &&
				    (any_lan || nf_sqm_addr_equal(fam, &c->lan_ip, &lan_ip)) &&
				    (!has_peer ||
				     nf_sqm_addr_equal(fam, &c->peer_ip, &peer_ip))) {
					match_idx = (int)i;
					break;
				}
			}

			if (match_idx >= 0) {
				struct nf_sqm_flow_cap *mc = &sqm->flow_caps[match_idx];
				u32 old_dirs = nf_sqm_cap_dirs(mc->up_rate_bytes_ps,
							       mc->down_rate_bytes_ps);

				if (!new_dirs) {
					if (sqm->cap_hw_dirs_used >= old_dirs)
						sqm->cap_hw_dirs_used -= old_dirs;
					else
						sqm->cap_hw_dirs_used = 0;
					if (sqm->cap_active_count > 0)
						sqm->cap_active_count--;
					memset(mc, 0, sizeof(*mc));
				} else {
					if (sqm->cap_hw_dirs_used - old_dirs +
					    new_dirs > nf_sqm_hw_cap_limit()) {
						spin_unlock_bh(&sqm->lock);
						return -ENOSPC;
					}
					sqm->cap_hw_dirs_used =
						sqm->cap_hw_dirs_used - old_dirs + new_dirs;
					mc->auto_mac_pol = false;
					if (mc->up_rate_bytes_ps != up_bps ||
					    mc->down_rate_bytes_ps != dn_bps) {
						mc->up_rate_bytes_ps = up_bps;
						mc->down_rate_bytes_ps = dn_bps;
						mc->gen = nf_sqm_next_cap_seq_locked(
							sqm, NULL);
					}
					mc->idle_ttl_sec = ttl_sec;
					mc->last_active = now;
				}
			} else {
				struct nf_sqm_flow_cap *nc;
				u16 cookie = 0;
				u32 seq;

				if (!new_dirs) {
					spin_unlock_bh(&sqm->lock);
					return 0;
				}
				if (free_idx < 0 ||
				    sqm->cap_hw_dirs_used + new_dirs >
				    nf_sqm_hw_cap_limit()) {
					spin_unlock_bh(&sqm->lock);
					return -ENOSPC;
				}
				nc = &sqm->flow_caps[free_idx];
				memset(nc, 0, sizeof(*nc));
				seq = nf_sqm_next_cap_seq_locked(sqm, &cookie);
				nc->used = true;
				nc->auto_mac_pol = false;
				nc->any_lan = any_lan;
				nc->has_mac = has_mac;
				if (has_mac)
					ether_addr_copy(nc->mac, mac_buf);
				nc->cat_id = cat_id;
				nc->app_id = app_id;
				nc->scope = scope;
				nc->family = fam;
				nc->l4proto = l4proto;
				nc->has_peer_ip = has_peer;
				nc->cookie = cookie;
				nc->lan_ip = lan_ip;
				nc->peer_ip = peer_ip;
				nc->lan_port = lport;
				nc->peer_port = pport;
				nc->up_rate_bytes_ps = up_bps;
				nc->down_rate_bytes_ps = dn_bps;
				nc->gen = seq;
				nc->idle_ttl_sec = ttl_sec;
				nc->last_active = now;
				sqm->cap_active_count++;
				sqm->cap_hw_dirs_used += new_dirs;
			}
			nf_sqm_bump_policy_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		return -EINVAL;
	}

	if (!strcmp(cmd, "whitelist")) {
		char *sub = strsep(&arg, " \t");
		struct nf_sqm_addr addr;
		u8 fam, plen;
		u32 i;
		int err;

		if (!sub)
			return -EINVAL;
		arg = arg ? strim(arg) : "";

		if (!strcmp(sub, "clear")) {
			spin_lock_bh(&sqm->lock);
			memset(sqm->whitelist, 0, sizeof(sqm->whitelist));
			sqm->whitelist_count = 0;
			nf_sqm_bump_policy_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}

		err = nf_sqm_parse_cidr(arg, &fam, &addr, &plen);
		if (err)
			return err;

		spin_lock_bh(&sqm->lock);
		if (!strcmp(sub, "add")) {
			struct nf_sqm_whitelist_entry we = {
				.family = fam,
				.prefixlen = plen,
				.used = true,
				.addr = addr,
			};

			for (i = 0; i < sqm->whitelist_count; i++) {
				if (sqm->whitelist[i].used &&
				    sqm->whitelist[i].family == fam &&
				    sqm->whitelist[i].prefixlen == plen &&
				    nf_sqm_addr_equal(fam, &sqm->whitelist[i].addr,
						      &addr)) {
					spin_unlock_bh(&sqm->lock);
					return 0;
				}
			}
			if (sqm->whitelist_count >= NF_SQM_MAX_WHITELIST) {
				spin_unlock_bh(&sqm->lock);
				return -ENOSPC;
			}
			sqm->whitelist[sqm->whitelist_count++] = we;
			if ((fam == NFPROTO_IPV4 && plen == 32) ||
			    (fam == NFPROTO_IPV6 && plen == 128))
				nf_sqm_unlearn_ip_locked(sqm, fam, &addr, jiffies);
			else
				nf_sqm_unlearn_cidr_locked(sqm, &we, jiffies);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		if (!strcmp(sub, "del")) {
			for (i = 0; i < sqm->whitelist_count; i++) {
				if (sqm->whitelist[i].used &&
				    sqm->whitelist[i].family == fam &&
				    sqm->whitelist[i].prefixlen == plen &&
				    nf_sqm_addr_equal(fam, &sqm->whitelist[i].addr,
						      &addr)) {
					sqm->whitelist_count--;
					if (i < sqm->whitelist_count)
						sqm->whitelist[i] =
							sqm->whitelist[sqm->whitelist_count];
					memset(&sqm->whitelist[sqm->whitelist_count],
					       0, sizeof(sqm->whitelist[0]));
					nf_sqm_bump_policy_locked(sqm);
					*need_kick = true;
					break;
				}
			}
			spin_unlock_bh(&sqm->lock);
			return 0;
		}
		spin_unlock_bh(&sqm->lock);
		return -EINVAL;
	}

	if (!strcmp(cmd, "unlearn")) {
		struct nf_sqm_addr addr;
		u8 fam, plen;
		int err;

		if (!*arg || !strcmp(arg, "all")) {
			spin_lock_bh(&sqm->lock);
			nf_sqm_unlearn_all_locked(sqm);
			spin_unlock_bh(&sqm->lock);
			*need_kick = true;
			return 0;
		}
		err = nf_sqm_parse_cidr(arg, &fam, &addr, &plen);
		if (err)
			return err;
		spin_lock_bh(&sqm->lock);
		if ((fam == NFPROTO_IPV4 && plen == 32) ||
		    (fam == NFPROTO_IPV6 && plen == 128)) {
			nf_sqm_unlearn_ip_locked(sqm, fam, &addr, jiffies);
		} else {
			struct nf_sqm_whitelist_entry we = {
				.family = fam,
				.prefixlen = plen,
				.used = true,
				.addr = addr,
			};

			nf_sqm_unlearn_cidr_locked(sqm, &we, jiffies);
		}
		spin_unlock_bh(&sqm->lock);
		*need_kick = true;
		return 0;
	}

	if (!strcmp(cmd, "reset-stats")) {
		unsigned int i;

		atomic64_set(&sqm->dpi_bt_handshake, 0);
		atomic64_set(&sqm->dpi_bt_dht, 0);
		atomic64_set(&sqm->dpi_bt_tracker, 0);
		atomic64_set(&sqm->dpi_utp, 0);
		atomic64_set(&sqm->dpi_stun, 0);
		atomic64_set(&sqm->dpi_web, 0);
		atomic64_set(&sqm->dpi_sni, 0);
		atomic64_set(&sqm->dpi_sig, 0);
		atomic64_set(&sqm->fanout_triggers, 0);
		atomic64_set(&sqm->demotions_elephant, 0);
		atomic64_set(&sqm->demotions_retroactive, 0);
		atomic64_set(&sqm->demotions_bulk, 0);
		atomic64_set(&sqm->demotions_pps, 0);
		atomic64_set(&sqm->demotions_ack, 0);
		atomic64_set(&sqm->whitelist_hits, 0);
		atomic64_set(&sqm->hw_port_hints, 0);
		for (i = 0; i < NF_SQM_HW_DPI_MAX_CODE; i++)
			atomic_set(&sqm->hw_dpi_code_hits[i], 0);
		for (i = 0; i < NF_SQM_QUEUES; i++) {
			atomic64_set(&sqm->qstats[i].pkts, 0);
			atomic64_set(&sqm->qstats[i].bytes, 0);
		}
		spin_lock_bh(&sqm->lock);
		for (i = 0; i < sqm->domains_count; i++)
			sqm->domains[i].hits = 0;
		for (i = 0; i < sqm->sigs_count; i++)
			sqm->sigs[i].hits = 0;
		spin_unlock_bh(&sqm->lock);
		return 0;
	}

	return -EINVAL;
}

int nf_flow_sqm_ctl_cmd(struct net *net, const char *buf, size_t size)
{
	struct nf_sqm_net *sqm;
	char *kbuf, *cursor, *line;
	bool need_kick = false;
	int err = 0;

	if (unlikely(!net || !buf || !size || size > 65536U))
		return -EINVAL;
	if (memchr(buf, '\0', size) != NULL)
		return -EINVAL;
	if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (!rcu_access_pointer(net->ft.sqm))
		return -ENODEV;

	kbuf = kvzalloc(size + 1U, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	memcpy(kbuf, buf, size);
	kbuf[size] = '\0';

	mutex_lock(&nf_sqm_ctl_mutex);
	sqm = rcu_dereference_protected(net->ft.sqm,
					lockdep_is_held(&nf_sqm_ctl_mutex));
	if (!sqm) {
		mutex_unlock(&nf_sqm_ctl_mutex);
		kvfree(kbuf);
		return -ENODEV;
	}
	cursor = kbuf;
	while ((line = strsep(&cursor, "\n;")) != NULL) {
		err = nf_sqm_handle_cmd(net, sqm, line, &need_kick);
		if (err)
			break;
	}
	mutex_unlock(&nf_sqm_ctl_mutex);
	kvfree(kbuf);
	if (need_kick)
		nf_flow_table_kick_gc(net);
	return err;
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_ctl_cmd);

int nf_flow_sqm_fill_snap(struct net *net, struct nf_sqm_snap_kreq *kreq)
{
	struct nf_sqm_net *sqm;
	unsigned long now = jiffies;
	struct nf_sqm_port_entry *pe, *ptmp;
	struct nf_sqm_client_entry *ce;
	u32 active_p2p = 0, i;

	if (unlikely(!net || !kreq))
		return -EINVAL;
	rcu_read_lock();
	sqm = rcu_dereference(net->ft.sqm);
	if (!sqm) {
		rcu_read_unlock();
		return -ENODEV;
	}

	spin_lock_bh(&sqm->lock);
	list_for_each_entry_safe(pe, ptmp, &sqm->ports_lru, lru) {
		if (time_after_eq(now, pe->expires)) {
			u16 exp_port = pe->port;

			hash_del(&pe->hnode);
			pe->active = false;
			list_move_tail(&pe->lru, &sqm->ports_free);
			if (sqm->ports_used > 0)
				sqm->ports_used--;
			nf_sqm_refresh_port_fast_locked(sqm, exp_port);
		}
	}
	nf_sqm_refresh_hi_busy_locked(sqm, false);
	nf_sqm_reap_caps_locked(sqm, now);
	list_for_each_entry(ce, &sqm->clients_lru, lru) {
		if (time_before(now, ce->p2p_until))
			active_p2p++;
	}

	kreq->enabled = sqm->enabled;
	kreq->sensitivity = sqm->sensitivity;
	kreq->ds_bt_mode = sqm->ds_bt_mode;
	kreq->ds_bt_active = READ_ONCE(sqm->hi_prio_busy) ? 1U : 0U;
	kreq->trust_dscp = sqm->trust_dscp;
	kreq->wash_dscp_up = sqm->wash_dscp_up;
	kreq->wash_dscp_down = sqm->wash_dscp_down;
	kreq->hi_prio_level = READ_ONCE(sqm->hi_prio_busy);
	kreq->obs_pkts = sqm->obs_pkts;
	kreq->fanout_thresh = sqm->fanout_thresh;
	kreq->port_ttl = sqm->port_ttl_sec;
	kreq->p2p_ttl = sqm->p2p_ttl_sec;
	kreq->udp_game_max_pps = sqm->udp_game_max_pps;
	kreq->ack_demote_ratio = sqm->ack_demote_ratio;
	kreq->domain_rules = sqm->domains_count;
	kreq->sig_rules = sqm->sigs_count;
	kreq->active_probes = atomic_read(&sqm->active_probes);
	kreq->whitelist_count = sqm->whitelist_count;
	kreq->learned_ports = sqm->ports_used;
	kreq->active_p2p_clients = active_p2p;
	kreq->policy_gen = sqm->policy_gen;
	kreq->flow_caps = sqm->cap_active_count;
	kreq->cap_buckets = sqm->cap_hw_dirs_used;
	kreq->cap_buckets_max = nf_sqm_hw_cap_limit();
	kreq->seddr_mb = nf_sqm_hw_seddr_mb();
	kreq->probes_max = NF_SQM_MAX_HW_PROBES;
	kreq->custom_rules = sqm->custom_domains_count + sqm->custom_sigs_count;
	kreq->ds_bt_rate_kbps = div_u64(sqm->ds_bt_rate_bytes_ps * 8ULL, 1000ULL);
	kreq->ds_bulk_rate_kbps = div_u64(sqm->ds_bulk_rate_bytes_ps * 8ULL, 1000ULL);
	kreq->elephant_mb = sqm->elephant_bytes >> 20;
	kreq->port_hw_hits = nf_sqm_hw_port_hits_read(sqm);
	strscpy(kreq->wan_dev, sqm->wan_ifname[0] ? sqm->wan_ifname : "auto",
		sizeof(kreq->wan_dev));

	kreq->counters[0] = (u64)atomic64_read(&sqm->dpi_bt_handshake);
	kreq->counters[1] = (u64)atomic64_read(&sqm->dpi_bt_dht);
	kreq->counters[2] = (u64)atomic64_read(&sqm->dpi_bt_tracker);
	kreq->counters[3] = (u64)atomic64_read(&sqm->dpi_utp);
	kreq->counters[4] = (u64)atomic64_read(&sqm->dpi_stun);
	kreq->counters[5] = (u64)atomic64_read(&sqm->dpi_web);
	kreq->counters[6] = (u64)atomic64_read(&sqm->dpi_sni);
	kreq->counters[7] = (u64)atomic64_read(&sqm->dpi_sig);
	kreq->counters[8] = (u64)atomic64_read(&sqm->fanout_triggers);
	kreq->counters[9] = (u64)atomic64_read(&sqm->demotions_elephant);
	kreq->counters[10] = (u64)atomic64_read(&sqm->demotions_retroactive);
	kreq->counters[11] = (u64)atomic64_read(&sqm->demotions_bulk);
	kreq->counters[12] = (u64)atomic64_read(&sqm->demotions_pps);
	kreq->counters[13] = (u64)atomic64_read(&sqm->demotions_ack);
	kreq->counters[14] = (u64)atomic64_read(&sqm->whitelist_hits);
	kreq->counters[15] = (u64)atomic64_read(&sqm->hw_port_hints);

	for (i = 0; i < NF_SQM_QUEUES; i++) {
		kreq->queues[i].flows = atomic_read(&sqm->qstats[i].flows);
		kreq->queues[i].pkts = (u64)atomic64_read(&sqm->qstats[i].pkts);
		kreq->queues[i].bytes = (u64)atomic64_read(&sqm->qstats[i].bytes);
	}

	kreq->out_whitelist = 0;
	if (kreq->whitelist && kreq->max_whitelist) {
		for (i = 0; i < sqm->whitelist_count &&
			    kreq->out_whitelist < kreq->max_whitelist; i++) {
			const struct nf_sqm_whitelist_entry *w = &sqm->whitelist[i];
			struct nf_sqm_wl_rec *dst;

			if (!w->used)
				continue;
			dst = &kreq->whitelist[kreq->out_whitelist++];
			memset(dst, 0, sizeof(*dst));
			dst->family = w->family;
			dst->prefixlen = w->prefixlen;
			if (w->family == NFPROTO_IPV4)
				memcpy(dst->addr, &w->addr.v4, 4);
			else
				memcpy(dst->addr, &w->addr.v6, 16);
		}
	}

	kreq->out_app_hits = 0;
	if (kreq->app_hits && kreq->max_app_hits) {
		for (i = 0; i < sqm->domains_count &&
			    kreq->out_app_hits < kreq->max_app_hits; i++) {
			const struct nf_sqm_domain_entry *d = &sqm->domains[i];
			struct nf_sqm_app_hit_rec *dst;

			if (!d->used || !d->hits)
				continue;
			dst = &kreq->app_hits[kreq->out_app_hits++];
			memset(dst, 0, sizeof(*dst));
			dst->kind = 0;
			dst->queue = (d->queue & 7U) | (d->custom ? BIT(7) : 0);
			dst->app_id = d->app_id;
			dst->hits = d->hits;
			strscpy(dst->name, d->pattern, sizeof(dst->name));
		}
		for (i = 0; i < sqm->sigs_count &&
			    kreq->out_app_hits < kreq->max_app_hits; i++) {
			const struct nf_sqm_sig_entry *s = &sqm->sigs[i];
			struct nf_sqm_app_hit_rec *dst;

			if (!s->used || !s->hits)
				continue;
			dst = &kreq->app_hits[kreq->out_app_hits++];
			memset(dst, 0, sizeof(*dst));
			dst->kind = 1;
			dst->queue = (s->queue & 7U) | (s->custom ? BIT(7) : 0);
			dst->app_id = s->app_id;
			dst->hits = s->hits;
			strscpy(dst->name, s->name, sizeof(dst->name));
		}
	}

	kreq->out_flow_caps = 0;
	if (kreq->flow_caps_out && kreq->max_flow_caps) {
		for (i = 0; i < NF_SQM_MAX_FLOW_CAPS &&
			    kreq->out_flow_caps < kreq->max_flow_caps; i++) {
			const struct nf_sqm_flow_cap *fc = &sqm->flow_caps[i];
			struct nf_sqm_flow_cap_rec *dst;
			u32 ttl_s = 0;

			if (!fc->used)
				continue;
			if (fc->bound_flows == 0 && fc->idle_ttl_sec > 0) {
				unsigned long exp = fc->last_active +
					(unsigned long)fc->idle_ttl_sec * HZ;
				if (time_before(now, exp))
					ttl_s = jiffies_to_msecs(exp - now) / 1000U;
			}
			dst = &kreq->flow_caps_out[kreq->out_flow_caps++];
			memset(dst, 0, sizeof(*dst));
			dst->id = i + 1U;
			dst->flows = fc->bound_flows;
			dst->ttl_s = ttl_s;
			dst->scope = fc->scope;
			dst->family = fc->family;
			dst->proto = fc->l4proto;
			dst->has_peer = (fc->has_peer_ip ? 1U : 0U) |
					(fc->any_lan ? 2U : 0U) |
					(fc->has_mac ? 4U : 0U);
			dst->lport = fc->lan_port;
			dst->pport = fc->peer_port;
			dst->cat_id = fc->cat_id;
			dst->app_id = fc->app_id;
			if (fc->has_mac)
				ether_addr_copy(dst->mac, fc->mac);
			dst->up_kbps = div_u64(fc->up_rate_bytes_ps * 8ULL, 1000ULL);
			dst->down_kbps = div_u64(fc->down_rate_bytes_ps * 8ULL, 1000ULL);
			if (!fc->any_lan) {
				if (fc->family == NFPROTO_IPV4) {
					memcpy(dst->lan_addr, &fc->lan_ip.v4, 4);
					if (fc->has_peer_ip)
						memcpy(dst->peer_addr, &fc->peer_ip.v4, 4);
				} else if (fc->family == NFPROTO_IPV6) {
					memcpy(dst->lan_addr, &fc->lan_ip.v6, 16);
					if (fc->has_peer_ip)
						memcpy(dst->peer_addr, &fc->peer_ip.v6, 16);
				}
			}
		}
	}

	kreq->out_clients = 0;
	if (kreq->clients && kreq->max_clients) {
		list_for_each_entry(ce, &sqm->clients_lru, lru) {
			bool is_p2p = time_before(now, ce->p2p_until);
			u32 ttl_s = is_p2p ?
				jiffies_to_msecs(ce->p2p_until - now) / 1000U : 0;
			struct nf_sqm_client_rec *dst;

			if (!is_p2p && !ce->bt_hits && ce->fanout_count < 4)
				continue;
			if (kreq->out_clients >= kreq->max_clients)
				break;
			dst = &kreq->clients[kreq->out_clients++];
			memset(dst, 0, sizeof(*dst));
			dst->family = ce->family;
			dst->active = is_p2p ? 1U : 0U;
			dst->reason = ce->reason;
			dst->fanout = ce->fanout_count;
			dst->bt_hits = ce->bt_hits;
			dst->ttl_s = ttl_s;
			if (ce->family == NFPROTO_IPV4)
				memcpy(dst->addr, &ce->ip.v4, 4);
			else
				memcpy(dst->addr, &ce->ip.v6, 16);
		}
	}

	kreq->out_ports = 0;
	if (kreq->ports && kreq->max_ports) {
		list_for_each_entry(pe, &sqm->ports_lru, lru) {
			u32 ttl_s = time_before(now, pe->expires) ?
				jiffies_to_msecs(pe->expires - now) / 1000U : 0;
			struct nf_sqm_port_rec *dst;

			if (kreq->out_ports >= kreq->max_ports)
				break;
			dst = &kreq->ports[kreq->out_ports++];
			memset(dst, 0, sizeof(*dst));
			dst->family = pe->family;
			dst->source = pe->source;
			dst->port = pe->port;
			dst->hits = pe->hits;
			dst->ttl_s = ttl_s;
			if (pe->family == NFPROTO_IPV4)
				memcpy(dst->addr, &pe->ip.v4, 4);
			else
				memcpy(dst->addr, &pe->ip.v6, 16);
		}
	}

	spin_unlock_bh(&sqm->lock);
	rcu_read_unlock();
	return 0;
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_fill_snap);

int nf_flow_sqm_fill_mac_snap(struct net *net, struct nf_sqm_mac_snap_kreq *kreq)
{
	struct nf_sqm_net *sqm;
	unsigned long now = jiffies;
	s64 day;
	u16 wday = 0, slot48 = 0;
	u32 min_of_day = 0, i, j;
	bool clk_ok = false;

	if (unlikely(!net || !kreq))
		return -EINVAL;
	rcu_read_lock();
	sqm = rcu_dereference(net->ft.sqm);
	if (!sqm) {
		rcu_read_unlock();
		return -ENODEV;
	}

	spin_lock_bh(&sqm->lock);
	nf_sqm_local_clock_cached(sqm, &day, &wday, &min_of_day,
				  &slot48, &clk_ok);
	kreq->tz_offset_min = sqm->tz_offset_min;
	kreq->cur_slot = slot48;
	kreq->cur_wday = wday;
	kreq->cur_min_of_day = min_of_day;
	kreq->out_macs = 0;
	kreq->out_rules = 0;
	kreq->out_audits = 0;

	if (kreq->macs && kreq->max_macs) {
		for (i = 0; i < NF_SQM_MAX_MACS &&
			    kreq->out_macs < kreq->max_macs; i++) {
			const struct nf_sqm_mac_entry *m = &sqm->macs_pool[i];
			struct nf_sqm_mac_rec *dst;
			bool is_p2p = false, is_pcdn = false, mac_qhit = false;
			u32 idle_s;

			if (!m->used)
				continue;
			if (m->last_ipv4) {
				struct nf_sqm_addr lip = { .v4 = m->last_ipv4 };
				struct nf_sqm_client_entry *ce =
					nf_sqm_client_get_locked(
						sqm, NFPROTO_IPV4, &lip,
						false, now);
				is_p2p = ce && time_before(now, ce->p2p_until);
			}
			idle_s = time_after(now, m->last_seen) ?
				 jiffies_to_msecs(now - m->last_seen) / 1000U : 0U;
			if (m->tx_bytes >= (64ULL << 20) &&
			    m->tx_bytes > m->rx_bytes * 3ULL) {
				is_pcdn = true;
				if (idle_s < 15U)
					nf_sqm_audit_push_locked(
						sqm, m->mac,
						NF_SQM_AUDIT_PCDN_ALERT,
						NF_SQM_CAT_P2P,
						NF_SQM_APP_UNKNOWN,
						7U, m->tx_bytes >> 20);
			}
			for (j = 0; j < sqm->mac_rules_count; j++) {
				const struct nf_sqm_mac_policy_rule *r = &sqm->mac_rules[j];
				bool qh = false;

				if (!r->used || (!r->quota_min && !r->quota_mb) ||
				    !ether_addr_equal(r->mac, m->mac))
					continue;
				if (nf_sqm_mac_rule_time_match(r, wday, min_of_day, clk_ok) &&
				    nf_sqm_rule_quota_ready(r, day, clk_ok, &qh) && qh) {
					mac_qhit = true;
					break;
				}
			}
			dst = &kreq->macs[kreq->out_macs++];
			memset(dst, 0, sizeof(*dst));
			ether_addr_copy(dst->mac, m->mac);
			dst->policy_state = nf_sqm_mac_eval_policy_locked(
				sqm, m->mac, NULL, NULL, NULL);
			dst->is_p2p = (is_p2p ? 1U : 0U) |
				      (is_pcdn ? 2U : 0U) |
				      (mac_qhit ? 4U : 0U);
			dst->ipv4_be = (__force u32)m->last_ipv4;
			dst->idle_sec = idle_s;
			dst->rx_bytes = m->rx_bytes;
			dst->tx_bytes = m->tx_bytes;
			dst->rx_pkts = m->rx_pkts;
			dst->tx_pkts = m->tx_pkts;
			if (!clk_ok || m->slot_day == day || m->slot_day < 0)
				memcpy(dst->slot_bytes, m->slot_bytes,
				       sizeof(dst->slot_bytes));
			for (j = 0; j < NF_SQM_MAC_TOP_APPS; j++) {
				dst->apps[j].cat_id = m->apps[j].cat_id;
				dst->apps[j].queue = m->apps[j].queue;
				dst->apps[j].app_id = m->apps[j].app_id;
				dst->apps[j].hits = m->apps[j].hits;
				dst->apps[j].active_sec = m->apps[j].active_sec;
				dst->apps[j].bytes = m->apps[j].bytes;
			}
		}
	}

	if (kreq->rules && kreq->max_rules) {
		for (i = 0; i < sqm->mac_rules_count &&
			    kreq->out_rules < kreq->max_rules; i++) {
			const struct nf_sqm_mac_policy_rule *r = &sqm->mac_rules[i];
			struct nf_sqm_mac_rule_rec *dst;
			bool qhit = false, time_ok;
			u32 used_s = 0, used_m = 0;

			if (!r->used)
				continue;
			time_ok = nf_sqm_mac_rule_time_match(
				r, wday, min_of_day, clk_ok);
			if (!clk_ok || r->quota_day == day) {
				used_s = r->day_sec;
				used_m = (u32)(r->day_bytes >> 20);
			}
			(void)nf_sqm_rule_quota_ready(r, day, clk_ok, &qhit);
			dst = &kreq->rules[kreq->out_rules++];
			memset(dst, 0, sizeof(*dst));
			ether_addr_copy(dst->mac, r->mac);
			dst->action = r->action;
			dst->days_mask = r->days_mask;
			dst->start_min = r->start_min;
			dst->end_min = r->end_min;
			dst->active_now = (time_ok && (!r->quota_min && !r->quota_mb ?
					   true : qhit)) ? 1U : 0U;
			dst->flags = r->flags | (qhit ? NF_SQM_RULE_F_QUOTA_HIT : 0U);
			dst->cat_mask = r->cat_mask;
			memcpy(dst->app_ids, r->app_ids, sizeof(dst->app_ids));
			dst->quota_min = r->quota_min;
			dst->quota_mb = r->quota_mb;
			dst->used_sec = used_s;
			dst->used_mb = used_m;
			dst->up_kbps = r->up_kbps;
			dst->down_kbps = r->down_kbps;
		}
	}

	if (kreq->audits && kreq->max_audits && sqm->audit_count) {
		u32 now_sec = nf_sqm_mono_sec();
		u32 lim = min_t(u32, sqm->audit_count, kreq->max_audits);

		for (i = 0; i < lim; i++) {
			u32 idx = (sqm->audit_head + NF_SQM_MAX_AUDIT_RING - 1U - i) &
				  (NF_SQM_MAX_AUDIT_RING - 1U);
			const struct nf_sqm_audit_entry *ae = &sqm->audit_ring[idx];
			struct nf_sqm_audit_rec *adst = &kreq->audits[kreq->out_audits++];

			memset(adst, 0, sizeof(*adst));
			adst->age_sec = now_sec >= ae->ts_sec ?
					now_sec - ae->ts_sec : 0U;
			ether_addr_copy(adst->mac, ae->mac);
			adst->event = ae->event;
			adst->cat_id = ae->cat_id;
			adst->app_id = ae->app_id;
			adst->action_val = ae->action_val;
			adst->bytes_or_lim = ae->bytes_or_lim;
		}
	}
	spin_unlock_bh(&sqm->lock);
	rcu_read_unlock();
	return 0;
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_fill_mac_snap);

#ifdef CONFIG_NF_FLOW_TABLE_PROCFS
int nf_flow_sqm_proc_write(struct file *file, char *buf, size_t size)
{
	struct net *net;

	if (unlikely(!file || !buf || !size))
		return -EINVAL;

	net = pde_data(file_inode(file));
	if (!net) {
		struct seq_file *seq = file->private_data;

		net = seq ? seq_file_single_net(seq) : NULL;
	}
	if (!net)
		return -ENODEV;
	return nf_flow_sqm_ctl_cmd(net, buf, size);
}
#endif /* CONFIG_NF_FLOW_TABLE_PROCFS */

int nf_flow_sqm_init_net(struct net *net)
{
	struct nf_sqm_net *sqm;
	unsigned int i;

	if (unlikely(!net))
		return -EINVAL;
	/* Hardware NPU SQM only operates in init_net; avoid wasting RAM per container netns */
	if (net != &init_net) {
		rcu_assign_pointer(net->ft.sqm, NULL);
		return 0;
	}

	sqm = kvzalloc(sizeof(*sqm), GFP_KERNEL);
	if (!sqm)
		return -ENOMEM;

	spin_lock_init(&sqm->lock);
	INIT_WORK(&sqm->gc_kick_work, nf_sqm_gc_kick_work_fn);
	sqm->enabled = 0;
	sqm->obs_pkts = 6;
	sqm->tz_offset_min = 480; /* Default UTC+8; synced from localtime */
	sqm->ds_bt_mode = NF_SQM_DS_AUTO;
	sqm->hi_sample_jiffies = jiffies;
	sqm->bw_up_bytes_ps = 12500000ULL;
	sqm->bw_down_bytes_ps = 62500000ULL;
	sqm->ds_bt_rate_bytes_ps = 0;
	sqm->ds_bulk_rate_bytes_ps = 0;
	sqm->port_ttl_sec = 600;
	sqm->trust_dscp = 0;
	sqm->wash_dscp_up = 0;
	sqm->wash_dscp_down = 0;
	sqm->udp_game_max_pps = 450;
	sqm->ack_demote_ratio = 20;
	sqm->policy_gen = 1;
	sqm->plcr_gen = 1;
	sqm->cap_alloc_seq = 1;
	sqm->wan_ifname[0] = '\0';
	nf_sqm_apply_sensitivity_locked(sqm, NF_SQM_SENS_MEDIUM);

	hash_init(sqm->domains_ht);
	INIT_HLIST_HEAD(&sqm->substr_domains[0]);
	INIT_HLIST_HEAD(&sqm->substr_domains[1]);
	hash_init(sqm->sigs_dport_ht);
	nf_sqm_init_wild_lists(sqm);
	sqm->udp_sig_bytes = NF_SQM_DPI_BYTES;
	hash_init(sqm->ports_ht);
	INIT_LIST_HEAD(&sqm->ports_free);
	INIT_LIST_HEAD(&sqm->ports_lru);
	for (i = 0; i < NF_SQM_MAX_LEARNED_PORTS; i++)
		list_add_tail(&sqm->ports_pool[i].lru, &sqm->ports_free);

	hash_init(sqm->clients_ht);
	INIT_LIST_HEAD(&sqm->clients_free);
	INIT_LIST_HEAD(&sqm->clients_lru);
	for (i = 0; i < NF_SQM_MAX_CLIENTS; i++)
		list_add_tail(&sqm->clients_pool[i].lru, &sqm->clients_free);

	hash_init(sqm->macs_ht);

	rcu_assign_pointer(net->ft.sqm, sqm);
	return 0;
}

void nf_flow_sqm_free_net(struct net *net)
{
	struct nf_sqm_net *sqm;

	if (unlikely(!net))
		return;
	mutex_lock(&nf_sqm_ctl_mutex);
	sqm = rcu_dereference_protected(net->ft.sqm,
					lockdep_is_held(&nf_sqm_ctl_mutex));
	if (!sqm) {
		mutex_unlock(&nf_sqm_ctl_mutex);
		return;
	}
	rcu_assign_pointer(net->ft.sqm, NULL);
	mutex_unlock(&nf_sqm_ctl_mutex);
	synchronize_rcu();
	cancel_work_sync(&sqm->gc_kick_work);
	kvfree(sqm->oaf_stage);
	sqm->oaf_stage = NULL;
	kvfree(sqm);
}

void nf_flow_sqm_set_hw_ops(const struct nf_sqm_hw_accel_ops *ops)
{
	struct nf_sqm_net *sqm;

	mutex_lock(&nf_sqm_hw_ops_lock);
	rcu_assign_pointer(nf_sqm_hw_ops, ops);
	synchronize_rcu();
	sqm = rcu_dereference_raw(init_net.ft.sqm);
	if (sqm && ops) {
		spin_lock_bh(&sqm->lock);
		if (sqm->obs_pkts > 6U)
			sqm->obs_pkts = 6U;
		spin_unlock_bh(&sqm->lock);
	}
	mutex_unlock(&nf_sqm_hw_ops_lock);
}
EXPORT_SYMBOL_GPL(nf_flow_sqm_set_hw_ops);
