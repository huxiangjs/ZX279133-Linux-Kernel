// SPDX-License-Identifier: GPL-2.0-only
/* ZTE ZX279133 NPPT IPv4/IPv6 flow-table offload. */

#include <linux/bitmap.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <linux/capability.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/ip.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/if_pppox.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/rhashtable.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/xarray.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>

#include <linux/inetdevice.h>
#include <linux/workqueue.h>

#include <net/dsa.h>
#include <net/flow_offload.h>
#include <net/addrconf.h>
#include <net/ip_tunnels.h>
#include <net/ipv6.h>
#include <net/neighbour.h>
#include <net/netevent.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/pkt_cls.h>

#include <linux/kref.h>
#include <linux/module.h>
#include <linux/hex.h>
#include <linux/zte_nppt_offload.h>
#include <linux/zte_nppt_native.h>
#include <uapi/linux/zte_npu_ctl.h>
#include "zx279133-policy.h"

/* Admission and the NPU cold-load key layout are enabled together by the
 * platform package. Capability detection remains mandatory for every rule.
 */
static bool vlan_offload = true;
module_param(vlan_offload, bool, 0644);
MODULE_PARM_DESC(vlan_offload, "Admit single-tag LAN/WAN IPv4 rules when the NPU VID keys are active");
module_param_named(experimental_vlan, vlan_offload, bool, 0644);
MODULE_PARM_DESC(experimental_vlan, "Compatibility alias for vlan_offload");

static bool zx279133_vlan_enabled(struct zte_nppt *np)
{
	struct zte_nppt_info info;

	zte_nppt_get_info(np, &info);
	return READ_ONCE(vlan_offload) &&
		(info.capabilities & ZTE_NPPT_CAP_LAN_VID_KEY);
}

static bool zx279133_wan_vlan_enabled(struct zte_nppt *np)
{
	struct zte_nppt_info info;

	zte_nppt_get_info(np, &info);
	return READ_ONCE(vlan_offload) &&
		(info.capabilities & ZTE_NPPT_CAP_WAN_VID_KEY);
}

/* Raw token calibration remains opt-in until its units and semantics have
 * been established. VLAN admission does not enable policers or shapers.
 */
static bool experimental_police;
module_param(experimental_police, bool, 0644);
MODULE_PARM_DESC(experimental_police, "Allow new experimental byte police rules; delete rules before disabling");
static bool experimental_nat66;
module_param(experimental_nat66, bool, 0644);
MODULE_PARM_DESC(experimental_nat66, "Allow experimental <= /64 prefix NAT66 hardware offload; delete rules before disabling");
static bool nat66_require_csum_neutral = true;
module_param(nat66_require_csum_neutral, bool, 0644);
MODULE_PARM_DESC(nat66_require_csum_neutral, "Require RFC 6296 checksum-neutral IPv6 rewrite when experimental_nat66 is enabled");
static bool nat66_trace;
module_param(nat66_trace, bool, 0644);
MODULE_PARM_DESC(nat66_trace, "Trace NAT66 address rewrite actions");
static bool tun_4in6_offload = true;
module_param(tun_4in6_offload, bool, 0644);
MODULE_PARM_DESC(tun_4in6_offload, "Admit IPv4-in-IPv6 (DS-Lite/IPIP6/MAP-E) hardware offload rules");
static bool tun_4in6_pppoe = true;
module_param(tun_4in6_pppoe, bool, 0644);
MODULE_PARM_DESC(tun_4in6_pppoe, "Admit stacked PPPoE + 4in6 hardware offload rules (default: Y)");
module_param_named(experimental_4in6_pppoe, tun_4in6_pppoe, bool, 0644);
MODULE_PARM_DESC(experimental_4in6_pppoe, "Compatibility alias for tun_4in6_pppoe");
static bool tun_4in6_preserve_flowlabel;
module_param(tun_4in6_preserve_flowlabel, bool, 0644);
MODULE_PARM_DESC(tun_4in6_preserve_flowlabel, "Preserve per-flow IPv6 flowlabel in 4in6 WANID profiles instead of normalizing to 0");
static bool multi_port_queues;
module_param(multi_port_queues, bool, 0644);
MODULE_PARM_DESC(multi_port_queues, "Enable multi-queue SQM hashing on multi-port PON boards (disabled pre-32M; flat Q0)");

static bool zx279133_tun_4in6_enabled(struct zte_nppt *np)
{
	struct zte_nppt_info info;

	zte_nppt_get_info(np, &info);
	return READ_ONCE(tun_4in6_offload) &&
		(info.capabilities & ZTE_NPPT_CAP_TUN_4IN6);
}

static bool zx279133_multi_port_enabled(struct zte_nppt *np)
{
	struct zte_nppt_info info;

	zte_nppt_get_info(np, &info);
	return !!(info.capabilities & ZTE_NPPT_CAP_MULTI_PORT);
}

static bool zx279133_ipv6_vlan_enabled(struct zte_nppt *np)
{
	struct zte_nppt_info info;

	zte_nppt_get_info(np, &info);
	return READ_ONCE(vlan_offload) &&
		(info.capabilities & ZTE_NPPT_CAP_IPV6_VID_KEY);
}
/* CPU133 board calibration: 344064000 / 62500 * 8 = 44040.192.
 * Round the quantum up so CIR rounding never raises the requested wire rate.
 * Verified with 300/600/1200/1400-byte UDP and a separate CIR454 holdout.
 */
static unsigned int police_unit_bps = 44041;
module_param(police_unit_bps, uint, 0444);
MODULE_PARM_DESC(police_unit_bps, "Wire bits/s per CIR token; CPU133 calibration at time_count=62500");
static unsigned int police_burst_unit = 1;
module_param(police_burst_unit, uint, 0444);
MODULE_PARM_DESC(police_burst_unit, "Experimental bytes per CBS token (hypothesis)");

#define ZX279133_FAST_KEY_SIZE		16
#define ZX279133_FAST_DATA_SIZE		32
#define ZX279133_FAST_IKEY_SIZE		16
#define ZX279133_FAST_IKEY_DEPTH	ZTE_NPPT_FAST_IKEY_DEPTH
#define ZX279133_ZCAM_ENTRY_SIZE	64
/* np.ko core_sdt_init() gives SDT14 256 ZCAM entries before DDR overflow. */
#define ZX279133_FAST_FULL_ZCAM_LIMIT	256
#define ZX279133_DDR_BUCKET_SHIFT	6
#define ZX279133_DDR_BUCKET_SIZE		BIT(ZX279133_DDR_BUCKET_SHIFT)
#define ZX279133_DDR_BUCKETS		(ZTE_NPPT_DDR_BYTES >> \
					 ZX279133_DDR_BUCKET_SHIFT)
#define ZX279133_HASH_CRC32_POLY		0x04c11db7

#define ZX279133_FAST_MULTI_SELECTOR	0x01
#define ZX279133_FAST_MULTI_FOOTER	0xc1
#define ZX279133_FAST_FULL_SELECTOR	0x00
#define ZX279133_FAST_FULL_FOOTER	0xe0

#include "zx279133-offload-debug-types.h"

struct zx279133_flow_tuple {
	__be32 src_addr;
	__be32 dst_addr;
	__be16 src_port;
	__be16 dst_port;
};

struct zx279133_flow_data {
	struct ethhdr eth;
	struct zx279133_flow_tuple tuple;
	struct in6_addr src_v6;
	struct in6_addr dst_v6;
	struct zx279133_vlan_plan vlan;
	struct zte_nppt_plcr_profile police;
	u32 police_index;
	bool police_set;
	u16 meter_bucket;
	u16 meter_flow_id;
	u16 vlan_tci;
	u8 traffic_class;
	u8 egress_queue;
	u8 pon_tcont;
	bool vlan_push;
	bool traffic_class_set;
	bool egress_queue_set;
	bool prio_explicit;
};

/* Choose a deterministic queue across active qmask (0xff = uniform Q0..Q7). */
static u8 zx279133_sqm_queue(const struct zx279133_flow_data *data,
			     bool ipv6, u8 ip_proto, u8 qmask)
{
	struct {
		union {
			__be32 v4;
			struct in6_addr v6;
		} src, dst;
		__be16 src_port, dst_port;
		u8 ip_proto, ipv6;
	} key = {};
	u32 hash;
	unsigned int cnt, idx, q;

	key.ip_proto = ip_proto;
	key.ipv6 = ipv6;
	key.src_port = data->tuple.src_port;
	key.dst_port = data->tuple.dst_port;
	if (ipv6) {
		key.src.v6 = data->src_v6;
		key.dst.v6 = data->dst_v6;
	} else {
		key.src.v4 = data->tuple.src_addr;
		key.dst.v4 = data->tuple.dst_addr;
	}

	hash = jhash(&key, sizeof(key), 0x53514d31);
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

/* Parsed rule identity; compare fields, never structure padding. */
struct zx279133_flow_spec {
	struct zx279133_flow_data data;
	struct zx279133_flow_tuple xlate;
	struct in6_addr xlate_src_v6;
	struct in6_addr xlate_dst_v6;
	u32 nat66_words[4];
	u32 nat66_dip_adj;
	u32 tun_sipv6[4];
	u32 tun_dipv6[4];
	u32 tun_hl[2];
	enum zx279133_flow_port ingress;
	enum zx279133_flow_port egress;
	u16 egress_mtu;
	u16 gemport;
	u16 pppoe_sid;
	u16 pon_host_vid;
	u16 pon_wire_vid;
	u8 ip_proto;
	u8 tun_4in6;
	u8 nat_users;
	bool ipv6;
	bool multi_port;
	bool wan_egress_ssch;
	bool wifi_sqm_qos;
};

struct zx279133_stat_group;

struct zx279133_flow_entry {
	struct zx279133_stat_group *stat_group;
	bool rx_counted;
#ifdef CONFIG_DEBUG_FS
	unsigned long debug_cookie;
	u64 debug_generation;
#endif
	struct zx279133_flow_spec spec;
	struct zte_nppt_meter *meter;
	struct zte_nppt_vlan *vlan_in;
	struct zte_nppt_vlan *vlan_out;
	/* Reset may retire hardware before flowtable asks for its final delta. */
	struct flow_stats final_stats;
	bool retired;
	struct rhash_head key_node;
	u8 key[ZX279133_FAST_KEY_SIZE];
	/* An upstream entry is indexed by the key its reply will have. */
	struct rhash_head reply_node;
	u8 reply_key[ZX279133_FAST_KEY_SIZE];
	u8 zblock;
	u8 zcell;
	u8 zaddr;
	u32 ddr_bucket;
	u32 age;
	u16 ikey;
	u16 stat;
	u8 wanid;
	struct zte_nppt_host *host;
	possible_net_t net;
	/* The flowtable the entry came from. */
	const struct flow_block *fblock;
	bool flowtable;
	u64 packets;
	u64 bytes;
	unsigned long lastused;
	bool module_pinned;
	bool stale;
	bool has_stat;
	bool has_age;
	u8 nat_users;
	u8 tun_4in6;
	bool snat;
	bool pppoe;
	bool wan_vlan;
	/* From a LAN port, out by the WAN path; else from the WAN port. */
	bool upstream;
	/* Out of a LAN port, a second WAN, rather than the WAN port. */
	bool lan_routed;
	/*
	 * Kept out of the hardware, holding nothing there: only remembers,
	 * by its reply key, that the other half of the flow comes in PPPoE.
	 */
	bool refused;
	bool reply_indexed;
	bool full;
	bool in_ddr;
};

#define ZX279133_CLIENT_LIMITS 32
#define ZX279133_CLIENT_CBS_DEFAULT 0 /* automatic, per-direction OEM rate formula */
#define ZX279133_CLIENT_CBS_MIN 16384
#define ZX279133_CLIENT_CBS_MAX ZX279133_MAC_CBS_MAX_RAW
struct zx279133_client_limit {
	u8 mac[ETH_ALEN];
	u64 upload;
	u64 download;
	u32 burst_bytes;
	u32 cbs_raw[2];
	struct zte_nppt_host *host;
	struct zte_nppt_meter *meters[2];
	int error;
	bool used;
	bool pinned;
	bool programmed;
};

struct zx279133_flow_offload {
#ifdef CONFIG_DEBUG_FS
	struct zx279133_diag diag;
#endif
	struct zte_nppt *np;
	struct device *dev;
	struct kref ref;
	struct dentry *debugfs;
	bool detached;
	/* Serializes software flow state and SE indirect accesses. */
	struct mutex lock;
	struct xarray flows;
	struct rhashtable key_flows;
	struct rhashtable reply_flows;
	struct list_head block_cb_list;
	unsigned long *ddr_used;
	DECLARE_BITMAP(ikey_used, ZX279133_FAST_IKEY_DEPTH);
	DECLARE_BITMAP(age_used, ZX279133_FAST_AGE_DEPTH);
	DECLARE_BITMAP(stat_used, ZX279133_FAST_STAT_DEPTH);
	DECLARE_HASHTABLE(stat_groups, 8);
	u32 stat_group_count;
	u32 ddr_entries;
	u16 fast_full_zcam_used;
	struct zx279133_client_limit clients[ZX279133_CLIENT_LIMITS];
	bool mac_global_owned;
	bool mac_global_saved;
	struct list_head instance_node;
	bool instance_linked;
	struct delayed_work addr_work;
	spinlock_t addr_lock;
	__be32 dead_v4[8];
	u8 dead_v4_count;
	bool dead_v4_overflow;
	struct in6_addr dead_v6[16];
	u8 dead_v6_plen[16];
	u8 dead_v6_count;
	bool dead_v6_overflow;
	u8 dead_mac[8][ETH_ALEN];
	u8 dead_mac_count;
	struct zx279133_neigh_ev {
		u8 family;
		bool valid;
		u8 ha[ETH_ALEN];
		union {
			__be32 v4;
			struct in6_addr v6;
		};
	} neigh_ev[16];
	u8 neigh_ev_count;
	struct zx279133_neigh_known {
		u8 family;
		bool used;
		u8 ha[ETH_ALEN];
		union {
			__be32 v4;
			struct in6_addr v6;
		};
	} neigh_known[64];
	u8 neigh_known_cursor;
};

static DEFINE_MUTEX(zx279133_offload_instances_lock);
static LIST_HEAD(zx279133_offload_instances);

static bool zx279133_ipv4_local_active(struct net *net, __be32 addr)
{
	struct net_device *dev;
	bool active = false;

	if (!addr || ipv4_is_zeronet(addr) || ipv4_is_loopback(addr) ||
	    ipv4_is_multicast(addr) || ipv4_is_lbcast(addr))
		return false;
	rcu_read_lock();
	dev = __ip_dev_find(net, addr, false);
	if (dev && (dev->flags & IFF_UP))
		active = true;
	rcu_read_unlock();
	return active;
}

static bool experimental_mac_limits;
module_param(experimental_mac_limits, bool, 0644);
MODULE_PARM_DESC(experimental_mac_limits, "Allow explicit experimental shared MAC policers");

static void zx279133_clients_sync(struct zx279133_flow_offload *o);
static int zx279133_clients_clear(struct zx279133_flow_offload *o, bool hardware);
static bool zx279133_clients_active(struct zx279133_flow_offload *o);

static const struct rhashtable_params zx279133_flow_key_ht_params = {
	.head_offset = offsetof(struct zx279133_flow_entry, key_node),
	.key_offset = offsetof(struct zx279133_flow_entry, key),
	.key_len = ZX279133_FAST_KEY_SIZE,
	.automatic_shrinking = true,
};

static const struct rhashtable_params zx279133_flow_reply_ht_params = {
	.head_offset = offsetof(struct zx279133_flow_entry, reply_node),
	.key_offset = offsetof(struct zx279133_flow_entry, reply_key),
	.key_len = ZX279133_FAST_KEY_SIZE,
	.automatic_shrinking = true,
};

struct zx279133_flow_block {
	struct zx279133_flow_offload *offload;
	struct net_device *ndev;
	/* The flowtable's block; it is shared by all its devices. */
	struct flow_block *fblock;
	bool flowtable;
};

static int zx279133_fast_index_alloc(unsigned long *used,
				      unsigned int depth, u16 *index)
{
	unsigned long bit;

	bit = find_first_zero_bit(used, depth);
	if (bit == depth)
		return -ENOSPC;
	__set_bit(bit, used);
	*index = bit;

	return 0;
}

static int
zx279133_fast_age_alloc(struct zx279133_flow_offload *offload, u32 *index)
{
	unsigned long bit;

	bit = find_first_zero_bit(offload->age_used, ZX279133_FAST_AGE_DEPTH);
	if (bit == ZX279133_FAST_AGE_DEPTH)
		return -ENOSPC;
	__set_bit(bit, offload->age_used);
	*index = bit;

	return 0;
}

/* Branchless 16-entry MSB-first nibble table for polynomial 0x04c11db7. */
static const u32 zx279133_crc32_04c11db7_nib[16] = {
	0x00000000U, 0x04c11db7U, 0x09823b6eU, 0x0d4326d9U,
	0x130476dcU, 0x17c56b6bU, 0x1a864db2U, 0x1e475005U,
	0x2608edb8U, 0x22c9f00fU, 0x2f8ad6d6U, 0x2b4bcb61U,
	0x350c9b64U, 0x31cd86d3U, 0x3c8ea00aU, 0x384fbdbdU,
};

static u32 zx279133_crc32(u32 poly, const u8 *data, size_t len)
{
	u32 crc = 0;
	int bit;

	if (likely(poly == ZX279133_HASH_CRC32_POLY)) {
		while (len--) {
			u8 b = data[len];

			crc = (crc << 4) ^
			      zx279133_crc32_04c11db7_nib[(crc >> 28) ^ (b >> 4)];
			crc = (crc << 4) ^
			      zx279133_crc32_04c11db7_nib[(crc >> 28) ^ (b & 0xfU)];
		}
		return crc;
	}

	while (len--) {
		crc ^= (u32)data[len] << 24;
		for (bit = 0; bit < 8; bit++)
			crc = crc & BIT(31) ? (crc << 1) ^ poly : crc << 1;
	}

	return crc;
}

static int zx279133_ddr_alloc(struct zx279133_flow_offload *offload,
			      struct zx279133_flow_entry *entry, u8 selector)
{
	u8 hash_input[49] = {};
	u32 crc;

	hash_input[0] = selector;
	memcpy(hash_input + 1, entry->key, ZX279133_FAST_KEY_SIZE);
	crc = zx279133_crc32(ZX279133_HASH_CRC32_POLY, hash_input, sizeof(hash_input));
	entry->ddr_bucket = crc & (ZX279133_DDR_BUCKETS - 1);
	if (test_and_set_bit(entry->ddr_bucket, offload->ddr_used))
		return -ENOSPC;
	entry->in_ddr = true;
	if (!offload->ddr_entries)
		dev_dbg(offload->dev,
			"SDT14 fast-flow overflow entered DDR bulk 0 at bucket %u\n",
			entry->ddr_bucket);
	offload->ddr_entries++;

	return 0;
}

static int zx279133_flow_slot_alloc(struct zx279133_flow_offload *offload,
				    struct zx279133_flow_entry *entry,
				    u8 selector)
{
	int ret;

	if (!entry->full ||
	    offload->fast_full_zcam_used < ZX279133_FAST_FULL_ZCAM_LIMIT) {
		ret = zte_nppt_zcam_alloc(offload->np, entry->key, selector,
					  &entry->zblock, &entry->zcell,
					  &entry->zaddr);
		if (!ret) {
			if (entry->full)
				offload->fast_full_zcam_used++;
			return 0;
		}
		if (!entry->full)
			return ret;
	}

	ret = zx279133_ddr_alloc(offload, entry, selector);
	if (ret != -ENOSPC)
		return ret;

	/* The external table has one 512-bit slot per CRC32 result.  Resolve a
	 * collision through the ZCAM's 4 blocks x 5 CRC16 candidates.
	 */
	ret = zte_nppt_zcam_alloc(offload->np, entry->key, selector,
				  &entry->zblock, &entry->zcell, &entry->zaddr);
	if (!ret)
		offload->fast_full_zcam_used++;

	return ret;
}

static void zx279133_flow_slot_release(struct zx279133_flow_offload *offload,
				       const struct zx279133_flow_entry *entry)
{
	if (entry->in_ddr) {
		__clear_bit(entry->ddr_bucket, offload->ddr_used);
		offload->ddr_entries--;
		return;
	}

	zte_nppt_zcam_release(offload->np, entry->zblock, entry->zcell, entry->zaddr);
	if (entry->full)
		offload->fast_full_zcam_used--;
}

/*
 * As np.ko's fast_table_write(): a multi entry, whose response starts in the
 * IKEY table, while the ZCAM and the 4096 IKEYs have room, else a full SDT14
 * entry, which can overflow into the DDR bulk. The LAN entry program adds a
 * PPPoE header from either.
 */
static int zx279133_flow_storage_alloc(struct zx279133_flow_offload *offload,
				       struct zx279133_flow_entry *entry)
{
	int ret;

	if (!entry->full) {
		ret = zx279133_flow_slot_alloc(offload, entry,
					       ZX279133_FAST_MULTI_SELECTOR);
		if (!ret) {
			ret = zx279133_fast_index_alloc(offload->ikey_used,
							ZX279133_FAST_IKEY_DEPTH,
							&entry->ikey);
			if (!ret)
				return 0;
			zx279133_flow_slot_release(offload, entry);
		}
		if (ret != -ENOSPC)
			return ret;
		entry->full = true;
	}

	return zx279133_flow_slot_alloc(offload, entry,
					ZX279133_FAST_FULL_SELECTOR);
}

static int zx279133_flow_table_write(struct zx279133_flow_offload *offload,
				     const struct zx279133_flow_entry *entry,
				     const u32 *table, unsigned int words)
{
	if (entry->in_ddr) {
		return zte_nppt_ddr_write(offload->np, entry->ddr_bucket, table);
	}

	return zte_nppt_zcam_write(offload->np, entry->zblock, entry->zcell,
				    entry->zaddr, table, words);
}

static void zx279133_put_ipv4(u8 *dst, __be32 addr)
{
	put_unaligned(be32_to_cpu(addr), (u32 *)dst);
}

static void zx279133_fast_key_build(u8 *key,
				    const struct zx279133_flow_tuple *tuple,
				    u8 ip_proto)
{
	memset(key, 0, ZX279133_FAST_KEY_SIZE);
	put_unaligned(ntohs(tuple->dst_port), (u16 *)(key + 3));
	put_unaligned(ntohs(tuple->src_port), (u16 *)(key + 5));
	zx279133_put_ipv4(key + 7, tuple->dst_addr);
	zx279133_put_ipv4(key + 11, tuple->src_addr);
	key[15] = ip_proto;
}

static u16 zx279133_vlan_egress_vid(const struct zx279133_flow_data *data)
{
	if (data->vlan.edit == ZX_VLAN_POP)
		return 0;
	if (data->vlan.edit == ZX_VLAN_PUSH || data->vlan.edit == ZX_VLAN_REPLACE)
		return data->vlan.tci & VLAN_VID_MASK;
	return data->vlan.tagged ? data->vlan.vid : 0;
}

static void zx279133_fast_key_vid(u8 *key, u16 vid)
{
	/* R16: query tail 00:VIDhi:VIDlo is Linux key VIDlo:VIDhi:00. */
	put_unaligned_le16(vid, key);
}

static u32 zx279133_ipv6_crc32(u32 crc, const u8 *data, size_t len)
{
	while (len--) {
		u8 b = *data++;

		crc = (crc << 4) ^
		      zx279133_crc32_04c11db7_nib[(crc >> 28) ^ (b >> 4)];
		crc = (crc << 4) ^
		      zx279133_crc32_04c11db7_nib[(crc >> 28) ^ (b & 0xfU)];
	}

	return crc;
}

static void zx279133_fast_key_build_v6(u8 *key,
				       const struct zx279133_flow_data *data,
				       u8 ip_proto)
{
	u32 crc;

	memset(key, 0, ZX279133_FAST_KEY_SIZE);
	put_unaligned(ntohs(data->tuple.dst_port), (u16 *)(key + 3));
	put_unaligned(ntohs(data->tuple.src_port), (u16 *)(key + 5));

	/* SPA full-tuple mode covers destination then source for DIP32 and
	 * source then destination for SIP32, using big-endian CRC-32.
	 */
	crc = zx279133_ipv6_crc32(0, data->dst_v6.s6_addr, sizeof(data->dst_v6));
	crc = zx279133_ipv6_crc32(crc, data->src_v6.s6_addr, sizeof(data->src_v6));
	put_unaligned(crc, (u32 *)(key + 7));
	crc = zx279133_ipv6_crc32(0, data->src_v6.s6_addr, sizeof(data->src_v6));
	crc = zx279133_ipv6_crc32(crc, data->dst_v6.s6_addr, sizeof(data->dst_v6));
	put_unaligned(crc, (u32 *)(key + 11));
	key[15] = ip_proto;
}

/*
 * The key the reply of an upstream flow is looked up with: the translated
 * tuple with source and destination exchanged.
 */
static void zx279133_fast_reply_key_build(u8 *key,
					  const struct zx279133_flow_spec *spec,
					  u16 vid)
{
	struct zx279133_flow_data reply = {};

	reply.tuple.src_addr = spec->xlate.dst_addr;
	reply.tuple.dst_addr = spec->xlate.src_addr;
	reply.tuple.src_port = spec->xlate.dst_port;
	reply.tuple.dst_port = spec->xlate.src_port;
	if (spec->ipv6) {
		reply.src_v6 = spec->xlate_dst_v6;
		reply.dst_v6 = spec->xlate_src_v6;
		zx279133_fast_key_build_v6(key, &reply, spec->ip_proto);
	} else {
		zx279133_fast_key_build(key, &reply.tuple, spec->ip_proto);
	}
	zx279133_fast_key_vid(key, vid);
}

/* The two callbacks describe opposite wire domains, not necessarily the
 * same VID. Match ingress(A) to egress(B) and egress(A) to ingress(B).
 */
static bool zx279133_flow_vlan_peer_matches(const struct zx279133_flow_data *data,
					   const struct zx279133_flow_data *peer,
					   bool wan_vid_key)
{
	return zx279133_vlan_egress_vid(data) ==
			(peer->vlan.tagged ? peer->vlan.vid : 0) &&
		(!wan_vid_key || zx279133_vlan_egress_vid(peer) ==
			(data->vlan.tagged ? data->vlan.vid : 0));
}

static void zx279133_fast_response_build(u8 *fast,
					 const struct zx279133_flow_spec *spec,
					 u16 ikey, u16 stat,
					 bool has_stat, bool pppoe, u8 wanid)
{
	const struct zx279133_flow_data *data = &spec->data;
	const struct zx279133_flow_tuple *xlate = &spec->xlate;
	enum zx279133_flow_port ingress = spec->ingress;
	int i;

	/* The response stores MAC addresses and IPv4 values least-significant
	 * byte first, exactly as np.ko's fast_hashinfo_set() emits them.
	 */
	/*
	 * mcode_intel.bin (np.ko:fast_hashinfo_set @ 0xa6ce4, PC 4544..4569):
	 * PON upstream fastpath flows encode 9-bit queue ((tcont_idx << 3) | qid)
	 * across fast[28] and fast[29] BIT(0) so traffic schedules onto the
	 * OMCI-assigned business T-CONT while preserving 3-bit SQM/PCP priority.
	 */
	memset(fast, 0, ZX279133_FAST_DATA_SIZE);
	{
		u16 qid9 = data->egress_queue & GENMASK(2, 0);

		if (spec->egress == ZX279133_FLOW_PORT_WAN && data->pon_tcont)
			qid9 |= ((u16)(data->pon_tcont & GENMASK(5, 0))) << 3;
		else if (spec->wifi_sqm_qos)
			/* SPR[16][24]=1 marks zfp-wmm SQM->WMM QoS on Wi-Fi egress only */
			qid9 |= BIT(8);
		fast[28] = qid9 & 0xff;
		fast[29] |= (qid9 >> 8) & BIT(0);
	}
	{
		u32 half_delta = (pppoe ? 4U : 0U) +
				 (spec->tun_4in6 ? 20U : 0U);

		put_unaligned(half_delta, (u32 *)(fast + 16));
	}
	put_unaligned(stat, (u16 *)(fast + 2));
	for (i = 0; i < ETH_ALEN; i++)
		fast[8 + i] = data->eth.h_dest[ETH_ALEN - 1 - i];

	put_unaligned(spec->gemport, (u16 *)(fast + 20));
	/* Bits 4:0 select the WANID entry that supplies the source MAC. */
	fast[23] = wanid;
	put_unaligned(ikey, (u16 *)(fast + 26));
	if (has_stat)
		fast[29] |= BIT(4);
	fast[30] = BIT(5) | BIT(4) | BIT(3);
	if (spec->multi_port ? (spec->egress != ZX279133_FLOW_PORT_WAN ||
				spec->wan_egress_ssch) :
			       (ingress == ZX279133_FLOW_PORT_LAN)) {
		/*
		 * PPU single-bit conditional MOVI (0x4d25 / 0x2525) is Active-Low:
		 * multi_port BIT(1): 0 = WAN/USCH (SPR[15]=0), 1 = LAN/SSCH; SR1010: 1 = LAN->WAN.
		 */
		fast[29] |= BIT(1);
	}
	/*
	 * np.ko fast_hashinfo_set(): action 1 at byte 30 [7:6] inserts an
	 * 802.1Q tag and byte 24 holds its TCI. Keep the OEM software response's
	 * abs(delta)/2 field too; its low bits are not part of the packed entry.
	 */
	zx279133_vlan_response(fast, &data->vlan);
	if (data->police_set)
		zx279133_meter_response_ext(fast, data->meter_bucket,
					    data->meter_flow_id);

	/* The OEM response has an eight-bit replacement, not a DSCP mask. */
	if (data->traffic_class_set) {
		fast[22] = data->traffic_class;
		fast[29] |= BIT(6);
	}

	if (spec->nat_users & ZX279133_WANID_USER_SNAT6) {
		put_unaligned(spec->nat66_dip_adj, (u32 *)(fast + 4));
		fast[29] |= BIT(7);
	} else if (spec->nat_users & ZX279133_WANID_USER_DNAT6) {
		put_unaligned(spec->nat66_dip_adj, (u32 *)(fast + 4));
		fast[30] |= BIT(0);
	} else if (!spec->ipv6) {
		if (xlate->src_addr != data->tuple.src_addr)
			fast[29] |= BIT(7);
		if (xlate->dst_addr != data->tuple.dst_addr) {
			zx279133_put_ipv4(fast + 4, xlate->dst_addr);
			fast[30] |= BIT(0);
		}
	}
	/*
	 * The port on the WAN side is always written, as np.ko does. Between
	 * two LAN ports either side may be translated, when one of them is a
	 * second WAN.
	 */
	if ((spec->multi_port ? (spec->egress == ZX279133_FLOW_PORT_WAN) :
				(ingress == ZX279133_FLOW_PORT_LAN)) ||
	    xlate->src_port != data->tuple.src_port) {
		put_unaligned(ntohs(xlate->src_port), (u16 *)fast);
		fast[30] |= BIT(1);
	}
	if (ingress == ZX279133_FLOW_PORT_WAN ||
	    xlate->dst_port != data->tuple.dst_port) {
		put_unaligned(ntohs(xlate->dst_port), (u16 *)(fast + 14));
		fast[30] |= BIT(2);
	}
}

static void zx279133_fast_multi_table_build(u32 *table, const u8 *fast,
					    const u8 *key, u32 age)
{
	u8 packed[18] = {};
	u8 *bytes = (u8 *)table;
	u32 tail;
	int i;

	/* fast_table_write() packs response bytes 17..31 around the age index. */
	for (i = 0; i < 14; i++) {
		packed[i] |= (fast[17 + i] & 0x3) << 6;
		packed[i + 1] |= fast[17 + i] >> 2;
	}
	tail = (u32)age << 8 | (fast[31] & 0x3) << 6 |
	       (u32)(fast[31] & ~0x3) << 24;
	packed[14] |= tail;
	packed[15] = tail >> 8;
	packed[16] = tail >> 16;
	packed[17] = tail >> 24;

	memset(table, 0, ZX279133_ZCAM_ENTRY_SIZE / 2);
	memcpy(bytes, packed + 3, 15);
	memcpy(bytes + 15, key, ZX279133_FAST_KEY_SIZE);
	bytes[31] = ZX279133_FAST_MULTI_FOOTER;
}

static void zx279133_fast_full_table_build(u32 *table, const u8 *fast,
					   const u8 *key, u32 age)
{
	u32 response[ZX279133_FAST_DATA_SIZE / sizeof(u32)];
	u8 packed[ZX279133_FAST_DATA_SIZE + 3] = {};
	u8 *bytes = (u8 *)table;
	u8 *response_bytes = (u8 *)response;
	unsigned int i;
	u32 tail;

	/* fast_table_write() applies this conversion and the 18-bit age prefix
	 * before its age-enabled SDT14 fallback.
	 */
	memcpy(response, fast, sizeof(response));
	swap(response[0], response[4]);
	response_bytes[26] = 0;
	response_bytes[27] &= 0xe0;
	for (i = 0; i < ZX279133_FAST_DATA_SIZE - 1; i++) {
		packed[i] |= (response_bytes[i] & 0x3) << 6;
		packed[i + 1] |= response_bytes[i] >> 2;
	}
	tail = (age & GENMASK(17, 0)) << 13 |
	       (response_bytes[31] & GENMASK(6, 0)) << 6;
	for (i = 0; i < sizeof(tail); i++)
		packed[31 + i] += tail >> (8 * i);
	memset(table, 0, ZX279133_ZCAM_ENTRY_SIZE);
	memcpy(bytes + 15, packed + 3, ZX279133_FAST_DATA_SIZE);
	memcpy(bytes + 47, key, ZX279133_FAST_KEY_SIZE);
	bytes[63] = ZX279133_FAST_FULL_FOOTER;
}

static void zx279133_flow_mangle_eth(const struct flow_action_entry *act,
				     struct ethhdr *eth)
{
	u8 *dest = (u8 *)eth + act->mangle.offset;
	const u8 *src = (const u8 *)&act->mangle.val;

	if (act->mangle.offset > 8)
		return;
	if (act->mangle.mask == 0xffff) {
		src += 2;
		dest += 2;
	}
	memcpy(dest, src, act->mangle.mask ? 2 : 4);
}

static int zx279133_flow_mangle_ports(const struct flow_action_entry *act,
				      struct zx279133_flow_tuple *tuple)
{
	u32 val = ntohl(act->mangle.val);

	switch (act->mangle.offset) {
	case 0:
		if (act->mangle.mask == ~htonl(0xffff))
			tuple->dst_port = cpu_to_be16(val);
		else
			tuple->src_port = cpu_to_be16(val >> 16);
		break;
	case 2:
		tuple->dst_port = cpu_to_be16(val);
		break;
	default:
		return -EOPNOTSUPP;
	}

	return 0;
}

static int zx279133_flow_mangle_ipv4(const struct flow_action_entry *act,
				     struct zx279133_flow_tuple *tuple)
{
	__be32 *addr;

	switch (act->mangle.offset) {
	case offsetof(struct iphdr, saddr):
		addr = &tuple->src_addr;
		break;
	case offsetof(struct iphdr, daddr):
		addr = &tuple->dst_addr;
		break;
	default:
		return -EOPNOTSUPP;
	}
	memcpy(addr, &act->mangle.val, sizeof(*addr));

	return 0;
}

static int zx279133_flow_mangle_ipv6(const struct flow_action_entry *act,
				     struct in6_addr *src_v6,
				     struct in6_addr *dst_v6)
{
	u8 *base;
	u32 cur;

	if (act->mangle.offset >= offsetof(struct ipv6hdr, saddr) &&
	    act->mangle.offset <= offsetof(struct ipv6hdr, saddr) + 12)
		base = src_v6->s6_addr +
		       (act->mangle.offset - offsetof(struct ipv6hdr, saddr));
	else if (act->mangle.offset >= offsetof(struct ipv6hdr, daddr) &&
		 act->mangle.offset <= offsetof(struct ipv6hdr, daddr) + 12)
		base = dst_v6->s6_addr +
		       (act->mangle.offset - offsetof(struct ipv6hdr, daddr));
	else
		return -EOPNOTSUPP;

	if (act->mangle.val & act->mangle.mask)
		return -EOPNOTSUPP;
	memcpy(&cur, base, sizeof(cur));
	cur = (cur & act->mangle.mask) | act->mangle.val;
	memcpy(base, &cur, sizeof(cur));
	return 0;
}

static u16 zx279133_ipv6_sum16(const struct in6_addr *addr)
{
	u32 sum = 0;
	int i;

	for (i = 0; i < 8; i++)
		sum += get_unaligned_be16(&addr->s6_addr[2 * i]);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return sum == 0xffff ? 0 : sum;
}

/*
 * Match np.ko fast_modifyinfo_nat66() + dslite_info_set():
 * SDT 0x14 (SNAT6) and SDT 0x15 (DNAT6) store [mask_lo, mask_hi,
 * pfx_lo, pfx_hi] for a <= /64 prefix, while fast[4..7] carries
 * prefoffset | (adjustment << 16) for one 16-bit halfword.
 * Arbitrary 128-bit IID rewrites (such as multi-host masq6) exceed this
 * hardware contract and fall back cleanly to nf_flow_table software NAT66.
 */
static int zx279133_nat66_encode(const struct in6_addr *orig,
				 const struct in6_addr *xlate,
				 u32 words[4], u32 *dip_adj,
				 struct netlink_ext_ack *extack)
{
	u32 mask_hi, mask_lo, pfx_hi, pfx_lo;
	int diff_idx = -1;
	u16 prefoffset;
	u16 adj_word;
	int i;

	for (i = 4; i < 8; i++) {
		if (get_unaligned_be16(&orig->s6_addr[2 * i]) ==
		    get_unaligned_be16(&xlate->s6_addr[2 * i]))
			continue;
		if (diff_idx >= 0) {
			NL_SET_ERR_MSG_MOD(extack,
				"NPPT NAT66 supports <= /64 prefix rewrite, not full 128-bit IID NAPT66");
			return -EOPNOTSUPP;
		}
		diff_idx = i;
	}

	if (READ_ONCE(nat66_require_csum_neutral) &&
	    zx279133_ipv6_sum16(orig) != zx279133_ipv6_sum16(xlate)) {
		NL_SET_ERR_MSG_MOD(extack,
			"NPPT NAT66 requires RFC 6296 checksum-neutral address rewrite");
		return -EOPNOTSUPP;
	}

	pfx_hi = get_unaligned_be32(&xlate->s6_addr[0]);
	pfx_lo = get_unaligned_be32(&xlate->s6_addr[4]);
	mask_hi = ~0U;

	if (diff_idx >= 0) {
		adj_word = get_unaligned_be16(&xlate->s6_addr[2 * diff_idx]);
		if (adj_word == 0xffff) {
			NL_SET_ERR_MSG_MOD(extack,
				"NPPT NAT66 adjustment word cannot be 0xffff");
			return -EOPNOTSUPP;
		}
		mask_lo = ~0U;
		prefoffset = 2 * diff_idx;
	} else if (get_unaligned_be16(&xlate->s6_addr[6]) != 0xffff) {
		mask_lo = 0xffff0000U;
		pfx_lo &= mask_lo;
		prefoffset = 6;
		adj_word = get_unaligned_be16(&xlate->s6_addr[6]);
	} else {
		mask_lo = ~0U;
		prefoffset = 0;
		adj_word = 0xffff;
		for (i = 4; i < 8; i++) {
			u16 cand = get_unaligned_be16(&xlate->s6_addr[2 * i]);

			if (cand != 0xffff) {
				prefoffset = 2 * i;
				adj_word = cand;
				break;
			}
		}
		if (adj_word == 0xffff) {
			NL_SET_ERR_MSG_MOD(extack,
				"NPPT NAT66 /64 address lacks a non-0xffff halfword");
			return -EOPNOTSUPP;
		}
	}

	words[0] = mask_lo;
	words[1] = mask_hi;
	words[2] = pfx_lo;
	words[3] = pfx_hi;
	*dip_adj = prefoffset | ((u32)adj_word << 16);
	return 0;
}

#define ZX279133_DSLITE_HL_HOPLIMIT	GENMASK(31, 24)
#define ZX279133_DSLITE_HL_FLOWLABEL	GENMASK(31, 12)
#define ZX279133_DSLITE_HL_TCLASS	GENMASK(11, 4)

/* np.ko dslite_info_set / dslite_table_print reverse 32-bit word layout. */
static inline void zx279133_encode_ipv6_words(const struct in6_addr *addr,
					      u32 words[4])
{
	words[3] = get_unaligned_be32(&addr->s6_addr[0]);
	words[2] = get_unaligned_be32(&addr->s6_addr[4]);
	words[1] = get_unaligned_be32(&addr->s6_addr[8]);
	words[0] = get_unaligned_be32(&addr->s6_addr[12]);
}

static inline void zx279133_decode_ipv6_words(const u32 words[4],
					      struct in6_addr *addr)
{
	put_unaligned_be32(words[3], &addr->s6_addr[0]);
	put_unaligned_be32(words[2], &addr->s6_addr[4]);
	put_unaligned_be32(words[1], &addr->s6_addr[8]);
	put_unaligned_be32(words[0], &addr->s6_addr[12]);
}

static inline void zx279133_encode_dslite_hl(u8 hoplimit, u8 tclass,
					     u32 flowlabel, u32 hl_words[2])
{
	hl_words[0] = FIELD_PREP(ZX279133_DSLITE_HL_HOPLIMIT, hoplimit);
	hl_words[1] = FIELD_PREP(ZX279133_DSLITE_HL_FLOWLABEL,
				 flowlabel & 0xfffffU) |
		      FIELD_PREP(ZX279133_DSLITE_HL_TCLASS, tclass);
}

static int
zx279133_flow_mangle_class(const struct flow_action_entry *act,
			   struct zx279133_flow_data *data, bool ipv6,
			   struct netlink_ext_ack *extack)
{
	u32 field = ipv6 ? 0x0ff00000 : 0x00ff0000;
	u32 val = ntohl(act->mangle.val);

	/* Do not silently clear ECN for a DSCP-only pedit. */
	if (act->mangle.mask != ~htonl(field) || (val & ~field)) {
		NL_SET_ERR_MSG_MOD(extack,
				   "NPPT requires a full eight-bit ToS/traffic-class rewrite");
		return -EOPNOTSUPP;
	}
	data->traffic_class = val >> (ipv6 ? 20 : 16);
	data->traffic_class_set = true;
	return 0;
}

static int zx279133_flow_vlan_push(const struct flow_action_entry *act,
				   struct zx279133_flow_data *data,
				   struct netlink_ext_ack *extack)
{
	if (data->vlan_push || act->vlan.proto != htons(ETH_P_8021Q) ||
	    act->vlan.vid >= VLAN_VID_MASK || act->vlan.prio > 7) {
		NL_SET_ERR_MSG_MOD(extack, "NPPT supports one 802.1Q egress tag");
		return -EOPNOTSUPP;
	}
	data->vlan_push = true;
	data->vlan_tci = act->vlan.vid | (act->vlan.prio << VLAN_PRIO_SHIFT);
	if (zx279133_vlan_edit(&data->vlan, ZX_VLAN_PUSH, data->vlan_tci,
			       be16_to_cpu(act->vlan.proto)))
		return -EOPNOTSUPP;
	return 0;
}

/*
 * Returns true if @dev is a DSA user port in a VLAN-filtering bridge whose
 * switch preserves inner C-VLAN tags toward the CPU port
 * (!ds->untag_vlan_aware_bridge_pvid). Reports the bridge VLAN protocol and
 * port PVID (0 if unset). Caller holds rcu_read_lock().
 */
static bool zx279133_dsa_bridge_vlan_info(struct net_device *dev,
					  u16 *pvid, u16 *proto)
{
#if IS_REACHABLE(CONFIG_NET_DSA)
	struct net_device *br;
	struct dsa_port *dp;
	u16 br_proto = ETH_P_8021Q;
	u16 port_pvid = 0;

	if (!dev || !dsa_user_dev_check(dev) || !netif_is_bridge_port(dev))
		return false;
	dp = dsa_port_from_netdev(dev);
	if (IS_ERR(dp) || !dp->ds || dp->ds->untag_vlan_aware_bridge_pvid)
		return false;
	br = netdev_master_upper_dev_get_rcu(dev);
	if (!br || !netif_is_bridge_master(br) || !br_vlan_enabled(br))
		return false;
	if (br_vlan_get_proto(br, &br_proto))
		br_proto = 0;
	if (br_vlan_get_pvid_rcu(dev, &port_pvid))
		port_pvid = 0;
	*pvid = port_pvid;
	*proto = br_proto;
	return true;
#else
	return false;
#endif
}

static int
zx279133_flow_parse(struct zx279133_flow_offload *offload,
		    struct net_device *bind_dev, struct flow_cls_offload *f,
		    struct zx279133_flow_spec *spec)
{
	struct zx279133_flow_data *data = &spec->data;
	struct zx279133_flow_tuple *xlate = &spec->xlate;
	enum zx279133_flow_port *ingress = &spec->ingress;
	enum zx279133_flow_port *egress = &spec->egress;
	u16 *gemport = &spec->gemport;
	u16 *pppoe_sid = &spec->pppoe_sid;
	u8 *ip_proto = &spec->ip_proto;
	bool *ipv6 = &spec->ipv6;
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct flow_match_ipv4_addrs addrs;
	struct flow_match_ipv6_addrs addrs6;
	struct flow_match_control control;
	struct flow_match_basic basic;
	struct flow_match_ports ports;
	struct flow_match_meta meta;
	struct flow_match_tcp tcp;
	struct flow_action_entry *act;
	struct net_device *idev;
	struct net_device *odev = NULL;
	bool v6_vlan_ok = zx279133_ipv6_vlan_enabled(offload->np);
	bool vlan_inner_ipv4 = false;
	bool vlan_inner_ipv6 = false;
	bool nat66_rewrite = false;
	bool in_dsa_vf = false;
	bool out_dsa_vf = false;
	u16 in_dsa_pvid = 0, in_dsa_proto = 0;
	u16 out_dsa_pvid = 0, out_dsa_proto = 0;
	u16 igemport;
	int i, ret;
	const u64 supported_keys = BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
		BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
		BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
		BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |
		BIT_ULL(FLOW_DISSECTOR_KEY_PORTS) |
		BIT_ULL(FLOW_DISSECTOR_KEY_TCP) |
		BIT_ULL(FLOW_DISSECTOR_KEY_META) |
		BIT_ULL(FLOW_DISSECTOR_KEY_VLAN);

	/* Normalize exact VID policy first; do not equate SDT0 with a VID key. */
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CVLAN)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT stacked VLAN classification is unsupported");
		return -EOPNOTSUPP;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_VLAN)) {
		struct flow_match_vlan vlan;

		flow_rule_match_vlan(rule, &vlan);
		ret = zx279133_vlan_match(&data->vlan, true, vlan.key->vlan_id,
					  vlan.mask->vlan_id);
		if (ret)
			return ret;
		if (!zx279133_vlan_enabled(offload->np) || !data->vlan.vid ||
		    vlan.mask->vlan_priority || vlan.mask->vlan_dei ||
		    vlan.mask->vlan_tpid != htons(0xffff) ||
		    vlan.key->vlan_tpid != htons(ETH_P_8021Q) ||
		    (vlan.mask->vlan_eth_type &&
		     (vlan.mask->vlan_eth_type != htons(0xffff) ||
		      (vlan.key->vlan_eth_type != htons(ETH_P_IP) &&
		       !(v6_vlan_ok && vlan.key->vlan_eth_type == htons(ETH_P_IPV6)) &&
		       vlan.key->vlan_eth_type != htons(ETH_P_PPP_SES))))) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT VLAN offload requires active VID keys, exact nonzero VID and no PCP/DEI match");
			return -EOPNOTSUPP;
		}
		vlan_inner_ipv4 = vlan.mask->vlan_eth_type == htons(0xffff) &&
				  (vlan.key->vlan_eth_type == htons(ETH_P_IP) ||
				   vlan.key->vlan_eth_type == htons(ETH_P_PPP_SES));
		vlan_inner_ipv6 = v6_vlan_ok &&
				  vlan.mask->vlan_eth_type == htons(0xffff) &&
				  (vlan.key->vlan_eth_type == htons(ETH_P_IPV6) ||
				   vlan.key->vlan_eth_type == htons(ETH_P_PPP_SES));
	}
	if (rule->match.dissector->used_keys & ~supported_keys) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported NPPT match key");
		return -EOPNOTSUPP;
	}
	if (f->common.chain_index) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT supports only chain zero");
		return -EOPNOTSUPP;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_TCP)) {
		flow_rule_match_tcp(rule, &tcp);
		/* The fast path excludes FIN/RST; it cannot classify TCP flags. */
		if (tcp.key->flags ||
		    tcp.mask->flags != cpu_to_be16(be32_to_cpu(TCP_FLAG_RST |
							    TCP_FLAG_FIN) >> 16)) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported NPPT TCP flag match");
			return -EOPNOTSUPP;
		}
	}

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS) &&
	     !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "incomplete IP/transport match");
		return -EOPNOTSUPP;
	}

	spec->multi_port = zx279133_multi_port_enabled(offload->np);
	idev = bind_dev;
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META)) {
		flow_rule_match_meta(rule, &meta);
		rcu_read_lock();
		idev = dev_get_by_index_rcu(dev_net(bind_dev),
					    meta.key->ingress_ifindex);
		*ingress = zte_nppt_dev_vlan_port(offload->np, idev,
						  data->vlan.tagged ?
						  data->vlan.vid : 0,
						  &igemport);
		if (!spec->multi_port && !data->vlan.tagged)
			in_dsa_vf = zx279133_dsa_bridge_vlan_info(idev,
								  &in_dsa_pvid,
								  &in_dsa_proto);
		rcu_read_unlock();
	} else {
		*ingress = zte_nppt_dev_vlan_port(offload->np, idev,
						  data->vlan.tagged ?
						  data->vlan.vid : 0,
						  &igemport);
		if (!spec->multi_port && !data->vlan.tagged) {
			rcu_read_lock();
			in_dsa_vf = zx279133_dsa_bridge_vlan_info(idev,
								  &in_dsa_pvid,
								  &in_dsa_proto);
			rcu_read_unlock();
		}
	}
	if (*ingress == ZX279133_FLOW_PORT_NONE) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported ingress device");
		return -EOPNOTSUPP;
	}

	flow_rule_match_control(rule, &control);
	if (flow_rule_has_control_flags(control.mask->flags, f->common.extack))
		return -EOPNOTSUPP;
	switch (control.key->addr_type) {
	case FLOW_DISSECTOR_KEY_IPV4_ADDRS:
		*ipv6 = false;
		break;
	case FLOW_DISSECTOR_KEY_IPV6_ADDRS:
		*ipv6 = true;
		break;
	default:
		NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported address family");
		return -EOPNOTSUPP;
	}

	flow_rule_match_basic(rule, &basic);
	if ((basic.key->n_proto != htons(*ipv6 ? ETH_P_IPV6 : ETH_P_IP) &&
	     !(data->vlan.tagged &&
	       ((*ipv6 && vlan_inner_ipv6) || (!*ipv6 && vlan_inner_ipv4)) &&
	       basic.key->n_proto == htons(ETH_P_8021Q))) ||
	    basic.mask->n_proto != htons(0xffff) ||
	    basic.mask->ip_proto != 0xff ||
	    (basic.key->ip_proto != IPPROTO_TCP &&
	     basic.key->ip_proto != IPPROTO_UDP)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "only exact IPv4/IPv6 TCP/UDP");
		return -EOPNOTSUPP;
	}
	*ip_proto = basic.key->ip_proto;

	if (*ipv6) {
		flow_rule_match_ipv6_addrs(rule, &addrs6);
		if (memchr_inv(&addrs6.mask->src, 0xff,
			       sizeof(addrs6.mask->src)) ||
		    memchr_inv(&addrs6.mask->dst, 0xff,
			       sizeof(addrs6.mask->dst))) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "IPv6 address masks must be exact");
			return -EOPNOTSUPP;
		}
		data->src_v6 = addrs6.key->src;
		data->dst_v6 = addrs6.key->dst;
		spec->xlate_src_v6 = data->src_v6;
		spec->xlate_dst_v6 = data->dst_v6;
	} else {
		flow_rule_match_ipv4_addrs(rule, &addrs);
		if (addrs.mask->src != htonl(~0U) ||
		    addrs.mask->dst != htonl(~0U)) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "IPv4 address masks must be exact");
			return -EOPNOTSUPP;
		}
		data->tuple.src_addr = addrs.key->src;
		data->tuple.dst_addr = addrs.key->dst;
	}

	flow_rule_match_ports(rule, &ports);
	if (ports.mask->src != htons(0xffff) ||
	    ports.mask->dst != htons(0xffff)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "transport port masks must be exact");
		return -EOPNOTSUPP;
	}
	data->tuple.src_port = ports.key->src;
	data->tuple.dst_port = ports.key->dst;
	*xlate = data->tuple;

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MANGLE:
			if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_ETH)
				zx279133_flow_mangle_eth(act, &data->eth);
			break;
		case FLOW_ACTION_REDIRECT:
			odev = act->dev;
			break;
		case FLOW_ACTION_CSUM:
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			if (*pppoe_sid || !act->pppoe.sid) {
				NL_SET_ERR_MSG_MOD(f->common.extack, "invalid PPPoE push action");
				return -EOPNOTSUPP;
			}
			*pppoe_sid = act->pppoe.sid;
			break;
		case FLOW_ACTION_TUNNEL_ENCAP:
			if (*ipv6 || spec->tun_4in6 || !act->tunnel ||
			    !(act->tunnel->mode & IP_TUNNEL_INFO_TX) ||
			    ip_tunnel_info_af(act->tunnel) != AF_INET6 ||
			    act->tunnel->options_len ||
			    !ip_tunnel_flags_empty(act->tunnel->key.tun_flags) ||
			    ipv6_addr_any(&act->tunnel->key.u.ipv6.src) ||
			    ipv6_addr_any(&act->tunnel->key.u.ipv6.dst) ||
			    !zx279133_tun_4in6_enabled(offload->np)) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
					"NPPT tunnel encap supports fixed 40B IPv4-in-IPv6 only");
				return -EOPNOTSUPP;
			}
			zx279133_encode_ipv6_words(&act->tunnel->key.u.ipv6.src,
						   spec->tun_sipv6);
			zx279133_encode_ipv6_words(&act->tunnel->key.u.ipv6.dst,
						   spec->tun_dipv6);
			zx279133_encode_dslite_hl(act->tunnel->key.ttl ?: 64,
						  act->tunnel->key.tos,
						  READ_ONCE(tun_4in6_preserve_flowlabel) ?
						  (be32_to_cpu(act->tunnel->key.label) &
						   0xfffffU) : 0U,
						  spec->tun_hl);
			spec->tun_4in6 = ZX279133_WANID_4IN6_ENCAP;
			spec->nat_users |= ZX279133_WANID_USER_4IN6;
			break;
		case FLOW_ACTION_TUNNEL_DECAP:
			if (*ipv6 || spec->tun_4in6 ||
			    !zx279133_tun_4in6_enabled(offload->np)) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
					"NPPT tunnel decap supports IPv4-in-IPv6 only");
				return -EOPNOTSUPP;
			}
			spec->tun_4in6 = ZX279133_WANID_4IN6_DECAP;
			spec->nat_users |= ZX279133_WANID_USER_4IN6;
			break;
		case FLOW_ACTION_VLAN_PUSH:
			ret = zx279133_flow_vlan_push(act, data, f->common.extack);
			if (ret)
				return ret;
			break;
		case FLOW_ACTION_VLAN_POP:
			if (!zx279133_vlan_enabled(offload->np))
				return -EOPNOTSUPP;
			ret = zx279133_vlan_edit(&data->vlan, ZX_VLAN_POP, 0, 0);
			if (ret)
				return ret;
			break;
		case FLOW_ACTION_VLAN_MANGLE:
			if (!zx279133_vlan_enabled(offload->np) ||
			    act->vlan.vid >= VLAN_VID_MASK || act->vlan.prio > 7)
				return -EOPNOTSUPP;
			ret = zx279133_vlan_edit(&data->vlan, ZX_VLAN_REPLACE,
				act->vlan.vid | (act->vlan.prio << VLAN_PRIO_SHIFT),
				be16_to_cpu(act->vlan.proto));
			if (ret)
				return ret;
			data->vlan_push = true;
			data->vlan_tci = data->vlan.tci;
			break;
		case FLOW_ACTION_POLICE:
			if (!zte_nppt_sqm_enabled(offload->np) &&
			    ((spec->multi_port && !READ_ONCE(multi_port_queues)) ||
			     !READ_ONCE(experimental_police) ||
			     (act->hw_index & 0xffff0000U) == 0x53510000U ||
			     (act->hw_index & 0xffff0000U) == 0x53520000U)) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
						   "NPPT SQM/police is disabled while SQM is off");
				return -EOPNOTSUPP;
			}
			if (data->police_set || act->police.rate_pkt_ps ||
			    act->police.peakrate_bytes_ps || act->police.avrate ||
			    act->police.overhead ||
			    (act->police.mtu && act->police.mtu < U16_MAX) ||
			    act->police.burst_pkt ||
			    act->police.exceed.act_id != FLOW_ACTION_DROP ||
			    act->police.notexceed.act_id != FLOW_ACTION_PIPE) {
				NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT experimental police supports byte rate drop/pipe only");
				return -EOPNOTSUPP;
			}
			if ((act->hw_index & 0xffff0000U) == 0x53510000U ||
			    (act->hw_index & 0xffff0000U) == 0x53520000U)
				ret = zx279133_mac_police_tokens(
					act->police.rate_bytes_ps, 0,
					police_unit_bps, police_burst_unit,
					&data->police);
			else
				ret = zx279133_police_tokens(
					act->police.rate_bytes_ps,
					act->police.burst, police_unit_bps,
					police_burst_unit, &data->police);
			if (ret) {
				NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT police rate/burst cannot be represented");
				return ret;
			}
			data->police_index = act->hw_index;
			data->police_set = true;
			break;
		case FLOW_ACTION_PRIORITY:
			if (data->egress_queue_set || act->priority > 7) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
						   "NPPT egress queue priority must be 0..7");
				return -EOPNOTSUPP;
			}
			if (zte_nppt_qos_split_enabled(offload->np)) {
				data->egress_queue = act->priority;
				data->prio_explicit = true;
				data->egress_queue_set = true;
			}
			break;
		default:
			NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported flow action");
			return -EOPNOTSUPP;
		}
	}

	/* TCP/UDP flowtable callbacks arrive as independent direction rules. */
	if (!data->egress_queue_set) {
		u8 qmask = zte_nppt_qos_default_qmask(offload->np);

		data->egress_queue = zx279133_sqm_queue(data, *ipv6, *ip_proto,
							qmask);
		data->egress_queue_set = true;
	}

	if (!odev || !is_valid_ether_addr(data->eth.h_source) ||
	    !is_valid_ether_addr(data->eth.h_dest)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "missing redirect or Ethernet rewrite");
		return -EOPNOTSUPP;
	}
	/*
	 * When L3 terminates directly on a VLAN-filtering bridge (no br.VID
	 * upper) or another caller omits the switchdev ingress VLAN, an
	 * external DSA switch with !untag_vlan_aware_bridge_pvid still carries
	 * the port's PVID C-VLAN tag on the CPU trunk in both directions.
	 */
	if (!spec->multi_port && in_dsa_vf) {
		if (in_dsa_proto != ETH_P_8021Q || !in_dsa_pvid ||
		    in_dsa_pvid >= VLAN_VID_MASK ||
		    !zx279133_vlan_enabled(offload->np) ||
		    (*ipv6 && !v6_vlan_ok)) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT DSA bridge VLAN ingress requires 802.1Q PVID and active VID keys");
			return -EOPNOTSUPP;
		}
		data->vlan.tagged = true;
		data->vlan.vid = in_dsa_pvid;
		if (data->vlan.edit == ZX_VLAN_KEEP) {
			data->vlan.edit = ZX_VLAN_POP;
		} else if (data->vlan.edit == ZX_VLAN_PUSH) {
			data->vlan.edit = ZX_VLAN_REPLACE;
		} else {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"unsupported NPPT DSA bridge VLAN ingress edit");
			return -EOPNOTSUPP;
		}
	}
	if (!spec->multi_port && !data->vlan_push) {
		rcu_read_lock();
		out_dsa_vf = zx279133_dsa_bridge_vlan_info(odev, &out_dsa_pvid,
							   &out_dsa_proto);
		rcu_read_unlock();
		if (out_dsa_vf) {
			if (out_dsa_proto != ETH_P_8021Q || !out_dsa_pvid ||
			    out_dsa_pvid >= VLAN_VID_MASK ||
			    !zx279133_vlan_enabled(offload->np) ||
			    (*ipv6 && !v6_vlan_ok)) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
					"NPPT DSA bridge VLAN egress requires 802.1Q PVID and active VID keys");
				return -EOPNOTSUPP;
			}
			ret = zx279133_vlan_edit(&data->vlan, ZX_VLAN_PUSH,
						 out_dsa_pvid, ETH_P_8021Q);
			if (ret) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
					"unsupported NPPT DSA bridge VLAN egress edit");
				return ret;
			}
			data->vlan_push = true;
			data->vlan_tci = out_dsa_pvid;
		}
	}
	if (f->mtu) {
		spec->egress_mtu = clamp_t(u32, f->mtu, 576U, 1996U);
	} else {
		u32 dev_mtu = READ_ONCE(odev->mtu);
		u32 encap_hlen = (*pppoe_sid ? PPPOE_SES_HLEN : 0U) +
				 (spec->tun_4in6 == ZX279133_WANID_4IN6_ENCAP ?
				  sizeof(struct ipv6hdr) : 0U);
		u32 l3_mtu = dev_mtu > encap_hlen ? dev_mtu - encap_hlen : ETH_MIN_MTU;
		spec->egress_mtu = clamp_t(u32, l3_mtu, 576U, 1996U);
	}
	/*
	 * Besides LAN <-> WAN, a flow may be routed between two LAN ports,
	 * as when one of them serves as a second WAN.
	 */
	{
		u16 host_egress_vid = zx279133_vlan_egress_vid(data);
		u16 pon_wire_vid = 0;
		int pon_rc = 0;

		*egress = zte_nppt_dev_vlan_port_pon_vid(
			offload->np, odev, host_egress_vid,
			data->vlan_push ?
				((data->vlan_tci & VLAN_PRIO_MASK) >>
				 VLAN_PRIO_SHIFT) :
				0,
			gemport, &data->pon_tcont, &pon_wire_vid, &pon_rc);
		if (*egress == ZX279133_FLOW_PORT_WAN &&
		    data->pon_tcont == ZX279133_PON_TCONT_SSCH_WAN) {
			spec->wan_egress_ssch = true;
			data->pon_tcont = 0;
		}
		if (*egress == ZX279133_FLOW_PORT_WAN && !pon_rc &&
		    pon_wire_vid) {
			if (!zx279133_vlan_enabled(offload->np) ||
			    (*ipv6 ? !v6_vlan_ok :
			     !zx279133_wan_vlan_enabled(offload->np))) {
				NL_SET_ERR_MSG_MOD(f->common.extack,
					"NPPT PON OMCI VLAN translation requires active VID keys");
				return -EOPNOTSUPP;
			}
			if (data->vlan.edit == ZX_VLAN_KEEP &&
			    !data->vlan.tagged) {
				data->vlan.edit = ZX_VLAN_PUSH;
				data->vlan.tci = pon_wire_vid;
			} else if (data->vlan.edit == ZX_VLAN_POP ||
				   (data->vlan.edit == ZX_VLAN_KEEP &&
				    data->vlan.tagged)) {
				data->vlan.edit = ZX_VLAN_REPLACE;
				data->vlan.tci = pon_wire_vid;
			} else {
				data->vlan.tci =
					(data->vlan.tci & ~VLAN_VID_MASK) |
					pon_wire_vid;
			}
			data->vlan_push = true;
			data->vlan_tci = data->vlan.tci;
			spec->pon_host_vid = host_egress_vid;
			spec->pon_wire_vid = pon_wire_vid;
		}
		if (*egress == ZX279133_FLOW_PORT_WAN && pon_rc == -EAGAIN) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "waiting for PON XGEM datapath readiness");
			return -EAGAIN;
		}
		if (*egress == ZX279133_FLOW_PORT_NONE || pon_rc ||
		    ((*egress == ZX279133_FLOW_PORT_LAN ||
		      spec->wan_egress_ssch) && !*gemport) ||
		    (*ingress == ZX279133_FLOW_PORT_WAN &&
		     *egress == ZX279133_FLOW_PORT_WAN) ||
		    (spec->multi_port && *ingress == ZX279133_FLOW_PORT_LAN &&
		     *egress == ZX279133_FLOW_PORT_LAN && igemport == *gemport &&
		     !data->vlan.tagged && !data->vlan_push)) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "unsupported egress or WAN-to-WAN path");
			return -EOPNOTSUPP;
		}
		/*
		 * zfp-wmm: single-pass multi_port L3 Wi-Fi egress carries SQM hw_q
		 * in SPR[16][18:16] and valid marker in SPR[16][24] (fast[29] BIT(0)).
		 * Strictly gated off for wired LAN, PON WAN, and non-multi_port boards.
		 */
		spec->wifi_sqm_qos = spec->multi_port &&
				     (*egress == ZX279133_FLOW_PORT_LAN ||
				      spec->wan_egress_ssch) &&
				     *gemport >= 16U && *gemport <= 46U &&
				     zte_nppt_qos_split_enabled(offload->np);
	}
	if (*pppoe_sid && *ingress != ZX279133_FLOW_PORT_LAN) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "PPPoE push requires LAN ingress");
		return -EOPNOTSUPP;
	}
	if (spec->tun_4in6 == ZX279133_WANID_4IN6_ENCAP &&
	    (*ingress != ZX279133_FLOW_PORT_LAN ||
	     *egress != ZX279133_FLOW_PORT_WAN)) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT 4in6 encap requires LAN-to-WAN path");
		return -EOPNOTSUPP;
	}
	if (spec->tun_4in6 == ZX279133_WANID_4IN6_DECAP &&
	    (*ingress != ZX279133_FLOW_PORT_WAN ||
	     *egress != ZX279133_FLOW_PORT_LAN)) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT 4in6 decap requires WAN-to-LAN path");
		return -EOPNOTSUPP;
	}
	if (data->vlan.tagged &&
	    ((*ipv6 && !v6_vlan_ok) ||
	     (*ingress == *egress &&
	      !(spec->multi_port && *ingress == ZX279133_FLOW_PORT_LAN)) ||
	     (*ingress == ZX279133_FLOW_PORT_WAN &&
	      !zx279133_wan_vlan_enabled(offload->np)))) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
			"NPPT VLAN ingress requires active VID keys and supported routing path");
		return -EOPNOTSUPP;
	}
	if (data->vlan_push &&
	    (*egress != ZX279133_FLOW_PORT_WAN ||
	     *ingress != ZX279133_FLOW_PORT_LAN) &&
	    !(zx279133_vlan_enabled(offload->np) &&
	      (!*ipv6 || v6_vlan_ok) &&
	      ((*ingress == ZX279133_FLOW_PORT_WAN &&
		*egress == ZX279133_FLOW_PORT_LAN) ||
	       (spec->multi_port && *ingress == ZX279133_FLOW_PORT_LAN &&
		*egress == ZX279133_FLOW_PORT_LAN)) &&
	      (data->vlan_tci & VLAN_VID_MASK))) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT VLAN push requires supported routing path");
		return -EOPNOTSUPP;
	}

	flow_action_for_each(i, act, &rule->action) {
		if (act->id != FLOW_ACTION_MANGLE)
			continue;
		switch (act->mangle.htype) {
		case FLOW_ACT_MANGLE_HDR_TYPE_ETH:
			ret = 0;
			break;
		case FLOW_ACT_MANGLE_HDR_TYPE_IP4:
			if (*ipv6)
				ret = -EOPNOTSUPP;
			else if (!act->mangle.offset)
				ret = zx279133_flow_mangle_class(act, data, false,
								 f->common.extack);
			else
				ret = zx279133_flow_mangle_ipv4(act, xlate);
			break;
		case FLOW_ACT_MANGLE_HDR_TYPE_IP6:
			if (*ipv6 && act->mangle.offset >= 8 &&
			    act->mangle.offset <= 36 &&
			    !(act->mangle.offset & 3)) {
				if (nat66_trace)
					pr_info("zx279133-nat66: cookie=%#llx offset=%u mask=%#x value=%#x\n",
						(unsigned long long)f->cookie,
						act->mangle.offset, act->mangle.mask,
						act->mangle.val);
				ret = zx279133_flow_mangle_ipv6(act,
								&spec->xlate_src_v6,
								&spec->xlate_dst_v6);
				nat66_rewrite = true;
				break;
			}
			ret = *ipv6 && !act->mangle.offset ?
				zx279133_flow_mangle_class(act, data, true,
							   f->common.extack) :
				-EOPNOTSUPP;
			break;
		case FLOW_ACT_MANGLE_HDR_TYPE_TCP:
		case FLOW_ACT_MANGLE_HDR_TYPE_UDP:
			ret = zx279133_flow_mangle_ports(act, xlate);
			break;
		default:
			ret = -EOPNOTSUPP;
		}
		if (ret) {
			NL_SET_ERR_MSG_WEAK_MOD(f->common.extack, "unsupported header rewrite");
			return ret;
		}
	}

	if (!*ipv6 && xlate->src_addr != data->tuple.src_addr) {
		if (*ingress != ZX279133_FLOW_PORT_LAN || !xlate->src_addr ||
		    ipv4_is_zeronet(xlate->src_addr) ||
		    ipv4_is_loopback(xlate->src_addr) ||
		    ipv4_is_multicast(xlate->src_addr) ||
		    ipv4_is_lbcast(xlate->src_addr)) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT IPv4 SNAT requires a valid unicast source address on LAN ingress");
			return -EOPNOTSUPP;
		}
		spec->nat_users |= ZX279133_WANID_USER_SNAT;
	}

	if (nat66_rewrite) {
		bool snat6 = !ipv6_addr_equal(&data->src_v6, &spec->xlate_src_v6);
		bool dnat6 = !ipv6_addr_equal(&data->dst_v6, &spec->xlate_dst_v6);
		struct zte_nppt_info info;

		if (!snat6 && !dnat6)
			return 0;
		if (!READ_ONCE(experimental_nat66)) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT NAT66 offload is disabled; set experimental_nat66=1 to enable");
			return -EOPNOTSUPP;
		}
		zte_nppt_get_info(offload->np, &info);
		if (!(info.capabilities & ZTE_NPPT_CAP_NAT66_PREFIX)) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT supplier does not advertise NAT66 prefix support");
			return -EOPNOTSUPP;
		}
		if (snat6 && dnat6) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT cannot rewrite both IPv6 source and destination in one rule");
			return -EOPNOTSUPP;
		}
		ret = zx279133_nat66_encode(snat6 ? &data->src_v6 : &data->dst_v6,
					    snat6 ? &spec->xlate_src_v6 :
						    &spec->xlate_dst_v6,
					    spec->nat66_words,
					    &spec->nat66_dip_adj,
					    f->common.extack);
		if (ret)
			return ret;
		spec->nat_users |= snat6 ? ZX279133_WANID_USER_SNAT6 :
					   ZX279133_WANID_USER_DNAT6;
	}

	return 0;
}

static int zx279133_flow_peer_validate(const struct zx279133_flow_entry *peer,
				       const struct flow_block *fblock,
				       bool flowtable,
				       struct netlink_ext_ack *extack)
{
	if (!peer || peer->retired) {
		NL_SET_ERR_MSG_MOD(extack, "waiting for upstream NPPT peer");
		return -EAGAIN;
	}
	if (peer->stale) {
		NL_SET_ERR_MSG_MOD(extack, "upstream NPPT peer awaits failed-delete recovery");
		return -EIO;
	}
	/* TC's two ingress qdiscs have different blocks. Preserve that supported
	 * manual rule path, but never borrow a peer from another flowtable or
	 * across the TC/flowtable boundary.
	 */
	if (peer->refused || peer->flowtable != flowtable ||
	    (flowtable && peer->fblock != fblock)) {
		NL_SET_ERR_MSG_MOD(extack, "NPPT peer is refused or belongs to another flow block");
		return -EOPNOTSUPP;
	}
	return 0;
}

static bool zx279133_flow_key_exists(struct zx279133_flow_offload *offload,
				     const u8 *key)
{
	return rhashtable_lookup_fast(&offload->key_flows, key,
				      zx279133_flow_key_ht_params);
}

static bool zx279133_flow_spec_equal(const struct zx279133_flow_spec *a,
				     const struct zx279133_flow_spec *b)
{
	return !memcmp(&a->data.eth, &b->data.eth, sizeof(a->data.eth)) &&
	       !memcmp(&a->data.tuple, &b->data.tuple, sizeof(a->data.tuple)) &&
	       !memcmp(&a->data.src_v6, &b->data.src_v6, sizeof(a->data.src_v6)) &&
	       !memcmp(&a->data.dst_v6, &b->data.dst_v6, sizeof(a->data.dst_v6)) &&
	       a->data.police_set == b->data.police_set &&
	       a->data.police_index == b->data.police_index &&
	       a->data.police.cir == b->data.police.cir &&
	       a->data.police.cbs == b->data.police.cbs &&
	       a->data.vlan.vid == b->data.vlan.vid &&
	       a->data.vlan.tagged == b->data.vlan.tagged &&
	       a->data.vlan.edit == b->data.vlan.edit &&
	       a->data.vlan.tci == b->data.vlan.tci &&
	       a->data.vlan_tci == b->data.vlan_tci &&
	       a->data.vlan_push == b->data.vlan_push &&
	       a->data.traffic_class == b->data.traffic_class &&
	       a->data.traffic_class_set == b->data.traffic_class_set &&
	       a->data.egress_queue == b->data.egress_queue &&
	       a->data.prio_explicit == b->data.prio_explicit &&
	       a->data.pon_tcont == b->data.pon_tcont &&
	       a->data.egress_queue_set == b->data.egress_queue_set &&
	       !memcmp(&a->xlate, &b->xlate, sizeof(a->xlate)) &&
	       !memcmp(&a->xlate_src_v6, &b->xlate_src_v6, sizeof(a->xlate_src_v6)) &&
	       !memcmp(&a->xlate_dst_v6, &b->xlate_dst_v6, sizeof(a->xlate_dst_v6)) &&
	       !memcmp(a->nat66_words, b->nat66_words, sizeof(a->nat66_words)) &&
	       a->nat66_dip_adj == b->nat66_dip_adj &&
	       !memcmp(a->tun_sipv6, b->tun_sipv6, sizeof(a->tun_sipv6)) &&
	       !memcmp(a->tun_dipv6, b->tun_dipv6, sizeof(a->tun_dipv6)) &&
	       !memcmp(a->tun_hl, b->tun_hl, sizeof(a->tun_hl)) &&
	       a->egress_mtu == b->egress_mtu &&
	       a->tun_4in6 == b->tun_4in6 &&
	       a->nat_users == b->nat_users &&
	       a->ingress == b->ingress && a->egress == b->egress &&
	       a->gemport == b->gemport && a->pppoe_sid == b->pppoe_sid &&
	       a->pon_host_vid == b->pon_host_vid &&
	       a->pon_wire_vid == b->pon_wire_vid &&
	       a->ip_proto == b->ip_proto && a->ipv6 == b->ipv6 &&
	       a->multi_port == b->multi_port &&
	       a->wan_egress_ssch == b->wan_egress_ssch &&
	       a->wifi_sqm_qos == b->wifi_sqm_qos;
}

/*
 * A flow counter adds up the frame on the WAN side, from the MAC header
 * through the FCS, with the PPPoE header of a session: IP + 18, or IP + 26,
 * measured in both directions. nf_flow_table, like conntrack and the devices
 * it passes the counts on to, counts the IP packet.
 */
static u64 zx279133_flow_ip_bytes(const struct zx279133_flow_entry *entry,
				  u64 packets, u64 bytes)
{
	u64 frame = ETH_HLEN + ETH_FCS_LEN;

	if (entry->pppoe)
		frame += PPPOE_SES_HLEN;
	if (entry->tun_4in6)
		frame += sizeof(struct ipv6hdr);
	if (entry->wan_vlan)
		frame += VLAN_HLEN;
	frame *= packets;

	return bytes > frame ? bytes - frame : 0;
}

#include "zx279133-shared-stats.h"

/* Baselines advance only after a successful read; also used after invalidation. */
static int zx279133_flow_counter_collect(struct zx279133_flow_offload *offload,
					 struct zx279133_flow_entry *entry,
					 struct flow_stats *stats, bool final)
{
	u64 packets = entry->packets, bytes = entry->bytes;
	int ret;

	if (entry->stat_group)
		return zx279133_stat_group_collect(offload, entry, stats, final);
	if (entry->has_stat) {
		ret = zte_nppt_stats_read(offload->np, entry->stat, &packets, &bytes);
		if (ret)
			return ret;
	}
	/* A reset must not turn a smaller counter into an unsigned huge delta. */
	if (packets < entry->packets || bytes < entry->bytes)
		return -EIO;
	if (packets != entry->packets || bytes != entry->bytes)
		entry->lastused = jiffies;
	flow_stats_update(stats,
			  zx279133_flow_ip_bytes(entry, packets - entry->packets,
						 bytes - entry->bytes),
			  packets - entry->packets, 0, entry->lastused,
			  FLOW_ACTION_HW_STATS_DELAYED);
	entry->packets = packets;
	entry->bytes = bytes;
	return 0;
}

static int zx279133_flow_entry_remove(struct zx279133_flow_offload *offload,
				      struct zx279133_flow_entry *entry,
				      unsigned long cookie,
				      struct flow_stats *stats, bool retire);

static int zx279133_flow_entry_hw_clear(struct zx279133_flow_offload *offload,
					const struct zx279133_flow_entry *entry);

#include "zx279133-client-limits.h"

/*
 * Phase 3: Zero-eviction in-place QoS / DSCP / PLCR-4K fastpath update.
 * When nf_flow_table_sqm updates only egress queue, DSCP/TC wash, or per-flow
 * PLCR rate on an already-installed hardware flow (all match tuple, NAT, VLAN,
 * PPPoE/4in6 encap, and port routing fields identical), rewrite IKEY + ZCAM/DDR
 * in place while preserving live stat, age, wanid, and Host leases.
 */
static bool zx279133_flow_spec_same_forwarding(const struct zx279133_flow_spec *a,
					       const struct zx279133_flow_spec *b)
{
	return !memcmp(&a->data.eth, &b->data.eth, sizeof(a->data.eth)) &&
	       !memcmp(&a->data.tuple, &b->data.tuple, sizeof(a->data.tuple)) &&
	       !memcmp(&a->data.src_v6, &b->data.src_v6, sizeof(a->data.src_v6)) &&
	       !memcmp(&a->data.dst_v6, &b->data.dst_v6, sizeof(a->data.dst_v6)) &&
	       a->data.vlan.vid == b->data.vlan.vid &&
	       a->data.vlan.tagged == b->data.vlan.tagged &&
	       a->data.vlan.edit == b->data.vlan.edit &&
	       a->data.vlan.tci == b->data.vlan.tci &&
	       a->data.vlan_tci == b->data.vlan_tci &&
	       a->data.vlan_push == b->data.vlan_push &&
	       a->data.pon_tcont == b->data.pon_tcont &&
	       !memcmp(&a->xlate, &b->xlate, sizeof(a->xlate)) &&
	       !memcmp(&a->xlate_src_v6, &b->xlate_src_v6, sizeof(a->xlate_src_v6)) &&
	       !memcmp(&a->xlate_dst_v6, &b->xlate_dst_v6, sizeof(a->xlate_dst_v6)) &&
	       !memcmp(a->nat66_words, b->nat66_words, sizeof(a->nat66_words)) &&
	       a->nat66_dip_adj == b->nat66_dip_adj &&
	       !memcmp(a->tun_sipv6, b->tun_sipv6, sizeof(a->tun_sipv6)) &&
	       !memcmp(a->tun_dipv6, b->tun_dipv6, sizeof(a->tun_dipv6)) &&
	       !memcmp(a->tun_hl, b->tun_hl, sizeof(a->tun_hl)) &&
	       a->egress_mtu == b->egress_mtu &&
	       a->tun_4in6 == b->tun_4in6 &&
	       a->nat_users == b->nat_users &&
	       a->ingress == b->ingress && a->egress == b->egress &&
	       a->gemport == b->gemport && a->pppoe_sid == b->pppoe_sid &&
	       a->pon_host_vid == b->pon_host_vid &&
	       a->pon_wire_vid == b->pon_wire_vid &&
	       a->ip_proto == b->ip_proto && a->ipv6 == b->ipv6 &&
	       a->multi_port == b->multi_port &&
	       a->wan_egress_ssch == b->wan_egress_ssch;
}

static int zx279133_flow_update_qos_inplace(struct zx279133_flow_offload *offload,
					    struct zx279133_flow_entry *peer,
					    struct zx279133_flow_spec *new_spec,
					    u16 stat, bool has_stat)
{
	struct zte_nppt_meter *new_meter = NULL, *old_meter = peer->meter;
	u8 fast[ZX279133_FAST_DATA_SIZE];
	u32 ikey[ZX279133_FAST_IKEY_SIZE / sizeof(u32)];
	u32 table[ZX279133_ZCAM_ENTRY_SIZE / sizeof(u32)];
	unsigned int table_words;
	bool same_police, seddr_synced = false;
	int ret;

	same_police = peer->spec.data.police_set == new_spec->data.police_set &&
		      (!new_spec->data.police_set ||
		       (peer->spec.data.police_index == new_spec->data.police_index &&
			peer->spec.data.police.cir == new_spec->data.police.cir &&
			peer->spec.data.police.cbs == new_spec->data.police.cbs));

	if (same_police) {
		new_meter = old_meter;
		new_spec->data.meter_bucket = peer->spec.data.meter_bucket;
		new_spec->data.meter_flow_id = peer->spec.data.meter_flow_id;
	} else if (new_spec->data.police_set) {
		struct zte_nppt_plcr_timing timing;

		ret = zte_nppt_native_plcr_timing_get(offload->np, &timing);
		if (ret)
			return ret;
		if (timing.time_count != 62500 || timing.packet_length != 8000 ||
		    timing.packet_offset != 24 || timing.loose_length != 16000)
			return -EOPNOTSUPP;
		ret = zte_nppt_meter_get(offload->np, &new_spec->data.police,
					 read_pnet(&peer->net),
					 new_spec->data.police_index, &new_meter);
		if (ret)
			return ret;
		new_spec->data.meter_bucket = zte_nppt_meter_bucket(new_meter);
		new_spec->data.meter_flow_id = zte_nppt_meter_flow_id(new_meter);
	}

	zx279133_fast_response_build(fast, new_spec, peer->ikey, stat,
				     has_stat, peer->pppoe, peer->wanid);
	if (peer->full) {
		zx279133_fast_full_table_build(table, fast, peer->key, peer->age);
		table_words = ARRAY_SIZE(table);
		ret = zx279133_flow_table_write(offload, peer, table, table_words);
		if (ret)
			goto err_put_new_meter;
	} else {
		bool disarmed_first = !same_police && peer->spec.data.police_set;

		table_words = ARRAY_SIZE(ikey) * 2;
		if (disarmed_first) {
			u8 fast_dis[ZX279133_FAST_DATA_SIZE];
			u32 table_dis[ZX279133_ZCAM_ENTRY_SIZE / sizeof(u32)];

			memcpy(fast_dis, fast, sizeof(fast_dis));
			fast_dis[19] &= ~0xfcU;
			fast_dis[29] &= ~0x20U;
			zx279133_fast_multi_table_build(table_dis, fast_dis,
							peer->key, peer->age);
			ret = zx279133_flow_table_write(offload, peer,
							table_dis, table_words);
			if (ret)
				goto err_put_new_meter;
		}
		zte_nppt_seddr_flow_qos_sync(
			offload->np, peer->ikey,
			new_spec->data.egress_queue,
			new_spec->data.police_set ?
				new_spec->data.meter_flow_id : 0,
			true);
		dma_wmb();
		seddr_synced = true;
		memcpy(ikey, fast, sizeof(ikey));
		ret = zte_nppt_ikey_write(offload->np, peer->ikey, ikey);
		if (ret) {
			if (disarmed_first)
				goto err_restore_table;
			goto err_put_new_meter;
		}
		if (!disarmed_first || new_spec->data.police_set) {
			zx279133_fast_multi_table_build(table, fast,
							peer->key, peer->age);
			ret = zx279133_flow_table_write(offload, peer,
							table, table_words);
			if (ret)
				goto err_restore_ikey;
		}
	}

	if (!same_police && old_meter) {
		if (zte_nppt_meter_put(offload->np, old_meter))
			zte_nppt_meter_abandon(offload->np, old_meter);
	}
	peer->meter = new_meter;
	peer->spec = *new_spec;
	return 0;

err_restore_ikey:
	if (!peer->full) {
		zx279133_fast_response_build(fast, &peer->spec, peer->ikey,
					     peer->stat, peer->has_stat,
					     peer->pppoe, peer->wanid);
		memcpy(ikey, fast, sizeof(ikey));
		(void)zte_nppt_ikey_write(offload->np, peer->ikey, ikey);
	}
err_restore_table:
	if (!peer->full) {
		zx279133_fast_response_build(fast, &peer->spec, peer->ikey,
					     peer->stat, peer->has_stat,
					     peer->pppoe, peer->wanid);
		zx279133_fast_multi_table_build(table, fast, peer->key, peer->age);
		(void)zx279133_flow_table_write(offload, peer, table,
						ARRAY_SIZE(ikey) * 2);
	}
err_put_new_meter:
	if (seddr_synced && !peer->full) {
		zte_nppt_seddr_flow_qos_sync(
			offload->np, peer->ikey,
			peer->spec.data.egress_queue,
			peer->spec.data.police_set ?
				peer->spec.data.meter_flow_id : 0,
			true);
		dma_wmb();
	}
	if (!same_police && new_meter) {
		if (zte_nppt_meter_put(offload->np, new_meter))
			zte_nppt_meter_abandon(offload->np, new_meter);
	}
	return ret;
}

/* For flowtable blocks, cls_flow->cookie is &flow->tuplehash[dir].tuple;
 * recover the owner so the flowtable can move its per-queue flow count onto
 * the queue we programmed. Non-flowtable callers (tc cls_flower) supply a
 * different pointer type and must never be dereferenced here.
 */
static struct flow_offload *
zx279133_flow_cookie(unsigned long cookie, enum flow_offload_tuple_dir *out_dir)
{
	const struct flow_offload_tuple *t = (const void *)cookie;
	struct flow_offload_tuple_rhash *rh;
	struct flow_offload *flow;
	unsigned int dir;

	if (!cookie)
		return NULL;
	dir = t->dir;
	if (dir >= FLOW_OFFLOAD_DIR_MAX)
		return NULL;
	rh = container_of(t, struct flow_offload_tuple_rhash, tuple);
	flow = container_of(rh - dir, struct flow_offload, tuplehash[0]);
	if (out_dir)
		*out_dir = dir;
	return flow;
}

static void
zx279133_flow_notify_sqm_queue(bool flowtable, unsigned long cookie,
			       const struct zx279133_flow_spec *spec)
{
	enum flow_offload_tuple_dir sqm_dir;
	struct flow_offload *sqm_flow;

	if (!flowtable || !spec->data.egress_queue_set)
		return;
	sqm_flow = zx279133_flow_cookie(cookie, &sqm_dir);
	if (sqm_flow)
		nf_flow_sqm_flow_set_queue(sqm_flow, sqm_dir,
					   spec->data.egress_queue);
}

static int zx279133_flow_replace(struct zx279133_flow_offload *offload,
				 struct zx279133_flow_block *block,
				 struct flow_cls_offload *f)
{
	struct net_device *bind_dev = block->ndev;
	struct zx279133_wanid_profile profile = {};
	struct zx279133_flow_spec spec = {};
	struct zx279133_flow_entry *entry, *peer, *pon_up_peer = NULL;
	u8 fast[ZX279133_FAST_DATA_SIZE];
	u32 ikey[ZX279133_FAST_IKEY_SIZE / sizeof(u32)];
	u32 table[ZX279133_ZCAM_ENTRY_SIZE / sizeof(u32)];
	unsigned int table_words;
	bool pppoe, full;
	int ret;

	ret = zte_nppt_flow_ready(offload->np);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT topology synchronization pending or failed");
		return ret;
	}
	ret = zx279133_flow_parse(offload, bind_dev, f, &spec);
	if (ret) {
		int remove_ret = 0;

		/* An unsupported update must not leave its previous action active. */
		mutex_lock(&offload->lock);
		peer = xa_load(&offload->flows, f->cookie);
		if (peer)
			remove_ret = zx279133_flow_entry_remove(offload, peer,
								f->cookie, &f->stats, false);
		mutex_unlock(&offload->lock);
		if (remove_ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "NPPT previous rule could not be removed");
			return remove_ret;
		}
		return ret;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "cannot allocate NPPT flow state");
		return -ENOMEM;
	}
	if (spec.ipv6)
		zx279133_fast_key_build_v6(entry->key, &spec.data, spec.ip_proto);
	else
		zx279133_fast_key_build(entry->key, &spec.data.tuple,
					spec.ip_proto);
	if (spec.data.vlan.tagged)
		zx279133_fast_key_vid(entry->key, spec.data.vlan.vid);
	entry->spec = spec;
#ifdef CONFIG_DEBUG_FS
	{
		struct zte_nppt_info info;

		zte_nppt_get_info(offload->np, &info);
		entry->debug_cookie = f->cookie;
		entry->debug_generation = info.generation;
	}
#endif
	entry->nat_users = spec.nat_users;
	entry->tun_4in6 = spec.tun_4in6;
	entry->snat = !!(spec.nat_users & ZX279133_WANID_USER_SNAT);
	write_pnet(&entry->net, dev_net(bind_dev));
	entry->fblock = block->fblock;
	entry->flowtable = block->flowtable;
	if (entry->snat && (spec.pppoe_sid || block->flowtable) &&
	    !zx279133_ipv4_local_active(dev_net(bind_dev),
					spec.xlate.src_addr)) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT IPv4 SNAT source address is not active");
		kfree(entry);
		return -EAGAIN;
	}
	entry->upstream = spec.ingress == ZX279133_FLOW_PORT_LAN;
	entry->lan_routed = spec.ingress == ZX279133_FLOW_PORT_LAN &&
			    spec.egress == ZX279133_FLOW_PORT_LAN;
	if (entry->upstream)
		zx279133_fast_reply_key_build(entry->reply_key, &entry->spec,
			(spec.ipv6 ? zx279133_ipv6_vlan_enabled(offload->np) :
				     zx279133_wan_vlan_enabled(offload->np)) ?
			(spec.pon_wire_vid ? spec.pon_host_vid :
			 zx279133_vlan_egress_vid(&spec.data)) : 0);

	mutex_lock(&offload->lock);
	if (!entry->upstream && spec.ingress == ZX279133_FLOW_PORT_WAN) {
		struct zx279133_flow_entry *up;
		bool wan_vid_key = spec.ipv6 ?
			zx279133_ipv6_vlan_enabled(offload->np) :
			zx279133_wan_vlan_enabled(offload->np);

		up = rhashtable_lookup_fast(&offload->reply_flows, entry->key,
					    zx279133_flow_reply_ht_params);
		if (up && !up->retired && !up->refused &&
		    up->fblock == block->fblock && up->spec.pon_wire_vid &&
		    (spec.data.vlan.tagged ? spec.data.vlan.vid : 0) ==
		    up->spec.pon_host_vid) {
			if (!spec.data.vlan.tagged) {
				spec.data.vlan.tagged = true;
				spec.data.vlan.vid = up->spec.pon_wire_vid;
				if (spec.data.vlan.edit == ZX_VLAN_KEEP)
					spec.data.vlan.edit = ZX_VLAN_POP;
				else if (spec.data.vlan.edit == ZX_VLAN_PUSH)
					spec.data.vlan.edit = ZX_VLAN_REPLACE;
			} else {
				spec.data.vlan.vid = up->spec.pon_wire_vid;
				if (spec.data.vlan.edit == ZX_VLAN_KEEP) {
					spec.data.vlan.edit = ZX_VLAN_REPLACE;
					spec.data.vlan.tci =
						up->spec.pon_host_vid;
					spec.data.vlan_push = true;
					spec.data.vlan_tci =
						up->spec.pon_host_vid;
				}
			}
			spec.pon_host_vid = up->spec.pon_host_vid;
			spec.pon_wire_vid = up->spec.pon_wire_vid;
			entry->spec = spec;
			zx279133_fast_key_vid(entry->key,
					      wan_vid_key ?
					      spec.data.vlan.vid : 0);
			pon_up_peer = up;
		}
	}
	peer = xa_load(&offload->flows, f->cookie);
	if (peer) {
		if (!peer->retired && peer->stale) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "NPPT rule awaits failed-delete recovery");
			ret = -EIO;
			goto out_free;
		}
		if (!peer->retired && peer->fblock == block->fblock &&
		    zx279133_flow_spec_equal(&peer->spec, &entry->spec)) {
			if (peer->refused) {
				if (peer->spec.egress == ZX279133_FLOW_PORT_WAN &&
				    !zte_nppt_wan_mac_admitted(offload->np,
							       peer->spec.data.eth.h_source))
					NL_SET_ERR_MSG_MOD(f->common.extack,
						"WAN local MAC exceeds 8 hardware SPA_ONU_MAC slots");
				else if (peer->tun_4in6)
					NL_SET_ERR_MSG_MOD(f->common.extack,
						"stacked PPPoE + 4in6 offload is disabled");
				else
					NL_SET_ERR_MSG_MOD(f->common.extack,
						"PPPoE LAN route is unsupported");
			}
			ret = peer->refused ? -EOPNOTSUPP : 0;
			goto out_free;
		}
		if (!peer->retired && !peer->refused && !peer->stale &&
		    peer->fblock == block->fblock &&
		    zx279133_flow_spec_same_forwarding(&peer->spec, &entry->spec)) {
			struct zx279133_stat_group *ng = NULL;
			u16 stat = peer->stat;
			bool has_stat = peer->has_stat;

			if (peer->stat_group) {
				if (f->stats_scope.owner && f->stats_scope.get &&
				    f->stats_scope.put && f->stats_scope.account) {
					struct flow_stats_scope scope = f->stats_scope;

					nf_flow_sqm_scope_set_queue(
						&scope,
						entry->spec.data.egress_queue);
					ng = zx279133_stat_group_migrate_prepare(
						offload, peer, &scope);
				} else {
					ng = zx279133_stat_group_retag_prepare(
						offload, peer,
						entry->spec.data.egress_queue);
				}
				if (ng) {
					stat = ng->id;
					has_stat = true;
				}
			}
			ret = zx279133_flow_update_qos_inplace(offload, peer,
							       &entry->spec,
							       stat, has_stat);
			if (!ret) {
				if (ng)
					zx279133_stat_group_retag_commit(
						offload, peer, ng);
				goto out_free;
			}
			if (ng)
				zx279133_stat_group_release(offload, ng);
		}
		/*
		 * Break before make: a changed rule is never acknowledged as the
		 * previous action. On install failure Linux keeps the SW path.
		 */
		ret = zx279133_flow_entry_remove(offload, peer, f->cookie, &f->stats, false);
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "NPPT changed rule awaits failed-delete recovery");
			goto out_free;
		}
	}
	/*
	 * The hardware adds a PPPoE header only on the way out of the WAN
	 * port: an entry for a session on a LAN port, a second WAN, is never
	 * hit. Refuse it, but remember the flow, so that its other half,
	 * which comes in PPPoE, is refused too.
	 */
	if ((entry->lan_routed && spec.pppoe_sid) ||
	    (spec.tun_4in6 && spec.pppoe_sid &&
	     !READ_ONCE(tun_4in6_pppoe)) ||
	    (spec.egress == ZX279133_FLOW_PORT_WAN &&
	     !zte_nppt_wan_mac_admitted(offload->np,
					spec.data.eth.h_source))) {
		if (spec.egress == ZX279133_FLOW_PORT_WAN &&
		    !zte_nppt_wan_mac_admitted(offload->np,
					       spec.data.eth.h_source))
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"WAN local MAC exceeds 8 hardware SPA_ONU_MAC slots");
		else if (spec.tun_4in6)
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "stacked PPPoE + 4in6 offload is disabled");
		else
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "PPPoE LAN route is unsupported");
		entry->refused = true;
		entry->pppoe = !!spec.pppoe_sid;
		ret = xa_err(xa_store(&offload->flows, f->cookie, entry,
				      GFP_KERNEL));
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "cannot remember refused PPPoE peer");
			goto out_free;
		}
		entry->reply_indexed =
			!rhashtable_lookup_insert_fast(&offload->reply_flows,
						       &entry->reply_node,
						       zx279133_flow_reply_ht_params);
		mutex_unlock(&offload->lock);
		return -EOPNOTSUPP;
	}
	if (zx279133_flow_key_exists(offload, entry->key)) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT tuple owned by another flow");
		ret = -EEXIST;
		goto out_free;
	}
	if (entry->upstream && (spec.data.vlan.tagged || spec.data.vlan_push) &&
	    rhashtable_lookup_fast(&offload->reply_flows, entry->reply_key,
				  zx279133_flow_reply_ht_params)) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
			"NPPT VLAN flow has an ambiguous reverse tuple");
		ret = -EEXIST;
		goto out_free;
	}
	if (entry->upstream) {
		pppoe = spec.pppoe_sid;
		/*
		 * The LAN entry program does not take a PPPoE header off
		 * either: the frames of a PPPoE session on a LAN port miss the
		 * flow table and reach the CPU. Their rule does not say it, but
		 * the refused rule of the other half does.
		 */
		peer = entry->lan_routed && !pppoe ?
			rhashtable_lookup_fast(&offload->reply_flows,
					       entry->key,
					       zx279133_flow_reply_ht_params) :
			NULL;
		if (peer && peer->pppoe) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "peer PPPoE LAN route is unsupported");
			ret = -EOPNOTSUPP;
			goto out_free;
		}
	} else {
		/*
		 * A downstream rule does not say whether its packets arrive
		 * in PPPoE; the upstream rule of the same connection does,
		 * by pushing it. Take the answer from that rule, and wait
		 * while it is not in hardware yet: nf_flow_table offers this
		 * rule again once its packets take the software path, by
		 * then after the upstream half. Guessing instead breaks a
		 * connection opened from the WAN, whose downstream half
		 * comes first: the hardware matches PPPoE frames by the inner
		 * tuple and would pass them to the LAN still encapsulated.
		 */
		peer = pon_up_peer ?:
		       rhashtable_lookup_fast(&offload->reply_flows, entry->key,
					      zx279133_flow_reply_ht_params);
		ret = zx279133_flow_peer_validate(peer, block->fblock, block->flowtable,
						  f->common.extack);
		if (ret)
			goto out_free;
		if (!!spec.tun_4in6 != !!peer->tun_4in6) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT 4in6 reverse action does not match upstream peer");
			ret = -EOPNOTSUPP;
			goto out_free;
		}
		if ((spec.data.vlan.tagged || spec.data.vlan_push ||
		     peer->spec.data.vlan.tagged || peer->spec.data.vlan_push) &&
		    !zx279133_flow_vlan_peer_matches(&spec.data, &peer->spec.data,
					 spec.ipv6 ?
					 zx279133_ipv6_vlan_enabled(offload->np) :
					 zx279133_wan_vlan_enabled(offload->np))) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT VLAN reverse action does not match upstream VID");
			ret = -EOPNOTSUPP;
			goto out_free;
		}
		pppoe = peer->pppoe;
		if (pppoe && spec.tun_4in6 &&
		    !READ_ONCE(tun_4in6_pppoe)) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"stacked PPPoE + 4in6 offload is disabled");
			ret = -EOPNOTSUPP;
			goto out_free;
		}
	}
	/* PPPoE pop stays out of the finite IKEY table in a full entry. */
	entry->pppoe = pppoe;
	/* Counters observe the WAN wire domain in both directions, including
	 * a downstream POP/REPLACE whose egress no longer carries that tag.
	 */
	entry->wan_vlan = spec.ingress == ZX279133_FLOW_PORT_WAN ?
		spec.data.vlan.tagged : spec.egress == ZX279133_FLOW_PORT_WAN &&
		zx279133_vlan_egress_vid(&spec.data);
	entry->full = pppoe && !entry->upstream;
	entry->has_age = true;
	if (spec.data.vlan.tagged) {
		entry->vlan_in = zte_nppt_vlan_get(offload->np, spec.data.vlan.vid);
		if (IS_ERR(entry->vlan_in)) {
			ret = PTR_ERR(entry->vlan_in);
			entry->vlan_in = NULL;
			goto out_free;
		}
	}
	if (zx279133_vlan_enabled(offload->np) &&
	    zx279133_vlan_egress_vid(&spec.data) &&
	    (!spec.data.vlan.tagged ||
	     zx279133_vlan_egress_vid(&spec.data) != spec.data.vlan.vid)) {
		entry->vlan_out = zte_nppt_vlan_get(offload->np,
						 zx279133_vlan_egress_vid(&spec.data));
		if (IS_ERR(entry->vlan_out)) {
			ret = PTR_ERR(entry->vlan_out);
			entry->vlan_out = NULL;
			goto out_free;
		}
	}
	ret = zx279133_flow_storage_alloc(offload, entry);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "cannot allocate NPPT flow/IKEY storage");
		goto out_free;
	}
	full = entry->full;
	ret = zx279133_fast_age_alloc(offload, &entry->age);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT aging table is full");
		goto out_release_storage;
	}
	if (f->stats_scope.owner && f->stats_scope.get &&
	    f->stats_scope.put && f->stats_scope.account) {
		struct flow_stats_scope scope = f->stats_scope;

		/* Counters must follow the queue this rule really uses: the
		 * pre-offload tag is a guess and, for hashed default flows, is
		 * always Q4 while the NPU spreads them over the isoweight
		 * default qmask.
		 */
		nf_flow_sqm_scope_set_queue(&scope, spec.data.egress_queue);
		ret = zx279133_stat_group_get(offload, entry, &scope);
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
				"NPPT endpoint accounting groups exhausted or unreadable");
			goto out_release_age;
		}
	} else {
		/* Non-flowtable callers retain upstream optional per-rule counters. */
		ret = zx279133_fast_index_alloc(offload->stat_used,
						ZX279133_FAST_STAT_DEPTH, &entry->stat);
		if (!ret) {
			entry->has_stat = true;
			ret = zte_nppt_stats_read(offload->np, entry->stat,
						 &entry->packets, &entry->bytes);
			if (ret)
				goto out_release_stat;
		} else if (ret != -ENOSPC) {
			goto out_release_age;
		}
	}
	ether_addr_copy(profile.mac, spec.data.eth.h_source);
	/* Enforce L3 egress MTU on both upstream (0..15) and downstream (16..31). */
	profile.mtu = spec.egress_mtu;
	profile.nat_users = spec.nat_users;
	if (spec.nat_users & ZX279133_WANID_USER_SNAT)
		profile.sip = be32_to_cpu(spec.xlate.src_addr);
	if (spec.nat_users & ZX279133_WANID_USER_SNAT6)
		memcpy(profile.snat6, spec.nat66_words, sizeof(profile.snat6));
	if (spec.nat_users & ZX279133_WANID_USER_DNAT6)
		memcpy(profile.dnat6, spec.nat66_words, sizeof(profile.dnat6));
	if (spec.tun_4in6) {
		profile.tun_4in6 = spec.tun_4in6;
		if (spec.tun_4in6 == ZX279133_WANID_4IN6_ENCAP) {
			memcpy(profile.sipv6, spec.tun_sipv6,
			       sizeof(profile.sipv6));
			memcpy(profile.dipv6, spec.tun_dipv6,
			       sizeof(profile.dipv6));
			memcpy(profile.hl_words, spec.tun_hl,
			       sizeof(profile.hl_words));
		}
	}
	if (pppoe && entry->upstream) {
		profile.pppoe = ZX279133_WANID_PPPOE_PUSH;
		profile.sid = spec.pppoe_sid;
	} else if (pppoe) {
		profile.pppoe = ZX279133_WANID_PPPOE_POP;
	}
	if (entry->snat && (!entry->upstream || !profile.sip)) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT IPv4 SNAT requires nonzero WANID source IP");
		ret = -EINVAL;
		goto out_release_stat;
	}
	ret = zte_nppt_wanid_get(offload->np, !entry->upstream, &profile,
				 &entry->wanid);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "cannot allocate NPPT WAN profile");
		goto out_release_stat;
	}
	if (spec.data.police_set) {
		struct zte_nppt_plcr_timing timing;

		ret = zte_nppt_native_plcr_timing_get(offload->np, &timing);
		if (ret)
			goto out_put_wanid;
		if (timing.time_count != 62500 || timing.packet_length != 8000 ||
		    timing.packet_offset != 24 || timing.loose_length != 16000) {
			NL_SET_ERR_MSG_MOD(f->common.extack,
					   "NPPT policer timing requires recalibration");
			ret = -EOPNOTSUPP;
			goto out_put_wanid;
		}
		ret = zte_nppt_meter_get(offload->np, &spec.data.police,
					 dev_net(block->ndev),
					 spec.data.police_index, &entry->meter);
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT policer allocation/programming failed");
			goto out_put_wanid;
		}
		spec.data.meter_bucket = zte_nppt_meter_bucket(entry->meter);
		spec.data.meter_flow_id = zte_nppt_meter_flow_id(entry->meter);
		entry->spec.data.meter_bucket = spec.data.meter_bucket;
		entry->spec.data.meter_flow_id = spec.data.meter_flow_id;
	}
	zx279133_fast_response_build(fast, &entry->spec, entry->ikey,
				     entry->stat, entry->has_stat, pppoe,
				     entry->wanid);
	if (full) {
		zx279133_fast_full_table_build(table, fast, entry->key,
					       entry->age);
	} else {
		memcpy(ikey, fast, sizeof(ikey));
		zx279133_fast_multi_table_build(table, fast, entry->key, entry->age);
		ret = zte_nppt_ikey_write(offload->np, entry->ikey, ikey);
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT IKEY programming failed");
			goto out_put_wanid;
		}
	}
	ret = xa_err(xa_store(&offload->flows, f->cookie, entry, GFP_KERNEL));
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "cannot index NPPT flow cookie");
		goto out_clear_ikey;
	}
	ret = rhashtable_insert_fast(&offload->key_flows, &entry->key_node,
				     zx279133_flow_key_ht_params);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "cannot index NPPT flow tuple");
		xa_erase(&offload->flows, f->cookie);
		goto out_clear_ikey;
	}
	if (spec.egress == ZX279133_FLOW_PORT_LAN ||
	    spec.wan_egress_ssch) {
		entry->host = zte_nppt_host_get(offload->np,
						spec.data.eth.h_dest,
						spec.gemport);
		if (IS_ERR(entry->host)) {
			ret = PTR_ERR(entry->host);
			entry->host = NULL;
			NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT Host prerequisite unavailable");
			rhashtable_remove_fast(&offload->key_flows, &entry->key_node,
					       zx279133_flow_key_ht_params);
			xa_erase(&offload->flows, f->cookie);
			goto out_clear_ikey;
		}
	}
	if (!entry->full) {
		zte_nppt_seddr_flow_qos_sync(
			offload->np, entry->ikey, entry->spec.data.egress_queue,
			entry->spec.data.police_set ?
				entry->spec.data.meter_flow_id : 0,
			true);
		dma_wmb();
	}
	table_words = full ? ARRAY_SIZE(table) : ARRAY_SIZE(ikey) * 2;
	ret = zx279133_flow_table_write(offload, entry, table, table_words);
	if (ret) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT rule programming failed");
		if (zx279133_flow_entry_hw_clear(offload, entry)) {
			/* Keep cookie, storage and meter pinned until invalidation succeeds. */
			entry->stale = true;
			__module_get(THIS_MODULE);
			entry->module_pinned = true;
			mutex_unlock(&offload->lock);
			return ret;
		}
		rhashtable_remove_fast(&offload->key_flows, &entry->key_node,
				       zx279133_flow_key_ht_params);
		xa_erase(&offload->flows, f->cookie);
		goto out_clear_ikey;
	}
	/* An unindexed entry only keeps its reply in software. */
	if (entry->upstream) {
		ret = rhashtable_lookup_insert_fast(&offload->reply_flows,
						  &entry->reply_node,
						  zx279133_flow_reply_ht_params);
		entry->reply_indexed = !ret;
		if (ret && spec.data.vlan.tagged) {
			if (zx279133_flow_entry_hw_clear(offload, entry)) {
				entry->stale = true;
				__module_get(THIS_MODULE);
				entry->module_pinned = true;
				mutex_unlock(&offload->lock);
				return ret;
			}
			rhashtable_remove_fast(&offload->key_flows, &entry->key_node,
					       zx279133_flow_key_ht_params);
			xa_erase(&offload->flows, f->cookie);
			goto out_clear_ikey;
		}
	}
	__module_get(THIS_MODULE);
	entry->module_pinned = true;
	entry->rx_counted = true;
	zte_nppt_rx_flow_get(offload->np);
	zx279133_clients_sync(offload);
	mutex_unlock(&offload->lock);
	zx279133_flow_notify_sqm_queue(block->flowtable, f->cookie, &spec);
	return 0;

out_clear_ikey:
	if (entry->host && zte_nppt_host_put(offload->np, entry->host))
		dev_warn(offload->dev, "Host cleanup retained a hardware resource\n");
	if (!full) {
		zte_nppt_seddr_flow_qos_sync(offload->np, entry->ikey, 0, 0,
					     false);
		memset(ikey, 0, sizeof(ikey));
		zte_nppt_ikey_write(offload->np, entry->ikey, ikey);
	}
out_put_wanid:
	if (entry->meter) {
		if (zte_nppt_meter_put(offload->np, entry->meter))
			zte_nppt_meter_abandon(offload->np, entry->meter);
		entry->meter = NULL;
	}
	zte_nppt_wanid_put(offload->np, entry->wanid, entry->nat_users);
out_release_stat:
	zx279133_stat_put(offload, entry);
out_release_age:
	__clear_bit(entry->age, offload->age_used);
out_release_storage:
	if (!full)
		__clear_bit(entry->ikey, offload->ikey_used);
	zx279133_flow_slot_release(offload, entry);
out_free:
	if (entry) {
		if (entry->vlan_out &&
		    zte_nppt_vlan_put(offload->np, entry->vlan_out))
			zte_nppt_vlan_abandon(offload->np, entry->vlan_out);
		if (entry->vlan_in &&
		    zte_nppt_vlan_put(offload->np, entry->vlan_in))
			zte_nppt_vlan_abandon(offload->np, entry->vlan_in);
	}
	mutex_unlock(&offload->lock);
	kfree(entry);
	if (!ret)
		zx279133_flow_notify_sqm_queue(block->flowtable, f->cookie, &spec);
	return ret;
}

static int
zx279133_flow_entry_hw_clear(struct zx279133_flow_offload *offload,
			     const struct zx279133_flow_entry *entry)
{
	u32 ikey[ZX279133_FAST_IKEY_SIZE / sizeof(u32)] = {};
	u32 table[ZX279133_ZCAM_ENTRY_SIZE / sizeof(u32)] = {};
	int ret;

	if (entry->in_ddr) {
		ret = zte_nppt_ddr_clear(offload->np, entry->ddr_bucket);
	} else {
		ret = zte_nppt_zcam_write(offload->np, entry->zblock, entry->zcell,
					  entry->zaddr, table,
					  entry->full ? ARRAY_SIZE(table) :
							 ARRAY_SIZE(ikey) * 2);
	}
	if (ret)
		return ret;
	if (!entry->full) {
		/* Drain in-flight PPU ME pipeline hits before clearing IKEY/SE-DDR. */
		udelay(2);
		ret = zte_nppt_ikey_write(offload->np, entry->ikey, ikey);
		if (ret)
			return ret;
		zte_nppt_seddr_flow_qos_sync(offload->np, entry->ikey, 0, 0,
					     false);
	}

	return 0;
}

static void zx279133_flow_entry_unindex(struct zx279133_flow_offload *offload,
					struct zx279133_flow_entry *entry)
{
	if (entry->reply_indexed)
		rhashtable_remove_fast(&offload->reply_flows,
				       &entry->reply_node,
				       zx279133_flow_reply_ht_params);
}

/* Take one entry out of the hardware and the driver; offload->lock held. */
static int zx279133_flow_entry_remove(struct zx279133_flow_offload *offload,
				      struct zx279133_flow_entry *entry,
				      unsigned long cookie,
				      struct flow_stats *stats, bool retire)
{
	int ret;

	if (entry->retired) {
		if (stats)
			zx279133_stat_merge(stats, &entry->final_stats);
		xa_erase(&offload->flows, cookie);
		if (entry->module_pinned)
			module_put(THIS_MODULE);
		kfree(entry);
		return 0;
	}
	if (entry->refused) {
		zx279133_flow_entry_unindex(offload, entry);
		xa_erase(&offload->flows, cookie);
		kfree(entry);
		return 0;
	}
	ret = zx279133_flow_entry_hw_clear(offload, entry);
	if (ret) {
		entry->stale = true;
		return ret;
	}
	if (!entry->full)
		zte_nppt_seddr_flow_qos_sync(offload->np, entry->ikey, 0, 0, false);
	/* Invalidate before the final read, retaining its index until settled. */
	if (stats || retire || entry->stat_group) {
		ret = zx279133_flow_counter_collect(offload, entry,
						    &entry->final_stats, true);
		if (ret) {
			entry->stale = true;
			return ret;
		}
	}
	if (entry->vlan_out) {
		ret = zte_nppt_vlan_put(offload->np, entry->vlan_out);
		if (ret) {
			entry->stale = true;
			return ret;
		}
		entry->vlan_out = NULL;
	}
	if (entry->vlan_in) {
		ret = zte_nppt_vlan_put(offload->np, entry->vlan_in);
		if (ret) {
			entry->stale = true;
			return ret;
		}
		entry->vlan_in = NULL;
	}
	if (entry->meter) {
		ret = zte_nppt_meter_put(offload->np, entry->meter);
		if (ret) {
			entry->stale = true;
			return ret;
		}
		entry->meter = NULL;
	}
	rhashtable_remove_fast(&offload->key_flows, &entry->key_node,
			       zx279133_flow_key_ht_params);
	zx279133_flow_entry_unindex(offload, entry);
	if (!retire)
		xa_erase(&offload->flows, cookie);
	zx279133_flow_slot_release(offload, entry);
	if (!entry->full)
		__clear_bit(entry->ikey, offload->ikey_used);
	__clear_bit(entry->age, offload->age_used);
	zx279133_stat_put(offload, entry);
	if (stats) {
		zx279133_stat_merge(stats, &entry->final_stats);
		memset(&entry->final_stats, 0, sizeof(entry->final_stats));
	}
	zte_nppt_wanid_put(offload->np, entry->wanid, entry->nat_users);
	if (zte_nppt_host_put(offload->np, entry->host))
		dev_warn(offload->dev, "Host deletion failed; npu retained the slot\n");
	if (entry->rx_counted) {
		entry->rx_counted = false;
		zte_nppt_rx_flow_put(offload->np);
	}
	if (retire) {
		/* Only cookie, identity and the final delta survive; no HW resources. */
		entry->host = NULL;
		entry->reply_indexed = false;
		entry->has_stat = false;
		entry->has_age = false;
		entry->retired = true;
		entry->stale = false;
		return 0;
	}
	if (entry->module_pinned)
		module_put(THIS_MODULE);
	kfree(entry);

	return 0;
}

static int zx279133_flow_destroy(struct zx279133_flow_offload *offload,
				 struct flow_cls_offload *f)
{
	struct zx279133_flow_entry *entry;
	int ret;

	mutex_lock(&offload->lock);
	entry = xa_load(&offload->flows, f->cookie);
	ret = entry ? zx279133_flow_entry_remove(offload, entry, f->cookie,
						 &f->stats, false) : -ENOENT;
	mutex_unlock(&offload->lock);
	return ret;
}

/*
 * Defensive cleanup at the last block unbind. Flowtable normally drains its
 * rules while callbacks are still bound; keep this for other block users and
 * quarantined rules whose earlier DESTROY failed.
 */
static void zx279133_flow_entries_clear_block(struct zx279133_flow_offload *offload,
					      const struct flow_block *fblock)
{
	struct zx279133_flow_entry *entry;
	struct zte_nppt_info info;
	unsigned long index;

	zte_nppt_get_info(offload->np, &info);
	mutex_lock(&offload->lock);
	xa_for_each(&offload->flows, index, entry) {
		if (entry->fblock != fblock)
			continue;
		if (!info.ready && !entry->refused && !entry->retired)
			continue;
		if (zx279133_flow_entry_remove(offload, entry, index, NULL, false))
			dev_warn(offload->dev,
				 "failed to clear hardware flow %lu\n", index);
	}
	mutex_unlock(&offload->lock);
}

static int zx279133_flow_stats(struct zx279133_flow_offload *offload,
			       struct flow_cls_offload *f)
{
	struct zx279133_flow_entry *entry;
	bool used;
	int ret;

	mutex_lock(&offload->lock);
	entry = xa_load(&offload->flows, f->cookie);
	if (entry && entry->retired) {
		ret = zx279133_flow_entry_remove(offload, entry, f->cookie,
						 &f->stats, false);
		if (!ret)
			ret = -ENOENT;
		goto out_unlock;
	}
	if (!entry || entry->refused) {
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT rule no longer present");
		ret = -ENOENT;
		goto out_unlock;
	}
	if (entry->stale) {
		NL_SET_ERR_MSG_MOD(f->common.extack,
				   "NPPT rule state is uncertain after delete failure");
		ret = -EIO;
		goto out_unlock;
	}
	if (entry->has_age) {
		ret = zte_nppt_age_read_clear(offload->np, entry->age, &used);
		if (ret) {
			NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT age read failed");
			goto out_unlock;
		}
		if (used)
			entry->lastused = jiffies;
	}
	ret = zx279133_flow_counter_collect(offload, entry, &f->stats, false);
	if (ret)
		NL_SET_ERR_MSG_MOD(f->common.extack, "NPPT counter read/reset failed");

out_unlock:
	mutex_unlock(&offload->lock);
	return ret;
}

static void zx279133_diag_record(struct zx279133_flow_offload *offload,
				 struct flow_cls_offload *f, int ret);

static int zx279133_flow_command(struct zx279133_flow_offload *offload,
				  struct zx279133_flow_block *block,
				  struct flow_cls_offload *f)
{
#ifdef CONFIG_DEBUG_FS
	struct netlink_ext_ack local_ack;
#endif
	struct netlink_ext_ack *original_ack = f->common.extack;
	int ret;

	/* Preserve a rejection reason even for callers that supplied no extack. */
#ifdef CONFIG_DEBUG_FS
	if (!original_ack && f->command != FLOW_CLS_STATS &&
	    READ_ONCE(offload->diag.remaining) &&
	    time_before(jiffies, READ_ONCE(offload->diag.expires))) {
		memset(&local_ack, 0, sizeof(local_ack));
		f->common.extack = &local_ack;
	}
#endif
	switch (f->command) {
	case FLOW_CLS_REPLACE:
		ret = zx279133_flow_replace(offload, block, f);
		break;
	case FLOW_CLS_DESTROY:
		ret = zx279133_flow_destroy(offload, f);
		break;
	case FLOW_CLS_STATS:
		ret = zx279133_flow_stats(offload, f);
		break;
	case FLOW_CLS_STATS_AGGREGATE:
		ret = zx279133_stat_groups_collect(offload, f->stats_scope.domain);
		break;
	default:
		ret = -EOPNOTSUPP;
	}
	/* cls_api replays -EAGAIN synchronously under RTNL. A missing peer
	 * can only appear in a later request, so never ask TC to busy-loop.
	 * Flowtable has its own asynchronous retry and keeps that contract.
	 */
	if (ret == -EAGAIN && !block->flowtable)
		ret = -EBUSY;
	if (f->command != FLOW_CLS_STATS_AGGREGATE)
		zx279133_diag_record(offload, f, ret);
	f->common.extack = original_ack;
	return ret;
}

static int zx279133_flow_block_cb(enum tc_setup_type type, void *type_data,
				  void *cb_priv)
{
	struct zx279133_flow_block *block = cb_priv;
	struct flow_cls_offload *f = type_data;
	int ret;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;
	if (f->command == FLOW_CLS_STATS_AGGREGATE) {
		if (!block->flowtable)
			return -EOPNOTSUPP;
		f->aggregate_stats_supported = true;
	}
	ret = zte_nppt_begin(block->offload->np);
	if (ret)
		return ret == -EAGAIN && !block->flowtable ? -EBUSY : ret;
	ret = block->offload->detached ? -ENODEV :
		zx279133_flow_command(block->offload, block, f);
	zte_nppt_end(block->offload->np);
	return ret;
}

static void zx279133_offload_release(struct kref *ref)
{
	struct zx279133_flow_offload *offload =
		container_of(ref, struct zx279133_flow_offload, ref);

#ifdef CONFIG_DEBUG_FS
	kfree(offload->diag.events);
#endif
	rhashtable_destroy(&offload->reply_flows);
	rhashtable_destroy(&offload->key_flows);
	xa_destroy(&offload->flows);
	bitmap_free(offload->ddr_used);
	zte_nppt_put(offload->np);
	kfree(offload);
}

static void zx279133_flow_block_release(void *cb_priv)
{
	struct zx279133_flow_block *block = cb_priv;

	kref_put(&block->offload->ref, zx279133_offload_release);
	kfree(block);
	module_put(THIS_MODULE);
}

static int
zx279133_flow_entries_clear(struct zx279133_flow_offload *offload,
			    bool clear_hardware, bool retire)
{
	struct zx279133_flow_entry *entry;
	unsigned long index;
	int ret;

	mutex_lock(&offload->lock);
	xa_for_each(&offload->flows, index, entry) {
		if (retire && entry->retired)
			continue;
		if (!clear_hardware && !entry->refused && !entry->retired)
			continue;
		if (zx279133_flow_entry_remove(offload, entry, index, NULL, retire))
			dev_warn(offload->dev,
				 "quarantined hardware flow %lu after delete failure\n", index);
	}
	ret = zx279133_clients_clear(offload, clear_hardware);
	xa_for_each(&offload->flows, index, entry)
		if (!retire || (!entry->retired && !entry->refused)) {
			ret = -EIO;
			break;
		}
	mutex_unlock(&offload->lock);
	return ret;
}

/* Whether a device of this flowtable is still bound to the driver. */
static bool zx279133_flow_block_bound(struct zx279133_flow_offload *offload,
				      const struct flow_block *fblock)
{
	struct flow_block_cb *block_cb;

	list_for_each_entry(block_cb, &offload->block_cb_list, driver_list) {
		struct zx279133_flow_block *block = block_cb->cb_priv;

		if (block->fblock == fblock)
			return true;
	}
	return false;
}

static u8 zx279133_indr_cookie;

static int zx279133_flow_setup_block_ext(struct zx279133_flow_offload *offload,
					 struct net_device *ndev,
					 struct flow_block_offload *f,
					 bool flowtable, void *indr_data,
					 void (*indr_cleanup)(struct flow_block_cb *))
{
	struct zx279133_flow_block *block;
	struct flow_block_cb *block_cb;
	flow_setup_cb_t *cb = zx279133_flow_block_cb;

	if ((f->command != FLOW_BLOCK_UNBIND && !tc_can_offload(ndev) &&
	     !zte_nppt_is_vport_dev(offload->np, ndev)) ||
	    f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;
	f->driver_block_list = &offload->block_cb_list;

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		block_cb = flow_block_cb_lookup(f->block, cb, ndev);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}
		block = kzalloc(sizeof(*block), GFP_KERNEL);
		if (!block)
			return -ENOMEM;
		block->offload = offload;
		block->ndev = ndev;
		block->fblock = f->block;
		block->flowtable = flowtable;
		if (indr_cleanup)
			block_cb = flow_indr_block_cb_alloc(
				cb, ndev, block, zx279133_flow_block_release,
				f, ndev, NULL, indr_data,
				&zx279133_indr_cookie, indr_cleanup);
		else
			block_cb = flow_block_cb_alloc(
				cb, ndev, block, zx279133_flow_block_release);
		if (IS_ERR(block_cb)) {
			kfree(block);
			return PTR_ERR(block_cb);
		}
		if (!try_module_get(THIS_MODULE)) {
			/* No release callback ownership has been transferred yet. */
			block_cb->release = NULL;
			if (indr_cleanup)
				list_del(&block_cb->indr.list);
			flow_block_cb_free(block_cb);
			kfree(block);
			return -ENODEV;
		}
		kref_get(&offload->ref);
		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		mutex_lock(&offload->lock);
		list_add_tail(&block_cb->driver_list, &offload->block_cb_list);
		mutex_unlock(&offload->lock);
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, cb, ndev);
		if (!block_cb)
			return -ENOENT;
		if (!flow_block_cb_decref(block_cb)) {
			bool still_bound;

			if (indr_cleanup)
				flow_indr_block_cb_remove(block_cb, f);
			else
				flow_block_cb_remove(block_cb, f);
			mutex_lock(&offload->lock);
			list_del(&block_cb->driver_list);
			still_bound = zx279133_flow_block_bound(offload,
								f->block);
			mutex_unlock(&offload->lock);
			if (!still_bound)
				zx279133_flow_entries_clear_block(offload,
								  f->block);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static int zx279133_flow_setup_block(struct zx279133_flow_offload *offload,
				     struct net_device *ndev,
				     struct flow_block_offload *f,
				     bool flowtable)
{
	return zx279133_flow_setup_block_ext(offload, ndev, f, flowtable,
					     NULL, NULL);
}

static int zx279133_offload_indr_setup_cb(
	struct net_device *ndev, struct Qdisc *sch, void *cb_priv,
	enum tc_setup_type type, void *type_data, void *data,
	void (*cleanup)(struct flow_block_cb *block_cb))
{
	struct zx279133_flow_offload *offload, *target = NULL;
	struct flow_block_offload *block_offload = type_data;
	struct flow_block_cb *block_cb;
	bool bound;
	int ret;

	(void)sch;
	(void)cb_priv;
	if (!ndev || !block_offload ||
	    (type != TC_SETUP_FT && type != TC_SETUP_BLOCK))
		return -EOPNOTSUPP;

	mutex_lock(&zx279133_offload_instances_lock);
	list_for_each_entry(offload, &zx279133_offload_instances, instance_node) {
		bound = false;
		if (block_offload->command == FLOW_BLOCK_UNBIND) {
			mutex_lock(&offload->lock);
			list_for_each_entry(block_cb, &offload->block_cb_list,
					    driver_list) {
				struct zx279133_flow_block *block = block_cb->cb_priv;

				if (block->ndev == ndev &&
				    block->fblock == block_offload->block) {
					bound = true;
					break;
				}
			}
			mutex_unlock(&offload->lock);
		}
		if (!READ_ONCE(offload->detached) &&
		    (bound || zte_nppt_is_vport_dev(offload->np, ndev))) {
			kref_get(&offload->ref);
			target = offload;
			break;
		}
	}
	mutex_unlock(&zx279133_offload_instances_lock);
	if (!target)
		return -EOPNOTSUPP;

	if (type == TC_SETUP_FT && data) {
		struct nf_flowtable *ft = data;

		down_write(&ft->flow_block_lock);
		ret = zx279133_flow_setup_block_ext(target, ndev, type_data,
						    true, data, cleanup);
		up_write(&ft->flow_block_lock);
	} else {
		ret = zx279133_flow_setup_block_ext(target, ndev, type_data,
						    false, data, cleanup);
	}
	kref_put(&target->ref, zx279133_offload_release);
	return ret;
}

#ifdef CONFIG_DEBUG_FS
/* One line per hardware flow, with the SDT29 counters read live. */
static int zx279133_flows_show(struct seq_file *s, void *unused)
{
	struct zx279133_flow_offload *offload = s->private;
	struct zx279133_flow_entry *entry;
	unsigned long index;
	u64 packets, bytes;
	int ret;

	ret = zte_nppt_try_begin(offload->np);
	if (ret)
		return ret;
	mutex_lock(&offload->lock);
	xa_for_each(&offload->flows, index, entry) {
		if (entry->retired) {
			seq_printf(s, "%16phN retired packets %llu ip_bytes %llu\n",
				   entry->key, entry->final_stats.pkts,
				   entry->final_stats.bytes);
			continue;
		}
		if (entry->refused) {
			seq_printf(s, "%16phN %s refused pppoe tun4in6 %u\n",
				   entry->key,
				   entry->lan_routed ? "lan" : "up",
				   entry->tun_4in6);
			continue;
		}
		seq_printf(s, "%16phN %s %s wanid %u pppoe %d tun4in6 %u snat %d snat6 %d dnat6 %d age %u wan_vlan %d queue %u",
			   entry->key, entry->lan_routed ? "lan" :
			   entry->upstream ? "up" : "down",
			   entry->full ? "full" : "multi", entry->wanid,
			   entry->pppoe, entry->tun_4in6, entry->snat,
			   !!(entry->nat_users & ZX279133_WANID_USER_SNAT6),
			   !!(entry->nat_users & ZX279133_WANID_USER_DNAT6),
			   entry->age,
			   entry->wan_vlan, entry->spec.data.egress_queue);
		if (entry->spec.data.police_set)
			seq_printf(s, " meter %u", entry->spec.data.meter_bucket);
		if (entry->in_ddr)
			seq_printf(s, " ddr %u", entry->ddr_bucket);
		else
			seq_printf(s, " zcam %u/%u/%u", entry->zblock,
				   entry->zcell, entry->zaddr);
		if (entry->has_stat &&
		    !zte_nppt_stats_read(offload->np, entry->stat,
					      &packets, &bytes))
			seq_printf(s, " stat %u packets %llu bytes %llu",
				   entry->stat, packets, bytes);
		seq_putc(s, '\n');
	}
	zte_nppt_hosts_show(offload->np, s);
	mutex_unlock(&offload->lock);
	zte_nppt_end(offload->np);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_flows);

static int zx279133_flows_debugfs_init(struct zx279133_flow_offload *offload)
{
	char name[80];

	snprintf(name, sizeof(name), "zx279133-flows-%s", dev_name(offload->dev));
	offload->debugfs = debugfs_create_file(name, 0400, NULL, offload,
					      &zx279133_flows_fops);
	return 0;
}
#else
static int zx279133_flows_debugfs_init(struct zx279133_flow_offload *offload)
{
	return 0;
}
#endif

#include "zx279133-offload-debug.h"

static void zx279133_offload_ft_resync_fn(struct work_struct *work)
{
	nf_flow_table_hw_resync(&init_net);
}
static DECLARE_WORK(zx279133_ft_resync_work, zx279133_offload_ft_resync_fn);

static void zx279133_offload_push_dead_mac(struct zx279133_flow_offload *offload,
					   const u8 *ha)
{
	u8 k;

	if (!is_valid_ether_addr(ha))
		return;
	for (k = 0; k < offload->dead_mac_count; k++)
		if (ether_addr_equal(offload->dead_mac[k], ha))
			return;
	if (offload->dead_mac_count < ARRAY_SIZE(offload->dead_mac)) {
		ether_addr_copy(offload->dead_mac[offload->dead_mac_count++],
				ha);
	} else {
		memmove(&offload->dead_mac[0], &offload->dead_mac[1],
			(ARRAY_SIZE(offload->dead_mac) - 1) * ETH_ALEN);
		ether_addr_copy(
			offload->dead_mac[ARRAY_SIZE(offload->dead_mac) - 1],
			ha);
	}
}

static void zx279133_offload_addr_work(struct work_struct *work)
{
	struct zx279133_flow_offload *offload =
		container_of(work, struct zx279133_flow_offload, addr_work.work);
	__be32 dead[ARRAY_SIZE(offload->dead_v4)];
	struct in6_addr dead6[ARRAY_SIZE(offload->dead_v6)];
	u8 dead6_plen[ARRAY_SIZE(offload->dead_v6)];
	u8 dead_mac[ARRAY_SIZE(offload->dead_mac)][ETH_ALEN];
	struct zx279133_neigh_ev neigh_ev[ARRAY_SIZE(offload->neigh_ev)];
	struct zx279133_flow_entry *entry;
	unsigned long index;
	bool overflow, overflow6, retired = false;
	u8 dead_cnt, dead6_cnt, dead_mac_cnt, neigh_cnt;
	int ret;

	if (READ_ONCE(offload->detached))
		return;

	ret = zte_nppt_try_begin(offload->np);
	if (ret == -EAGAIN) {
		if (!READ_ONCE(offload->detached))
			mod_delayed_work(system_dfl_wq, &offload->addr_work,
					 msecs_to_jiffies(10));
		return;
	}
	if (ret)
		return;
	if (READ_ONCE(offload->detached)) {
		zte_nppt_end(offload->np);
		return;
	}

	spin_lock_bh(&offload->addr_lock);
	dead_cnt = offload->dead_v4_count;
	overflow = offload->dead_v4_overflow;
	if (dead_cnt)
		memcpy(dead, offload->dead_v4, dead_cnt * sizeof(dead[0]));
	offload->dead_v4_count = 0;
	offload->dead_v4_overflow = false;
	dead6_cnt = offload->dead_v6_count;
	overflow6 = offload->dead_v6_overflow;
	if (dead6_cnt) {
		memcpy(dead6, offload->dead_v6, dead6_cnt * sizeof(dead6[0]));
		memcpy(dead6_plen, offload->dead_v6_plen,
		       dead6_cnt * sizeof(dead6_plen[0]));
	}
	offload->dead_v6_count = 0;
	offload->dead_v6_overflow = false;
	dead_mac_cnt = offload->dead_mac_count;
	if (dead_mac_cnt)
		memcpy(dead_mac, offload->dead_mac,
		       dead_mac_cnt * sizeof(dead_mac[0]));
	offload->dead_mac_count = 0;
	neigh_cnt = offload->neigh_ev_count;
	if (neigh_cnt)
		memcpy(neigh_ev, offload->neigh_ev,
		       neigh_cnt * sizeof(neigh_ev[0]));
	offload->neigh_ev_count = 0;
	spin_unlock_bh(&offload->addr_lock);

	mutex_lock(&offload->lock);
	xa_for_each(&offload->flows, index, entry) {
		bool match = false;
		u8 k;

		if (entry->retired || entry->refused)
			continue;

		if (!entry->spec.pppoe_sid) {
			for (k = 0; !match && k < dead_mac_cnt; k++) {
				if (ether_addr_equal(
					    entry->spec.data.eth.h_dest,
					    dead_mac[k]))
					match = true;
			}
		}

		if (entry->spec.ipv6) {
			if (overflow6)
				match = true;
			for (k = 0; !match && k < dead6_cnt; k++) {
				u8 plen = dead6_plen[k];

				if ((plen >= 128U ?
				     ipv6_addr_equal(&entry->spec.data.src_v6, &dead6[k]) :
				     ipv6_prefix_equal(&entry->spec.data.src_v6, &dead6[k], plen)) ||
				    (plen >= 128U ?
				     ipv6_addr_equal(&entry->spec.data.dst_v6, &dead6[k]) :
				     ipv6_prefix_equal(&entry->spec.data.dst_v6, &dead6[k], plen)) ||
				    (plen >= 128U ?
				     ipv6_addr_equal(&entry->spec.xlate_src_v6, &dead6[k]) :
				     ipv6_prefix_equal(&entry->spec.xlate_src_v6, &dead6[k], plen)) ||
				    (plen >= 128U ?
				     ipv6_addr_equal(&entry->spec.xlate_dst_v6, &dead6[k]) :
				     ipv6_prefix_equal(&entry->spec.xlate_dst_v6, &dead6[k], plen)))
					match = true;
			}
			if (!match && !entry->spec.pppoe_sid) {
				for (k = 0; !match && k < neigh_cnt; k++) {
					if (neigh_ev[k].family != AF_INET6 ||
					    !ipv6_addr_equal(
						    &entry->spec.xlate_dst_v6,
						    &neigh_ev[k].v6))
						continue;
					if (!neigh_ev[k].valid ||
					    !ether_addr_equal(
						    entry->spec.data.eth.h_dest,
						    neigh_ev[k].ha))
						match = true;
				}
			}
			if (!match)
				continue;
			if (!zx279133_flow_entry_remove(offload, entry, index, NULL, true))
				retired = true;
			continue;
		}

		if (entry->spec.tun_4in6) {
			if (overflow6)
				match = true;
			if (!match && (dead6_cnt || neigh_cnt)) {
				struct in6_addr tun_s, tun_d;

				zx279133_decode_ipv6_words(
					entry->spec.tun_sipv6, &tun_s);
				zx279133_decode_ipv6_words(
					entry->spec.tun_dipv6, &tun_d);
				for (k = 0; !match && k < dead6_cnt; k++) {
					u8 plen = dead6_plen[k];

					if ((plen >= 128U ?
					     ipv6_addr_equal(&tun_s, &dead6[k]) :
					     ipv6_prefix_equal(&tun_s, &dead6[k], plen)) ||
					    (plen >= 128U ?
					     ipv6_addr_equal(&tun_d, &dead6[k]) :
					     ipv6_prefix_equal(&tun_d, &dead6[k], plen)))
						match = true;
				}
				if (!match && !entry->spec.pppoe_sid) {
					for (k = 0; !match && k < neigh_cnt;
					     k++) {
						if (neigh_ev[k].family ==
							    AF_INET6 &&
						    !neigh_ev[k].valid &&
						    ipv6_addr_equal(
							    &tun_d,
							    &neigh_ev[k].v6))
							match = true;
					}
				}
			}
		}

		for (k = 0; !match && k < dead_cnt; k++) {
			if (entry->spec.data.tuple.src_addr == dead[k] ||
			    entry->spec.data.tuple.dst_addr == dead[k] ||
			    entry->spec.xlate.src_addr == dead[k] ||
			    entry->spec.xlate.dst_addr == dead[k]) {
				match = true;
				break;
			}
		}
		if (!match && !entry->spec.pppoe_sid &&
		    !entry->spec.tun_4in6) {
			for (k = 0; !match && k < neigh_cnt; k++) {
				if (neigh_ev[k].family != AF_INET ||
				    entry->spec.xlate.dst_addr !=
					    neigh_ev[k].v4)
					continue;
				if (!neigh_ev[k].valid ||
				    !ether_addr_equal(
					    entry->spec.data.eth.h_dest,
					    neigh_ev[k].ha))
					match = true;
			}
		}
		if (!match && entry->snat && (entry->pppoe || entry->flowtable) &&
		    !zx279133_ipv4_local_active(read_pnet(&entry->net),
						entry->spec.xlate.src_addr))
			match = true;
		if (!match && overflow && !entry->upstream && entry->flowtable &&
		    entry->spec.xlate.dst_addr != entry->spec.data.tuple.dst_addr &&
		    !zx279133_ipv4_local_active(read_pnet(&entry->net),
						entry->spec.data.tuple.dst_addr))
			match = true;
		if (!match)
			continue;

		if (!zx279133_flow_entry_remove(offload, entry, index, NULL, true))
			retired = true;
		else
			dev_warn(offload->dev,
				 "quarantined hardware flow %lu after IPv4 address change\n",
				 index);
	}
	mutex_unlock(&offload->lock);
	zte_nppt_end(offload->np);

	if (retired)
		nf_flow_table_hw_resync(&init_net);
}

static int zx279133_offload_inetaddr_event(struct notifier_block *nb,
					   unsigned long event, void *ptr)
{
	struct in_ifaddr *ifa = ptr;
	struct zx279133_flow_offload *offload;

	if (!ifa || (event != NETDEV_DOWN && event != NETDEV_UP))
		return NOTIFY_DONE;

	mutex_lock(&zx279133_offload_instances_lock);
	list_for_each_entry(offload, &zx279133_offload_instances, instance_node) {
		if (READ_ONCE(offload->detached))
			continue;
		if (event == NETDEV_DOWN && ifa->ifa_local) {
			u8 k;
			bool seen = false;

			spin_lock_bh(&offload->addr_lock);
			for (k = 0; k < offload->dead_v4_count; k++) {
				if (offload->dead_v4[k] == ifa->ifa_local) {
					seen = true;
					break;
				}
			}
			if (!seen) {
				if (offload->dead_v4_count <
				    ARRAY_SIZE(offload->dead_v4))
					offload->dead_v4[offload->dead_v4_count++] =
						ifa->ifa_local;
				else
					offload->dead_v4_overflow = true;
			}
			spin_unlock_bh(&offload->addr_lock);
		}
		mod_delayed_work(system_dfl_wq, &offload->addr_work, 0);
	}
	mutex_unlock(&zx279133_offload_instances_lock);
	schedule_work(&zx279133_ft_resync_work);
	return NOTIFY_DONE;
}

static struct notifier_block zx279133_offload_inetaddr_nb = {
	.notifier_call = zx279133_offload_inetaddr_event,
};

#if IS_ENABLED(CONFIG_IPV6)
static int zx279133_offload_inet6addr_event(struct notifier_block *nb,
					    unsigned long event, void *ptr)
{
	struct inet6_ifaddr *ifa6 = ptr;
	struct zx279133_flow_offload *offload;

	if (!ifa6 || (event != NETDEV_DOWN && event != NETDEV_UP))
		return NOTIFY_DONE;

	mutex_lock(&zx279133_offload_instances_lock);
	list_for_each_entry(offload, &zx279133_offload_instances, instance_node) {
		if (READ_ONCE(offload->detached))
			continue;
		if (event == NETDEV_DOWN && !ipv6_addr_any(&ifa6->addr)) {
			u8 plen = ((ipv6_addr_type(&ifa6->addr) &
				    IPV6_ADDR_LINKLOCAL) ||
				   !ifa6->prefix_len ||
				   ifa6->prefix_len > 128U) ?
				  128U : (u8)ifa6->prefix_len;
			u8 k;
			bool seen = false;

			spin_lock_bh(&offload->addr_lock);
			for (k = 0; k < offload->dead_v6_count; k++) {
				if (ipv6_addr_equal(&offload->dead_v6[k],
						    &ifa6->addr)) {
					if (plen < offload->dead_v6_plen[k])
						offload->dead_v6_plen[k] = plen;
					seen = true;
					break;
				}
			}
			if (!seen) {
				if (offload->dead_v6_count <
				    ARRAY_SIZE(offload->dead_v6)) {
					u8 idx = offload->dead_v6_count++;

					offload->dead_v6[idx] = ifa6->addr;
					offload->dead_v6_plen[idx] = plen;
				} else {
					offload->dead_v6_overflow = true;
				}
			}
			spin_unlock_bh(&offload->addr_lock);
		}
		mod_delayed_work(system_dfl_wq, &offload->addr_work, 0);
	}
	mutex_unlock(&zx279133_offload_instances_lock);
	schedule_work(&zx279133_ft_resync_work);
	return NOTIFY_DONE;
}

static struct notifier_block zx279133_offload_inet6addr_nb = {
	.notifier_call = zx279133_offload_inet6addr_event,
};
#endif

static bool zx279133_neigh_ip_match(u8 family, __be32 v4,
				    const struct in6_addr *v6,
				    u8 other_family, __be32 other_v4,
				    const struct in6_addr *other_v6)
{
	if (family != other_family)
		return false;
	return family == AF_INET ? (v4 == other_v4) :
				   ipv6_addr_equal(v6, other_v6);
}

static int zx279133_offload_netevent(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct neighbour *n = ptr;
	struct zx279133_flow_offload *offload;
	struct in6_addr v6 = {};
	__be32 v4 = 0;
	u8 ha[ETH_ALEN];
	u8 family, nud;
	bool dead, ha_ok;

	if (event != NETEVENT_NEIGH_UPDATE || !n || !n->tbl || !n->dev ||
	    (n->dev->flags & (IFF_LOOPBACK | IFF_POINTOPOINT | IFF_NOARP)) ||
	    n->dev->addr_len != ETH_ALEN)
		return NOTIFY_DONE;

	family = n->tbl->family;
	if (family == AF_INET) {
		memcpy(&v4, n->primary_key, sizeof(v4));
		if (!v4 || ipv4_is_multicast(v4) || ipv4_is_lbcast(v4) ||
		    ipv4_is_loopback(v4))
			return NOTIFY_DONE;
	} else if (family == AF_INET6) {
		memcpy(&v6, n->primary_key, sizeof(v6));
		if (ipv6_addr_any(&v6) || ipv6_addr_is_multicast(&v6) ||
		    ipv6_addr_loopback(&v6))
			return NOTIFY_DONE;
	} else {
		return NOTIFY_DONE;
	}

	nud = READ_ONCE(n->nud_state);
	dead = READ_ONCE(n->dead);
	if (dead && !(nud & NUD_FAILED))
		return NOTIFY_DONE;
	if (!(nud & (NUD_VALID | NUD_FAILED)))
		return NOTIFY_DONE;

	neigh_ha_snapshot(ha, n, n->dev);
	ha_ok = is_valid_ether_addr(ha);
	if ((nud & NUD_VALID) && !ha_ok)
		return NOTIFY_DONE;

	rcu_read_lock();
	list_for_each_entry_rcu(offload, &zx279133_offload_instances,
				instance_node) {
		struct zx279133_neigh_known *known = NULL;
		struct zx279133_neigh_ev *ev = NULL;
		bool wake = false;
		u8 k;

		if (READ_ONCE(offload->detached))
			continue;

		spin_lock_bh(&offload->addr_lock);
		for (k = 0; k < ARRAY_SIZE(offload->neigh_known); k++) {
			struct zx279133_neigh_known *cand =
				&offload->neigh_known[k];

			if (cand->used &&
			    zx279133_neigh_ip_match(family, v4, &v6,
						    cand->family, cand->v4,
						    &cand->v6)) {
				known = cand;
				break;
			}
		}

		if (nud & NUD_VALID) {
			if (known && ether_addr_equal(known->ha, ha)) {
				spin_unlock_bh(&offload->addr_lock);
				continue;
			}
			if (known) {
				zx279133_offload_push_dead_mac(offload,
							       known->ha);
				ether_addr_copy(known->ha, ha);
			} else {
				u8 slot = offload->neigh_known_cursor++ &
					  (ARRAY_SIZE(offload->neigh_known) - 1);

				known = &offload->neigh_known[slot];
				known->used = true;
				known->family = family;
				ether_addr_copy(known->ha, ha);
				if (family == AF_INET)
					known->v4 = v4;
				else
					known->v6 = v6;
			}
			wake = true;
		} else {
			/* NUD_FAILED: ignore unresolved dead-IP probes */
			if (!known && !ha_ok) {
				spin_unlock_bh(&offload->addr_lock);
				continue;
			}
			if (known) {
				zx279133_offload_push_dead_mac(offload,
							       known->ha);
				known->used = false;
			}
			if (ha_ok)
				zx279133_offload_push_dead_mac(offload, ha);
			wake = true;
		}

		for (k = 0; k < offload->neigh_ev_count; k++) {
			if (zx279133_neigh_ip_match(family, v4, &v6,
						    offload->neigh_ev[k].family,
						    offload->neigh_ev[k].v4,
						    &offload->neigh_ev[k].v6)) {
				ev = &offload->neigh_ev[k];
				break;
			}
		}
		if (!ev && offload->neigh_ev_count <
				   ARRAY_SIZE(offload->neigh_ev))
			ev = &offload->neigh_ev[offload->neigh_ev_count++];
		if (ev) {
			ev->family = family;
			ev->valid = !!(nud & NUD_VALID);
			if (ev->valid)
				ether_addr_copy(ev->ha, ha);
			else
				eth_zero_addr(ev->ha);
			if (family == AF_INET)
				ev->v4 = v4;
			else
				ev->v6 = v6;
		}
		spin_unlock_bh(&offload->addr_lock);

		if (wake && !READ_ONCE(offload->detached))
			mod_delayed_work(system_dfl_wq, &offload->addr_work, 0);
	}
	rcu_read_unlock();
	return NOTIFY_DONE;
}

static struct notifier_block zx279133_offload_netevent_nb = {
	.notifier_call = zx279133_offload_netevent,
};

static struct zte_nppt *zx279133_sqm_active_np;

static void zx279133_sqm_hw_sync_port_hint(u16 port, u8 hint)
{
	struct zte_nppt *np = READ_ONCE(zx279133_sqm_active_np);

	if (np)
		zte_nppt_seddr_port_hint_set(np, port, hint);
}

static u32 zx279133_sqm_hw_cap_buckets_max(void)
{
	struct zte_nppt *np = READ_ONCE(zx279133_sqm_active_np);

	return np ? zte_nppt_meter_flow_capacity(np) : 32U;
}

static u32 zx279133_sqm_hw_seddr_mb(void)
{
	struct zte_nppt *np = READ_ONCE(zx279133_sqm_active_np);

	return np ? zte_nppt_seddr_mb(np) : 0U;
}

static u64 zx279133_sqm_hw_port_hits(void)
{
	struct zte_nppt *np = READ_ONCE(zx279133_sqm_active_np);

	return np ? zte_nppt_seddr_port_hits(np) : 0ULL;
}

static const struct nf_sqm_hw_accel_ops zx279133_sqm_hw_ops = {
	.sync_port_hint		= zx279133_sqm_hw_sync_port_hint,
	.cap_buckets_max	= zx279133_sqm_hw_cap_buckets_max,
	.seddr_mb		= zx279133_sqm_hw_seddr_mb,
	.port_hw_hits		= zx279133_sqm_hw_port_hits,
};

static void *zx279133_offload_attach(struct zte_nppt *np, struct device *dev)
{
	struct zx279133_flow_offload *offload;
	struct zte_nppt_info info;
	int ret;

	zte_nppt_get_info(np, &info);
	if (info.api_version != ZTE_NPPT_API_VERSION ||
	    info.ikey_depth != ZX279133_FAST_IKEY_DEPTH ||
	    info.stat_depth != ZX279133_FAST_STAT_DEPTH ||
	    info.age_depth != ZX279133_FAST_AGE_DEPTH ||
	    info.ddr_bytes != ZTE_NPPT_DDR_BYTES)
		return ERR_PTR(-EPROTONOSUPPORT);
	offload = kzalloc(sizeof(*offload), GFP_KERNEL);
	if (!offload)
		return ERR_PTR(-ENOMEM);
	offload->np = np;
	offload->dev = dev;
	kref_init(&offload->ref);
	offload->ddr_used = bitmap_zalloc(ZX279133_DDR_BUCKETS, GFP_KERNEL);
	if (!offload->ddr_used) {
		ret = -ENOMEM;
		goto free;
	}
	mutex_init(&offload->lock);
	spin_lock_init(&offload->addr_lock);
	INIT_DELAYED_WORK(&offload->addr_work, zx279133_offload_addr_work);
	INIT_LIST_HEAD(&offload->instance_node);
	xa_init(&offload->flows);
	hash_init(offload->stat_groups);
	ret = rhashtable_init(&offload->key_flows, &zx279133_flow_key_ht_params);
	if (ret)
		goto bitmap;
	ret = rhashtable_init(&offload->reply_flows, &zx279133_flow_reply_ht_params);
	if (ret)
		goto keys;
	INIT_LIST_HEAD(&offload->block_cb_list);
	zte_nppt_get(np);
	zx279133_flows_debugfs_init(offload);
	zx279133_diag_init(offload);
	mutex_lock(&zx279133_offload_instances_lock);
	offload->instance_linked = true;
	list_add_tail_rcu(&offload->instance_node, &zx279133_offload_instances);
	WRITE_ONCE(zx279133_sqm_active_np, np);
	mutex_unlock(&zx279133_offload_instances_lock);
	nf_flow_sqm_set_hw_ops(&zx279133_sqm_hw_ops);
	return offload;
keys:
	rhashtable_destroy(&offload->key_flows);
bitmap:
	bitmap_free(offload->ddr_used);
free:
	kfree(offload);
	return ERR_PTR(ret);
}

static bool zx279133_offload_active(void *priv)
{
	struct zx279133_flow_offload *offload = priv;
	struct zx279133_flow_entry *entry;
	unsigned long index;
	bool active = false;

	mutex_lock(&offload->lock);
	active = zx279133_clients_active(offload);
	xa_for_each(&offload->flows, index, entry)
		if (!entry->retired && !entry->refused) {
			active = true;
			break;
		}
	mutex_unlock(&offload->lock);
	return active;
}

static int zx279133_offload_reset(void *priv)
{
	int ret = zx279133_flow_entries_clear(priv, true, true);

	schedule_work(&zx279133_ft_resync_work);
	return ret;
}

static int zx279133_offload_detach(void *priv)
{
	struct zx279133_flow_offload *offload = priv;
	struct zte_nppt_info info;
	unsigned int i;

	WRITE_ONCE(offload->detached, true);
	nf_flow_sqm_set_hw_ops(NULL);
	mutex_lock(&zx279133_offload_instances_lock);
	if (READ_ONCE(zx279133_sqm_active_np) == offload->np)
		WRITE_ONCE(zx279133_sqm_active_np, NULL);
	if (offload->instance_linked) {
		list_del_rcu(&offload->instance_node);
		offload->instance_linked = false;
	}
	mutex_unlock(&zx279133_offload_instances_lock);
	synchronize_rcu();
	cancel_delayed_work_sync(&offload->addr_work);
	/* The supplier holds datapath_lock. No new hardware callbacks can start. */
	zte_nppt_get_info(offload->np, &info);
	zx279133_flow_entries_clear(offload, info.ready, false);
	debugfs_remove(offload->debugfs);
	zx279133_diag_remove(offload);
	if (!xa_empty(&offload->flows) || zx279133_clients_active(offload)) {
		/* Preserve uncertain hardware allocations and the module references. */
		dev_err(offload->dev, "uncleared flows quarantined; offload unload blocked\n");
		return -EIO;
	}
	for (i = 0; i < ZX279133_CLIENT_LIMITS; i++)
		zte_nppt_host_watch(offload->np, i, NULL);
	kref_put(&offload->ref, zx279133_offload_release);
	return 0;
}

static int zx279133_offload_setup_tc(void *priv, struct net_device *dev,
				    enum tc_setup_type type, void *data)
{
	if (type != TC_SETUP_FT && type != TC_SETUP_BLOCK)
		return -EOPNOTSUPP;
	return zx279133_flow_setup_block(priv, dev, data, type == TC_SETUP_FT);
}

static void zx279133_offload_recalc_queues_locked(
	struct zx279133_flow_offload *offload, bool evict_ext_police)
{
	struct zx279133_flow_entry *entry;
	struct zx279133_stat_group *ng;
	unsigned long index;
	u16 stat;
	int update_ret;
	bool has_stat;
	bool split = !evict_ext_police &&
		     zte_nppt_qos_split_enabled(offload->np);
	u8 qmask = evict_ext_police ?
		   0xffU : zte_nppt_qos_default_qmask(offload->np);

	xa_for_each(&offload->flows, index, entry) {
		struct zx279133_flow_spec new_spec;

		if (entry->retired || entry->refused || entry->stale)
			continue;
		new_spec = entry->spec;
		if (evict_ext_police && new_spec.data.police_set &&
		    ((new_spec.data.police_index & 0xffff0000U) == 0x53510000U ||
		     (new_spec.data.police_index & 0xffff0000U) == 0x53520000U)) {
			memset(&new_spec.data.police, 0,
			       sizeof(new_spec.data.police));
			new_spec.data.police_index = 0U;
			new_spec.data.police_set = false;
			new_spec.data.meter_bucket = 0U;
			new_spec.data.meter_flow_id = 0U;
		}
		new_spec.wifi_sqm_qos = new_spec.multi_port &&
					(new_spec.egress == ZX279133_FLOW_PORT_LAN ||
					 new_spec.wan_egress_ssch) &&
					new_spec.gemport >= 16U &&
					new_spec.gemport <= 46U && split;
		if (!split || !entry->spec.data.prio_explicit) {
			new_spec.data.prio_explicit = false;
			new_spec.data.egress_queue = zx279133_sqm_queue(
				&new_spec.data, new_spec.ipv6,
				new_spec.ip_proto, qmask);
		}
		if (zx279133_flow_spec_equal(&entry->spec, &new_spec))
			continue;
		stat = entry->stat;
		has_stat = entry->has_stat;
		ng = zx279133_stat_group_retag_prepare(offload, entry,
						       new_spec.data.egress_queue);
		if (ng) {
			stat = ng->id;
			has_stat = true;
		}
		update_ret = zx279133_flow_update_qos_inplace(offload, entry,
							      &new_spec,
							      stat, has_stat);
		if (update_ret) {
			if (ng)
				zx279133_stat_group_release(offload, ng);
			if (zx279133_flow_entry_remove(offload, entry, index,
						       NULL, true))
				dev_warn(offload->dev,
					 "quarantined SQM flow %lu after QoS resync\n",
					 index);
			continue;
		}
		if (ng)
			zx279133_stat_group_retag_commit(offload, entry, ng);
		zx279133_flow_notify_sqm_queue(entry->flowtable, index,
					       &entry->spec);
	}
}

static void zx279133_offload_evict_ext_meters(void *priv)
{
	struct zx279133_flow_offload *offload = priv;

	mutex_lock(&offload->lock);
	if (!offload->detached)
		zx279133_offload_recalc_queues_locked(offload, true);
	mutex_unlock(&offload->lock);
	schedule_work(&zx279133_ft_resync_work);
}

static void zx279133_offload_resync(void *priv)
{
	struct zx279133_flow_offload *offload = priv;
	bool active = false;

	mutex_lock(&offload->lock);
	if (!offload->detached) {
		zx279133_offload_recalc_queues_locked(offload, false);
		zx279133_clients_sync(offload);
		active = true;
	}
	mutex_unlock(&offload->lock);
	if (active)
		schedule_work(&zx279133_ft_resync_work);
}

static const struct zte_nppt_client_ops zx279133_offload_ops = {
	.attach = zx279133_offload_attach,
	.detach = zx279133_offload_detach,
	.setup_tc = zx279133_offload_setup_tc,
	.active = zx279133_offload_active,
	.evict_ext_meters = zx279133_offload_evict_ext_meters,
	.reset = zx279133_offload_reset,
	.resync = zx279133_offload_resync,
};

static struct zx279133_flow_offload *zx279133_ctl_acquire_offload(void)
{
	struct zx279133_flow_offload *o = NULL;

	mutex_lock(&zx279133_offload_instances_lock);
	if (!list_empty(&zx279133_offload_instances)) {
		o = list_first_entry(&zx279133_offload_instances,
				     struct zx279133_flow_offload,
				     instance_node);
		kref_get(&o->ref);
	}
	mutex_unlock(&zx279133_offload_instances_lock);
	return o;
}

static long zx279133_ctl_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	struct zx279133_flow_offload *o;
	void __user *uarg = (void __user *)arg;
	int ret = 0;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	o = zx279133_ctl_acquire_offload();
	if (!o)
		return -ENODEV;

	switch (cmd) {
	case ZTE_NPU_CTL_IOC_GET_CLIENTS: {
		struct zte_npu_clients_resp *resp;
		unsigned int i;

		resp = kzalloc(sizeof(*resp), GFP_KERNEL);
		if (!resp) {
			ret = -ENOMEM;
			break;
		}
		mutex_lock(&o->lock);
		if (READ_ONCE(o->detached)) {
			ret = -ENODEV;
		} else {
			resp->version = ZTE_NPU_CTL_VERSION;
			resp->capacity = ZX279133_CLIENT_LIMITS;
			resp->experimental_enabled =
				READ_ONCE(experimental_mac_limits) ? 1U : 0U;
			for (i = 0; i < ZX279133_CLIENT_LIMITS &&
				    resp->count < ZTE_NPU_CTL_MAX_CLIENTS; i++) {
				struct zx279133_client_limit *c = &o->clients[i];
				struct zte_npu_client_entry *e;

				if (!c->used)
					continue;
				e = &resp->entries[resp->count++];
				memcpy(e->mac, c->mac, sizeof(e->mac));
				e->slot = (u8)i;
				e->programmed = c->programmed ? 1U : 0U;
				e->error = c->error;
				e->burst_bytes = c->burst_bytes;
				e->upload_bps = c->upload;
				e->download_bps = c->download;
			}
		}
		mutex_unlock(&o->lock);
		if (!ret && copy_to_user(uarg, resp, sizeof(*resp)))
			ret = -EFAULT;
		kfree(resp);
		break;
	}
	case ZTE_NPU_CTL_IOC_SET_CLIENT: {
		struct zte_npu_client_req req;

		if (copy_from_user(&req, uarg, sizeof(req))) {
			ret = -EFAULT;
			break;
		}
		if (req.reserved != 0U || req.reserved2 != 0U) {
			ret = -EINVAL;
			break;
		}
		ret = zte_nppt_begin(o->np);
		if (ret)
			break;
		mutex_lock(&o->lock);
		if (READ_ONCE(o->detached))
			ret = -ENODEV;
		else
			ret = zx279133_client_set(o, req.mac, req.upload_bps,
						  req.download_bps,
						  req.burst_bytes);
		mutex_unlock(&o->lock);
		zte_nppt_end(o->np);
		break;
	}
	case ZTE_NPU_CTL_IOC_DUMP_FLOWS: {
		struct zte_npu_flows_req freq;
		struct zte_npu_flow_record *recs = NULL;
		struct zx279133_flow_entry *entry;
		unsigned long index;
		u32 cap, out_cnt = 0, total_zcam = 0, total_ddr = 0;

		if (copy_from_user(&freq, uarg, sizeof(freq))) {
			ret = -EFAULT;
			break;
		}
		if (freq.version != ZTE_NPU_CTL_VERSION || freq.reserved != 0U) {
			ret = -EINVAL;
			break;
		}
		cap = min_t(u32, freq.max_records, ZTE_NPU_CTL_MAX_FLOWS_BATCH);
		if (cap && !freq.records_ptr) {
			ret = -EINVAL;
			break;
		}
		if (cap) {
			recs = kvcalloc(cap, sizeof(*recs), GFP_KERNEL);
			if (!recs) {
				ret = -ENOMEM;
				break;
			}
		}
		ret = zte_nppt_begin(o->np);
		if (ret) {
			kvfree(recs);
			break;
		}
		mutex_lock(&o->lock);
		if (READ_ONCE(o->detached)) {
			ret = -ENODEV;
		} else {
			xa_for_each(&o->flows, index, entry) {
				u64 packets = 0, bytes = 0;
				struct zte_npu_flow_record *r;

				if (entry->retired || entry->refused)
					continue;
				if (entry->in_ddr)
					total_ddr++;
				else
					total_zcam++;
				if (!recs || out_cnt >= cap)
					continue;
				r = &recs[out_cnt++];
				memcpy(r->key, entry->key, sizeof(r->key));
				if (entry->upstream)
					r->flags |= ZTE_NPU_FLOW_F_UPSTREAM;
				if (entry->lan_routed)
					r->flags |= ZTE_NPU_FLOW_F_LAN_ROUTED;
				if (entry->in_ddr)
					r->flags |= ZTE_NPU_FLOW_F_IN_DDR;
				r->queue = entry->spec.data.egress_queue;
				if (entry->spec.data.police_set) {
					r->flags |= ZTE_NPU_FLOW_F_POLICE_SET;
					r->meter_bucket = entry->spec.data.meter_bucket;
				}
				if (entry->has_stat &&
				    !zte_nppt_stats_read(o->np, entry->stat,
							 &packets, &bytes)) {
					r->flags |= ZTE_NPU_FLOW_F_HAS_STAT;
					if (entry->stat_group)
						r->flags |= ZTE_NPU_FLOW_F_STAT_SHARED;
					r->packets = packets;
					r->bytes = bytes;
				}
			}
		}
		mutex_unlock(&o->lock);
		zte_nppt_end(o->np);
		if (!ret && out_cnt &&
		    copy_to_user(u64_to_user_ptr(freq.records_ptr), recs,
				 (size_t)out_cnt * sizeof(*recs)))
			ret = -EFAULT;
		kvfree(recs);
		if (!ret) {
			freq.version = ZTE_NPU_CTL_VERSION;
			freq.count = out_cnt;
			freq.total_zcam = total_zcam;
			freq.total_ddr = total_ddr;
			if (copy_to_user(uarg, &freq, sizeof(freq)))
				ret = -EFAULT;
		}
		break;
	}
	case ZTE_NPU_CTL_IOC_GET_QOS_STATUS: {
		struct zte_npu_qos_status *qst;

		qst = kzalloc(sizeof(*qst), GFP_KERNEL);
		if (!qst) {
			ret = -ENOMEM;
			break;
		}
		ret = zte_nppt_qos_status(o->np, qst);
		if (!ret) {
			if (READ_ONCE(experimental_police))
				qst->flags |= ZTE_NPU_QOS_F_POLICE_ENABLED;
			if (READ_ONCE(experimental_mac_limits))
				qst->flags |= ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED;
			if (READ_ONCE(experimental_nat66))
				qst->flags |= ZTE_NPU_QOS_F_NAT66_ENABLED;
			if (READ_ONCE(tun_4in6_pppoe))
				qst->flags |= ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED;
			if (copy_to_user(uarg, qst, sizeof(*qst)))
				ret = -EFAULT;
		}
		kfree(qst);
		break;
	}
	case ZTE_NPU_CTL_IOC_QOS_OP: {
		struct zte_npu_qos_op_req qreq;

		if (copy_from_user(&qreq, uarg, sizeof(qreq))) {
			ret = -EFAULT;
			break;
		}
		if (qreq.version != ZTE_NPU_CTL_VERSION ||
		    qreq.reserved != 0U || qreq.reserved2 != 0U) {
			ret = -EINVAL;
			break;
		}
		if (READ_ONCE(o->detached)) {
			ret = -ENODEV;
			break;
		}
		if (qreq.op == ZTE_NPU_QOS_OP_SET_FLAGS &&
		    ((qreq.flags_mask & ~ZTE_NPU_QOS_F_ALL_MASK) ||
		     (qreq.flags_val & ~ZTE_NPU_QOS_F_ALL_MASK))) {
			ret = -EINVAL;
			break;
		}
		ret = zte_nppt_qos_op(o->np, &qreq);
		if (!ret && qreq.op == ZTE_NPU_QOS_OP_SET_FLAGS) {
			if (qreq.flags_mask & ZTE_NPU_QOS_F_POLICE_ENABLED)
				WRITE_ONCE(experimental_police,
					   !!(qreq.flags_val &
					      ZTE_NPU_QOS_F_POLICE_ENABLED));
			if (qreq.flags_mask & ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED)
				WRITE_ONCE(experimental_mac_limits,
					   !!(qreq.flags_val &
					      ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED));
			if (qreq.flags_mask & ZTE_NPU_QOS_F_NAT66_ENABLED)
				WRITE_ONCE(experimental_nat66,
					   !!(qreq.flags_val &
					      ZTE_NPU_QOS_F_NAT66_ENABLED));
			if (qreq.flags_mask & ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED)
				WRITE_ONCE(tun_4in6_pppoe,
					   !!(qreq.flags_val &
					      ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED));
		}
		break;
	}
	case ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS: {
		struct zte_npu_wan_ports_req *wreq;

		wreq = kzalloc(sizeof(*wreq), GFP_KERNEL);
		if (!wreq) {
			ret = -ENOMEM;
			break;
		}
		if (copy_from_user(wreq, uarg, sizeof(*wreq))) {
			kfree(wreq);
			ret = -EFAULT;
			break;
		}
		if (wreq->version != ZTE_NPU_CTL_VERSION) {
			kfree(wreq);
			ret = -EINVAL;
			break;
		}
		if (READ_ONCE(o->detached))
			ret = -ENODEV;
		else
			ret = zte_nppt_sync_wan_ports(o->np, wreq);
		if (!ret && copy_to_user(uarg, wreq, sizeof(*wreq)))
			ret = -EFAULT;
		kfree(wreq);
		break;
	}
	case ZTE_NPU_CTL_IOC_SQM_SNAP: {
#ifdef CONFIG_NF_FLOW_TABLE_SQM
		struct zte_npu_sqm_snap_req *sreq;
		struct nf_sqm_snap_kreq *kreq;

		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_wl_entry) !=
			     sizeof(struct nf_sqm_wl_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_app_hit) !=
			     sizeof(struct nf_sqm_app_hit_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_flow_cap_entry) !=
			     sizeof(struct nf_sqm_flow_cap_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_client_entry) !=
			     sizeof(struct nf_sqm_client_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_port_entry) !=
			     sizeof(struct nf_sqm_port_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_qstat) !=
			     sizeof(struct nf_sqm_qstat_rec));

		sreq = kzalloc(sizeof(*sreq), GFP_KERNEL);
		kreq = kzalloc(sizeof(*kreq), GFP_KERNEL);
		if (!sreq || !kreq) {
			kfree(sreq);
			kfree(kreq);
			ret = -ENOMEM;
			break;
		}
		if (copy_from_user(sreq, uarg, sizeof(*sreq))) {
			kfree(sreq);
			kfree(kreq);
			ret = -EFAULT;
			break;
		}
		if (sreq->version != ZTE_NPU_CTL_VERSION) {
			kfree(sreq);
			kfree(kreq);
			ret = -EINVAL;
			break;
		}

		kreq->max_whitelist = min_t(u32, sreq->max_whitelist,
					    ZTE_NPU_SQM_MAX_WL_BATCH);
		kreq->max_app_hits = min_t(u32, sreq->max_app_hits,
					   ZTE_NPU_SQM_MAX_APPHIT_BATCH);
		kreq->max_flow_caps = min_t(u32, sreq->max_flow_caps,
					    ZTE_NPU_SQM_MAX_FCAP_BATCH);
		kreq->max_clients = min_t(u32, sreq->max_clients,
					  ZTE_NPU_SQM_MAX_CLIENT_BATCH);
		kreq->max_ports = min_t(u32, sreq->max_ports,
					ZTE_NPU_SQM_MAX_PORT_BATCH);

		if ((kreq->max_whitelist && !sreq->whitelist_ptr) ||
		    (kreq->max_app_hits && !sreq->app_hits_ptr) ||
		    (kreq->max_flow_caps && !sreq->flow_caps_ptr) ||
		    (kreq->max_clients && !sreq->clients_ptr) ||
		    (kreq->max_ports && !sreq->ports_ptr)) {
			kfree(sreq);
			kfree(kreq);
			ret = -EINVAL;
			break;
		}
		if (kreq->max_whitelist) {
			kreq->whitelist = kvcalloc(kreq->max_whitelist,
						   sizeof(*kreq->whitelist),
						   GFP_KERNEL);
			if (!kreq->whitelist)
				ret = -ENOMEM;
		}
		if (!ret && kreq->max_app_hits) {
			kreq->app_hits = kvcalloc(kreq->max_app_hits,
						  sizeof(*kreq->app_hits),
						  GFP_KERNEL);
			if (!kreq->app_hits)
				ret = -ENOMEM;
		}
		if (!ret && kreq->max_flow_caps) {
			kreq->flow_caps_out = kvcalloc(kreq->max_flow_caps,
						       sizeof(*kreq->flow_caps_out),
						       GFP_KERNEL);
			if (!kreq->flow_caps_out)
				ret = -ENOMEM;
		}
		if (!ret && kreq->max_clients) {
			kreq->clients = kvcalloc(kreq->max_clients,
						 sizeof(*kreq->clients),
						 GFP_KERNEL);
			if (!kreq->clients)
				ret = -ENOMEM;
		}
		if (!ret && kreq->max_ports) {
			kreq->ports = kvcalloc(kreq->max_ports,
					       sizeof(*kreq->ports),
					       GFP_KERNEL);
			if (!kreq->ports)
				ret = -ENOMEM;
		}

		if (!ret)
			ret = nf_flow_sqm_fill_snap(&init_net, kreq);
		if (!ret) {
			sreq->version = ZTE_NPU_CTL_VERSION;
			sreq->enabled = kreq->enabled;
			sreq->sensitivity = kreq->sensitivity;
			sreq->ds_bt_mode = kreq->ds_bt_mode;
			sreq->ds_bt_active = kreq->ds_bt_active;
			sreq->trust_dscp = kreq->trust_dscp;
			sreq->wash_dscp_up = kreq->wash_dscp_up;
			sreq->wash_dscp_down = kreq->wash_dscp_down;
			sreq->hi_prio_level = kreq->hi_prio_level;
			sreq->obs_pkts = kreq->obs_pkts;
			sreq->fanout_thresh = kreq->fanout_thresh;
			sreq->port_ttl = kreq->port_ttl;
			sreq->p2p_ttl = kreq->p2p_ttl;
			sreq->udp_game_max_pps = kreq->udp_game_max_pps;
			sreq->ack_demote_ratio = kreq->ack_demote_ratio;
			sreq->domain_rules = kreq->domain_rules;
			sreq->sig_rules = kreq->sig_rules;
			sreq->active_probes = kreq->active_probes;
			sreq->whitelist_count = kreq->whitelist_count;
			sreq->learned_ports = kreq->learned_ports;
			sreq->active_p2p_clients = kreq->active_p2p_clients;
			sreq->policy_gen = kreq->policy_gen;
			sreq->flow_caps = kreq->flow_caps;
			sreq->cap_buckets = kreq->cap_buckets;
			sreq->cap_buckets_max = kreq->cap_buckets_max;
			sreq->seddr_mb = kreq->seddr_mb;
			sreq->probes_max = kreq->probes_max;
			sreq->custom_rules = kreq->custom_rules;
			sreq->ds_bt_rate_kbps = kreq->ds_bt_rate_kbps;
			sreq->ds_bulk_rate_kbps = kreq->ds_bulk_rate_kbps;
			sreq->elephant_mb = kreq->elephant_mb;
			sreq->port_hw_hits = kreq->port_hw_hits;
			memcpy(sreq->wan_dev, kreq->wan_dev, sizeof(sreq->wan_dev));
			memcpy(sreq->counters, kreq->counters, sizeof(sreq->counters));
			memcpy(sreq->queues, kreq->queues, sizeof(sreq->queues));
			sreq->out_whitelist = kreq->out_whitelist;
			sreq->out_app_hits = kreq->out_app_hits;
			sreq->out_flow_caps = kreq->out_flow_caps;
			sreq->out_clients = kreq->out_clients;
			sreq->out_ports = kreq->out_ports;

			if (kreq->out_whitelist &&
			    copy_to_user(u64_to_user_ptr(sreq->whitelist_ptr),
					 kreq->whitelist,
					 (size_t)kreq->out_whitelist *
					 sizeof(*kreq->whitelist)))
				ret = -EFAULT;
			if (!ret && kreq->out_app_hits &&
			    copy_to_user(u64_to_user_ptr(sreq->app_hits_ptr),
					 kreq->app_hits,
					 (size_t)kreq->out_app_hits *
					 sizeof(*kreq->app_hits)))
				ret = -EFAULT;
			if (!ret && kreq->out_flow_caps &&
			    copy_to_user(u64_to_user_ptr(sreq->flow_caps_ptr),
					 kreq->flow_caps_out,
					 (size_t)kreq->out_flow_caps *
					 sizeof(*kreq->flow_caps_out)))
				ret = -EFAULT;
			if (!ret && kreq->out_clients &&
			    copy_to_user(u64_to_user_ptr(sreq->clients_ptr),
					 kreq->clients,
					 (size_t)kreq->out_clients *
					 sizeof(*kreq->clients)))
				ret = -EFAULT;
			if (!ret && kreq->out_ports &&
			    copy_to_user(u64_to_user_ptr(sreq->ports_ptr),
					 kreq->ports,
					 (size_t)kreq->out_ports *
					 sizeof(*kreq->ports)))
				ret = -EFAULT;
			if (!ret && copy_to_user(uarg, sreq, sizeof(*sreq)))
				ret = -EFAULT;
		}

		kvfree(kreq->whitelist);
		kvfree(kreq->app_hits);
		kvfree(kreq->flow_caps_out);
		kvfree(kreq->clients);
		kvfree(kreq->ports);
		kfree(kreq);
		kfree(sreq);
#else
		ret = -EOPNOTSUPP;
#endif
		break;
	}
	case ZTE_NPU_CTL_IOC_SQM_CMD: {
		struct zte_npu_sqm_cmd_req creq;
		u8 *cbuf;

		if (copy_from_user(&creq, uarg, sizeof(creq))) {
			ret = -EFAULT;
			break;
		}
		if (creq.version != ZTE_NPU_CTL_VERSION ||
		    creq.flags != 0U || creq.reserved != 0U ||
		    !creq.len || creq.len > ZTE_NPU_SQM_MAX_CMD_BYTES ||
		    !creq.buf_ptr) {
			ret = -EINVAL;
			break;
		}
		cbuf = kvzalloc(creq.len, GFP_KERNEL);
		if (!cbuf) {
			ret = -ENOMEM;
			break;
		}
		if (copy_from_user(cbuf, u64_to_user_ptr(creq.buf_ptr),
				   creq.len)) {
			kvfree(cbuf);
			ret = -EFAULT;
			break;
		}
		if (memchr(cbuf, '\0', creq.len) != NULL) {
			memzero_explicit(cbuf, creq.len);
			kvfree(cbuf);
			ret = -EINVAL;
			break;
		}
		ret = nf_flow_sqm_ctl_cmd(&init_net, (const char *)cbuf,
					  creq.len);
		memzero_explicit(cbuf, creq.len);
		kvfree(cbuf);
		break;
	}
	case ZTE_NPU_CTL_IOC_SQM_MAC_SNAP: {
#ifdef CONFIG_NF_FLOW_TABLE_SQM
		struct zte_npu_sqm_mac_snap_req *mreq;
		struct nf_sqm_mac_snap_kreq *mkreq;

		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_mac_app) !=
			     sizeof(struct nf_sqm_mac_app_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_mac_rec) !=
			     sizeof(struct nf_sqm_mac_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_mac_rule_rec) !=
			     sizeof(struct nf_sqm_mac_rule_rec));
		BUILD_BUG_ON(sizeof(struct zte_npu_sqm_audit_rec) !=
			     sizeof(struct nf_sqm_audit_rec));

		mreq = kzalloc(sizeof(*mreq), GFP_KERNEL);
		mkreq = kzalloc(sizeof(*mkreq), GFP_KERNEL);
		if (!mreq || !mkreq) {
			kfree(mreq);
			kfree(mkreq);
			ret = -ENOMEM;
			break;
		}
		if (copy_from_user(mreq, uarg, sizeof(*mreq))) {
			kfree(mreq);
			kfree(mkreq);
			ret = -EFAULT;
			break;
		}
		if (mreq->version != ZTE_NPU_CTL_VERSION) {
			kfree(mreq);
			kfree(mkreq);
			ret = -EINVAL;
			break;
		}
		mkreq->max_macs = min_t(u32, mreq->max_macs,
					ZTE_NPU_SQM_MAX_MAC_BATCH);
		mkreq->max_rules = min_t(u32, mreq->max_rules,
					 ZTE_NPU_SQM_MAX_MPOL_BATCH);
		mkreq->max_audits = min_t(u32, mreq->max_audits,
					  ZTE_NPU_SQM_MAX_AUDIT_BATCH);
		if ((mkreq->max_macs && !mreq->macs_ptr) ||
		    (mkreq->max_rules && !mreq->rules_ptr) ||
		    (mkreq->max_audits && !mreq->audits_ptr)) {
			kfree(mreq);
			kfree(mkreq);
			ret = -EINVAL;
			break;
		}
		if (mkreq->max_macs) {
			mkreq->macs = kvcalloc(mkreq->max_macs,
					       sizeof(*mkreq->macs),
					       GFP_KERNEL);
			if (!mkreq->macs)
				ret = -ENOMEM;
		}
		if (!ret && mkreq->max_rules) {
			mkreq->rules = kvcalloc(mkreq->max_rules,
						sizeof(*mkreq->rules),
						GFP_KERNEL);
			if (!mkreq->rules)
				ret = -ENOMEM;
		}
		if (!ret && mkreq->max_audits) {
			mkreq->audits = kvcalloc(mkreq->max_audits,
						 sizeof(*mkreq->audits),
						 GFP_KERNEL);
			if (!mkreq->audits)
				ret = -ENOMEM;
		}
		if (!ret)
			ret = nf_flow_sqm_fill_mac_snap(&init_net, mkreq);
		if (!ret) {
			mreq->version = ZTE_NPU_CTL_VERSION;
			mreq->tz_offset_min = mkreq->tz_offset_min;
			mreq->cur_slot = mkreq->cur_slot;
			mreq->cur_wday = mkreq->cur_wday;
			mreq->cur_min_of_day = mkreq->cur_min_of_day;
			mreq->out_macs = mkreq->out_macs;
			mreq->out_rules = mkreq->out_rules;
			mreq->out_audits = mkreq->out_audits;
			if (mkreq->out_macs &&
			    copy_to_user(u64_to_user_ptr(mreq->macs_ptr),
					 mkreq->macs,
					 (size_t)mkreq->out_macs *
					 sizeof(*mkreq->macs)))
				ret = -EFAULT;
			if (!ret && mkreq->out_rules &&
			    copy_to_user(u64_to_user_ptr(mreq->rules_ptr),
					 mkreq->rules,
					 (size_t)mkreq->out_rules *
					 sizeof(*mkreq->rules)))
				ret = -EFAULT;
			if (!ret && mkreq->out_audits &&
			    copy_to_user(u64_to_user_ptr(mreq->audits_ptr),
					 mkreq->audits,
					 (size_t)mkreq->out_audits *
					 sizeof(*mkreq->audits)))
				ret = -EFAULT;
			if (!ret && copy_to_user(uarg, mreq, sizeof(*mreq)))
				ret = -EFAULT;
		}
		kvfree(mkreq->macs);
		kvfree(mkreq->rules);
		kvfree(mkreq->audits);
		kfree(mkreq);
		kfree(mreq);
#else
		ret = -EOPNOTSUPP;
#endif
		break;
	}
	case ZTE_NPU_CTL_IOC_TUN_OP: {
		struct zte_npu_tun_op_req *treq;

		treq = kzalloc(sizeof(*treq), GFP_KERNEL);
		if (!treq) {
			ret = -ENOMEM;
			break;
		}
		if (copy_from_user(treq, uarg, sizeof(*treq))) {
			kfree(treq);
			ret = -EFAULT;
			break;
		}
		if (treq->op == ZTE_NPU_TUN_OP_SET_CMD && !capable(CAP_NET_ADMIN)) {
			memzero_explicit(treq->cmd, sizeof(treq->cmd));
			kfree(treq);
			ret = -EPERM;
			break;
		}
		ret = zte_nppt_tun_op(o->np, treq);
		memzero_explicit(treq->cmd, sizeof(treq->cmd));
		treq->cmd_len = 0;
		if (!ret && copy_to_user(uarg, treq, sizeof(*treq)))
			ret = -EFAULT;
		kfree(treq);
		break;
	}
	case ZTE_NPU_CTL_IOC_MESH_ROAM: {
		struct zte_npu_mesh_roam_req mreq;
		struct zx279133_flow_entry *entry;
		unsigned long index;
		u32 flow_flushed = 0;
		bool all_bh;

		if (!capable(CAP_NET_ADMIN)) {
			ret = -EPERM;
			break;
		}
		if (READ_ONCE(o->detached)) {
			ret = -ENODEV;
			break;
		}
		if (copy_from_user(&mreq, uarg, sizeof(mreq))) {
			ret = -EFAULT;
			break;
		}
		all_bh = !!(mreq.flags & ZTE_NPU_MESH_ROAM_F_ALL_BACKHAUL);
		ret = zte_nppt_mesh_roam_flush(o->np, &mreq);
		if (ret)
			break;
		if (!zte_nppt_begin(o->np)) {
			mutex_lock(&o->lock);
			xa_for_each(&o->flows, index, entry) {
				if (entry->retired || entry->refused)
					continue;
				if (!all_bh &&
				    !ether_addr_equal(entry->spec.data.eth.h_dest,
						      mreq.sta_mac))
					continue;
				if (!zx279133_flow_entry_remove(o, entry, index,
								NULL, true))
					flow_flushed++;
			}
			mutex_unlock(&o->lock);
			zte_nppt_end(o->np);
		}
		mreq.flushed_flows = flow_flushed;
		schedule_work(&zx279133_ft_resync_work);
		if (copy_to_user(uarg, &mreq, sizeof(mreq)))
			ret = -EFAULT;
		break;
	}
	default:
		ret = -ENOTTY;
		break;
	}

	kref_put(&o->ref, zx279133_offload_release);
	return ret;
}

static const struct file_operations zx279133_ctl_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = zx279133_ctl_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice zx279133_ctl_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "zx279133-ctl",
	.fops = &zx279133_ctl_fops,
	.mode = 0600,
};

static int __init zx279133_fnoffload_init(void)
{
	int ret;

	ret = register_inetaddr_notifier(&zx279133_offload_inetaddr_nb);
	if (ret)
		return ret;
#if IS_ENABLED(CONFIG_IPV6)
	ret = register_inet6addr_notifier(&zx279133_offload_inet6addr_nb);
	if (ret)
		goto err_inet;
#endif
	ret = register_netevent_notifier(&zx279133_offload_netevent_nb);
	if (ret)
		goto err_inet6;
	ret = misc_register(&zx279133_ctl_misc);
	if (ret)
		goto err_netevent;
	ret = flow_indr_dev_register(zx279133_offload_indr_setup_cb,
				     &zx279133_indr_cookie);
	if (ret)
		goto err_misc;
	ret = zte_nppt_register_client(&zx279133_offload_ops);
	if (ret)
		goto err_indr;
	return 0;

err_indr:
	flow_indr_dev_unregister(zx279133_offload_indr_setup_cb,
				 &zx279133_indr_cookie,
				 zx279133_flow_block_release);
err_misc:
	misc_deregister(&zx279133_ctl_misc);
err_netevent:
	unregister_netevent_notifier(&zx279133_offload_netevent_nb);
err_inet6:
#if IS_ENABLED(CONFIG_IPV6)
	unregister_inet6addr_notifier(&zx279133_offload_inet6addr_nb);
err_inet:
#endif
	unregister_inetaddr_notifier(&zx279133_offload_inetaddr_nb);
	return ret;
}

static void __exit zx279133_fnoffload_exit(void)
{
	flow_indr_dev_unregister(zx279133_offload_indr_setup_cb,
				 &zx279133_indr_cookie,
				 zx279133_flow_block_release);
	misc_deregister(&zx279133_ctl_misc);
	unregister_netevent_notifier(&zx279133_offload_netevent_nb);
#if IS_ENABLED(CONFIG_IPV6)
	unregister_inet6addr_notifier(&zx279133_offload_inet6addr_nb);
#endif
	unregister_inetaddr_notifier(&zx279133_offload_inetaddr_nb);
	zte_nppt_unregister_client(&zx279133_offload_ops);
	cancel_work_sync(&zx279133_ft_resync_work);
}

module_init(zx279133_fnoffload_init);
module_exit(zx279133_fnoffload_exit);
MODULE_DESCRIPTION("ZTE ZX279133 flowtable hardware rule translator");
MODULE_LICENSE("GPL");
