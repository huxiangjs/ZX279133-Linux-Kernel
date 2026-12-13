// SPDX-License-Identifier: GPL-2.0-only
/* Existing VID0 SDT9 Host format and shared ZCAM ownership for NPPT. */
#include <linux/bitmap.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#include <linux/unaligned.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/inetdevice.h>
#include <linux/jiffies.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/addrconf.h>
#endif
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/zte_nppt_offload.h>
#include <net/switchdev.h>

#include "zx279133-host.h"
#include "zx279133-wifi.h"

#define ZX279133_ZCAM_BLOCKS	4
#define ZX279133_ZCAM_CELLS	5
#define ZX279133_ZCAM_ADDRS	256
#define ZX279133_ZCAM_SLOTS	(ZX279133_ZCAM_BLOCKS * \
				 ZX279133_ZCAM_CELLS * ZX279133_ZCAM_ADDRS)
#define ZX279133_FAST_KEY_SIZE	16
#define ZX279133_HOST_SELECTOR	0x00
#define ZX279133_HOST_FLAGS	0xa0000000
#define ZX279133_HOST_PORT_MIN	59
#define ZX279133_HOST_PORT_MAX	62
#define ZX279133_L2_FDB_CACHE_MAX	1024U
#define ZX279133_L2_FDB_AGED_MAX	512U
#define ZX279133_HOST_AGE_POLL_INTERVAL	(30 * HZ)

struct zx279133_l2_fdb_rec {
	unsigned long last_seen;
	unsigned long last_retry;
	int br_ifindex;
	int port_ifindex;
	u16 vid;
	u8 mac[ETH_ALEN];
	bool aged_in_sw;
	bool is_static;
	bool used;
};

struct zte_nppt_host {
	struct list_head node;
	struct hlist_node mac_node;
	u8 mac[ETH_ALEN];
	u16 port;
	u8 l2_br_mask;
	u8 zblock;
	u8 zcell;
	u8 zaddr;
	unsigned int users;
	u8 limit_slot;
	bool upload_limit;
	bool download_limit;
	bool l2_aged;
	bool wifi_sta;
	bool zombie;
	bool module_pinned;
};

struct zx279133_host_manager {
	struct zte_nppt *np;
	struct device *dev;
	/* Protect list lifetime against atomic FDB event readers, never MMIO. */
	spinlock_t event_lock;
	struct list_head hosts;
	DECLARE_HASHTABLE(host_by_mac, 8);
	struct zx279133_l2_fdb_rec *l2_fdb_cache;
	unsigned int l2_fdb_rover;
	u8 policy_watch[32][ETH_ALEN];
	/* All allocation and hardware operations hold supplier datapath_lock. */
	DECLARE_BITMAP(zcam_used, ZX279133_ZCAM_SLOTS);
	struct notifier_block netdev_nb;
	struct notifier_block inetaddr_nb;
#if IS_ENABLED(CONFIG_IPV6)
	struct notifier_block inet6addr_nb;
#endif
	struct notifier_block fdb_nb;
	struct notifier_block bridge_nb;
	struct work_struct sync_work;
	struct work_struct l2_sync_work;
	struct delayed_work age_work;
	atomic_t sync_pending;
	atomic_t l2_sync_pending;
	int sync_error;
	int zcam_hw_error;
	bool stopping;
	bool updating;
	bool registered;
};

static inline u32 zx279133_host_mac_hash(const u8 *mac)
{
	return get_unaligned_be32(mac + 2);
}

static unsigned int zx279133_zcam_slot(u8 zblock, u8 zcell, u8 zaddr)
{
	return (zblock * ZX279133_ZCAM_CELLS + zcell) *
		ZX279133_ZCAM_ADDRS + zaddr;
}

static u16 zx279133_crc16(u16 poly, const u8 *data, size_t len)
{
	u16 crc = 0;
	int bit;

	while (len--) {
		crc ^= (u16)data[len] << 8;
		for (bit = 0; bit < 8; bit++)
			crc = crc & BIT(15) ? (crc << 1) ^ poly : crc << 1;
	}

	return crc;
}

static int zx279133_hosts_zcam_alloc_raw(struct zx279133_host_manager *manager,
					 const u8 *key, u8 selector,
					 u8 *zblock, u8 *zcell, u8 *zaddr)
{
	u8 hash_input[49] = {};
	unsigned int slot;
	u16 crc;
	int block, cell;

	if (READ_ONCE(manager->zcam_hw_error))
		return -EIO;
	hash_input[0] = selector;
	memcpy(hash_input + 1, key, ZX279133_FAST_KEY_SIZE);
	for (block = 0; block < ZX279133_ZCAM_BLOCKS; block++) {
		crc = zx279133_crc16(block & 1 ? 0x8005 : 0x1021,
				     hash_input, sizeof(hash_input));
		for (cell = 0; cell < ZX279133_ZCAM_CELLS; cell++) {
			*zaddr = crc >> cell;
			slot = zx279133_zcam_slot(block, cell, *zaddr);
			if (test_and_set_bit(slot, manager->zcam_used))
				continue;
			*zblock = block;
			*zcell = cell;
			return 0;
		}
	}
	return -ENOSPC;
}

int zx279133_hosts_zcam_alloc(struct zx279133_host_manager *manager,
			      const u8 *key, u8 selector,
			      u8 *zblock, u8 *zcell, u8 *zaddr)
{
	if (atomic_read(&manager->sync_pending))
		return -EAGAIN;
	if (READ_ONCE(manager->sync_error))
		return -EIO;
	return zx279133_hosts_zcam_alloc_raw(manager, key, selector,
					     zblock, zcell, zaddr);
}

int zx279133_hosts_ready(struct zx279133_host_manager *manager)
{
	if (atomic_read(&manager->sync_pending))
		return -EAGAIN;
	return READ_ONCE(manager->sync_error) ? -EIO : 0;
}

void zx279133_hosts_zcam_release(struct zx279133_host_manager *manager,
				 u8 block, u8 cell, u8 addr)
{
	if (WARN_ON_ONCE(block >= ZX279133_ZCAM_BLOCKS || cell >= ZX279133_ZCAM_CELLS))
		return;
	clear_bit(zx279133_zcam_slot(block, cell, addr), manager->zcam_used);
}

static u32 zx279133_host_age_id(const struct zte_nppt_host *host)
{
	return ZX279133_HOST_AGE_BASE +
	       zx279133_zcam_slot(host->zblock, host->zcell, host->zaddr);
}

static void zx279133_host_entry_build_full(u32 *w, const u8 *mac, u16 port,
					   u8 l2_br_mask, u8 limit_slot,
					   bool upload_limit,
					   bool download_limit, u32 age_id)
{
	/*
	 * Inline SDT9 row -> PPU response 0x24 (6-bit downward shift in w[0]):
	 *  - bits 33:28 (w[1][1:0]:w[0][31:28]) -> 0x24[27:22]: port (0 = PON)
	 *  - bits 19:16 (w[0][19:16])           -> 0x24[13:10]: zfp-l2b l2_br_mask
	 *  - bits 15:4  (w[0][15:4])            -> 0x24[9:0]+ : MAC rate-limit
	 *  - w[1][22:5]                         -> 18-bit SE HW 1-bit age_idx
	 *    (OEM np.ko:__se_hash_table_set_by_sdt_info @ 0x835e8..0x8392c)
	 */
	w[0] = ((u32)(port & 0xfU) << 28) |
	       ((u32)(l2_br_mask & 0xfU) << 16);
	if (upload_limit || download_limit)
		w[0] |= ((u32)(limit_slot & 0x1fU) << 6) |
			(upload_limit ? BIT(5) : 0U) |
			(download_limit ? BIT(4) : 0U);
	/* Key: the MAC least-significant byte first, then VID 0. */
	w[1] = ((port >> 4) & 0x3U) | ((age_id & 0x3ffffU) << 5) |
	       ((u32)mac[5] << 24);
	w[2] = mac[4] | ((u32)mac[3] << 8) | ((u32)mac[2] << 16) |
	       ((u32)mac[1] << 24);
	w[3] = mac[0] | ZX279133_HOST_FLAGS;
}

static int zx279133_host_write_zcam(struct zx279133_host_manager *manager,
				    const struct zte_nppt_host *host)
{
	u32 words[4];
	int ret;

	zx279133_host_entry_build_full(words, host->mac, host->port,
				       host->l2_br_mask, host->limit_slot,
				       host->upload_limit,
				       host->download_limit,
				       zx279133_host_age_id(host));
	spin_lock_bh(&manager->event_lock);
	manager->updating = true;
	spin_unlock_bh(&manager->event_lock);
	ret = zte_nppt_zcam_write(manager->np, host->zblock, host->zcell,
				  host->zaddr, words, ARRAY_SIZE(words));
	spin_lock_bh(&manager->event_lock);
	manager->updating = false;
	spin_unlock_bh(&manager->event_lock);
	if (ret && ret != -EBUSY && ret != -EAGAIN)
		WRITE_ONCE(manager->zcam_hw_error, ret);
	return ret;
}

static void zx279133_hosts_queue_sync(struct zx279133_host_manager *manager)
{
	if (READ_ONCE(manager->stopping))
		return;
	atomic_set(&manager->sync_pending, 1);
	queue_work(system_long_wq, &manager->sync_work);
}

static void zx279133_hosts_queue_l2_sync(struct zx279133_host_manager *manager)
{
	if (READ_ONCE(manager->stopping))
		return;
	atomic_set(&manager->l2_sync_pending, 1);
	queue_work(system_long_wq, &manager->l2_sync_work);
}

void zx279133_hosts_queue_sync_ext(struct zx279133_host_manager *manager)
{
	if (!manager)
		return;
	zx279133_hosts_queue_sync(manager);
}

void zx279133_hosts_queue_l2_sync_ext(struct zx279133_host_manager *manager)
{
	if (!manager)
		return;
	zx279133_hosts_queue_l2_sync(manager);
}

static u8 zx279133_host_lookup_l2_mask(struct zx279133_host_manager *manager,
				       const u8 *mac, u16 port, bool *aged_out)
{
	struct zx279133_l2_fdb_rec matches[4];
	unsigned int i, n = 0;
	bool all_aged = true;
	u8 mask = 0;

	if (aged_out)
		*aged_out = false;
	if (!manager->l2_fdb_cache)
		return 0;
	spin_lock_bh(&manager->event_lock);
	for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX && n < ARRAY_SIZE(matches); i++) {
		const struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

		if (r->used && ether_addr_equal(r->mac, mac))
			matches[n++] = *r;
	}
	spin_unlock_bh(&manager->event_lock);

	for (i = 0; i < n; i++) {
		u16 r_port = 0;
		u8 r_bit = 0;

		if (!zx279133_nppt_l2br_resolve_port(manager->np,
						     matches[i].br_ifindex,
						     matches[i].vid,
						     matches[i].port_ifindex,
						     matches[i].is_static,
						     &r_port, &r_bit))
			continue;
		if (r_port != port)
			return 0;
		if (!matches[i].aged_in_sw)
			all_aged = false;
		mask |= r_bit;
	}
	if (mask && aged_out)
		*aged_out = all_aged;
	return mask;
}

static int zx279133_host_remove(struct zx279133_host_manager *manager,
				struct zte_nppt_host *host);

static bool zx279133_hosts_preempt_aged_l2(struct zx279133_host_manager *manager,
					   const u8 *key, u8 selector)
{
	u8 hash_input[49] = {};
	struct zte_nppt_host *victim;
	unsigned int i;
	int block, cell;

	hash_input[0] = selector;
	memcpy(hash_input + 1, key, ZX279133_FAST_KEY_SIZE);
	for (block = 0; block < ZX279133_ZCAM_BLOCKS; block++) {
		u16 crc = zx279133_crc16(block & 1 ? 0x8005 : 0x1021,
					 hash_input, sizeof(hash_input));

		for (cell = 0; cell < ZX279133_ZCAM_CELLS; cell++) {
			u8 zaddr = crc >> cell;

			list_for_each_entry(victim, &manager->hosts, node) {
				u8 vmac[ETH_ALEN];

				if (victim->users || victim->zombie ||
				    victim->wifi_sta ||
				    !victim->l2_br_mask || !victim->l2_aged ||
				    victim->zblock != block ||
				    victim->zcell != cell ||
				    victim->zaddr != zaddr)
					continue;
				ether_addr_copy(vmac, victim->mac);
				if (zx279133_host_remove(manager, victim))
					continue;
				if (manager->l2_fdb_cache) {
					spin_lock_bh(&manager->event_lock);
					for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
						struct zx279133_l2_fdb_rec *r =
							&manager->l2_fdb_cache[i];

						if (r->used &&
						    ether_addr_equal(r->mac, vmac))
							r->used = false;
					}
					spin_unlock_bh(&manager->event_lock);
				}
				return true;
			}
		}
	}
	return false;
}

struct zte_nppt_host *zx279133_host_get(struct zx279133_host_manager *manager,
					const u8 *mac, u16 port)
{
	struct zte_nppt_host *host;
	u8 key[ZX279133_FAST_KEY_SIZE] = {};
	int i, ret;

	if (!is_valid_ether_addr(mac) ||
	    !zx279133_nppt_host_port_valid(manager->np, port))
		return ERR_PTR(-EOPNOTSUPP);
	if (atomic_read(&manager->sync_pending))
		return ERR_PTR(-EAGAIN);
	if (READ_ONCE(manager->sync_error))
		return ERR_PTR(-EIO);
	hash_for_each_possible(manager->host_by_mac, host, mac_node,
			       zx279133_host_mac_hash(mac)) {
		if (!ether_addr_equal(host->mac, mac))
			continue;
		if (host->zombie)
			return ERR_PTR(-EIO);
		/* Do not redirect existing L3 users in place when a MAC moves. */
		if (host->port != port) {
			u16 prev_port;
			u8 prev_mask;
			bool prev_aged;
			bool prev_wifi;

			if (host->users) {
				zx279133_hosts_queue_sync(manager);
				return ERR_PTR(-EAGAIN);
			}
			prev_port = host->port;
			prev_mask = host->l2_br_mask;
			prev_aged = host->l2_aged;
			prev_wifi = host->wifi_sta;
			host->port = port;
			host->l2_br_mask = zx279133_host_lookup_l2_mask(
				manager, mac, port, &host->l2_aged);
			host->wifi_sta = zx279133_nppt_wifi_sta_on_vport(
				manager->np, port, mac);
			if (zx279133_host_write_zcam(manager, host)) {
				host->port = prev_port;
				host->l2_br_mask = prev_mask;
				host->l2_aged = prev_aged;
				host->wifi_sta = prev_wifi;
				return ERR_PTR(-EIO);
			}
		}
		if (!host->users && !host->module_pinned) {
			__module_get(THIS_MODULE);
			host->module_pinned = true;
		}
		host->users++;
		return host;
	}
	host = kzalloc(sizeof(*host), GFP_KERNEL);
	if (!host)
		return ERR_PTR(-ENOMEM);
	for (i = 0; i < ETH_ALEN; i++)
		key[i] = mac[ETH_ALEN - 1 - i];
	ret = zx279133_hosts_zcam_alloc(manager, key, ZX279133_HOST_SELECTOR,
					&host->zblock, &host->zcell, &host->zaddr);
	if (ret == -ENOSPC &&
	    zx279133_hosts_preempt_aged_l2(manager, key, ZX279133_HOST_SELECTOR))
		ret = zx279133_hosts_zcam_alloc(manager, key,
						ZX279133_HOST_SELECTOR,
						&host->zblock, &host->zcell,
						&host->zaddr);
	if (ret)
		goto free;
	ether_addr_copy(host->mac, mac);
	host->port = port;
	host->l2_br_mask = zx279133_host_lookup_l2_mask(manager, mac, port,
							&host->l2_aged);
	host->wifi_sta = zx279133_nppt_wifi_sta_on_vport(manager->np, port,
							 mac);
	host->users = 1;
	{
		bool stale_used = false;

		(void)zte_nppt_age_read_clear(manager->np,
					      zx279133_host_age_id(host),
					      &stale_used);
	}
	ret = zx279133_host_write_zcam(manager, host);
	if (ret) {
		zx279133_hosts_zcam_release(manager, host->zblock, host->zcell, host->zaddr);
		goto free;
	}
	__module_get(THIS_MODULE);
	host->module_pinned = true;
	spin_lock_bh(&manager->event_lock);
	list_add_tail(&host->node, &manager->hosts);
	hash_add(manager->host_by_mac, &host->mac_node,
		 zx279133_host_mac_hash(host->mac));
	spin_unlock_bh(&manager->event_lock);
	return host;
free:
	kfree(host);
	return ERR_PTR(ret);
}

static int zx279133_host_remove(struct zx279133_host_manager *manager,
				struct zte_nppt_host *host)
{
	u32 words[4] = {};
	bool was_pinned;
	int ret;

	ret = zte_nppt_zcam_write(manager->np, host->zblock, host->zcell,
				  host->zaddr, words, ARRAY_SIZE(words));
	if (ret) {
		host->zombie = true;
		return ret;
	}
	zx279133_hosts_zcam_release(manager, host->zblock, host->zcell, host->zaddr);
	was_pinned = host->module_pinned;
	spin_lock_bh(&manager->event_lock);
	list_del(&host->node);
	hash_del(&host->mac_node);
	spin_unlock_bh(&manager->event_lock);
	kfree(host);
	if (was_pinned)
		module_put(THIS_MODULE);
	return 0;
}

int zx279133_host_put(struct zx279133_host_manager *manager, struct zte_nppt_host *host)
{
	u8 mac[ETH_ALEN];
	bool resync_l2 = false;
	int ret;

	if (!host)
		return 0;
	if (WARN_ON_ONCE(!host->users))
		return -EINVAL;
	if (--host->users)
		return 0;
	if (!host->zombie && !READ_ONCE(manager->stopping))
		host->wifi_sta = zx279133_nppt_wifi_sta_on_vport(
			manager->np, host->port, host->mac);
	if ((host->l2_br_mask || host->wifi_sta) &&
	    !host->zombie && !READ_ONCE(manager->stopping)) {
		host->limit_slot = 0;
		host->upload_limit = false;
		host->download_limit = false;
		if (!zx279133_host_write_zcam(manager, host)) {
			if (host->module_pinned) {
				module_put(THIS_MODULE);
				host->module_pinned = false;
			}
			if (READ_ONCE(manager->sync_error) == -EBUSY)
				zx279133_hosts_queue_sync(manager);
			return 0;
		}
	}
	ether_addr_copy(mac, host->mac);
	if (!host->zombie && !READ_ONCE(manager->stopping) && host->wifi_sta)
		resync_l2 = true;
	if (!host->zombie && !READ_ONCE(manager->stopping) &&
	    manager->l2_fdb_cache) {
		unsigned int i;

		spin_lock_bh(&manager->event_lock);
		for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
			if (manager->l2_fdb_cache[i].used &&
			    ether_addr_equal(manager->l2_fdb_cache[i].mac, mac)) {
				resync_l2 = true;
				break;
			}
		}
		spin_unlock_bh(&manager->event_lock);
	}
	/* Keep a failed-delete row reserved and pin npu until it can be removed. */
	ret = zx279133_host_remove(manager, host);
	if (!ret) {
		if (READ_ONCE(manager->sync_error) == -EBUSY)
			zx279133_hosts_queue_sync(manager);
		else if (resync_l2)
			zx279133_hosts_queue_l2_sync(manager);
	}
	return ret;
}

void zx279133_hosts_observe_l2br_mac(struct zx279133_host_manager *manager,
				     int br_ifindex, int port_ifindex,
				     u16 vid, u8 br_bit, const u8 *mac)
{
	unsigned long now = jiffies, oldest = now;
	int free_idx = -1, hit_idx = -1, aged_lru_idx = -1;
	struct zte_nppt_host *host;
	bool changed = false, hw_present = false;
	unsigned int i;

	if (!manager || READ_ONCE(manager->stopping) ||
	    READ_ONCE(manager->zcam_hw_error) || !manager->l2_fdb_cache ||
	    br_ifindex <= 0 || port_ifindex <= 0 || vid >= VLAN_VID_MASK ||
	    !br_bit || !is_valid_ether_addr(mac))
		return;

	spin_lock_bh(&manager->event_lock);
	for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
		struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

		if (!r->used) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (r->br_ifindex == br_ifindex && r->vid == vid &&
		    ether_addr_equal(r->mac, mac)) {
			hit_idx = (int)i;
			break;
		}
		if (r->aged_in_sw &&
		    (aged_lru_idx < 0 || time_before(r->last_seen, oldest))) {
			oldest = r->last_seen;
			aged_lru_idx = (int)i;
		}
	}
	if (hit_idx >= 0) {
		struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[hit_idx];

		r->last_seen = now;
		if (r->aged_in_sw) {
			r->aged_in_sw = false;
			changed = true;
		}
		if (r->port_ifindex != port_ifindex) {
			r->port_ifindex = port_ifindex;
			changed = true;
		}
		if (changed) {
			r->last_retry = now;
		} else if (!atomic_read(&manager->l2_sync_pending) &&
			   time_after_eq(now, r->last_retry + 2U * HZ)) {
			r->last_retry = now;
			hash_for_each_possible(manager->host_by_mac, host,
					       mac_node,
					       zx279133_host_mac_hash(mac)) {
				if (!host->zombie &&
				    (host->l2_br_mask & br_bit) &&
				    ether_addr_equal(host->mac, mac)) {
					hw_present = true;
					break;
				}
			}
			if (!hw_present)
				changed = true;
		}
	} else {
		unsigned int idx = free_idx >= 0 ? (unsigned int)free_idx :
			(aged_lru_idx >= 0 ? (unsigned int)aged_lru_idx :
			 (manager->l2_fdb_rover++ % ZX279133_L2_FDB_CACHE_MAX));
		struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[idx];

		r->last_seen = now;
		r->last_retry = now;
		r->br_ifindex = br_ifindex;
		r->port_ifindex = port_ifindex;
		r->vid = vid;
		ether_addr_copy(r->mac, mac);
		r->aged_in_sw = false;
		r->is_static = false;
		r->used = true;
		changed = true;
	}
	spin_unlock_bh(&manager->event_lock);

	if (changed)
		zx279133_hosts_queue_l2_sync(manager);
}

void zx279133_hosts_l2br_stats(struct zx279133_host_manager *manager,
			       const int br_ifidx[4], const u16 br_vids[4],
			       const bool active[4], u16 *cache_used,
			       u16 *hw_programmed, u16 slot_learned[4],
			       u16 slot_hw[4])
{
	struct zte_nppt_host *host;
	unsigned int i, k;
	u16 cu = 0, hp = 0;

	if (slot_learned)
		memset(slot_learned, 0, sizeof(u16) * 4U);
	if (slot_hw)
		memset(slot_hw, 0, sizeof(u16) * 4U);
	if (cache_used)
		*cache_used = 0;
	if (hw_programmed)
		*hw_programmed = 0;
	if (!manager || READ_ONCE(manager->stopping))
		return;

	spin_lock_bh(&manager->event_lock);
	if (manager->l2_fdb_cache) {
		for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
			const struct zx279133_l2_fdb_rec *r =
				&manager->l2_fdb_cache[i];

			if (!r->used)
				continue;
			if (cu < U16_MAX)
				cu++;
			if (!slot_learned)
				continue;
			for (k = 0; k < 4U; k++) {
				if (active[k] && r->br_ifindex == br_ifidx[k] &&
				    r->vid == br_vids[k] &&
				    slot_learned[k] < U16_MAX)
					slot_learned[k]++;
			}
		}
	}
	list_for_each_entry(host, &manager->hosts, node) {
		if (host->zombie || !host->l2_br_mask)
			continue;
		if (hp < U16_MAX)
			hp++;
		if (!slot_hw)
			continue;
		for (k = 0; k < 4U; k++) {
			if ((host->l2_br_mask & BIT(k)) &&
			    slot_hw[k] < U16_MAX)
				slot_hw[k]++;
		}
	}
	spin_unlock_bh(&manager->event_lock);
	if (cache_used)
		*cache_used = cu;
	if (hw_programmed)
		*hw_programmed = hp;
}

void zx279133_hosts_l2br_sync(struct zx279133_host_manager *manager)
{
	struct zx279133_l2_agg {
		u8 mac[ETH_ALEN];
		u16 port;
		u8 mask;
		bool aged;
		bool wifi_sta;
		bool conflict;
		bool handled;
	} *agg = NULL;
	struct zx279133_l2_fdb_rec *snap = NULL;
	struct zx279133_wifi_sta_snap *wifi_snaps = NULL;
	struct zte_nppt_host *host, *next;
	unsigned int snap_cnt = 0, wifi_cnt = 0, agg_cnt = 0, i, j;

	if (!manager || READ_ONCE(manager->stopping) ||
	    READ_ONCE(manager->zcam_hw_error) || !manager->l2_fdb_cache)
		return;

	snap = kvcalloc(ZX279133_L2_FDB_CACHE_MAX, sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return;

	spin_lock_bh(&manager->event_lock);
	for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
		if (manager->l2_fdb_cache[i].used)
			snap[snap_cnt++] = manager->l2_fdb_cache[i];
	}
	spin_unlock_bh(&manager->event_lock);

	if (zx279133_nppt_wifi_woe_active(manager->np)) {
		wifi_snaps = kcalloc(ZX279133_WIFI_MAX_STA_SLOTS,
				     sizeof(*wifi_snaps), GFP_KERNEL);
		if (wifi_snaps)
			wifi_cnt = zx279133_nppt_wifi_sta_snapshot(
				manager->np, wifi_snaps,
				ZX279133_WIFI_MAX_STA_SLOTS);
	}

	if (snap_cnt + wifi_cnt) {
		agg = kvcalloc(snap_cnt + wifi_cnt, sizeof(*agg), GFP_KERNEL);
		if (!agg) {
			kfree(wifi_snaps);
			kvfree(snap);
			return;
		}
		for (i = 0; i < snap_cnt; i++) {
			u16 npu_port = 0;
			u8 br_bit = 0;

			if (!zx279133_nppt_l2br_resolve_port(
				    manager->np, snap[i].br_ifindex,
				    snap[i].vid, snap[i].port_ifindex,
				    snap[i].is_static, &npu_port, &br_bit))
				continue;
			for (j = 0; j < agg_cnt; j++) {
				if (ether_addr_equal(agg[j].mac, snap[i].mac))
					break;
			}
			if (j == agg_cnt) {
				ether_addr_copy(agg[j].mac, snap[i].mac);
				agg[j].port = npu_port;
				agg[j].mask = br_bit;
				agg[j].aged = snap[i].aged_in_sw;
				agg_cnt++;
			} else if (agg[j].port != npu_port) {
				agg[j].conflict = true;
				agg[j].mask = 0;
			} else if (!agg[j].conflict) {
				agg[j].mask |= br_bit;
				if (!snap[i].aged_in_sw)
					agg[j].aged = false;
			}
		}
		/* Seed SDT 9 SMAC Host for active Wi-Fi STAs (bridged or routed) */
		for (i = 0; i < wifi_cnt; i++) {
			for (j = 0; j < agg_cnt; j++) {
				if (ether_addr_equal(agg[j].mac,
						     wifi_snaps[i].mac))
					break;
			}
			if (j == agg_cnt) {
				ether_addr_copy(agg[j].mac, wifi_snaps[i].mac);
				agg[j].port = wifi_snaps[i].vport;
				agg[j].mask = 0;
				agg[j].wifi_sta = true;
				agg_cnt++;
			} else if (!agg[j].conflict &&
				   agg[j].port == wifi_snaps[i].vport) {
				agg[j].wifi_sta = true;
				agg[j].aged = false;
			}
		}
	}

	list_for_each_entry_safe(host, next, &manager->hosts, node) {
		struct zx279133_l2_agg *match = NULL;

		for (j = 0; j < agg_cnt; j++) {
			if (ether_addr_equal(agg[j].mac, host->mac)) {
				match = &agg[j];
				break;
			}
		}
		if (!match || match->conflict ||
		    (!match->mask && !match->wifi_sta)) {
			if (!host->l2_br_mask && !host->wifi_sta)
				continue;
			if (host->users) {
				u8 prev = host->l2_br_mask;
				bool prev_wifi = host->wifi_sta;

				host->l2_br_mask = 0;
				host->l2_aged = false;
				host->wifi_sta = false;
				if (zx279133_host_write_zcam(manager, host)) {
					host->l2_br_mask = prev;
					host->wifi_sta = prev_wifi;
				}
			} else if (!host->zombie) {
				(void)zx279133_host_remove(manager, host);
			}
			continue;
		}

		match->handled = true;
		if (host->zombie)
			continue;
		if (host->port != match->port) {
			if (host->users) {
				if (host->l2_br_mask || host->wifi_sta) {
					u8 prev_mask = host->l2_br_mask;
					bool prev_aged = host->l2_aged;
					bool prev_wifi = host->wifi_sta;

					host->l2_br_mask = 0;
					host->l2_aged = false;
					host->wifi_sta = false;
					if (zx279133_host_write_zcam(manager, host)) {
						host->l2_br_mask = prev_mask;
						host->l2_aged = prev_aged;
						host->wifi_sta = prev_wifi;
					}
				}
			} else {
				u16 prev_port = host->port;
				u8 prev_mask = host->l2_br_mask;
				bool prev_aged = host->l2_aged;
				bool prev_wifi = host->wifi_sta;

				host->port = match->port;
				host->l2_br_mask = match->mask;
				host->l2_aged = match->aged;
				host->wifi_sta = match->wifi_sta;
				if (zx279133_host_write_zcam(manager, host)) {
					host->port = prev_port;
					host->l2_br_mask = prev_mask;
					host->l2_aged = prev_aged;
					host->wifi_sta = prev_wifi;
				}
			}
		} else {
			host->l2_aged = match->aged;
			host->wifi_sta = match->wifi_sta;
			if (host->l2_br_mask != match->mask) {
				u8 prev_mask = host->l2_br_mask;

				host->l2_br_mask = match->mask;
				if (zx279133_host_write_zcam(manager, host))
					host->l2_br_mask = prev_mask;
			}
		}
	}

	for (j = 0; j < agg_cnt; j++) {
		u8 key[ZX279133_FAST_KEY_SIZE] = {};
		unsigned int k;

		if (agg[j].handled || agg[j].conflict ||
		    (!agg[j].mask && !agg[j].wifi_sta))
			continue;
		host = kzalloc(sizeof(*host), GFP_KERNEL);
		if (!host)
			break;
		for (k = 0; k < ETH_ALEN; k++)
			key[k] = agg[j].mac[ETH_ALEN - 1 - k];
		if (zx279133_hosts_zcam_alloc_raw(manager, key,
						  ZX279133_HOST_SELECTOR,
						  &host->zblock, &host->zcell,
						  &host->zaddr)) {
			kfree(host);
			continue;
		}
		ether_addr_copy(host->mac, agg[j].mac);
		host->port = agg[j].port;
		host->l2_br_mask = agg[j].mask;
		host->l2_aged = agg[j].aged;
		host->wifi_sta = agg[j].wifi_sta;
		{
			bool stale_used = false;

			(void)zte_nppt_age_read_clear(manager->np,
						      zx279133_host_age_id(host),
						      &stale_used);
		}
		if (zx279133_host_write_zcam(manager, host)) {
			zx279133_hosts_zcam_release(manager, host->zblock,
						    host->zcell, host->zaddr);
			kfree(host);
			continue;
		}
		spin_lock_bh(&manager->event_lock);
		list_add_tail(&host->node, &manager->hosts);
		hash_add(manager->host_by_mac, &host->mac_node,
			 zx279133_host_mac_hash(host->mac));
		spin_unlock_bh(&manager->event_lock);
	}

	kfree(wifi_snaps);
	kvfree(agg);
	kvfree(snap);
}

void zx279133_hosts_age_poll_locked(struct zx279133_host_manager *manager)
{
	struct zte_nppt_host *host;
	unsigned long now;
	unsigned int i;

	if (!manager || READ_ONCE(manager->stopping) ||
	    atomic_read(&manager->sync_pending))
		return;

	now = jiffies;
	list_for_each_entry(host, &manager->hosts, node) {
		bool used = false;

		if (host->zombie || (!host->l2_br_mask && !host->wifi_sta))
			continue;
		if (zte_nppt_age_read_clear(manager->np,
					    zx279133_host_age_id(host),
					    &used) || !used)
			continue;

		host->l2_aged = false;
		if (host->wifi_sta)
			zx279133_nppt_wifi_note_sta_active(manager->np,
							   host->mac);
		if (!manager->l2_fdb_cache)
			continue;

		rcu_read_lock();
		spin_lock_bh(&manager->event_lock);
		for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
			struct zx279133_l2_fdb_rec *r =
				&manager->l2_fdb_cache[i];
			struct net_device *br_dev;

			if (!r->used || !ether_addr_equal(r->mac, host->mac))
				continue;
			r->last_seen = now;
			r->aged_in_sw = false;
			if (r->is_static || r->br_ifindex <= 0)
				continue;
			br_dev = dev_get_by_index_rcu(&init_net, r->br_ifindex);
			if (br_dev)
				br_fdb_refresh_offload_rcu(br_dev, r->mac,
							   r->vid);
		}
		spin_unlock_bh(&manager->event_lock);
		rcu_read_unlock();
	}
}

bool zx279133_hosts_active(struct zx279133_host_manager *manager)
{
	bool active;

	spin_lock_bh(&manager->event_lock);
	active = !list_empty(&manager->hosts);
	spin_unlock_bh(&manager->event_lock);
	return active;
}

int zx279133_hosts_reap(struct zx279133_host_manager *manager, bool ready)
{
	struct zte_nppt_host *host, *next;
	int ret = 0;

	if (!ready)
		return list_empty(&manager->hosts) ? 0 : -EBUSY;
	list_for_each_entry_safe(host, next, &manager->hosts, node) {
		if (host->users) {
			ret = -EBUSY;
			continue;
		}
		if (zx279133_host_remove(manager, host))
			ret = -EIO;
	}
	return ret;
}

void zx279133_hosts_reset_result(struct zx279133_host_manager *manager, int ret)
{
	WRITE_ONCE(manager->sync_error, ret);
	WRITE_ONCE(manager->zcam_hw_error,
		   (ret && ret != -EBUSY && ret != -EAGAIN) ? ret : 0);
}

void zx279133_hosts_show(struct zx279133_host_manager *manager, struct seq_file *s)
{
	struct zte_nppt_host *host;

	seq_printf(s, "host_sync pending %d error %d zcam_used %u\n",
		   atomic_read(&manager->sync_pending), READ_ONCE(manager->sync_error),
		   bitmap_weight(manager->zcam_used, ZX279133_ZCAM_SLOTS));
	spin_lock_bh(&manager->event_lock);
	list_for_each_entry(host, &manager->hosts, node)
		seq_printf(s, "host %pM port %u l2_mask %#x wifi %u aged %u zcam %u/%u/%u flows %u\n",
			   host->mac, host->port, host->l2_br_mask,
			   host->wifi_sta ? 1U : 0U,
			   host->l2_aged ? 1U : 0U,
			   host->zblock, host->zcell, host->zaddr, host->users);
	spin_unlock_bh(&manager->event_lock);
}

static bool zx279133_host_device_owned(struct zx279133_host_manager *manager,
				       struct net_device *dev)
{
	struct device *parent;

	for (parent = &dev->dev; parent; parent = parent->parent)
		if (parent == manager->dev)
			return true;
	return zx279133_nppt_dev_owned(manager->np, dev);
}

static int zx279133_host_lower_owned(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return zx279133_host_device_owned(priv->data, dev);
}

static int zx279133_host_lower_wifi(struct net_device *dev,
				    struct netdev_nested_priv *priv)
{
	struct zx279133_host_manager *manager = priv->data;

	return zte_nppt_is_wifi_dev(manager->np, dev);
}

static bool zx279133_host_wifi_path(struct zx279133_host_manager *manager,
				    struct net_device *dev)
{
	struct netdev_nested_priv priv = { .data = manager };
	bool is_wifi;

	if (!manager || !dev)
		return false;
	rcu_read_lock();
	is_wifi = zte_nppt_is_wifi_dev(manager->np, dev) ||
		  netdev_walk_all_lower_dev_rcu(dev, zx279133_host_lower_wifi,
						&priv);
	rcu_read_unlock();
	return is_wifi;
}

static bool zx279133_host_path_owned(struct zx279133_host_manager *manager,
				     struct net_device *dev)
{
	struct netdev_nested_priv priv = { .data = manager };
	bool owned;

	rcu_read_lock();
	owned = zx279133_host_device_owned(manager, dev) ||
		netdev_walk_all_lower_dev_rcu(dev, zx279133_host_lower_owned, &priv);
	if (!owned && dev->type == ARPHRD_PPP && dev->netdev_ops &&
	    dev->netdev_ops->ndo_fill_forward_path) {
		struct net_device_path_ctx ctx = { .dev = dev };
		struct net_device_path path = {};

		if (!dev->netdev_ops->ndo_fill_forward_path(&ctx, &path) &&
		    ctx.dev && ctx.dev != dev) {
			struct net_device *lower =
				dev_get_by_index_rcu(dev_net(dev),
						     ctx.dev->ifindex);

			if (lower)
				owned = zx279133_host_device_owned(manager,
								   lower) ||
					netdev_walk_all_lower_dev_rcu(
						lower,
						zx279133_host_lower_owned,
						&priv);
		}
	}
	rcu_read_unlock();
	return owned;
}

static bool zx279133_hosts_purge_fdb_ifindex(struct zx279133_host_manager *manager,
					     int ifindex)
{
	unsigned int i;
	bool purged = false;

	if (!manager->l2_fdb_cache || ifindex <= 0)
		return false;
	spin_lock_bh(&manager->event_lock);
	for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
		struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

		if (r->used &&
		    (r->br_ifindex == ifindex || r->port_ifindex == ifindex)) {
			r->used = false;
			r->aged_in_sw = false;
			purged = true;
		}
	}
	spin_unlock_bh(&manager->event_lock);
	if (purged)
		zx279133_nppt_l2br_obs_flush(manager->np);
	return purged;
}

static bool zx279133_hosts_purge_fdb_dev_tree(struct zx279133_host_manager *manager,
					      struct net_device *dev)
{
	struct net_device *upper;
	int sub_ifidx[16];
	unsigned int n = 0, i;
	bool purged;

	if (!dev)
		return false;
	purged = zx279133_hosts_purge_fdb_ifindex(manager, dev->ifindex);
	rcu_read_lock();
	for_each_netdev_rcu(dev_net(dev), upper) {
		if (is_vlan_dev(upper) && vlan_dev_real_dev(upper) == dev &&
		    n < ARRAY_SIZE(sub_ifidx))
			sub_ifidx[n++] = upper->ifindex;
	}
	rcu_read_unlock();
	for (i = 0; i < n; i++)
		if (zx279133_hosts_purge_fdb_ifindex(manager, sub_ifidx[i]))
			purged = true;
	return purged;
}

static void zx279133_hosts_replay_fdb(struct zx279133_host_manager *manager)
{
	struct net_device *dev;

	if (!zx279133_nppt_wifi_woe_active(manager->np))
		return;
	for_each_netdev(&init_net, dev)
		if (netif_is_bridge_master(dev) &&
		    zx279133_host_path_owned(manager, dev))
			br_fdb_replay(dev, &manager->fdb_nb);
}

static void zx279133_hosts_sync_work(struct work_struct *work)
{
	struct zx279133_host_manager *manager =
		container_of(work, struct zx279133_host_manager, sync_work);
	int ret;

	while (atomic_xchg(&manager->sync_pending, 0)) {
		if (READ_ONCE(manager->stopping))
			break;
		/*
		 * Bridge switchdev notifications (br_vlan_add/del, vlan_proto)
		 * fire under rtnl_lock() BEFORE committing vg->vlan_hash /
		 * v->flags. Synchronize with the RTNL critical section so
		 * topology discovery always sees the committed bridge state.
		 */
		rtnl_lock();
		zx279133_hosts_replay_fdb(manager);
		rtnl_unlock();
		if (READ_ONCE(manager->stopping))
			break;
		atomic_set(&manager->l2_sync_pending, 0);
		ret = zx279133_nppt_topology_reset(manager->np);
		if (ret && ret != -EBUSY && ret != -ENETDOWN && ret != -ENODEV)
			dev_warn_ratelimited(manager->dev,
					     "Host topology invalidation failed: %d\n", ret);
	}
}

static void zx279133_hosts_l2_sync_work(struct work_struct *work)
{
	struct zx279133_host_manager *manager =
		container_of(work, struct zx279133_host_manager, l2_sync_work);

	while (atomic_xchg(&manager->l2_sync_pending, 0)) {
		rtnl_lock();
		zx279133_hosts_replay_fdb(manager);
		rtnl_unlock();
		if (READ_ONCE(manager->stopping) ||
		    atomic_read(&manager->sync_pending))
			break;
		zx279133_nppt_l2br_fdb_sync(manager->np);
	}
}

static void zx279133_hosts_age_work(struct work_struct *work)
{
	struct zx279133_host_manager *manager =
		container_of(work, struct zx279133_host_manager,
			     age_work.work);

	if (READ_ONCE(manager->stopping))
		return;
	zx279133_nppt_hosts_age_poll(manager->np);
	if (!READ_ONCE(manager->stopping))
		queue_delayed_work(system_long_wq, &manager->age_work,
				   ZX279133_HOST_AGE_POLL_INTERVAL);
}

static int zx279133_hosts_netdev_event(struct notifier_block *nb,
				       unsigned long event, void *ptr)
{
	struct zx279133_host_manager *manager =
		container_of(nb, struct zx279133_host_manager, netdev_nb);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	switch (event) {
	case NETDEV_UP:
		if (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP)
			zx279133_hosts_queue_sync(manager);
		break;
	case NETDEV_CHANGE:
		if (!netif_running(dev) || !netif_carrier_ok(dev)) {
			if (zx279133_hosts_purge_fdb_dev_tree(manager, dev))
				zx279133_hosts_queue_l2_sync(manager);
		}
		if (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP)
			zx279133_hosts_queue_sync(manager);
		break;
	case NETDEV_CHANGEUPPER:
		{
			bool has_br;

			rcu_read_lock();
			has_br = !!netdev_master_upper_dev_get_rcu(dev);
			rcu_read_unlock();
			if (!has_br &&
			    zx279133_hosts_purge_fdb_ifindex(manager, dev->ifindex))
				zx279133_hosts_queue_l2_sync(manager);
		}
		if (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev))
			zx279133_hosts_queue_sync(manager);
		break;
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEMTU:
	case NETDEV_CHANGEINFODATA:
		if (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP || dev->type == ARPHRD_TUNNEL6 ||
		    dev->type == ARPHRD_IP6GRE || dev->type == ARPHRD_SIT)
			zx279133_hosts_queue_sync(manager);
		break;
	case NETDEV_DOWN:
	case NETDEV_UNREGISTER:
		(void)zx279133_hosts_purge_fdb_dev_tree(manager, dev);
		if (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP || dev->type == ARPHRD_TUNNEL6 ||
		    dev->type == ARPHRD_IP6GRE || dev->type == ARPHRD_SIT)
			zx279133_hosts_queue_sync(manager);
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

static int zx279133_hosts_fdb_event(struct notifier_block *nb,
				    unsigned long event, void *ptr)
{
	struct zx279133_host_manager *manager =
		container_of(nb, struct zx279133_host_manager, fdb_nb);
	struct switchdev_notifier_fdb_info *info = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(&info->info);
	struct net_device *master;
	struct zte_nppt_host *host;
	bool owned, l2_owned, port_healthy = false, learning_ok = false;
	bool pure_l2_domain = false;
	bool sw_age_retained = false;
	bool l3_affected = false, l2_changed = false;
	int br_ifindex = 0;
	unsigned int i;

	if (event != SWITCHDEV_FDB_ADD_TO_DEVICE && event != SWITCHDEV_FDB_DEL_TO_DEVICE)
		return NOTIFY_DONE;
	if (!dev)
		return NOTIFY_DONE;

	owned = zx279133_host_path_owned(manager, dev);
	{
		bool wifi_path = zx279133_host_wifi_path(manager, dev);
		bool wifi_woe = zx279133_nppt_wifi_woe_active(manager->np);

		l2_owned = owned && (!wifi_path || wifi_woe);
		rcu_read_lock();
		master = netdev_master_upper_dev_get_rcu(dev);
		if (master && netif_is_bridge_master(master)) {
			br_ifindex = master->ifindex;
			learning_ok = info->added_by_user ||
				      br_port_flag_is_set(dev, BR_LEARNING);
			/*
			 * zfp-l2b / zfp-l2b-wifi forward unicast L2 frames entirely in PPU
			 * hardware, so software br_fdb receives zero unicast
			 * refreshes and fires ageing DEL after 300s. Preserve
			 * active NPU bridge FDB entries across SW ageing while
			 * carrier/learning remain healthy (and for Wi-Fi STAs,
			 * only while the STA remains associated in WLTBL).
			 */
			if (l2_owned && learning_ok && !info->added_by_user &&
			    netif_running(master) &&
			    netif_running(dev) && netif_carrier_ok(dev) &&
			    (!wifi_path ||
			     zx279133_nppt_wifi_sta_present(manager->np, dev,
							    info->addr)) &&
			    (!is_vlan_dev(dev) ||
			     (vlan_dev_real_dev(dev) &&
			      netif_running(vlan_dev_real_dev(dev)) &&
			      netif_carrier_ok(vlan_dev_real_dev(dev)))))
				port_healthy = true;
			pure_l2_domain = zx279133_nppt_fdb_is_pure_l2br(
				manager->np, master, br_ifindex, info->vid);
		}
		rcu_read_unlock();
	}

	spin_lock_bh(&manager->event_lock);
	if (manager->l2_fdb_cache && info->vid < VLAN_VID_MASK &&
	    !info->is_local && is_valid_ether_addr(info->addr)) {
		unsigned long now = jiffies;

		if (event == SWITCHDEV_FDB_ADD_TO_DEVICE && br_ifindex > 0) {
			int free_idx = -1, hit_idx = -1, aged_lru_idx = -1;
			unsigned long oldest = now;

			for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
				struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

				if (!r->used) {
					if (free_idx < 0)
						free_idx = (int)i;
					continue;
				}
				if (r->br_ifindex == br_ifindex &&
				    r->vid == info->vid &&
				    ether_addr_equal(r->mac, info->addr)) {
					hit_idx = (int)i;
					break;
				}
				if (r->aged_in_sw &&
				    (aged_lru_idx < 0 ||
				     time_before(r->last_seen, oldest))) {
					oldest = r->last_seen;
					aged_lru_idx = (int)i;
				}
			}
			if (l2_owned && learning_ok) {
				if (hit_idx >= 0) {
					struct zx279133_l2_fdb_rec *r =
						&manager->l2_fdb_cache[hit_idx];

					r->last_seen = now;
					if (r->aged_in_sw) {
						r->aged_in_sw = false;
						l2_changed = true;
					}
					if (r->port_ifindex != dev->ifindex) {
						r->port_ifindex = dev->ifindex;
						l2_changed = true;
					}
					if (r->is_static != info->added_by_user) {
						r->is_static = info->added_by_user;
						l2_changed = true;
					}
					if (l2_changed)
						r->last_retry = now;
				} else {
					unsigned int idx = free_idx >= 0 ?
						(unsigned int)free_idx :
						(aged_lru_idx >= 0 ?
						 (unsigned int)aged_lru_idx :
						 (manager->l2_fdb_rover++ %
						  ZX279133_L2_FDB_CACHE_MAX));
					struct zx279133_l2_fdb_rec *r =
						&manager->l2_fdb_cache[idx];

					r->last_seen = now;
					r->last_retry = now;
					r->br_ifindex = br_ifindex;
					r->port_ifindex = dev->ifindex;
					r->vid = info->vid;
					ether_addr_copy(r->mac, info->addr);
					r->aged_in_sw = false;
					r->is_static = info->added_by_user;
					r->used = true;
					l2_changed = true;
				}
			} else if (hit_idx >= 0) {
				/* Roamed to Wi-Fi or learning disabled on port. */
				manager->l2_fdb_cache[hit_idx].used = false;
				manager->l2_fdb_cache[hit_idx].aged_in_sw = false;
				manager->l2_fdb_cache[hit_idx].is_static = false;
				l2_changed = true;
			}
		} else if (event == SWITCHDEV_FDB_DEL_TO_DEVICE) {
			unsigned int aged_cnt = 0;
			int oldest_idx = -1, matched_idx = -1;
			unsigned long oldest = now;

			for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
				struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

				if (!r->used)
					continue;
				if (r->port_ifindex == dev->ifindex &&
				    r->vid == info->vid &&
				    (!br_ifindex || r->br_ifindex == br_ifindex) &&
				    ether_addr_equal(r->mac, info->addr)) {
					if (port_healthy) {
						matched_idx = (int)i;
						sw_age_retained = true;
						if (!r->aged_in_sw) {
							r->aged_in_sw = true;
							r->last_seen = now;
							l2_changed = true;
						}
					} else {
						r->used = false;
						r->aged_in_sw = false;
						r->is_static = false;
						l2_changed = true;
						continue;
					}
				}
				if (r->aged_in_sw) {
					aged_cnt++;
					if (oldest_idx < 0 ||
					    time_before(r->last_seen, oldest)) {
						oldest = r->last_seen;
						oldest_idx = (int)i;
					}
				}
			}
			if (aged_cnt > ZX279133_L2_FDB_AGED_MAX && oldest_idx >= 0) {
				manager->l2_fdb_cache[oldest_idx].used = false;
				manager->l2_fdb_cache[oldest_idx].aged_in_sw = false;
				manager->l2_fdb_cache[oldest_idx].is_static = false;
				if (oldest_idx == matched_idx)
					sw_age_retained = false;
				l2_changed = true;
			}
		}
	}

	if (info->info.ctx != &manager->fdb_nb && (owned || l2_changed)) {
		if (!pure_l2_domain && !sw_age_retained) {
			l3_affected = manager->updating;
			for (i = 0; i < ARRAY_SIZE(manager->policy_watch); i++)
				if (ether_addr_equal(manager->policy_watch[i],
						     info->addr)) {
					l3_affected = true;
					break;
				}
			hash_for_each_possible(manager->host_by_mac, host,
					       mac_node,
					       zx279133_host_mac_hash(info->addr))
				if (host->users &&
				    ether_addr_equal(host->mac, info->addr)) {
					l3_affected = true;
					break;
				}
		}
	}
	spin_unlock_bh(&manager->event_lock);

	if (l3_affected || l2_changed)
		zx279133_nppt_l2br_obs_flush(manager->np);
	if (l3_affected)
		zx279133_hosts_queue_sync(manager);
	else if (l2_changed && info->info.ctx != &manager->fdb_nb)
		zx279133_hosts_queue_l2_sync(manager);
	/* Observe topology only; never claim full FDB offload or reflect events. */
	return NOTIFY_DONE;
}

static int zx279133_hosts_bridge_event(struct notifier_block *nb,
				       unsigned long event, void *ptr)
{
	struct zx279133_host_manager *manager =
		container_of(nb, struct zx279133_host_manager, bridge_nb);
	struct switchdev_notifier_info *info = ptr;
	struct switchdev_notifier_port_attr_info *attr = ptr;
	struct switchdev_notifier_port_obj_info *obj = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(info);
	bool affected = false;

	if (event == SWITCHDEV_PORT_ATTR_SET)
		switch (attr->attr->id) {
		case SWITCHDEV_ATTR_ID_PORT_STP_STATE:
		case SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS:
		case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING:
		case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL:
			affected = true;
			break;
		default:
			break;
		}
	else if (event == SWITCHDEV_PORT_OBJ_ADD || event == SWITCHDEV_PORT_OBJ_DEL)
		affected = obj->obj->id == SWITCHDEV_OBJ_ID_PORT_VLAN;
	if (affected && dev &&
	    (zx279133_host_path_owned(manager, dev) ||
	     netif_is_bridge_master(dev)))
		zx279133_hosts_queue_sync(manager);
	return NOTIFY_DONE;
}

struct zx279133_host_manager *zx279133_hosts_create(struct zte_nppt *np, struct device *dev)
{
	struct zx279133_host_manager *manager;

	manager = kzalloc(sizeof(*manager), GFP_KERNEL);
	if (!manager)
		return ERR_PTR(-ENOMEM);
	manager->l2_fdb_cache = kvcalloc(ZX279133_L2_FDB_CACHE_MAX,
					 sizeof(*manager->l2_fdb_cache),
					 GFP_KERNEL);
	if (!manager->l2_fdb_cache) {
		kfree(manager);
		return ERR_PTR(-ENOMEM);
	}
	manager->np = np;
	manager->dev = dev;
	spin_lock_init(&manager->event_lock);
	INIT_LIST_HEAD(&manager->hosts);
	hash_init(manager->host_by_mac);
	INIT_WORK(&manager->sync_work, zx279133_hosts_sync_work);
	INIT_WORK(&manager->l2_sync_work, zx279133_hosts_l2_sync_work);
	INIT_DELAYED_WORK(&manager->age_work, zx279133_hosts_age_work);
	atomic_set(&manager->sync_pending, 0);
	atomic_set(&manager->l2_sync_pending, 0);
	manager->netdev_nb.notifier_call = zx279133_hosts_netdev_event;
	manager->fdb_nb.notifier_call = zx279133_hosts_fdb_event;
	manager->bridge_nb.notifier_call = zx279133_hosts_bridge_event;
	return manager;
}

static int zx279133_hosts_inetaddr_event(struct notifier_block *nb,
					 unsigned long event, void *ptr)
{
	struct zx279133_host_manager *manager =
		container_of(nb, struct zx279133_host_manager, inetaddr_nb);
	struct in_ifaddr *ifa = ptr;
	struct net_device *dev = ifa && ifa->ifa_dev ? ifa->ifa_dev->dev : NULL;

	if (event != NETDEV_UP && event != NETDEV_DOWN)
		return NOTIFY_DONE;
	if (dev && (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP))
		zx279133_hosts_queue_sync(manager);
	return NOTIFY_DONE;
}

#if IS_ENABLED(CONFIG_IPV6)
static int zx279133_hosts_inet6addr_event(struct notifier_block *nb,
					  unsigned long event, void *ptr)
{
	struct zx279133_host_manager *manager =
		container_of(nb, struct zx279133_host_manager, inet6addr_nb);
	struct inet6_ifaddr *ifp = ptr;
	struct net_device *dev = ifp && ifp->idev ? ifp->idev->dev : NULL;

	if (event != NETDEV_UP && event != NETDEV_DOWN)
		return NOTIFY_DONE;
	if (!ifp || (ipv6_addr_type(&ifp->addr) & IPV6_ADDR_LINKLOCAL))
		return NOTIFY_DONE;
	if (dev && (zx279133_host_path_owned(manager, dev) ||
		    netif_is_bridge_master(dev) ||
		    dev->type == ARPHRD_PPP))
		zx279133_hosts_queue_sync(manager);
	return NOTIFY_DONE;
}
#endif

int zx279133_hosts_start(struct zx279133_host_manager *manager)
{
	int ret;

	manager->inetaddr_nb.notifier_call = zx279133_hosts_inetaddr_event;
#if IS_ENABLED(CONFIG_IPV6)
	manager->inet6addr_nb.notifier_call = zx279133_hosts_inet6addr_event;
#endif
	ret = register_netdevice_notifier(&manager->netdev_nb);
	if (ret)
		goto free;
	ret = register_inetaddr_notifier(&manager->inetaddr_nb);
	if (ret)
		goto netdev;
#if IS_ENABLED(CONFIG_IPV6)
	ret = register_inet6addr_notifier(&manager->inet6addr_nb);
	if (ret)
		goto inetaddr;
#endif
	ret = register_switchdev_notifier(&manager->fdb_nb);
	if (ret)
		goto inet6addr;
	ret = register_switchdev_blocking_notifier(&manager->bridge_nb);
	if (ret)
		goto fdb;
	manager->registered = true;
	queue_delayed_work(system_long_wq, &manager->age_work,
			   ZX279133_HOST_AGE_POLL_INTERVAL);
	return 0;
fdb:
	unregister_switchdev_notifier(&manager->fdb_nb);
inet6addr:
#if IS_ENABLED(CONFIG_IPV6)
	unregister_inet6addr_notifier(&manager->inet6addr_nb);
inetaddr:
#endif
	unregister_inetaddr_notifier(&manager->inetaddr_nb);
netdev:
	unregister_netdevice_notifier(&manager->netdev_nb);
free:
	WRITE_ONCE(manager->stopping, true);
	cancel_delayed_work_sync(&manager->age_work);
	cancel_work_sync(&manager->sync_work);
	cancel_work_sync(&manager->l2_sync_work);
	return ret;
}

void zx279133_hosts_quiesce(struct zx279133_host_manager *manager)
{
	WRITE_ONCE(manager->stopping, true);
	if (manager->registered) {
		unregister_switchdev_blocking_notifier(&manager->bridge_nb);
		unregister_switchdev_notifier(&manager->fdb_nb);
#if IS_ENABLED(CONFIG_IPV6)
		unregister_inet6addr_notifier(&manager->inet6addr_nb);
#endif
		unregister_inetaddr_notifier(&manager->inetaddr_nb);
		unregister_netdevice_notifier(&manager->netdev_nb);
		manager->registered = false;
	}
	cancel_delayed_work_sync(&manager->age_work);
	cancel_work_sync(&manager->sync_work);
	cancel_work_sync(&manager->l2_sync_work);
}

void zx279133_hosts_destroy(struct zx279133_host_manager *manager)
{
	if (WARN_ON_ONCE(!list_empty(&manager->hosts)))
		return;
	kvfree(manager->l2_fdb_cache);
	kfree(manager);
}

struct zte_nppt_host *zx279133_host_lookup_get(struct zx279133_host_manager *manager,
					       const u8 *mac)
{
	struct zte_nppt_host *host;

	if (zx279133_hosts_ready(manager))
		return ERR_PTR(-EAGAIN);
	hash_for_each_possible(manager->host_by_mac, host, mac_node,
			       zx279133_host_mac_hash(mac))
		if (ether_addr_equal(host->mac, mac) && host->users &&
		    !host->zombie) {
			host->users++;
			return host;
		}
	return ERR_PTR(-ENOENT);
}

int zx279133_host_limit(struct zx279133_host_manager *manager,
			struct zte_nppt_host *host, u8 slot,
			bool upload, bool download)
{
	u32 words[4];
	int ret;

	if (!host || !host->users || host->zombie || slot >= 32)
		return -EINVAL;
	/* The existing inline SDT9 row maps OEM response port bit 54 to
	 * row bit 28 (the same 26-bit shift for adjacent action fields).
	 * OEM mac_table_add: source enable=31, destination=30, index=32..41.
	 * Preserve both port/MAC/VID and zfp-l2b l2_br_mask fields.
	 */
	zx279133_host_entry_build_full(words, host->mac, host->port,
				       host->l2_br_mask, slot, upload,
				       download, zx279133_host_age_id(host));
	ret = zte_nppt_zcam_write(manager->np, host->zblock, host->zcell,
				  host->zaddr, words, ARRAY_SIZE(words));
	if (!ret) {
		host->limit_slot = slot;
		host->upload_limit = upload;
		host->download_limit = download;
	}
	return ret;
}

void zx279133_host_watch(struct zx279133_host_manager *manager,
			 u8 slot, const u8 *mac)
{
	if (WARN_ON_ONCE(slot >= ARRAY_SIZE(manager->policy_watch)))
		return;
	spin_lock_bh(&manager->event_lock);
	if (mac)
		ether_addr_copy(manager->policy_watch[slot], mac);
	else
		eth_zero_addr(manager->policy_watch[slot]);
	spin_unlock_bh(&manager->event_lock);
}

u32 zx279133_hosts_flush_roam_mac(struct zx279133_host_manager *manager,
				  const u8 *mac, u16 vid, bool all_backhaul)
{
	u32 flushed = 0;
	unsigned int i;

	if (!manager)
		return 0;

	spin_lock_bh(&manager->event_lock);
	if (manager->l2_fdb_cache) {
		for (i = 0; i < ZX279133_L2_FDB_CACHE_MAX; i++) {
			struct zx279133_l2_fdb_rec *r = &manager->l2_fdb_cache[i];

			if (!r->used)
				continue;
			if (!all_backhaul &&
			    (!mac || !ether_addr_equal(r->mac, mac)))
				continue;
			if (vid && r->vid != vid)
				continue;
			r->used = false;
			r->aged_in_sw = false;
			r->is_static = false;
			flushed++;
		}
	}
	spin_unlock_bh(&manager->event_lock);

	zx279133_hosts_queue_l2_sync_ext(manager);
	zx279133_hosts_queue_sync_ext(manager);
	return flushed;
}
