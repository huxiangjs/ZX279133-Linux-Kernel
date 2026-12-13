/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_HOST_H
#define _ZX279133_HOST_H

#include <linux/types.h>

struct device;
struct seq_file;
struct zte_nppt;
struct zte_nppt_host;
struct zx279133_host_manager;

struct zx279133_host_manager *
zx279133_hosts_create(struct zte_nppt *np, struct device *dev);
int zx279133_hosts_start(struct zx279133_host_manager *manager);
void zx279133_hosts_quiesce(struct zx279133_host_manager *manager);
void zx279133_hosts_destroy(struct zx279133_host_manager *manager);
bool zx279133_hosts_active(struct zx279133_host_manager *manager);
int zx279133_hosts_reap(struct zx279133_host_manager *manager, bool ready);
void zx279133_hosts_reset_result(struct zx279133_host_manager *manager, int ret);
int zx279133_hosts_ready(struct zx279133_host_manager *manager);
int zx279133_hosts_zcam_alloc(struct zx279133_host_manager *manager,
			      const u8 *key, u8 selector,
			      u8 *block, u8 *cell, u8 *addr);
void zx279133_hosts_zcam_release(struct zx279133_host_manager *manager,
				 u8 block, u8 cell, u8 addr);
struct zte_nppt_host *zx279133_host_get(struct zx279133_host_manager *manager,
					const u8 *mac, u16 port);
int zx279133_host_put(struct zx279133_host_manager *manager,
		      struct zte_nppt_host *host);
void zx279133_hosts_show(struct zx279133_host_manager *manager, struct seq_file *s);
int zx279133_nppt_topology_reset(struct zte_nppt *np);
struct zx279133_wifi_sta_snap;

void zx279133_hosts_l2br_sync(struct zx279133_host_manager *manager);
void zx279133_hosts_age_poll_locked(struct zx279133_host_manager *manager);
void zx279133_hosts_queue_sync_ext(struct zx279133_host_manager *manager);
void zx279133_hosts_queue_l2_sync_ext(struct zx279133_host_manager *manager);
void zx279133_nppt_l2br_fdb_sync(struct zte_nppt *np);
void zx279133_nppt_hosts_age_poll(struct zte_nppt *np);
void zx279133_nppt_queue_topology_sync(struct zte_nppt *np);
void zx279133_nppt_queue_l2_fdb_sync(struct zte_nppt *np);
bool zx279133_nppt_wifi_woe_active(struct zte_nppt *np);
bool zx279133_nppt_wifi_sta_present(struct zte_nppt *np,
				    const struct net_device *dev,
				    const u8 *mac);
bool zx279133_nppt_wifi_sta_on_vport(struct zte_nppt *np,
				     u16 vport, const u8 *mac);
void zx279133_nppt_wifi_note_sta_active(struct zte_nppt *np, const u8 *mac);
unsigned int zx279133_nppt_wifi_sta_snapshot(struct zte_nppt *np,
					     struct zx279133_wifi_sta_snap *out,
					     unsigned int max_entries);
void zx279133_nppt_l2br_obs_flush(struct zte_nppt *np);
bool zx279133_nppt_l2br_resolve_port(struct zte_nppt *np, int br_ifindex,
				     u16 br_vid, int port_ifindex,
				     bool allow_nolearn,
				     u16 *npu_port, u8 *br_bit);
bool zx279133_nppt_fdb_is_pure_l2br(struct zte_nppt *np,
				    struct net_device *br_dev,
				    int br_ifindex, u16 br_vid);
void zx279133_hosts_observe_l2br_mac(struct zx279133_host_manager *manager,
				     int br_ifindex, int port_ifindex,
				     u16 vid, u8 br_bit, const u8 *mac);
void zx279133_hosts_l2br_stats(struct zx279133_host_manager *manager,
			       const int br_ifidx[4], const u16 br_vids[4],
			       const bool active[4], u16 *cache_used,
			       u16 *hw_programmed, u16 slot_learned[4],
			       u16 slot_hw[4]);
bool zx279133_nppt_host_port_valid(struct zte_nppt *np, u16 port);
bool zx279133_nppt_dev_owned(struct zte_nppt *np, struct net_device *dev);

struct zte_nppt_host *
zx279133_host_lookup_get(struct zx279133_host_manager *manager, const u8 *mac);
int zx279133_host_limit(struct zx279133_host_manager *manager,
			struct zte_nppt_host *host, u8 slot,
			bool upload, bool download);
void zx279133_host_watch(struct zx279133_host_manager *manager,
			 u8 slot, const u8 *mac);
u32 zx279133_hosts_flush_roam_mac(struct zx279133_host_manager *manager,
				  const u8 *mac, u16 vid, bool all_backhaul);
#endif
