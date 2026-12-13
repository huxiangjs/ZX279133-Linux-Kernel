// SPDX-License-Identifier: GPL-2.0-only
/* NPPT supplier, optional client registration and hardware access boundary. */
#include <linux/iopoll.h>
#include <linux/bitmap.h>
#include <linux/etherdevice.h>
#include <linux/hash.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/inetdevice.h>
#include <linux/overflow.h>
#include <linux/if_bridge.h>
#include <net/addrconf.h>
#include <linux/debugfs.h>
#include <linux/kref.h>
#include <linux/ktime.h>
#include <linux/rtnetlink.h>
#include <linux/rwsem.h>
#include <linux/zte_nppt_offload.h>
#include <linux/zte_nppt_woe.h>
#include <net/flow_offload.h>
#include <uapi/linux/zte_npu_ctl.h>
#include <net/dsa.h>
#include <net/dsa_zx279133_rtl8372n.h>
#include "zx279133.h"
#include "zx279133-host.h"
#include "zx279133-native.h"
#include "zx279133-meter.h"

#define ZX279133_SE_ALG_WR_DONE 0x50000
#define ZX279133_SE_ALG_WR_CMD  0x50004
#define ZX279133_SE_ALG_WR_DATA 0x50008
#define ZX279133_SE_ALG_RD_DATA 0x50050
#define ZX279133_SE_ALG_CMD_READ BIT(31)
#define ZX279133_SE_HASH_AGCLK BIT(2)
#define ZX279133_DDR_BUCKET_SHIFT 6
#define ZX279133_DDR_BUCKET_SIZE BIT(ZX279133_DDR_BUCKET_SHIFT)

struct zte_nppt_vlan {
	struct list_head node;
	u16 vid;
	u32 users;
	bool poisoned;
	struct zte_nppt_vlan_row original;
	struct zte_nppt_vlan_row programmed;
};

struct zte_nppt {
	struct kref ref;
	struct list_head list;
	/* Serializes external transactions against supplier destruction. */
	struct mutex access;
	struct rw_semaphore driver_lock;
	/* Serializes long-running unlocked-access operations against devm teardown. */
	struct rw_semaphore eth_lock;
	struct zx279133_eth *eth;
	struct device *dev;
	const struct zte_nppt_client_ops *ops;
	void *client;
	atomic_t rx_flows;
	bool rx_attached;
	struct zx279133_host_manager *hosts;
	struct zx279133_meter_pool *meters;
	struct list_head vlans;
	/* Configuration admission survives flow retirement and hardware reset. */
	DECLARE_BITMAP(configured_vlans, VLAN_N_VID);
	DECLARE_BITMAP(lan_vlans, VLAN_N_VID);
	DECLARE_BITMAP(wan_vlans, VLAN_N_VID);
	DECLARE_BITMAP(l2br_vlans, VLAN_N_VID);
	u16 wan_vlan_refs[VLAN_N_VID];
	struct zte_nppt_vlan_row *vlan_originals;
	bool vlan_config_uncertain;
	u32 vlan_rows, vlan_users, vlan_uncertain;
	u64 generation;
	struct zte_nppt_me_diagnostics me_stats;
	bool me_stats_valid;
};

static DEFINE_MUTEX(zte_nppt_devices_lock);
static LIST_HEAD(zte_nppt_devices);
/* Failed hardware invalidation survives supplier unbind/reprobe. */
static LIST_HEAD(zte_nppt_quarantined);
static const struct zte_nppt_client_ops *zte_nppt_client;
static int zte_nppt_native_ready(struct zte_nppt *np);
static void zx279133_l2br_sync_locked(struct zte_nppt *np, int reset_status);

static void zte_nppt_release(struct kref *ref)
{
	struct zte_nppt *np = container_of(ref, struct zte_nppt, ref);

	WARN_ON(!list_empty(&np->vlans));
	kfree(np->vlan_originals);
	if (np->hosts)
		zx279133_hosts_destroy(np->hosts);
	zx279133_meter_destroy(np->meters);
	put_device(np->dev);
	kfree(np);
}

void zte_nppt_get(struct zte_nppt *np)
{
	kref_get(&np->ref);
}
EXPORT_SYMBOL_GPL(zte_nppt_get);

void zte_nppt_put(struct zte_nppt *np)
{
	kref_put(&np->ref, zte_nppt_release);
}
EXPORT_SYMBOL_GPL(zte_nppt_put);

int zte_nppt_begin(struct zte_nppt *np)
{
	mutex_lock(&np->access);
	if (!np->eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	mutex_lock(&np->eth->datapath_lock);
	if (!np->eth->hardware_prepared) {
		mutex_unlock(&np->eth->datapath_lock);
		mutex_unlock(&np->access);
		return -ENETDOWN;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_begin);

/* Debugfs removal can run under datapath_lock: never wait on it in show(). */
int zte_nppt_try_begin(struct zte_nppt *np)
{
	if (!mutex_trylock(&np->access))
		return -EAGAIN;
	if (!np->eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	if (!mutex_trylock(&np->eth->datapath_lock)) {
		mutex_unlock(&np->access);
		return -EAGAIN;
	}
	if (!np->eth->hardware_prepared) {
		mutex_unlock(&np->eth->datapath_lock);
		mutex_unlock(&np->access);
		return -ENETDOWN;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_try_begin);

void zte_nppt_end(struct zte_nppt *np)
{
	mutex_unlock(&np->eth->datapath_lock);
	mutex_unlock(&np->access);
}
EXPORT_SYMBOL_GPL(zte_nppt_end);

void zte_nppt_get_info(struct zte_nppt *np, struct zte_nppt_info *info)
{
	*info = (struct zte_nppt_info) {
		.api_version = ZTE_NPPT_API_VERSION,
		.ikey_depth = ZTE_NPPT_FAST_IKEY_DEPTH,
		.capabilities = ZTE_NPPT_CAP_ZCAM | ZTE_NPPT_CAP_DDR |
				ZTE_NPPT_CAP_HOST_VID0 | ZTE_NPPT_CAP_WANID |
				ZTE_NPPT_CAP_STATS | ZTE_NPPT_CAP_AGE |
				ZTE_NPPT_CAP_PPU_MCODE | ZTE_NPPT_CAP_NAT66_PREFIX |
				ZTE_NPPT_CAP_TUN_4IN6 |
				(np->eth && READ_ONCE(np->eth->vid_key_active) ?
				 ZTE_NPPT_CAP_LAN_VID_KEY |
				 ZTE_NPPT_CAP_WAN_VID_KEY : 0) |
				(np->eth && READ_ONCE(np->eth->ipv6_vid_key_active) ?
				 ZTE_NPPT_CAP_IPV6_VID_KEY : 0) |
				(np->eth && np->eth->multi_port_mode ?
				 ZTE_NPPT_CAP_MULTI_PORT : 0) |
				(np->eth && (np->eth->ppu_wifi_d15_loaded ||
					     np->eth->ppu_wifi_d18_loaded) ?
				 ZTE_NPPT_CAP_WIFI_OFFLOAD : 0) |
				(np->eth && np->eth->ppu_usb_d22_loaded ?
				 ZTE_NPPT_CAP_USB_OFFLOAD : 0),
		.ppu_version_major = np->eth ? np->eth->ppu_version_major : 0,
		.ppu_version_minor = np->eth ? np->eth->ppu_version_minor : 0,
		.ppu_version_valid = np->eth && np->eth->ppu_mcode_prepared &&
				     np->eth->ppu_version_valid,
		.stat_depth = ZX279133_FAST_STAT_DEPTH,
		.age_depth = ZX279133_FAST_AGE_DEPTH,
		.ddr_bytes = ZTE_NPPT_DDR_BYTES,
		.generation = np->generation,
		.ready = np->eth && np->eth->hardware_prepared,
	};
}
EXPORT_SYMBOL_GPL(zte_nppt_get_info);

/* Registry lock held. Callers serialize the supplier datapath, too. */
static int zte_nppt_attach(struct zte_nppt *np,
			   const struct zte_nppt_client_ops *ops)
{
	void *client;

	down_write(&np->driver_lock);
	client = ops->attach(np, np->dev);
	if (!client)
		client = ERR_PTR(-EINVAL);
	if (!IS_ERR(client)) {
		np->client = client;
		np->ops = ops;
		WRITE_ONCE(np->rx_attached, true);
	}
	up_write(&np->driver_lock);
	return PTR_ERR_OR_ZERO(client);
}

static int zte_nppt_detach(struct zte_nppt *np)
{
	int ret = 0;
	int host_ret;

	down_write(&np->driver_lock);
	WRITE_ONCE(np->rx_attached, false);
	if (np->ops)
		ret = np->ops->detach(np->client);
	if (!ret && !list_empty(&np->vlans))
		ret = -EBUSY;
	host_ret = zx279133_hosts_reap(np->hosts, np->eth->hardware_prepared);
	if (!ret)
		ret = host_ret;
	if (!ret)
		ret = !np->eth->hardware_prepared && zx279133_meter_active(np->meters) ?
			-EBUSY : zx279133_meter_drain(np->meters, np->eth);
	np->ops = NULL;
	np->client = NULL;
	up_write(&np->driver_lock);
	return ret;
}

int zte_nppt_register_client(const struct zte_nppt_client_ops *ops)
{
	struct zte_nppt *np;
	int ret = 0;

	if (!ops || !ops->attach || !ops->detach || !ops->setup_tc ||
	    !ops->reset || !ops->active)
		return -EINVAL;
	mutex_lock(&zte_nppt_devices_lock);
	if (zte_nppt_client) {
		ret = -EBUSY;
		goto out;
	}
	list_for_each_entry(np, &zte_nppt_devices, list) {
		mutex_lock(&np->eth->datapath_lock);
		ret = zte_nppt_attach(np, ops);
		mutex_unlock(&np->eth->datapath_lock);
		if (ret)
			dev_warn(np->dev, "optional flow client attach failed: %d\n", ret);
	}
	zte_nppt_client = ops;
	/* No failed module init after publishing callbacks to another device. */
	ret = 0;
out:
	mutex_unlock(&zte_nppt_devices_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_register_client);

void zte_nppt_unregister_client(const struct zte_nppt_client_ops *ops)
{
	struct zte_nppt *np;

	mutex_lock(&zte_nppt_devices_lock);
	if (zte_nppt_client == ops) {
		zte_nppt_client = NULL;
		list_for_each_entry(np, &zte_nppt_devices, list) {
			mutex_lock(&np->eth->datapath_lock);
			zte_nppt_detach(np);
			mutex_unlock(&np->eth->datapath_lock);
		}
	}
	mutex_unlock(&zte_nppt_devices_lock);
}
EXPORT_SYMBOL_GPL(zte_nppt_unregister_client);

int zx279133_flow_offload_setup_tc(struct zx279133_eth *eth,
				   struct net_device *ndev,
				   enum tc_setup_type type, void *data)
{
	struct zte_nppt *np = eth->flow_offload;
	int ret = -EOPNOTSUPP;

	if (type != TC_SETUP_FT && type != TC_SETUP_BLOCK)
		return -EOPNOTSUPP;
	mutex_lock(&eth->datapath_lock);
	down_read(&np->driver_lock);
	if (np->ops)
		ret = np->ops->setup_tc(np->client, ndev, type, data);
	up_read(&np->driver_lock);
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

int zte_nppt_woe_setup_ft(struct net_device *dev, void *data)
{
	struct flow_block_offload *bo = data;
	struct zte_nppt *np = NULL, *iter;
	int ret = -EOPNOTSUPP;

	if (!dev || !bo)
		return -EINVAL;

	mutex_lock(&zte_nppt_devices_lock);
	list_for_each_entry(iter, &zte_nppt_devices, list) {
		if (iter->eth && zx279133_wifi_dev_owned(iter->eth, dev)) {
			np = iter;
			zte_nppt_get(np);
			break;
		}
	}
	mutex_unlock(&zte_nppt_devices_lock);
	if (!np)
		return ret;

	/* Unregister AP flow_table callbacks before the NPU supplier detaches. */
	if (bo->command == FLOW_BLOCK_BIND && dev->dev.parent &&
	    !device_link_add(dev->dev.parent, np->dev,
			     DL_FLAG_AUTOREMOVE_CONSUMER))
		goto put;

	mutex_lock(&np->access);
	if (np->eth)
		ret = zx279133_flow_offload_setup_tc(np->eth, dev,
						     TC_SETUP_FT, data);
	mutex_unlock(&np->access);
put:
	zte_nppt_put(np);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_woe_setup_ft);

/* All hardware events are called with the supplier datapath lock held. */
bool zx279133_flow_offload_active(struct zx279133_eth *eth)
{
	struct zte_nppt *np = eth->flow_offload;
	bool active = false;

	if (!np)
		return false;
	down_read(&np->driver_lock);
	if (np->ops)
		active = np->ops->active(np->client);
	active |= zx279133_hosts_active(np->hosts);
	up_read(&np->driver_lock);
	return active;
}

bool zx279133_flow_offload_rx_active(const struct zx279133_eth *eth)
{
	struct zte_nppt *np = eth ? READ_ONCE(eth->flow_offload) : NULL;

	return np && READ_ONCE(np->rx_attached) &&
	       atomic_read(&np->rx_flows) > 0;
}

void zte_nppt_rx_flow_get(struct zte_nppt *np)
{
	if (np)
		atomic_inc(&np->rx_flows);
}
EXPORT_SYMBOL_GPL(zte_nppt_rx_flow_get);

void zte_nppt_rx_flow_put(struct zte_nppt *np)
{
	if (np)
		atomic_dec(&np->rx_flows);
}
EXPORT_SYMBOL_GPL(zte_nppt_rx_flow_put);

int zx279133_flow_offload_reset(struct zx279133_eth *eth)
{
	struct zte_nppt *np = eth->flow_offload;
	int ret = 0;
	int host_ret;

	if (!np)
		return 0;
	down_read(&np->driver_lock);
	if (np->ops) {
		/* Quarantined entries cannot be touched with supplier clocks off. */
		if (!eth->hardware_prepared && np->ops->active(np->client))
			ret = -EBUSY;
		else
			ret = np->ops->reset(np->client);
	}
	host_ret = zx279133_hosts_reap(np->hosts, eth->hardware_prepared);
	if (!ret)
		ret = host_ret;
	if (!ret)
		ret = !eth->hardware_prepared && zx279133_meter_active(np->meters) ?
			-EBUSY : zx279133_meter_drain(np->meters, eth);
	if (!ret)
		zx279133_seddr_flow_qos_reset(eth);
	zx279133_hosts_reset_result(np->hosts, ret);
	np->generation++;
	up_read(&np->driver_lock);
	return ret;
}

void zx279133_flow_offload_sqm_sync(struct zx279133_eth *eth, bool enabled)
{
	struct zte_nppt *np = eth ? eth->flow_offload : NULL;

	if (!np)
		return;
	down_read(&np->driver_lock);
	if (np->ops) {
		if (!enabled && np->ops->evict_ext_meters)
			np->ops->evict_ext_meters(np->client);
		else if (enabled && np->ops->resync)
			np->ops->resync(np->client);
	}
	up_read(&np->driver_lock);
	if (eth->multi_port_mode)
		zx279133_wan_port_schedule_sync(eth);
}

void zx279133_flow_offload_resync(struct zx279133_eth *eth)
{
	struct zte_nppt *np = eth ? READ_ONCE(eth->flow_offload) : NULL;

	if (!np || zte_nppt_begin(np))
		return;
	down_read(&np->driver_lock);
	if (np->ops && np->ops->resync)
		np->ops->resync(np->client);
	up_read(&np->driver_lock);
	zte_nppt_end(np);
}

int zx279133_nppt_topology_reset(struct zte_nppt *np)
{
	struct zx279133_eth *eth;
	int ret;

	mutex_lock(&np->access);
	eth = np->eth;
	if (!eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	mutex_lock(&eth->datapath_lock);
	ret = zx279133_flow_offload_reset(eth);
	/* Topology events may recreate MAC policy Hosts only after invalidation,
	 * reaping and resource drain completed. Never from hardware shutdown.
	 */
	if (eth->hardware_prepared) {
		if (eth->multi_port_mode && (!ret || ret == -EBUSY))
			zx279133_l2br_sync_locked(np, ret);
		if (!ret) {
			down_read(&np->driver_lock);
			if (np->ops && np->ops->resync)
				np->ops->resync(np->client);
			up_read(&np->driver_lock);
		}
	}
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	return ret;
}

int zte_nppt_flow_ready(struct zte_nppt *np)
{
	return zx279133_hosts_ready(np->hosts);
}
EXPORT_SYMBOL_GPL(zte_nppt_flow_ready);

int zte_nppt_zcam_alloc(struct zte_nppt *np, const u8 *key, u8 selector,
			u8 *block, u8 *cell, u8 *addr)
{
	return zx279133_hosts_zcam_alloc(np->hosts, key, selector, block, cell, addr);
}
EXPORT_SYMBOL_GPL(zte_nppt_zcam_alloc);

void zte_nppt_zcam_release(struct zte_nppt *np, u8 block, u8 cell, u8 addr)
{
	zx279133_hosts_zcam_release(np->hosts, block, cell, addr);
}
EXPORT_SYMBOL_GPL(zte_nppt_zcam_release);

struct zte_nppt_host *zte_nppt_host_get(struct zte_nppt *np, const u8 *mac, u16 port)
{
	return zx279133_host_get(np->hosts, mac, port);
}
EXPORT_SYMBOL_GPL(zte_nppt_host_get);

int zte_nppt_host_put(struct zte_nppt *np, struct zte_nppt_host *host)
{
	return zx279133_host_put(np->hosts, host);
}
EXPORT_SYMBOL_GPL(zte_nppt_host_put);

void zte_nppt_hosts_show(struct zte_nppt *np, struct seq_file *s)
{
	zx279133_hosts_show(np->hosts, s);
}
EXPORT_SYMBOL_GPL(zte_nppt_hosts_show);

void zx279133_flow_offload_flush(struct zx279133_eth *eth)
{
	/* Invalidate rules while clocks are still on, before releasing resources. */
	if (zx279133_flow_offload_reset(eth))
		dev_warn(eth->dev, "flow invalidation incomplete before hardware shutdown\n");
}
EXPORT_SYMBOL_GPL(zx279133_flow_offload_flush);

static int zx279133_flow_lan_vid(struct zx279133_eth *eth,
				 struct net_device *dev, u16 *vid)
{
	if (eth->multi_port_mode)
		return -EOPNOTSUPP;
#if IS_REACHABLE(CONFIG_NET_DSA)
	struct dsa_port *dp = dsa_port_from_netdev(dev);

	if (IS_ERR(dp) || dsa_port_to_conduit(dp) != eth->lan_ndev ||
	    dp->index < ZX279133_RTL8372N_USER_PORT_MIN ||
	    dp->index > ZX279133_RTL8372N_USER_PORT_MAX)
		return -EOPNOTSUPP;

	*vid = ZX279133_RTL8372N_TRANSPORT_VID_BASE + dp->index;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int zx279133_multi_dev_hw_port(struct zx279133_eth *eth,
				      struct net_device *dev, u8 *hw_port,
				      struct net_device **base_dev)
{
	struct net_device *cur = dev;
	struct net_device *pon;
	unsigned int i;

	unsigned int depth;

	if (!eth || !dev)
		return -ENODEV;
	for (depth = 0; cur && is_vlan_dev(cur) && depth < 4; depth++)
		cur = vlan_dev_real_dev(cur);
	if (cur == eth->ndev ||
	    cur == rcu_access_pointer(eth->companion_lan_ndev)) {
		*hw_port = eth->primary_hw_port;
		if (base_dev)
			*base_dev = cur;
		return 0;
	}
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
		if (eth->phys_ports[i].ndev == cur) {
			*hw_port = eth->phys_ports[i].hw_port;
			if (base_dev)
				*base_dev = cur;
			return 0;
		}
	}
	pon = READ_ONCE(eth->pon_ndev);
	if (pon && cur == pon) {
		*hw_port = (eth->primary_hw_port == 6) ? 0U : zx279133_tx_port;
		if (base_dev)
			*base_dev = cur;
		return 0;
	}
	return -ENODEV;
}

bool zx279133_nppt_host_port_valid(struct zte_nppt *np, u16 port)
{
	if (port >= ZX279133_WIFI_VPORT_BASE &&
	    port <= ZX279133_WIFI_VPORT_MAX)
		return np && np->eth != NULL;
	if (np && np->eth && np->eth->multi_port_mode)
		return (port >= 1 && port <= 5) ||
		       (port == 6 && np->eth->primary_hw_port == 6) ||
		       (np->eth->zx201_tagging && port == ZX279133_ZX201_UNI_PORT);
	return port >= 59 && port <= 62;
}

bool zte_nppt_is_wifi_dev(struct zte_nppt *np, struct net_device *dev)
{
	return np && np->eth && zx279133_wifi_dev_owned(np->eth, dev);
}
EXPORT_SYMBOL_GPL(zte_nppt_is_wifi_dev);

bool zte_nppt_is_vport_dev(struct zte_nppt *np, struct net_device *dev)
{
	struct zx279133_eth *eth = np ? np->eth : NULL;

	return eth && (zx279133_wifi_dev_owned(eth, dev) ||
		zx279133_usb_dev_owned(eth, dev) ||
		(zx279133_usb_is_candidate_dev(dev) &&
		 !netif_is_bridge_port(dev) &&
		 zx279133_usb_smac0_available(eth)));
}
EXPORT_SYMBOL_GPL(zte_nppt_is_vport_dev);

bool zx279133_nppt_dev_owned(struct zte_nppt *np, struct net_device *dev)
{
	struct zx279133_eth *eth = np ? np->eth : NULL;
	unsigned int i, depth;

	if (!eth || !dev)
		return false;
	if (zx279133_wifi_dev_owned(eth, dev) ||
	    zx279133_usb_dev_owned(eth, dev))
		return true;
	if (eth->multi_port_mode) {
		for (depth = 0; dev && is_vlan_dev(dev) && depth < 4; depth++)
			dev = vlan_dev_real_dev(dev);
	} else if (is_vlan_dev(dev)) {
		dev = vlan_dev_real_dev(dev);
	}
	if (dev == eth->ndev ||
	    dev == rcu_access_pointer(eth->companion_lan_ndev) ||
	    dev == eth->lan_ndev ||
	    dev == READ_ONCE(eth->pon_ndev))
		return true;
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++)
		if (eth->phys_ports[i].ndev == dev)
			return true;
	return false;
}

/*
 * Where a device is in the data path, and the port its frames leave by: the
 * WAN port, or the transport VID of a LAN port. A LAN port switched to
 * WAN-type, a second WAN, counts as WAN; 0 when a LAN device is not one port.
 */
int (*zx279133_pon_flow_gem_vid_hook)(u16 vlan_id, u8 pcp, u16 *gem_id,
				      u8 *tcont_idx, u16 *wire_vid_out);
EXPORT_SYMBOL_GPL(zx279133_pon_flow_gem_vid_hook);

static enum zx279133_flow_port
zx279133_flow_dev_vlan_port(struct zx279133_eth *eth, struct net_device *dev,
			    u16 vlan_id, u8 pcp, bool egress,
			    u16 *gemport, u8 *pon_tcont,
			    u16 *pon_wire_vid, int *pon_rc)
{
	unsigned long wan_vports;
	u16 vid = 0;

	if (pon_tcont)
		*pon_tcont = 0;
	if (pon_wire_vid)
		*pon_wire_vid = 0;
	if (pon_rc)
		*pon_rc = 0;
	if (!eth || !dev || !gemport)
		return ZX279133_FLOW_PORT_NONE;
	if (zx279133_usb_dev_owned(eth, dev)) {
		struct net_device *usb_dev;
		u16 usb_port;
		bool ready;

		rcu_read_lock();
		usb_dev = rcu_dereference(eth->usb.usb_ndev);
		usb_port = egress ? 1U : READ_ONCE(eth->usb.vport);
		ready = READ_ONCE(eth->usb.smac0_active) && usb_dev &&
			usb_port != 0U && netif_running(usb_dev) &&
			!netif_is_bridge_port(usb_dev) &&
			!netif_is_bridge_port(dev);
		rcu_read_unlock();
		if (!ready)
			return ZX279133_FLOW_PORT_NONE;
		*gemport = usb_port;
		if (egress && pon_tcont)
			*pon_tcont = ZX279133_PON_TCONT_SSCH_WAN;
		return ZX279133_FLOW_PORT_WAN;
	}
	{
		u8 wifi_vport = 0;
		bool wifi_wan = false;

		if (!zx279133_wifi_dev_vport(eth, dev, &wifi_vport,
					     &wifi_wan)) {
			*gemport = wifi_vport;
			if (wifi_wan) {
				if (pon_tcont && eth->multi_port_mode)
					*pon_tcont = ZX279133_PON_TCONT_SSCH_WAN;
				return ZX279133_FLOW_PORT_WAN;
			}
			return ZX279133_FLOW_PORT_LAN;
		}
	}
	wan_vports = READ_ONCE(eth->lan_wan_vports);
	if (eth->multi_port_mode) {
		struct net_device *base_dev = NULL;
		unsigned long wan_mask = READ_ONCE(eth->multi_wan_ports);
		u8 pon_port = zx279133_pon_hw_port(eth);
		u8 active_wan = READ_ONCE(eth->hardware_prepared) ?
				READ_ONCE(eth->active_global_wan_port) :
				zx279133_multi_active_wan_port(eth);
		enum zx279133_flow_port role;
		u8 hw_port = 0;

		if (zx279133_multi_dev_hw_port(eth, dev, &hw_port, &base_dev))
			return ZX279133_FLOW_PORT_NONE;
		*gemport = hw_port;
		if (eth->has_pon_port && base_dev == READ_ONCE(eth->pon_ndev)) {
			int (*gem_vid_hook)(u16 vlan_id, u8 pcp, u16 *gem_id,
					    u8 *tcont_idx, u16 *wire_vid_out);
			int (*gem_hook)(u16 vlan_id, u8 pcp, u16 *gem_id,
					u8 *tcont_idx);
			u16 lookup_vid;
			u16 pon_gem = 0;
			u16 wire_vid = 0;
			u8 tcont_idx = 0;
			int hook_ret;

			if (!(wan_mask & BIT(pon_port)) ||
			    active_wan != pon_port) {
				*gemport = 0;
				return ZX279133_FLOW_PORT_NONE;
			}
			lookup_vid = vlan_id ? vlan_id :
				(is_vlan_dev(dev) ? vlan_dev_vlan_id(dev) : 0);
			if (lookup_vid >= VLAN_VID_MASK) {
				*gemport = 0;
				return ZX279133_FLOW_PORT_NONE;
			}
			if (netif_is_bridge_port(base_dev)) {
				struct net_device *br;
				struct bridge_vlan_info vinfo;
				u16 br_proto = 0;
				bool vlan_ok = false;

				rcu_read_lock();
				br = netdev_master_upper_dev_get_rcu(base_dev);
				if (lookup_vid >= 1 && br &&
				    br_vlan_enabled(br) &&
				    !br_vlan_get_proto(br, &br_proto) &&
				    br_proto == ETH_P_8021Q &&
				    !br_vlan_get_info_rcu(base_dev, lookup_vid,
							  &vinfo) &&
				    !(vinfo.flags & BRIDGE_VLAN_INFO_UNTAGGED))
					vlan_ok = true;
				rcu_read_unlock();
				if (!vlan_ok) {
					*gemport = 0;
					return ZX279133_FLOW_PORT_NONE;
				}
			}
			gem_vid_hook = READ_ONCE(zx279133_pon_flow_gem_vid_hook);
			gem_hook = READ_ONCE(zx279133_pon_flow_gem_hook);
			if (pon_wire_vid && gem_vid_hook)
				hook_ret = gem_vid_hook(lookup_vid, pcp & 7U,
							&pon_gem, &tcont_idx,
							&wire_vid);
			else if (gem_hook)
				hook_ret = gem_hook(lookup_vid, pcp & 7U,
						    &pon_gem, &tcont_idx);
			else
				hook_ret = -EAGAIN;
			if ((!gem_vid_hook && !gem_hook) || hook_ret) {
				*gemport = 0;
				if (pon_rc && hook_ret != -EOPNOTSUPP)
					*pon_rc = (!gem_vid_hook && !gem_hook) ?
						  -EAGAIN : (hook_ret ?: -EAGAIN);
				return ZX279133_FLOW_PORT_NONE;
			}
			*gemport = pon_gem;
			if (pon_tcont)
				*pon_tcont = tcont_idx;
			if (pon_wire_vid)
				*pon_wire_vid = wire_vid;
			return ZX279133_FLOW_PORT_WAN;
		}
		if (zx279133_is_pon_hw_port(eth, hw_port)) {
			*gemport = 0;
			return ZX279133_FLOW_PORT_NONE;
		}
		if (netif_is_bridge_port(dev) ||
		    netif_is_bridge_port(base_dev)) {
			role = ZX279133_FLOW_PORT_LAN;
		} else if (vlan_id && !is_vlan_dev(dev)) {
			struct net_device *vdev;
			bool bridged = false;

			rcu_read_lock();
			vdev = __vlan_find_dev_deep_rcu(base_dev,
							htons(ETH_P_8021Q),
							vlan_id);
			if (vdev)
				bridged = netif_is_bridge_port(vdev);
			rcu_read_unlock();
			if (bridged)
				role = ZX279133_FLOW_PORT_LAN;
			else
				role = (wan_mask & BIT(hw_port)) ?
				       ZX279133_FLOW_PORT_WAN :
				       ZX279133_FLOW_PORT_LAN;
		} else {
			role = (wan_mask & BIT(hw_port)) ?
			       ZX279133_FLOW_PORT_WAN :
			       ZX279133_FLOW_PORT_LAN;
		}
		if (role == ZX279133_FLOW_PORT_LAN && hw_port == active_wan) {
			*gemport = 0;
			return ZX279133_FLOW_PORT_NONE;
		}
		if (eth->zx201_tagging &&
		    (base_dev == eth->ndev ||
		     base_dev == rcu_access_pointer(eth->companion_lan_ndev)))
			*gemport = ZX279133_ZX201_UNI_PORT;
		/* All direct Ethernet WAN ports egress via SSCH (8 queues) */
		if (role == ZX279133_FLOW_PORT_WAN && pon_tcont)
			*pon_tcont = ZX279133_PON_TCONT_SSCH_WAN;
		return role;
	}
	if (dev == eth->ndev) {
		*gemport = zx279133_tx_port;
		return ZX279133_FLOW_PORT_WAN;
	}
	if (!eth->lan_ndev ||
	    (dev != eth->lan_ndev &&
	     dev_get_iflink(dev) != eth->lan_ndev->ifindex))
		return ZX279133_FLOW_PORT_NONE;
	if (zx279133_flow_lan_vid(eth, dev, &vid))
		vid = 0;
	*gemport = vid;
	if (vid && wan_vports & BIT(vid - ZX279133_LAN_TRANSPORT_VID_MIN))
		return ZX279133_FLOW_PORT_WAN;

	return ZX279133_FLOW_PORT_LAN;
}

static enum zx279133_flow_port
zx279133_flow_dev_port(struct zx279133_eth *eth, struct net_device *dev,
		       u16 *gemport)
{
	return zx279133_flow_dev_vlan_port(eth, dev, 0, 0, false,
					   gemport, NULL, NULL, NULL);
}

enum zx279133_flow_port zte_nppt_dev_port(struct zte_nppt *np,
					struct net_device *dev, u16 *port)
{
	return zx279133_flow_dev_port(np ? np->eth : NULL, dev, port);
}

enum zx279133_flow_port zte_nppt_dev_vlan_port(struct zte_nppt *np,
					       struct net_device *dev,
					       u16 vid, u16 *port)
{
	return zx279133_flow_dev_vlan_port(np ? np->eth : NULL, dev, vid, 0,
					   false, port, NULL, NULL, NULL);
}
EXPORT_SYMBOL_GPL(zte_nppt_dev_vlan_port);

enum zx279133_flow_port zte_nppt_dev_vlan_port_pon_vid(struct zte_nppt *np,
						       struct net_device *dev,
						       u16 vid, u8 pcp,
						       u16 *port, u8 *pon_tcont,
						       u16 *pon_wire_vid,
						       int *pon_rc)
{
	return zx279133_flow_dev_vlan_port(np ? np->eth : NULL, dev, vid, pcp,
					   true, port, pon_tcont, pon_wire_vid,
					   pon_rc);
}
EXPORT_SYMBOL_GPL(zte_nppt_dev_vlan_port_pon_vid);

enum zx279133_flow_port zte_nppt_dev_vlan_port_pon(struct zte_nppt *np,
						   struct net_device *dev,
						   u16 vid, u8 pcp, u16 *port,
						   u8 *pon_tcont, int *pon_rc)
{
	return zx279133_flow_dev_vlan_port(np ? np->eth : NULL, dev, vid, pcp,
					   true, port, pon_tcont, NULL, pon_rc);
}
EXPORT_SYMBOL_GPL(zte_nppt_dev_vlan_port_pon);
EXPORT_SYMBOL_GPL(zte_nppt_dev_port);

static int zx279133_zcam_access(struct zte_nppt *np,
				u8 zblock, u8 zcell, u8 zaddr,
				const u32 *src, u32 *dst, unsigned int words)
{
	struct zx279133_eth *eth = np->eth;
	u32 agclk, cmd, status;
	int i, ret;

	if (zblock >= 4 || zcell >= 5 || !words || words > 16 || words % 4 ||
	    (!src && !dst))
		return -EINVAL;

	agclk = zx279133_pps_agclk_get(eth, ZX279133_SE_HASH_AGCLK);

	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_SE_ALG_WR_DONE,
					status, status & BIT(0), 1, 1000);
	if (ret)
		goto out_restore_clock;

	cmd = zaddr | (zblock >> 1) << 12 | (zblock & 1) << 11 |
		zcell << 8 | ((BIT(words / 4) - 1) & 0xf) << 16;
	if (src) {
		for (i = 0; i < words; i++)
			writel(src[i],
			       eth->pps_base + ZX279133_SE_ALG_WR_DATA + 4 * i);
	} else {
		cmd |= ZX279133_SE_ALG_CMD_READ;
	}
	writel(cmd, eth->pps_base + ZX279133_SE_ALG_WR_CMD);
	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_SE_ALG_WR_DONE,
					status, status & BIT(0), 1, 1000);
	/* Logical word zero sits in the last of the sixteen readback regs. */
	if (!ret && dst)
		for (i = 0; i < words; i++)
			dst[i] = readl(eth->pps_base + ZX279133_SE_ALG_RD_DATA +
				       4 * (15 - i));

out_restore_clock:
	zx279133_pps_agclk_put(eth, agclk);

	return ret;
}

int zte_nppt_zcam_write(struct zte_nppt *np,
			u8 zblock, u8 zcell, u8 zaddr,
			const u32 *table, unsigned int words)
{
	return zx279133_zcam_access(np, zblock, zcell, zaddr, table, NULL,
				    words);
}
EXPORT_SYMBOL_GPL(zte_nppt_zcam_write);

int zte_nppt_zcam_read(struct zte_nppt *np,
		       u8 zblock, u8 zcell, u8 zaddr,
		       u32 *words, unsigned int count)
{
	return zx279133_zcam_access(np, zblock, zcell, zaddr, NULL, words,
				    count);
}
EXPORT_SYMBOL_GPL(zte_nppt_zcam_read);

int zte_nppt_ddr_write(struct zte_nppt *np, u32 bucket, const u32 *table)
{
	u8 ddr_table[ZX279133_DDR_BUCKET_SIZE];
	u8 __iomem *dst;
	const u8 *src = (const u8 *)table;
	unsigned int i;

	if (bucket >= ZTE_NPPT_DDR_BYTES / ZX279133_DDR_BUCKET_SIZE)
		return -EINVAL;
	dst = np->eth->se_hash_mem + (bucket << ZX279133_DDR_BUCKET_SHIFT);
	for (i = 0; i < ARRAY_SIZE(ddr_table); i++)
		ddr_table[i] = src[ARRAY_SIZE(ddr_table) - 1 - i];
	ddr_table[0] &= ~BIT(7);
	memcpy_toio(dst, ddr_table, sizeof(ddr_table));
	/* Publish the complete body before making the table valid. */
	wmb();
	writeb(ddr_table[0] | BIT(7), dst);
	/* Complete the valid-bit write before reporting the rule in hardware. */
	wmb();
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_ddr_write);

#ifdef CONFIG_DEBUG_FS
int zte_nppt_debug_ddr_read(struct zte_nppt *np, u32 bucket, u32 *table)
{
	u8 raw[ZX279133_DDR_BUCKET_SIZE];
	u8 *dst = (u8 *)table;
	unsigned int i;

	if (!table || bucket >= ZTE_NPPT_DDR_BYTES / ZX279133_DDR_BUCKET_SIZE)
		return -EINVAL;
	lockdep_assert_held(&np->eth->datapath_lock);
	memcpy_fromio(raw, np->eth->se_hash_mem + (bucket << ZX279133_DDR_BUCKET_SHIFT),
		      sizeof(raw));
	for (i = 0; i < ARRAY_SIZE(raw); i++)
		dst[i] = raw[ARRAY_SIZE(raw) - 1 - i];
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_debug_ddr_read);
#endif

#ifdef CONFIG_DEBUG_FS
int zte_nppt_debug_ikey_read(struct zte_nppt *np, u32 index, u32 *data)
{
	if (!np || !np->eth || !data || index >= 4096)
		return -EINVAL;
	/* Caller must hold both the NPU and datapath locks. */
	lockdep_assert_held(&np->eth->datapath_lock);
	return zx279133_fast_ikey_read(np->eth, index, data);
}
EXPORT_SYMBOL_GPL(zte_nppt_debug_ikey_read);
#endif

int zte_nppt_ddr_clear(struct zte_nppt *np, u32 bucket)
{
	u8 __iomem *dst;

	if (bucket >= ZTE_NPPT_DDR_BYTES / ZX279133_DDR_BUCKET_SIZE)
		return -EINVAL;
	dst = np->eth->se_hash_mem + (bucket << ZX279133_DDR_BUCKET_SHIFT);
	writeb(0, dst);
	/* Invalidate the table before clearing data that SE may still read. */
	wmb();
	memset_io(dst + 1, 0, ZX279133_DDR_BUCKET_SIZE - 1);
	/* Complete the clear before returning the bucket to the allocator. */
	wmb();
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_ddr_clear);

int zte_nppt_ikey_write(struct zte_nppt *np, u32 index, const u32 *data)
{
	return zx279133_fast_ikey_write(np->eth, index, data);
}
EXPORT_SYMBOL_GPL(zte_nppt_ikey_write);

int zte_nppt_stats_read(struct zte_nppt *np, u16 id, u64 *packets, u64 *bytes)
{
	return zx279133_fast_stats_read(np->eth, id, packets, bytes);
}
EXPORT_SYMBOL_GPL(zte_nppt_stats_read);

int zte_nppt_age_read_clear(struct zte_nppt *np, u32 id, bool *used)
{
	return zx279133_fast_age_read_clear(np->eth, id, used);
}
EXPORT_SYMBOL_GPL(zte_nppt_age_read_clear);

int zte_nppt_wanid_get(struct zte_nppt *np, bool downstream,
		       const struct zx279133_wanid_profile *profile, u8 *id)
{
	return zx279133_wanid_get(np->eth, downstream, profile, id);
}
EXPORT_SYMBOL_GPL(zte_nppt_wanid_get);

void zte_nppt_wanid_put(struct zte_nppt *np, u8 id, u8 nat_users)
{
	zx279133_wanid_put(np->eth, id, nat_users);
}
EXPORT_SYMBOL_GPL(zte_nppt_wanid_put);

/* No registration/init callback uses these experimental policy operations. */
static int zte_nppt_native_ready(struct zte_nppt *np)
{
	struct zx279133_eth *eth = np->eth;

	if (!eth)
		return -ENODEV;
	lockdep_assert_held(&eth->datapath_lock);
	return eth->hardware_prepared ? 0 : -ENETDOWN;
}

int zte_nppt_frame_limits_get(struct zte_nppt *np,
			    struct zte_nppt_frame_limits *limits)
{
	/* SPA memory indices from the existing CPU/LAN/WAN initialization,
	 * not Linux port numbers or downstream action/gemport identifiers.
	 */
	static const u8 memories[ZTE_NPPT_FRAME_SPA_ROWS] = {
		0, 5, 6, 10, 12, 14, 15,
	};
	struct zx279133_eth *eth = np->eth;
	unsigned int i;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!limits)
		return -EINVAL;
	memset(limits, 0, sizeof(*limits));
	limits->generation = np->generation;
	for (i = 0; i < ARRAY_SIZE(memories); i++) {
		limits->spa[i].mem = memories[i];
		limits->spa[i].rc = -ECANCELED;
	}
	/* These are configuration registers, not read-clear MMC counters. */
	limits->xmac_rx[0] = readl(eth->base + ZX279133_XMAC0_BASE +
				  ZX279133_XMAC_RX_CTRL);
	limits->xmac_frame[0] = readl(eth->base + ZX279133_XMAC0_BASE +
				     ZX279133_XMAC_FRAME_CFG);
	limits->xmac_rx[1] = readl(eth->base + ZX279133_XMAC1_BASE +
				  ZX279133_XMAC_RX_CTRL);
	limits->xmac_frame[1] = readl(eth->base + ZX279133_XMAC1_BASE +
				     ZX279133_XMAC_FRAME_CFG);
	limits->sdet_up = readl(eth->base + ZX279133_SDET_FRAME_CFG);
	limits->sdet_down = readl(eth->base + ZX279133_SDET_DOWN_FRAME_CFG);
	limits->global_rc = zx279133_native_sdt128_io(eth, 1, 0,
						     limits->global_raw, false);
	/* Stop on the first indirect timeout, retaining the partial snapshot. */
	if (limits->global_rc) {
		memset(limits->global_raw, 0, sizeof(limits->global_raw));
		return 0;
	}
	for (i = 0; i < ARRAY_SIZE(memories); i++) {
		struct zte_nppt_frame_spa *row = &limits->spa[i];

		row->rc = zx279133_native_spa_io(eth, row->mem, 10,
						 &row->raw, false);
		if (row->rc) {
			row->raw = 0;
			break;
		}
	}
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_frame_limits_get);

int zte_nppt_native_qos_gates_get(struct zte_nppt *np, bool *qosen,
				 bool *cosdscp2qid)
{
	u32 entry[4] = {};
	u8 *bytes = (u8 *)entry;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!qosen || !cosdscp2qid)
		return -EINVAL;

	ret = zx279133_native_sdt128_io(np->eth, 1, 0, entry, false);
	if (ret)
		return ret;
	*qosen = !!(bytes[14] & 0x04);
	*cosdscp2qid = !!(bytes[15] & 0x10);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_native_qos_gates_get);

int zte_nppt_native_qos_gates_set(struct zte_nppt *np, bool qosen,
					 bool cosdscp2qid)
{
	u32 entry[4] = {}, actual[4] = {};
	u8 *bytes = (u8 *)entry;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	ret = zx279133_native_sdt128_io(np->eth, 1, 0, entry, false);
	if (ret)
		return ret;
	bytes[14] = (bytes[14] & ~0x04) | (qosen ? 0x04 : 0);
	bytes[15] = (bytes[15] & ~0x10) | (cosdscp2qid ? 0x10 : 0);
	ret = zx279133_native_sdt128_io(np->eth, 1, 0, entry, true);
	if (!ret)
		ret = zx279133_native_sdt128_io(np->eth, 1, 0, actual, false);
	if (!ret && memcmp(entry, actual, sizeof(entry)))
		ret = -EIO;
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_native_qos_gates_set);

int zte_nppt_ppu_me_diagnostics_get(struct zte_nppt *np,
				    struct zte_nppt_me_diagnostics *diagnostics)
{
	struct zte_nppt_me_diagnostics sample = {};
	u64 now;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!diagnostics)
		return -EINVAL;
	if (!np->eth->ppu_mcode_prepared)
		return -ENETDOWN;
	now = ktime_get_ns();
	/* access + datapath_lock serialize cache users and supplier reset/remove. */
	if (np->me_stats_valid && np->me_stats.stats.generation == np->generation &&
	    now - np->me_stats.stats.sampled_ns < ZTE_NPPT_ME_STATS_INTERVAL_NS) {
		*diagnostics = np->me_stats;
		return 0;
	}
	ret = zx279133_ppu_me_diagnostics_read(np->eth, &sample);
	if (ret)
		return ret;
	sample.stats.generation = np->generation;
	sample.stats.sampled_ns = ktime_get_ns();
	np->me_stats = sample;
	np->me_stats_valid = true;
	*diagnostics = sample;
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_ppu_me_diagnostics_get);

int zte_nppt_native_plcr_profile_get(struct zte_nppt *np,
				     u8 id, struct zte_nppt_plcr_profile *profile)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_plcr_profile_get(np->eth, id, profile);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_plcr_profile_get);

int zte_nppt_native_plcr_profile_set(struct zte_nppt *np,
				     u8 id, const struct zte_nppt_plcr_profile *profile)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_meter_profile_busy(np->meters, id))
		return -EBUSY;
	return zx279133_native_plcr_profile_set(np->eth, id, profile);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_plcr_profile_set);

int zte_nppt_native_plcr_binding_get(struct zte_nppt *np,
				     u16 id, struct zte_nppt_plcr_binding *binding)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_plcr_binding_get(np->eth, id, binding);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_plcr_binding_get);

int zte_nppt_native_plcr_binding_set(struct zte_nppt *np,
				     u16 id, const struct zte_nppt_plcr_binding *binding)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_meter_binding_busy(np->meters, id) ||
	    (binding && zx279133_meter_profile_busy(np->meters, binding->profile)))
		return -EBUSY;
	ret = zx279133_native_plcr_binding_set(np->eth, id, binding);
	zx279133_meter_inventory_changed(np->meters);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_native_plcr_binding_set);

int zte_nppt_native_plcr_timing_get(struct zte_nppt *np,
				    struct zte_nppt_plcr_timing *timing)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_plcr_timing_get(np->eth, timing);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_plcr_timing_get);

int zte_nppt_native_red_buffer_get(struct zte_nppt *np, u16 queue,
				   struct zte_nppt_red_buffer *config)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_red_buffer_get(np->eth, queue, config);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_red_buffer_get);

int zte_nppt_native_red_buffer_set(struct zte_nppt *np, u16 queue,
				   const struct zte_nppt_red_buffer *config)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_red_buffer_set(np->eth, queue, config);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_red_buffer_set);

int zte_nppt_native_red_usage_full_get(struct zte_nppt *np, u16 queue,
				       struct zte_nppt_red_usage_full *usage)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_red_usage_full_get(np->eth, queue, usage);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_red_usage_full_get);

int zte_nppt_native_ssch_global_get(struct zte_nppt *np,
				    struct zte_nppt_ssch_global *config)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_ssch_global_get(np->eth, config);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_global_get);

int zte_nppt_native_ssch_global_set(struct zte_nppt *np,
				    const struct zte_nppt_ssch_global *config)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_qos_conflicts(np->eth, -1))
		return -EBUSY;
	return zx279133_native_ssch_global_set(np->eth, config);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_global_set);

int zte_nppt_native_ssch_mode_get(struct zte_nppt *np,
				  u8 port, u8 queue, u8 *mode_bit)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_ssch_mode_get(np->eth, port, queue, mode_bit);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_mode_get);

int zte_nppt_native_ssch_mode_set(struct zte_nppt *np,
				  u8 port, u8 queue, u8 mode_bit)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (port == 8)
		return -EPERM;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_qos_conflicts(np->eth, port))
		return -EBUSY;
	return zx279133_native_ssch_mode_set(np->eth, port, queue, mode_bit);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_mode_set);

int zte_nppt_native_ssch_weight_get(struct zte_nppt *np,
				    u8 port, u8 queue, u32 *weight)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_ssch_weight_get(np->eth, port, queue, weight);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_weight_get);

int zte_nppt_native_ssch_weight_set(struct zte_nppt *np,
				    u8 port, u8 queue, u32 weight)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (port == 8)
		return -EPERM;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_qos_conflicts(np->eth, port))
		return -EBUSY;
	return zx279133_native_ssch_weight_set(np->eth, port, queue, weight);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_weight_set);

int zte_nppt_native_ssch_queue_get(struct zte_nppt *np,
				   u8 port, u8 queue, struct zte_nppt_ssch_shaper *shaper)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_ssch_queue_get(np->eth, port, queue, shaper);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_queue_get);

int zte_nppt_native_ssch_queue_set(struct zte_nppt *np,
				   u8 port, u8 queue, const struct zte_nppt_ssch_shaper *shaper)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (port == 8)
		return -EPERM;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_qos_conflicts(np->eth, port))
		return -EBUSY;
	return zx279133_native_ssch_queue_set(np->eth, port, queue, shaper);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_queue_set);

int zte_nppt_native_ssch_port_get(struct zte_nppt *np,
				  u8 port, struct zte_nppt_ssch_shaper *shaper)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_ssch_port_get(np->eth, port, shaper);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_port_get);

int zte_nppt_native_ssch_port_set(struct zte_nppt *np,
				  u8 port, const struct zte_nppt_ssch_shaper *shaper)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (port == 8)
		return -EPERM;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (zx279133_qos_conflicts(np->eth, port))
		return -EBUSY;
	return zx279133_native_ssch_port_set(np->eth, port, shaper);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_ssch_port_set);

void zte_nppt_vlan_status(struct zte_nppt *np, u32 *rows, u32 *users,
			  u32 *uncertain)
{
	/* Cached diagnostics, not an atomic cross-counter snapshot. */
	*rows = READ_ONCE(np->vlan_rows);
	*users = READ_ONCE(np->vlan_users);
	*uncertain = READ_ONCE(np->vlan_uncertain);
}
EXPORT_SYMBOL_GPL(zte_nppt_vlan_status);

/* A configured VLAN must admit the first packet before any flow exists. */
static const struct zte_nppt_vlan_row zx279133_vlan_board = {
	.words = { 4290772992U, 65535, 4294967295U, 16383 },
};

static int zx279133_vlan_write_checked(struct zx279133_eth *eth, u16 vid,
				       const struct zte_nppt_vlan_row *row)
{
	struct zte_nppt_vlan_row check;
	int ret;

	ret = zx279133_native_vlan_set(eth, vid, row);
	if (ret)
		return ret;
	ret = zx279133_native_vlan_get(eth, vid, &check);
	if (ret)
		return ret;
	return memcmp(&check, row, sizeof(check)) ? -EIO : 0;
}

static int zx279133_vlan_board_check(struct zx279133_eth *eth)
{
	struct zte_nppt_vlan_row row;
	int ret;

	ret = zx279133_native_vlan_get(eth, 0, &row);
	if (ret)
		return ret;
	return memcmp(&row, &zx279133_vlan_board, sizeof(row)) ? -ESTALE : 0;
}

int zx279133_vlan_config_replay(struct zx279133_eth *eth)
{
	struct zte_nppt *np = eth->flow_offload;
	struct zte_nppt_vlan_row row;
	unsigned long vid;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!np)
		return 0;
	if (np->vlan_config_uncertain)
		return -EUCLEAN;
	if (bitmap_empty(np->configured_vlans, VLAN_N_VID))
		return 0;
	ret = zx279133_vlan_board_check(eth);
	if (ret)
		return ret;
	for_each_set_bit(vid, np->configured_vlans, VLAN_N_VID) {
		ret = zx279133_native_vlan_get(eth, vid, &row);
		if (ret)
			return ret;
		/* NP prepare cleared SDT0. Do not adopt another owner's row. */
		if (memchr_inv(&row, 0, sizeof(row)) &&
		    memcmp(&row, &zx279133_vlan_board, sizeof(row)))
			return -EBUSY;
		ret = zx279133_vlan_write_checked(eth, vid, &zx279133_vlan_board);
		if (ret)
			return ret;
		/* An identical owned row can remain after a failed prepare. */
		if (!memcmp(&row, &zx279133_vlan_board, sizeof(row)))
			continue;
		np->vlan_originals[vid] = row;
	}
	return 0;
}

static struct zte_nppt_vlan *zte_nppt_vlan_find(struct zte_nppt *np, u16 vid);

static int zx279133_vlan_config_apply(struct zte_nppt *np,
				      const unsigned long *vids)
{
	struct vlan_change {
		u16 vid;
		struct zte_nppt_vlan_row before, after;
	} *changes;
	DECLARE_BITMAP(changed, VLAN_N_VID);
	struct zx279133_eth *eth = np->eth;
	unsigned int count, n = 0, attempted = 0;
	unsigned long vid;
	int ret = 0;

	if (np->vlan_config_uncertain)
		return -EUCLEAN;
	if (test_bit(0, vids) || test_bit(4095, vids))
		return -EINVAL;
	if (!eth->multi_port_mode) {
		for (vid = ZX279133_LAN_TRANSPORT_VID_MIN;
		     vid <= ZX279133_LAN_TRANSPORT_VID_MAX; vid++)
			if (test_bit(vid, vids))
				return -EBUSY;
	}
	bitmap_xor(changed, vids, np->configured_vlans, VLAN_N_VID);
	count = bitmap_weight(changed, VLAN_N_VID);
	if (!count)
		return 0;
	if (!np->vlan_originals) {
		np->vlan_originals = kcalloc(VLAN_N_VID,
					     sizeof(*np->vlan_originals), GFP_KERNEL);
		if (!np->vlan_originals)
			return -ENOMEM;
	}
	if (!eth->hardware_prepared) {
		bitmap_copy(np->configured_vlans, vids, VLAN_N_VID);
		return 0;
	}
	ret = zx279133_vlan_board_check(eth);
	if (ret)
		return ret;
	changes = kvcalloc(count, sizeof(*changes), GFP_KERNEL);
	if (!changes)
		return -ENOMEM;
	if (eth->multi_port_mode &&
	    bitmap_subset(np->configured_vlans, vids, VLAN_N_VID)) {
		for_each_set_bit(vid, changed, VLAN_N_VID) {
			struct vlan_change *c = &changes[n++];
			struct zte_nppt_vlan *leased = zte_nppt_vlan_find(np, vid);

			c->vid = vid;
			if (leased) {
				if (leased->poisoned) {
					ret = -EBUSY;
					goto out;
				}
				c->before = leased->original;
			} else {
				ret = zx279133_native_vlan_get(eth, vid, &c->before);
				if (ret)
					goto out;
				if (memchr_inv(&c->before, 0, sizeof(c->before)) &&
				    memcmp(&c->before, &zx279133_vlan_board,
					   sizeof(c->before))) {
					ret = -EBUSY;
					goto out;
				}
			}
			c->after = zx279133_vlan_board;
		}
		for (attempted = 0; attempted < count;) {
			struct vlan_change *c = &changes[attempted++];

			ret = zx279133_vlan_write_checked(eth, c->vid, &c->after);
			if (ret)
				goto restore_no_resync;
		}
		for (n = 0; n < count; n++)
			np->vlan_originals[changes[n].vid] = changes[n].before;
		bitmap_copy(np->configured_vlans, vids, VLAN_N_VID);
		goto out;
restore_no_resync:
		while (attempted) {
			struct vlan_change *c = &changes[--attempted];

			if (!zte_nppt_vlan_find(np, c->vid) &&
			    zx279133_vlan_write_checked(eth, c->vid, &c->before))
				np->vlan_config_uncertain = true;
		}
		if (np->vlan_config_uncertain)
			ret = -EUCLEAN;
		goto out;
	}
	/* Configuration changes retire flows through their existing owner.
	 * The admission bitmap itself is independent of those flow leases.
	 */
	ret = zx279133_flow_offload_reset(eth);
	if (ret)
		goto out;
	if (!list_empty(&np->vlans)) {
		ret = -EBUSY;
		goto resync;
	}
	for_each_set_bit(vid, changed, VLAN_N_VID) {
		struct vlan_change *c = &changes[n++];

		c->vid = vid;
		ret = zx279133_native_vlan_get(eth, vid, &c->before);
		if (ret)
			goto resync;
		if (test_bit(vid, np->configured_vlans)) {
			if (memcmp(&c->before, &zx279133_vlan_board, sizeof(c->before))) {
				ret = -ESTALE;
				goto resync;
			}
			c->after = np->vlan_originals[vid];
		} else {
			if (memchr_inv(&c->before, 0, sizeof(c->before))) {
				ret = -EBUSY;
				goto resync;
			}
			c->after = zx279133_vlan_board;
		}
	}
	for (attempted = 0; attempted < count;) {
		struct vlan_change *c = &changes[attempted++];

		ret = zx279133_vlan_write_checked(eth, c->vid, &c->after);
		if (ret)
			goto restore;
	}
	for (n = 0; n < count; n++)
		if (test_bit(changes[n].vid, vids))
			np->vlan_originals[changes[n].vid] = changes[n].before;
	bitmap_copy(np->configured_vlans, vids, VLAN_N_VID);
	goto resync;
restore:
	/* Include the failed write, which may have partially reached hardware. */
	while (attempted) {
		struct vlan_change *c = &changes[--attempted];

		if (zx279133_vlan_write_checked(eth, c->vid, &c->before))
			np->vlan_config_uncertain = true;
	}
	if (np->vlan_config_uncertain)
		ret = -EUCLEAN;
resync:
	/* Recreate existing MAC QoS only after the flow invalidation above. */
	down_read(&np->driver_lock);
	if (np->ops && np->ops->resync)
		np->ops->resync(np->client);
	up_read(&np->driver_lock);
out:
	kvfree(changes);
	return ret;
}

int zx279133_vlan_config_sync(struct zx279133_eth *eth,
			      const unsigned long *vids)
{
	struct zte_nppt *np = eth->flow_offload;
	DECLARE_BITMAP(merged, VLAN_N_VID);
	int ret;

	if (!np)
		return -ENODEV;
	/* LAN callers must release the switch MDIO lock before this boundary. */
	mutex_lock(&np->access);
	mutex_lock(&eth->datapath_lock);
	bitmap_or(merged, vids, np->wan_vlans, VLAN_N_VID);
	bitmap_or(merged, merged, np->l2br_vlans, VLAN_N_VID);
	ret = zx279133_vlan_config_apply(np, merged);
	if (!ret)
		bitmap_copy(np->lan_vlans, vids, VLAN_N_VID);
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	return ret;
}

/* eth0's VLAN filter callbacks are configuration transactions, not packet
 * sampling. Keep WAN and DSA ownership separate: removing either side must
 * not remove a shared SDT0 row still required by the other side.
 */
int zx279133_wan_vlan_update(struct zx279133_eth *eth, __be16 proto,
			    u16 vid, bool add)
{
	struct zte_nppt *np;
	DECLARE_BITMAP(wan, VLAN_N_VID);
	DECLARE_BITMAP(merged, VLAN_N_VID);
	int ret = 0;

	if (proto != htons(ETH_P_8021Q) || vid >= VLAN_VID_MASK)
		return -EOPNOTSUPP;
	/* The networking core adds VID0 for priority-tag reception. */
	if (!vid)
		return 0;
	if (!eth || !eth->flow_offload)
		return -ENODEV;
	np = eth->flow_offload;
	mutex_lock(&np->access);
	mutex_lock(&eth->datapath_lock);
	if (add) {
		if (np->wan_vlan_refs[vid] > 0 &&
		    test_bit(vid, np->wan_vlans)) {
			if (np->wan_vlan_refs[vid] < U16_MAX)
				np->wan_vlan_refs[vid]++;
			goto out_unlock;
		}
		bitmap_copy(wan, np->wan_vlans, VLAN_N_VID);
		__set_bit(vid, wan);
		bitmap_or(merged, wan, np->lan_vlans, VLAN_N_VID);
		bitmap_or(merged, merged, np->l2br_vlans, VLAN_N_VID);
		ret = zx279133_vlan_config_apply(np, merged);
		if (!ret) {
			bitmap_copy(np->wan_vlans, wan, VLAN_N_VID);
			np->wan_vlan_refs[vid] = 1;
		}
	} else {
		if (np->wan_vlan_refs[vid] > 1) {
			np->wan_vlan_refs[vid]--;
			goto out_unlock;
		}
		if (!np->wan_vlan_refs[vid] && !test_bit(vid, np->wan_vlans))
			goto out_unlock;
		bitmap_copy(wan, np->wan_vlans, VLAN_N_VID);
		__clear_bit(vid, wan);
		bitmap_or(merged, wan, np->lan_vlans, VLAN_N_VID);
		bitmap_or(merged, merged, np->l2br_vlans, VLAN_N_VID);
		ret = zx279133_vlan_config_apply(np, merged);
		if (!ret) {
			bitmap_copy(np->wan_vlans, wan, VLAN_N_VID);
			np->wan_vlan_refs[vid] = 0;
		}
	}
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	return ret;
}
EXPORT_SYMBOL_GPL(zx279133_wan_vlan_update);

static void zx279133_l2br_record_diag(
	struct zx279133_l2br_diag diags[ZX279133_MAX_L2BR_DIAGS],
	u8 *diag_cnt, int br_ifindex, u16 br_vid, bool vlan_filtered,
	u8 reason, u16 detail_vid)
{
	struct zx279133_l2br_diag *d;

	if (!diags || !diag_cnt || !reason ||
	    *diag_cnt >= ZX279133_MAX_L2BR_DIAGS)
		return;
	d = &diags[(*diag_cnt)++];
	d->br_ifindex = br_ifindex;
	d->br_vid = br_vid;
	d->detail_vid = detail_vid;
	d->reason = reason;
	d->vlan_filtered = vlan_filtered;
}

static bool zx279133_br_domain_terminates_l3_rcu(struct net_device *br_dev,
						 u16 br_vid, bool vlan_filtered)
{
	struct net_device *upper;
	struct bridge_vlan_info vinfo;
	struct list_head *iter;

	if (!br_dev)
		return true;
	if (!vlan_filtered)
		return zx279133_dev_terminates_l3_rcu(br_dev);
	if (br_vid < 1 || br_vid >= VLAN_VID_MASK)
		return true;

	upper = __vlan_find_dev_deep_rcu(br_dev, htons(ETH_P_8021Q), br_vid);
	if (upper && zx279133_dev_terminates_l3_rcu(upper))
		return true;
	if (!br_vlan_get_info_rcu(br_dev, br_vid, &vinfo) &&
	    (vinfo.flags & BRIDGE_VLAN_INFO_UNTAGGED)) {
		if (zx279133_dev_has_routable_ip_rcu(br_dev) ||
		    zx279133_dev_has_pppoe_upper_rcu(br_dev))
			return true;
		netdev_for_each_upper_dev_rcu(br_dev, upper, iter) {
			if (netif_is_macvlan(upper) &&
			    !netdev_master_upper_dev_get_rcu(upper))
				return true;
		}
	}
	return false;
}

static bool zx279133_l2br_domain_active(
	const struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 cnt, int br_ifindex, u16 br_vid)
{
	unsigned int k;

	for (k = 0; k < cnt; k++) {
		if (slots[k].active &&
		    slots[k].br_ifindex == br_ifindex &&
		    slots[k].br_vid == br_vid)
			return true;
	}
	return false;
}

static bool zx279133_l2br_slot_conflicts(
	const struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 cnt, const struct zx279133_l2br_slot *cand)
{
	unsigned int k;

	for (k = 0; k < cnt; k++) {
		const struct zx279133_l2br_slot *s = &slots[k];

		if (!s->active)
			continue;
		if (s->has_pon && cand->has_pon &&
		    s->wire_vid == cand->wire_vid)
			return true;
		if (s->lan_untag_mask & cand->lan_untag_mask)
			return true;
		if ((s->lan_tag_mask & cand->lan_tag_mask) &&
		    s->lan_vid == cand->lan_vid)
			return true;
	}
	return false;
}

static void zx279133_l2br_discover_unfiltered(
	struct zx279133_eth *eth, struct net_device *br,
	struct net_device *pon_ndev, unsigned long wan_mask,
	int (*info_hook)(u16, u8, bool, struct zte_pon_l2br_port_info *),
	struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 *cnt, unsigned long *extra_vlans,
	struct zx279133_l2br_diag diags[ZX279133_MAX_L2BR_DIAGS],
	u8 *diag_cnt)
{
	struct zx279133_l2br_slot cand = {};
	struct zte_pon_l2br_port_info uc_info = {};
	struct net_device *sl;
	unsigned int uc_pon_cnt = 0, mc_pon_cnt = 0;
	bool saw_pon = false, have_lan_vid = false;
	u16 detail_vid = 0;
	u8 rej = ZX279133_L2BR_REJ_NONE;

	cand.br_ifindex = br->ifindex;
	for_each_netdev_rcu(&init_net, sl) {
		struct net_device *base_dev = NULL, *real_dev;
		u8 hw_port = 0;

		if (netdev_master_upper_dev_get_rcu(sl) != br)
			continue;
		if (sl == pon_ndev) {
			struct zte_pon_l2br_port_info pinfo = {};

			saw_pon = true;
			if (!netif_running(sl) ||
			    !br_port_flag_is_set(sl, BR_LEARNING) ||
			    br_port_flag_is_set(sl, BR_ISOLATED)) {
				rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
				break;
			}
			if (info_hook(0, 0, false, &pinfo) ||
			    pinfo.mcast_only ||
			    (pinfo.pon_untagged ?
			     (eth->is_zx279132 || pinfo.wire_vid != 0) :
			     (pinfo.wire_vid < 1 ||
			      pinfo.wire_vid >= VLAN_VID_MASK))) {
				rej = ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED;
				break;
			}
			if (++uc_pon_cnt > 1) {
				rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
				break;
			}
			cand.pon_ifindex = sl->ifindex;
			uc_info = pinfo;
			continue;
		}
		if (is_vlan_dev(sl) && vlan_dev_real_dev(sl) == pon_ndev) {
			struct zte_pon_l2br_port_info pinfo = {};
			u16 v = vlan_dev_vlan_id(sl);
			u8 pcp;
			int hret;

			saw_pon = true;
			detail_vid = v;
			if (vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
			    v < 1 || v >= VLAN_VID_MASK || !netif_running(sl) ||
			    br_port_flag_is_set(sl, BR_ISOLATED)) {
				rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
				break;
			}
			pcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
			       VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;
			hret = info_hook(v, pcp, pcp != 0, &pinfo);
			if (!br_port_flag_is_set(sl, BR_LEARNING) ||
			    (!hret && pinfo.mcast_only)) {
				u16 mvid = (!hret && pinfo.wire_vid >= 1 &&
					    pinfo.wire_vid < VLAN_VID_MASK) ?
					   pinfo.wire_vid : v;

				__set_bit(v, extra_vlans);
				__set_bit(mvid, extra_vlans);
				if (++mc_pon_cnt > 1) {
					rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
					break;
				}
				cand.mcast_pon_ifindex = sl->ifindex;
				cand.mcast_vid = mvid;
				continue;
			}
			if (hret) {
				rej = ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED;
				break;
			}
			if (++uc_pon_cnt > 1) {
				rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
				break;
			}
			cand.pon_ifindex = sl->ifindex;
			uc_info = pinfo;
			continue;
		}
		if (br_port_flag_is_set(sl, BR_ISOLATED) ||
		    br_port_get_stp_state_rcu(sl) != BR_STATE_FORWARDING)
			continue;
		if (br_port_get_stp_state_rcu(sl) != BR_STATE_FORWARDING)
			continue;
		if (!is_vlan_dev(sl)) {
			u8 wifi_vp = 0;
			bool wifi_wan = false;

			if (netif_running(sl) &&
			    !zx279133_multi_dev_hw_port(eth, sl, &hw_port,
							&base_dev) &&
			    sl == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				if (cand.lan_port_mask & BIT(hw_port)) {
					rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
					detail_vid = hw_port;
					break;
				}
				cand.lan_untag_mask |= BIT(hw_port);
				cand.lan_port_mask |= BIT(hw_port);
			} else if (READ_ONCE(eth->wifi_woe_hw_active) &&
				   netif_running(sl) &&
				   br_port_get_stp_state_rcu(sl) ==
					   BR_STATE_FORWARDING &&
				   !zx279133_wifi_dev_vport(eth, sl, &wifi_vp,
							    &wifi_wan) &&
				   !wifi_wan &&
				   wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
				   wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
				cand.has_wifi = true;
				if (cand.wifi_port_count < U8_MAX)
					cand.wifi_port_count++;
			}
			continue;
		}
		real_dev = vlan_dev_real_dev(sl);
		if (real_dev && netif_running(sl) && netif_running(real_dev) &&
		    !zx279133_multi_dev_hw_port(eth, real_dev, &hw_port,
						&base_dev) &&
		    real_dev == base_dev &&
		    !zx279133_is_pon_hw_port(eth, hw_port) &&
		    hw_port >= 1 && hw_port <= 6 &&
		    !(wan_mask & BIT(hw_port))) {
			u16 lv = vlan_dev_vlan_id(sl);
			u8 lpcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
				   VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;

			if (vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
			    lv < 1 || lv >= VLAN_VID_MASK ||
			    (cand.lan_port_mask & BIT(hw_port)) ||
			    (have_lan_vid && (cand.lan_vid != lv ||
					      cand.lan_pcp != lpcp))) {
				rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
				detail_vid = lv;
				break;
			}
			have_lan_vid = true;
			cand.lan_vid = lv;
			cand.lan_pcp = lpcp;
			cand.lan_tci = ((u16)(lpcp & 7U) << 13) | (lv & 0x0fffU);
			if (hw_port >= ARRAY_SIZE(cand.lan_subif_idx)) {
				rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
				detail_vid = hw_port;
				break;
			}
			cand.lan_tag_mask |= BIT(hw_port);
			cand.lan_port_mask |= BIT(hw_port);
			cand.lan_subif_idx[hw_port] = sl->ifindex;
		}
	}

	if (!saw_pon)
		return;
	if (!rej && uc_pon_cnt != 1)
		rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
	if (!rej && !cand.lan_port_mask && !cand.wifi_port_count)
		rej = ZX279133_L2BR_REJ_NO_LAN_PORTS;
	if (!rej && *cnt >= ZX279133_MAX_L2_PON_BRIDGES)
		rej = ZX279133_L2BR_REJ_SLOTS_FULL;
	if (rej) {
		zx279133_l2br_record_diag(diags, diag_cnt, br->ifindex, 0,
					  false, rej, detail_vid);
		return;
	}
	cand.vid = uc_info.uni_vid ? uc_info.uni_vid : uc_info.wire_vid;
	cand.uni_vid = uc_info.uni_vid;
	cand.wire_vid = uc_info.wire_vid;
	cand.pon_pcp = uc_info.pon_pcp & 7U;
	cand.pon_tci = ((u16)cand.pon_pcp << 13) | (cand.wire_vid & 0x0fffU);
	cand.pon_untagged = uc_info.pon_untagged;
	if (cand.pon_untagged)
		cand.pon_tci = 0;
	cand.gem_id = uc_info.gem_id;
	cand.usch_qid = uc_info.usch_qid;
	cand.tcont_idx = uc_info.tcont_idx;
	cand.vlan_act = uc_info.vlan_act;
	cand.has_pon = true;
	cand.terminates_l3 = zx279133_br_domain_terminates_l3_rcu(br, 0, false);
	cand.active = true;
	if (zx279133_l2br_slot_conflicts(slots, *cnt, &cand)) {
		zx279133_l2br_record_diag(diags, diag_cnt, br->ifindex, 0,
					  false, ZX279133_L2BR_REJ_SLOT_CONFLICT,
					  cand.wire_vid);
		return;
	}
	slots[(*cnt)++] = cand;
}

static void zx279133_l2br_discover_vlan_filtered(
	struct zx279133_eth *eth, struct net_device *br,
	struct net_device *pon_ndev, unsigned long wan_mask,
	int (*info_hook)(u16, u8, bool, struct zte_pon_l2br_port_info *),
	struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 *cnt, unsigned long *extra_vlans, unsigned long *cand_bvids,
	struct zx279133_l2br_diag diags[ZX279133_MAX_L2BR_DIAGS],
	u8 *diag_cnt)
{
	struct net_device *sl;
	u16 br_proto = 0, bvid;
	unsigned int pass;

	if (br_vlan_get_proto(br, &br_proto) || br_proto != ETH_P_8021Q) {
		if (netdev_has_upper_dev_all_rcu(pon_ndev, br))
			zx279133_l2br_record_diag(
				diags, diag_cnt, br->ifindex, 0, true,
				ZX279133_L2BR_REJ_PON_PORT_INVALID, br_proto);
		return;
	}
	bitmap_zero(cand_bvids, VLAN_N_VID);

	for_each_netdev_rcu(&init_net, sl) {
		struct bridge_vlan_info vinfo;

		if (netdev_master_upper_dev_get_rcu(sl) != br ||
		    !netif_running(sl))
			continue;
		if (sl == pon_ndev ||
		    (is_vlan_dev(sl) && vlan_dev_real_dev(sl) == pon_ndev &&
		     vlan_dev_vlan_proto(sl) == htons(ETH_P_8021Q))) {
			for (bvid = 1; bvid < VLAN_VID_MASK; bvid++) {
				if (!br_vlan_get_info_rcu(sl, bvid, &vinfo))
					__set_bit(bvid, cand_bvids);
			}
		}
	}

	/*
	 * Two-pass scan: evaluate explicit tagged PON VLANs and pon.<vid>
	 * subinterfaces first (pass 0), then untagged PON PVIDs such as Linux's
	 * default_pvid=1 (pass 1) so default_pvid=1 cannot steal wire_vid from
	 * an explicit tagged PON VLAN when OMCI has a PUSH_ANI rule.
	 */
	for (pass = 0; pass < 2U; pass++)
	for_each_set_bit(bvid, cand_bvids, VLAN_VID_MASK) {
		struct zx279133_l2br_slot cand = {};
		struct zte_pon_l2br_port_info uc_info = {};
		unsigned int uc_pon_cnt = 0, mc_pon_cnt = 0;
		bool have_lan_vid = false;
		bool pon_untag_pvid = false;
		u16 detail_vid = bvid;
		u8 rej = ZX279133_L2BR_REJ_NONE;

		if (netdev_master_upper_dev_get_rcu(pon_ndev) == br) {
			struct bridge_vlan_info pvinfo;

			if (!br_vlan_get_info_rcu(pon_ndev, bvid, &pvinfo) &&
			    (pvinfo.flags & (BRIDGE_VLAN_INFO_PVID |
					     BRIDGE_VLAN_INFO_UNTAGGED)) ==
				    (BRIDGE_VLAN_INFO_PVID |
				     BRIDGE_VLAN_INFO_UNTAGGED))
				pon_untag_pvid = true;
		}
		if ((pass == 0 && pon_untag_pvid) ||
		    (pass == 1 && !pon_untag_pvid))
			continue;

		cand.br_ifindex = br->ifindex;
		cand.br_vid = bvid;
		cand.vlan_filtered = true;

		for_each_netdev_rcu(&init_net, sl) {
			struct bridge_vlan_info vinfo;
			struct net_device *base_dev = NULL, *real_dev;
			u16 flags;
			u8 hw_port = 0;

			if (netdev_master_upper_dev_get_rcu(sl) != br ||
			    br_vlan_get_info_rcu(sl, bvid, &vinfo))
				continue;
			flags = vinfo.flags &
				(BRIDGE_VLAN_INFO_PVID |
				 BRIDGE_VLAN_INFO_UNTAGGED);
			if (sl == pon_ndev) {
				struct zte_pon_l2br_port_info pinfo = {};
				int hret;

				if (!netif_running(sl) ||
				    br_port_flag_is_set(sl, BR_ISOLATED)) {
					rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
					break;
				}
				if (flags == (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED)) {
					if (!br_port_flag_is_set(sl, BR_LEARNING)) {
						rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
						break;
					}
					if (info_hook(0, 0, false, &pinfo) ||
					    pinfo.mcast_only ||
					    (pinfo.pon_untagged ?
					     (eth->is_zx279132 ||
					      pinfo.wire_vid != 0) :
					     (pinfo.wire_vid < 1 ||
					      pinfo.wire_vid >= VLAN_VID_MASK))) {
						rej = ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED;
						break;
					}
					if (++uc_pon_cnt > 1) {
						rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
						break;
					}
					cand.pon_ifindex = sl->ifindex;
					uc_info = pinfo;
					continue;
				}
				if (flags != 0) {
					rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
					break;
				}
				hret = info_hook(bvid, 0, false, &pinfo);
				if (!br_port_flag_is_set(sl, BR_LEARNING) ||
				    (!hret && pinfo.mcast_only)) {
					u16 mvid = (!hret &&
						    pinfo.wire_vid >= 1 &&
						    pinfo.wire_vid < VLAN_VID_MASK) ?
						   pinfo.wire_vid : bvid;

					__set_bit(bvid, extra_vlans);
					__set_bit(mvid, extra_vlans);
					if (++mc_pon_cnt > 1) {
						rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
						break;
					}
					cand.mcast_pon_ifindex = sl->ifindex;
					cand.mcast_vid = mvid;
					continue;
				}
				if (hret) {
					rej = ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED;
					break;
				}
				if (++uc_pon_cnt > 1) {
					rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
					break;
				}
				cand.pon_ifindex = sl->ifindex;
				uc_info = pinfo;
				continue;
			}
			if (is_vlan_dev(sl) &&
			    vlan_dev_real_dev(sl) == pon_ndev) {
				struct zte_pon_l2br_port_info pinfo = {};
				u16 v = vlan_dev_vlan_id(sl);
				u8 pcp;
				int hret;

				detail_vid = v;
				if (!netif_running(sl) ||
				    br_port_flag_is_set(sl, BR_ISOLATED) ||
				    vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
				    v < 1 || v >= VLAN_VID_MASK ||
				    flags != (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED)) {
					rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
					break;
				}
				pcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
				       VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;
				hret = info_hook(v, pcp, pcp != 0, &pinfo);
				if (!br_port_flag_is_set(sl, BR_LEARNING) ||
				    (!hret && pinfo.mcast_only)) {
					u16 mvid = (!hret &&
						    pinfo.wire_vid >= 1 &&
						    pinfo.wire_vid < VLAN_VID_MASK) ?
						   pinfo.wire_vid : v;

					__set_bit(v, extra_vlans);
					__set_bit(mvid, extra_vlans);
					if (++mc_pon_cnt > 1) {
						rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
						break;
					}
					cand.mcast_pon_ifindex = sl->ifindex;
					cand.mcast_vid = mvid;
					continue;
				}
				if (hret) {
					rej = ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED;
					break;
				}
				if (++uc_pon_cnt > 1) {
					rej = ZX279133_L2BR_REJ_MULTI_PON_PORTS;
					break;
				}
				cand.pon_ifindex = sl->ifindex;
				uc_info = pinfo;
				continue;
			}
			if (br_port_flag_is_set(sl, BR_ISOLATED) ||
			    br_port_get_stp_state_rcu(sl) != BR_STATE_FORWARDING)
				continue;
			if (!is_vlan_dev(sl) && netif_running(sl) &&
			    !zx279133_multi_dev_hw_port(eth, sl, &hw_port,
							&base_dev) &&
			    sl == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				if (cand.lan_port_mask & BIT(hw_port)) {
					rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
					detail_vid = hw_port;
					break;
				}
				if (flags == (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED)) {
					cand.lan_untag_mask |= BIT(hw_port);
					cand.lan_port_mask |= BIT(hw_port);
				} else if (!(flags & BRIDGE_VLAN_INFO_UNTAGGED)) {
					if (have_lan_vid &&
					    (cand.lan_vid != bvid || cand.lan_pcp != 0)) {
						rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
						detail_vid = bvid;
						break;
					}
					have_lan_vid = true;
					cand.lan_vid = bvid;
					cand.lan_pcp = 0;
					cand.lan_tci = bvid & 0x0fffU;
					if (flags & BRIDGE_VLAN_INFO_PVID)
						cand.lan_untag_mask |= BIT(hw_port);
					cand.lan_tag_mask |= BIT(hw_port);
					cand.lan_port_mask |= BIT(hw_port);
				} else {
					rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
					detail_vid = hw_port;
					break;
				}
				continue;
			}
			if (!is_vlan_dev(sl) &&
			    READ_ONCE(eth->wifi_woe_hw_active) &&
			    netif_running(sl) &&
			    flags == (BRIDGE_VLAN_INFO_PVID |
				      BRIDGE_VLAN_INFO_UNTAGGED) &&
			    br_port_get_stp_state_rcu(sl) ==
				    BR_STATE_FORWARDING) {
				u8 wifi_vp = 0;
				bool wifi_wan = false;

				if (!zx279133_wifi_dev_vport(eth, sl, &wifi_vp,
							     &wifi_wan) &&
				    !wifi_wan &&
				    wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
				    wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
					cand.has_wifi = true;
					if (cand.wifi_port_count < U8_MAX)
						cand.wifi_port_count++;
					continue;
				}
			}
			real_dev = is_vlan_dev(sl) ? vlan_dev_real_dev(sl) : NULL;
			if (real_dev && netif_running(sl) && netif_running(real_dev) &&
			    !zx279133_multi_dev_hw_port(eth, real_dev, &hw_port,
							&base_dev) &&
			    real_dev == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				u16 lv = vlan_dev_vlan_id(sl);
				u8 lpcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
					   VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;

				if (vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
				    lv < 1 || lv >= VLAN_VID_MASK ||
				    flags != (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED) ||
				    (cand.lan_port_mask & BIT(hw_port)) ||
				    hw_port >= ARRAY_SIZE(cand.lan_subif_idx) ||
				    (have_lan_vid && (cand.lan_vid != lv ||
						      cand.lan_pcp != lpcp))) {
					rej = ZX279133_L2BR_REJ_LAN_VLAN_INVALID;
					detail_vid = lv;
					break;
				}
				have_lan_vid = true;
				cand.lan_vid = lv;
				cand.lan_pcp = lpcp;
				cand.lan_tci = ((u16)(lpcp & 7U) << 13) | (lv & 0x0fffU);
				cand.lan_tag_mask |= BIT(hw_port);
				cand.lan_port_mask |= BIT(hw_port);
				cand.lan_subif_idx[hw_port] = sl->ifindex;
			}
		}

		if (!rej && !uc_pon_cnt && mc_pon_cnt)
			continue;
		if (!rej && uc_pon_cnt != 1)
			rej = ZX279133_L2BR_REJ_PON_PORT_INVALID;
		if (!rej && !cand.lan_port_mask && !cand.wifi_port_count)
			rej = ZX279133_L2BR_REJ_NO_LAN_PORTS;
		if (!rej && *cnt >= ZX279133_MAX_L2_PON_BRIDGES)
			rej = ZX279133_L2BR_REJ_SLOTS_FULL;
		if (rej) {
			zx279133_l2br_record_diag(diags, diag_cnt, br->ifindex,
						  bvid, true, rej, detail_vid);
			continue;
		}
		cand.vid = uc_info.uni_vid ? uc_info.uni_vid : uc_info.wire_vid;
		cand.uni_vid = uc_info.uni_vid;
		cand.wire_vid = uc_info.wire_vid;
		cand.pon_pcp = uc_info.pon_pcp & 7U;
		cand.pon_tci = ((u16)cand.pon_pcp << 13) |
			       (cand.wire_vid & 0x0fffU);
		cand.pon_untagged = uc_info.pon_untagged;
		if (cand.pon_untagged)
			cand.pon_tci = 0;
		cand.gem_id = uc_info.gem_id;
		cand.usch_qid = uc_info.usch_qid;
		cand.tcont_idx = uc_info.tcont_idx;
		cand.vlan_act = uc_info.vlan_act;
		cand.has_pon = true;
		cand.terminates_l3 =
			zx279133_br_domain_terminates_l3_rcu(br, bvid, true);
		cand.active = true;
		if (zx279133_l2br_slot_conflicts(slots, *cnt, &cand)) {
			zx279133_l2br_record_diag(
				diags, diag_cnt, br->ifindex, bvid, true,
				ZX279133_L2BR_REJ_SLOT_CONFLICT, cand.wire_vid);
			continue;
		}
		slots[(*cnt)++] = cand;
	}
}

static void zx279133_l2br_discover_local_unfiltered(
	struct zx279133_eth *eth, struct net_device *br,
	struct net_device *pon_ndev, unsigned long wan_mask,
	struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES], u8 *cnt)
{
	struct zx279133_l2br_slot cand = {};
	struct net_device *sl;
	bool have_lan_vid = false;

	if (*cnt >= ZX279133_MAX_L2_PON_BRIDGES ||
	    zx279133_l2br_domain_active(slots, *cnt, br->ifindex, 0))
		return;

	cand.br_ifindex = br->ifindex;
	for_each_netdev_rcu(&init_net, sl) {
		struct net_device *base_dev = NULL, *real_dev;
		u8 hw_port = 0;

		if (netdev_master_upper_dev_get_rcu(sl) != br)
			continue;
		if (pon_ndev &&
		    (sl == pon_ndev ||
		     (is_vlan_dev(sl) && vlan_dev_real_dev(sl) == pon_ndev)))
			continue;
		if (br_port_flag_is_set(sl, BR_ISOLATED))
			continue;
		if (!is_vlan_dev(sl)) {
			u8 wifi_vp = 0;
			bool wifi_wan = false;

			if (netif_running(sl) &&
			    !zx279133_multi_dev_hw_port(eth, sl, &hw_port,
							&base_dev) &&
			    sl == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				if (cand.lan_port_mask & BIT(hw_port))
					return;
				cand.lan_untag_mask |= BIT(hw_port);
				cand.lan_port_mask |= BIT(hw_port);
			} else if (READ_ONCE(eth->wifi_woe_hw_active) &&
				   netif_running(sl) &&
				   br_port_get_stp_state_rcu(sl) ==
					   BR_STATE_FORWARDING &&
				   !zx279133_wifi_dev_vport(eth, sl, &wifi_vp,
							    &wifi_wan) &&
				   !wifi_wan &&
				   wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
				   wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
				cand.has_wifi = true;
				if (cand.wifi_port_count < U8_MAX)
					cand.wifi_port_count++;
			}
			continue;
		}
		real_dev = vlan_dev_real_dev(sl);
		if (real_dev && netif_running(sl) && netif_running(real_dev) &&
		    !zx279133_multi_dev_hw_port(eth, real_dev, &hw_port,
						&base_dev) &&
		    real_dev == base_dev &&
		    !zx279133_is_pon_hw_port(eth, hw_port) &&
		    hw_port >= 1 && hw_port <= 6 &&
		    !(wan_mask & BIT(hw_port))) {
			u16 lv = vlan_dev_vlan_id(sl);
			u8 lpcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
				   VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;

			if (vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
			    lv < 1 || lv >= VLAN_VID_MASK ||
			    (cand.lan_port_mask & BIT(hw_port)) ||
			    hw_port >= ARRAY_SIZE(cand.lan_subif_idx) ||
			    (have_lan_vid && (cand.lan_vid != lv ||
					      cand.lan_pcp != lpcp)))
				return;
			have_lan_vid = true;
			cand.lan_vid = lv;
			cand.lan_pcp = lpcp;
			cand.lan_tci = ((u16)(lpcp & 7U) << 13) | (lv & 0x0fffU);
			cand.lan_tag_mask |= BIT(hw_port);
			cand.lan_port_mask |= BIT(hw_port);
			cand.lan_subif_idx[hw_port] = sl->ifindex;
		}
	}

	if (hweight32(cand.lan_port_mask) + cand.wifi_port_count < 2U)
		return;
	cand.has_pon = false;
	cand.terminates_l3 = zx279133_br_domain_terminates_l3_rcu(br, 0, false);
	cand.active = true;
	if (zx279133_l2br_slot_conflicts(slots, *cnt, &cand))
		return;
	slots[(*cnt)++] = cand;
}

static void zx279133_l2br_discover_local_vlan_filtered(
	struct zx279133_eth *eth, struct net_device *br,
	struct net_device *pon_ndev, unsigned long wan_mask,
	struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 *cnt, unsigned long *cand_bvids)
{
	struct net_device *sl;
	u16 br_proto = 0, bvid;

	if (*cnt >= ZX279133_MAX_L2_PON_BRIDGES ||
	    br_vlan_get_proto(br, &br_proto) || br_proto != ETH_P_8021Q)
		return;
	bitmap_zero(cand_bvids, VLAN_N_VID);

	for_each_netdev_rcu(&init_net, sl) {
		struct bridge_vlan_info vinfo;
		struct net_device *base_dev = NULL, *chk_dev;
		bool is_lan = false, is_wifi = false;
		u8 hw_port = 0, wifi_vp = 0;
		bool wifi_wan = false;

		if (netdev_master_upper_dev_get_rcu(sl) != br ||
		    !netif_running(sl) ||
		    br_port_flag_is_set(sl, BR_ISOLATED) ||
		    br_port_get_stp_state_rcu(sl) != BR_STATE_FORWARDING)
			continue;
		if (pon_ndev &&
		    (sl == pon_ndev ||
		     (is_vlan_dev(sl) && vlan_dev_real_dev(sl) == pon_ndev)))
			continue;
		chk_dev = is_vlan_dev(sl) ? vlan_dev_real_dev(sl) : sl;
		if (chk_dev && netif_running(chk_dev) &&
		    !zx279133_multi_dev_hw_port(eth, chk_dev, &hw_port,
						&base_dev) &&
		    chk_dev == base_dev &&
		    !zx279133_is_pon_hw_port(eth, hw_port) &&
		    hw_port >= 1 && hw_port <= 6 &&
		    !(wan_mask & BIT(hw_port)))
			is_lan = true;
		else if (!is_vlan_dev(sl) &&
			 READ_ONCE(eth->wifi_woe_hw_active) &&
			 br_port_get_stp_state_rcu(sl) ==
				 BR_STATE_FORWARDING &&
			 !zx279133_wifi_dev_vport(eth, sl, &wifi_vp,
						  &wifi_wan) &&
			 !wifi_wan &&
			 wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
			 wifi_vp <= ZX279133_WIFI_VPORT_MAX)
			is_wifi = true;
		if (!is_lan && !is_wifi)
			continue;
		for (bvid = 1; bvid < VLAN_VID_MASK; bvid++) {
			if (br_vlan_get_info_rcu(sl, bvid, &vinfo))
				continue;
			if (is_wifi &&
			    (vinfo.flags & (BRIDGE_VLAN_INFO_PVID |
					    BRIDGE_VLAN_INFO_UNTAGGED)) !=
				    (BRIDGE_VLAN_INFO_PVID |
				     BRIDGE_VLAN_INFO_UNTAGGED))
				continue;
			__set_bit(bvid, cand_bvids);
		}
	}

	for_each_set_bit(bvid, cand_bvids, VLAN_VID_MASK) {
		struct zx279133_l2br_slot cand = {};
		bool have_lan_vid = false, invalid = false;

		if (*cnt >= ZX279133_MAX_L2_PON_BRIDGES)
			break;
		if (zx279133_l2br_domain_active(slots, *cnt, br->ifindex, bvid))
			continue;

		cand.br_ifindex = br->ifindex;
		cand.br_vid = bvid;
		cand.vlan_filtered = true;

		for_each_netdev_rcu(&init_net, sl) {
			struct bridge_vlan_info vinfo;
			struct net_device *base_dev = NULL, *real_dev;
			u16 flags;
			u8 hw_port = 0;

			if (netdev_master_upper_dev_get_rcu(sl) != br ||
			    br_vlan_get_info_rcu(sl, bvid, &vinfo))
				continue;
			if (pon_ndev &&
			    (sl == pon_ndev ||
			     (is_vlan_dev(sl) &&
			      vlan_dev_real_dev(sl) == pon_ndev)))
				continue;
			if (br_port_flag_is_set(sl, BR_ISOLATED) ||
			    br_port_get_stp_state_rcu(sl) != BR_STATE_FORWARDING)
				continue;

			flags = vinfo.flags &
				(BRIDGE_VLAN_INFO_PVID |
				 BRIDGE_VLAN_INFO_UNTAGGED);
			if (!is_vlan_dev(sl) && netif_running(sl) &&
			    !zx279133_multi_dev_hw_port(eth, sl, &hw_port,
							&base_dev) &&
			    sl == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				if (cand.lan_port_mask & BIT(hw_port)) {
					invalid = true;
					break;
				}
				if (flags == (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED)) {
					cand.lan_untag_mask |= BIT(hw_port);
					cand.lan_port_mask |= BIT(hw_port);
				} else if (!(flags & BRIDGE_VLAN_INFO_UNTAGGED)) {
					if (have_lan_vid &&
					    (cand.lan_vid != bvid ||
					     cand.lan_pcp != 0)) {
						invalid = true;
						break;
					}
					have_lan_vid = true;
					cand.lan_vid = bvid;
					cand.lan_pcp = 0;
					cand.lan_tci = bvid & 0x0fffU;
					if (flags & BRIDGE_VLAN_INFO_PVID)
						cand.lan_untag_mask |=
							BIT(hw_port);
					cand.lan_tag_mask |= BIT(hw_port);
					cand.lan_port_mask |= BIT(hw_port);
				} else {
					invalid = true;
					break;
				}
				continue;
			}
			if (!is_vlan_dev(sl) &&
			    READ_ONCE(eth->wifi_woe_hw_active) &&
			    netif_running(sl) &&
			    flags == (BRIDGE_VLAN_INFO_PVID |
				      BRIDGE_VLAN_INFO_UNTAGGED) &&
			    br_port_get_stp_state_rcu(sl) ==
				    BR_STATE_FORWARDING) {
				u8 wifi_vp = 0;
				bool wifi_wan = false;

				if (!zx279133_wifi_dev_vport(eth, sl, &wifi_vp,
							     &wifi_wan) &&
				    !wifi_wan &&
				    wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
				    wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
					cand.has_wifi = true;
					if (cand.wifi_port_count < U8_MAX)
						cand.wifi_port_count++;
					continue;
				}
			}
			real_dev = is_vlan_dev(sl) ? vlan_dev_real_dev(sl) : NULL;
			if (real_dev && netif_running(sl) &&
			    netif_running(real_dev) &&
			    !zx279133_multi_dev_hw_port(eth, real_dev, &hw_port,
							&base_dev) &&
			    real_dev == base_dev &&
			    !zx279133_is_pon_hw_port(eth, hw_port) &&
			    hw_port >= 1 && hw_port <= 6 &&
			    !(wan_mask & BIT(hw_port))) {
				u16 lv = vlan_dev_vlan_id(sl);
				u8 lpcp = (vlan_dev_get_egress_qos_mask(sl, 0) &
					   VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;

				if (vlan_dev_vlan_proto(sl) != htons(ETH_P_8021Q) ||
				    lv < 1 || lv >= VLAN_VID_MASK ||
				    flags != (BRIDGE_VLAN_INFO_PVID |
					      BRIDGE_VLAN_INFO_UNTAGGED) ||
				    (cand.lan_port_mask & BIT(hw_port)) ||
				    hw_port >= ARRAY_SIZE(cand.lan_subif_idx) ||
				    (have_lan_vid && (cand.lan_vid != lv ||
						      cand.lan_pcp != lpcp))) {
					invalid = true;
					break;
				}
				have_lan_vid = true;
				cand.lan_vid = lv;
				cand.lan_pcp = lpcp;
				cand.lan_tci = ((u16)(lpcp & 7U) << 13) |
					       (lv & 0x0fffU);
				cand.lan_tag_mask |= BIT(hw_port);
				cand.lan_port_mask |= BIT(hw_port);
				cand.lan_subif_idx[hw_port] = sl->ifindex;
			}
		}

		if (invalid ||
		    hweight32(cand.lan_port_mask) + cand.wifi_port_count < 2U)
			continue;
		cand.has_pon = false;
		cand.terminates_l3 =
			zx279133_br_domain_terminates_l3_rcu(br, bvid, true);
		cand.active = true;
		if (zx279133_l2br_slot_conflicts(slots, *cnt, &cand))
			continue;
		slots[(*cnt)++] = cand;
	}
}

static void zx279133_l2br_discover_slots(
	struct zx279133_eth *eth,
	struct zx279133_l2br_slot slots[ZX279133_MAX_L2_PON_BRIDGES],
	u8 *active_cnt, unsigned long *extra_vlans, unsigned long *scratch_bvids,
	struct zx279133_l2br_diag diags[ZX279133_MAX_L2BR_DIAGS],
	u8 *diag_cnt)
{
	int (*info_hook)(u16, u8, bool, struct zte_pon_l2br_port_info *);
	struct net_device *pon_ndev, *br;
	unsigned long wan_mask;
	u8 cnt = 0;

	memset(slots, 0, sizeof(*slots) * ZX279133_MAX_L2_PON_BRIDGES);
	memset(diags, 0, sizeof(*diags) * ZX279133_MAX_L2BR_DIAGS);
	*active_cnt = 0;
	*diag_cnt = 0;
	if (!eth || !eth->multi_port_mode || !READ_ONCE(eth->vid_key_active))
		return;

	wan_mask = READ_ONCE(eth->multi_wan_ports);
	pon_ndev = eth->has_pon_port ? READ_ONCE(eth->pon_ndev) : NULL;
	info_hook = eth->has_pon_port ? READ_ONCE(zx279133_pon_l2br_info_hook) :
					NULL;

	rcu_read_lock();
	/*
	 * Pass A: prioritize PON optical L2 bridges (has_pon = true) so optical
	 * WAN/IPTV/FTTH bridges always claim hardware slots 0..N-1 first.
	 */
	if (eth->has_pon_port) {
		if (pon_ndev && netif_running(pon_ndev) && info_hook) {
			for_each_netdev_rcu(&init_net, br) {
				if (!netif_is_bridge_master(br) ||
				    !netif_running(br))
					continue;
				if (br_vlan_enabled(br))
					zx279133_l2br_discover_vlan_filtered(
						eth, br, pon_ndev, wan_mask,
						info_hook, slots, &cnt,
						extra_vlans, scratch_bvids,
						diags, diag_cnt);
				else
					zx279133_l2br_discover_unfiltered(
						eth, br, pon_ndev, wan_mask,
						info_hook, slots, &cnt,
						extra_vlans, diags, diag_cnt);
			}
		} else if (pon_ndev) {
			for_each_netdev_rcu(&init_net, br) {
				if (netif_is_bridge_master(br) &&
				    netif_running(br) &&
				    netdev_has_upper_dev_all_rcu(pon_ndev, br)) {
					zx279133_l2br_record_diag(
						diags, diag_cnt, br->ifindex, 0,
						br_vlan_enabled(br),
						ZX279133_L2BR_REJ_PON_UNREADY,
						0);
				}
			}
		}
	}

	/*
	 * Pass B: allocate remaining zfp-l2b slots to local wired LAN bridges
	 * (has_pon = false, >= 2 wired LAN ports), including br-lan when PON is
	 * unplugged/unregistered (Issue #59) or on pure Ethernet setups.
	 */
	for_each_netdev_rcu(&init_net, br) {
		if (cnt >= ZX279133_MAX_L2_PON_BRIDGES)
			break;
		if (!netif_is_bridge_master(br) || !netif_running(br))
			continue;
		if (br_vlan_enabled(br))
			zx279133_l2br_discover_local_vlan_filtered(
				eth, br, pon_ndev, wan_mask, slots, &cnt,
				scratch_bvids);
		else
			zx279133_l2br_discover_local_unfiltered(
				eth, br, pon_ndev, wan_mask, slots, &cnt);
	}
	rcu_read_unlock();
	*active_cnt = cnt;
}

void zx279133_nppt_l2br_obs_flush(struct zte_nppt *np)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;
	unsigned int i;

	if (!eth)
		return;
	for (i = 0; i < ZX279133_L2BR_OBS_CACHE_SZ; i++)
		WRITE_ONCE(eth->l2br_obs_cache[i].stamp, 0UL);
}

static void zx279133_l2br_sync_locked(struct zte_nppt *np, int reset_status)
{
	struct zx279133_eth *eth = np->eth;
	struct zx279133_l2br_slot next_slots[ZX279133_MAX_L2_PON_BRIDGES];
	struct zx279133_l2br_diag next_diags[ZX279133_MAX_L2BR_DIAGS];
	unsigned long *vbuf;
	unsigned long *next_l2br, *merged, *scratch_bvids;
	unsigned int k;
	u8 next_cnt = 0, next_pon_cnt = 0, diag_cnt = 0, target;

	if (!eth || !eth->multi_port_mode || !eth->hardware_prepared)
		return;

	vbuf = kcalloc(BITS_TO_LONGS(VLAN_N_VID) * 3U, sizeof(*vbuf),
		       GFP_KERNEL);
	if (!vbuf)
		return;
	next_l2br = vbuf;
	merged = vbuf + BITS_TO_LONGS(VLAN_N_VID);
	scratch_bvids = vbuf + BITS_TO_LONGS(VLAN_N_VID) * 2U;

	zx279133_l2br_discover_slots(eth, next_slots, &next_cnt,
				     next_l2br, scratch_bvids,
				     next_diags, &diag_cnt);
	for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
		const struct zx279133_l2br_slot *s = &next_slots[k];

		if (!s->active)
			continue;
		if (s->has_pon) {
			next_pon_cnt++;
			if (s->wire_vid >= 1 && s->wire_vid < VLAN_VID_MASK)
				__set_bit(s->wire_vid, next_l2br);
			if (s->uni_vid >= 1 && s->uni_vid < VLAN_VID_MASK)
				__set_bit(s->uni_vid, next_l2br);
			if (s->mcast_vid >= 1 && s->mcast_vid < VLAN_VID_MASK)
				__set_bit(s->mcast_vid, next_l2br);
		}
		if (s->lan_vid >= 1 && s->lan_vid < VLAN_VID_MASK)
			__set_bit(s->lan_vid, next_l2br);
	}

	if (!bitmap_equal(next_l2br, np->l2br_vlans, VLAN_N_VID)) {
		bitmap_or(merged, np->lan_vlans, np->wan_vlans, VLAN_N_VID);
		bitmap_or(merged, merged, next_l2br, VLAN_N_VID);
		if (!zx279133_vlan_config_apply(np, merged)) {
			bitmap_copy(np->l2br_vlans, next_l2br, VLAN_N_VID);
		} else {
			if (next_cnt)
				zx279133_l2br_record_diag(
					next_diags, &diag_cnt,
					next_slots[0].br_ifindex,
					next_slots[0].br_vid,
					next_slots[0].vlan_filtered,
					ZX279133_L2BR_REJ_HW_VLAN_APPLY, 0);
			memset(next_slots, 0, sizeof(next_slots));
			next_cnt = 0;
			next_pon_cnt = 0;
		}
	}

	memcpy(eth->l2br_diags, next_diags, sizeof(eth->l2br_diags));
	WRITE_ONCE(eth->l2br_diag_count, diag_cnt);

	if (memcmp(eth->l2br_slots, next_slots, sizeof(eth->l2br_slots)) ||
	    READ_ONCE(eth->l2br_active_count) != next_cnt ||
	    READ_ONCE(eth->l2br_pon_active_count) != next_pon_cnt) {
		local_bh_disable();
		raw_write_seqcount_begin(&eth->l2br_seq);
		memcpy(eth->l2br_slots, next_slots, sizeof(eth->l2br_slots));
		WRITE_ONCE(eth->l2br_active_count, next_cnt);
		WRITE_ONCE(eth->l2br_pon_active_count, next_pon_cnt);
		raw_write_seqcount_end(&eth->l2br_seq);
		local_bh_enable();
		zx279133_nppt_l2br_obs_flush(np);
	}

	target = zx279133_multi_active_wan_port(eth);
	if (target != READ_ONCE(eth->active_global_wan_port)) {
		bool can_switch = (reset_status == 0) ||
				  (reset_status > 0 &&
				   !zx279133_flow_offload_reset(eth));

		if (can_switch) {
			if (!zx279133_multi_sync_port_modes(eth, target))
				zx279133_np_set_global_wan_port(eth, target);
		}
	} else {
		(void)zx279133_multi_sync_port_modes(eth, target);
	}
	zx279133_program_spa_uc_macs(eth);
	(void)zx279133_np_l2br_runtime_sync(eth);
	zx279133_hosts_l2br_sync(np->hosts);
	zx279133_tun_schedule_refresh(eth);
	kfree(vbuf);
}

void zx279133_nppt_wan_port_sync(struct zx279133_eth *eth)
{
	struct zte_nppt *np;

	if (!eth || !eth->flow_offload)
		return;
	np = eth->flow_offload;
	mutex_lock(&np->access);
	if (np->eth == eth) {
		mutex_lock(&eth->datapath_lock);
		if (eth->multi_port_mode && eth->hardware_prepared)
			zx279133_l2br_sync_locked(np, 1);
		mutex_unlock(&eth->datapath_lock);
	}
	mutex_unlock(&np->access);
}

void zx279133_nppt_l2br_fdb_sync(struct zte_nppt *np)
{
	struct zx279133_eth *eth;

	if (!np)
		return;
	mutex_lock(&np->access);
	eth = np->eth;
	if (eth) {
		mutex_lock(&eth->datapath_lock);
		if (eth->multi_port_mode && eth->hardware_prepared)
			zx279133_hosts_l2br_sync(np->hosts);
		mutex_unlock(&eth->datapath_lock);
	}
	mutex_unlock(&np->access);
}

void zx279133_nppt_hosts_age_poll(struct zte_nppt *np)
{
	struct zx279133_eth *eth;

	if (!np)
		return;
	mutex_lock(&np->access);
	eth = np->eth;
	if (eth) {
		mutex_lock(&eth->datapath_lock);
		if (eth->multi_port_mode && eth->hardware_prepared)
			zx279133_hosts_age_poll_locked(np->hosts);
		mutex_unlock(&eth->datapath_lock);
	}
	mutex_unlock(&np->access);
}

/*
 * Lockless RCU bridge FDB lookup via ndo_fill_forward_path() (no ASSERT_RTNL).
 * Also filters out local bridge and enslaved port MACs (BR_FDB_LOCAL entries
 * have f->dst == NULL or f->dst->dev->dev_addr == addr) so router/port local
 * addresses are never backfilled into hardware SDT 9 as external targets.
 */
static struct net_device *
zx279133_br_fdb_find_port_rcu(struct net_device *br_dev,
			      const u8 *addr, u16 vid)
{
	struct net_device_path_ctx ctx = {};
	struct net_device_path path = {};
	struct net_device *port_dev;

	if (!br_dev || !netif_is_bridge_master(br_dev) ||
	    !br_dev->netdev_ops || !br_dev->netdev_ops->ndo_fill_forward_path ||
	    !is_valid_ether_addr(addr) ||
	    ether_addr_equal(addr, br_dev->dev_addr))
		return NULL;

	ctx.dev = br_dev;
	ether_addr_copy(ctx.daddr, addr);
	if (vid && br_vlan_enabled(br_dev)) {
		u16 br_proto = 0;

		if (br_vlan_get_proto(br_dev, &br_proto))
			return NULL;
		ctx.num_vlans = 1;
		ctx.vlan[0].id = vid;
		ctx.vlan[0].proto = htons(br_proto);
	}
	if (br_dev->netdev_ops->ndo_fill_forward_path(&ctx, &path) < 0 ||
	    !ctx.dev || ctx.dev == br_dev)
		return NULL;
	port_dev = dev_get_by_index_rcu(dev_net(br_dev), ctx.dev->ifindex);
	if (!port_dev || port_dev == br_dev ||
	    ether_addr_equal(addr, port_dev->dev_addr))
		return NULL;
	return port_dev;
}

bool zx279133_nppt_l2br_resolve_port(struct zte_nppt *np, int br_ifindex,
				     u16 br_vid, int port_ifindex,
				     bool allow_nolearn,
				     u16 *npu_port, u8 *br_bit)
{
	struct zx279133_eth *eth = np ? np->eth : NULL;
	struct zx279133_l2br_slot snap;
	struct net_device *dev, *master, *pon_ndev, *base_dev = NULL;
	unsigned int k, match_k = 0, seq;
	bool found, ok = false;
	u8 hw_port = 0;

	if (!eth || !eth->multi_port_mode ||
	    !READ_ONCE(eth->l2br_active_count) ||
	    br_ifindex <= 0 || port_ifindex <= 0)
		return false;

	do {
		found = false;
		seq = read_seqcount_begin(&eth->l2br_seq);
		for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
			if (eth->l2br_slots[k].active &&
			    eth->l2br_slots[k].br_ifindex == br_ifindex &&
			    eth->l2br_slots[k].br_vid == br_vid) {
				snap = eth->l2br_slots[k];
				match_k = k;
				found = true;
				break;
			}
		}
	} while (read_seqcount_retry(&eth->l2br_seq, seq));
	if (!found)
		return false;

	rcu_read_lock();
	dev = dev_get_by_index_rcu(&init_net, port_ifindex);
	if (!dev || !netif_running(dev) || !netif_carrier_ok(dev) ||
	    br_port_flag_is_set(dev, BR_ISOLATED) ||
	    br_port_get_stp_state_rcu(dev) != BR_STATE_FORWARDING ||
	    (!allow_nolearn && !br_port_flag_is_set(dev, BR_LEARNING)))
		goto out_rcu;
	master = netdev_master_upper_dev_get_rcu(dev);
	if (!master || master->ifindex != br_ifindex || !netif_running(master))
		goto out_rcu;

	pon_ndev = READ_ONCE(eth->pon_ndev);
	if (snap.has_pon && port_ifindex == snap.pon_ifindex && pon_ndev &&
	    netif_running(pon_ndev) && netif_carrier_ok(pon_ndev)) {
		*npu_port = 0U;
		*br_bit = (u8)BIT(match_k);
		ok = true;
	} else if (!is_vlan_dev(dev) &&
		   !zx279133_multi_dev_hw_port(eth, dev, &hw_port, &base_dev) &&
		   dev == base_dev &&
		   hw_port < ARRAY_SIZE(snap.lan_subif_idx) &&
		   !snap.lan_subif_idx[hw_port] &&
		   (snap.lan_port_mask & BIT(hw_port))) {
		*npu_port = (eth->zx201_tagging &&
			     (base_dev == eth->ndev ||
			      base_dev == rcu_access_pointer(eth->companion_lan_ndev))) ?
			    ZX279133_ZX201_UNI_PORT : hw_port;
		*br_bit = (u8)BIT(match_k);
		ok = true;
	} else if (is_vlan_dev(dev)) {
		struct net_device *real_dev = vlan_dev_real_dev(dev);

		if (real_dev && netif_running(real_dev) &&
		    netif_carrier_ok(real_dev) &&
		    !zx279133_multi_dev_hw_port(eth, real_dev, &hw_port,
						&base_dev) &&
		    real_dev == base_dev &&
		    hw_port < ARRAY_SIZE(snap.lan_subif_idx) &&
		    (snap.lan_tag_mask & BIT(hw_port)) &&
		    snap.lan_subif_idx[hw_port] == port_ifindex) {
			*npu_port = (eth->zx201_tagging &&
				     (base_dev == eth->ndev ||
				      base_dev == rcu_access_pointer(eth->companion_lan_ndev))) ?
				    ZX279133_ZX201_UNI_PORT : hw_port;
			*br_bit = (u8)BIT(match_k);
			ok = true;
		}
	} else if (snap.has_wifi && READ_ONCE(eth->wifi_woe_hw_active) &&
		   !is_vlan_dev(dev)) {
		struct bridge_vlan_info vinfo;
		u8 wifi_vp = 0;
		bool wifi_wan = false;

		if ((!snap.vlan_filtered ||
		     (!br_vlan_get_info_rcu(dev, br_vid, &vinfo) &&
		      (vinfo.flags & (BRIDGE_VLAN_INFO_PVID |
				      BRIDGE_VLAN_INFO_UNTAGGED)) ==
			      (BRIDGE_VLAN_INFO_PVID |
			       BRIDGE_VLAN_INFO_UNTAGGED))) &&
		    !zx279133_wifi_dev_vport(eth, dev, &wifi_vp, &wifi_wan) &&
		    !wifi_wan &&
		    wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
		    wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
			*npu_port = wifi_vp;
			*br_bit = (u8)BIT(match_k);
			ok = true;
		}
	}
out_rcu:
	rcu_read_unlock();
	return ok;
}

bool zx279133_nppt_wifi_woe_active(struct zte_nppt *np)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;

	return eth && READ_ONCE(eth->wifi_woe_hw_active);
}

bool zx279133_nppt_wifi_sta_present(struct zte_nppt *np,
				    const struct net_device *dev,
				    const u8 *mac)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;

	return eth && zx279133_wifi_sta_present(eth, dev, mac);
}

bool zx279133_nppt_wifi_sta_on_vport(struct zte_nppt *np,
				     u16 vport, const u8 *mac)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;

	return eth && zx279133_wifi_sta_on_vport(eth, vport, mac);
}

void zx279133_nppt_wifi_note_sta_active(struct zte_nppt *np, const u8 *mac)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;

	if (eth)
		zx279133_wifi_note_sta_active(eth, mac);
}

unsigned int zx279133_nppt_wifi_sta_snapshot(struct zte_nppt *np,
					     struct zx279133_wifi_sta_snap *out,
					     unsigned int max_entries)
{
	struct zx279133_eth *eth = np ? READ_ONCE(np->eth) : NULL;

	return eth ? zx279133_wifi_sta_snapshot(eth, out, max_entries) : 0U;
}

void zx279133_nppt_queue_topology_sync(struct zte_nppt *np)
{
	if (!np || !np->hosts)
		return;
	zx279133_hosts_queue_sync_ext(np->hosts);
}

void zx279133_nppt_queue_l2_fdb_sync(struct zte_nppt *np)
{
	if (!np || !np->hosts)
		return;
	zx279133_hosts_queue_l2_sync_ext(np->hosts);
}

/*
 * Must be called under rcu_read_lock(). Returns true when (br_dev, br_vid)
 * belongs to a pure L2 bridge domain (either hardware-offloaded via zfp-l2b
 * or software-bridged optical domain) with zero L3 host router termination on
 * that bridge/VLAN, so FDB learn/ageing events on it never invalidate
 * unrelated L3 flowtable entries.
 */
bool zx279133_nppt_fdb_is_pure_l2br(struct zte_nppt *np,
				    struct net_device *br_dev,
				    int br_ifindex, u16 br_vid)
{
	struct zx279133_eth *eth = np ? np->eth : NULL;
	struct net_device *pon_ndev;
	unsigned int k, seq;
	bool vf, matched_slot = false, slot_l3 = true;

	if (!eth || !eth->multi_port_mode || !br_dev || br_ifindex <= 0 ||
	    !netif_is_bridge_master(br_dev))
		return false;

	vf = br_vlan_enabled(br_dev);
	if (vf && (br_vid < 1 || br_vid >= VLAN_VID_MASK))
		return false;

	do {
		matched_slot = false;
		seq = read_seqcount_begin(&eth->l2br_seq);
		for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
			const struct zx279133_l2br_slot *s = &eth->l2br_slots[k];

			if (s->active && s->br_ifindex == br_ifindex &&
			    s->br_vid == (vf ? br_vid : 0U)) {
				matched_slot = true;
				slot_l3 = s->terminates_l3;
				break;
			}
		}
	} while (read_seqcount_retry(&eth->l2br_seq, seq));
	if (matched_slot)
		return !slot_l3 &&
		       !zx279133_br_domain_terminates_l3_rcu(br_dev, br_vid, vf);

	if (!eth->has_pon_port)
		return false;
	pon_ndev = READ_ONCE(eth->pon_ndev);
	if (!pon_ndev || !netdev_has_upper_dev_all_rcu(pon_ndev, br_dev))
		return false;
	if (zx279133_br_domain_terminates_l3_rcu(br_dev, br_vid, vf))
		return false;
	if (!vf)
		return true;

	{
		struct bridge_vlan_info vinfo;
		struct net_device *sl;

		if (netdev_master_upper_dev_get_rcu(pon_ndev) == br_dev &&
		    !br_vlan_get_info_rcu(pon_ndev, br_vid, &vinfo))
			return true;
		for_each_netdev_rcu(&init_net, sl) {
			if (!is_vlan_dev(sl) ||
			    vlan_dev_real_dev(sl) != pon_ndev ||
			    netdev_master_upper_dev_get_rcu(sl) != br_dev)
				continue;
			if (!br_vlan_get_info_rcu(sl, br_vid, &vinfo))
				return true;
		}
	}
	return false;
}

void zx279133_nppt_l2br_observe_skb(struct zx279133_eth *eth,
				    struct net_device *dev,
				    const struct sk_buff *skb)
{
	struct zte_nppt *np = eth ? READ_ONCE(eth->flow_offload) : NULL;
	struct net_device *pon_ndev, *dev_base = NULL;
	unsigned long now = jiffies ?: 1UL;
	const struct ethhdr *eh;
	const u8 *addrs[2];
	unsigned int k, a, seq;
	bool dev_is_pon = false, dev_is_lan = false, dev_is_wifi = false;
	u8 dev_hw_port = 0, dev_wifi_vp = 0;
	bool dev_wifi_wan = false;

	if (!eth || !np || !np->hosts || !dev || !skb || !eth->multi_port_mode ||
	    !READ_ONCE(eth->l2br_active_count) ||
	    skb->len < ETH_HLEN || skb_headlen(skb) < ETH_HLEN)
		return;

	eh = (const struct ethhdr *)skb->data;
	addrs[0] = eh->h_source;
	addrs[1] = eh->h_dest;

	rcu_read_lock();
	pon_ndev = eth->has_pon_port ? READ_ONCE(eth->pon_ndev) : NULL;
	if (pon_ndev && dev == pon_ndev) {
		dev_is_pon = true;
	} else if (!zx279133_multi_dev_hw_port(eth, dev, &dev_hw_port,
					       &dev_base) &&
		   dev == dev_base && dev_hw_port >= 1 && dev_hw_port <= 6) {
		dev_is_lan = true;
	} else if (READ_ONCE(eth->wifi_woe_hw_active) && !is_vlan_dev(dev) &&
		   !zx279133_wifi_dev_vport(eth, dev, &dev_wifi_vp,
					    &dev_wifi_wan) &&
		   !dev_wifi_wan &&
		   dev_wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
		   dev_wifi_vp <= ZX279133_WIFI_VPORT_MAX) {
		dev_is_wifi = true;
	} else {
		rcu_read_unlock();
		return;
	}

	for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
		struct zx279133_l2br_slot snap;
		struct net_device *br_dev;
		bool active;

		do {
			seq = read_seqcount_begin(&eth->l2br_seq);
			active = eth->l2br_slots[k].active;
			if (active)
				snap = eth->l2br_slots[k];
		} while (read_seqcount_retry(&eth->l2br_seq, seq));
		if (!active || snap.br_ifindex <= 0)
			continue;
		if (dev_is_pon && !snap.has_pon)
			continue;
		if (dev_is_wifi && !snap.has_wifi)
			continue;
		if (!dev_is_pon && !dev_is_wifi &&
		    (!dev_is_lan || !(snap.lan_port_mask & BIT(dev_hw_port))))
			continue;

		br_dev = dev_get_by_index_rcu(&init_net, snap.br_ifindex);
		if (!br_dev || !netif_running(br_dev))
			continue;

		for (a = 0; a < ARRAY_SIZE(addrs); a++) {
			struct zx279133_l2br_obs_ent *ent;
			struct net_device *port_dev, *base_dev = NULL;
			unsigned long st;
			bool valid_port = false;
			u8 hw_port = 0;
			u64 k64;

			if (!is_valid_ether_addr(addrs[a]))
				continue;

			k64 = ether_addr_to_u64(addrs[a]) |
			      ((u64)(dev->ifindex & 0x3fffU) << 48) |
			      ((u64)(k & 3U) << 62);
			ent = &eth->l2br_obs_cache[hash_64(k64, 6)];
			st = READ_ONCE(ent->stamp);
			smp_rmb();
			if (st && READ_ONCE(ent->key) == k64 &&
			    READ_ONCE(ent->stamp) == st &&
			    time_before(now, st + HZ))
				continue;

			port_dev = zx279133_br_fdb_find_port_rcu(br_dev,
								 addrs[a],
								 snap.br_vid);
			if (!port_dev || !netif_running(port_dev) ||
			    !netif_carrier_ok(port_dev) ||
			    br_port_flag_is_set(port_dev, BR_ISOLATED) ||
			    !br_port_flag_is_set(port_dev, BR_LEARNING))
				continue;
			if (snap.has_pon &&
			    port_dev->ifindex == snap.pon_ifindex) {
				valid_port = pon_ndev &&
					     netif_running(pon_ndev) &&
					     netif_carrier_ok(pon_ndev);
			} else if (!is_vlan_dev(port_dev)) {
				struct bridge_vlan_info vinfo;
				u8 wifi_vp = 0;
				bool wifi_wan = false;

				valid_port = (!zx279133_multi_dev_hw_port(
						      eth, port_dev, &hw_port,
						      &base_dev) &&
					      port_dev == base_dev &&
					      hw_port < ARRAY_SIZE(snap.lan_subif_idx) &&
					      !snap.lan_subif_idx[hw_port] &&
					      (snap.lan_port_mask & BIT(hw_port))) ||
					     (snap.has_wifi &&
					      READ_ONCE(eth->wifi_woe_hw_active) &&
					      (!snap.vlan_filtered ||
					       (!br_vlan_get_info_rcu(
							port_dev, snap.br_vid,
							&vinfo) &&
						(vinfo.flags &
						 (BRIDGE_VLAN_INFO_PVID |
						  BRIDGE_VLAN_INFO_UNTAGGED)) ==
							(BRIDGE_VLAN_INFO_PVID |
							 BRIDGE_VLAN_INFO_UNTAGGED))) &&
					      !zx279133_wifi_dev_vport(
						      eth, port_dev, &wifi_vp,
						      &wifi_wan) &&
					      !wifi_wan &&
					      wifi_vp >= ZX279133_WIFI_VPORT_BASE &&
					      wifi_vp <= ZX279133_WIFI_VPORT_MAX);
			} else {
				struct net_device *real_dev =
					vlan_dev_real_dev(port_dev);

				valid_port = real_dev &&
					     netif_running(real_dev) &&
					     netif_carrier_ok(real_dev) &&
					     !zx279133_multi_dev_hw_port(
						     eth, real_dev, &hw_port,
						     &base_dev) &&
					     real_dev == base_dev &&
					     hw_port < ARRAY_SIZE(snap.lan_subif_idx) &&
					     (snap.lan_tag_mask & BIT(hw_port)) &&
					     snap.lan_subif_idx[hw_port] ==
						     port_dev->ifindex;
			}
			if (valid_port) {
				zx279133_hosts_observe_l2br_mac(
					np->hosts, snap.br_ifindex,
					port_dev->ifindex, snap.br_vid,
					(u8)BIT(k), addrs[a]);
				if (READ_ONCE(ent->key) == k64) {
					WRITE_ONCE(ent->stamp, now);
				} else {
					WRITE_ONCE(ent->stamp, 0UL);
					smp_wmb();
					WRITE_ONCE(ent->key, k64);
					smp_wmb();
					WRITE_ONCE(ent->stamp, now);
				}
			}
		}
	}
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(zx279133_nppt_l2br_observe_skb);

void zx279133_nppt_l2br_fdb_stats(struct zx279133_eth *eth,
				  u16 *cache_used, u16 *hw_programmed,
				  u16 slot_learned[ZX279133_MAX_L2_PON_BRIDGES],
				  u16 slot_hw[ZX279133_MAX_L2_PON_BRIDGES])
{
	struct zte_nppt *np = eth ? eth->flow_offload : NULL;
	int br_ifidx[ZX279133_MAX_L2_PON_BRIDGES] = {};
	u16 br_vids[ZX279133_MAX_L2_PON_BRIDGES] = {};
	bool active[ZX279133_MAX_L2_PON_BRIDGES] = {};
	unsigned int k;

	if (slot_learned)
		memset(slot_learned, 0,
		       sizeof(u16) * ZX279133_MAX_L2_PON_BRIDGES);
	if (slot_hw)
		memset(slot_hw, 0, sizeof(u16) * ZX279133_MAX_L2_PON_BRIDGES);
	if (cache_used)
		*cache_used = 0;
	if (hw_programmed)
		*hw_programmed = 0;
	if (!eth || !np || !np->hosts)
		return;

	lockdep_assert_held(&eth->datapath_lock);
	for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
		active[k] = eth->l2br_slots[k].active;
		br_ifidx[k] = eth->l2br_slots[k].br_ifindex;
		br_vids[k] = eth->l2br_slots[k].br_vid;
	}
	zx279133_hosts_l2br_stats(np->hosts, br_ifidx, br_vids, active,
				  cache_used, hw_programmed,
				  slot_learned, slot_hw);
}
EXPORT_SYMBOL_GPL(zx279133_nppt_l2br_fdb_stats);

/* SDT0 leases are supplier-owned. No FFE table or background worker. */
static struct zte_nppt_vlan *zte_nppt_vlan_find(struct zte_nppt *np, u16 vid)
{
	struct zte_nppt_vlan *v;

	list_for_each_entry(v, &np->vlans, node)
		if (v->vid == vid)
			return v;
	return NULL;
}

struct zte_nppt_vlan *zte_nppt_vlan_get(struct zte_nppt *np, u16 vid)
{
	/* Board VID0 words observed and packet-tested in R12/R16. */
	static const struct zte_nppt_vlan_row board = {
		.words = { 4290772992U, 65535, 4294967295U, 16383 },
	};
	struct zte_nppt_vlan_row base, check;
	struct zte_nppt_vlan *v;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ERR_PTR(ret);
	if (!np->eth->vid_key_active || !vid || vid >= 4095)
		return ERR_PTR(-EOPNOTSUPP);
	if (np->vlan_config_uncertain)
		return ERR_PTR(-EUCLEAN);
	v = zte_nppt_vlan_find(np, vid);
	if (v) {
		if (v->poisoned || v->users == U32_MAX)
			return ERR_PTR(-EBUSY);
		v->users++;
		np->vlan_users++;
		return v;
	}
	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v)
		return ERR_PTR(-ENOMEM);
	v->vid = vid;
	ret = zx279133_native_vlan_get(np->eth, 0, &base);
	if (ret)
		goto fail;
	if (memcmp(&base, &board, sizeof(base))) {
		ret = -ESTALE;
		goto fail;
	}
	ret = zx279133_native_vlan_get(np->eth, vid, &v->original);
	if (ret)
		goto fail;
	/* A configured CPU admission row is owned by this same supplier. */
	if (test_bit(vid, np->configured_vlans)) {
		if (memcmp(&v->original, &base, sizeof(base))) {
			ret = -ESTALE;
			goto fail;
		}
		v->original = np->vlan_originals[vid];
		v->programmed = base;
		goto acquired;
	}
	/* Do not adopt or overwrite a row configured by another consumer. */
	if (memchr_inv(&v->original, 0, sizeof(v->original))) {
		ret = -EBUSY;
		goto fail;
	}
	v->programmed = base;
	ret = zx279133_native_vlan_set(np->eth, vid, &v->programmed);
	if (!ret) {
		ret = zx279133_native_vlan_get(np->eth, vid, &check);
		if (!ret && memcmp(&check, &v->programmed, sizeof(check)))
			ret = -EIO;
	}
	if (ret) {
		/* A failed write may be partial; quarantine a failed compensation. */
		if (zx279133_native_vlan_set(np->eth, vid, &v->original) ||
		    zx279133_native_vlan_get(np->eth, vid, &check) ||
		    memcmp(&check, &v->original, sizeof(check))) {
			v->poisoned = true;
			np->vlan_rows++;
			np->vlan_uncertain++;
			list_add_tail(&v->node, &np->vlans);
			return ERR_PTR(-EIO);
		}
		goto fail;
	}
acquired:
	v->users = 1;
	np->vlan_rows++;
	np->vlan_users++;
	list_add_tail(&v->node, &np->vlans);
	return v;
fail:
	kfree(v);
	return ERR_PTR(ret);
}
EXPORT_SYMBOL_GPL(zte_nppt_vlan_get);

int zte_nppt_vlan_put(struct zte_nppt *np, struct zte_nppt_vlan *v)
{
	struct zte_nppt_vlan_row check;
	int ret;

	if (!v)
		return 0;
	if (zte_nppt_vlan_find(np, v->vid) != v)
		return -EINVAL;
	if (!v->users)
		return -EIO;
	if (v->users > 1) {
		v->users--;
		np->vlan_users--;
		return 0;
	}
	/* Removing the last flow must not remove the first-packet admission. */
	if (test_bit(v->vid, np->configured_vlans))
		goto released;
	ret = zte_nppt_native_ready(np);
	if (ret)
		goto uncertain;
	ret = zx279133_native_vlan_get(np->eth, v->vid, &check);
	if (ret)
		goto uncertain;
	/* Preserve unknown external changes; never blindly zero a changed row. */
	if (memcmp(&check, &v->programmed, sizeof(check)) &&
	    memcmp(&check, &v->original, sizeof(check))) {
		ret = -ESTALE;
		goto uncertain;
	}
	ret = zx279133_native_vlan_set(np->eth, v->vid, &v->original);
	if (ret)
		goto uncertain;
	ret = zx279133_native_vlan_get(np->eth, v->vid, &check);
	if (ret || memcmp(&check, &v->original, sizeof(check))) {
		ret = ret ?: -EIO;
		goto uncertain;
	}
released:
	if (v->poisoned)
		np->vlan_uncertain--;
	list_del(&v->node);
	np->vlan_rows--;
	np->vlan_users--;
	kfree(v);
	return 0;
uncertain:
	/* Do not lend a row again after a failed/partial last-user restore. */
	if (!v->poisoned) {
		v->poisoned = true;
		np->vlan_uncertain++;
	}
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_vlan_put);

void zte_nppt_vlan_abandon(struct zte_nppt *np, struct zte_nppt_vlan *v)
{
	/* Failed install cleanup has no flow cookie; supplier retains ownership. */
	if (v && zte_nppt_vlan_find(np, v->vid) == v) {
		np->vlan_users -= v->users;
		if (!v->poisoned)
			np->vlan_uncertain++;
		v->users = 0;
		v->poisoned = true;
	}
}
EXPORT_SYMBOL_GPL(zte_nppt_vlan_abandon);

int zte_nppt_native_vlan_get(struct zte_nppt *np,
			     u16 vid, struct zte_nppt_vlan_row *row)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_vlan_get(np->eth, vid, row);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_vlan_get);

int zte_nppt_native_vlan_set(struct zte_nppt *np,
			     u16 vid, const struct zte_nppt_vlan_row *row)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (vid >= VLAN_N_VID)
		return -EINVAL;
	if (zte_nppt_vlan_find(np, vid) || test_bit(vid, np->configured_vlans))
		return -EBUSY;
	return zx279133_native_vlan_set(np->eth, vid, row);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_vlan_set);

int zte_nppt_native_vlan_mode_get(struct zte_nppt *np,
				  u16 vid, u8 port, u8 *mode)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_vlan_mode_get(np->eth, vid, port, mode);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_vlan_mode_get);

int zte_nppt_native_vlan_mode_set(struct zte_nppt *np,
				  u16 vid, u8 port, u8 mode)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (zte_nppt_vlan_find(np, vid))
		return -EBUSY;
	return zx279133_native_vlan_mode_set(np->eth, vid, port, mode);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_vlan_mode_set);

int zte_nppt_native_pvid_get(struct zte_nppt *np,
			     u8 mem, u16 *vid, u8 *prio)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_pvid_get(np->eth, mem, vid, prio);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_pvid_get);

int zte_nppt_native_pvid_set(struct zte_nppt *np,
			     u8 mem, u16 vid, u8 prio)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_pvid_set(np->eth, mem, vid, prio);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_pvid_set);

int zte_nppt_native_invlan_get(struct zte_nppt *np,
			       u8 mem, bool *enabled)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_invlan_get(np->eth, mem, enabled);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_invlan_get);

int zte_nppt_native_invlan_set(struct zte_nppt *np,
			       u8 mem, bool enabled)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_native_invlan_set(np->eth, mem, enabled);
}
EXPORT_SYMBOL_GPL(zte_nppt_native_invlan_set);

static void zx279133_collect_active_wan_ports(struct zx279133_eth *eth,
					      struct zte_npu_wan_ports_req *req)
{
	unsigned long wan_vports;
	struct net_device *ndev;
	u16 vid;

	req->active_count = 0;
	memset(req->active_ifnames, 0, sizeof(req->active_ifnames));
	req->has_pon_port = eth->has_pon_port ? 1U : 0U;

	if (eth->multi_port_mode) {
		unsigned long wan_mask = READ_ONCE(eth->multi_wan_ports);
		u8 active_wan = zx279133_multi_active_wan_port(eth);
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		bool pon_online = pon && netif_running(pon) &&
				  netif_carrier_ok(pon);
		unsigned int pass, i;

		if (pon_online && eth->has_pon_port &&
		    (wan_mask & BIT(zx279133_pon_hw_port(eth))) &&
		    req->active_count < ZTE_NPU_WAN_MAX_PORTS)
			strscpy(req->active_ifnames[req->active_count++],
				pon->name, sizeof(req->active_ifnames[0]));
		rcu_read_lock();
		ndev = rcu_dereference(eth->usb.usb_ndev);
		if (ndev && zx279133_usb_dev_owned(eth, ndev) &&
		    !netif_is_bridge_port(ndev) &&
		    req->active_count < ZTE_NPU_WAN_MAX_PORTS)
			strscpy(req->active_ifnames[req->active_count++],
				ndev->name, sizeof(req->active_ifnames[0]));
		rcu_read_unlock();
		if (!pon_online && eth->has_pon_port &&
		    (wan_mask & BIT(zx279133_pon_hw_port(eth))) &&
		    req->active_count < ZTE_NPU_WAN_MAX_PORTS)
			strscpy(req->active_ifnames[req->active_count++],
				pon ? pon->name : "pon",
				sizeof(req->active_ifnames[0]));
		for (pass = 0; pass < 2; pass++) {
			if (eth->ndev &&
			    (wan_mask & BIT(eth->primary_hw_port)) &&
			    ((pass == 0) == (eth->primary_hw_port == active_wan)) &&
			    req->active_count < ZTE_NPU_WAN_MAX_PORTS) {
				rcu_read_lock();
				ndev = rcu_dereference(eth->companion_lan_ndev);
				strscpy(req->active_ifnames[req->active_count++],
					ndev ? ndev->name : eth->ndev->name,
					sizeof(req->active_ifnames[0]));
				rcu_read_unlock();
			}
			for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
				ndev = eth->phys_ports[i].ndev;
				if (ndev &&
				    (wan_mask & BIT(eth->phys_ports[i].hw_port)) &&
				    ((pass == 0) == (eth->phys_ports[i].hw_port == active_wan)) &&
				    req->active_count < ZTE_NPU_WAN_MAX_PORTS)
					strscpy(req->active_ifnames[req->active_count++],
						ndev->name,
						sizeof(req->active_ifnames[0]));
			}
		}
		return;
	}

	wan_vports = READ_ONCE(eth->lan_wan_vports);
	rcu_read_lock();
	for_each_netdev_rcu(&init_net, ndev) {
		if (!zx279133_flow_lan_vid(eth, ndev, &vid) &&
		    (wan_vports & BIT(vid - ZX279133_LAN_TRANSPORT_VID_MIN)) &&
		    req->active_count < ZTE_NPU_WAN_MAX_PORTS)
			strscpy(req->active_ifnames[req->active_count++],
				ndev->name, sizeof(req->active_ifnames[0]));
	}
	rcu_read_unlock();
}

static bool zx279133_wan_req_has_name(const struct zte_npu_wan_ports_req *req,
				      const char *name)
{
	u32 i;

	for (i = 0; i < req->count && i < ZTE_NPU_WAN_MAX_PORTS; i++) {
		if (!strncmp(req->ifnames[i], name, sizeof(req->ifnames[i])))
			return true;
	}
	return false;
}

static int zx279133_wan_resolve_hw_port(struct zx279133_eth *eth,
					const char *raw_name, bool wan,
					u8 *hw_port_out)
{
	struct net_device *ndev, *base_dev = NULL;
	char name[IFNAMSIZ];
	size_t nlen;
	u8 hw_port = 0;
	int ret;

	nlen = strnlen(raw_name, IFNAMSIZ);
	if (!nlen || nlen >= sizeof(name))
		return -EINVAL;
	memcpy(name, raw_name, nlen);
	name[nlen] = '\0';

	if (eth->has_pon_port) {
		char pon_name[IFNAMSIZ];
		struct net_device *pon;

		rcu_read_lock();
		pon = READ_ONCE(eth->pon_ndev);
		strscpy(pon_name, pon ? pon->name : "pon", sizeof(pon_name));
		rcu_read_unlock();

		if (!strcmp(name, pon_name)) {
			*hw_port_out = zx279133_pon_hw_port(eth);
			return 0;
		}
	}
	ndev = dev_get_by_name(&init_net, name);
	if (!ndev)
		return -ENODEV;
	ret = zx279133_multi_dev_hw_port(eth, ndev, &hw_port, &base_dev);
	if (!ret && wan && base_dev != READ_ONCE(eth->pon_ndev) &&
	    (netif_is_bridge_port(ndev) ||
	     (base_dev && netif_is_bridge_port(base_dev))))
		ret = -EBUSY;
	dev_put(ndev);
	if (ret)
		return ret == -EBUSY ? ret : -EINVAL;
	*hw_port_out = hw_port;
	return 0;
}

static int zx279133_wan_set_single_dev(struct zx279133_eth *eth,
				       const char *raw_name, bool wan)
{
	struct net_device *ndev;
	char name[IFNAMSIZ];
	size_t nlen;
	u16 vid;
	int ret;

	if (eth->multi_port_mode) {
		u8 hw_port = 0;

		nlen = strnlen(raw_name, IFNAMSIZ);
		if (!nlen || nlen >= sizeof(name))
			return -EINVAL;
		memcpy(name, raw_name, nlen);
		name[nlen] = '\0';
		ndev = dev_get_by_name(&init_net, name);
		if (ndev) {
			bool is_usb = zx279133_usb_dev_owned(eth, ndev) ||
				      (zx279133_usb_is_candidate_dev(ndev) &&
				       zx279133_usb_smac0_available(eth));
			bool bridged = netif_is_bridge_port(ndev);

			dev_put(ndev);
			if (is_usb)
				return (wan && bridged) ? -EBUSY : 0;
		}
		ret = zx279133_wan_resolve_hw_port(eth, raw_name, wan,
						   &hw_port);
		if (ret)
			return ret;
		return zx279133_multi_port_wan_set(eth, hw_port, wan);
	}

	nlen = strnlen(raw_name, IFNAMSIZ);
	if (!nlen || nlen >= sizeof(name))
		return -EINVAL;
	memcpy(name, raw_name, nlen);
	name[nlen] = '\0';

	ndev = dev_get_by_name(&init_net, name);
	if (!ndev)
		return -ENODEV;
	ret = zx279133_flow_lan_vid(eth, ndev, &vid);
	if (!ret && wan && netif_is_bridge_port(ndev))
		ret = -EBUSY;
	dev_put(ndev);
	if (ret)
		return ret == -EBUSY ? ret : -EINVAL;
	return zx279133_lan_vport_wan_set(eth, vid, wan);
}

int zte_nppt_sync_wan_ports(struct zte_nppt *np,
			    struct zte_npu_wan_ports_req *req)
{
	struct zx279133_eth *eth;
	int ret = 0;

	if (!np || !req || req->count > ZTE_NPU_WAN_MAX_PORTS)
		return -EINVAL;
	down_read(&np->eth_lock);
	mutex_lock(&np->access);
	eth = np->eth;
	if (!eth || !eth->dev) {
		mutex_unlock(&np->access);
		up_read(&np->eth_lock);
		return -ENODEV;
	}
	/*
	 * Release np->access around netdev lookup and port switching;
	 * holding np->eth_lock prevents devm teardown from running while
	 * eth and its netdevs are accessed.
	 */
	mutex_unlock(&np->access);

	switch (req->op) {
	case ZTE_NPU_WAN_OP_GET:
		break;
	case ZTE_NPU_WAN_OP_SET_ONE:
		ret = zx279133_wan_set_single_dev(eth, req->ifnames[0],
						  !!req->wan_enable);
		break;
	case ZTE_NPU_WAN_OP_SYNC:
		if (eth->multi_port_mode) {
			unsigned long new_mask = 0;
			bool saw_usb = false;
			int first_err = 0;
			unsigned int i;

			for (i = 0; i < req->count; i++) {
				struct net_device *ndev;
				u8 hw_port = 0;
				int r;

				if (strnlen(req->ifnames[i], IFNAMSIZ) == IFNAMSIZ) {
					if (!first_err)
						first_err = -EINVAL;
					continue;
				}
				ndev = dev_get_by_name(&init_net, req->ifnames[i]);
				if (ndev) {
					bool usb = zx279133_usb_dev_owned(eth, ndev) ||
						   (zx279133_usb_is_candidate_dev(ndev) &&
						    zx279133_usb_smac0_available(eth));
					bool bridged = netif_is_bridge_port(ndev);

					dev_put(ndev);
					if (usb) {
						if (bridged) {
							if (!first_err)
								first_err = -EBUSY;
						} else {
							saw_usb = true;
						}
						continue;
					}
				}

				r = zx279133_wan_resolve_hw_port(
					eth, req->ifnames[i], true, &hw_port);
				if (r) {
					if (!first_err)
						first_err = r;
					continue;
				}
				new_mask |= BIT(hw_port);
			}
			/*
			 * If every requested WAN port failed to resolve (e.g.
			 * transient -EBUSY while leaving br-lan), abort before
			 * clearing existing WAN roles so the dataplane is not
			 * dropped to an empty wan_mask.
			 */
			if (req->count > 0 && !new_mask && !saw_usb && first_err) {
				ret = first_err;
			} else {
				ret = zx279133_multi_port_wan_sync_mask(
					eth, new_mask);
				if (!ret && first_err)
					ret = first_err;
			}
		} else {
			struct {
				char name[IFNAMSIZ];
				u16 vid;
				bool bridged;
			} dsa_ports[16];
			unsigned int n = 0, i;
			struct net_device *ndev;
			u16 vid;

			rcu_read_lock();
			for_each_netdev_rcu(&init_net, ndev) {
				if (!zx279133_flow_lan_vid(eth, ndev, &vid) &&
				    n < ARRAY_SIZE(dsa_ports)) {
					strscpy(dsa_ports[n].name, ndev->name,
						sizeof(dsa_ports[n].name));
					dsa_ports[n].vid = vid;
					dsa_ports[n].bridged = netif_is_bridge_port(ndev);
					n++;
				}
			}
			rcu_read_unlock();

			for (i = 0; i < n; i++) {
				if (!zx279133_wan_req_has_name(req, dsa_ports[i].name))
					continue;
				if (dsa_ports[i].bridged) {
					if (!ret)
						ret = -EBUSY;
					continue;
				}
				{
					int r = zx279133_lan_vport_wan_set(
						eth, dsa_ports[i].vid, true);
					if (r && !ret)
						ret = r;
				}
			}
			for (i = 0; i < n; i++) {
				if (!zx279133_wan_req_has_name(req, dsa_ports[i].name)) {
					int r = zx279133_lan_vport_wan_set(
						eth, dsa_ports[i].vid, false);
					if (r && !ret)
						ret = r;
				}
			}
		}
		break;
	default:
		ret = -EINVAL;
		goto out_unlock;
	}

	mutex_lock(&np->access);
	if (np->eth) {
		req->version = ZTE_NPU_CTL_VERSION;
		zx279133_collect_active_wan_ports(np->eth, req);
	} else {
		ret = -ENODEV;
	}
	mutex_unlock(&np->access);
out_unlock:
	up_read(&np->eth_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_sync_wan_ports);

int zte_nppt_tun_op(struct zte_nppt *np, struct zte_npu_tun_op_req *req)
{
	struct zx279133_eth *eth;
	struct zx279133_tun_ctx *ctx;
	unsigned int g, start;
	u64 xmit_pkts = 0, xmit_bytes = 0, csum_valid = 0;
	u64 route_hits = 0, bypass_hits = 0, ring_drops = 0, fallbacks = 0;
	int ret = 0;

	if (!np || !req)
		return -EINVAL;
	if (req->version && req->version != ZTE_NPU_CTL_VERSION)
		return -EINVAL;

	if (req->op == ZTE_NPU_TUN_OP_SET_CMD) {
		u32 clen = req->cmd_len;
		char *kcmd;

		if (req->flags != 0U || req->reserved0 != 0U ||
		    !clen || clen > ZTE_NPU_TUN_CMD_MAX)
			return -EINVAL;
		kcmd = kmalloc(clen, GFP_KERNEL);
		if (!kcmd)
			return -ENOMEM;
		memcpy(kcmd, req->cmd, clen);

		/* Keep rtnl_lock -> np->access -> datapath_lock lock order. */
		rtnl_lock();
		mutex_lock(&np->access);
		eth = np->eth;
		if (!eth) {
			mutex_unlock(&np->access);
			rtnl_unlock();
			memzero_explicit(kcmd, clen);
			kfree(kcmd);
			return -ENODEV;
		}
		ret = zx279133_tun_apply_cmd_rtnl(eth, kcmd, clen);
		rtnl_unlock();
		memzero_explicit(kcmd, clen);
		kfree(kcmd);
		if (ret) {
			mutex_unlock(&np->access);
			return ret;
		}
	} else if (req->op == ZTE_NPU_TUN_OP_GET) {
		mutex_lock(&np->access);
		eth = np->eth;
		if (!eth) {
			mutex_unlock(&np->access);
			return -ENODEV;
		}
	} else {
		return -EINVAL;
	}

	for (g = 0; g < 2; g++) {
		struct zx279133_rx_stats *st = &eth->rx_stats[g];
		u64 p, b, c, r, y, d, f;

		do {
			start = u64_stats_fetch_begin(&st->syncp);
			p = u64_stats_read(&st->rx_tun_xmit_packets);
			b = u64_stats_read(&st->rx_tun_xmit_bytes);
			c = u64_stats_read(&st->rx_tun_csum_valid);
			r = u64_stats_read(&st->rx_tun_route_hits);
			y = u64_stats_read(&st->rx_tun_bypass_hits);
			d = u64_stats_read(&st->rx_tun_ring_drops);
			f = u64_stats_read(&st->rx_tun_fallbacks);
		} while (u64_stats_fetch_retry(&st->syncp, start));
		xmit_pkts += p;
		xmit_bytes += b;
		csum_valid += c;
		route_hits += r;
		bypass_hits += y;
		ring_drops += d;
		fallbacks += f;
	}

	mutex_lock(&eth->datapath_lock);
	rcu_read_lock();
	ctx = rcu_dereference(eth->tun_ctx);
	req->version = ZTE_NPU_CTL_VERSION;
	req->enabled = eth->tun_cfg.enabled ? 1U : 0U;
	req->active = ctx ? 1U : 0U;
	req->auto_discover = eth->tun_cfg.auto_discover ? 1U : 0U;
	req->route_fib = eth->tun_cfg.route_fib ? 1U : 0U;
	req->ppu_armed = READ_ONCE(eth->ppu_tun_ext_active) ? 1U : 0U;
	req->rss_isolated = eth->tun_rss_isolated ? 1U : 0U;
	req->esp_rss_active = READ_ONCE(eth->rx_hash_esp_active) ? 1U : 0U;
	req->dev_count = ctx ? ctx->dev_count : 0U;
	req->rx_xmit_packets = xmit_pkts;
	req->rx_xmit_bytes = xmit_bytes;
	req->rx_csum_valid = csum_valid;
	req->rx_route_hits = route_hits;
	req->rx_bypass_hits = bypass_hits;
	req->rx_ring_drops = ring_drops;
	req->rx_fallbacks = fallbacks;
	req->rx_esp_hash_packets = (u64)atomic64_read(&eth->rx_esp_hash_packets);
	rcu_read_unlock();
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_tun_op);

int zte_nppt_qos_status(struct zte_nppt *np, struct zte_npu_qos_status *st)
{
	if (!np || !st)
		return -EINVAL;
	mutex_lock(&np->access);
	if (!np->eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	mutex_lock(&np->eth->datapath_lock);
	zx279133_qos_fill_status(np->eth, st);
	mutex_unlock(&np->eth->datapath_lock);
	mutex_unlock(&np->access);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_qos_status);

int zte_nppt_qos_op(struct zte_nppt *np, const struct zte_npu_qos_op_req *req)
{
	struct zx279133_eth *eth;
	int ret;

	if (!np || !req)
		return -EINVAL;
	if (req->op == ZTE_NPU_QOS_OP_SET_FLAGS) {
		ret = 0;
		mutex_lock(&np->access);
		if (!np->eth) {
			mutex_unlock(&np->access);
			return -ENODEV;
		}
		mutex_unlock(&np->access);
		if (req->flags_mask & ZTE_NPU_QOS_F_SQM_ENABLED) {
			ret = zx279133_qos_set_enabled(
				!!(req->flags_val & ZTE_NPU_QOS_F_SQM_ENABLED));
			if (ret)
				return ret;
		}
		if (req->flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT) {
			mutex_lock(&np->access);
			eth = np->eth;
			if (!eth) {
				mutex_unlock(&np->access);
				return -ENODEV;
			}
			ret = zx279133_qos_set_split_enabled(
				eth, !!(req->flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT));
			mutex_unlock(&np->access);
		}
		return ret;
	}
	mutex_lock(&np->access);
	eth = np->eth;
	if (!eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	ret = zx279133_qos_ctl_op(eth, req);
	mutex_unlock(&np->access);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_qos_op);

static struct zx279133_eth *zx279133_wan_ports_eth(struct device *dev)
{
	struct zx279133_lan_service *service = dev_get_drvdata(dev);

	return service ? container_of(service, struct zx279133_eth,
				      lan_service) : NULL;
}

/* Cached metadata only; this read performs no register/table accesses. */
static ssize_t offload_info_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct zx279133_eth *eth = zx279133_wan_ports_eth(dev);
	struct zte_nppt_info info;
	struct zte_nppt *np;

	if (!eth || !eth->flow_offload)
		return -ENODEV;
	np = eth->flow_offload;
	mutex_lock(&np->access);
	mutex_lock(&eth->datapath_lock);
	zte_nppt_get_info(np, &info);
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	return sysfs_emit(buf,
			  "api=%u ready=%u generation=%llu capabilities=%#llx ikey_depth=%u stat_depth=%u age_depth=%u ddr_bytes=%u ppu_version_valid=%u ppu_version=%#x.%#x hardware_revision_valid=%u write_completion_verified=%u\n",
			  info.api_version, info.ready, info.generation, info.capabilities,
			  info.ikey_depth, info.stat_depth, info.age_depth, info.ddr_bytes,
			  info.ppu_version_valid, info.ppu_version_major,
			  info.ppu_version_minor, info.hardware_revision_valid,
			  info.write_completion_verified);
}
static DEVICE_ATTR_RO(offload_info);

/*
 * wan_ports: the LAN ports switched to WAN-type, by name. Writing
 * "<port> 1" switches one, "<port> 0" switches it back; userspace does it
 * for the ports its firewall puts in a WAN zone.
 */
static ssize_t wan_ports_show(struct device *dev,
			      struct device_attribute *attr, char *buf)
{
	struct zx279133_eth *eth = zx279133_wan_ports_eth(dev);
	unsigned long wan_vports;
	struct net_device *ndev;
	int n = 0;
	u16 vid;

	if (!eth)
		return -ENODEV;
	if (eth->multi_port_mode) {
		unsigned long wan_mask = READ_ONCE(eth->multi_wan_ports);
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		unsigned int i;

		if (eth->has_pon_port &&
		    (wan_mask & BIT(zx279133_pon_hw_port(eth))))
			n += sysfs_emit_at(buf, n, "%s ",
					   pon ? pon->name : "pon");
		rcu_read_lock();
		ndev = rcu_dereference(eth->usb.usb_ndev);
		if (ndev && zx279133_usb_dev_owned(eth, ndev) &&
		    !netif_is_bridge_port(ndev))
			n += sysfs_emit_at(buf, n, "%s ", ndev->name);
		rcu_read_unlock();
		if (eth->ndev && (wan_mask & BIT(eth->primary_hw_port))) {
			rcu_read_lock();
			ndev = rcu_dereference(eth->companion_lan_ndev);
			n += sysfs_emit_at(buf, n, "%s ",
					   ndev ? ndev->name : eth->ndev->name);
			rcu_read_unlock();
		}
		for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
			ndev = eth->phys_ports[i].ndev;
			if (ndev && (wan_mask & BIT(eth->phys_ports[i].hw_port)))
				n += sysfs_emit_at(buf, n, "%s ", ndev->name);
		}
		n += sysfs_emit_at(buf, n, "\n");
		return n;
	}
	wan_vports = READ_ONCE(eth->lan_wan_vports);
	rcu_read_lock();
	for_each_netdev_rcu(&init_net, ndev)
		if (!zx279133_flow_lan_vid(eth, ndev, &vid) &&
		    wan_vports & BIT(vid - ZX279133_LAN_TRANSPORT_VID_MIN))
			n += sysfs_emit_at(buf, n, "%s ", ndev->name);
	rcu_read_unlock();
	n += sysfs_emit_at(buf, n, "\n");

	return n;
}

static ssize_t wan_ports_store(struct device *dev,
			       struct device_attribute *attr,
			       const char *buf, size_t count)
{
	struct zx279133_eth *eth = zx279133_wan_ports_eth(dev);
	struct net_device *ndev;
	char name[IFNAMSIZ];
	unsigned int wan;
	int ret;
	u16 vid;

	if (!eth)
		return -ENODEV;
	if (sscanf(buf, "%15s %u", name, &wan) != 2 || wan > 1)
		return -EINVAL;
	if (eth->multi_port_mode && eth->has_pon_port) {
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		const char *pon_name = pon ? pon->name : "pon";

		if (!strcmp(name, pon_name)) {
			ret = zx279133_multi_port_wan_set(
				eth, zx279133_pon_hw_port(eth), !!wan);
			return ret ? ret : count;
		}
	}
	ndev = dev_get_by_name(&init_net, name);
	if (!ndev)
		return -ENODEV;
	if (eth->multi_port_mode) {
		struct net_device *base_dev = NULL;
		u8 hw_port = 0;

		if (zx279133_usb_dev_owned(eth, ndev) ||
		    (zx279133_usb_is_candidate_dev(ndev) &&
		     zx279133_usb_smac0_available(eth))) {
			bool bridged = netif_is_bridge_port(ndev);

			dev_put(ndev);
			return (wan && bridged) ? -EBUSY : count;
		}
		ret = zx279133_multi_dev_hw_port(eth, ndev, &hw_port, &base_dev);
		if (!ret && wan && base_dev != READ_ONCE(eth->pon_ndev) &&
		    (netif_is_bridge_port(ndev) ||
		     (base_dev && netif_is_bridge_port(base_dev))))
			ret = -EBUSY;
		dev_put(ndev);
		if (ret)
			return ret == -EBUSY ? ret : -EINVAL;
		ret = zx279133_multi_port_wan_set(eth, hw_port, !!wan);
		return ret ? ret : count;
	}
	ret = zx279133_flow_lan_vid(eth, ndev, &vid);
	/* A bridged port is a LAN port. */
	if (!ret && wan && netif_is_bridge_port(ndev))
		ret = -EBUSY;
	dev_put(ndev);
	if (ret)
		return ret == -EBUSY ? ret : -EINVAL;
	ret = zx279133_lan_vport_wan_set(eth, vid, !!wan);

	return ret ? ret : count;
}
static DEVICE_ATTR_RW(wan_ports);

static struct attribute *zx279133_wan_ports_attrs[] = {
	&dev_attr_wan_ports.attr,
	&dev_attr_offload_info.attr,
	NULL
};

static const struct attribute_group zx279133_wan_ports_group = {
	.attrs = zx279133_wan_ports_attrs,
};


static void zx279133_nppt_endpoint_cleanup(void *data)
{
	struct zte_nppt *np = data;
	struct zx279133_eth *eth = np->eth;
	int ret;

	/* Stop event producers before taking locks needed by the event worker. */
	zx279133_hosts_quiesce(np->hosts);
	down_write(&np->eth_lock);
	mutex_lock(&zte_nppt_devices_lock);
	list_del(&np->list);
	mutex_lock(&np->access);
	mutex_lock(&eth->datapath_lock);
	local_bh_disable();
	raw_write_seqcount_begin(&eth->l2br_seq);
	memset(eth->l2br_slots, 0, sizeof(eth->l2br_slots));
	WRITE_ONCE(eth->l2br_active_count, 0);
	WRITE_ONCE(eth->l2br_pon_active_count, 0);
	raw_write_seqcount_end(&eth->l2br_seq);
	local_bh_enable();
	ret = zte_nppt_detach(np);
	np->eth = NULL;
	WRITE_ONCE(eth->flow_offload, NULL);
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&np->access);
	if (ret)
		list_add_tail(&np->list, &zte_nppt_quarantined);
	mutex_unlock(&zte_nppt_devices_lock);
	up_write(&np->eth_lock);
	synchronize_rcu();
	if (!ret)
		zte_nppt_put(np);
}

int zx279133_flow_offload_init(struct zx279133_eth *eth)
{
	struct zte_nppt *np;
	struct zte_nppt *quarantined;
	int ret = 0;

	np = kzalloc(sizeof(*np), GFP_KERNEL);
	if (!np)
		return -ENOMEM;
	kref_init(&np->ref);
	INIT_LIST_HEAD(&np->vlans);
	mutex_init(&np->access);
	init_rwsem(&np->driver_lock);
	init_rwsem(&np->eth_lock);
	np->eth = eth;
	np->dev = get_device(eth->dev);
	eth->flow_offload = np;
	np->hosts = zx279133_hosts_create(np, eth->dev);
	if (IS_ERR(np->hosts)) {
		ret = PTR_ERR(np->hosts);
		np->hosts = NULL;
		goto fail;
	}
	ret = zx279133_hosts_start(np->hosts);
	if (ret)
		goto fail;
	mutex_lock(&zte_nppt_devices_lock);
	list_for_each_entry(quarantined, &zte_nppt_quarantined, list) {
		if (dev_fwnode(quarantined->dev) == dev_fwnode(eth->dev)) {
			dev_err(eth->dev, "NP requires hardware recovery after failed invalidation\n");
			ret = -EBUSY;
			goto out_unlock;
		}
	}
	if (zte_nppt_client) {
		mutex_lock(&eth->datapath_lock);
		ret = zte_nppt_attach(np, zte_nppt_client);
		mutex_unlock(&eth->datapath_lock);
		if (ret) {
			dev_warn(eth->dev, "optional flow client attach failed: %d\n", ret);
			ret = 0;
		}
	}
	if (!ret)
		list_add_tail(&np->list, &zte_nppt_devices);
out_unlock:
	mutex_unlock(&zte_nppt_devices_lock);
	if (ret) {
		zx279133_hosts_quiesce(np->hosts);
		goto fail;
	}
	/* Registered before devm_register_netdev: netdevs unbind first. */
	ret = devm_add_action_or_reset(eth->dev,
				       zx279133_nppt_endpoint_cleanup, np);
	if (ret)
		return ret;
	return devm_device_add_group(eth->dev, &zx279133_wan_ports_group);
fail:
	eth->flow_offload = NULL;
	zte_nppt_put(np);
	return ret;
}

int zte_nppt_meter_get(struct zte_nppt *np,
		       const struct zte_nppt_plcr_profile *profile,
		       const void *scope, u32 action_index,
		       struct zte_nppt_meter **meter)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (np->eth->multi_port_mode && !zx279133_qos_enabled())
		return -EOPNOTSUPP;
	if (!meter)
		return -EINVAL;
	return zx279133_meter_get(&np->meters, np->eth, profile, scope, action_index, meter);
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_get);

int zte_nppt_meter_put(struct zte_nppt *np, struct zte_nppt_meter *meter)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	return zx279133_meter_put(np->meters, np->eth, meter);
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_put);

void zte_nppt_meter_abandon(struct zte_nppt *np, struct zte_nppt_meter *meter)
{
	zx279133_meter_abandon(np->meters, meter);
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_abandon);

/* The fixed ME context window is calibrated by the author's PPU tracer.
 * Running firmware can change these words while we read: retain both PC and
 * stop observations, and never label a running observation coherent.
 */
int zte_nppt_ppu_context_get(struct zte_nppt *np, u8 me,
			    struct zte_nppt_ppu_context *context)
{
	struct zx279133_eth *eth;
	unsigned int i;
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!context || me >= 8)
		return -EINVAL;
	eth = np->eth;
	mutex_lock(&eth->np_ind_lock);
	context->firmware_crc = READ_ONCE(eth->ppu_firmware_crc32);
	context->key_rc = -ENODATA;
	context->interrupt_mask = readl(eth->pps_base + 0x90008);
	context->stopped_before = readl(eth->pps_base + 0x90004) & 0xff;
	context->pc_before = readl(eth->pps_base + 0x90100 + me * 4) & 0xffff;
	for (i = 0; i < ARRAY_SIZE(context->words); i++)
		context->words[i] = readl(eth->pps_base + 0x94400 + me * 0x400 + i * 4);
	context->pc_after = readl(eth->pps_base + 0x90100 + me * 4) & 0xffff;
	context->stopped_after = readl(eth->pps_base + 0x90004) & 0xff;
	mutex_unlock(&eth->np_ind_lock);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_ppu_context_get);

int zte_nppt_ppu_capture(struct zte_nppt *np, u16 pc, u8 *me,
			 struct zte_nppt_ppu_context *context)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!context || !me)
		return -EINVAL;
	return zx279133_ppu_capture(np->eth, pc, me, context);
}
EXPORT_SYMBOL_GPL(zte_nppt_ppu_capture);

int zte_nppt_ppu_vid_probe(struct zte_nppt *np, u8 *me,
			   struct zte_nppt_ppu_context *context)
{
	int ret = zte_nppt_native_ready(np);

	if (ret)
		return ret;
	if (!context || !me)
		return -EINVAL;
	return zx279133_ppu_vid_probe(np->eth, me, context);
}
EXPORT_SYMBOL_GPL(zte_nppt_ppu_vid_probe);


/*
 * OEM MAC policers use independent source/destination binding ranges
 * (0x414/0x814) and on multi_port_mode are serviced by zfp-acl (PC 10808..10823)
 * gated solely on SDT 1 BIT(26) (mac_global), independent of global SQM.
 */
int zte_nppt_meter_mac_get(struct zte_nppt *np,
			   const struct zte_nppt_plcr_profile *profile,
			   u8 slot, bool download, struct zte_nppt_meter **out)
{
	if (!np || !np->eth)
		return -ENODEV;
	return zx279133_meter_mac_get(&np->meters, np->eth, profile,
				      slot, download, out);
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_mac_get);

int zte_nppt_mac_global_get(struct zte_nppt *np, bool *enabled)
{
	u32 w[4];
	int ret = zx279133_native_sdt128_io(np->eth, 1, 0, w, false);

	if (!ret)
		*enabled = !!(w[3] & BIT(26));
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_mac_global_get);

int zte_nppt_mac_global_set(struct zte_nppt *np, bool enabled)
{
	u32 w[4], actual[4];
	int ret;

	if (!np || !np->eth)
		return -ENODEV;
	ret = zx279133_native_sdt128_io(np->eth, 1, 0, w, false);

	if (ret)
		return ret;
	w[3] = (w[3] & ~BIT(26)) | (enabled ? BIT(26) : 0);
	ret = zx279133_native_sdt128_io(np->eth, 1, 0, w, true);
	if (!ret)
		ret = zx279133_native_sdt128_io(np->eth, 1, 0, actual, false);
	if (!ret && memcmp(w, actual, sizeof(w)))
		ret = -EIO;
	return ret;
}
EXPORT_SYMBOL_GPL(zte_nppt_mac_global_set);

struct zte_nppt_host *zte_nppt_host_lookup_get(struct zte_nppt *np, const u8 *mac)
{
	struct zte_nppt_host *host = zx279133_host_lookup_get(np->hosts, mac);
	struct net_device *bridge, *port;
	u16 logical = 0, candidate;

	if (!IS_ERR(host) || PTR_ERR(host) != -ENOENT ||
	    (!np->eth->lan_ndev && !np->eth->multi_port_mode) ||
	    !np->eth->ndev)
		return host;
	/* A MAC policy must also exist for clients whose connections never
	 * qualify for a fast flow. Resolve the authoritative VID0 bridge FDB,
	 * restricted to this supplier's live LAN ports; never guess a port.
	 */
	rcu_read_lock();
	for_each_netdev_rcu(dev_net(np->eth->ndev), bridge) {
		u16 pvid = 0;

		if (!netif_is_bridge_master(bridge))
			continue;
		port = zx279133_br_fdb_find_port_rcu(bridge, mac, 0);
		if (!port && br_vlan_enabled(bridge)) {
			struct net_device *upper;
			struct list_head *iter;

			if (!br_vlan_get_pvid_rcu(bridge, &pvid) && pvid)
				port = zx279133_br_fdb_find_port_rcu(bridge,
								     mac, pvid);
			if (!port) {
				netdev_for_each_upper_dev_rcu(bridge, upper, iter) {
					u16 uvid;

					if (!is_vlan_dev(upper) ||
					    !netif_running(upper))
						continue;
					uvid = vlan_dev_vlan_id(upper);
					if (!uvid || uvid == pvid)
						continue;
					port = zx279133_br_fdb_find_port_rcu(
						bridge, mac, uvid);
					if (port)
						break;
				}
			}
		}
		if (!port || !netif_running(port) || !netif_carrier_ok(port))
			continue;
		if (zte_nppt_dev_port(np, port, &candidate) != ZX279133_FLOW_PORT_LAN ||
		    !zx279133_nppt_host_port_valid(np, candidate))
			continue;
		if (logical && logical != candidate) {
			logical = 0;
			break;
		}
		logical = candidate;
	}
	rcu_read_unlock();
	return logical ? zx279133_host_get(np->hosts, mac, logical) : host;
}
EXPORT_SYMBOL_GPL(zte_nppt_host_lookup_get);

int zte_nppt_host_limit(struct zte_nppt *np, struct zte_nppt_host *host,
			u8 slot, bool upload, bool download)
{
	return zx279133_host_limit(np->hosts, host, slot, upload, download);
}
EXPORT_SYMBOL_GPL(zte_nppt_host_limit);

void zte_nppt_host_watch(struct zte_nppt *np, u8 slot, const u8 *mac)
{
	zx279133_host_watch(np->hosts, slot, mac);
}
EXPORT_SYMBOL_GPL(zte_nppt_host_watch);

u32 zte_nppt_meter_flow_capacity(struct zte_nppt *np)
{
	return np && np->eth ? zx279133_meter_flow_capacity(np->eth) : 32U;
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_flow_capacity);

bool zte_nppt_sqm_enabled(struct zte_nppt *np)
{
	(void)np;
	return zx279133_qos_enabled();
}
EXPORT_SYMBOL_GPL(zte_nppt_sqm_enabled);

bool zte_nppt_qos_split_enabled(struct zte_nppt *np)
{
	(void)np;
	return zx279133_qos_split_enabled();
}
EXPORT_SYMBOL_GPL(zte_nppt_qos_split_enabled);

u8 zte_nppt_qos_default_qmask(struct zte_nppt *np)
{
	(void)np;
	return zx279133_qos_live_qmask();
}
EXPORT_SYMBOL_GPL(zte_nppt_qos_default_qmask);

u32 zte_nppt_seddr_mb(struct zte_nppt *np)
{
	return np && np->eth ? (u32)(np->eth->se_ddr_size >> 20) : 0U;
}
EXPORT_SYMBOL_GPL(zte_nppt_seddr_mb);

void zte_nppt_seddr_port_hint_set(struct zte_nppt *np, u16 dport, u8 hint)
{
	if (np && np->eth)
		zx279133_seddr_port_hint_set(np->eth, dport, hint);
}
EXPORT_SYMBOL_GPL(zte_nppt_seddr_port_hint_set);

void zte_nppt_seddr_flow_qos_sync(struct zte_nppt *np, u16 slot,
				  u8 queue, u16 plcr_id, bool valid)
{
	if (np && np->eth)
		zx279133_seddr_flow_qos_sync(np->eth, slot, queue, plcr_id, valid);
}
EXPORT_SYMBOL_GPL(zte_nppt_seddr_flow_qos_sync);

u64 zte_nppt_seddr_port_hits(struct zte_nppt *np)
{
	return np && np->eth ? atomic64_read(&np->eth->rx_sqm_port_hints) : 0ULL;
}
EXPORT_SYMBOL_GPL(zte_nppt_seddr_port_hits);

bool zte_nppt_wan_mac_admitted(struct zte_nppt *np, const u8 *mac)
{
	return np && np->eth ? zx279133_wan_mac_admitted(np->eth, mac) : false;
}
EXPORT_SYMBOL_GPL(zte_nppt_wan_mac_admitted);

int zte_nppt_mesh_roam_flush(struct zte_nppt *np,
			     struct zte_npu_mesh_roam_req *req)
{
	struct zx279133_eth *eth;
	bool all_bh;
	u32 fdb_cnt = 0;

	if (!np || !req)
		return -EINVAL;
	all_bh = !!(req->flags & ZTE_NPU_MESH_ROAM_F_ALL_BACKHAUL);
	if (!all_bh && !is_valid_ether_addr(req->sta_mac))
		return -EINVAL;

	mutex_lock(&np->access);
	eth = np->eth;
	if (!eth) {
		mutex_unlock(&np->access);
		return -ENODEV;
	}
	if (np->hosts)
		fdb_cnt += zx279133_hosts_flush_roam_mac(
			np->hosts, req->sta_mac, req->vid, all_bh);
	fdb_cnt += zx279133_wifi_roam_flush_mac(eth, req->sta_mac, all_bh);
	mutex_unlock(&np->access);
	req->flushed_fdb = fdb_cnt;
	return 0;
}
EXPORT_SYMBOL_GPL(zte_nppt_mesh_roam_flush);
