// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/capability.h>
#include <linux/clk.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/hash.h>
#include <linux/hex.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/inet.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/ip.h>
#include <linux/interrupt.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <linux/jiffies.h>
#include <linux/mfd/syscon.h>
#include <linux/mdio.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/ethtool.h>
#include <linux/of.h>
#include <linux/of_net.h>
#include <linux/of_platform.h>
#include <linux/of_reserved_mem.h>
#include <linux/pcs/pcs-xpcs.h>
#include <linux/phy/phy.h>
#include <linux/phylink.h>
#include <linux/platform_device.h>
#include <linux/pm_runtime.h>
#include <linux/regmap.h>
#include <linux/tcp.h>
#include <linux/rtnetlink.h>
#include <linux/sizes.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#include <net/dsa.h>
#include <net/dsa_zx279133_rtl8372n.h>
#include <net/page_pool/helpers.h>
#include <net/rtnetlink.h>

#include "zx279133.h"

static DEFINE_MUTEX(zx279133_sqm_list_lock);
static struct zx279133_eth *zx279133_sqm_primary_eth;

int zx279133_sqm_global_sync(bool enabled)
{
	struct zx279133_eth *eth;
	int ret = 0;

	mutex_lock(&zx279133_sqm_list_lock);
	eth = zx279133_sqm_primary_eth;
	if (eth) {
		mutex_lock(&eth->datapath_lock);
		if (eth->hardware_prepared)
			ret = zx279133_np_sqm_runtime_sync(eth, enabled);
		mutex_unlock(&eth->datapath_lock);
	}
	mutex_unlock(&zx279133_sqm_list_lock);
	return ret;
}

static void zx279133_sqm_primary_clear(void *data)
{
	struct zx279133_eth *eth = data;

	mutex_lock(&zx279133_sqm_list_lock);
	if (zx279133_sqm_primary_eth == eth)
		zx279133_sqm_primary_eth = NULL;
	mutex_unlock(&zx279133_sqm_list_lock);
}

static const char * const zx279133_clock_names[ZX279133_NUM_CLOCKS] = {
	"idm-aclk",
	"tm-aclk",
	"pclk",
	"smac-wclk",
	"woe1-wclk",
	"mac-wclk",
};

static const char * const zx279133_irq_names[ZX279133_NUM_IRQS] = {
	"nppt",
	"rx",
	"idm",
	"buffer-release",
	"local-test",
};

static void zx279133_probe_clocks_disable(void *data)
{
	struct zx279133_eth *eth = data;

	clk_bulk_disable_unprepare(ARRAY_SIZE(eth->clocks), eth->clocks);
}

static void zx279133_xpcs_destroy(void *data)
{
	xpcs_destroy(data);
}

static void zx279133_napi_del(void *data)
{
	netif_napi_del(data);
}

static void zx279133_rx_affinity_clear(void *data)
{
	struct zx279133_eth *eth = data;

	irq_update_affinity_hint(eth->irqs[1], NULL);
	irq_update_affinity_hint(eth->irqs[2], NULL);
	irq_update_affinity_hint(eth->irqs[3], NULL);
	irq_update_affinity_hint(eth->irqs[4], NULL);
}

static void zx279133_rx_page_pool_destroy(void *data)
{
	struct zx279133_eth *eth = data;

	WARN_ON(eth->rx_page_map_count);
	page_pool_destroy(eth->lan_rx_page_pool);
	page_pool_destroy(eth->rx_page_pool);
}

static void zx279133_xdp_rxq_unreg(void *data)
{
	struct zx279133_eth *eth = data;
	unsigned int i;

	if (xdp_rxq_info_is_reg(&eth->xsk_rxq))
		xdp_rxq_info_unreg(&eth->xsk_rxq);
	for (i = 0; i < ZX279133_CPU_RX_QUEUES; i++)
		if (xdp_rxq_info_is_reg(&eth->xdp_rxq[i]))
			xdp_rxq_info_unreg(&eth->xdp_rxq[i]);
}

static void zx279133_mdio_device_put(void *data)
{
	mdio_device_put(data);
}

static void zx279133_phylink_destroy(void *data)
{
	phylink_destroy(data);
}

static int zx279133_idm_cci_enable(struct zx279133_eth *eth)
{
	int ret;

	/*
	 * ZX279132 vendor plat_132.ko has no nppt_idm_cci_enable() and never
	 * writes 0x10e00078/0x10e0007c (CPU133-only IDM CCI syscon).
	 */
	if (eth->is_zx279132)
		return 0;

	ret = regmap_read(eth->idm_cci, 0, &eth->idm_cci_saved[0]);
	if (ret)
		return ret;

	ret = regmap_read(eth->idm_cci, 4, &eth->idm_cci_saved[1]);
	if (ret)
		return ret;

	ret = regmap_write(eth->idm_cci, 0, ZX279133_IDM_CCI_VALUE);
	if (ret)
		return ret;

	ret = regmap_write(eth->idm_cci, 4, ZX279133_IDM_CCI_VALUE);
	if (ret)
		regmap_write(eth->idm_cci, 0, eth->idm_cci_saved[0]);

	return ret;
}

static void zx279133_idm_cci_restore(struct zx279133_eth *eth)
{
	if (eth->is_zx279132)
		return;

	regmap_write(eth->idm_cci, 0, eth->idm_cci_saved[0]);
	regmap_write(eth->idm_cci, 4, eth->idm_cci_saved[1]);
}

int zx279133_hardware_prepare(struct zx279133_eth *eth)
{
	int ret;

	/* Do not reuse hardware after an incomplete flow/host invalidation. */
	if (zx279133_flow_offload_active(eth))
		return dev_err_probe(eth->dev, -EBUSY,
				     "uncleared flow resources require hardware recovery\n");
	if (zx279133_qos_uncertain(eth))
		return dev_err_probe(eth->dev, -EUCLEAN,
				     "unverified SSCH restoration requires recovery\n");

	ret = zx279133_idm_cci_enable(eth);
	if (ret)
		return ret;

	ret = clk_bulk_prepare_enable(ARRAY_SIZE(eth->clocks), eth->clocks);
	if (ret)
		goto err_cci_restore;

	ret = zx279133_tm_prepare(eth);
	if (ret)
		goto err_clk_disable;
	ret = zx279133_np_prepare(eth);
	if (ret)
		goto err_tm_restore;
	if (zx279133_qos_enabled()) {
		ret = zx279133_qos_resume(eth);
		if (ret)
			goto err_route_off;
	}
	ret = zx279133_vlan_runtime_prepare(eth);
	if (ret)
		goto err_route_off;
	ret = zx279133_vlan_config_replay(eth);
	if (ret)
		goto err_route_off;
	/* Admit configured VLANs before reopening the packet path. */
	zx279133_route_set(eth, true);
	zx279133_xmac_set_enabled(eth, false);

	/* A failed stop may leave the generic PHY power reference held. Retry
	 * the power-off before programming a new mode so the provider callback
	 * cannot be skipped by the following power-on.
	 */
	if (eth->serdes_powered) {
		ret = phy_power_off(eth->serdes);
		if (ret)
			goto err_route_off;
		eth->serdes_powered = false;
	}

	ret = phy_set_mode_ext(eth->serdes, PHY_MODE_ETHERNET,
			       eth->host_interface);
	if (ret)
		goto err_route_off;

	ret = phy_power_on(eth->serdes);
	if (ret)
		goto err_route_off;
	eth->serdes_powered = true;
	eth->serdes_interface = eth->host_interface;
	eth->serdes_rearm_needed = false;
	usleep_range(2000, 2500);
	eth->hardware_prepared = true;
	zx279133_wifi_hw_reprogram_locked(eth);
	if (eth->multi_port_mode) {
		int p;
		u32 val;

		mutex_lock(&eth->xmac_lock);
		val = readl(eth->base + ZX279133_GEPHY_REFCLK_REG);
		writel(val | ZX279133_GEPHY_REFCLK_25M,
		       eth->base + ZX279133_GEPHY_REFCLK_REG);
		for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
			u8 mac_idx = eth->phys_ports[p].mac_index;

			if (!READ_ONCE(eth->phys_ports[p].ndev))
				continue;
			if (eth->phys_ports[p].link_up)
				zx279133_smac_link_up(eth, mac_idx,
						      eth->phys_ports[p].speed,
						      eth->phys_ports[p].duplex);
			else
				zx279133_smac_init(eth, mac_idx);
		}
		mutex_unlock(&eth->xmac_lock);
	}
	zx279133_xmac_stats_start(eth);
	zx279133_ptp_start(eth);
	ret = zx279133_usb_on_hw_prepare_locked(eth);
	if (ret)
		dev_warn(eth->dev, "USB SMAC0 resume failed: %d\n", ret);
	if (eth->multi_port_mode)
		zx279133_wan_port_schedule_sync(eth);

	return 0;

err_route_off:
	zx279133_qos_stop(eth);
	zx279133_route_set(eth, false);
	zx279133_np_restore(eth);
err_tm_restore:
	zx279133_tm_restore(eth);
err_clk_disable:
	clk_bulk_disable_unprepare(ARRAY_SIZE(eth->clocks), eth->clocks);
err_cci_restore:
	zx279133_idm_cci_restore(eth);
	return ret;
}

void zx279133_hardware_unprepare(struct zx279133_eth *eth)
{
	int ret;

	if (!eth->hardware_prepared)
		return;

	zx279133_xmac_stats_stop(eth);
	zx279133_ptp_stop(eth);
	zx279133_xmac_set_enabled(eth, false);
	zx279133_flow_offload_flush(eth);
	zx279133_usb_on_hw_unprepare_locked(eth);
	if (READ_ONCE(eth->ppu_sqm_ext_active))
		(void)zx279133_ppu_sqm_hooks_set(eth, false);
	zx279133_qos_stop(eth);
	if (eth->xpcs_runtime_held)
		zx279133_xpcs_set_bypass(eth, false);
	ret = phy_power_off(eth->serdes);
	if (ret) {
		dev_err(eth->dev, "failed to power off SerDes: %d\n", ret);
	} else {
		eth->serdes_powered = false;
		eth->serdes_interface = PHY_INTERFACE_MODE_NA;
		eth->serdes_rearm_needed = false;
	}
	zx279133_wifi_hw_quiesce_locked(eth);
	zx279133_route_set(eth, false);
	zx279133_np_restore(eth);
	zx279133_tm_restore(eth);
	clk_bulk_disable_unprepare(ARRAY_SIZE(eth->clocks), eth->clocks);
	zx279133_idm_cci_restore(eth);
	eth->hardware_prepared = false;
}

static void zx279133_wan_port_work_fn(struct work_struct *work)
{
	struct zx279133_eth *eth = container_of(work, struct zx279133_eth,
						wan_port_work);

	if (eth->flow_offload) {
		zx279133_nppt_wan_port_sync(eth);
		return;
	}
	mutex_lock(&eth->datapath_lock);
	if (eth->multi_port_mode && eth->hardware_prepared) {
		u8 target = zx279133_multi_active_wan_port(eth);

		if (target != READ_ONCE(eth->active_global_wan_port)) {
			if (!zx279133_flow_offload_reset(eth) &&
			    !zx279133_multi_sync_port_modes(eth, target))
				zx279133_np_set_global_wan_port(eth, target);
		}
		zx279133_program_spa_uc_macs(eth);
		zx279133_tun_schedule_refresh(eth);
	}
	mutex_unlock(&eth->datapath_lock);
}

void zx279133_wan_port_schedule_sync(struct zx279133_eth *eth)
{
	if (eth && eth->multi_port_mode)
		schedule_work(&eth->wan_port_work);
}
EXPORT_SYMBOL_GPL(zx279133_wan_port_schedule_sync);

static void zx279133_rx_mode_work_cancel(void *data)
{
	struct zx279133_eth *eth = data;

	cancel_work_sync(&eth->wan_port_work);
	cancel_work_sync(&eth->rx_mode_work);
}

static void zx279133_xmac_stats_work_cancel(void *data)
{
	struct zx279133_eth *eth = data;

	cancel_delayed_work_sync(&eth->xmac_stats_work);
}

static void zx279133_idm_works_cancel(void *data)
{
	struct zx279133_eth *eth = data;

	cancel_delayed_work_sync(&eth->tx_reclaim_work);
	cancel_delayed_work_sync(&eth->rx_refill_work);
}

static struct zx279133_eth *zx279133_eth_from_dev(struct device *dev)
{
	struct zx279133_lan_service *service = dev_get_drvdata(dev);

	return service ? container_of(service, struct zx279133_eth,
				      lan_service) : NULL;
}

static bool zx279133_tun_dev_usable(const struct net_device *dev)
{
	return dev && netif_running(dev) && dev->type == ARPHRD_NONE &&
	       dev->rtnl_link_ops && !strcmp(dev->rtnl_link_ops->kind, "tun") &&
	       (READ_ONCE(dev->xdp_features) & NETDEV_XDP_ACT_NDO_XMIT) &&
	       dev->netdev_ops && dev->netdev_ops->ndo_xdp_xmit;
}

static bool zx279133_tun_auto_name_allowed(const char *name)
{
	if (!name || !name[0])
		return false;
	return !strncmp(name, "prism", 5) ||
	       !strncmp(name, "utun", 4) ||
	       !strncmp(name, "Meta", 4) ||
	       !strncmp(name, "mihomo", 6) ||
	       !strncmp(name, "clash", 5) ||
	       !strncmp(name, "sing", 4);
}

static bool zx279133_tun_ctx_has_dev(const struct zx279133_tun_ctx *ctx,
				     const struct net_device *dev)
{
	unsigned int i;

	if (!ctx || !dev)
		return false;
	if (ctx->lan_br_dev == dev)
		return true;
	for (i = 0; i < ctx->dev_count; i++) {
		if (ctx->devs[i] == dev)
			return true;
	}
	return false;
}

static int zx279133_parse_bypass_ports(const char *str,
				       struct zx279133_tun_port_range *out,
				       u8 *cnt_out)
{
	char *dup, *cur, *item;
	u8 cnt = 0;
	int ret = 0;

	if (!str || !*str || !strcmp(str, "none") || !strcmp(str, "clear")) {
		*cnt_out = 0;
		return 0;
	}

	dup = kstrdup(str, GFP_KERNEL);
	if (!dup)
		return -ENOMEM;

	cur = dup;
	while ((item = strsep(&cur, ",;"))) {
		u8 pmask = ZX279133_TUN_PROTO_BOTH;
		char *colon, *dash;
		u16 p_start, p_end;

		if (!*item)
			continue;
		if (cnt >= ZX279133_TUN_MAX_BYPASS_PORTS) {
			ret = -E2BIG;
			break;
		}
		colon = strchr(item, ':');
		if (colon) {
			*colon++ = '\0';
			if (!strcasecmp(item, "tcp"))
				pmask = ZX279133_TUN_PROTO_TCP;
			else if (!strcasecmp(item, "udp"))
				pmask = ZX279133_TUN_PROTO_UDP;
			else {
				ret = -EINVAL;
				break;
			}
			item = colon;
		}
		dash = strchr(item, '-');
		if (dash) {
			*dash++ = '\0';
			if (kstrtou16(item, 10, &p_start) ||
			    kstrtou16(dash, 10, &p_end) ||
			    !p_start || p_start > p_end) {
				ret = -EINVAL;
				break;
			}
		} else {
			if (kstrtou16(item, 10, &p_start) || !p_start) {
				ret = -EINVAL;
				break;
			}
			p_end = p_start;
		}
		out[cnt].start = p_start;
		out[cnt].end = p_end;
		out[cnt].proto_mask = pmask;
		cnt++;
	}

	kfree(dup);
	if (!ret)
		*cnt_out = cnt;
	return ret;
}

static int zx279133_parse_bypass_ips(const char *str,
				     struct zx279133_tun_ip4_cidr *out,
				     u8 *cnt_out)
{
	char *dup, *cur, *item;
	u8 cnt = 0;
	int ret = 0;

	if (!str || !*str || !strcmp(str, "none") || !strcmp(str, "clear")) {
		*cnt_out = 0;
		return 0;
	}

	dup = kstrdup(str, GFP_KERNEL);
	if (!dup)
		return -ENOMEM;

	cur = dup;
	while ((item = strsep(&cur, ",;"))) {
		const char *end = NULL;
		__be32 addr = 0, mask_be;
		u8 plen = 32;

		if (!*item)
			continue;
		if (cnt >= ZX279133_TUN_MAX_BYPASS_IPS) {
			ret = -E2BIG;
			break;
		}
		if (strchr(item, '/')) {
			if (!in4_pton(item, -1, (u8 *)&addr, '/', &end) ||
			    !end || *end != '/' ||
			    kstrtou8(end + 1, 10, &plen) || plen > 32) {
				ret = -EINVAL;
				break;
			}
		} else {
			if (!in4_pton(item, -1, (u8 *)&addr, -1, &end)) {
				ret = -EINVAL;
				break;
			}
		}
		mask_be = plen ? cpu_to_be32(~0U << (32 - plen)) : 0;
		out[cnt].net_be = addr & mask_be;
		out[cnt].mask_be = mask_be;
		out[cnt].plen = plen;
		cnt++;
	}

	kfree(dup);
	if (!ret)
		*cnt_out = cnt;
	return ret;
}

static int zx279133_parse_cidr4(const char *str, __be32 *net_be,
				__be32 *mask_be, u8 *plen_out)
{
	const char *end = NULL;
	__be32 addr = 0;
	u8 plen;

	if (!str || !in4_pton(str, -1, (u8 *)&addr, '/', &end) ||
	    !end || *end != '/')
		return -EINVAL;
	if (kstrtou8(end + 1, 10, &plen) || plen < 8 || plen > 32)
		return -EINVAL;

	*mask_be = cpu_to_be32(~0U << (32 - plen));
	*net_be = addr & *mask_be;
	*plen_out = plen;
	return 0;
}

static int zx279133_parse_cidr6(const char *str, __be64 *net_hi_be,
				__be64 *mask_hi_be, u8 *plen_out)
{
	const char *end = NULL;
	struct in6_addr addr6;
	u64 mask_host;
	u8 plen;

	if (!str || !in6_pton(str, -1, addr6.s6_addr, '/', &end) ||
	    !end || *end != '/')
		return -EINVAL;
	if (kstrtou8(end + 1, 10, &plen) || plen < 8 || plen > 64)
		return -EINVAL;

	mask_host = (plen == 64) ? ~0ULL : (~0ULL << (64 - plen));
	*mask_hi_be = cpu_to_be64(mask_host);
	*net_hi_be = get_unaligned((const __be64 *)&addr6.s6_addr[0]) &
		     *mask_hi_be;
	*plen_out = plen;
	return 0;
}

static int zx279133_tun_refresh_locked(struct zx279133_eth *eth,
				       struct net_device *dying_dev,
				       struct zx279133_tun_ctx **sync_free_out)
{
	struct net_device *devs[ZX279133_MAX_TUN_DEVS];
	struct zx279133_tun_ctx *old, *next = NULL;
	struct net_device *d;
	s8 fakeip_idx = -1;
	u8 dev_count = 0;

	lockdep_assert_held(&eth->datapath_lock);
	ASSERT_RTNL();
	if (sync_free_out)
		*sync_free_out = NULL;

	if (!eth->is_zx279132 && eth->tun_cfg.enabled) {
		if (eth->tun_cfg.tun_name[0]) {
			d = __dev_get_by_name(&init_net, eth->tun_cfg.tun_name);
			if (d && d != dying_dev && zx279133_tun_dev_usable(d)) {
				devs[dev_count] = d;
				fakeip_idx = (s8)dev_count;
				dev_count++;
			}
		}
		if (!eth->tun_cfg.tun_name[0] && eth->tun_cfg.auto_discover) {
			for_each_netdev(&init_net, d) {
				if (dev_count >= ZX279133_MAX_TUN_DEVS)
					break;
				if (d == dying_dev ||
				    !zx279133_tun_auto_name_allowed(d->name) ||
				    !zx279133_tun_dev_usable(d))
					continue;
				if (fakeip_idx >= 0 && devs[fakeip_idx] == d)
					continue;
				devs[dev_count++] = d;
			}
		}
	}

	if (dev_count > 0) {
		struct net_device *lan_dev = NULL;
		u8 i;

		next = kzalloc(sizeof(*next), GFP_KERNEL);
		if (!next)
			return -ENOMEM;

		next->ctx_id = ++eth->tun_ctx_seq ? : ++eth->tun_ctx_seq;
		next->dev_count = dev_count;
		next->fakeip_idx = fakeip_idx;
		next->route_fib = eth->tun_cfg.route_fib;
		for (i = 0; i < dev_count; i++)
			next->devs[i] = devs[i];
		next->tun_dev = devs[0];
		next->fakeip4_net_be = eth->tun_cfg.fakeip4_net_be;
		next->fakeip4_mask_be = eth->tun_cfg.fakeip4_mask_be;
		next->fakeip6_net_hi_be = eth->tun_cfg.fakeip6_net_hi_be;
		next->fakeip6_mask_hi_be = eth->tun_cfg.fakeip6_mask_hi_be;
		next->v4_plen = eth->tun_cfg.v4_plen;
		next->v6_plen = eth->tun_cfg.v6_plen;
		next->bypass_port_cnt = eth->tun_cfg.bypass_port_cnt;
		memcpy(next->bypass_ports, eth->tun_cfg.bypass_ports,
		       sizeof(next->bypass_ports));
		next->bypass_ip_cnt = eth->tun_cfg.bypass_ip_cnt;
		memcpy(next->bypass_ips, eth->tun_cfg.bypass_ips,
		       sizeof(next->bypass_ips));

		for_each_netdev(&init_net, d) {
			struct in_device *in_dev;
			const struct in_ifaddr *ifa;

			if (d == dying_dev)
				continue;
			in_dev = __in_dev_get_rtnl(d);
			if (!in_dev)
				continue;
			in_dev_for_each_ifa_rtnl(ifa, in_dev) {
				if (!ifa->ifa_local)
					continue;
				if (next->local_v4_cnt < ZX279133_TUN_MAX_LOCAL_IPS)
					next->local_v4[next->local_v4_cnt++] =
						ifa->ifa_local;
			}
		}

		if (eth->tun_cfg.lan_name[0]) {
			lan_dev = __dev_get_by_name(&init_net,
						    eth->tun_cfg.lan_name);
			if (lan_dev == dying_dev)
				lan_dev = NULL;
		}
		if (!lan_dev && eth->multi_port_mode) {
			lan_dev = __dev_get_by_name(&init_net, "br-lan");
			if (lan_dev == dying_dev)
				lan_dev = NULL;
			if (lan_dev && netif_is_bridge_master(lan_dev)) {
				struct in_device *br_indev =
					__in_dev_get_rtnl(lan_dev);

				if (!br_indev ||
				    !rtnl_dereference(br_indev->ifa_list)) {
					for_each_netdev(&init_net, d) {
						struct in_device *svi_in;

						if (d == dying_dev ||
						    !is_vlan_dev(d) ||
						    vlan_dev_vlan_proto(d) !=
							    htons(ETH_P_8021Q) ||
						    vlan_dev_real_dev(d) !=
							    lan_dev)
							continue;
						svi_in = __in_dev_get_rtnl(d);
						if (svi_in &&
						    rtnl_dereference(svi_in->ifa_list)) {
							lan_dev = d;
							break;
						}
					}
				}
			}
		}
		if (!lan_dev) {
			if (eth->lan_ndev)
				lan_dev = eth->lan_ndev;
			else if (eth->ndev && (!eth->multi_port_mode ||
				 !(READ_ONCE(eth->multi_wan_ports) &
				   BIT(eth->primary_hw_port))))
				lan_dev = eth->ndev;
		}
		if (lan_dev) {
			struct in_device *in_dev = __in_dev_get_rtnl(lan_dev);
			struct net_device *br_dev = lan_dev;
			u16 svi_vid = 0, lan_vid = 0;
			bool has_l3_gw = false;
			bool has_pon_slave = false;
			bool vf_bridge = false;

			if (is_vlan_dev(lan_dev) &&
			    vlan_dev_vlan_proto(lan_dev) ==
				    htons(ETH_P_8021Q) &&
			    vlan_dev_real_dev(lan_dev)) {
				svi_vid = vlan_dev_vlan_id(lan_dev);
				br_dev = vlan_dev_real_dev(lan_dev);
			}

			if (is_valid_ether_addr(lan_dev->dev_addr)) {
				ether_addr_copy(next->lan_gw_mac,
						lan_dev->dev_addr);
				next->has_lan_gw_mac = true;
			}
			if (in_dev) {
				const struct in_ifaddr *ifa =
					rtnl_dereference(in_dev->ifa_list);

				if (ifa) {
					has_l3_gw = true;
					next->lan_mask_be = ifa->ifa_mask;
					next->lan_net_be = ifa->ifa_local &
							   ifa->ifa_mask;
				}
			}
			if (netif_is_bridge_master(br_dev) &&
			    br_vlan_enabled(br_dev)) {
				struct bridge_vlan_info bvinfo;

				vf_bridge = true;
				if (svi_vid > 0) {
					lan_vid = svi_vid;
				} else if (!br_vlan_get_pvid(br_dev, &lan_vid) &&
					   lan_vid > 0 &&
					   br_vlan_get_info(br_dev, lan_vid,
							    &bvinfo)) {
					lan_vid = 0;
				}
			}
			if (netif_is_bridge_master(br_dev) &&
			    br_dev != dying_dev) {
				next->lan_br_dev = br_dev;
				next->lan_vid = vf_bridge ? lan_vid : 0;
			}
			if (!has_l3_gw && !svi_vid &&
			    netif_is_bridge_master(br_dev) &&
			    READ_ONCE(eth->pon_ndev) &&
			    netdev_has_upper_dev(READ_ONCE(eth->pon_ndev),
						 br_dev))
				has_pon_slave = true;
			if (eth->multi_port_mode && !has_pon_slave &&
			    !(svi_vid > 0 && !vf_bridge) &&
			    (!vf_bridge || lan_vid > 0)) {
				unsigned long wan_mask =
					READ_ONCE(eth->multi_wan_ports);
				u32 l2br_untag = 0;
				unsigned int p, k;

				for (k = 0;
				     k < ZX279133_MAX_L2_PON_BRIDGES;
				     k++) {
					if (eth->l2br_slots[k].active &&
					    eth->l2br_slots[k].has_pon)
						l2br_untag |=
							eth->l2br_slots[k].lan_untag_mask;
				}

				for (p = 0;
				     p <= ARRAY_SIZE(eth->phys_ports);
				     p++) {
					struct net_device *pndev =
						(p == 0) ? eth->ndev :
						READ_ONCE(eth->phys_ports[p - 1].ndev);
					u8 hwp = (p == 0) ?
						eth->primary_hw_port :
						eth->phys_ports[p - 1].hw_port;

					if (!pndev || pndev == dying_dev ||
					    hwp >= 32 ||
					    (wan_mask & BIT(hwp)) ||
					    (l2br_untag & BIT(hwp)))
						continue;
					if (pndev != br_dev &&
					    netdev_master_upper_dev_get(pndev) !=
						    br_dev)
						continue;
					if (vf_bridge && pndev != br_dev) {
						struct bridge_vlan_info pvinfo;
						u16 port_pvid = 0;

						if (br_vlan_get_pvid(pndev,
								     &port_pvid) ||
						    port_pvid != lan_vid ||
						    br_vlan_get_info(pndev,
								     lan_vid,
								     &pvinfo) ||
						    !(pvinfo.flags &
						      BRIDGE_VLAN_INFO_UNTAGGED))
							continue;
					}
					next->lan_port_mask |= BIT_ULL(hwp);
				}
			} else if (!eth->multi_port_mode && !has_pon_slave &&
				   !(svi_vid > 0 && !vf_bridge) &&
				   (!vf_bridge || lan_vid > 0)) {
				if (lan_dev == eth->lan_ndev && !vf_bridge) {
					next->dsa_vport_mask =
						GENMASK(ZX279133_LAN_TRANSPORT_VID_MAX -
							ZX279133_LAN_TRANSPORT_VID_MIN,
							0) &
						~eth->lan_wan_vports;
				} else {
#if IS_REACHABLE(CONFIG_NET_DSA)
					for_each_netdev(&init_net, d) {
						struct dsa_port *dp;
						u16 vid;

						if (d == dying_dev)
							continue;
						if (d != br_dev &&
						    netdev_master_upper_dev_get(d) !=
							    br_dev)
							continue;
						dp = dsa_port_from_netdev(d);
					if (IS_ERR(dp) ||
						    dsa_port_to_conduit(dp) !=
							    eth->lan_ndev ||
						    dp->index <
							    ZX279133_RTL8372N_USER_PORT_MIN ||
						    dp->index >
							    ZX279133_RTL8372N_USER_PORT_MAX)
							continue;
						if (vf_bridge && d != br_dev) {
							struct bridge_vlan_info pvinfo;
							u16 port_pvid = 0;

							if (br_vlan_get_pvid(d,
									     &port_pvid) ||
							    port_pvid != lan_vid ||
							    br_vlan_get_info(d,
									     lan_vid,
									     &pvinfo) ||
							    !(pvinfo.flags &
							      BRIDGE_VLAN_INFO_UNTAGGED))
								continue;
						}
						vid = ZX279133_RTL8372N_TRANSPORT_VID_BASE +
						      dp->index;
						if (vid >= ZX279133_LAN_TRANSPORT_VID_MIN &&
						    vid <= ZX279133_LAN_TRANSPORT_VID_MAX &&
						    !test_bit(vid -
							      ZX279133_LAN_TRANSPORT_VID_MIN,
							      &eth->lan_wan_vports))
							next->dsa_vport_mask |=
								BIT(vid -
								    ZX279133_LAN_TRANSPORT_VID_MIN);
					}
#else
					if (!vf_bridge)
						next->dsa_vport_mask =
							GENMASK(ZX279133_LAN_TRANSPORT_VID_MAX -
								ZX279133_LAN_TRANSPORT_VID_MIN,
								0);
#endif
				}
			}
			if (!has_pon_slave && !(svi_vid > 0 && !vf_bridge) &&
			    (!vf_bridge || lan_vid > 0)) {
				for_each_netdev(&init_net, d) {
					u8 wifi_vp = 0;

					if (d == dying_dev ||
					    !zx279133_wifi_dev_tun_lan_vport(
						    eth, d, &wifi_vp))
						continue;
					if (d != br_dev &&
					    netdev_master_upper_dev_get(d) !=
						    br_dev)
						continue;
					if (vf_bridge && d != br_dev) {
						struct bridge_vlan_info pvinfo;
						u16 port_pvid = 0;

						if (br_vlan_get_pvid(d,
								     &port_pvid) ||
						    port_pvid != lan_vid ||
						    br_vlan_get_info(d,
								     lan_vid,
								     &pvinfo) ||
						    !(pvinfo.flags &
						      BRIDGE_VLAN_INFO_UNTAGGED))
							continue;
					}
					next->lan_port_mask |= BIT_ULL(wifi_vp);
				}
			}
		}
	}

	old = rcu_replace_pointer(eth->tun_ctx, next,
				  lockdep_rtnl_is_held());
	(void)zx279133_np_tun_runtime_sync(eth);
	if (old) {
		if (sync_free_out)
			*sync_free_out = old;
		else
			kfree_rcu(old, rcu);
	}
	return 0;
}

static bool zx279133_netdev_is_owned_port_or_bridge(const struct zx279133_eth *eth,
						    struct net_device *dev)
{
	struct net_device *base = dev;
	unsigned int i, depth;

	if (!eth || !dev)
		return false;
	if (netif_is_bridge_master(dev))
		return true;
	for (depth = 0; base && is_vlan_dev(base) && depth < 4; depth++)
		base = vlan_dev_real_dev(base);
	if (!base)
		return false;
	if (netif_is_bridge_master(base))
		return true;
	if (base == eth->ndev || base == eth->lan_ndev ||
	    base == READ_ONCE(eth->pon_ndev) ||
	    zx279133_usb_dev_owned(eth, base))
		return true;
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
		if (READ_ONCE(eth->phys_ports[i].ndev) == base)
			return true;
	}
	if (zx279133_wifi_dev_owned(eth, base))
		return true;
#if IS_REACHABLE(CONFIG_NET_DSA)
	if (!eth->multi_port_mode && eth->lan_ndev) {
		struct dsa_port *dp = dsa_port_from_netdev(base);

		if (!IS_ERR(dp) && dsa_port_to_conduit(dp) == eth->lan_ndev)
			return true;
	}
#endif
	return false;
}

static int zx279133_tun_netdev_event(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct zx279133_eth *eth =
		container_of(nb, struct zx279133_eth, tun_netdev_nb);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct zx279133_tun_ctx *sync_old = NULL;
	struct zx279133_tun_ctx *cur;
	struct net_device *dying = NULL;
	bool was_bound, owned_topo, relevant;

	if (!dev || !net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	switch (event) {
	case NETDEV_UP:
	case NETDEV_CHANGE:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEUPPER:
	case NETDEV_FEAT_CHANGE:
	case NETDEV_CHANGEMTU:
	case NETDEV_CHANGENAME:
		break;
	case NETDEV_POST_TYPE_CHANGE:
		if (!zx279133_tun_dev_usable(dev))
			dying = dev;
		break;
	case NETDEV_GOING_DOWN:
	case NETDEV_DOWN:
	case NETDEV_UNREGISTER:
		dying = dev;
		break;
	default:
		return NOTIFY_DONE;
	}

	mutex_lock(&eth->datapath_lock);
	owned_topo = zx279133_netdev_is_owned_port_or_bridge(eth, dev);
	if (eth->hardware_prepared &&
	    (owned_topo || event == NETDEV_CHANGEUPPER) &&
	    (event == NETDEV_CHANGEUPPER || event == NETDEV_CHANGEADDR ||
	     event == NETDEV_UP || event == NETDEV_DOWN ||
	     event == NETDEV_GOING_DOWN || event == NETDEV_UNREGISTER))
		zx279133_program_spa_uc_macs(eth);

	if (eth->multi_port_mode && eth->has_pon_port &&
	    dev == READ_ONCE(eth->pon_ndev) &&
	    (event == NETDEV_UP || event == NETDEV_DOWN ||
	     event == NETDEV_GOING_DOWN || event == NETDEV_CHANGE))
		zx279133_wan_port_schedule_sync(eth);

	cur = rcu_dereference_protected(eth->tun_ctx,
					lockdep_rtnl_is_held());
	was_bound = zx279133_tun_ctx_has_dev(cur, dev);
	relevant = was_bound ||
		   (eth->tun_cfg.enabled &&
		    (owned_topo || event == NETDEV_CHANGEUPPER ||
		     (!eth->tun_cfg.tun_name[0] &&
		      eth->tun_cfg.auto_discover &&
		      dev->type == ARPHRD_NONE &&
		      zx279133_tun_auto_name_allowed(dev->name)) ||
		     (eth->tun_cfg.tun_name[0] &&
		      !strcmp(dev->name, eth->tun_cfg.tun_name)) ||
		     (eth->tun_cfg.lan_name[0] &&
		      !strcmp(dev->name, eth->tun_cfg.lan_name))));
	if (relevant)
		(void)zx279133_tun_refresh_locked(
			eth, dying,
			(dying && was_bound) ? &sync_old : NULL);
	mutex_unlock(&eth->datapath_lock);

	if (sync_old) {
		synchronize_rcu();
		kfree(sync_old);
	}
	return NOTIFY_DONE;
}

static int zx279133_tun_inetaddr_event(struct notifier_block *nb,
				       unsigned long event, void *ptr)
{
	struct zx279133_eth *eth =
		container_of(nb, struct zx279133_eth, tun_inetaddr_nb);
	struct in_ifaddr *ifa = ptr;
	struct net_device *dev = ifa && ifa->ifa_dev ? ifa->ifa_dev->dev : NULL;

	if (!dev || !net_eq(dev_net(dev), &init_net) || !rtnl_is_locked())
		return NOTIFY_DONE;
	if (event != NETDEV_UP && event != NETDEV_DOWN)
		return NOTIFY_DONE;
	if (!READ_ONCE(eth->tun_cfg.enabled))
		return NOTIFY_DONE;

	mutex_lock(&eth->datapath_lock);
	if (eth->tun_cfg.enabled)
		(void)zx279133_tun_refresh_locked(eth, NULL, NULL);
	mutex_unlock(&eth->datapath_lock);
	return NOTIFY_DONE;
}

static void zx279133_tun_refresh_work_fn(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(work, struct zx279133_eth, tun_refresh_work);

	rtnl_lock();
	mutex_lock(&eth->datapath_lock);
	if (!eth->is_zx279132 && eth->tun_cfg.enabled)
		(void)zx279133_tun_refresh_locked(eth, NULL, NULL);
	mutex_unlock(&eth->datapath_lock);
	rtnl_unlock();
}

void zx279133_tun_schedule_refresh(struct zx279133_eth *eth)
{
	if (eth && !eth->is_zx279132 && READ_ONCE(eth->tun_cfg.enabled))
		schedule_work(&eth->tun_refresh_work);
}
EXPORT_SYMBOL_GPL(zx279133_tun_schedule_refresh);

static void zx279133_tun_cleanup(void *data)
{
	struct zx279133_eth *eth = data;
	struct zx279133_tun_ctx *old;

	unregister_inetaddr_notifier(&eth->tun_inetaddr_nb);
	unregister_netdevice_notifier(&eth->tun_netdev_nb);
	cancel_work_sync(&eth->tun_refresh_work);

	rtnl_lock();
	mutex_lock(&eth->datapath_lock);
	eth->tun_cfg.enabled = false;
	old = rcu_replace_pointer(eth->tun_ctx, NULL, true);
	if (eth->hardware_prepared)
		(void)zx279133_np_tun_runtime_sync(eth);
	mutex_unlock(&eth->datapath_lock);
	rtnl_unlock();

	if (old) {
		synchronize_rcu();
		kfree(old);
	}
}

int zx279133_tun_apply_cmd_rtnl(struct zx279133_eth *eth, const char *buf,
				size_t count)
{
	struct zx279133_tun_ctx *sync_old = NULL;
	struct zx279133_tun_cfg next_cfg;
	char *text, *cursor, *tok, *argv[16];
	unsigned int argc = 0, i;
	int ret = 0;

	ASSERT_RTNL();
	if (!eth)
		return -ENODEV;
	if (eth->is_zx279132)
		return -EOPNOTSUPP;
	if (!count || count > 512 || memchr(buf, '\0', count))
		return -EINVAL;

	text = kmemdup_nul(buf, count, GFP_KERNEL);
	if (!text)
		return -ENOMEM;

	cursor = text;
	while ((tok = strsep(&cursor, " \t\r\n"))) {
		if (!*tok)
			continue;
		if (argc == ARRAY_SIZE(argv)) {
			ret = -E2BIG;
			goto out_free;
		}
		argv[argc++] = tok;
	}
	if (!argc) {
		ret = -EINVAL;
		goto out_free;
	}

	mutex_lock(&eth->datapath_lock);
	next_cfg = eth->tun_cfg;

	if (argc == 1 &&
	    (!strcmp(argv[0], "off") || !strcmp(argv[0], "disable") ||
	     !strcmp(argv[0], "0") || !strcmp(argv[0], "enable=0"))) {
		next_cfg.enabled = false;
	} else if (argc == 1 &&
		   (!strcmp(argv[0], "on") || !strcmp(argv[0], "enable") ||
		    !strcmp(argv[0], "1"))) {
		next_cfg.enabled = true;
	} else if (strchr(argv[0], '=')) {
		for (i = 0; i < argc; i++) {
			char *val = strchr(argv[i], '=');

			if (!val) {
				ret = -EINVAL;
				goto out_unlock;
			}
			*val++ = '\0';
			if (!strcmp(argv[i], "enable")) {
				ret = kstrtobool(val, &next_cfg.enabled);
			} else if (!strcmp(argv[i], "auto")) {
				ret = kstrtobool(val, &next_cfg.auto_discover);
			} else if (!strcmp(argv[i], "route")) {
				ret = kstrtobool(val, &next_cfg.route_fib);
			} else if (!strcmp(argv[i], "dev")) {
				if (!strcmp(val, "auto") || !strcmp(val, "none"))
					next_cfg.tun_name[0] = '\0';
				else if (!dev_valid_name(val))
					ret = -EINVAL;
				else
					strscpy(next_cfg.tun_name, val, IFNAMSIZ);
			} else if (!strcmp(argv[i], "lan")) {
				if (!dev_valid_name(val))
					ret = -EINVAL;
				else
					strscpy(next_cfg.lan_name, val, IFNAMSIZ);
			} else if (!strcmp(argv[i], "fakeip4")) {
				ret = zx279133_parse_cidr4(
					val, &next_cfg.fakeip4_net_be,
					&next_cfg.fakeip4_mask_be,
					&next_cfg.v4_plen);
			} else if (!strcmp(argv[i], "fakeip6")) {
				ret = zx279133_parse_cidr6(
					val, &next_cfg.fakeip6_net_hi_be,
					&next_cfg.fakeip6_mask_hi_be,
					&next_cfg.v6_plen);
			} else if (!strcmp(argv[i], "bypass_ports")) {
				ret = zx279133_parse_bypass_ports(
					val, next_cfg.bypass_ports,
					&next_cfg.bypass_port_cnt);
			} else if (!strcmp(argv[i], "bypass_ips")) {
				ret = zx279133_parse_bypass_ips(
					val, next_cfg.bypass_ips,
					&next_cfg.bypass_ip_cnt);
			} else if (!strcmp(argv[i], "mode")) {
				if (!strcmp(val, "fakeip"))
					next_cfg.route_fib = false;
				else if (!strcmp(val, "all") || !strcmp(val, "auto"))
					next_cfg.route_fib = true;
				else
					ret = -EINVAL;
			} else {
				ret = -EINVAL;
			}
			if (ret)
				goto out_unlock;
		}
		if (next_cfg.enabled && !next_cfg.tun_name[0] &&
		    !next_cfg.auto_discover) {
			ret = -EINVAL;
			goto out_unlock;
		}
	} else {
		unsigned int idx = !strcmp(argv[0], "set") ? 1U : 0U;

		if (argc <= idx || argc > idx + 4U) {
			ret = -EINVAL;
			goto out_unlock;
		}
		next_cfg.enabled = true;
		if (!strcmp(argv[idx], "auto")) {
			next_cfg.tun_name[0] = '\0';
			next_cfg.auto_discover = true;
		} else if (dev_valid_name(argv[idx])) {
			strscpy(next_cfg.tun_name, argv[idx], IFNAMSIZ);
		} else {
			ret = -EINVAL;
			goto out_unlock;
		}
		if (argc > idx + 1U) {
			ret = zx279133_parse_cidr4(argv[idx + 1U],
						   &next_cfg.fakeip4_net_be,
						   &next_cfg.fakeip4_mask_be,
						   &next_cfg.v4_plen);
			if (ret)
				goto out_unlock;
		}
		if (argc > idx + 2U) {
			ret = zx279133_parse_cidr6(argv[idx + 2U],
						   &next_cfg.fakeip6_net_hi_be,
						   &next_cfg.fakeip6_mask_hi_be,
						   &next_cfg.v6_plen);
			if (ret)
				goto out_unlock;
		}
		if (argc > idx + 3U) {
			if (!dev_valid_name(argv[idx + 3U])) {
				ret = -EINVAL;
				goto out_unlock;
			}
			strscpy(next_cfg.lan_name, argv[idx + 3U], IFNAMSIZ);
		}
	}

	eth->tun_cfg = next_cfg;
	ret = zx279133_tun_refresh_locked(eth, NULL,
					  next_cfg.enabled ? NULL : &sync_old);
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	if (sync_old) {
		synchronize_rcu();
		kfree(sync_old);
	}
out_free:
	kfree(text);
	return ret;
}

int zx279133_tun_apply_cmd(struct zx279133_eth *eth, const char *buf,
			   size_t count)
{
	int ret;

	rtnl_lock();
	ret = zx279133_tun_apply_cmd_rtnl(eth, buf, count);
	rtnl_unlock();
	return ret;
}

static ssize_t npu_esp_rss_show(struct device *dev,
				struct device_attribute *attr, char *buf)
{
	struct zx279133_eth *eth = zx279133_eth_from_dev(dev);

	if (!eth)
		return -ENODEV;

	return sysfs_emit(buf,
			  "enabled=%u active=%u ipv6=%u zfp_esp_pc=%u..%u zfp_tnl_4in6=%u zfp_tnl_rss=%u ppu_pc=%u..%u rx_esp_hash_packets=%lld\n",
			  zx279133_np_esp_rss_enabled(),
			  READ_ONCE(eth->rx_hash_esp_active),
			  READ_ONCE(eth->rx_hash_ipv6_active),
			  ZFP_ESP_PC, ZFP_ESP_PC + ZFP_ESP_WORDS - 1U,
			  READ_ONCE(eth->zfp_tnl_4in6_active) ? 1U : 0U,
			  READ_ONCE(eth->zfp_tnl_rss_active) ? 1U : 0U,
			  ZFP_ESP_PC, ZFP_ESP_PC + ZFP_ESP_WORDS - 1U,
			  (long long)atomic64_read(&eth->rx_esp_hash_packets));
}
static DEVICE_ATTR_RO(npu_esp_rss);

static ssize_t npu_tun_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct zx279133_eth *eth = zx279133_eth_from_dev(dev);
	u64 xmit_pkts = 0, xmit_bytes = 0, csum_valid = 0;
	u64 ring_drops = 0, fallbacks = 0, route_hits = 0, bypass_hits = 0;
	char devs_list[ZX279133_MAX_TUN_DEVS * (IFNAMSIZ + 1)];
	char bp_ports[192], bp_ips[256];
	struct in6_addr v6_pref = {};
	struct zx279133_tun_ctx *ctx;
	unsigned int g, start, i, off;
	ssize_t len;

	if (!eth)
		return -ENODEV;

	for (g = 0; g < 2; g++) {
		struct zx279133_rx_stats *st = &eth->rx_stats[g];
		u64 p, b, c, d, f, r, y;

		do {
			start = u64_stats_fetch_begin(&st->syncp);
			p = u64_stats_read(&st->rx_tun_xmit_packets);
			b = u64_stats_read(&st->rx_tun_xmit_bytes);
			c = u64_stats_read(&st->rx_tun_csum_valid);
			d = u64_stats_read(&st->rx_tun_ring_drops);
			f = u64_stats_read(&st->rx_tun_fallbacks);
			r = u64_stats_read(&st->rx_tun_route_hits);
			y = u64_stats_read(&st->rx_tun_bypass_hits);
		} while (u64_stats_fetch_retry(&st->syncp, start));
		xmit_pkts += p;
		xmit_bytes += b;
		csum_valid += c;
		ring_drops += d;
		fallbacks += f;
		route_hits += r;
		bypass_hits += y;
	}

	mutex_lock(&eth->datapath_lock);
	put_unaligned(eth->tun_cfg.fakeip6_net_hi_be,
		      (__be64 *)&v6_pref.s6_addr[0]);

	off = 0;
	for (i = 0; i < eth->tun_cfg.bypass_port_cnt && off + 24 < sizeof(bp_ports); i++) {
		const struct zx279133_tun_port_range *pr = &eth->tun_cfg.bypass_ports[i];
		const char *pfx = pr->proto_mask == ZX279133_TUN_PROTO_TCP ? "tcp:" :
				  pr->proto_mask == ZX279133_TUN_PROTO_UDP ? "udp:" : "";

		if (pr->start == pr->end)
			off += scnprintf(bp_ports + off, sizeof(bp_ports) - off,
					 "%s%s%u", i ? "," : "", pfx, pr->start);
		else
			off += scnprintf(bp_ports + off, sizeof(bp_ports) - off,
					 "%s%s%u-%u", i ? "," : "", pfx,
					 pr->start, pr->end);
	}
	if (!off)
		strscpy(bp_ports, "none", sizeof(bp_ports));

	off = 0;
	for (i = 0; i < eth->tun_cfg.bypass_ip_cnt && off + 24 < sizeof(bp_ips); i++) {
		const struct zx279133_tun_ip4_cidr *ic = &eth->tun_cfg.bypass_ips[i];

		off += scnprintf(bp_ips + off, sizeof(bp_ips) - off,
				 "%s%pI4/%u", i ? "," : "", &ic->net_be, ic->plen);
	}
	if (!off)
		strscpy(bp_ips, "none", sizeof(bp_ips));

	rcu_read_lock();
	ctx = rcu_dereference(eth->tun_ctx);
	off = 0;
	if (ctx && ctx->dev_count) {
		for (i = 0; i < ctx->dev_count && off + IFNAMSIZ + 2 < sizeof(devs_list); i++)
			off += scnprintf(devs_list + off, sizeof(devs_list) - off,
					 "%s%s", i ? "," : "", ctx->devs[i]->name);
	}
	if (!off)
		strscpy(devs_list, "none", sizeof(devs_list));

	len = sysfs_emit(
		buf,
		"enabled=%u active=%u auto=%u route=%u ppu_armed=%u ppu_pc=%u..%u tun_dev=%s bound_dev=%s tun_devs=%s lan_dev=%s lan_gw_mac=%pM lan_net=%pI4 lan_mask=%pI4 fakeip4=%pI4/%u fakeip6=%pI6c/%u bypass_ports=%s bypass_ips=%s rx_xmit_packets=%llu rx_xmit_bytes=%llu rx_csum_valid=%llu rx_route_hits=%llu rx_bypass_hits=%llu rx_ring_drops=%llu rx_fallbacks=%llu\n",
		eth->tun_cfg.enabled, !!ctx, eth->tun_cfg.auto_discover,
		eth->tun_cfg.route_fib, READ_ONCE(eth->ppu_tun_ext_active),
		ZFP_TUN_PC,
		ZFP_TUN_PC + ZFP_TUN_WORDS - 1U,
		eth->tun_cfg.tun_name[0] ? eth->tun_cfg.tun_name : "auto",
		(ctx && ctx->tun_dev) ? ctx->tun_dev->name : "none",
		devs_list,
		eth->tun_cfg.lan_name[0] ? eth->tun_cfg.lan_name : "br-lan",
		ctx ? ctx->lan_gw_mac : eth->ndev->dev_addr,
		ctx ? &ctx->lan_net_be : &eth->tun_cfg.fakeip4_net_be,
		ctx ? &ctx->lan_mask_be : &eth->tun_cfg.fakeip4_mask_be,
		&eth->tun_cfg.fakeip4_net_be, eth->tun_cfg.v4_plen,
		&v6_pref, eth->tun_cfg.v6_plen, bp_ports, bp_ips,
		xmit_pkts, xmit_bytes, csum_valid, route_hits, bypass_hits,
		ring_drops, fallbacks);
	rcu_read_unlock();
	mutex_unlock(&eth->datapath_lock);
	return len;
}

static ssize_t npu_tun_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct zx279133_eth *eth = zx279133_eth_from_dev(dev);
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = zx279133_tun_apply_cmd(eth, buf, count);
	return ret ?: count;
}
static DEVICE_ATTR_RW(npu_tun);

static struct attribute *zx279133_accel_attrs[] = {
	&dev_attr_npu_esp_rss.attr,
	&dev_attr_npu_tun.attr,
	NULL,
};

static const struct attribute_group zx279133_accel_group = {
	.attrs = zx279133_accel_attrs,
};

/*
 * Set the base MAC from U-Boot's "ethaddr=" boot parameter.  U-Boot passes
 * only the base address; the GE/PON registration paths derive the per-port
 * MACs from it.  Returns 0 and programs ndev->dev_addr on success, or a
 * negative errno when the parameter is absent or malformed.
 */
static int zx279133_ethaddr_from_cmdline(struct net_device *ndev)
{
	const char *p;
	u8 mac[ETH_ALEN];

	p = strstr(saved_command_line, "ethaddr=");
	if (!p)
		return -EINVAL;

	p += sizeof("ethaddr=") - 1;
	if (!mac_pton(p, mac))
		return -EINVAL;

	eth_hw_addr_set(ndev, mac);
	return 0;
}

static int zx279133_eth_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev;
	struct zx279133_eth *eth;
	struct device_node *pcs_np;
	struct device_node *bmu_np;
	struct device_node *se_hash_np;
	struct device_node *idm_np;
	struct reserved_mem *bmu_rmem;
	struct reserved_mem *se_hash_rmem;
	struct reserved_mem *idm_rmem;
	unsigned int i;
	int ret;

	ndev = devm_alloc_etherdev_mqs(dev, sizeof(*eth),
				       ZX279133_CPU_TX_QUEUES, ZX279133_CPU_RX_QUEUES);
	if (!ndev)
		return -ENOMEM;

	SET_NETDEV_DEV(ndev, dev);
	{
		const char *nppt_label = NULL;

		if (dev->of_node &&
		    !of_property_read_string(dev->of_node, "label", &nppt_label) &&
		    nppt_label && nppt_label[0] && dev_valid_name(nppt_label) &&
		    !strchr(nppt_label, '%'))
			strscpy(ndev->name, nppt_label, IFNAMSIZ);
	}
	/* Normal completion is interrupt/NAPI driven; one second keeps a lost
	 * completion interrupt below common protocol retry timeouts.
	 */
	ndev->watchdog_timeo = HZ;
	eth = netdev_priv(ndev);
	eth->dev = dev;
	eth->ndev = ndev;
	eth->is_zx279132 = of_device_is_compatible(dev->of_node,
						    "zte,zx279132-nppt");
	eth->active_global_wan_port = ZX279133_WAN_PORT_NONE;
	eth->pon_mode = 7;
	{
		struct device_node *pon_np =
			of_get_child_by_name(dev->of_node, "pon");

		eth->has_pon_port = pon_np && of_device_is_available(pon_np);
		of_node_put(pon_np);
	}

	{
		struct device_node *ge_np =
			of_get_child_by_name(dev->of_node, "ge-ports");

		if (!ge_np)
			ge_np = of_get_child_by_name(dev->of_node,
						     "sg351-ge-ports");
		if (ge_np ||
		    of_property_read_bool(dev->of_node, "zte,direct-multi-port")) {
			u32 prop_val;

			of_node_put(ge_np);
			eth->multi_port_mode = true;
			eth->primary_xmac_index = 0;
			eth->primary_hw_port = 5;
			if (!of_property_read_u32(dev->of_node,
						  "zte,primary-xmac", &prop_val))
				eth->primary_xmac_index = prop_val;
			if (!of_property_read_u32(dev->of_node,
						  "zte,primary-hw-port", &prop_val))
				eth->primary_hw_port = prop_val;
		} else {
			eth->primary_xmac_index = 1;
			eth->primary_hw_port = 6;
		}
	}
	{
		const char *woe_compat = eth->is_zx279132 ?
					 "zte,zx279132-woe" : "zte,zx279133-woe";
		const char *pcie_compat = eth->is_zx279132 ?
					  "zte,zx279132-pcie" : "zte,zx279133-pcie";
		struct device_node *woe_np =
			of_find_compatible_node(NULL, NULL, woe_compat);
		struct device_node *pcie_np;
		bool pcie_avail = false;

		for_each_compatible_node(pcie_np, NULL, pcie_compat) {
			if (of_device_is_available(pcie_np)) {
				pcie_avail = true;
				of_node_put(pcie_np);
				break;
			}
		}
		eth->has_hw_woe = woe_np && of_device_is_available(woe_np) &&
				  pcie_avail;
		of_node_put(woe_np);
	}
	eth->woe_ext_desc_32b = eth->has_hw_woe && !eth->is_zx279132 &&
		of_property_read_bool(dev->of_node, "zte,woe-ext-desc-32b");
	eth->zx201_tagging = !eth->is_zx279132 && eth->multi_port_mode &&
		eth->primary_hw_port == 5 &&
		of_property_read_bool(dev->of_node, "zte,companion-port");
	eth->companion_miniolt = eth->zx201_tagging &&
		of_property_read_bool(dev->of_node, "zte,companion-miniolt");
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++)
		zx279133_netdev_stats_init(&eth->phys_ports[i].stats);
	zx279133_netdev_stats_init(&eth->pon_stats);

	dev_info(dev, "NPU probe: begin\n");
	ndev->tstats = devm_netdev_alloc_pcpu_stats(dev,
						    struct pcpu_sw_netstats);
	if (!ndev->tstats)
		return -ENOMEM;
	zx279133_netdev_stats_init(&eth->stats);
	spin_lock_init(&eth->xmac_stats_lock);
	INIT_DELAYED_WORK(&eth->xmac_stats_work, zx279133_xmac_stats_work);
	atomic64_set(&eth->rx_irq_count, 0);
	atomic64_set(&eth->idm_local_irq_count, 0);
	atomic64_set(&eth->rx_refill_retry_work_runs, 0);
	atomic64_set(&eth->rx_esp_hash_packets, 0);
	strscpy(eth->tun_cfg.lan_name, "br-lan", IFNAMSIZ);
	eth->tun_cfg.fakeip4_net_be = htonl(0xc6120000U);
	eth->tun_cfg.fakeip4_mask_be = htonl(0xfffe0000U);
	eth->tun_cfg.v4_plen = 15;
	eth->tun_cfg.fakeip6_net_hi_be = cpu_to_be64(0xfc00000000000000ULL);
	eth->tun_cfg.fakeip6_mask_hi_be = cpu_to_be64(0xffffc00000000000ULL);
	eth->tun_cfg.v6_plen = 18;
	eth->tun_cfg.enabled = false;
	eth->tun_cfg.auto_discover = false;
	eth->tun_cfg.route_fib = !eth->is_zx279132;
	u64_stats_init(&eth->rx_stats[0].syncp);
	u64_stats_init(&eth->rx_stats[1].syncp);
	spin_lock_init(&eth->rx_buffer_lock);
	atomic_set(&eth->rx_poll_active, 0);
	spin_lock_init(&eth->tx_lock);
	spin_lock_init(&eth->spa_mac_lock);
	spin_lock_init(&eth->irq_lock);
	spin_lock_init(&eth->ptp_lock);
	mutex_init(&eth->ptp_cmd_lock);
	INIT_DELAYED_WORK(&eth->tx_reclaim_work,
			  zx279133_idm_tx_reclaim_work);
	INIT_DELAYED_WORK(&eth->rx_refill_work,
			  zx279133_idm_rx_refill_work);
	INIT_WORK(&eth->rx_mode_work, zx279133_rx_mode_work);
	INIT_WORK(&eth->wan_port_work, zx279133_wan_port_work_fn);
	seqcount_init(&eth->l2br_seq);
	mutex_init(&eth->xmac_lock);
	mutex_init(&eth->datapath_lock);
	mutex_init(&eth->np_ind_lock);
	spin_lock_init(&eth->gate_lock);
	mutex_init(&eth->wanid_lock);
	for (i = 0; i < ARRAY_SIZE(eth->clocks); i++)
		eth->clocks[i].id = zx279133_clock_names[i];

	ret = devm_clk_bulk_get(dev, ARRAY_SIZE(eth->clocks), eth->clocks);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get clocks\n");

	/*
	 * Module probes run after clk_disable_unused(). XPCS identification
	 * accesses the hardware before the first netdev open, so take a probe
	 * reference instead of relying on clocks left enabled by firmware.
	 * Register this before dependent resources so failed probes tear them
	 * down with the bus clocks still enabled.
	 */
	ret = clk_bulk_prepare_enable(ARRAY_SIZE(eth->clocks), eth->clocks);
	if (ret)
		return dev_err_probe(dev, ret, "failed to enable probe clocks\n");
	ret = devm_add_action_or_reset(dev, zx279133_probe_clocks_disable, eth);
	if (ret)
		return ret;

	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++) {
		eth->tx[i].slots = devm_kcalloc(dev, ZX279133_IDM_TX_DEPTH,
						sizeof(*eth->tx[i].slots),
					      GFP_KERNEL);
		if (!eth->tx[i].slots)
			return -ENOMEM;
	}

	eth->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(eth->base))
		return PTR_ERR(eth->base);
	eth->pps_base = devm_platform_ioremap_resource_byname(pdev, "pps");
	if (IS_ERR(eth->pps_base))
		return PTR_ERR(eth->pps_base);

	bmu_np = of_parse_phandle(dev->of_node, "memory-region", 0);
	if (!bmu_np)
		return dev_err_probe(dev, -EINVAL,
				     "missing BMU reserved memory\n");
	bmu_rmem = of_reserved_mem_lookup(bmu_np);
	of_node_put(bmu_np);
	if (!bmu_rmem)
		return dev_err_probe(dev, -EINVAL,
				     "invalid BMU reserved memory\n");
	if (bmu_rmem->size < ZX279133_BMU_REQUIRED_SIZE)
		return dev_err_probe(dev, -EINVAL,
				     "BMU reserved memory is too small\n");
	{
		phys_addr_t bmu_used_size;

		if (bmu_rmem->size >= ZX279133_BMU_ONU_REQUIRED_SIZE) {
			eth->bmu_normal_count = ZX279133_BMU_ONU_NORMAL_COUNT;
			bmu_used_size = ZX279133_BMU_ONU_REQUIRED_SIZE;
		} else {
			eth->bmu_normal_count = ZX279133_BMU_NORMAL_COUNT;
			bmu_used_size = ZX279133_BMU_REQUIRED_SIZE;
		}
		if (bmu_rmem->base > U32_MAX ||
		    bmu_used_size - 1 > U32_MAX - bmu_rmem->base)
			return dev_err_probe(dev, -ERANGE,
					     "BMU reserved memory exceeds 32-bit DMA range\n");
		eth->bmu_base = bmu_rmem->base;
		eth->bmu_size = bmu_rmem->size;
		eth->bmu_mem = devm_ioremap_wc(dev, eth->bmu_base,
					       bmu_used_size);
		if (!eth->bmu_mem)
			return dev_err_probe(dev, -ENOMEM,
					     "failed to map BMU reserved memory\n");
		dev_info(dev, "BMU normal buffers: %u (reserved %pa bytes)\n",
			 eth->bmu_normal_count, &eth->bmu_size);
	}

	se_hash_np = of_parse_phandle(dev->of_node, "memory-region", 1);
	if (!se_hash_np)
		return dev_err_probe(dev, -EINVAL,
				     "missing SE hash reserved memory\n");
	se_hash_rmem = of_reserved_mem_lookup(se_hash_np);
	of_node_put(se_hash_np);
	if (!se_hash_rmem)
		return dev_err_probe(dev, -EINVAL,
				     "invalid SE hash reserved memory\n");
	if (se_hash_rmem->size < ZX279133_SE_HASH_REQUIRED_SIZE)
		return dev_err_probe(dev, -EINVAL,
				     "SE hash reserved memory is too small\n");
	if (!IS_ALIGNED(se_hash_rmem->base, SZ_4K) ||
	    upper_32_bits((se_hash_rmem->base +
			   ZX279133_SE_HASH_REQUIRED_SIZE - 1) >> 12))
		return dev_err_probe(dev, -ERANGE,
				     "SE hash reserved memory is not representable\n");
	eth->se_hash_base = se_hash_rmem->base;
	eth->se_hash_size = se_hash_rmem->size;
	eth->se_hash_mem = devm_ioremap_wc(dev, eth->se_hash_base,
					   ZX279133_SE_HASH_REQUIRED_SIZE);
	if (!eth->se_hash_mem)
		return dev_err_probe(dev, -ENOMEM,
				     "failed to map SE hash reserved memory\n");

	idm_np = of_parse_phandle(dev->of_node, "memory-region", 2);
	if (!idm_np)
		return dev_err_probe(dev, -EINVAL,
				     "missing IDM reserved memory\n");
	idm_rmem = of_reserved_mem_lookup(idm_np);
	of_node_put(idm_np);
	if (!idm_rmem)
		return dev_err_probe(dev, -EINVAL,
				     "invalid IDM reserved memory\n");
	eth->idm_base = idm_rmem->base;
	eth->idm_size = idm_rmem->size;
	if (eth->idm_size < ZX279133_IDM_REQUIRED_SIZE)
		return dev_err_probe(dev, -EINVAL,
				     "IDM reserved memory is too small\n");
	if (eth->idm_base > U32_MAX ||
	    eth->idm_size - 1 > U32_MAX - eth->idm_base)
		return dev_err_probe(dev, -ERANGE,
				     "IDM reserved memory exceeds 32-bit DMA range\n");
	eth->idm_mem = devm_ioremap_wc(dev, eth->idm_base, eth->idm_size);
	if (!eth->idm_mem)
		return dev_err_probe(dev, -ENOMEM,
				     "failed to map IDM reserved memory\n");
	dev_info(dev, "NPU probe: MMIO and reserved-memory resources mapped\n");
	{
		struct device_node *seddr_np;
		struct reserved_mem *seddr_rmem;
		int seddr_idx;

		seddr_idx = of_property_match_string(dev->of_node,
						     "memory-region-names",
						     "se-ddr");
		if (seddr_idx < 0)
			seddr_idx = 3;
		seddr_np = of_parse_phandle(dev->of_node, "memory-region",
					    seddr_idx);
		if (seddr_np) {
			seddr_rmem = of_reserved_mem_lookup(seddr_np);
			of_node_put(seddr_np);
			if (!seddr_rmem ||
			    seddr_rmem->size < ZTE_SEDDR_REQUIRED_SIZE ||
			    !IS_ALIGNED(seddr_rmem->base, SZ_4K) ||
			    !IS_ALIGNED(seddr_rmem->size, SZ_4K) ||
			    seddr_rmem->base > U32_MAX ||
			    ZTE_SEDDR_REQUIRED_SIZE - 1 > U32_MAX - seddr_rmem->base) {
				dev_warn(dev, "ignoring invalid se-ddr region; using 0-extra-RAM SRAM SQM\n");
			} else {
				eth->se_ddr_base = seddr_rmem->base;
				eth->se_ddr_size = ZTE_SEDDR_REQUIRED_SIZE;
				eth->se_ddr_mem = devm_ioremap_wc(dev, eth->se_ddr_base,
								  eth->se_ddr_size);
				if (!eth->se_ddr_mem) {
					eth->se_ddr_base = 0;
					eth->se_ddr_size = 0;
					dev_warn(dev, "se-ddr ioremap_wc failed; using 0-extra-RAM SRAM SQM\n");
				} else {
					ret = zx279133_seddr_init_once(eth);
					if (ret)
						return ret;
					dev_info(dev, "SE-DDR 32 MiB accelerator mapped at %pa\n",
						 &eth->se_ddr_base);
				}
			}
		} else {
			dev_info(dev, "no se-ddr memory-region in DTB; running in 0-extra-RAM SRAM SQM mode\n");
		}
	}
	eth->pon_route = syscon_regmap_lookup_by_phandle(dev->of_node,
							 "zte,pon-route");
	if (IS_ERR(eth->pon_route))
		return dev_err_probe(dev, PTR_ERR(eth->pon_route),
				     "failed to get PON route syscon\n");

	eth->idm_cci = syscon_regmap_lookup_by_phandle(dev->of_node,
						       "zte,idm-cci");
	if (IS_ERR(eth->idm_cci))
		return dev_err_probe(dev, PTR_ERR(eth->idm_cci),
				     "failed to get IDM CCI syscon\n");

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return dev_err_probe(dev, ret, "32-bit DMA is unavailable\n");
	{
		size_t rx_descs_size = sizeof(*eth->rx_descs) *
			ZX279133_IDM_RX_QUEUES * ZX279133_IDM_RX_RING_SIZE;
		size_t rx_normal_bp_size = ZX279133_IDM_FREE_RING_SIZE;
		size_t tx_descs_size = sizeof(*eth->tx_descs) *
			ZX279133_IDM_TX_QUEUES * ZX279133_IDM_TX_DEPTH;
		size_t omci_tx_size = ZX279133_OMCI_TX_SLOTS *
			ZX279133_OMCI_TX_BUF_SIZE;

		eth->rx_descs = dmam_alloc_coherent(dev, rx_descs_size,
						    &eth->rx_descs_dma,
						 GFP_KERNEL);
		if (!eth->rx_descs)
			return -ENOMEM;
		if (upper_32_bits(eth->rx_descs_dma + rx_descs_size - 1))
			return dev_err_probe(dev, -ERANGE,
					     "RX coherent descriptor rings are above 4GiB\n");

		eth->rx_normal_bp = dmam_alloc_coherent(dev, rx_normal_bp_size,
							&eth->rx_normal_bp_dma,
						      GFP_KERNEL);
		if (!eth->rx_normal_bp)
			return -ENOMEM;
		if (upper_32_bits(eth->rx_normal_bp_dma +
				  rx_normal_bp_size - 1))
			return dev_err_probe(dev, -ERANGE,
					     "RX coherent free ring is above 4GiB\n");

		eth->tx_descs = dmam_alloc_coherent(dev, tx_descs_size,
						    &eth->tx_descs_dma,
						 GFP_KERNEL);
		if (!eth->tx_descs)
			return -ENOMEM;
		if (upper_32_bits(eth->tx_descs_dma + tx_descs_size - 1))
			return dev_err_probe(dev, -ERANGE,
					     "TX coherent descriptor ring is above 4GiB\n");

		if (eth->has_pon_port) {
			eth->omci_tx_buf = dmam_alloc_coherent(dev,
							       omci_tx_size,
							       &eth->omci_tx_dma,
							       GFP_KERNEL);
			if (!eth->omci_tx_buf)
				return -ENOMEM;
			if (upper_32_bits(eth->omci_tx_dma + omci_tx_size - 1))
				return dev_err_probe(dev, -ERANGE,
						     "OMCI coherent TX buffer is above 4GiB\n");
		}
	}
	for (i = 0; i < ARRAY_SIZE(eth->irqs); i++) {
		eth->irqs[i] = platform_get_irq_byname(pdev, zx279133_irq_names[i]);
		if (eth->irqs[i] < 0)
			return dev_err_probe(dev, eth->irqs[i],
					     "failed to get %s IRQ\n",
					     zx279133_irq_names[i]);
	}

	eth->serdes = devm_phy_get(dev, "serdes");
	if (IS_ERR(eth->serdes))
		return dev_err_probe(dev, PTR_ERR(eth->serdes),
				     "failed to get SerDes PHY\n");

	pcs_np = of_parse_phandle(dev->of_node, "pcs-handle", 0);
	if (!pcs_np)
		return dev_err_probe(dev, -ENODEV, "PCS phandle is missing\n");

	eth->xpcs_mdiodev = fwnode_mdio_find_device(of_fwnode_handle(pcs_np));
	if (!eth->xpcs_mdiodev) {
		of_node_put(pcs_np);
		return dev_err_probe(dev, -EPROBE_DEFER,
				     "XPCS MDIO device is unavailable\n");
	}

	ret = devm_add_action_or_reset(dev, zx279133_mdio_device_put,
				       eth->xpcs_mdiodev);
	if (ret) {
		of_node_put(pcs_np);
		return ret;
	}

	eth->xpcs = xpcs_create_fwnode(of_fwnode_handle(pcs_np));
	of_node_put(pcs_np);
	if (IS_ERR(eth->xpcs))
		return dev_err_probe(dev, PTR_ERR(eth->xpcs),
				     "failed to create XPCS handle\n");

	ret = devm_add_action_or_reset(dev, zx279133_xpcs_destroy, eth->xpcs);
	if (ret)
		return ret;

	ret = device_get_phy_mode(dev);
	if (ret < 0)
		return dev_err_probe(dev, ret,
				     "failed to get initial PHY interface mode\n");
	eth->host_interface = ret;

	eth->phylink_config.dev = &ndev->dev;
	eth->phylink_config.type = PHYLINK_NETDEV;
	/*
	 * The factory XMAC1 path leaves 802.3x pause disabled. Advertising it
	 * enables RX_FLOW, which throttles WAN transmit under forwarding load.
	 */
	eth->phylink_config.mac_capabilities =
		MAC_2500FD | MAC_1000FD |
		MAC_100 | MAC_10;
	if (eth->host_interface == PHY_INTERFACE_MODE_10GBASER) {
		eth->phylink_config.mac_capabilities |= MAC_10000FD;
		__set_bit(PHY_INTERFACE_MODE_10GBASER,
			  eth->phylink_config.supported_interfaces);
	}
	__set_bit(PHY_INTERFACE_MODE_2500BASEX,
		  eth->phylink_config.supported_interfaces);
	__set_bit(PHY_INTERFACE_MODE_SGMII,
		  eth->phylink_config.supported_interfaces);
	__set_bit(PHY_INTERFACE_MODE_2500BASEX,
		  eth->phylink_config.lpi_interfaces);
	__set_bit(PHY_INTERFACE_MODE_SGMII,
		  eth->phylink_config.lpi_interfaces);
	eth->phylink_config.lpi_capabilities =
		MAC_2500FD | MAC_1000FD | MAC_100FD;
	eth->phylink_config.lpi_timer_default = 1000;
	xpcs_config_eee_mult_fact(eth->xpcs, 1);

	eth->phylink = phylink_create(&eth->phylink_config, dev_fwnode(dev),
				      eth->host_interface,
				      &zx279133_phylink_ops);
	if (IS_ERR(eth->phylink))
		return dev_err_probe(dev, PTR_ERR(eth->phylink),
				     "failed to create phylink\n");

	ret = devm_add_action_or_reset(dev, zx279133_phylink_destroy,
				       eth->phylink);
	if (ret)
		return ret;
	ret = zx279133_flow_offload_init(eth);
	if (ret)
		return ret;
	eth->lan_service.ops = &zx279133_lan_service_ops;
	platform_set_drvdata(pdev, &eth->lan_service);
	for (i = 0; zx279133_qos_groups[i]; i++) {
		ret = devm_device_add_group(dev, zx279133_qos_groups[i]);
		if (ret)
			return ret;
	}
	ret = devm_device_add_group(dev, &zx279133_accel_group);
	if (ret)
		return ret;
	INIT_WORK(&eth->tun_refresh_work, zx279133_tun_refresh_work_fn);
	eth->tun_netdev_nb.notifier_call = zx279133_tun_netdev_event;
	ret = register_netdevice_notifier(&eth->tun_netdev_nb);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to register TUN netdev notifier\n");
	eth->tun_inetaddr_nb.notifier_call = zx279133_tun_inetaddr_event;
	ret = register_inetaddr_notifier(&eth->tun_inetaddr_nb);
	if (ret) {
		unregister_netdevice_notifier(&eth->tun_netdev_nb);
		return dev_err_probe(dev, ret,
				     "failed to register TUN inetaddr notifier\n");
	}
	ret = devm_add_action_or_reset(dev, zx279133_tun_cleanup, eth);
	if (ret)
		return ret;
	mutex_lock(&zx279133_sqm_list_lock);
	zx279133_sqm_primary_eth = eth;
	mutex_unlock(&zx279133_sqm_list_lock);
	ret = devm_add_action_or_reset(dev, zx279133_sqm_primary_clear, eth);
	if (ret)
		return ret;
	dev_info(dev, "NPU probe: shared NP resource manager ready\n");
	ret = zx279133_wanid_debugfs_init(eth);
	if (ret)
		return ret;
	ret = zx279133_qca_woe_init(eth);
	if (ret)
		return ret;
	ret = zx279133_wifi_init(eth);
	if (ret)
		return ret;
	ret = zx279133_ptp_init(eth);
	if (ret)
		return dev_err_probe(dev, ret, "failed to register PHC\n");

	ndev->netdev_ops = &zx279133_netdev_ops;
	ndev->ethtool_ops = &zx279133_ethtool_ops;
	ndev->priv_flags |= IFF_LIVE_ADDR_CHANGE;
	if (zx279133_tx_hw_csum && !eth->is_zx279132) {
		/* IDM checksum generation is IPv4/TCP-only and absent on ZX279132. */
		ndev->hw_features |= NETIF_F_HW_CSUM;
		ndev->features |= NETIF_F_HW_CSUM;
		ndev->vlan_features |= NETIF_F_HW_CSUM;
	}
	ndev->hw_features |= NETIF_F_HW_TC;
	ndev->features |= NETIF_F_HW_TC;
	/* SDT0 admission must exist before the first tagged WAN/LAN packet. */
	if (eth->multi_port_mode && eth->has_pon_port)
		set_bit(zx279133_pon_hw_port(eth), &eth->multi_wan_ports);
	ndev->hw_features |= NETIF_F_HW_VLAN_CTAG_FILTER;
	ndev->features |= NETIF_F_HW_VLAN_CTAG_FILTER;
	if (!eth->is_zx279132) {
		/* XMAC1 RX_IPC is disabled on ZX279132; do not mark RX CSUM unnecessary. */
		ndev->hw_features |= NETIF_F_RXCSUM;
		ndev->features |= NETIF_F_RXCSUM;
		ndev->vlan_features |= NETIF_F_RXCSUM;
	}
	ndev->hw_features |= NETIF_F_RXHASH;
	ndev->features |= NETIF_F_RXHASH;
	if (eth->zx201_tagging)
		ndev->xdp_features = 0;
	else
		ndev->xdp_features = NETDEV_XDP_ACT_BASIC |
				     NETDEV_XDP_ACT_REDIRECT |
				     NETDEV_XDP_ACT_NDO_XMIT |
				     NETDEV_XDP_ACT_XSK_ZEROCOPY;
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = ZX279133_MAX_MTU;
	ret = of_get_ethdev_address(dev->of_node, ndev);
	if (ret == -EPROBE_DEFER ||
	    (ret && of_property_present(dev->of_node, "nvmem-cells")))
		return dev_err_probe(dev, ret, "failed to read factory MAC address\n");
	if (ret) {
		/*
		 * No factory MAC in DT/nvmem: fall back to U-Boot's "ethaddr="
		 * boot parameter, and only then to a random address.
		 */
		if (zx279133_ethaddr_from_cmdline(ndev))
			eth_hw_addr_random(ndev);
	}
	netif_carrier_off(ndev);

	netif_napi_add(ndev, &eth->napi, zx279133_idm_rx_poll);
	ret = devm_add_action_or_reset(dev, zx279133_napi_del, &eth->napi);
	if (ret)
		return ret;

	netif_napi_add(ndev, &eth->lan_napi, zx279133_idm_lan_rx_poll);
	ret = devm_add_action_or_reset(dev, zx279133_napi_del, &eth->lan_napi);
	if (ret)
		return ret;

	netif_napi_add(ndev, &eth->rls_napi, zx279133_idm_rls_poll);
	ret = devm_add_action_or_reset(dev, zx279133_napi_del, &eth->rls_napi);
	if (ret)
		return ret;

	{
		struct page_pool_params params = {
			.order = ZX279133_RX_PAGE_ORDER,
			.pool_size = ZX279133_IDM_RX_BUFFER_COUNT,
			.nid = NUMA_NO_NODE,
			.dev = dev,
			.napi = &eth->napi,
			.dma_dir = DMA_BIDIRECTIONAL,
			.max_len = ZX279133_IDM_RX_FRAME_LIMIT,
			.offset = ZX279133_IDM_RX_PAYLOAD_OFFSET,
			.netdev = ndev,
			.queue_idx = 0,
			.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
		};

		eth->rx_page_map = devm_kcalloc(dev,
						ZX279133_IDM_RX_PAGE_MAP_SIZE,
					       sizeof(*eth->rx_page_map),
					       GFP_KERNEL);
		if (!eth->rx_page_map)
			return -ENOMEM;
		eth->rx_page_pool = page_pool_create(&params);
		if (IS_ERR(eth->rx_page_pool)) {
			ret = PTR_ERR(eth->rx_page_pool);
			return dev_err_probe(dev, ret,
					     "failed to create RX page pool\n");
		}
		params.napi = &eth->lan_napi;
		eth->lan_rx_page_pool = page_pool_create(&params);
		if (IS_ERR(eth->lan_rx_page_pool)) {
			ret = PTR_ERR(eth->lan_rx_page_pool);
			page_pool_destroy(eth->rx_page_pool);
			return dev_err_probe(dev, ret, "failed to create LAN RX pool\n");
		}
		ret = devm_add_action_or_reset(dev,
					       zx279133_rx_page_pool_destroy, eth);
		if (ret)
			return ret;
	}
	for (i = 0; i < ZX279133_CPU_RX_QUEUES; i++) {
		struct napi_struct *napi = i ? &eth->lan_napi : &eth->napi;
		struct page_pool *pool = i ? eth->lan_rx_page_pool : eth->rx_page_pool;

		ret = xdp_rxq_info_reg(&eth->xdp_rxq[i], ndev, i, napi->napi_id);
		if (!ret)
			ret = xdp_rxq_info_reg_mem_model(&eth->xdp_rxq[i],
							 MEM_TYPE_PAGE_POOL, pool);
		if (ret) {
			zx279133_xdp_rxq_unreg(eth);
			return dev_err_probe(dev, ret, "failed to register XDP RX queue\n");
		}
	}
	ret = xdp_rxq_info_reg(&eth->xsk_rxq, ndev, 0, eth->napi.napi_id);
	if (ret) {
		zx279133_xdp_rxq_unreg(eth);
		return dev_err_probe(dev, ret,
				     "failed to register AF_XDP RX queue\n");
	}
	ret = xdp_rxq_info_reg_mem_model(&eth->xsk_rxq,
					 MEM_TYPE_XSK_BUFF_POOL, NULL);
	if (ret) {
		zx279133_xdp_rxq_unreg(eth);
		return dev_err_probe(dev, ret,
				     "failed to register AF_XDP buffer pool\n");
	}
	ret = devm_add_action_or_reset(dev, zx279133_xdp_rxq_unreg, eth);
	if (ret)
		return ret;

	/*
	 * Source 0 and source 2 (vendor "localtest") each serve half of WAN/LAN
	 * through separate NAPI instances. The NPPT aggregate source has no
	 * recovered acknowledge contract, source 1 belongs to the unused
	 * companion/Wi-Fi path, and source 3 belongs to the vendor buffer
	 * release callback, so those three DT IRQs remain masked/unrequested.
	 */
	ret = devm_request_irq(dev, eth->irqs[1], zx279133_idm_rx_irq,
			       IRQF_NO_AUTOEN, dev_name(dev), eth);
	if (ret)
		return dev_err_probe(dev, ret, "failed to request RX IRQ\n");

	ret = devm_request_irq(dev, eth->irqs[2], zx279133_idm_wifi_irq,
			       IRQF_NO_AUTOEN, "zx279133-idm-wifi", eth);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to request IDM Wi-Fi RX IRQ\n");

	ret = devm_request_irq(dev, eth->irqs[3], zx279133_idm_rls_irq,
			       IRQF_NO_AUTOEN, "zx279133-idm-rls", eth);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to request IDM buffer-release IRQ\n");

	ret = devm_request_irq(dev, eth->irqs[4], zx279133_idm_local_irq,
			       IRQF_NO_AUTOEN, "zx279133-idm-local", eth);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to request IDM local-test IRQ\n");

	/* Start the independent RX workers on separate online CPUs, and pin
	 * IDM buffer-release (irqs[3]) to CPU0 matching OEM plat_132.ko
	 * idm_cfg_int @ 0x118ec so FREE_RING2..4 recycle never contends with
	 * PCIe/WFDMA NAPI on CPU1. Userspace may override these later.
	 */
	irq_set_affinity_and_hint(eth->irqs[1],
				  cpumask_of(cpumask_local_spread(0, dev_to_node(dev))));
	irq_set_affinity_and_hint(eth->irqs[2],
				  cpumask_of(cpumask_local_spread(1, dev_to_node(dev))));
	irq_set_affinity_and_hint(eth->irqs[3],
				  cpumask_of(cpumask_local_spread(0, dev_to_node(dev))));
	irq_set_affinity_and_hint(eth->irqs[4],
				  cpumask_of(cpumask_local_spread(1, dev_to_node(dev))));
	ret = devm_add_action_or_reset(dev, zx279133_rx_affinity_clear, eth);
	if (ret)
		return ret;

	eth->rx_rss_map[0] = 0xf0;
	eth->rx_rss_map[1] = 0xf0;
	/* Runs after the netdev is unregistered, when nothing queues it. */
	ret = devm_add_action_or_reset(dev, zx279133_rx_mode_work_cancel, eth);
	if (ret)
		return ret;
	ret = devm_add_action_or_reset(dev, zx279133_xmac_stats_work_cancel,
				       eth);
	if (ret)
		return ret;
	ret = devm_add_action_or_reset(dev, zx279133_idm_works_cancel, eth);
	if (ret)
		return ret;
	ret = devm_register_netdev(dev, ndev);
	if (ret)
		return dev_err_probe(dev, ret, "failed to register netdev\n");
	dev_info(dev, "NPU probe: WAN netdev registered\n");

	ret = devm_of_platform_populate(dev);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to populate LAN child devices\n");

	ret = zx279133_companion_lan_register(eth);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to register companion LAN netdev\n");

	ret = zx279133_miniolt_register(eth);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to register companion mini-OLT netdev\n");

	/* The companion LAN netdev carries the user traffic; the SoC XMAC0
	 * conduit must stay up to keep the shared datapath rings alive.
	 */
	if (rcu_access_pointer(eth->companion_lan_ndev)) {
		rtnl_lock();
		if (dev_open(eth->ndev, NULL))
			dev_warn(dev, "failed to bring up the LAN conduit\n");
		rtnl_unlock();
	}

	ret = zx279133_usb_init(eth);
	if (ret)
		dev_warn(dev, "USB WAN offload init skipped: %d\n", ret);

	/* An active child datapath owns its own independent clock reference. */
	devm_release_action(dev, zx279133_probe_clocks_disable, eth);
	dev_info(dev, "WAN netdev and LAN child devices registered\n");

	return 0;
}

static void zx279133_eth_shutdown(struct platform_device *pdev)
{
	struct zx279133_lan_service *service = platform_get_drvdata(pdev);

	zx279133_shutdown(container_of(service, struct zx279133_eth,
				       lan_service));
}

static const struct of_device_id zx279133_eth_of_match[] = {
	{ .compatible = "zte,zx279132-nppt" },
	{ .compatible = "zte,zx279133-nppt" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx279133_eth_of_match);

static struct platform_driver zx279133_eth_driver = {
	.probe = zx279133_eth_probe,
	.shutdown = zx279133_eth_shutdown,
	.driver = {
		.name = "zx279133-eth",
		.of_match_table = zx279133_eth_of_match,
	},
};
static struct platform_driver * const zx279133_npu_drivers[] = {
	&zx279133_woe_driver,
	&zx279133_eth_driver,
};

static int __init zx279133_npu_module_init(void)
{
	return platform_register_drivers(zx279133_npu_drivers,
					 ARRAY_SIZE(zx279133_npu_drivers));
}

static void __exit zx279133_npu_module_exit(void)
{
	platform_unregister_drivers(zx279133_npu_drivers,
				    ARRAY_SIZE(zx279133_npu_drivers));
}

module_init(zx279133_npu_module_init);
module_exit(zx279133_npu_module_exit);

MODULE_FIRMWARE("zte/zx279133/mcode_intel.bin");
MODULE_DESCRIPTION("ZTE ZX279133 NPPT Ethernet driver");
MODULE_LICENSE("GPL");
