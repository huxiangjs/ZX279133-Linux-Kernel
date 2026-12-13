// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 USB WAN NPU hardware flow offload & SMAC0/PHY10 SQM shaper
 * loopback adapter (zfp-usb @ PC 11136..11163 + Disp 5317, dedicated vport 47 / SSCH Port 0).
 */

#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device/bus.h>
#include <linux/device/driver.h>
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_mdio.h>
#include <linux/phy.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <net/gso.h>
#include <net/net_namespace.h>

#include "zx279133.h"
#include "zx279133-host.h"

#define ZX279133_MDIO0_PHYS_ADDR	0x14f01000ULL
#define ZX279133_USB_LOOP_PHY_ADDR	10
#define ZX279133_ZXIC_PHY_ID1		0x84b9
#define ZX279133_ZXIC_PHY_ID2		0x5032

static struct zx279133_eth __rcu *zx279133_usb_primary_eth;
static DEFINE_MUTEX(zx279133_usb_hook_lock);

static const char *zx279133_usb_driver(const struct net_device *dev)
{
	return dev && dev->dev.parent && dev->dev.parent->driver &&
	       dev->dev.parent->driver->name ?
	       dev->dev.parent->driver->name : "none";
}

static bool zx279133_usb_has_usb_bus_ancestor(const struct net_device *dev)
{
	const struct device *p;

	if (!dev)
		return false;
	for (p = dev->dev.parent; p; p = p->parent) {
		if (p->bus && p->bus->name && !strcmp(p->bus->name, "usb"))
			return true;
	}
	return false;
}

bool zx279133_usb_is_candidate_dev(const struct net_device *dev)
{
	static const char * const drivers[] = {
		"cdc_ncm", "cdc_mbim", "cdc_ether", "rndis_host",
		"huawei_cdc_ncm", "cdc_eem", "cdc_subset",
		"r8152", "ax88179_178a", "asix", "aqc111", "ipheth",
	};
	unsigned int index;
	const char *name;

	if (!dev || dev->type != ARPHRD_ETHER || dev->ieee80211_ptr ||
	    (dev->flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) ||
	    netif_is_bridge_master(dev) || is_vlan_dev(dev) ||
	    netif_is_bond_master(dev) || netif_is_macvlan(dev) ||
	    (dev->priv_flags & IFF_EBRIDGE))
		return false;
	name = dev->name;
	if (!strncmp(name, "pon", 3) || !strncmp(name, "br-", 3) ||
	    !strncmp(name, "wlan", 4) || !strncmp(name, "phy", 3) ||
	    !strncmp(name, "apcli", 5) || !strncmp(name, "ra", 2) ||
	    !strncmp(name, "wds", 3))
		return false;
	if (!zx279133_usb_has_usb_bus_ancestor(dev))
		return false;
	name = zx279133_usb_driver(dev);
	for (index = 0; index < ARRAY_SIZE(drivers); index++) {
		if (!strcmp(name, drivers[index]))
			return true;
	}
	return false;
}

bool zx279133_usb_dev_owned(const struct zx279133_eth *eth,
			    const struct net_device *dev)
{
	unsigned int depth;

	if (!eth || !dev)
		return false;
	for (depth = 0; dev && is_vlan_dev(dev) && depth < 4; depth++)
		dev = vlan_dev_real_dev(dev);
	return dev && rcu_access_pointer(eth->usb.usb_ndev) == dev;
}

/*
 * Check DT ge-ports / sg351-ge-ports for an enabled port@0 (reg = <0>), which
 * maps to SMAC0 / HW Port 1 / internal GE PHY 10 in zx279133-ge.c.
 */
static bool zx279133_usb_dt_has_host(void)
{
	static const char * const usb_compats[] = {
		"generic-xhci",
		"xhci-platform",
		"snps,dwc3",
	};
	struct device_node *np;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(usb_compats); i++) {
		for_each_compatible_node(np, NULL, usb_compats[i]) {
			if (of_device_is_available(np)) {
				of_node_put(np);
				return true;
			}
		}
	}
	return false;
}

static bool zx279133_usb_dt_uses_smac0(const struct zx279133_eth *eth)
{
	struct device_node *ge_np, *child;
	bool used = false;

	if (!eth || !eth->dev || !eth->dev->of_node)
		return true;
	ge_np = of_get_child_by_name(eth->dev->of_node, "ge-ports");
	if (!ge_np)
		ge_np = of_get_child_by_name(eth->dev->of_node,
					     "sg351-ge-ports");
	if (!ge_np)
		return false;
	if (of_device_is_available(ge_np)) {
		for_each_available_child_of_node(ge_np, child) {
			u32 reg = U32_MAX;

			if (!of_node_name_eq(child, "port"))
				continue;
			if (!of_property_read_u32(child, "reg", &reg) &&
			    reg == 0U) {
				used = true;
				of_node_put(child);
				break;
			}
		}
	}
	of_node_put(ge_np);
	return used;
}

bool zx279133_usb_smac0_available(const struct zx279133_eth *eth)
{
	unsigned int port;

	if (!eth || !eth->multi_port_mode || eth->is_zx279132 ||
	    eth->primary_hw_port == 1U)
		return false;
	if (!zx279133_usb_dt_has_host() || zx279133_usb_dt_uses_smac0(eth))
		return false;
	for (port = 0; port < ARRAY_SIZE(eth->phys_ports); port++) {
		if (READ_ONCE(eth->phys_ports[port].ndev) &&
		    (eth->phys_ports[port].mac_index == 0U ||
		     eth->phys_ports[port].hw_port == 1U))
			return false;
	}
	return true;
}

static bool zx279133_usb_is_mdio0(struct device_node *node)
{
	struct resource resource;

	return node && !of_address_to_resource(node, 0, &resource) &&
	       resource.start == ZX279133_MDIO0_PHYS_ADDR;
}

static struct mii_bus *zx279133_usb_phy_bus(struct zx279133_eth *eth)
{
	struct device_node *node;
	struct mii_bus *bus;
	unsigned int port;

	for (port = 0; port < ARRAY_SIZE(eth->phys_ports); port++) {
		struct net_device *ndev = READ_ONCE(eth->phys_ports[port].ndev);

		if (!ndev || !ndev->phydev)
			continue;
		bus = ndev->phydev->mdio.bus;
		if (bus && zx279133_usb_is_mdio0(bus->dev.of_node)) {
			get_device(&bus->dev);
			return bus;
		}
	}
	for_each_compatible_node(node, NULL, "zte,zx279133-mdio") {
		if (!zx279133_usb_is_mdio0(node))
			continue;
		bus = of_mdio_find_bus(node);
		of_node_put(node);
		return bus;
	}
	return NULL;
}

int zx279133_usb_smac0_loopback_enable_locked(struct zx279133_eth *eth)
{
	struct zx279133_usb_state *usb = &eth->usb;
	struct mii_bus *bus;
	int bmcr, reg15, reg17, ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!zx279133_usb_smac0_available(eth))
		return -EBUSY;
	if (usb->smac0_active)
		return 0;
	if (!eth->hardware_prepared || !eth->ppu_usb_d22_loaded)
		return -ENETDOWN;

	bus = zx279133_usb_phy_bus(eth);
	if (!bus)
		return -ENODEV;
	if (mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, MII_PHYSID1) !=
		    ZX279133_ZXIC_PHY_ID1 ||
	    mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, MII_PHYSID2) !=
		    ZX279133_ZXIC_PHY_ID2) {
		ret = -ENODEV;
		goto put_bus;
	}
	bmcr = mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, MII_BMCR);
	reg15 = mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, 0x15);
	reg17 = mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, 0x17);
	if (bmcr < 0 || reg15 < 0 || reg17 < 0) {
		ret = -EIO;
		goto put_bus;
	}

	usb->phy_bus = bus;
	usb->phy_bmcr = (u16)bmcr;
	usb->phy_reg15 = (u16)reg15;
	usb->phy_reg17 = (u16)reg17;
	usb->phy_saved = true;

	ret = mdiobus_write(bus, ZX279133_USB_LOOP_PHY_ADDR, 0x17, 0x2448);
	if (!ret)
		ret = mdiobus_write(bus, ZX279133_USB_LOOP_PHY_ADDR, 0x15, 0);
	if (!ret)
		ret = mdiobus_write(bus, ZX279133_USB_LOOP_PHY_ADDR, MII_BMCR,
				    BMCR_LOOPBACK | BMCR_SPEED1000 |
				    BMCR_FULLDPLX);
	if (ret)
		goto restore;

	msleep(10);
	mutex_lock(&eth->xmac_lock);
	zx279133_smac_link_up(eth, 0, SPEED_1000, DUPLEX_FULL);
	mutex_unlock(&eth->xmac_lock);

	ret = zx279133_np_usb_smac0_setup_locked(eth, true);
	if (ret)
		goto restore;

	WRITE_ONCE(usb->smac0_active, true);
	return 0;

restore:
	zx279133_usb_smac0_loopback_disable_locked(eth);
	return ret;
put_bus:
	put_device(&bus->dev);
	return ret;
}

void zx279133_usb_smac0_loopback_disable_locked(struct zx279133_eth *eth)
{
	struct zx279133_usb_state *usb = &eth->usb;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!usb->phy_saved)
		return;
	WRITE_ONCE(usb->smac0_active, false);
	if (eth->hardware_prepared) {
		ret = zx279133_np_usb_smac0_setup_locked(eth, false);
		if (ret)
			dev_warn(eth->dev, "USB SMAC0 NP restore failed: %d\n", ret);
		mutex_lock(&eth->xmac_lock);
		zx279133_smac_link_down(eth, 0);
		mutex_unlock(&eth->xmac_lock);
	} else {
		usb->np_saved = false;
	}
	ret = mdiobus_write(usb->phy_bus, ZX279133_USB_LOOP_PHY_ADDR, 0x17,
			    usb->phy_reg17);
	ret |= mdiobus_write(usb->phy_bus, ZX279133_USB_LOOP_PHY_ADDR, 0x15,
			     usb->phy_reg15);
	ret |= mdiobus_write(usb->phy_bus, ZX279133_USB_LOOP_PHY_ADDR, MII_BMCR,
			     usb->phy_bmcr);
	if (ret)
		dev_warn(eth->dev, "USB PHY10 restore failed: %d\n", ret);
	usb->phy_saved = false;
	put_device(&usb->phy_bus->dev);
	usb->phy_bus = NULL;
}

void zx279133_usb_idm_egress_xmit(struct zx279133_eth *eth,
				  struct sk_buff *skb)
{
	struct net_device *ndev;
	unsigned int len = skb->len;
	unsigned int hroom, troom, nhoff;
	__be16 proto;
	int ret;

	rcu_read_lock_bh();
	ndev = rcu_dereference_bh(eth->usb.usb_ndev);
	if (!ndev || !netif_running(ndev) || !netif_carrier_ok(ndev) ||
	    unlikely(!pskb_may_pull(skb, ETH_HLEN))) {
		atomic64_inc(&eth->usb.dn_drop);
		dev_kfree_skb_any(skb);
		goto unlock;
	}
	hroom = LL_RESERVED_SPACE(ndev);
	troom = READ_ONCE(ndev->needed_tailroom);
	if (unlikely(skb_headroom(skb) < hroom || skb_tailroom(skb) < troom ||
		     skb_cloned(skb))) {
		unsigned int add_head = skb_headroom(skb) < hroom ?
					hroom - skb_headroom(skb) : 0U;
		unsigned int add_tail = skb_tailroom(skb) < troom ?
					troom - skb_tailroom(skb) : 0U;

		if (pskb_expand_head(skb, add_head, add_tail, GFP_ATOMIC)) {
			atomic64_inc(&eth->usb.dn_drop);
			dev_kfree_skb_any(skb);
			goto unlock;
		}
	}
	skb->dev = ndev;
	skb->ip_summed = CHECKSUM_NONE;
	skb->zte_wifi_punted = 0;
	skb->zte_usb_shaped = 1;
	skb_reset_mac_header(skb);
	proto = eth_hdr(skb)->h_proto;
	nhoff = ETH_HLEN;
	if ((proto == htons(ETH_P_8021Q) || proto == htons(ETH_P_8021AD)) &&
	    skb->len >= VLAN_ETH_HLEN)
		nhoff = VLAN_ETH_HLEN;
	skb_set_network_header(skb, nhoff);
	skb_reset_mac_len(skb);
	skb->protocol = proto;
	ret = dev_queue_xmit(skb);
	if (net_xmit_eval(ret)) {
		atomic64_inc(&eth->usb.dn_drop);
	} else {
		atomic64_inc(&eth->usb.dn_packets);
		atomic64_add(len, &eth->usb.dn_bytes);
	}
unlock:
	rcu_read_unlock_bh();
}

static void zx279133_usb_slow_xmit(struct zx279133_eth *eth,
				   struct sk_buff *skb)
{
	unsigned int len = skb->len;
	u8 hw_q = zx279133_skb_sqm_qid(skb, 0, false);

	if (zx279133_idm_usb_smac0_xmit(eth, skb, hw_q)) {
		atomic64_inc(&eth->usb.slow_tx_drop);
		dev_kfree_skb_any(skb);
	} else {
		atomic64_inc(&eth->usb.slow_tx_packets);
		atomic64_add(len, &eth->usb.slow_tx_bytes);
	}
}

static bool zx279133_usb_offload_tx_cb(struct sk_buff *skb)
{
	struct zx279133_eth *eth = rcu_dereference_bh(zx279133_usb_primary_eth);
	struct sk_buff *segments, *segment, *next;
	u32 orig_prio;

	if (!eth || skb->zte_usb_shaped ||
	    skb->dev != rcu_dereference_bh(eth->usb.usb_ndev) ||
	    !READ_ONCE(eth->usb.smac0_active) ||
	    !zx279133_qos_port_shaped(eth, 0))
		return false;
	if (unlikely(!skb_frags_readable(skb)))
		return false;

	if (skb_vlan_tag_present(skb)) {
		if (skb_cow_head(skb, VLAN_HLEN))
			return false;
		skb = __vlan_hwaccel_push_inside(skb);
		if (unlikely(!skb)) {
			atomic64_inc(&eth->usb.slow_tx_drop);
			return true;
		}
	}
	skb_reset_mac_header(skb);
	skb_reset_mac_len(skb);

	if (!skb_is_gso(skb)) {
		zx279133_usb_slow_xmit(eth, skb);
		return true;
	}

	orig_prio = skb->priority;
	if (skb->ip_summed == CHECKSUM_UNNECESSARY)
		skb->ip_summed = CHECKSUM_NONE;
	segments = skb_gso_segment(skb, 0);
	if (IS_ERR_OR_NULL(segments)) {
		atomic64_inc(&eth->usb.slow_tx_drop);
		dev_kfree_skb_any(skb);
		return true;
	}
	skb_list_walk_safe(segments, segment, next) {
		skb_mark_not_on_list(segment);
		segment->priority = orig_prio;
		zx279133_usb_slow_xmit(eth, segment);
	}
	consume_skb(skb);
	return true;
}

int zx279133_usb_start_locked(struct zx279133_eth *eth)
{
	struct zx279133_usb_state *usb = &eth->usb;
	struct net_device *ndev;
	int ret = 0;

	lockdep_assert_held(&eth->datapath_lock);
	if (!usb->initialized || !rcu_access_pointer(usb->usb_ndev) ||
	    usb->hook_enabled || usb->blocked || !eth->hardware_prepared ||
	    !eth->ppu_usb_d22_loaded)
		return 0;

	ndev = rcu_dereference_protected(usb->usb_ndev,
					 lockdep_is_held(&eth->datapath_lock));
	if (!netif_running(ndev) || netif_is_bridge_port(ndev) ||
	    !zx279133_usb_is_candidate_dev(ndev))
		return 0;

	mutex_lock(&zx279133_usb_hook_lock);
	if (rcu_access_pointer(zx279133_usb_primary_eth) &&
	    rcu_access_pointer(zx279133_usb_primary_eth) != eth) {
		ret = -EBUSY;
		goto unlock;
	}
	ret = zx279133_np_wifi_port_setup(eth, usb->vport, true);
	if (ret)
		goto unlock;
	usb->vport_hw_active = true;

	ret = zx279133_usb_smac0_loopback_enable_locked(eth);
	if (ret) {
		(void)zx279133_np_usb_port_teardown(eth, usb->vport);
		usb->vport_hw_active = false;
		goto unlock;
	}

	rcu_assign_pointer(zx279133_usb_primary_eth, eth);
	ret = zte_usb_offload_set_tx_hook(zx279133_usb_offload_tx_cb);
	if (ret) {
		RCU_INIT_POINTER(zx279133_usb_primary_eth, NULL);
		synchronize_rcu();
		zx279133_usb_smac0_loopback_disable_locked(eth);
		(void)zx279133_np_usb_port_teardown(eth, usb->vport);
		usb->vport_hw_active = false;
		goto unlock;
	}
	static_branch_enable(&zte_usb_offload_needed_key);
	usb->hook_enabled = true;
	zx279133_wifi_set_usb_slot_up(eth, true);
unlock:
	mutex_unlock(&zx279133_usb_hook_lock);
	return ret;
}

void zx279133_usb_stop_locked(struct zx279133_eth *eth)
{
	struct zx279133_usb_state *usb = &eth->usb;

	lockdep_assert_held(&eth->datapath_lock);
	mutex_lock(&zx279133_usb_hook_lock);
	zx279133_wifi_set_usb_slot_up(eth, false);
	if (usb->hook_enabled) {
		static_branch_disable(&zte_usb_offload_needed_key);
		zte_usb_offload_clear_tx_hook(zx279133_usb_offload_tx_cb);
		if (rcu_access_pointer(zx279133_usb_primary_eth) == eth) {
			RCU_INIT_POINTER(zx279133_usb_primary_eth, NULL);
			synchronize_rcu();
		}
		usb->hook_enabled = false;
	}
	zx279133_usb_smac0_loopback_disable_locked(eth);
	if (usb->vport_hw_active) {
		if (eth->hardware_prepared && usb->vport >= ZX279133_WIFI_VPORT_BASE)
			(void)zx279133_np_usb_port_teardown(eth, usb->vport);
		usb->vport_hw_active = false;
	}
	mutex_unlock(&zx279133_usb_hook_lock);
}

int zx279133_usb_on_hw_prepare_locked(struct zx279133_eth *eth)
{
	int ret = zx279133_usb_start_locked(eth);

	if (eth->usb.initialized && rcu_access_pointer(eth->usb.usb_ndev))
		queue_work(system_long_wq, &eth->usb.work);
	return ret;
}

void zx279133_usb_on_hw_unprepare_locked(struct zx279133_eth *eth)
{
	zx279133_usb_stop_locked(eth);
	bitmap_zero(eth->usb.synced_vlans, VLAN_N_VID);
}

static bool zx279133_usb_bind_eligible(struct zx279133_eth *eth,
				       struct net_device *ndev)
{
	return ndev && ndev->reg_state == NETREG_REGISTERED &&
	       zx279133_usb_is_candidate_dev(ndev) &&
	       !netif_is_bridge_port(ndev) &&
	       zx279133_usb_smac0_available(eth);
}

/*
 * Sync 802.1Q VLAN subinterfaces stacked on usb_ndev into SDT 0 WAN VLAN
 * admission. Caller MUST hold rtnl_lock() and MUST NOT hold datapath_lock
 * (zx279133_wan_vlan_update acquires np->access -> datapath_lock).
 */
static bool zx279133_usb_sync_vlans_rtnl(struct zx279133_eth *eth,
					 struct net_device *usb_ndev)
{
	struct zx279133_usb_state *usb = &eth->usb;
	DECLARE_BITMAP(desired, VLAN_N_VID);
	struct net_device *vdev;
	unsigned long vid;
	bool changed = false;

	ASSERT_RTNL();
	bitmap_zero(desired, VLAN_N_VID);
	if (usb_ndev && usb_ndev->reg_state == NETREG_REGISTERED) {
		for_each_netdev(&init_net, vdev) {
			u16 v;

			if (vdev->reg_state != NETREG_REGISTERED ||
			    !is_vlan_dev(vdev) ||
			    vlan_dev_vlan_proto(vdev) != htons(ETH_P_8021Q) ||
			    vlan_dev_real_dev(vdev) != usb_ndev)
				continue;
			v = vlan_dev_vlan_id(vdev);
			if (v >= 1U && v < VLAN_VID_MASK)
				__set_bit(v, desired);
		}
	}

	for_each_set_bit(vid, usb->synced_vlans, VLAN_VID_MASK) {
		if (!test_bit(vid, desired)) {
			if (!zx279133_wan_vlan_update(eth, htons(ETH_P_8021Q),
						      (u16)vid, false))
				__clear_bit(vid, usb->synced_vlans);
			changed = true;
		}
	}
	for_each_set_bit(vid, desired, VLAN_VID_MASK) {
		if (!test_bit(vid, usb->synced_vlans)) {
			if (!zx279133_wan_vlan_update(eth, htons(ETH_P_8021Q),
						      (u16)vid, true))
				__set_bit(vid, usb->synced_vlans);
			changed = true;
		}
	}
	return changed;
}

static void zx279133_usb_unbind_rtnl(struct zx279133_eth *eth)
{
	struct zx279133_usb_state *usb = &eth->usb;
	struct net_device *ndev;
	netdev_features_t saved_feat;

	ASSERT_RTNL();
	(void)zx279133_usb_sync_vlans_rtnl(eth, NULL);

	mutex_lock(&eth->datapath_lock);
	ndev = rcu_dereference_protected(usb->usb_ndev,
					 lockdep_is_held(&eth->datapath_lock));
	if (!ndev) {
		mutex_unlock(&eth->datapath_lock);
		return;
	}
	saved_feat = usb->gro_lro_saved;
	if (zx279133_flow_offload_reset(eth)) {
		usb->blocked = true;
		dev_err(eth->dev, "USB flow invalidation failed; rebind blocked\n");
	}
	zx279133_usb_stop_locked(eth);
	zx279133_qos_forget_dev(eth, ndev);
	zx279133_wifi_unbind_usb_vport(eth, ndev);
	RCU_INIT_POINTER(usb->usb_ndev, NULL);
	usb->vport = 0;
	usb->gro_lro_saved = 0;
	if (eth->hardware_prepared)
		zx279133_program_spa_uc_macs(eth);
	mutex_unlock(&eth->datapath_lock);

	synchronize_rcu();
	if (ndev->reg_state == NETREG_REGISTERED) {
		ndev->wanted_features =
			(ndev->wanted_features & ~(NETIF_F_GRO | NETIF_F_LRO)) |
			saved_feat;
		netdev_update_features(ndev);
	}
	dev_put(ndev);
}

static void zx279133_usb_work(struct work_struct *work)
{
	struct zx279133_usb_state *usb = container_of(work,
					struct zx279133_usb_state, work);
	struct zx279133_eth *eth = container_of(usb, struct zx279133_eth, usb);
	struct net_device *ndev, *cand = NULL;
	bool changed = false;
	int ret;

	rtnl_lock();
	mutex_lock(&eth->datapath_lock);
	ndev = rcu_dereference_protected(usb->usb_ndev,
					 lockdep_is_held(&eth->datapath_lock));
	if (ndev && !zx279133_usb_bind_eligible(eth, ndev)) {
		mutex_unlock(&eth->datapath_lock);
		zx279133_usb_unbind_rtnl(eth);
		changed = true;
		mutex_lock(&eth->datapath_lock);
		ndev = NULL;
	}
	if (!ndev && !usb->blocked && zx279133_usb_smac0_available(eth)) {
		struct net_device *iter;

		/* Prefer a running carrier-ready candidate if multiple exist */
		for_each_netdev(&init_net, iter) {
			if (!zx279133_usb_bind_eligible(eth, iter))
				continue;
			if (!cand ||
			    (netif_running(iter) && !netif_running(cand)))
				cand = iter;
		}
		if (cand)
			dev_hold(cand);
	}
	mutex_unlock(&eth->datapath_lock);

	if (cand) {
		netdev_features_t saved_feat =
			cand->wanted_features & (NETIF_F_GRO | NETIF_F_LRO);

		cand->wanted_features &= ~(NETIF_F_GRO | NETIF_F_LRO);
		netdev_update_features(cand);

		mutex_lock(&eth->datapath_lock);
		if (!rcu_access_pointer(usb->usb_ndev) && !usb->blocked &&
		    zx279133_usb_bind_eligible(eth, cand) &&
		    !zx279133_wifi_bind_usb_vport(eth, cand, &usb->vport)) {
			usb->gro_lro_saved = saved_feat;
			rcu_assign_pointer(usb->usb_ndev, cand);
			ndev = cand;
			cand = NULL;
			changed = true;
		}
		mutex_unlock(&eth->datapath_lock);

		if (cand) {
			if (cand->reg_state == NETREG_REGISTERED) {
				cand->wanted_features =
					(cand->wanted_features &
					 ~(NETIF_F_GRO | NETIF_F_LRO)) |
					saved_feat;
				netdev_update_features(cand);
			}
			dev_put(cand);
			cand = NULL;
		}
	}

	mutex_lock(&eth->datapath_lock);
	ndev = rcu_dereference_protected(usb->usb_ndev,
					 lockdep_is_held(&eth->datapath_lock));
	if (ndev) {
		zx279133_wifi_sync_usb_ifname(eth, ndev);
		if (eth->hardware_prepared) {
			bool prev_active = READ_ONCE(usb->smac0_active);

			if (netif_running(ndev) && !netif_is_bridge_port(ndev)) {
				ret = zx279133_usb_start_locked(eth);
				if (ret)
					dev_warn(eth->dev,
						 "USB SMAC0 activation failed: %d\n",
						 ret);
			} else {
				zx279133_usb_stop_locked(eth);
			}
			if (READ_ONCE(usb->smac0_active) != prev_active)
				changed = true;
			zx279133_program_spa_uc_macs(eth);
		}
	}
	mutex_unlock(&eth->datapath_lock);

	if (zx279133_usb_sync_vlans_rtnl(eth, ndev))
		changed = true;
	rtnl_unlock();

	if (changed) {
		if (eth->flow_offload)
			(void)zx279133_nppt_topology_reset(eth->flow_offload);
		zx279133_tun_schedule_refresh(eth);
	}
}

static int zx279133_usb_netdev_event(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct zx279133_usb_state *usb = container_of(nb,
					struct zx279133_usb_state, netdev_nb);
	struct zx279133_eth *eth = container_of(usb, struct zx279133_eth, usb);
	struct net_device *ndev = netdev_notifier_info_to_dev(ptr);

	if (!ndev || !net_eq(dev_net(ndev), &init_net))
		return NOTIFY_DONE;

	switch (event) {
	case NETDEV_REGISTER:
	case NETDEV_UP:
	case NETDEV_DOWN:
	case NETDEV_GOING_DOWN:
	case NETDEV_UNREGISTER:
	case NETDEV_CHANGE:
	case NETDEV_CHANGEUPPER:
	case NETDEV_CHANGENAME:
	case NETDEV_CHANGEADDR:
		if (zx279133_usb_dev_owned(eth, ndev) ||
		    zx279133_usb_is_candidate_dev(ndev))
			queue_work(system_long_wq, &usb->work);
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

#ifdef CONFIG_DEBUG_FS
static int zx279133_usb_debugfs_show(struct seq_file *seq, void *unused)
{
	struct zx279133_eth *eth = seq->private;
	struct zx279133_usb_state *usb = &eth->usb;
	struct zx279133_wifi_slot *slot = NULL;
	struct net_device *ndev;
	struct mii_bus *bus;
	int bmcr = -ENODEV;

	rtnl_lock();
	mutex_lock(&eth->datapath_lock);
	ndev = rcu_dereference_protected(usb->usb_ndev,
					 lockdep_is_held(&eth->datapath_lock));
	if (usb->vport >= ZX279133_WIFI_VPORT_BASE &&
	    usb->vport <= ZX279133_WIFI_VPORT_MAX)
		slot = &eth->wifi_slots[usb->vport - ZX279133_WIFI_VPORT_BASE];
	bus = usb->phy_bus ? usb->phy_bus : zx279133_usb_phy_bus(eth);
	if (bus) {
		bmcr = mdiobus_read(bus, ZX279133_USB_LOOP_PHY_ADDR, MII_BMCR);
		if (bus != usb->phy_bus)
			put_device(&bus->dev);
	}
	seq_printf(seq,
		   "ifname=%s driver=%s vport=%u d22_pc=%u..%u smac0_active=%u shaped=%u blocked=%u max_loop_mbps=940\n",
		   ndev ? ndev->name : "none", zx279133_usb_driver(ndev),
		   usb->vport, ZX279133_PPU_USB_D22_PC,
		   ZX279133_PPU_USB_D22_PC + ZX279133_PPU_USB_D22_WORDS - 1U, usb->smac0_active ? 1U : 0U,
		   zx279133_qos_port_shaped(eth, 0) ? 1U : 0U,
		   usb->blocked ? 1U : 0U);
	seq_printf(seq, "rx_ppu_pkts=%lld rx_ppu_bytes=%lld rx_punt_pkts=%lld\n",
		   slot ? (long long)atomic64_read(&slot->up_ppu_packets) : 0LL,
		   slot ? (long long)atomic64_read(&slot->up_ppu_bytes) : 0LL,
		   slot ? (long long)atomic64_read(&slot->up_punt_packets) : 0LL);
	seq_printf(seq, "slow_tx_pkts=%lld slow_tx_bytes=%lld slow_tx_drops=%lld\n",
		   (long long)atomic64_read(&usb->slow_tx_packets),
		   (long long)atomic64_read(&usb->slow_tx_bytes),
		   (long long)atomic64_read(&usb->slow_tx_drop));
	seq_printf(seq, "d22_egress_pkts=%lld d22_egress_bytes=%lld d22_egress_drops=%lld\n",
		   (long long)atomic64_read(&usb->dn_packets),
		   (long long)atomic64_read(&usb->dn_bytes),
		   (long long)atomic64_read(&usb->dn_drop));
	seq_printf(seq, "phy10_saved_bmcr=0x%04x ", usb->phy_bmcr);
	if (bmcr < 0)
		seq_printf(seq, "phy10_bmcr=unavailable(%d)\n", bmcr);
	else
		seq_printf(seq, "phy10_bmcr=0x%04x\n", bmcr);
	mutex_unlock(&eth->datapath_lock);
	rtnl_unlock();
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_usb_debugfs);
#endif

void zx279133_usb_exit(struct zx279133_eth *eth)
{
	if (!eth->usb.initialized)
		return;
	debugfs_remove(eth->usb.debugfs);
	eth->usb.debugfs = NULL;
	if (eth->usb.nb_registered) {
		unregister_netdevice_notifier(&eth->usb.netdev_nb);
		eth->usb.nb_registered = false;
	}
	cancel_work_sync(&eth->usb.work);
	rtnl_lock();
	zx279133_usb_unbind_rtnl(eth);
	eth->usb.initialized = false;
	rtnl_unlock();
}

static void zx279133_usb_cleanup(void *data)
{
	zx279133_usb_exit(data);
}

int zx279133_usb_init(struct zx279133_eth *eth)
{
	int ret;

	/*
	 * Zero-overhead bypass on DSA boards (SR1010), ZX279132 (G7615), or
	 * any board where SMAC0 / HW Port 1 is wired to a physical GE port.
	 */
	if (!zx279133_usb_smac0_available(eth))
		return 0;

	INIT_WORK(&eth->usb.work, zx279133_usb_work);
	eth->usb.netdev_nb.notifier_call = zx279133_usb_netdev_event;
	eth->usb.initialized = true;
	ret = devm_add_action_or_reset(eth->dev, zx279133_usb_cleanup, eth);
	if (ret)
		return ret;
	ret = register_netdevice_notifier(&eth->usb.netdev_nb);
	if (ret) {
		devm_release_action(eth->dev, zx279133_usb_cleanup, eth);
		zx279133_usb_exit(eth);
		return ret;
	}
	eth->usb.nb_registered = true;
#ifdef CONFIG_DEBUG_FS
	eth->usb.debugfs = debugfs_create_file("zx279133-usb", 0400, NULL, eth,
					       &zx279133_usb_debugfs_fops);
#endif
	queue_work(system_long_wq, &eth->usb.work);
	return 0;
}
