// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 / ZX279132 direct SMAC Gigabit Ethernet port driver.
 *
 * Exposes physical 1G RJ45 ports (lan1..lan4 on SMAC3..SMAC0) over the shared
 * NPPT IDM/SE/SSCH hardware datapath service.
 */
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/mii.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/phy.h>

#include "zx279133-lan.h"

#define ZX279133_DIRECT_GE_PORTS	4
#define ZX279133_GE_DRV_NAME		"zx279133-ge"

struct zx279133_ge_port {
	struct device *dev;
	struct net_device *ndev;
	struct zx279133_lan_service *service;
	struct device_node *phy_np;
	struct phy_device *phydev;
	unsigned int reg;
	u8 port_idx;
	u8 mac_idx;
	u8 hw_port;
	phy_interface_t interface;
	bool phy_started;
};

struct zx279133_ge_context {
	struct zx279133_ge_port *ports[ZX279133_DIRECT_GE_PORTS];
};

static void zx279133_ge_adjust_link(struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);
	struct phy_device *phydev = port->phydev;

	if (!phydev || !port->service || !port->service->ops)
		return;

	if (phydev->link) {
		if (port->service->ops->ge_link_up)
			port->service->ops->ge_link_up(port->service,
						       port->mac_idx,
						       phydev->speed,
						       phydev->duplex);
		netif_carrier_on(ndev);
		netif_tx_wake_all_queues(ndev);
		netdev_info(ndev, "Link is Up - %dMbps/%s\n",
			    phydev->speed,
			    phydev->duplex == DUPLEX_FULL ? "Full" : "Half");
	} else {
		netif_carrier_off(ndev);
		if (port->service->ops->ge_link_down)
			port->service->ops->ge_link_down(port->service,
							 port->mac_idx);
		netdev_info(ndev, "Link is Down\n");
	}
}

/*
 * Only apply ZTE's internal ZX279051 GE PHY shadow-register init (0x17=0x2448,
 * 0x15=0x0000) to on-die Clause-22 PHYs (MDIO addrs 10..13 without a third-party
 * external OUI), never to external RGMII/SGMII PHYs (Realtek, Motorcomm,
 * MaxLinear, Marvell, Airoha).
 */
static bool zx279133_is_internal_ge_phy(const struct phy_device *phydev,
					phy_interface_t iface)
{
	u32 oui;

	if (!phydev || phydev->is_c45)
		return false;
	if (iface != PHY_INTERFACE_MODE_INTERNAL &&
	    iface != PHY_INTERFACE_MODE_GMII &&
	    iface != PHY_INTERFACE_MODE_MII)
		return false;

	oui = phydev->phy_id & 0xfffffc00U;
	if (oui == 0x001cc800U || /* Realtek */
	    oui == 0x4f51e800U || /* Motorcomm */
	    oui == 0x67c9dc00U || /* MaxLinear */
	    oui == 0x01410c00U || /* Marvell */
	    oui == 0x03a2a400U)   /* Airoha */
		return false;

	return true;
}

static void zx279133_ge_phy_hw_init(struct zx279133_ge_port *port)
{
	struct phy_device *phydev = port->phydev;
	int bmcr;

	if (zx279133_is_internal_ge_phy(phydev, port->interface)) {
		phy_write(phydev, 0x17, 0x2448);
		phy_write(phydev, 0x15, 0x0000);
	}
	if (!phydev->is_c45) {
		bmcr = phy_read(phydev, MII_BMCR);
		if (bmcr >= 0) {
			bmcr &= ~BMCR_PDOWN;
			bmcr |= BMCR_ANENABLE | BMCR_ANRESTART;
			phy_write(phydev, MII_BMCR, bmcr);
		}
	}
}

static int zx279133_ge_bind_phy(struct zx279133_ge_port *port)
{
	struct phy_device *phydev;
	int ret;

	if (port->phydev)
		return 0;

	phydev = of_phy_find_device(port->phy_np);
	if (!phydev)
		return -EPROBE_DEFER;

	ret = phy_connect_direct(port->ndev, phydev, zx279133_ge_adjust_link,
				 port->interface);
	put_device(&phydev->mdio.dev);
	if (ret)
		return ret;

	port->phydev = phydev;
	return 0;
}

static int zx279133_ge_open(struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);
	int ret = 0;

	if (!port->service || !port->service->ops)
		return -ENETDOWN;

	if (!port->phydev) {
		ret = zx279133_ge_bind_phy(port);
		if (ret)
			return ret;
	}

	if (port->service->ops->ge_open) {
		ret = port->service->ops->ge_open(port->service,
						  port->port_idx);
		if (ret)
			return ret;
	}

	if (port->phydev && !port->phy_started) {
		zx279133_ge_phy_hw_init(port);
		phy_start(port->phydev);
		phy_start_aneg(port->phydev);
		port->phy_started = true;
	}

	netif_tx_start_all_queues(ndev);
	return 0;
}

static int zx279133_ge_stop(struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	netif_tx_stop_all_queues(ndev);
	if (port->phydev && port->phy_started) {
		phy_stop(port->phydev);
		port->phy_started = false;
	}
	netif_carrier_off(ndev);

	if (port->service && port->service->ops &&
	    port->service->ops->ge_stop)
		port->service->ops->ge_stop(port->service,
					    port->port_idx);

	return 0;
}

static netdev_tx_t zx279133_ge_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (unlikely(!port->service || !port->service->ops ||
		     !port->service->ops->ge_xmit)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	return port->service->ops->ge_xmit(port->service, skb, ndev,
					   port->hw_port);
}

static void zx279133_ge_tx_timeout(struct net_device *ndev, unsigned int txqueue)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (port->service && port->service->ops &&
	    port->service->ops->netdev_tx_timeout)
		port->service->ops->netdev_tx_timeout(port->service, ndev,
						      txqueue);
}

static void zx279133_ge_get_stats64(struct net_device *ndev,
				    struct rtnl_link_stats64 *stats)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (port->service && port->service->ops &&
	    port->service->ops->netdev_get_stats64)
		port->service->ops->netdev_get_stats64(port->service, ndev,
						       stats);
	else
		dev_get_tstats64(ndev, stats);
}

static int zx279133_ge_change_mtu(struct net_device *ndev, int new_mtu)
{
	if (new_mtu < ETH_MIN_MTU || new_mtu > ZX279133_LAN_USER_MAX_MTU)
		return -EINVAL;

	WRITE_ONCE(ndev->mtu, new_mtu);
	return 0;
}

static int zx279133_ge_set_mac_address(struct net_device *ndev, void *p)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);
	int ret = eth_mac_addr(ndev, p);

	if (!ret)
		zx279133_lan_service_ge_rx_mode(port->service);
	return ret;
}

static void zx279133_ge_set_rx_mode(struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	zx279133_lan_service_ge_rx_mode(port->service);
}

static int zx279133_ge_setup_tc(struct net_device *ndev,
				enum tc_setup_type type, void *type_data)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (!zx279133_lan_service_valid(port->service))
		return -EOPNOTSUPP;
	return zx279133_lan_service_netdev_setup_tc(port->service, ndev,
						    type, type_data);
}

static int zx279133_ge_vlan_rx_add_vid(struct net_device *ndev, __be16 proto,
				       u16 vid)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	return zx279133_lan_service_ge_vlan_update(port->service, proto,
						   vid, true);
}

static int zx279133_ge_vlan_rx_kill_vid(struct net_device *ndev, __be16 proto,
					u16 vid)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	return zx279133_lan_service_ge_vlan_update(port->service, proto,
						   vid, false);
}

static const struct net_device_ops zx279133_ge_netdev_ops = {
	.ndo_open = zx279133_ge_open,
	.ndo_stop = zx279133_ge_stop,
	.ndo_start_xmit = zx279133_ge_xmit,
	.ndo_tx_timeout = zx279133_ge_tx_timeout,
	.ndo_get_stats64 = zx279133_ge_get_stats64,
	.ndo_change_mtu = zx279133_ge_change_mtu,
	.ndo_set_mac_address = zx279133_ge_set_mac_address,
	.ndo_set_rx_mode = zx279133_ge_set_rx_mode,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_setup_tc = zx279133_ge_setup_tc,
	.ndo_vlan_rx_add_vid = zx279133_ge_vlan_rx_add_vid,
	.ndo_vlan_rx_kill_vid = zx279133_ge_vlan_rx_kill_vid,
};

static void zx279133_ge_get_drvinfo(struct net_device *ndev,
				    struct ethtool_drvinfo *info)
{
	strscpy(info->driver, ZX279133_GE_DRV_NAME, sizeof(info->driver));
}

static int zx279133_ge_get_link_ksettings(struct net_device *ndev,
					  struct ethtool_link_ksettings *cmd)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (!port->phydev)
		return -ENODEV;
	return phy_ethtool_get_link_ksettings(ndev, cmd);
}

static int zx279133_ge_set_link_ksettings(struct net_device *ndev,
					  const struct ethtool_link_ksettings *cmd)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	if (!port->phydev)
		return -ENODEV;
	return phy_ethtool_set_link_ksettings(ndev, cmd);
}

static u32 zx279133_ge_get_link(struct net_device *ndev)
{
	struct zx279133_ge_port *port = netdev_priv(ndev);

	return port->phydev ? port->phydev->link : 0;
}

static const struct ethtool_ops zx279133_ge_ethtool_ops = {
	.get_drvinfo = zx279133_ge_get_drvinfo,
	.get_link = zx279133_ge_get_link,
	.get_link_ksettings = zx279133_ge_get_link_ksettings,
	.set_link_ksettings = zx279133_ge_set_link_ksettings,
};

static void zx279133_ge_release_port(void *data)
{
	struct zx279133_ge_port *port = data;

	if (port->service && port->service->ops &&
	    port->service->ops->ge_unregister)
		port->service->ops->ge_unregister(port->service,
						  port->port_idx);

	if (port->phydev) {
		if (port->phy_started) {
			phy_stop(port->phydev);
			port->phy_started = false;
		}
		phy_disconnect(port->phydev);
		port->phydev = NULL;
	}
	if (port->phy_np) {
		of_node_put(port->phy_np);
		port->phy_np = NULL;
	}
}

static int zx279133_ge_register_port(struct platform_device *pdev,
				     struct zx279133_ge_context *ctx,
				     struct device_node *port_np,
				     struct zx279133_lan_service *service)
{
	struct device *dev = &pdev->dev;
	struct device_node *phy_np;
	struct phy_device *phy_probe;
	struct zx279133_ge_port *port;
	struct net_device *ndev;
	phy_interface_t iface;
	u32 reg;
	int ret;
	char name[IFNAMSIZ];
	u8 port_idx, mac_idx, hw_port;

	ret = of_property_read_u32(port_np, "reg", &reg);
	if (ret)
		return ret;

	switch (reg) {
	case 3:
		strscpy(name, "lan1", sizeof(name));
		port_idx = 0;
		mac_idx = 3; /* SMAC3 */
		hw_port = 4;
		break;
	case 2:
		strscpy(name, "lan2", sizeof(name));
		port_idx = 1;
		mac_idx = 2; /* SMAC2 */
		hw_port = 3;
		break;
	case 1:
		strscpy(name, "lan3", sizeof(name));
		port_idx = 2;
		mac_idx = 1; /* SMAC1 */
		hw_port = 2;
		break;
	case 0:
		strscpy(name, "lan4", sizeof(name));
		port_idx = 3;
		mac_idx = 0; /* SMAC0 */
		hw_port = 1;
		break;
	default:
		return 0;
	}

	{
		const char *port_label = NULL;

		if (port_np &&
		    !of_property_read_string(port_np, "label", &port_label) &&
		    port_label && port_label[0] && dev_valid_name(port_label) &&
		    !strchr(port_label, '%'))
			strscpy(name, port_label, sizeof(name));
	}

	ret = of_get_phy_mode(port_np, &iface);
	if (ret)
		return ret;

	phy_np = of_parse_phandle(port_np, "phy-handle", 0);
	if (!phy_np)
		return -EINVAL;

	phy_probe = of_phy_find_device(phy_np);
	if (!phy_probe) {
		of_node_put(phy_np);
		return -EPROBE_DEFER;
	}
	put_device(&phy_probe->mdio.dev);

	ndev = devm_alloc_etherdev_mqs(dev, sizeof(*port),
				       ZX279133_CPU_TX_QUEUES,
				       ZX279133_CPU_RX_QUEUES);
	if (!ndev) {
		of_node_put(phy_np);
		return -ENOMEM;
	}

	SET_NETDEV_DEV(ndev, dev);
	strscpy(ndev->name, name, IFNAMSIZ);
	eth_hw_addr_random(ndev);
	ndev->netdev_ops = &zx279133_ge_netdev_ops;
	ndev->ethtool_ops = &zx279133_ge_ethtool_ops;
	ndev->watchdog_timeo = HZ;
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = ZX279133_LAN_USER_MAX_MTU;
	ndev->priv_flags |= IFF_LIVE_ADDR_CHANGE;
	ndev->hw_features |= NETIF_F_HW_TC | NETIF_F_RXHASH |
			     NETIF_F_HW_VLAN_CTAG_FILTER;
	ndev->features |= NETIF_F_HW_TC | NETIF_F_RXHASH |
			  NETIF_F_HW_VLAN_CTAG_FILTER;
	if (!of_machine_is_compatible("zte,zx279132")) {
		ndev->hw_features |= NETIF_F_HW_CSUM | NETIF_F_RXCSUM;
		ndev->features |= NETIF_F_HW_CSUM | NETIF_F_RXCSUM;
		ndev->vlan_features |= NETIF_F_HW_CSUM | NETIF_F_RXCSUM;
	}
	ndev->tstats = devm_netdev_alloc_pcpu_stats(dev, struct pcpu_sw_netstats);
	if (!ndev->tstats) {
		of_node_put(phy_np);
		return -ENOMEM;
	}

	netif_carrier_off(ndev);
	netif_tx_stop_all_queues(ndev);

	port = netdev_priv(ndev);
	port->dev = dev;
	port->ndev = ndev;
	port->service = service;
	port->reg = reg;
	port->port_idx = port_idx;
	port->mac_idx = mac_idx;
	port->hw_port = hw_port;
	port->interface = iface;
	port->phy_np = phy_np;

	ctx->ports[port_idx] = port;

	if (service->ops->ge_register) {
		ret = service->ops->ge_register(service, port_idx,
						mac_idx, hw_port, ndev);
		if (ret) {
			of_node_put(port->phy_np);
			port->phy_np = NULL;
			return ret;
		}
	}

	ret = devm_add_action_or_reset(dev, zx279133_ge_release_port, port);
	if (ret)
		return ret;

	ret = devm_register_netdev(dev, ndev);
	if (ret)
		return ret;

	ret = zx279133_ge_bind_phy(port);
	if (ret)
		return dev_err_probe(dev, ret, "%s: failed to bind PHY\n", name);

	dev_info(dev, "%s: physical port registered (SMAC%u, HW port %u)\n",
		 name, mac_idx, hw_port);
	return 0;
}

static int zx279133_ge_probe(struct platform_device *pdev)
{
	struct zx279133_lan_service *service;
	struct device_node *child;
	struct zx279133_ge_context *ctx;
	int ret;

	service = dev_get_drvdata(pdev->dev.parent);
	if (!service || !service->ops)
		return -EPROBE_DEFER;

	ctx = devm_kzalloc(&pdev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	platform_set_drvdata(pdev, ctx);

	for_each_available_child_of_node(pdev->dev.of_node, child) {
		if (!of_node_name_eq(child, "port"))
			continue;
		ret = zx279133_ge_register_port(pdev, ctx, child, service);
		if (ret) {
			of_node_put(child);
			return ret;
		}
	}
	return 0;
}

static const struct of_device_id zx279133_ge_of_match[] = {
	{ .compatible = "zte,zx279133-direct-ge-ports" },
	{ .compatible = "zte,zx279132-ge-ports" },
	{ .compatible = "zte,zx279133-sg351-ge-ports" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx279133_ge_of_match);

static struct platform_driver zx279133_ge_driver = {
	.probe = zx279133_ge_probe,
	.driver = {
		.name = ZX279133_GE_DRV_NAME,
		.of_match_table = zx279133_ge_of_match,
	},
};
module_platform_driver(zx279133_ge_driver);

MODULE_DESCRIPTION("ZTE ZX279133/ZX279132 direct Gigabit Ethernet port driver");
MODULE_AUTHOR("ZWRT Team");
MODULE_ALIAS("platform:zx279133-ge");
MODULE_ALIAS("platform:zx279133-sg351-ge");
MODULE_LICENSE("GPL");
