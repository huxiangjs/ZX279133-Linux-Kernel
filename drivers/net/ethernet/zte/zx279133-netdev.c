// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/filter.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/if_vlan.h>
#include <linux/io.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <linux/of_mdio.h>
#include <linux/phy.h>
#include <linux/phylink.h>
#include <linux/pm_runtime.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>

#include <net/page_pool/helpers.h>
#include <net/xdp.h>
#include <net/xdp_sock_drv.h>

#include <linux/unaligned.h>

#include "zx279133.h"
#include "zx279133-lan.h"

static bool companion_miniolt_netdev;
module_param(companion_miniolt_netdev, bool, 0444);
MODULE_PARM_DESC(companion_miniolt_netdev,
		 "Expose the companion 0x0701 mini-OLT management netdev");

u32 zx279133_tx_pon_control = 0x080003ff;
EXPORT_SYMBOL_GPL(zx279133_tx_pon_control);
module_param_named(tx_pon_control, zx279133_tx_pon_control, uint, 0644);

u16 zx279133_omcc_gem_id = 0x3ff;
EXPORT_SYMBOL_GPL(zx279133_omcc_gem_id);

u32 (*zx279133_pon_tx_ctrl_hook)(const struct sk_buff *skb);
EXPORT_SYMBOL_GPL(zx279133_pon_tx_ctrl_hook);

int (*zx279133_pon_flow_gem_hook)(u16 vlan_id, u8 pcp, u16 *gem_id,
				  u8 *tcont_idx);
EXPORT_SYMBOL_GPL(zx279133_pon_flow_gem_hook);

int (*zx279133_pon_l2br_info_hook)(u16 subif_vid, u8 subif_pcp,
				   bool has_pcp_map,
				   struct zte_pon_l2br_port_info *out);
EXPORT_SYMBOL_GPL(zx279133_pon_l2br_info_hook);

void (*zx279133_pon_rx_fixup_hook)(struct sk_buff *skb);
EXPORT_SYMBOL_GPL(zx279133_pon_rx_fixup_hook);

void (*zx279133_pon_rx_omci_hook)(const u8 *data, unsigned int len, u32 word1);
EXPORT_SYMBOL_GPL(zx279133_pon_rx_omci_hook);

static int zx279133_shared_idm_prepare(struct zx279133_eth *eth)
{
	int ret;

	ret = zx279133_idm_tx_prepare(eth);
	if (ret)
		return ret;
	eth->tx_stopping = false;

	ret = zx279133_idm_rx_prepare(eth);
	if (ret) {
		zx279133_idm_tx_release(eth, true);
		return ret;
	}

	page_pool_enable_direct_recycling(eth->rx_page_pool, &eth->napi);
	page_pool_enable_direct_recycling(eth->lan_rx_page_pool, &eth->lan_napi);
	napi_enable(&eth->lan_napi);
	napi_enable(&eth->rls_napi);
	napi_enable(&eth->napi);
	WRITE_ONCE(eth->napi_enabled, true);

	return 0;
}

static void zx279133_shared_rx_start(struct zx279133_eth *eth)
{
	u32 unmask = ZX279133_IDM_NAPI_MASK | ZX279133_IDM_WIFI_MASK;

	spin_lock_irq(&eth->irq_lock);
	WRITE_ONCE(eth->rx_running, true);
	spin_unlock_irq(&eth->irq_lock);
	enable_irq(eth->irqs[1]);
	eth->rx_irq_enabled = true;
	enable_irq(eth->irqs[2]);
	eth->idm_wifi_irq_enabled = true;
	enable_irq(eth->irqs[3]);
	eth->idm_rls_irq_enabled = true;
	enable_irq(eth->irqs[4]);
	eth->idm_local_irq_enabled = true;
	spin_lock_irq(&eth->irq_lock);
	if (zx279133_idm_rls_wanted(eth))
		unmask |= zx279133_idm_rls_mask(eth);
	zx279133_idm_set_masked(eth, unmask, false);
	spin_unlock_irq(&eth->irq_lock);
}

static void zx279133_shared_rx_stop(struct zx279133_eth *eth)
{
	unsigned long flags;

	spin_lock_irqsave(&eth->irq_lock, flags);
	WRITE_ONCE(eth->rx_running, false);
	zx279133_idm_set_masked(eth,
				ZX279133_IDM_NAPI_MASK |
				ZX279133_IDM_WIFI_MASK |
				zx279133_idm_rls_mask(eth), true);
	spin_unlock_irqrestore(&eth->irq_lock, flags);
	cancel_delayed_work_sync(&eth->rx_refill_work);
	if (eth->idm_local_irq_enabled) {
		disable_irq(eth->irqs[4]);
		eth->idm_local_irq_enabled = false;
	}
	if (eth->idm_wifi_irq_enabled) {
		disable_irq(eth->irqs[2]);
		eth->idm_wifi_irq_enabled = false;
	}
	if (eth->idm_rls_irq_enabled) {
		disable_irq(eth->irqs[3]);
		eth->idm_rls_irq_enabled = false;
	}
	if (eth->rx_irq_enabled) {
		disable_irq(eth->irqs[1]);
		eth->rx_irq_enabled = false;
	}
	if (eth->napi_enabled) {
		napi_disable(&eth->lan_napi);
		napi_disable(&eth->rls_napi);
		napi_disable(&eth->napi);
		WRITE_ONCE(eth->napi_enabled, false);
		page_pool_disable_direct_recycling(eth->rx_page_pool);
		page_pool_disable_direct_recycling(eth->lan_rx_page_pool);
	}
}

static bool zx279133_shared_tx_pause(struct zx279133_eth *eth)
{
	/* Publish the quiesce state before stopping either logical queue so TX
	 * completion reclaim cannot wake one between the two disable calls.
	 */
	WRITE_ONCE(eth->tx_stopping, true);
	/* XDP and XSK producers test tx_stopping before taking tx_lock from
	 * softirq context; wait for any that passed the test to finish.
	 */
	synchronize_net();
	if (netif_running(eth->ndev))
		netif_tx_disable(eth->ndev);
	if (eth->lan_ndev && netif_running(eth->lan_ndev))
		netif_tx_disable(eth->lan_ndev);
	{
		struct net_device *miniolt;

		rcu_read_lock();
		miniolt = rcu_dereference(eth->miniolt_ndev);
		if (miniolt && netif_running(miniolt))
			netif_tx_disable(miniolt);
		rcu_read_unlock();
	}
	{
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		int p;

		if (pon && netif_running(pon))
			netif_tx_disable(pon);
		for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
			struct net_device *pdev = READ_ONCE(eth->phys_ports[p].ndev);

			if (pdev && netif_running(pdev))
				netif_tx_disable(pdev);
		}
	}
	cancel_delayed_work_sync(&eth->tx_reclaim_work);

	return zx279133_idm_tx_drain(eth);
}

static void zx279133_shared_tx_resume(struct zx279133_eth *eth)
{
	bool rearm;

	WRITE_ONCE(eth->tx_stopping, false);
	spin_lock_bh(&eth->tx_lock);
	rearm = zx279133_idm_tx_pending(eth);
	spin_unlock_bh(&eth->tx_lock);
	if (rearm)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));
	if ((eth->datapath_users & ZX279133_DATAPATH_USER_WAN) &&
	    netif_running(eth->ndev)) {
		struct net_device *miniolt;

		netif_tx_wake_all_queues(eth->ndev);
		rcu_read_lock();
		miniolt = rcu_dereference(eth->miniolt_ndev);
		if (miniolt && netif_running(miniolt))
			netif_tx_wake_all_queues(miniolt);
		rcu_read_unlock();
	}
	if ((eth->datapath_users & ZX279133_DATAPATH_USER_LAN) &&
	    eth->lan_datapath_ready && eth->lan_ndev &&
	    netif_running(eth->lan_ndev))
		netif_tx_wake_all_queues(eth->lan_ndev);
	if (eth->multi_port_mode) {
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		int p;

		if ((eth->datapath_users & ZX279133_DATAPATH_USER_PON) &&
		    pon && netif_running(pon))
			netif_tx_wake_all_queues(pon);
		for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
			struct net_device *pdev = READ_ONCE(eth->phys_ports[p].ndev);

			if ((eth->datapath_users & ZX279133_DATAPATH_USER_PORT(p)) &&
			    pdev && netif_running(pdev))
				netif_tx_wake_all_queues(pdev);
		}
	}
}

static void zx279133_shared_idm_release(struct zx279133_eth *eth,
					struct net_device *ndev,
					bool tx_quiesced)
{
	if (!tx_quiesced) {
		netdev_warn(ndev,
			    "TX did not quiesce; shutting down hardware before release\n");
		zx279133_xmac_set_enabled(eth, false);
		zx279133_route_set(eth, false);
		/* Stop future IDM fetches from the DMA-coherent descriptor ring
		 * while its clocks are still available. Pending payload mappings are
		 * released only after the remaining NPPT pipeline is shut down.
		 */
		zx279133_idm_tx_deactivate(eth);
		if (!eth->multi_port_mode) {
			zx279133_qos_stop(eth);
			zx279133_hardware_unprepare(eth);
		}
	}
	zx279133_idm_tx_release(eth, tx_quiesced);
	if (tx_quiesced && !eth->multi_port_mode)
		zx279133_hardware_unprepare(eth);
	zx279133_idm_rx_release(eth);
}

static int zx279133_open(struct net_device *ndev)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	bool first_user;
	int ret;

	mutex_lock(&eth->datapath_lock);
	if (eth->datapath_users & ZX279133_DATAPATH_USER_WAN) {
		ret = -EBUSY;
		goto out_unlock;
	}
	first_user = !eth->datapath_users;

	if (!eth->hardware_prepared) {
		ret = zx279133_hardware_prepare(eth);
		if (ret)
			goto out_unlock;
	} else {
		zx279133_program_spa_cpu_mac(eth, ndev->dev_addr);
		ret = zx279133_program_wanid_cpu_mac(eth, ndev->dev_addr);
		if (ret)
			goto out_unlock;
		zx279133_program_spa_uc_macs(eth);
	}

	/* The XPCS platform runtime reference belongs to the shared
	 * hardware lifetime. hardware_unprepare() clears PCS bypass and
	 * must run before the last reference is dropped.
	 */
	if (!eth->xpcs_runtime_held) {
		ret = pm_runtime_resume_and_get(eth->xpcs_mdiodev->bus->parent);
		if (ret < 0)
			goto err_hardware_unprepare;
		eth->xpcs_runtime_held = true;
	}

	{
		struct device_node *phy_np;
		struct phy_device *phydev;

		phy_np = of_parse_phandle(ndev->dev.parent->of_node,
					  "phy-handle", 0);
		if (phy_np) {
			phydev = of_phy_find_device(phy_np);
			of_node_put(phy_np);
			if (phydev) {
				phy_interface_copy(
					phydev->host_interfaces,
					eth->phylink_config.supported_interfaces);
				phy_device_free(phydev);
			}
		}
	}
	ret = phylink_of_phy_connect(eth->phylink, ndev->dev.parent->of_node, 0);
	if (ret)
		goto err_hardware_unprepare;

	if (!eth->tx_prepared || !eth->rx_prepared) {
		ret = zx279133_shared_idm_prepare(eth);
		if (ret) {
			phylink_disconnect_phy(eth->phylink);
			goto err_hardware_unprepare;
		}
	}

	phylink_start(eth->phylink);
	if (!READ_ONCE(eth->rx_running))
		zx279133_shared_rx_start(eth);
	eth->datapath_users |= ZX279133_DATAPATH_USER_WAN;
	netif_tx_start_all_queues(ndev);
	mutex_unlock(&eth->datapath_lock);

	return 0;
err_hardware_unprepare:
	if (first_user && !eth->multi_port_mode) {
		zx279133_hardware_unprepare(eth);
		if (eth->xpcs_runtime_held) {
			pm_runtime_put(eth->xpcs_mdiodev->bus->parent);
			eth->xpcs_runtime_held = false;
		}
	}
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_xmac_close(struct zx279133_eth *eth, u32 base, u32 ctrl)
{
	void __iomem *reg = eth->base + base + ctrl;

	writel(readl(reg) & ~ZX279133_XMAC_ENABLE, reg);
}

/*
 * Leave the NPPT quiet for whatever runs next. Nothing else stops it on
 * reboot or kexec: the LAN switch keeps its share of the datapath until it
 * is removed, so frames still arriving would be written by DMA into memory
 * that a kexec'ed kernel already uses. Close both MACs so that nothing more
 * comes in, then stop the interrupts and the IDM descriptor fetches, and
 * leave the rest as it is: undoing the whole setup here with
 * zx279133_hardware_unprepare() was followed by a reset of the board about
 * a second later, every time.
 */
void zx279133_shutdown(struct zx279133_eth *eth)
{
	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared) {
		mutex_lock(&eth->xmac_lock);
		zx279133_xmac_close(eth, ZX279133_XMAC0_BASE,
				    ZX279133_XMAC_RX_CTRL);
		zx279133_xmac_close(eth, ZX279133_XMAC1_BASE,
				    ZX279133_XMAC_RX_CTRL);
		mutex_unlock(&eth->xmac_lock);
		zx279133_shared_rx_stop(eth);
		zx279133_shared_tx_pause(eth);
		mutex_lock(&eth->xmac_lock);
		zx279133_xmac_close(eth, ZX279133_XMAC0_BASE,
				    ZX279133_XMAC_TX_CTRL);
		zx279133_xmac_close(eth, ZX279133_XMAC1_BASE,
				    ZX279133_XMAC_TX_CTRL);
		mutex_unlock(&eth->xmac_lock);
		zx279133_route_set(eth, false);
		zx279133_idm_tx_deactivate(eth);
	}
	mutex_unlock(&eth->datapath_lock);
}

static int zx279133_stop(struct net_device *ndev)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	bool last_user;
	bool tx_quiesced;

	mutex_lock(&eth->datapath_lock);
	phylink_stop(eth->phylink);
	phylink_disconnect_phy(eth->phylink);
	WRITE_ONCE(eth->primary_link_up, false);
	eth->datapath_users &= ~ZX279133_DATAPATH_USER_WAN;

	if (!eth->multi_port_mode) {
		last_user = !eth->datapath_users;
		if (last_user)
			zx279133_shared_rx_stop(eth);
		tx_quiesced = zx279133_shared_tx_pause(eth);
		if (last_user) {
			zx279133_shared_idm_release(eth, ndev, tx_quiesced);
			if (eth->xpcs_runtime_held) {
				pm_runtime_put(eth->xpcs_mdiodev->bus->parent);
				eth->xpcs_runtime_held = false;
			}
		} else {
			if (!tx_quiesced)
				netdev_warn(ndev,
					    "shared TX did not quiesce while LAN remains active\n");
			zx279133_shared_tx_resume(eth);
		}
	}
	mutex_unlock(&eth->datapath_lock);
	if (eth->multi_port_mode)
		zx279133_wan_port_schedule_sync(eth);

	return 0;
}

static bool zx279133_tx_csum_supported(struct sk_buff *skb)
{
	const struct iphdr *iph;
	unsigned int network = skb_network_offset(skb);
	unsigned int transport = skb_transport_offset(skb);

	if (skb->protocol != htons(ETH_P_IP) || skb->encapsulation ||
	    network > 63 || transport > 63 ||
	    skb_checksum_start_offset(skb) != transport ||
	    skb->csum_offset != offsetof(struct tcphdr, check) ||
	    skb_csum_is_sctp(skb))
		return false;
	if (!pskb_may_pull(skb, transport + sizeof(struct tcphdr)))
		return false;
	iph = ip_hdr(skb);
	/* DSA may have padded a short frame before it reaches the conduit.
	 * IDM must not include that Ethernet padding in its TCP checksum.
	 */
	return iph->version == 4 && iph->ihl >= 5 &&
		skb->len - network == ntohs(iph->tot_len) &&
		transport == network + iph->ihl * 4 &&
		iph->protocol == IPPROTO_TCP;
}

static netdev_tx_t zx279133_start_xmit_common(struct sk_buff *skb,
					      struct net_device *hw_ndev,
					      struct net_device *ndev)
{
	struct zx279133_eth *eth = netdev_priv(hw_ndev);
	unsigned int queue = skb_get_queue_mapping(skb);
	struct zx279133_tx_ring *tx = &eth->tx[queue];
	struct netdev_queue *txq = netdev_get_tx_queue(ndev, queue);
	struct zx279133_idm_desc *desc;
	struct zx279133_tx_slot *slot;
	dma_addr_t dma;
	u16 producer;
	u8 tx_port;
	u32 pon_ctrl = 0;
	bool is_pon_tx = eth->multi_port_mode && ndev == eth->pon_ndev;
	bool arm_reclaim;
	bool hw_csum = false;
	bool sw_csum = false;

	spin_lock_bh(&eth->tx_lock);
	/*
	 * Reclaim on every send, not only when the ring is about to overflow.
	 * TX completion is otherwise polled only at the end of an RX NAPI run
	 * or from the 10 ms reclaim work (HZ=100 makes 10 ms its floor), so a
	 * TX-only flow - UDP with no returning ACKs - is throttled to roughly
	 * (BQL in-flight limit) / 10 ms, and TCP TX stalls whenever BQL stops
	 * the queue.  Reclaiming here keeps the in-flight window small, lets
	 * DQL observe timely completions and removes the dependency on
	 * inbound traffic.
	 */
	if (likely(tx->pending))
		zx279133_idm_tx_reclaim_queue_locked(eth, queue);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1)) {
		netif_stop_subqueue(ndev, queue);
		txq_trans_update(ndev, txq);
		zx279133_idm_tx_flush_queue_locked(eth, queue);
		spin_unlock_bh(&eth->tx_lock);
		return NETDEV_TX_BUSY;
	}
	spin_unlock_bh(&eth->tx_lock);

	if (skb_linearize(skb))
		goto drop;
	if (unlikely(READ_ONCE(eth->l2br_active_count) > 0))
		zx279133_nppt_l2br_observe_skb(eth, ndev, skb);
	{
		bool is_miniolt_tx = eth->zx201_tagging &&
			ndev == rcu_access_pointer(eth->miniolt_ndev);
		bool is_comp_lan_tx = eth->zx201_tagging &&
			ndev == rcu_access_pointer(eth->companion_lan_ndev);
		unsigned int min_len = (eth->zx201_tagging &&
					(ndev == eth->ndev || is_miniolt_tx ||
					 is_comp_lan_tx)) ?
				       ETH_ZLEN + ZX279133_ZX201_TAG_LEN :
				       ETH_ZLEN;

		/* The PPU derives the L4 insertion offset from the descriptor.
		 * Insert the private 0x0703 tag first so network/transport
		 * offsets become 18/38; deciding CHECKSUM_PARTIAL before the
		 * tag would leave stale 14/34 offsets and write the checksum
		 * into the tag slot.  Gate hw_csum on min_len (64 B when
		 * tagged) so skb_put_padto() never appends padding after
		 * hw_csum has been selected.
		 */
		if (eth->zx201_tagging &&
		    (ndev == eth->ndev || is_comp_lan_tx)) {
			if (skb_cow_head(skb, ZX279133_ZX201_TAG_LEN))
				goto drop;
			skb_push(skb, ZX279133_ZX201_TAG_LEN);
			memmove(skb->data, skb->data + ZX279133_ZX201_TAG_LEN,
				2 * ETH_ALEN);
			put_unaligned_be16(ZX279133_ZX201_TAG_TPID,
					  skb->data + 2 * ETH_ALEN);
			put_unaligned_be16(0, skb->data + 2 * ETH_ALEN + 2);
		}
		if (skb->ip_summed == CHECKSUM_PARTIAL) {
			hw_csum = !eth->is_zx279132 && !is_pon_tx &&
				!is_miniolt_tx && zx279133_tx_hw_csum &&
				skb->len >= min_len &&
				zx279133_tx_csum_supported(skb);
			if (!hw_csum) {
				if (skb_checksum_help(skb))
					goto drop;
				sw_csum = true;
			}
		}
		if (skb_put_padto(skb, min_len)) {
			spin_lock_bh(&eth->tx_lock);
			zx279133_idm_tx_flush_queue_locked(eth, queue);
			spin_unlock_bh(&eth->tx_lock);
			zx279133_stats_tx_dropped(eth, ndev);
			return NETDEV_TX_OK;
		}
	}
	if (eth->multi_port_mode) {
		if (ndev == eth->ndev ||
		    (eth->zx201_tagging &&
		     (ndev == rcu_access_pointer(eth->miniolt_ndev) ||
		      ndev == rcu_access_pointer(eth->companion_lan_ndev)))) {
			tx_port = eth->primary_hw_port;
		} else if (is_pon_tx) {
			tx_port = 6;
		} else {
			int p;
			tx_port = 4;
			for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
				if (eth->phys_ports[p].ndev == ndev) {
					tx_port = eth->phys_ports[p].hw_port;
					break;
				}
			}
		}
	} else {
		tx_port = ndev != hw_ndev ? ZX279133_LAN_TX_PORT : zx279133_tx_port;
	}

	if (is_pon_tx) {
		u32 (*tx_ctrl_fn)(const struct sk_buff *) =
			READ_ONCE(zx279133_pon_tx_ctrl_hook);

		if (tx_ctrl_fn) {
			pon_ctrl = tx_ctrl_fn(skb);
		} else {
			u8 qid = zx279133_skb_sqm_qid(skb, 0, false);

			pon_ctrl = READ_ONCE(zx279133_tx_pon_control);
			if ((pon_ctrl & 0xfe000000U) == 0x08000000U ||
			    (pon_ctrl & 0xfff80000U) == 0x1e080000U)
				pon_ctrl = (pon_ctrl & ~0x00070000U) |
					   ((u32)qid << 16);
		}
	}

	dma = dma_map_single(eth->dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(eth->dev, dma))
		goto drop;

	spin_lock_bh(&eth->tx_lock);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1))
		zx279133_idm_tx_reclaim_queue_locked(eth, queue);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1)) {
		netif_stop_subqueue(ndev, queue);
		txq_trans_update(ndev, txq);
		zx279133_idm_tx_flush_queue_locked(eth, queue);
		spin_unlock_bh(&eth->tx_lock);
		dma_unmap_single(eth->dev, dma, skb->len, DMA_TO_DEVICE);
		zx279133_stats_tx_dropped(eth, ndev);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	producer = tx->producer;
	desc = eth->tx_descs + (ZX279133_IDM_CPU_TX_FIRST + queue) *
		ZX279133_IDM_TX_DEPTH + producer;
	slot = &tx->slots[producer];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(dma));
	{
		u32 length_flags = (skb->len << 1) |
				   (zx279133_tx_selector & 0xff) << 24 |
				   (zx279133_tx_word4_bit23 ? BIT(23) : 0);
		u32 metadata0 = ZX279133_IDM_TX_CONTROL |
				(is_pon_tx ? 0 : ((tx_port & 0xff) << 16));

		if (hw_csum) {
			length_flags |= BIT(15);
			metadata0 |= (skb_network_offset(skb) * 2) & 0x7f;
			metadata0 |= ((skb_transport_offset(skb) * 2) & 0x7f) << 8;
		}
		desc->length_flags = cpu_to_le32(length_flags);
		desc->metadata[0] = cpu_to_le32(metadata0);
	}
	if (is_pon_tx) {
		desc->metadata[4] = cpu_to_le32(pon_ctrl);
	} else if (tx_port == 6 && !eth->multi_port_mode) {
		u32 ctrl = READ_ONCE(zx279133_tx_pon_control);
		u8 qid = zx279133_skb_sqm_qid(skb, 0, false);

		if (qid &&
		    ((ctrl & 0xfe000000U) == 0x08000000U ||
		     (ctrl & 0xfff80000U) == 0x1e080000U))
			ctrl = (ctrl & ~0x00070000U) | ((u32)qid << 16);
		desc->metadata[1] = cpu_to_le32(0x00000701);
		desc->metadata[4] = cpu_to_le32(ctrl);
	} else {
		u8 qid = zx279133_skb_sqm_qid(skb, 0, false);

		if (qid &&
		    (READ_ONCE(skb->priority) & ZX279133_SQM_SKB_PRIO_MASK) !=
		    ZX279133_SQM_SKB_PRIO_MAGIC &&
		    READ_ONCE(eth->l2br_active_count) > 0 &&
		    tx_port >= 1 && tx_port <= 6) {
			u16 tx_vid = 0;
			unsigned int k;

			if (skb_vlan_tag_present(skb)) {
				tx_vid = skb_vlan_tag_get_id(skb);
			} else if (skb->len >= VLAN_ETH_HLEN) {
				const struct vlan_ethhdr *vh =
					(const struct vlan_ethhdr *)skb->data;

				if (eth_type_vlan(vh->h_vlan_proto))
					tx_vid = ntohs(vh->h_vlan_TCI) &
						 VLAN_VID_MASK;
			}
			{
				unsigned int seq;
				bool match_l2;

				do {
					match_l2 = false;
					seq = read_seqcount_begin(&eth->l2br_seq);
					for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
						const struct zx279133_l2br_slot *s =
							&eth->l2br_slots[k];

						if (!s->active ||
						    (!s->has_pon && s->terminates_l3))
							continue;
						if ((!tx_vid &&
						     (s->lan_untag_mask & BIT(tx_port))) ||
						    (tx_vid && tx_vid == s->lan_vid &&
						     (s->lan_tag_mask & BIT(tx_port)))) {
							match_l2 = true;
							break;
						}
					}
				} while (read_seqcount_retry(&eth->l2br_seq, seq));
				if (match_l2)
					qid = 0U;
			}
		}
		if (eth->zx201_tagging &&
		    ndev == rcu_access_pointer(eth->miniolt_ndev))
			desc->metadata[4] = cpu_to_le32(0x08010000U);
		else if (eth->zx201_tagging &&
			 (ndev == eth->ndev ||
			  ndev == rcu_access_pointer(eth->companion_lan_ndev)) &&
			 (!zx279133_qos_enabled() ||
			  (READ_ONCE(skb->priority) &
			   ZX279133_SQM_SKB_PRIO_MASK) !=
			  ZX279133_SQM_SKB_PRIO_MAGIC))
			desc->metadata[4] = cpu_to_le32(0x08010000U);
		else
			desc->metadata[4] = cpu_to_le32(0x08000000U |
							((u32)(qid & 0x7U) << 16));
	}
	slot->skb = skb;
	slot->ndev = ndev;
	slot->dma = dma;
	slot->len = skb->len;
	slot->dma_mapped = true;
	if (hw_csum)
		eth->tx_hw_csum_packets++;
	else if (sw_csum)
		eth->tx_sw_csum_packets++;
	arm_reclaim = !tx->pending;
	tx->producer = (tx->producer + 1) &
				   (ZX279133_IDM_TX_DEPTH - 1);
	tx->pending++;
	tx->notify_pending++;
	if (tx->pending >= ZX279133_IDM_TX_DEPTH - 1) {
		netif_stop_subqueue(ndev, queue);
		txq_trans_update(ndev, txq);
	}
	if (__netdev_tx_sent_queue(txq, skb->len, netdev_xmit_more()))
		zx279133_idm_tx_flush_queue_locked(eth, queue);
	spin_unlock_bh(&eth->tx_lock);

	if (arm_reclaim)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));

	return NETDEV_TX_OK;

drop:
	spin_lock_bh(&eth->tx_lock);
	zx279133_idm_tx_flush_queue_locked(eth, queue);
	spin_unlock_bh(&eth->tx_lock);
	zx279133_stats_tx_dropped(eth, ndev);
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static netdev_tx_t zx279133_start_xmit(struct sk_buff *skb,
				       struct net_device *ndev)
{
	return zx279133_start_xmit_common(skb, ndev, ndev);
}

int zx279133_xdp_enqueue(struct zx279133_eth *eth, struct xdp_frame *xdpf)
{
	struct zx279133_tx_ring *tx = &eth->tx[0];
	struct zx279133_idm_desc *desc;
	struct zx279133_tx_slot *slot;
	dma_addr_t dma;
	u16 producer;
	bool arm_reclaim;
	bool dma_mapped;

	if (unlikely(xdp_frame_has_frags(xdpf) || xdpf->len < ETH_HLEN ||
		     xdpf->len > ZX279133_IDM_RX_FRAME_LIMIT))
		return -EOPNOTSUPP;
	if (unlikely(!READ_ONCE(eth->tx_prepared) ||
		     READ_ONCE(eth->tx_stopping)))
		return -ENETDOWN;

	if (xdpf->mem_type == MEM_TYPE_PAGE_POOL &&
	    (netmem_get_pp(virt_to_netmem(xdpf->data)) == eth->rx_page_pool ||
	     netmem_get_pp(virt_to_netmem(xdpf->data)) == eth->lan_rx_page_pool)) {
		struct page *page = virt_to_page(xdpf->data);
		dma_addr_t page_dma = page_pool_get_dma_addr(page);
		unsigned int offset = offset_in_page(xdpf->data);

		dma_sync_single_range_for_device(eth->dev, page_dma, offset,
						 xdpf->len, DMA_BIDIRECTIONAL);
		dma = page_dma + offset;
		dma_mapped = false;
	} else {
		dma = dma_map_single(eth->dev, xdpf->data, xdpf->len,
				     DMA_TO_DEVICE);
		if (dma_mapping_error(eth->dev, dma))
			return -ENOMEM;
		dma_mapped = true;
	}

	spin_lock_bh(&eth->tx_lock);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1))
		zx279133_idm_tx_reclaim_queue_locked(eth, 0);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1)) {
		spin_unlock_bh(&eth->tx_lock);
		if (dma_mapped)
			dma_unmap_single(eth->dev, dma, xdpf->len,
					 DMA_TO_DEVICE);
		return -ENOSPC;
	}

	producer = tx->producer;
	desc = eth->tx_descs + ZX279133_IDM_CPU_TX_FIRST *
		ZX279133_IDM_TX_DEPTH + producer;
	slot = &tx->slots[producer];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(dma));
	desc->length_flags = cpu_to_le32((xdpf->len << 1) |
					 (zx279133_tx_selector & 0xff) << 24 |
					 (zx279133_tx_word4_bit23 ? BIT(23) : 0));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL |
		((eth->multi_port_mode ? eth->primary_hw_port :
		  zx279133_tx_port) & 0xff) << 16);
	desc->metadata[4] = cpu_to_le32(eth->multi_port_mode ?
		0x08000000U : READ_ONCE(zx279133_tx_pon_control));
	slot->xdpf = xdpf;
	slot->ndev = eth->ndev;
	slot->dma = dma;
	slot->len = xdpf->len;
	slot->dma_mapped = dma_mapped;
	arm_reclaim = !tx->pending;
	tx->producer = (tx->producer + 1) &
				   (ZX279133_IDM_TX_DEPTH - 1);
	tx->pending++;
	tx->notify_pending++;
	spin_unlock_bh(&eth->tx_lock);

	if (arm_reclaim)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));

	return 0;
}

int zx279133_xsk_rx_enqueue(struct zx279133_eth *eth, struct xdp_buff *xdp)
{
	struct zx279133_tx_ring *tx = &eth->tx[0];
	struct zx279133_idm_desc *desc;
	struct zx279133_tx_slot *slot;
	void *dma_data = xdp->data_hard_start + XDP_PACKET_HEADROOM;
	dma_addr_t dma;
	long dma_offset;
	u32 len;
	u16 producer;
	bool arm_reclaim;

	len = xdp->data_end - xdp->data;
	if (unlikely(xdp_buff_has_frags(xdp) || len < ETH_HLEN ||
		     len > ZX279133_IDM_RX_FRAME_LIMIT))
		return -EOPNOTSUPP;
	if (unlikely(!READ_ONCE(eth->tx_prepared) ||
		     READ_ONCE(eth->tx_stopping)))
		return -ENETDOWN;

	dma_offset = xdp->data - dma_data;
	dma = xsk_buff_xdp_get_dma(xdp) + dma_offset;
	if (unlikely(upper_32_bits(dma)))
		return -ERANGE;
	xsk_buff_raw_dma_sync_for_device(eth->xsk_pool, dma, len);

	spin_lock_bh(&eth->tx_lock);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1))
		zx279133_idm_tx_reclaim_queue_locked(eth, 0);
	if (unlikely(tx->pending >= ZX279133_IDM_TX_DEPTH - 1)) {
		spin_unlock_bh(&eth->tx_lock);
		return -ENOSPC;
	}

	producer = tx->producer;
	desc = eth->tx_descs + ZX279133_IDM_CPU_TX_FIRST *
		ZX279133_IDM_TX_DEPTH + producer;
	slot = &tx->slots[producer];
	memset(desc, 0, sizeof(*desc));
	desc->address = cpu_to_le32(lower_32_bits(dma));
	desc->length_flags = cpu_to_le32((len << 1) |
					 (zx279133_tx_selector & 0xff) << 24 |
					 (zx279133_tx_word4_bit23 ? BIT(23) : 0));
	desc->metadata[0] = cpu_to_le32(ZX279133_IDM_TX_CONTROL |
		((eth->multi_port_mode ? eth->primary_hw_port :
		  zx279133_tx_port) & 0xff) << 16);
	desc->metadata[4] = cpu_to_le32(eth->multi_port_mode ?
		0x08000000U : READ_ONCE(zx279133_tx_pon_control));
	slot->xsk_rx = xdp;
	slot->ndev = eth->ndev;
	slot->dma = dma;
	slot->len = len;
	arm_reclaim = !tx->pending;
	tx->producer = (tx->producer + 1) &
				   (ZX279133_IDM_TX_DEPTH - 1);
	tx->pending++;
	tx->notify_pending++;
	spin_unlock_bh(&eth->tx_lock);

	if (arm_reclaim)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));

	return 0;
}

void zx279133_xsk_tx(struct zx279133_eth *eth)
{
	struct zx279133_tx_ring *tx = &eth->tx[0];
	struct xsk_buff_pool *pool = READ_ONCE(eth->xsk_pool);
	unsigned int dropped = 0;
	bool ring_full = false;
	bool queued = false;

	if (!pool || !READ_ONCE(eth->tx_prepared) ||
	    READ_ONCE(eth->tx_stopping))
		return;

	spin_lock_bh(&eth->tx_lock);
	zx279133_idm_tx_reclaim_queue_locked(eth, 0);
	while (tx->pending < ZX279133_IDM_TX_DEPTH - 1) {
		struct zx279133_idm_desc *desc;
		struct zx279133_tx_slot *slot;
		struct xdp_desc xdp_desc;
		dma_addr_t dma;
		u16 producer;

		if (!xsk_tx_peek_desc(pool, &xdp_desc))
			break;
		if (unlikely(!xsk_is_eop_desc(&xdp_desc) ||
			     xdp_desc.len < ETH_HLEN ||
			     xdp_desc.len > ZX279133_IDM_RX_FRAME_LIMIT)) {
			xsk_tx_release(pool);
			dropped++;
			continue;
		}

		dma = xsk_buff_raw_get_dma(pool, xdp_desc.addr);
		if (unlikely(upper_32_bits(dma))) {
			xsk_tx_release(pool);
			dropped++;
			continue;
		}
		xsk_buff_raw_dma_sync_for_device(pool, dma, xdp_desc.len);

		producer = tx->producer;
		desc = eth->tx_descs + ZX279133_IDM_CPU_TX_FIRST *
			ZX279133_IDM_TX_DEPTH + producer;
		slot = &tx->slots[producer];
		memset(desc, 0, sizeof(*desc));
		desc->address = cpu_to_le32(lower_32_bits(dma));
		desc->length_flags =
			cpu_to_le32((xdp_desc.len << 1) |
				    (zx279133_tx_selector & 0xff) << 24 |
				    (zx279133_tx_word4_bit23 ? BIT(23) : 0));
		desc->metadata[0] =
			cpu_to_le32(ZX279133_IDM_TX_CONTROL |
				    ((eth->multi_port_mode ?
				      eth->primary_hw_port :
				      zx279133_tx_port) & 0xff) << 16);
		desc->metadata[4] = cpu_to_le32(eth->multi_port_mode ?
			0x08000000U : READ_ONCE(zx279133_tx_pon_control));
		slot->ndev = eth->ndev;
		slot->dma = dma;
		slot->len = xdp_desc.len;
		slot->xsk_tx = true;
		tx->producer = (tx->producer + 1) &
					   (ZX279133_IDM_TX_DEPTH - 1);
		tx->pending++;
		tx->notify_pending++;
		xsk_tx_release(pool);
		queued = true;
	}
	ring_full = tx->pending >= ZX279133_IDM_TX_DEPTH - 1;
	if (queued)
		zx279133_idm_tx_flush_queue_locked(eth, 0);
	spin_unlock_bh(&eth->tx_lock);

	if (dropped) {
		xsk_tx_completed(pool, dropped);
		while (dropped--)
			zx279133_stats_tx_dropped(eth, eth->ndev);
	}
	if (xsk_uses_need_wakeup(pool)) {
		if (ring_full)
			xsk_clear_tx_need_wakeup(pool);
		else
			xsk_set_tx_need_wakeup(pool);
	}
	if (queued)
		mod_delayed_work(system_dfl_wq, &eth->tx_reclaim_work,
				 msecs_to_jiffies(ZX279133_TX_RECLAIM_DELAY_MS));
}

void zx279133_xdp_flush(struct zx279133_eth *eth)
{
	spin_lock_bh(&eth->tx_lock);
	zx279133_idm_tx_flush_locked(eth);
	spin_unlock_bh(&eth->tx_lock);
}

static int zx279133_xdp_xmit(struct net_device *ndev, int n,
			     struct xdp_frame **frames, u32 flags)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	int nxmit = 0;
	int ret = 0;

	if (eth->zx201_tagging)
		return -EOPNOTSUPP;
	if (unlikely(flags & ~XDP_XMIT_FLAGS_MASK))
		return -EINVAL;
	if (unlikely(!netif_running(ndev)))
		return -ENETDOWN;

	while (nxmit < n) {
		ret = zx279133_xdp_enqueue(eth, frames[nxmit]);
		if (ret)
			break;
		nxmit++;
	}
	if (flags & XDP_XMIT_FLUSH)
		zx279133_xdp_flush(eth);

	return nxmit ?: ret;
}

/* Caller holds datapath_lock across suspend, configuration and resume. */
static void zx279133_datapath_suspend(struct zx279133_eth *eth)
{
	bool tx_quiesced;

	netif_device_detach(eth->ndev);
	if (eth->lan_ndev)
		netif_device_detach(eth->lan_ndev);
	zx279133_shared_rx_stop(eth);
	tx_quiesced = zx279133_shared_tx_pause(eth);
	if (eth->datapath_users & ZX279133_DATAPATH_USER_WAN)
		phylink_stop(eth->phylink);
	zx279133_shared_idm_release(eth, eth->ndev, tx_quiesced);
}

static int zx279133_datapath_resume(struct zx279133_eth *eth, bool require_hash)
{
	int ret;

	ret = zx279133_hardware_prepare(eth);
	if (!ret && require_hash && !eth->rx_hash_active)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = zx279133_shared_idm_prepare(eth);
	if (ret) {
		if (READ_ONCE(eth->hardware_prepared))
			zx279133_hardware_unprepare(eth);
		return ret;
	}
	if (eth->datapath_users & ZX279133_DATAPATH_USER_WAN)
		phylink_start(eth->phylink);
	zx279133_shared_rx_start(eth);
	zx279133_shared_tx_resume(eth);
	netif_device_attach(eth->ndev);
	if (eth->lan_ndev)
		netif_device_attach(eth->lan_ndev);
	return 0;
}

static int zx279133_xsk_pool_cycle(struct zx279133_eth *eth,
				   struct xsk_buff_pool *pool)
{
	struct xsk_buff_pool *old_pool = READ_ONCE(eth->xsk_pool);
	bool idle = false;
	int restore;
	int ret;

	if (pool == old_pool)
		return 0;
	if (pool && xsk_pool_get_rx_frame_size(pool) <
		    eth->ndev->mtu + ETH_HLEN + VLAN_HLEN)
		return -EINVAL;
	if (pool) {
		xsk_pool_set_rxq_info(pool, &eth->xsk_rxq);
		ret = xsk_pool_dma_map(pool, eth->dev, DMA_ATTR_SKIP_CPU_SYNC);
		if (ret)
			return ret;
	}

	mutex_lock(&eth->datapath_lock);
	if (!eth->datapath_users) {
		WRITE_ONCE(eth->xsk_pool, pool);
		idle = true;
		mutex_unlock(&eth->datapath_lock);
		goto out_unmap_old;
	}

	zx279133_datapath_suspend(eth);
	WRITE_ONCE(eth->xsk_pool, pool);
	ret = zx279133_datapath_resume(eth, false);
	if (!ret) {
		mutex_unlock(&eth->datapath_lock);
		goto out_unmap_old;
	}

	WRITE_ONCE(eth->xsk_pool, old_pool);
	restore = zx279133_datapath_resume(eth, false);
	if (restore) {
		netdev_err(eth->ndev,
			   "failed to restore datapath after XSK pool setup: %d\n",
			   restore);
	}
	mutex_unlock(&eth->datapath_lock);
	if (pool)
		xsk_pool_dma_unmap(pool, DMA_ATTR_SKIP_CPU_SYNC);
	return ret;

out_unmap_old:
	if (old_pool)
		xsk_pool_dma_unmap(old_pool, DMA_ATTR_SKIP_CPU_SYNC);
	if (pool && xsk_uses_need_wakeup(pool)) {
		if (idle)
			xsk_set_rx_need_wakeup(pool);
		xsk_set_tx_need_wakeup(pool);
	}
	return 0;
}

static int zx279133_xdp(struct net_device *ndev, struct netdev_bpf *bpf)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	struct bpf_prog *old_prog;

	if (eth->zx201_tagging)
		return -EOPNOTSUPP;

	switch (bpf->command) {
	case XDP_SETUP_PROG:
		break;
	case XDP_SETUP_XSK_POOL:
		if (bpf->xsk.queue_id)
			return -EINVAL;
		return zx279133_xsk_pool_cycle(eth, bpf->xsk.pool);
	default:
		return -EOPNOTSUPP;
	}

	old_prog = rcu_replace_pointer(eth->xdp_prog, bpf->prog,
				       lockdep_rtnl_is_held());
	if (old_prog)
		bpf_prog_put(old_prog);

	return 0;
}

static int zx279133_xsk_wakeup(struct net_device *ndev, u32 queue_id,
			       u32 flags)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	if (queue_id || !READ_ONCE(eth->xsk_pool))
		return -EINVAL;
	if (!READ_ONCE(eth->rx_running) || !READ_ONCE(eth->napi_enabled))
		return -ENETDOWN;
	if (!napi_if_scheduled_mark_missed(&eth->napi))
		napi_schedule(&eth->napi);

	return 0;
}

static void zx279133_tx_timeout_common(struct zx279133_eth *eth,
				       struct net_device *ndev,
				       unsigned int txqueue)
{
	struct zx279133_tx_ring *tx;
	u16 done_before = 0, done_after = 0;
	u16 pending_before = 0, pending_after = 0;
	u16 producer = 0, consumer = 0, notify = 0;
	unsigned int reclaimed = 0;
	u32 int_mask = 0;
	bool prepared, stopping;

	if (txqueue >= ZX279133_CPU_TX_QUEUES)
		return;
	tx = &eth->tx[txqueue];

	spin_lock_bh(&eth->tx_lock);
	if (!tx->pending) {
		spin_unlock_bh(&eth->tx_lock);
		return;
	}
	eth->tx_timeouts++;
	prepared = READ_ONCE(eth->hardware_prepared);
	stopping = READ_ONCE(eth->tx_stopping);
	if (prepared && !stopping) {
		void __iomem *idm = eth->base + ZX279133_IDM_BASE;

		done_before = readl(idm +
				    zx279133_idm_tx_done_reg(ZX279133_IDM_CPU_TX_FIRST + txqueue)) &
			      0xffff;
		pending_before = tx->pending;
		producer = tx->producer;
		consumer = tx->consumer;
		notify = tx->notify_pending;
		int_mask = READ_ONCE(eth->idm_int_mask);
		zx279133_idm_tx_flush_queue_locked(eth, txqueue);
		reclaimed = zx279133_idm_tx_reclaim_queue_locked(eth, txqueue);
		done_after = tx->done;
		pending_after = tx->pending;
		if (reclaimed)
			eth->tx_timeout_recoveries++;
		else if (pending_after)
			eth->tx_timeout_stalls++;
	}
	spin_unlock_bh(&eth->tx_lock);

	zx279133_stats_tx_error(eth, ndev);
	/* Both logical devices share each physical ring. Keep either watchdog
	 * from immediately retriggering after the common recovery attempt.
	 */
	txq_trans_update(eth->ndev, netdev_get_tx_queue(eth->ndev, txqueue));
	if (eth->lan_ndev && txqueue < eth->lan_ndev->num_tx_queues)
		txq_trans_update(eth->lan_ndev,
				 netdev_get_tx_queue(eth->lan_ndev, txqueue));
	if (ndev && ndev != eth->ndev && ndev != eth->lan_ndev &&
	    txqueue < ndev->num_tx_queues)
		txq_trans_update(ndev, netdev_get_tx_queue(ndev, txqueue));

	if (!prepared || stopping) {
		netdev_warn(ndev,
			    "TX timeout while datapath unavailable (prepared=%u stopping=%u)\n",
			    prepared, stopping);
		return;
	}

	if (reclaimed || !pending_after) {
		netdev_warn(ndev,
			    "TX timeout recovered: reclaimed=%u pending=%u->%u done=%#x->%#x prod=%u cons=%u notify=%u mask=%#x\n",
			    reclaimed, pending_before, pending_after,
			    done_before, done_after, producer, consumer, notify,
			    int_mask);
		return;
	}

	netdev_err(ndev,
		   "TX timeout stalled: pending=%u done=%#x prod=%u cons=%u notify=%u mask=%#x\n",
		   pending_after, done_after, producer, consumer, notify,
		   int_mask);
}

static void zx279133_tx_timeout(struct net_device *ndev,
				unsigned int txqueue)
{
	zx279133_tx_timeout_common(netdev_priv(ndev), ndev, txqueue);
}

static int zx279133_set_mac_address(struct net_device *ndev, void *p)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	struct sockaddr *addr = p;
	int ret;

	ret = eth_prepare_mac_addr_change(ndev, p);
	if (ret)
		return ret;
	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared) {
		zx279133_program_spa_cpu_mac(eth, addr->sa_data);
		ret = zx279133_program_wanid_cpu_mac(eth, addr->sa_data);
		if (ret) {
			mutex_unlock(&eth->datapath_lock);
			return ret;
		}
	}
	eth_commit_mac_addr_change(ndev, p);
	if (eth->hardware_prepared)
		zx279133_program_spa_uc_macs(eth);
	mutex_unlock(&eth->datapath_lock);
	return 0;
}

static int zx279133_change_mtu(struct net_device *ndev, int new_mtu)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	struct xsk_buff_pool *pool = READ_ONCE(eth->xsk_pool);

	if (pool && xsk_pool_get_rx_frame_size(pool) <
		    new_mtu + ETH_HLEN + VLAN_HLEN)
		return -EINVAL;
	WRITE_ONCE(ndev->mtu, new_mtu);
	return 0;
}

static void
zx279133_fill_stats64(struct net_device *ndev,
		      const struct zx279133_netdev_stats *sw_stats,
		      struct rtnl_link_stats64 *stats)
{
	dev_get_tstats64(ndev, stats);
	stats->rx_errors += atomic64_read(&sw_stats->rx_errors);
	stats->tx_errors += atomic64_read(&sw_stats->tx_errors);
	stats->rx_dropped += atomic64_read(&sw_stats->rx_dropped);
	stats->tx_dropped += atomic64_read(&sw_stats->tx_dropped);
	stats->rx_length_errors += atomic64_read(&sw_stats->rx_length_errors);
}

/* The 32-bit octet counters wrap after ~13.7 s at 2.5 Gbit/s. */
#define ZX279133_XMAC_STATS_INTERVAL	(2 * HZ)

static const u32 zx279133_xmac_stat_regs[ZX279133_XMAC_STATS] = {
	[ZX279133_XMAC_RX_FRAMES] = ZX279133_XMAC_STAT_RX_FRAMES,
	[ZX279133_XMAC_RX_OCTETS] = ZX279133_XMAC_STAT_RX_OCTETS,
	[ZX279133_XMAC_TX_FRAMES] = ZX279133_XMAC_STAT_TX_FRAMES,
	[ZX279133_XMAC_TX_OCTETS] = ZX279133_XMAC_STAT_TX_OCTETS,
};

static const u32 zx279133_smac_stat_regs[ZX279133_XMAC_STATS] = {
	[ZX279133_XMAC_RX_FRAMES] = ZX279133_SMAC_STAT_RX_FRAMES,
	[ZX279133_XMAC_RX_OCTETS] = ZX279133_SMAC_STAT_RX_OCTETS,
	[ZX279133_XMAC_TX_FRAMES] = ZX279133_SMAC_STAT_TX_FRAMES,
	[ZX279133_XMAC_TX_OCTETS] = ZX279133_SMAC_STAT_TX_OCTETS,
};

static bool zx279133_mac_stat_slot_active(const struct zx279133_eth *eth,
					  unsigned int slot)
{
	int p;

	if (slot == 4U + eth->primary_xmac_index)
		return true;
	if (!eth->multi_port_mode)
		return slot == 4U && eth->lan_ndev;
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) &&
		    eth->phys_ports[p].mac_index == slot)
			return true;
	}
	return false;
}

static u32 zx279133_mac_stat_read(struct zx279133_eth *eth, unsigned int slot,
				  unsigned int i)
{
	if (slot < 4U)
		return readl(eth->base + ZX279133_SMAC_BASE(slot) +
			     zx279133_smac_stat_regs[i]);
	if (slot == 4U)
		return readl(eth->base + ZX279133_XMAC0_BASE +
			     zx279133_xmac_stat_regs[i]);
	return readl(eth->base + ZX279133_XMAC1_BASE +
		     zx279133_xmac_stat_regs[i]);
}

static u32 zx279133_xmac_stat_read(struct zx279133_eth *eth, unsigned int i)
{
	return zx279133_mac_stat_read(eth, 4U + eth->primary_xmac_index, i);
}

static void zx279133_xmac_stats_update(struct zx279133_eth *eth)
{
	unsigned int slot, i;
	u32 now;

	lockdep_assert_held(&eth->xmac_stats_lock);
	if (!eth->xmac_stats_live)
		return;

	for (i = 0; i < ZX279133_XMAC_STATS; i++) {
		now = zx279133_xmac_stat_read(eth, i);
		eth->xmac_stats[i] += (u32)(now - eth->xmac_stats_last[i]);
		eth->xmac_stats_last[i] = now;
	}

	for (slot = 0; slot < ZX279133_QOS_SSCH_PORTS; slot++) {
		if (!zx279133_mac_stat_slot_active(eth, slot))
			continue;
		for (i = 0; i < ZX279133_XMAC_STATS; i++) {
			now = zx279133_mac_stat_read(eth, slot, i);
			eth->mac_stats[slot][i] +=
				(u32)(now - eth->mac_stats_last[slot][i]);
			eth->mac_stats_last[slot][i] = now;
		}
	}
}

void zx279133_smac_stats_pre_reset(struct zx279133_eth *eth,
				   unsigned int smac_idx)
{
	unsigned long flags;
	unsigned int i;

	if (smac_idx >= 4U)
		return;
	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	if (eth->xmac_stats_live &&
	    zx279133_mac_stat_slot_active(eth, smac_idx)) {
		for (i = 0; i < ZX279133_XMAC_STATS; i++) {
			u32 now = zx279133_mac_stat_read(eth, smac_idx, i);

			eth->mac_stats[smac_idx][i] +=
				(u32)(now - eth->mac_stats_last[smac_idx][i]);
			eth->mac_stats_last[smac_idx][i] = 0;
		}
	}
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);
}

void zx279133_smac_stats_post_reset(struct zx279133_eth *eth,
				    unsigned int smac_idx)
{
	unsigned long flags;
	unsigned int i;

	if (smac_idx >= 4U)
		return;
	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	if (eth->xmac_stats_live &&
	    zx279133_mac_stat_slot_active(eth, smac_idx)) {
		for (i = 0; i < ZX279133_XMAC_STATS; i++)
			eth->mac_stats_last[smac_idx][i] =
				zx279133_mac_stat_read(eth, smac_idx, i);
	}
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);
}

/*
 * Start counting from the current hardware values: called once the XMAC is
 * clocked, and after an XMAC reset that may have cleared the counters.
 */
void zx279133_xmac_stats_start(struct zx279133_eth *eth)
{
	unsigned long flags;
	unsigned int slot, i;

	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	zx279133_xmac_stats_update(eth);
	for (i = 0; i < ZX279133_XMAC_STATS; i++)
		eth->xmac_stats_last[i] = zx279133_xmac_stat_read(eth, i);
	for (slot = 0; slot < ZX279133_QOS_SSCH_PORTS; slot++) {
		if (!zx279133_mac_stat_slot_active(eth, slot))
			continue;
		for (i = 0; i < ZX279133_XMAC_STATS; i++)
			eth->mac_stats_last[slot][i] =
				zx279133_mac_stat_read(eth, slot, i);
	}
	eth->xmac_stats_live = true;
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);

	mod_delayed_work(system_dfl_wq, &eth->xmac_stats_work,
			 ZX279133_XMAC_STATS_INTERVAL);
}

/*
 * Fold in what the hardware counted so far and stop reading it, before an
 * XMAC reset or before its clocks go off.  Returns whether it was counting.
 */
bool zx279133_xmac_stats_stop(struct zx279133_eth *eth)
{
	unsigned long flags;
	bool live;

	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	live = eth->xmac_stats_live;
	zx279133_xmac_stats_update(eth);
	eth->xmac_stats_live = false;
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);

	return live;
}

void zx279133_xmac_stats_work(struct work_struct *work)
{
	struct zx279133_eth *eth =
		container_of(to_delayed_work(work), struct zx279133_eth,
			     xmac_stats_work);
	unsigned long flags;
	bool live;

	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	zx279133_xmac_stats_update(eth);
	live = eth->xmac_stats_live;
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);

	if (live)
		queue_delayed_work(system_dfl_wq, &eth->xmac_stats_work,
				   ZX279133_XMAC_STATS_INTERVAL);
}

static void zx279133_get_stats64(struct net_device *ndev,
				 struct rtnl_link_stats64 *stats)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	unsigned long flags;

	zx279133_fill_stats64(ndev, &eth->stats, stats);

	/*
	 * Offloaded flows never reach the CPU, so take packets and bytes from
	 * the XMAC, which sees every WAN frame; errors and drops stay software.
	 */
	spin_lock_irqsave(&eth->xmac_stats_lock, flags);
	zx279133_xmac_stats_update(eth);
	stats->rx_packets = eth->xmac_stats[ZX279133_XMAC_RX_FRAMES];
	stats->rx_bytes = eth->xmac_stats[ZX279133_XMAC_RX_OCTETS];
	stats->tx_packets = eth->xmac_stats[ZX279133_XMAC_TX_FRAMES];
	stats->tx_bytes = eth->xmac_stats[ZX279133_XMAC_TX_OCTETS];
	spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);
}

static void zx279133_get_drvinfo(struct net_device *ndev,
				 struct ethtool_drvinfo *info)
{
	strscpy(info->driver, KBUILD_MODNAME, sizeof(info->driver));
	strscpy(info->bus_info, dev_name(ndev->dev.parent),
		sizeof(info->bus_info));
}

static int zx279133_get_link_ksettings(struct net_device *ndev,
				       struct ethtool_link_ksettings *cmd)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_ethtool_ksettings_get(eth->phylink, cmd);
}

static int zx279133_set_link_ksettings(struct net_device *ndev,
				       const struct ethtool_link_ksettings *cmd)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_ethtool_ksettings_set(eth->phylink, cmd);
}

static int zx279133_nway_reset(struct net_device *ndev)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_ethtool_nway_reset(eth->phylink);
}

static void zx279133_get_pauseparam(struct net_device *ndev,
				    struct ethtool_pauseparam *pause)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	phylink_ethtool_get_pauseparam(eth->phylink, pause);
}

static int zx279133_set_pauseparam(struct net_device *ndev,
				   struct ethtool_pauseparam *pause)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_ethtool_set_pauseparam(eth->phylink, pause);
}

enum zx279133_ethtool_stat {
	ZX279133_STAT_RX_PACKETS,
	ZX279133_STAT_TX_PACKETS,
	ZX279133_STAT_RX_BYTES,
	ZX279133_STAT_TX_BYTES,
	ZX279133_STAT_RX_ERRORS,
	ZX279133_STAT_TX_ERRORS,
	ZX279133_STAT_RX_DROPPED,
	ZX279133_STAT_TX_DROPPED,
	ZX279133_STAT_RX_LENGTH,
	ZX279133_STAT_XMAC_RX_FRAMES,
	ZX279133_STAT_XMAC_TX_FRAMES,
	ZX279133_STAT_XMAC_TX_GOOD,
	ZX279133_STAT_SOPC_READY,
	ZX279133_STAT_SOPC_SEND,
	ZX279133_STAT_NPPT_XMAC_ERR,
	ZX279133_STAT_SMCT_DONE,
	ZX279133_STAT_SSCH_XMAC,
	ZX279133_STAT_SOPC_RR_XMAC,
	ZX279133_STAT_SOPC_TO_XMAC,
	ZX279133_STAT_SOPC_REQ_XMAC,
	ZX279133_STAT_IDM_TX_DONE,
	ZX279133_STAT_TX_PENDING,
	ZX279133_STAT_TX_DOORBELL_WRITES,
	ZX279133_STAT_TX_DOORBELL_DESCS,
	ZX279133_STAT_TX_RECLAIM_POLLS,
	ZX279133_STAT_TX_RECLAIM_WORK_RUNS,
	ZX279133_STAT_TX_RECLAIM_WORK_PACKETS,
	ZX279133_STAT_TX_TIMEOUTS,
	ZX279133_STAT_TX_TIMEOUT_RECOVERIES,
	ZX279133_STAT_TX_TIMEOUT_STALLS,
	ZX279133_STAT_TX0_SUBMITTED,
	ZX279133_STAT_TX0_COMPLETED,
	ZX279133_STAT_TX1_SUBMITTED,
	ZX279133_STAT_TX1_COMPLETED,
	ZX279133_STAT_TX_HW_CSUM_PACKETS,
	ZX279133_STAT_TX_SW_CSUM_PACKETS,
	ZX279133_STAT_RX_IRQ_COUNT,
	ZX279133_STAT_IDM_LOCAL_IRQ_COUNT,
	ZX279133_STAT_IDM_WIFI_IRQ_COUNT,
	ZX279133_STAT_RX_WIFI_Q16_23_PKTS,
	ZX279133_STAT_RX_WIFI_SHORT_TRAPS,
	ZX279133_STAT_RX_WIFI_LP13_TRAPS,
	ZX279133_STAT_RX_NAPI_POLLS,
	ZX279133_STAT_RX_NAPI_WORK,
	ZX279133_STAT_RX_NAPI_BUDGET_EXHAUSTIONS,
	ZX279133_STAT_RX_DESC_NOT_READY,
	ZX279133_STAT_RX_INVALID_DMA,
	ZX279133_STAT_RX_PAGE_LOOKUP_MISSES,
	ZX279133_STAT_RX_JUMBO_DROPS,
	ZX279133_STAT_RX_DESCRIPTOR_FLAG_DROPS,
	ZX279133_STAT_RX_PAGE_ALLOC_FAILURES,
	ZX279133_STAT_RX_COPY_FALLBACKS,
	ZX279133_STAT_RX_SKB_ALLOC_FAILURES,
	ZX279133_STAT_RX_HW_CSUM_PACKETS,
	ZX279133_STAT_RX_HW_HASH_PACKETS,
	ZX279133_STAT_RX_REFILL_POST_FAILURES,
	ZX279133_STAT_RX_REFILL_SHORTFALLS,
	ZX279133_STAT_RX_REFILL_PUBLISHED,
	ZX279133_STAT_RX_RELEASE_PUBLISHED,
	ZX279133_STAT_RX_PAGE_MAP_COUNT,
	ZX279133_STAT_RX_PAGE_MAP_HIGH_WATER,
	ZX279133_STAT_RX_REFILL_DEFICIT,
	ZX279133_STAT_RX_REFILL_DEFICIT_HIGH_WATER,
	ZX279133_STAT_RX_REFILL_RECOVERY_ATTEMPTS,
	ZX279133_STAT_RX_REFILL_RECOVERY_PAGES,
	ZX279133_STAT_RX_REFILL_RECOVERY_FAILURES,
	ZX279133_STAT_RX_REFILL_RETRY_WORK_RUNS,
	ZX279133_STAT_XDP_PASS,
	ZX279133_STAT_XDP_DROP,
	ZX279133_STAT_XDP_TX,
	ZX279133_STAT_XDP_REDIRECT,
	ZX279133_STAT_XDP_ABORTED,
	ZX279133_STAT_COUNT,
};

static const char zx279133_gstrings_stats[ZX279133_STAT_COUNT][ETH_GSTRING_LEN] = {
	"cpu_rx_packets",
	"cpu_tx_packets",
	"cpu_rx_bytes",
	"cpu_tx_bytes",
	"rx_errors",
	"tx_errors",
	"rx_dropped",
	"tx_dropped",
	"rx_length_errors",
	"xmac_rx_frames",
	"xmac_tx_frames",
	"xmac_tx_good_frames",
	"sopc_ready",
	"sopc_send",
	"nppt_xmac_err",
	"smct_done",
	"ssch_xmac",
	"sopc_rr_xmac",
	"sopc_to_xmac",
	"sopc_req_xmac",
	"idm_tx_done",
	"tx_pending",
	"tx_doorbell_writes",
	"tx_doorbell_descs",
	"tx_reclaim_polls",
	"tx_reclaim_work_runs",
	"tx_reclaim_work_packets",
	"tx_timeouts",
	"tx_timeout_recoveries",
	"tx_timeout_stalls",
	"tx_queue_0_submitted",
	"tx_queue_0_completed",
	"tx_queue_1_submitted",
	"tx_queue_1_completed",
	"tx_hw_csum_packets",
	"tx_sw_csum_packets",
	"rx_irq_count",
	"idm_local_irq_count",
	"idm_wifi_irq_count",
	"rx_wifi_q16_23_pkts",
	"rx_wifi_short_traps",
	"rx_wifi_lp13_traps",
	"rx_napi_polls",
	"rx_napi_work",
	"rx_napi_budget_exhaustions",
	"rx_desc_not_ready",
	"rx_invalid_dma",
	"rx_page_lookup_misses",
	"rx_jumbo_drops",
	"rx_descriptor_flag_drops",
	"rx_page_alloc_failures",
	"rx_copy_fallbacks",
	"rx_skb_alloc_failures",
	"rx_hw_csum_packets",
	"rx_hw_hash_packets",
	"rx_refill_post_failures",
	"rx_refill_shortfalls",
	"rx_refill_published",
	"rx_release_published",
	"rx_page_map_count",
	"rx_page_map_high_water",
	"rx_refill_deficit",
	"rx_refill_deficit_high_water",
	"rx_refill_recovery_attempts",
	"rx_refill_recovery_pages",
	"rx_refill_recovery_failures",
	"rx_refill_retry_work_runs",
	"xdp_pass",
	"xdp_drop",
	"xdp_tx",
	"xdp_redirect",
	"xdp_aborted",
};

static u32 zx279133_hw_stat(struct zx279133_eth *eth, unsigned int offset)
{
	if (!READ_ONCE(eth->hardware_prepared))
		return 0;
	return readl(eth->base + offset);
}

static int zx279133_get_sset_count(struct net_device *ndev, int sset)
{
	if (sset == ETH_SS_STATS)
		return ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES + 16;
	return -EOPNOTSUPP;
}

static void zx279133_get_strings(struct net_device *ndev, u32 sset, u8 *data)
{
	unsigned int i;

	if (sset != ETH_SS_STATS)
		return;
	memcpy(data, zx279133_gstrings_stats, sizeof(zx279133_gstrings_stats));
	data += sizeof(zx279133_gstrings_stats);
	for (i = 0; i < ZX279133_IDM_RX_QUEUES; i++)
		ethtool_sprintf(&data, "rx_hw_queue_%u_descs", i);
	for (i = 0; i < 2; i++) {
		ethtool_sprintf(&data, "rx_napi_%u_polls", i);
		ethtool_sprintf(&data, "rx_napi_%u_cpu0", i);
		ethtool_sprintf(&data, "rx_napi_%u_cpu1", i);
		ethtool_sprintf(&data, "rx_napi_%u_overlaps", i);
		ethtool_sprintf(&data, "rx_napi_%u_foreign_pages", i);
		ethtool_sprintf(&data, "rx_napi_%u_lan_descs", i);
		ethtool_sprintf(&data, "rx_napi_%u_wan_descs", i);
	}
	ethtool_puts(&data, "rx_hash_active");
	ethtool_puts(&data, "rx_hash_loads");
}

static void zx279133_get_ethtool_stats(struct net_device *ndev,
				       struct ethtool_stats *stats, u64 *data)
{
	struct rtnl_link_stats64 sw_stats = {};
	struct zx279133_eth *eth = netdev_priv(ndev);
	u64 rx_data[ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES] = {};
	unsigned int group;
	unsigned int start;
	unsigned int i;

	zx279133_fill_stats64(ndev, &eth->stats, &sw_stats);
	data[ZX279133_STAT_RX_PACKETS] = sw_stats.rx_packets;
	data[ZX279133_STAT_TX_PACKETS] = sw_stats.tx_packets;
	data[ZX279133_STAT_RX_BYTES] = sw_stats.rx_bytes;
	data[ZX279133_STAT_TX_BYTES] = sw_stats.tx_bytes;
	data[ZX279133_STAT_RX_ERRORS] = sw_stats.rx_errors;
	data[ZX279133_STAT_TX_ERRORS] = sw_stats.tx_errors;
	data[ZX279133_STAT_RX_DROPPED] = sw_stats.rx_dropped;
	data[ZX279133_STAT_TX_DROPPED] = sw_stats.tx_dropped;
	data[ZX279133_STAT_RX_LENGTH] = sw_stats.rx_length_errors;
	{
		u32 xmac_base = eth->primary_xmac_index == 0 ?
				ZX279133_XMAC0_BASE : ZX279133_XMAC1_BASE;
		u32 sopc_mac = 4U + eth->primary_xmac_index;

		data[ZX279133_STAT_XMAC_RX_FRAMES] =
			zx279133_hw_stat(eth, xmac_base +
					 ZX279133_XMAC_STAT_RX_FRAMES);
		data[ZX279133_STAT_XMAC_TX_FRAMES] =
			zx279133_hw_stat(eth, xmac_base +
					 ZX279133_XMAC_STAT_TX_FRAMES);
		data[ZX279133_STAT_XMAC_TX_GOOD] =
			zx279133_hw_stat(eth, xmac_base +
					 ZX279133_XMAC_STAT_TX_GOOD);
		data[ZX279133_STAT_SOPC_READY] =
			zx279133_hw_stat(eth,
					 ZX279133_SMAC_SOPC_READY(sopc_mac));
		data[ZX279133_STAT_SOPC_SEND] =
			zx279133_hw_stat(eth,
					 ZX279133_SMAC_SOPC_SEND_ENABLE(sopc_mac));
		data[ZX279133_STAT_NPPT_XMAC_ERR] =
			zx279133_hw_stat(eth, ZX279133_NPPT_XMAC_ERR);
		data[ZX279133_STAT_SMCT_DONE] =
			zx279133_hw_stat(eth, ZX279133_SMCT_DONE);
		data[ZX279133_STAT_SSCH_XMAC] =
			zx279133_hw_stat(eth, ZX279133_SSCH_PORT_CNT(sopc_mac));
		data[ZX279133_STAT_SOPC_RR_XMAC] =
			zx279133_hw_stat(eth, ZX279133_SOPC_RR(sopc_mac));
		data[ZX279133_STAT_SOPC_TO_XMAC] =
			zx279133_hw_stat(eth, ZX279133_SOPC_TO_SMAC(sopc_mac));
		data[ZX279133_STAT_SOPC_REQ_XMAC] =
			zx279133_hw_stat(eth, ZX279133_SOPC_REQ_SMAC(sopc_mac));
	}
	spin_lock_bh(&eth->tx_lock);
	data[ZX279133_STAT_IDM_TX_DONE] =
		eth->tx_prepared && READ_ONCE(eth->hardware_prepared) ?
		readl(eth->base + ZX279133_IDM_BASE +
		      zx279133_idm_tx_done_reg(ZX279133_IDM_CPU_TX_FIRST)) & 0xffff : 0;
	data[ZX279133_STAT_TX_PENDING] = zx279133_idm_tx_pending(eth);
	data[ZX279133_STAT_TX_DOORBELL_WRITES] = eth->tx_doorbell_writes;
	data[ZX279133_STAT_TX_DOORBELL_DESCS] = eth->tx_doorbell_descs;
	data[ZX279133_STAT_TX_RECLAIM_POLLS] = eth->tx_reclaim_polls;
	data[ZX279133_STAT_TX_RECLAIM_WORK_RUNS] =
		eth->tx_reclaim_work_runs;
	data[ZX279133_STAT_TX_RECLAIM_WORK_PACKETS] =
		eth->tx_reclaim_work_packets;
	data[ZX279133_STAT_TX_TIMEOUTS] = eth->tx_timeouts;
	data[ZX279133_STAT_TX_TIMEOUT_RECOVERIES] =
		eth->tx_timeout_recoveries;
	data[ZX279133_STAT_TX_TIMEOUT_STALLS] = eth->tx_timeout_stalls;
	data[ZX279133_STAT_TX0_SUBMITTED] = eth->tx[0].submitted;
	data[ZX279133_STAT_TX0_COMPLETED] = eth->tx[0].completed;
	data[ZX279133_STAT_TX1_SUBMITTED] = eth->tx[1].submitted;
	data[ZX279133_STAT_TX1_COMPLETED] = eth->tx[1].completed;
	data[ZX279133_STAT_TX_HW_CSUM_PACKETS] = eth->tx_hw_csum_packets;
	data[ZX279133_STAT_TX_SW_CSUM_PACKETS] = eth->tx_sw_csum_packets;
	spin_unlock_bh(&eth->tx_lock);
	data[ZX279133_STAT_RX_IRQ_COUNT] = atomic64_read(&eth->rx_irq_count);
	data[ZX279133_STAT_IDM_LOCAL_IRQ_COUNT] =
		atomic64_read(&eth->idm_local_irq_count);
	data[ZX279133_STAT_IDM_WIFI_IRQ_COUNT] =
		atomic64_read(&eth->idm_wifi_irq_count);
	data[ZX279133_STAT_RX_WIFI_Q16_23_PKTS] =
		atomic64_read(&eth->wifi_q16_23_rx_packets);
	data[ZX279133_STAT_RX_WIFI_SHORT_TRAPS] =
		atomic64_read(&eth->wifi_short_rx_packets);
	data[ZX279133_STAT_RX_WIFI_LP13_TRAPS] =
		atomic64_read(&eth->wifi_lowpower_rx_packets);
	memset(data + ZX279133_STAT_RX_NAPI_POLLS, 0,
	       sizeof(u64) * (ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES -
			      ZX279133_STAT_RX_NAPI_POLLS));
	for (group = 0; group < 2; group++) {
		struct zx279133_rx_stats *stats = &eth->rx_stats[group];

		do {
			start = u64_stats_fetch_begin(&stats->syncp);
			rx_data[ZX279133_STAT_RX_NAPI_POLLS] =
				u64_stats_read(&stats->rx_napi_polls);
			rx_data[ZX279133_STAT_RX_NAPI_WORK] =
				u64_stats_read(&stats->rx_napi_work);
			for (i = 0; i < ZX279133_IDM_RX_QUEUES; i++)
				rx_data[ZX279133_STAT_COUNT + i] =
					u64_stats_read(&stats->rx_queue_descs[i]);
			rx_data[ZX279133_STAT_RX_NAPI_BUDGET_EXHAUSTIONS] =
				u64_stats_read(&stats->rx_napi_budget_exhaustions);
			rx_data[ZX279133_STAT_RX_DESC_NOT_READY] =
				u64_stats_read(&stats->rx_desc_not_ready);
			rx_data[ZX279133_STAT_RX_INVALID_DMA] =
				u64_stats_read(&stats->rx_invalid_dma);
			rx_data[ZX279133_STAT_RX_PAGE_LOOKUP_MISSES] =
				u64_stats_read(&stats->rx_page_lookup_misses);
			rx_data[ZX279133_STAT_RX_JUMBO_DROPS] =
				u64_stats_read(&stats->rx_jumbo_drops);
			rx_data[ZX279133_STAT_RX_DESCRIPTOR_FLAG_DROPS] =
				u64_stats_read(&stats->rx_descriptor_flag_drops);
			rx_data[ZX279133_STAT_RX_PAGE_ALLOC_FAILURES] =
				u64_stats_read(&stats->rx_page_alloc_failures);
			rx_data[ZX279133_STAT_RX_COPY_FALLBACKS] =
				u64_stats_read(&stats->rx_copy_fallbacks);
			rx_data[ZX279133_STAT_RX_SKB_ALLOC_FAILURES] =
				u64_stats_read(&stats->rx_skb_alloc_failures);
			rx_data[ZX279133_STAT_RX_HW_CSUM_PACKETS] =
				u64_stats_read(&stats->rx_hw_csum_packets);
			rx_data[ZX279133_STAT_RX_HW_HASH_PACKETS] =
				u64_stats_read(&stats->rx_hw_hash_packets);
			rx_data[ZX279133_STAT_RX_REFILL_POST_FAILURES] =
				u64_stats_read(&stats->rx_refill_post_failures);
			rx_data[ZX279133_STAT_RX_REFILL_SHORTFALLS] =
				u64_stats_read(&stats->rx_refill_shortfalls);
			rx_data[ZX279133_STAT_RX_REFILL_PUBLISHED] =
				u64_stats_read(&stats->rx_refill_published);
			rx_data[ZX279133_STAT_RX_RELEASE_PUBLISHED] =
				u64_stats_read(&stats->rx_release_published);
			rx_data[ZX279133_STAT_RX_REFILL_RECOVERY_ATTEMPTS] =
				u64_stats_read(&stats->rx_refill_recovery_attempts);
			rx_data[ZX279133_STAT_RX_REFILL_RECOVERY_PAGES] =
				u64_stats_read(&stats->rx_refill_recovery_pages);
			rx_data[ZX279133_STAT_RX_REFILL_RECOVERY_FAILURES] =
				u64_stats_read(&stats->rx_refill_recovery_failures);
			rx_data[ZX279133_STAT_XDP_PASS] =
				u64_stats_read(&stats->xdp_pass);
			rx_data[ZX279133_STAT_XDP_DROP] =
				u64_stats_read(&stats->xdp_drop);
			rx_data[ZX279133_STAT_XDP_TX] =
				u64_stats_read(&stats->xdp_tx);
			rx_data[ZX279133_STAT_XDP_REDIRECT] =
				u64_stats_read(&stats->xdp_redirect);
			rx_data[ZX279133_STAT_XDP_ABORTED] =
				u64_stats_read(&stats->xdp_aborted);
			rx_data[0] = u64_stats_read(&stats->rx_napi_polls);
			rx_data[1] = u64_stats_read(&stats->cpu_polls[0]);
			rx_data[2] = u64_stats_read(&stats->cpu_polls[1]);
			rx_data[3] = u64_stats_read(&stats->overlaps);
			rx_data[4] = u64_stats_read(&stats->foreign_pages);
			rx_data[5] = 0;
			rx_data[6] = 0;
			for (i = 0; i < ZX279133_IDM_CPU_RX_QUEUES; i++)
				rx_data[5 + (i >= ZX279133_LAN_RX_QUEUE_COUNT)] +=
					u64_stats_read(&stats->rx_queue_descs[i]);
		} while (u64_stats_fetch_retry(&stats->syncp, start));
		for (i = ZX279133_STAT_RX_NAPI_POLLS;
		     i < ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES; i++)
			data[i] += rx_data[i];
		for (i = 0; i < 7; i++)
			data[ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES +
			     7 * group + i] = rx_data[i];
	}
	data[ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES + 14] =
		READ_ONCE(eth->rx_hash_active);
	data[ZX279133_STAT_COUNT + ZX279133_IDM_RX_QUEUES + 15] =
		READ_ONCE(eth->rx_hash_loads);
	data[ZX279133_STAT_RX_PAGE_MAP_COUNT] =
		READ_ONCE(eth->rx_page_map_count);
	data[ZX279133_STAT_RX_PAGE_MAP_HIGH_WATER] =
		READ_ONCE(eth->rx_page_map_high_water);
	data[ZX279133_STAT_RX_REFILL_DEFICIT] =
		READ_ONCE(eth->rx_refill_deficit);
	data[ZX279133_STAT_RX_REFILL_DEFICIT_HIGH_WATER] =
		READ_ONCE(eth->rx_refill_deficit_high_water);
	data[ZX279133_STAT_RX_REFILL_RETRY_WORK_RUNS] =
		atomic64_read(&eth->rx_refill_retry_work_runs);
}

static void
zx279133_get_ringparam(struct net_device *ndev,
			struct ethtool_ringparam *ring,
			struct kernel_ethtool_ringparam *kernel_ring,
			struct netlink_ext_ack *extack)
{
	ring->rx_max_pending = ZX279133_IDM_RX_RING_SIZE;
	ring->tx_max_pending = ZX279133_IDM_TX_DEPTH;
	ring->rx_pending = ZX279133_IDM_RX_RING_SIZE;
	ring->tx_pending = ZX279133_IDM_TX_DEPTH;
	kernel_ring->rx_buf_len = ZX279133_RX_PAGE_SIZE;
}

static int zx279133_get_eee(struct net_device *ndev, struct ethtool_keee *eee)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_ethtool_get_eee(eth->phylink, eee);
}

static int zx279133_set_eee(struct net_device *ndev, struct ethtool_keee *eee)
{
	struct zx279133_eth *eth = netdev_priv(ndev);
	struct ethtool_keee old = { };
	struct ethtool_keee updated = { };
	int ret;

	ret = phylink_ethtool_get_eee(eth->phylink, &old);
	if (ret)
		return ret;
	ret = phylink_ethtool_set_eee(eth->phylink, eee);
	if (ret)
		return ret;
	ret = phylink_ethtool_get_eee(eth->phylink, &updated);
	if (ret)
		return ret;

	if (netif_running(ndev) &&
	    (old.eee_enabled != updated.eee_enabled ||
	     old.tx_lpi_enabled != updated.tx_lpi_enabled ||
	     old.tx_lpi_timer != updated.tx_lpi_timer ||
	     !linkmode_equal(old.advertised, updated.advertised))) {
		/* ZX279051 keeps carrier asserted across an EEE AN restart. */
		phylink_stop(eth->phylink);
		phylink_start(eth->phylink);
	}

	return 0;
}

static int zx279133_get_rxfh_common(struct zx279133_eth *eth, unsigned int port,
				    struct ethtool_rxfh_param *rxfh)
{
	unsigned int i;

	if (rxfh->rss_context)
		return -EOPNOTSUPP;
	mutex_lock(&eth->datapath_lock);
	if (!eth->rx_hash_active) {
		mutex_unlock(&eth->datapath_lock);
		return -EOPNOTSUPP;
	}
	rxfh->hfunc = ETH_RSS_HASH_XOR;
	/* Report Linux delivery queues, including the shared-UMEM fallback. */
	if (rxfh->indir)
		for (i = 0; i < 8; i++)
			rxfh->indir[i] = eth->xsk_pool ? 0 : (eth->rx_rss_map[port] >> i) & 1;
	mutex_unlock(&eth->datapath_lock);
	return 0;
}

static int zx279133_set_rxfh_common(struct zx279133_eth *eth, unsigned int port,
				    struct ethtool_rxfh_param *rxfh,
				    struct netlink_ext_ack *extack)
{
	u8 old, map;
	unsigned int i;
	int ret = 0, restore;

	if (rxfh->rss_context || rxfh->rss_delete || rxfh->key ||
	    (rxfh->input_xfrm && rxfh->input_xfrm != RXH_XFRM_NO_CHANGE) ||
	    (rxfh->hfunc && rxfh->hfunc != ETH_RSS_HASH_XOR)) {
		NL_SET_ERR_MSG_MOD(extack, "Only the keyless XOR default context is supported");
		return -EOPNOTSUPP;
	}
	mutex_lock(&eth->datapath_lock);
	if (!eth->rx_hash_active) {
		NL_SET_ERR_MSG_MOD(extack, "The calibrated RX hash must be active");
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (eth->xsk_pool) {
		NL_SET_ERR_MSG_MOD(extack, "Detach the shared AF_XDP UMEM before changing RSS");
		ret = -EBUSY;
		goto out;
	}
	old = eth->rx_rss_map[port];
	map = old;
	if (rxfh->indir) {
		map = 0;
		for (i = 0; i < 8; i++) {
			if (rxfh->indir[i] >= ZX279133_CPU_RX_QUEUES) {
				ret = -EINVAL;
				goto out;
			}
			map |= rxfh->indir[i] << i;
		}
	}
	if (map == old)
		goto out;
	if (zx279133_flow_offload_active(eth)) {
		NL_SET_ERR_MSG_MOD(extack, "Remove hardware-offloaded flows before changing RSS");
		ret = -EBUSY;
		goto out;
	}

	zx279133_datapath_suspend(eth);
	eth->rx_rss_map[port] = map;
	ret = zx279133_datapath_resume(eth, true);
	if (!ret)
		goto out;
	eth->rx_rss_map[port] = old;
	/* An uncalibrated but valid firmware can still restore native RX. */
	restore = zx279133_datapath_resume(eth, false);
	if (restore)
		netdev_err(eth->ndev, "failed to restore datapath after RSS setup: %d\n",
			   restore);
	else if (!eth->rx_hash_active)
		NL_SET_ERR_MSG_MOD(extack, "RSS setup failed; restored native RX without hashing");
out:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static int zx279133_get_rxfh_fields_common(struct zx279133_eth *eth,
					   struct ethtool_rxfh_fields *fields)
{
	if (fields->rss_context)
		return -EOPNOTSUPP;
	fields->data = 0;
	switch (fields->flow_type) {
	case TCP_V6_FLOW:
	case UDP_V6_FLOW:
		if (!READ_ONCE(eth->rx_hash_ipv6_active))
			return 0;
		fallthrough;
	case TCP_V4_FLOW:
	case UDP_V4_FLOW:
		if (READ_ONCE(eth->rx_hash_active))
			fields->data = RXH_IP_SRC | RXH_IP_DST | RXH_L3_PROTO |
				       RXH_L4_B_0_1 | RXH_L4_B_2_3;
		return 0;
	case ESP_V6_FLOW:
		if (!READ_ONCE(eth->rx_hash_ipv6_active))
			return 0;
		fallthrough;
	case ESP_V4_FLOW:
		if (READ_ONCE(eth->rx_hash_esp_active))
			fields->data = RXH_IP_SRC | RXH_IP_DST | RXH_L3_PROTO |
				       RXH_L4_B_0_1 | RXH_L4_B_2_3;
		return 0;
	case SCTP_V4_FLOW:
	case AH_ESP_V4_FLOW:
	case AH_V4_FLOW:
	case IPV4_FLOW:
	case SCTP_V6_FLOW:
	case AH_ESP_V6_FLOW:
	case AH_V6_FLOW:
	case IPV6_FLOW:
	case ETHER_FLOW:
		return 0;
	default:
		return -EINVAL;
	}
}

static u32 zx279133_get_rxfh_indir_size(struct net_device *ndev)
{
	return 8;
}

static int zx279133_get_rxfh(struct net_device *ndev,
			     struct ethtool_rxfh_param *rxfh)
{
	return zx279133_get_rxfh_common(netdev_priv(ndev), 0, rxfh);
}

static int zx279133_set_rxfh(struct net_device *ndev,
			     struct ethtool_rxfh_param *rxfh,
			     struct netlink_ext_ack *extack)
{
	return zx279133_set_rxfh_common(netdev_priv(ndev), 0, rxfh, extack);
}

static int zx279133_get_rxfh_fields(struct net_device *ndev,
				    struct ethtool_rxfh_fields *fields)
{
	return zx279133_get_rxfh_fields_common(netdev_priv(ndev), fields);
}

static int zx279133_get_rxnfc(struct net_device *ndev,
			      struct ethtool_rxnfc *info, u32 *rules)
{
	if (info->cmd != ETHTOOL_GRXRINGS)
		return -EOPNOTSUPP;
	info->data = ndev->real_num_rx_queues;
	return 0;
}

static void zx279133_get_channels(struct net_device *ndev,
				  struct ethtool_channels *channels)
{
	channels->max_rx = ZX279133_CPU_RX_QUEUES;
	channels->max_tx = ZX279133_CPU_TX_QUEUES;
	channels->rx_count = ndev->real_num_rx_queues;
	channels->tx_count = ndev->real_num_tx_queues;
}

const struct ethtool_ops zx279133_ethtool_ops = {
	.get_drvinfo		= zx279133_get_drvinfo,
	.get_link		= ethtool_op_get_link,
	.get_ts_info		= zx279133_get_ts_info,
	.get_link_ksettings	= zx279133_get_link_ksettings,
	.set_link_ksettings	= zx279133_set_link_ksettings,
	.nway_reset		= zx279133_nway_reset,
	.get_pauseparam		= zx279133_get_pauseparam,
	.set_pauseparam		= zx279133_set_pauseparam,
	.get_ringparam		= zx279133_get_ringparam,
	.get_channels		= zx279133_get_channels,
	.get_rxnfc		= zx279133_get_rxnfc,
	.get_rxfh_indir_size	= zx279133_get_rxfh_indir_size,
	.get_rxfh		= zx279133_get_rxfh,
	.set_rxfh		= zx279133_set_rxfh,
	.get_rxfh_fields	= zx279133_get_rxfh_fields,
	.get_eee		= zx279133_get_eee,
	.set_eee		= zx279133_set_eee,
	.get_sset_count		= zx279133_get_sset_count,
	.get_strings		= zx279133_get_strings,
	.get_ethtool_stats	= zx279133_get_ethtool_stats,
};

/*
 * RX admission is owned by the fixed NPPT/PPU port-flow image, not an XMAC
 * address filter. It delivers broadcast, foreign unicast, and arbitrary
 * multicast frames to IDM, so IFF_UNICAST_FLT must remain clear. The unicast
 * list still matters to the flow offload: only frames sent to an ONU MAC slot
 * are forwarded in hardware, so ndo_set_rx_mode copies the list there. It
 * runs under the address list spinlock, so the slots are written from a work
 * item that can take datapath_lock.
 */
void zx279133_rx_mode_work(struct work_struct *work)
{
	struct zx279133_eth *eth = container_of(work, struct zx279133_eth,
						rx_mode_work);

	mutex_lock(&eth->datapath_lock);
	if (eth->hardware_prepared)
		zx279133_program_spa_uc_macs(eth);
	mutex_unlock(&eth->datapath_lock);
}

static void zx279133_set_rx_mode(struct net_device *ndev)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	schedule_work(&eth->rx_mode_work);
}

static int zx279133_setup_tc(struct net_device *ndev,
			    enum tc_setup_type type, void *type_data)
{
	return zx279133_flow_offload_setup_tc(netdev_priv(ndev), ndev, type,
					     type_data);
}

static int zx279133_eth_ioctl(struct net_device *ndev,
			      struct ifreq *ifr, int cmd)
{
	struct zx279133_eth *eth = netdev_priv(ndev);

	return phylink_mii_ioctl(eth->phylink, ifr, cmd);
}

static int zx279133_vlan_rx_add_vid(struct net_device *ndev, __be16 proto,
				    u16 vid)
{
	return zx279133_wan_vlan_update(netdev_priv(ndev), proto, vid, true);
}

static int zx279133_vlan_rx_kill_vid(struct net_device *ndev, __be16 proto,
				     u16 vid)
{
	return zx279133_wan_vlan_update(netdev_priv(ndev), proto, vid, false);
}

void zx279133_miniolt_update_carrier(struct zx279133_eth *eth)
{
	struct net_device *miniolt;

	rcu_read_lock();
	miniolt = rcu_dereference(eth->miniolt_ndev);
	if (miniolt) {
		if (READ_ONCE(eth->primary_link_up) && netif_running(eth->ndev))
			netif_carrier_on(miniolt);
		else
			netif_carrier_off(miniolt);
	}
	rcu_read_unlock();
}

static int zx279133_miniolt_open(struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);

	if (!netif_running(eth->ndev))
		return -ENETDOWN;
	zx279133_miniolt_update_carrier(eth);
	netif_tx_start_all_queues(ndev);
	return 0;
}

static int zx279133_miniolt_stop(struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);
	unsigned int queue, slot;

	netif_tx_disable(ndev);
	spin_lock_bh(&eth->tx_lock);
	for (queue = 0; queue < ZX279133_CPU_TX_QUEUES; queue++) {
		struct zx279133_tx_slot *slots = eth->tx[queue].slots;

		if (slots)
			for (slot = 0; slot < ZX279133_IDM_TX_DEPTH; slot++)
				if (slots[slot].ndev == ndev)
					slots[slot].ndev = NULL;
		netdev_tx_reset_queue(netdev_get_tx_queue(ndev, queue));
	}
	spin_unlock_bh(&eth->tx_lock);
	return 0;
}

static netdev_tx_t zx279133_miniolt_xmit(struct sk_buff *skb,
					 struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);

	if (!netif_running(eth->ndev) || skb->len < VLAN_ETH_HLEN ||
	    get_unaligned_be16(skb->data + 2 * ETH_ALEN) !=
	    ZX279133_ZX201_OMCI_TPID) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	return zx279133_start_xmit_common(skb, eth->ndev, ndev);
}

static const struct net_device_ops zx279133_miniolt_ops = {
	.ndo_open = zx279133_miniolt_open,
	.ndo_stop = zx279133_miniolt_stop,
	.ndo_start_xmit = zx279133_miniolt_xmit,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_get_stats64 = dev_get_tstats64,
};

static void zx279133_miniolt_unregister(void *data)
{
	struct zx279133_eth *eth = data;
	struct net_device *ndev = rcu_access_pointer(eth->miniolt_ndev);

	if (!ndev)
		return;
	RCU_INIT_POINTER(eth->miniolt_ndev, NULL);
	synchronize_net();
	unregister_netdev(ndev);
}

int zx279133_miniolt_register(struct zx279133_eth *eth)
{
	struct net_device *ndev;
	int ret;

	if (!eth->zx201_tagging ||
	    (!eth->companion_miniolt && !companion_miniolt_netdev))
		return 0;

	ndev = devm_alloc_etherdev_mqs(eth->dev, sizeof(eth),
				       ZX279133_CPU_TX_QUEUES,
				       ZX279133_CPU_RX_QUEUES);
	if (!ndev)
		return -ENOMEM;

	*(struct zx279133_eth **)netdev_priv(ndev) = eth;
	strscpy(ndev->name, "mini-olt", sizeof(ndev->name));
	SET_NETDEV_DEV(ndev, eth->dev);
	ndev->netdev_ops = &zx279133_miniolt_ops;
	ndev->mtu = ETH_DATA_LEN + ZX279133_ZX201_TAG_LEN;
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = ETH_DATA_LEN + ZX279133_ZX201_TAG_LEN;
	ndev->tstats = devm_netdev_alloc_pcpu_stats(eth->dev,
						    struct pcpu_sw_netstats);
	if (!ndev->tstats)
		return -ENOMEM;
	eth_hw_addr_random(ndev);
	netif_carrier_off(ndev);

	ret = register_netdev(ndev);
	if (ret)
		return ret;
	rcu_assign_pointer(eth->miniolt_ndev, ndev);
	return devm_add_action_or_reset(eth->dev, zx279133_miniolt_unregister,
					eth);
}

static netdev_tx_t zx279133_companion_lan_xmit(struct sk_buff *skb,
					       struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);

	if (!netif_running(eth->ndev)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	return zx279133_start_xmit_common(skb, eth->ndev, ndev);
}

static void zx279133_companion_lan_adjust_link(struct net_device *ndev)
{
	struct phy_device *phydev = ndev->phydev;

	if (!phydev)
		return;

	if (phydev->link) {
		netif_carrier_on(ndev);
		netdev_info(ndev, "Link is Up - %dMbps/%s\n",
			    phydev->speed,
			    phydev->duplex == DUPLEX_FULL ? "Full" : "Half");
	} else {
		netif_carrier_off(ndev);
		netdev_info(ndev, "Link is Down\n");
	}
}

static int zx279133_companion_lan_bind_phy(struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);
	struct device_node *lan_np, *phy_np;
	struct phy_device *phydev;
	int ret;

	if (ndev->phydev)
		return 0;

	lan_np = of_parse_phandle(eth->dev->of_node, "zte,companion-lan", 0);
	if (!lan_np)
		return -ENODEV;
	phy_np = of_parse_phandle(lan_np, "phy-handle", 0);
	of_node_put(lan_np);
	if (!phy_np)
		return -ENODEV;

	phydev = of_phy_find_device(phy_np);
	of_node_put(phy_np);
	if (!phydev)
		return -EPROBE_DEFER;

	ret = phy_connect_direct(ndev, phydev,
				 zx279133_companion_lan_adjust_link,
				 PHY_INTERFACE_MODE_2500BASEX);
	put_device(&phydev->mdio.dev);
	if (ret)
		return ret;

	dev_info(eth->dev, "%s: PHY attached (%s)\n", ndev->name,
		 phydev->drv ? phydev->drv->name : "unbound");
	return 0;
}

static int zx279133_companion_lan_open(struct net_device *ndev)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);
	int ret;

	if (!netif_running(eth->ndev)) {
		ret = dev_open(eth->ndev, NULL);
		if (ret)
			return ret;
	}

	if (!ndev->phydev) {
		ret = zx279133_companion_lan_bind_phy(ndev);
		if (ret)
			return ret;
	}

	phy_start(ndev->phydev);
	phy_start_aneg(ndev->phydev);
	return 0;
}

static int zx279133_companion_lan_stop(struct net_device *ndev)
{
	if (ndev->phydev)
		phy_stop(ndev->phydev);
	netif_carrier_off(ndev);
	return 0;
}

static int zx279133_companion_lan_get_link_ksettings(struct net_device *ndev,
						     struct ethtool_link_ksettings *cmd)
{
	if (!ndev->phydev)
		return -ENODEV;
	return phy_ethtool_get_link_ksettings(ndev, cmd);
}

static int zx279133_companion_lan_set_link_ksettings(struct net_device *ndev,
						     const struct ethtool_link_ksettings *cmd)
{
	if (!ndev->phydev)
		return -ENODEV;
	return phy_ethtool_set_link_ksettings(ndev, cmd);
}

static u32 zx279133_companion_lan_get_link(struct net_device *ndev)
{
	return ndev->phydev ? ndev->phydev->link : 0;
}

static const struct ethtool_ops zx279133_companion_lan_ethtool_ops = {
	.get_link_ksettings = zx279133_companion_lan_get_link_ksettings,
	.set_link_ksettings = zx279133_companion_lan_set_link_ksettings,
	.get_link = zx279133_companion_lan_get_link,
	.get_ts_info = ethtool_op_get_ts_info,
};

static int zx279133_companion_lan_setup_tc(struct net_device *ndev,
					   enum tc_setup_type type,
					   void *type_data)
{
	struct zx279133_eth *eth = *(struct zx279133_eth **)netdev_priv(ndev);

	return zx279133_flow_offload_setup_tc(eth, ndev, type, type_data);
}

static const struct net_device_ops zx279133_companion_lan_ops = {
	.ndo_open = zx279133_companion_lan_open,
	.ndo_stop = zx279133_companion_lan_stop,
	.ndo_start_xmit = zx279133_companion_lan_xmit,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_setup_tc = zx279133_companion_lan_setup_tc,
};

static void zx279133_companion_lan_unregister(void *data)
{
	struct zx279133_eth *eth = data;
	struct net_device *ndev = rcu_access_pointer(eth->companion_lan_ndev);

	if (!ndev)
		return;
	RCU_INIT_POINTER(eth->companion_lan_ndev, NULL);
	synchronize_net();
	unregister_netdev(ndev);
	if (ndev->phydev)
		phy_disconnect(ndev->phydev);
}

int zx279133_companion_lan_register(struct zx279133_eth *eth)
{
	struct device_node *lan_np;
	const char *name = "lan1";
	struct net_device *ndev;
	int ret;

	if (!eth->zx201_tagging)
		return 0;

	/* Register the companion netdev only when the board describes its
	 * 2.5G port and PHY (zte,companion-lan).
	 */
	lan_np = of_parse_phandle(eth->dev->of_node, "zte,companion-lan", 0);
	if (!lan_np)
		return 0;
	of_property_read_string(lan_np, "label", &name);
	of_node_put(lan_np);

	ndev = devm_alloc_etherdev_mqs(eth->dev, sizeof(eth),
				       ZX279133_CPU_TX_QUEUES,
				       ZX279133_CPU_RX_QUEUES);
	if (!ndev)
		return -ENOMEM;

	*(struct zx279133_eth **)netdev_priv(ndev) = eth;
	strscpy(ndev->name, name, sizeof(ndev->name));
	SET_NETDEV_DEV(ndev, eth->dev);
	ndev->netdev_ops = &zx279133_companion_lan_ops;
	ndev->ethtool_ops = &zx279133_companion_lan_ethtool_ops;
	ndev->mtu = ETH_DATA_LEN;
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = ETH_DATA_LEN;
	ndev->tstats = devm_netdev_alloc_pcpu_stats(eth->dev,
						    struct pcpu_sw_netstats);
	if (!ndev->tstats)
		return -ENOMEM;
	eth_hw_addr_set(ndev, eth->ndev->dev_addr);
	ndev->hw_features |= eth->ndev->hw_features &
			     (NETIF_F_HW_CSUM | NETIF_F_RXCSUM |
			      NETIF_F_RXHASH);
	ndev->hw_features |= NETIF_F_HW_TC;
	ndev->features |= ndev->hw_features;
	ndev->vlan_features |= eth->ndev->vlan_features &
			       (NETIF_F_HW_CSUM | NETIF_F_RXCSUM);
	netif_carrier_off(ndev);

	ret = register_netdev(ndev);
	if (ret)
		return ret;
	rcu_assign_pointer(eth->companion_lan_ndev, ndev);
	dev_info(eth->dev,
		 "%s: companion 2.5G port registered (UNI57, 2500BASE-X)\n",
		 ndev->name);
	return devm_add_action_or_reset(eth->dev,
					zx279133_companion_lan_unregister, eth);
}

const struct net_device_ops zx279133_netdev_ops = {
	.ndo_open		= zx279133_open,
	.ndo_stop		= zx279133_stop,
	.ndo_start_xmit		= zx279133_start_xmit,
	.ndo_tx_timeout		= zx279133_tx_timeout,
	.ndo_set_mac_address	= zx279133_set_mac_address,
	.ndo_set_rx_mode	= zx279133_set_rx_mode,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_change_mtu		= zx279133_change_mtu,
	.ndo_get_stats64	= zx279133_get_stats64,
	.ndo_eth_ioctl		= zx279133_eth_ioctl,
	.ndo_setup_tc		= zx279133_setup_tc,
	.ndo_vlan_rx_add_vid	= zx279133_vlan_rx_add_vid,
	.ndo_vlan_rx_kill_vid	= zx279133_vlan_rx_kill_vid,
	.ndo_bpf		= zx279133_xdp,
	.ndo_xdp_xmit		= zx279133_xdp_xmit,
	.ndo_xsk_wakeup		= zx279133_xsk_wakeup,
};

static struct zx279133_eth *
zx279133_lan_service_to_eth(struct zx279133_lan_service *service);

static int
zx279133_lan_netdev_setup(struct zx279133_lan_service *service,
			  struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (eth->lan_ndev && eth->lan_ndev != ndev) {
		ret = -EBUSY;
		goto out_unlock;
	}
	eth->lan_ndev = ndev;
	ndev->watchdog_timeo = eth->ndev->watchdog_timeo;
	ndev->min_mtu = eth->ndev->min_mtu;
	ndev->max_mtu = ZX279133_LAN_MAX_MTU;
	/* DSA supplies LAN VLAN admission through vlan_sync, not eth0's
	 * callbacks. The conduit must not advertise callbacks it does not own.
	 */
	ndev->features = eth->ndev->features & ~NETIF_F_HW_VLAN_CTAG_FILTER;
	ndev->hw_features = eth->ndev->hw_features & ~NETIF_F_HW_VLAN_CTAG_FILTER;
	ndev->vlan_features = eth->ndev->vlan_features;
	eth_hw_addr_set(ndev, eth->ndev->dev_addr);
	netif_carrier_off(ndev);

out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void
zx279133_lan_netdev_teardown(struct zx279133_lan_service *service,
			     struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	mutex_lock(&eth->datapath_lock);
	if (eth->lan_ndev == ndev) {
		zx279133_qos_forget_dev(eth, ndev);
		eth->lan_ndev = NULL;
	}
	mutex_unlock(&eth->datapath_lock);
}

static int
zx279133_lan_netdev_open(struct zx279133_lan_service *service,
			 struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (!(eth->datapath_users & ZX279133_DATAPATH_USER_LAN) ||
	    !eth->lan_datapath_ready ||
	    !READ_ONCE(eth->hardware_prepared)) {
		ret = -ENETDOWN;
		goto out_unlock;
	}

	netif_carrier_on(ndev);
	netif_tx_start_all_queues(ndev);

out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static int
zx279133_lan_netdev_stop(struct zx279133_lan_service *service,
			 struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	bool tx_quiesced;

	mutex_lock(&eth->datapath_lock);
	if (eth->datapath_users & ZX279133_DATAPATH_USER_LAN) {
		tx_quiesced = zx279133_shared_tx_pause(eth);
		if (!tx_quiesced)
			netdev_warn(ndev, "shared TX did not quiesce at LAN stop\n");
		zx279133_shared_tx_resume(eth);
	}
	netif_tx_stop_all_queues(ndev);
	netif_carrier_off(ndev);
	mutex_unlock(&eth->datapath_lock);

	return 0;
}

static int
zx279133_lan_netdev_change_mtu(struct zx279133_lan_service *service,
			       struct net_device *ndev, int new_mtu)
{
	if (new_mtu < ETH_MIN_MTU || new_mtu > ZX279133_LAN_MAX_MTU)
		return -EINVAL;

	WRITE_ONCE(ndev->mtu, new_mtu);
	return 0;
}

static int
zx279133_lan_netdev_setup_tc(struct zx279133_lan_service *service,
			     struct net_device *ndev,
			     enum tc_setup_type type, void *type_data)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	return zx279133_flow_offload_setup_tc(eth, ndev, type, type_data);
}

static netdev_tx_t
zx279133_lan_netdev_xmit(struct zx279133_lan_service *service,
			 struct sk_buff *skb, struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	netdev_tx_t ret;

	if (!(READ_ONCE(eth->datapath_users) & ZX279133_DATAPATH_USER_LAN) ||
	    !READ_ONCE(eth->lan_datapath_ready) ||
	    !READ_ONCE(eth->hardware_prepared))
		return NETDEV_TX_BUSY;

	skb->dev = eth->ndev;
	ret = zx279133_start_xmit_common(skb, eth->ndev, ndev);
	if (ret == NETDEV_TX_BUSY)
		skb->dev = ndev;

	return ret;
}

static void
zx279133_lan_netdev_tx_timeout(struct zx279133_lan_service *service,
			       struct net_device *ndev, unsigned int txqueue)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	zx279133_tx_timeout_common(eth, ndev, txqueue);
}

static int zx279133_netdev_mac_slot(const struct zx279133_eth *eth,
				    const struct net_device *ndev)
{
	int p;

	if (!ndev)
		return -1;
	if (!eth->multi_port_mode && ndev == eth->lan_ndev)
		return 4;
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) == ndev &&
		    eth->phys_ports[p].mac_index < ZX279133_QOS_SSCH_PORTS)
			return eth->phys_ports[p].mac_index;
	}
	return -1;
}

static void
zx279133_lan_netdev_get_stats64(struct zx279133_lan_service *service,
				struct net_device *ndev,
			       struct rtnl_link_stats64 *stats)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	int slot;

	zx279133_fill_stats64(ndev, zx279133_netdev_stats(eth, ndev), stats);
	slot = zx279133_netdev_mac_slot(eth, ndev);
	if (slot >= 0) {
		unsigned long flags;

		spin_lock_irqsave(&eth->xmac_stats_lock, flags);
		zx279133_xmac_stats_update(eth);
		stats->rx_packets = eth->mac_stats[slot][ZX279133_XMAC_RX_FRAMES];
		stats->rx_bytes = eth->mac_stats[slot][ZX279133_XMAC_RX_OCTETS];
		stats->tx_packets = eth->mac_stats[slot][ZX279133_XMAC_TX_FRAMES];
		stats->tx_bytes = eth->mac_stats[slot][ZX279133_XMAC_TX_OCTETS];
		spin_unlock_irqrestore(&eth->xmac_stats_lock, flags);
	}
}

static struct zx279133_eth *
zx279133_lan_service_to_eth(struct zx279133_lan_service *service)
{
	return container_of(service, struct zx279133_eth, lan_service);
}

static int zx279133_lan_datapath_get(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	bool first_user;
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (eth->datapath_users & ZX279133_DATAPATH_USER_LAN) {
		ret = -EBUSY;
		goto out_unlock;
	}
	first_user = !eth->datapath_users;
	if (first_user) {
		ret = zx279133_hardware_prepare(eth);
		if (ret)
			goto out_unlock;

		ret = pm_runtime_resume_and_get(eth->xpcs_mdiodev->bus->parent);
		if (ret < 0)
			goto err_hardware_unprepare;
		eth->xpcs_runtime_held = true;

		ret = zx279133_shared_idm_prepare(eth);
		if (ret)
			goto err_hardware_unprepare;
		zx279133_shared_rx_start(eth);
	}
	eth->datapath_users |= ZX279133_DATAPATH_USER_LAN;
	mutex_unlock(&eth->datapath_lock);

	return 0;

err_hardware_unprepare:
	zx279133_hardware_unprepare(eth);
	if (eth->xpcs_runtime_held) {
		pm_runtime_put(eth->xpcs_mdiodev->bus->parent);
		eth->xpcs_runtime_held = false;
	}
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void
zx279133_lan_datapath_set_ready(struct zx279133_lan_service *service,
				bool ready)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	mutex_lock(&eth->datapath_lock);
	eth->lan_datapath_ready = ready;
	if (eth->lan_ndev && netif_running(eth->lan_ndev)) {
		if (!ready) {
			netif_tx_disable(eth->lan_ndev);
			netif_carrier_off(eth->lan_ndev);
		} else if ((eth->datapath_users & ZX279133_DATAPATH_USER_LAN) &&
			   eth->hardware_prepared) {
			netif_carrier_on(eth->lan_ndev);
			netif_tx_wake_all_queues(eth->lan_ndev);
		}
	}
	mutex_unlock(&eth->datapath_lock);
}

static int
zx279133_lan_datapath_quiesce(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	bool tx_quiesced;
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (!(eth->datapath_users & ZX279133_DATAPATH_USER_LAN))
		goto out_unlock;
	eth->lan_datapath_ready = false;
	if (eth->lan_ndev && netif_running(eth->lan_ndev))
		netif_tx_disable(eth->lan_ndev);
	tx_quiesced = zx279133_shared_tx_pause(eth);
	if (!tx_quiesced) {
		netdev_err(eth->lan_ndev,
			   "shared TX did not quiesce before LAN teardown\n");
		ret = -ETIMEDOUT;
		goto out_unlock;
	}
	zx279133_shared_tx_resume(eth);

out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_lan_datapath_put(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	bool last_user;
	bool tx_quiesced;

	mutex_lock(&eth->datapath_lock);
	if (!(eth->datapath_users & ZX279133_DATAPATH_USER_LAN))
		goto out_unlock;
	last_user = eth->datapath_users == ZX279133_DATAPATH_USER_LAN;
	if (last_user)
		zx279133_shared_rx_stop(eth);
	tx_quiesced = zx279133_shared_tx_pause(eth);
	eth->datapath_users &= ~ZX279133_DATAPATH_USER_LAN;
	if (last_user) {
		zx279133_shared_idm_release(eth, eth->lan_ndev, tx_quiesced);
		if (eth->xpcs_runtime_held) {
			pm_runtime_put(eth->xpcs_mdiodev->bus->parent);
			eth->xpcs_runtime_held = false;
		}
	} else {
		if (!tx_quiesced)
			netdev_warn(eth->lan_ndev,
				    "shared TX did not quiesce while WAN remains active\n");
		zx279133_shared_tx_resume(eth);
	}

out_unlock:
	mutex_unlock(&eth->datapath_lock);
}

static void
zx279133_lan_set_dsa_active(struct zx279133_lan_service *service, bool active)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	WRITE_ONCE(eth->lan_dsa_active, active);
}

static u32 zx279133_lan_nppt_read(struct zx279133_lan_service *service,
				  u32 offset)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	return readl(eth->base + offset);
}

static void zx279133_lan_nppt_write(struct zx279133_lan_service *service,
				    u32 offset, u32 value)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	writel(value, eth->base + offset);
}

static void zx279133_lan_xmac_lock(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	mutex_lock(&eth->xmac_lock);
}

static void zx279133_lan_xmac_unlock(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	mutex_unlock(&eth->xmac_lock);
}

static int zx279133_lan_get_rxfh(struct zx279133_lan_service *service,
				 struct ethtool_rxfh_param *rxfh)
{
	return zx279133_get_rxfh_common(zx279133_lan_service_to_eth(service), 1, rxfh);
}

static int zx279133_lan_set_rxfh(struct zx279133_lan_service *service,
				 struct ethtool_rxfh_param *rxfh,
				 struct netlink_ext_ack *extack)
{
	return zx279133_set_rxfh_common(zx279133_lan_service_to_eth(service), 1,
				      rxfh, extack);
}

static int zx279133_lan_get_rxfh_fields(struct zx279133_lan_service *service,
					struct ethtool_rxfh_fields *fields)
{
	return zx279133_get_rxfh_fields_common(zx279133_lan_service_to_eth(service),
					      fields);
}

static int zx279133_lan_port_wan_set(struct zx279133_lan_service *service,
				     u16 vid, bool wan)
{
	return zx279133_lan_vport_wan_set(zx279133_lan_service_to_eth(service),
					  vid, wan);
}

static int zx279133_lan_vlan_sync(struct zx279133_lan_service *service,
				  const unsigned long *vids)
{
	return zx279133_vlan_config_sync(zx279133_lan_service_to_eth(service), vids);
}

static void __iomem *zx279133_get_nppt_base(struct zx279133_lan_service *service)
{
	return zx279133_lan_service_to_eth(service)->base;
}

static int zx279133_ge_register(struct zx279133_lan_service *service,
				      u8 port_idx, u8 mac_idx, u8 hw_port,
				      struct net_device *ndev)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	u8 addr[ETH_ALEN];

	if (port_idx >= ARRAY_SIZE(eth->phys_ports))
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	eth->phys_ports[port_idx].mac_index = mac_idx;
	eth->phys_ports[port_idx].hw_port = hw_port;
	WRITE_ONCE(eth->phys_ports[port_idx].ndev, ndev);
	mutex_unlock(&eth->datapath_lock);
	ether_addr_copy(addr, eth->ndev->dev_addr);
	/*
	 * Consecutive per-port MACs from the primary (lan1 = base):
	 * lan4 = base+3, lan3 = base+2, lan2 = base+1.  port_idx 0/1/2 map
	 * to reg3/reg2/reg1; reg0 (port_idx 3) is unused and keeps 0x05 so it
	 * cannot collide with the primary.
	 */
	addr[5] += (port_idx < 3) ? (3 - port_idx) : 0x05;
	eth_hw_addr_set(ndev, addr);

	return 0;
}

static void zx279133_ge_unregister(struct zx279133_lan_service *service,
					u8 port_idx)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	struct net_device *ndev;
	unsigned int q, i;

	if (port_idx >= ARRAY_SIZE(eth->phys_ports))
		return;

	mutex_lock(&eth->datapath_lock);
	ndev = READ_ONCE(eth->phys_ports[port_idx].ndev);
	if (ndev && !eth->multi_port_mode)
		zx279133_qos_forget_dev(eth, ndev);
	WRITE_ONCE(eth->phys_ports[port_idx].ndev, NULL);
	eth->phys_ports[port_idx].link_up = false;
	eth->phys_ports[port_idx].opened = false;
	spin_lock_bh(&eth->tx_lock);
	for (q = 0; q < ZX279133_CPU_TX_QUEUES; q++) {
		struct zx279133_tx_slot *slots = eth->tx[q].slots;

		if (!slots)
			continue;
		for (i = 0; i < ZX279133_IDM_TX_DEPTH; i++)
			if (slots[i].ndev == ndev)
				slots[i].ndev = NULL;
	}
	spin_unlock_bh(&eth->tx_lock);
	mutex_unlock(&eth->datapath_lock);
	synchronize_net();
}

static int zx279133_ge_open(struct zx279133_lan_service *service,
				  u8 port_idx)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	bool did_hw = false, did_xpcs = false;
	int ret = 0;

	if (port_idx >= ARRAY_SIZE(eth->phys_ports))
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	if (!eth->hardware_prepared) {
		ret = zx279133_hardware_prepare(eth);
		if (ret)
			goto out_unlock;
		did_hw = true;
	} else if (READ_ONCE(eth->phys_ports[port_idx].ndev)) {
		u8 hw_port = eth->phys_ports[port_idx].hw_port;
		u8 mac_idx = eth->phys_ports[port_idx].mac_index;

		mutex_lock(&eth->xmac_lock);
		if (eth->phys_ports[port_idx].link_up)
			zx279133_smac_link_up(eth, mac_idx,
					      eth->phys_ports[port_idx].speed,
					      eth->phys_ports[port_idx].duplex);
		else
			zx279133_smac_init(eth, mac_idx);
		mutex_unlock(&eth->xmac_lock);

		if (!(eth->brought_up_port_mask & BIT(hw_port))) {
			u8 target;

			ret = zx279133_direct_port_bringup(eth, hw_port);
			if (ret)
				goto out_unlock;
			target = zx279133_multi_active_wan_port(eth);
			ret = zx279133_multi_sync_port_modes(eth, target);
			if (!ret &&
			    target != READ_ONCE(eth->active_global_wan_port))
				ret = zx279133_np_set_global_wan_port(eth,
								      target);
			if (ret)
				goto out_unlock;
		}
		zx279133_program_spa_uc_macs(eth);
	}

	if (!eth->xpcs_runtime_held) {
		ret = pm_runtime_resume_and_get(eth->xpcs_mdiodev->bus->parent);
		if (ret < 0)
			goto err_hw;
		eth->xpcs_runtime_held = true;
		did_xpcs = true;
	}

	if (!eth->tx_prepared || !eth->rx_prepared) {
		ret = zx279133_shared_idm_prepare(eth);
		if (ret)
			goto err_xpcs;
	}

	if (!READ_ONCE(eth->rx_running))
		zx279133_shared_rx_start(eth);

	eth->datapath_users |= ZX279133_DATAPATH_USER_PORT(port_idx);
	eth->phys_ports[port_idx].opened = true;
	mutex_unlock(&eth->datapath_lock);
	return 0;

err_xpcs:
	if (did_xpcs && !eth->datapath_users) {
		pm_runtime_put(eth->xpcs_mdiodev->bus->parent);
		eth->xpcs_runtime_held = false;
	}
err_hw:
	if (did_hw && !eth->datapath_users && !eth->multi_port_mode)
		zx279133_hardware_unprepare(eth);
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_ge_stop(struct zx279133_lan_service *service,
				   u8 port_idx)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	if (port_idx >= ARRAY_SIZE(eth->phys_ports))
		return;

	mutex_lock(&eth->datapath_lock);
	eth->phys_ports[port_idx].opened = false;
	eth->datapath_users &= ~ZX279133_DATAPATH_USER_PORT(port_idx);
	mutex_unlock(&eth->datapath_lock);
}

static void zx279133_ge_link_up(struct zx279133_lan_service *service,
				      u8 mac_idx, int speed, int duplex)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	int p;

	mutex_lock(&eth->xmac_lock);
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) &&
		    eth->phys_ports[p].mac_index == mac_idx) {
			eth->phys_ports[p].link_up = true;
			eth->phys_ports[p].speed = speed;
			eth->phys_ports[p].duplex = duplex;
		}
	}
	if (eth->hardware_prepared)
		zx279133_smac_link_up(eth, mac_idx, speed, duplex);
	mutex_unlock(&eth->xmac_lock);
	zx279133_wan_port_schedule_sync(eth);
}

static void zx279133_ge_link_down(struct zx279133_lan_service *service,
					u8 mac_idx)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);
	int p;

	mutex_lock(&eth->xmac_lock);
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) &&
		    eth->phys_ports[p].mac_index == mac_idx)
			eth->phys_ports[p].link_up = false;
	}
	if (eth->hardware_prepared)
		zx279133_smac_link_down(eth, mac_idx);
	mutex_unlock(&eth->xmac_lock);
	zx279133_wan_port_schedule_sync(eth);
}

static netdev_tx_t zx279133_ge_xmit(struct zx279133_lan_service *service,
					  struct sk_buff *skb,
					  struct net_device *ndev, u8 hw_port)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	if (!READ_ONCE(eth->hardware_prepared)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	return zx279133_start_xmit_common(skb, eth->ndev, ndev);
}

static void zx279133_ge_rx_mode(struct zx279133_lan_service *service)
{
	struct zx279133_eth *eth = zx279133_lan_service_to_eth(service);

	schedule_work(&eth->rx_mode_work);
}

static int zx279133_ge_vlan_update(struct zx279133_lan_service *service,
					 __be16 proto, u16 vid, bool add)
{
	return zx279133_wan_vlan_update(zx279133_lan_service_to_eth(service),
					proto, vid, add);
}

/* The ZTE PON child shares the IDM rings with the direct Ethernet ports. */
int zx279133_pon_prepare(struct zx279133_eth *eth, bool datapath)
{
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->has_pon_port)
		return -ENODEV;
	if (!eth->hardware_prepared) {
		ret = zx279133_hardware_prepare(eth);
		if (ret)
			return ret;
	}
	if (!datapath)
		return 0;

	if (eth->multi_port_mode) {
		if (!(eth->brought_up_port_mask & BIT(0))) {
			ret = zx279133_direct_port_bringup(eth, 0);
			if (ret)
				return ret;
		}
		if (eth->primary_hw_port != 6 &&
		    !(eth->brought_up_port_mask & BIT(6))) {
			ret = zx279133_direct_port_bringup(eth, 6);
			if (ret)
				return ret;
		}
	}

	if (!eth->xpcs_runtime_held) {
		ret = pm_runtime_resume_and_get(eth->xpcs_mdiodev->bus->parent);
		if (ret < 0)
			return ret;
		eth->xpcs_runtime_held = true;
	}
	if (!eth->tx_prepared || !eth->rx_prepared) {
		ret = zx279133_shared_idm_prepare(eth);
		if (ret)
			return ret;
	}
	if (!READ_ONCE(eth->rx_running))
		zx279133_shared_rx_start(eth);
	return 0;
}
EXPORT_SYMBOL_GPL(zx279133_pon_prepare);

void zx279133_pon_detach(struct zx279133_eth *eth, struct net_device *ndev)
{
	unsigned int q, i;

	mutex_lock(&eth->datapath_lock);
	WRITE_ONCE(eth->pon_ndev, NULL);
	spin_lock_bh(&eth->tx_lock);
	for (q = 0; q < ZX279133_CPU_TX_QUEUES; q++) {
		struct zx279133_tx_slot *slots = eth->tx[q].slots;

		if (!slots)
			continue;
		for (i = 0; i < ZX279133_IDM_TX_DEPTH; i++)
			if (slots[i].ndev == ndev)
				slots[i].ndev = NULL;
	}
	spin_unlock_bh(&eth->tx_lock);
	mutex_unlock(&eth->datapath_lock);
	synchronize_net();
}
EXPORT_SYMBOL_GPL(zx279133_pon_detach);

const struct zx279133_lan_service_ops zx279133_lan_service_ops = {
	.get_rxfh = zx279133_lan_get_rxfh,
	.set_rxfh = zx279133_lan_set_rxfh,
	.get_rxfh_fields = zx279133_lan_get_rxfh_fields,
	.nppt_read = zx279133_lan_nppt_read,
	.nppt_write = zx279133_lan_nppt_write,
	.xmac_lock = zx279133_lan_xmac_lock,
	.xmac_unlock = zx279133_lan_xmac_unlock,
	.datapath_get = zx279133_lan_datapath_get,
	.datapath_set_ready = zx279133_lan_datapath_set_ready,
	.datapath_quiesce = zx279133_lan_datapath_quiesce,
	.datapath_put = zx279133_lan_datapath_put,
	.set_dsa_active = zx279133_lan_set_dsa_active,
	.netdev_setup = zx279133_lan_netdev_setup,
	.netdev_teardown = zx279133_lan_netdev_teardown,
	.netdev_open = zx279133_lan_netdev_open,
	.netdev_stop = zx279133_lan_netdev_stop,
	.netdev_xmit = zx279133_lan_netdev_xmit,
	.netdev_tx_timeout = zx279133_lan_netdev_tx_timeout,
	.netdev_get_stats64 = zx279133_lan_netdev_get_stats64,
	.netdev_change_mtu = zx279133_lan_netdev_change_mtu,
	.netdev_setup_tc = zx279133_lan_netdev_setup_tc,
	.port_wan_set = zx279133_lan_port_wan_set,
	.vlan_sync = zx279133_lan_vlan_sync,
	.ge_register = zx279133_ge_register,
	.ge_unregister = zx279133_ge_unregister,
	.ge_open = zx279133_ge_open,
	.ge_stop = zx279133_ge_stop,
	.ge_link_up = zx279133_ge_link_up,
	.ge_link_down = zx279133_ge_link_down,
	.ge_xmit = zx279133_ge_xmit,
	.get_nppt_base = zx279133_get_nppt_base,
	.ge_rx_mode = zx279133_ge_rx_mode,
	.ge_vlan_update = zx279133_ge_vlan_update,
};
