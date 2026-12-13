/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_USB_H
#define _ZX279133_USB_H

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/if_vlan.h>
#include <linux/netdev_features.h>
#include <linux/notifier.h>
#include <linux/types.h>
#include <linux/workqueue.h>

/*
 * zfp-usb (Zone E2 PC 11136..11163, 28 words; dispatched via unified PC 1936
 * flat header at PC 5316..5323 slot +1/+5 -> PC 11148, 0 extra golden slots):
 *  - 11136..11147: SMAC0 (hw_port 1) shaped loopback egress -> IDM RX Q11
 *                  stamped with desc->metadata[3] = 0x55538000 ('US' | BIT(15)).
 *  - 11148..11163: USB WAN downstream ingress -> PC 561 (in_port = 47, WAN attr).
 */
#define ZFP_USB_PC			11136U
#define ZFP_USB_IN_PC			11148U
#define ZFP_USB_WORDS			28U
#define ZX279133_PPU_USB_D22_PC		ZFP_USB_PC
#define ZX279133_PPU_USB_D22C_PC	ZFP_USB_IN_PC
#define ZX279133_PPU_USB_D22_WORDS	ZFP_USB_WORDS
#define ZX279133_PPU_META3_USB_MASK	0xffff8000U
#define ZX279133_PPU_META3_USB_MAGIC	0x55538000U
#define ZX279133_IDM_TX_META4_USB_DN	0x68000000U
#define ZX279133_USB_SPA1_SAVED_WORDS	7U

struct zx279133_eth;
struct net_device;
struct mii_bus;
struct sk_buff;

struct zx279133_usb_state {
	struct net_device __rcu *usb_ndev;
	struct mii_bus *phy_bus;
	struct notifier_block netdev_nb;
	struct work_struct work;
	struct dentry *debugfs;
	DECLARE_BITMAP(synced_vlans, VLAN_N_VID);
	netdev_features_t gro_lro_saved;
	bool initialized;
	bool nb_registered;
	bool hook_enabled;
	bool blocked;
	u8 vport;
	bool smac0_active;
	bool phy_saved;
	bool np_saved;
	bool vport_hw_active;
	u16 phy_bmcr;
	u16 phy_reg15;
	u16 phy_reg17;
	u32 spa_saved[ZX279133_USB_SPA1_SAVED_WORDS];
	u32 mf_saved[4];
	u32 proto_saved[16][4];
	atomic64_t dn_packets;
	atomic64_t dn_bytes;
	atomic64_t dn_drop;
	atomic64_t slow_tx_packets;
	atomic64_t slow_tx_bytes;
	atomic64_t slow_tx_drop;
};

bool zx279133_usb_is_candidate_dev(const struct net_device *dev);
bool zx279133_usb_dev_owned(const struct zx279133_eth *eth,
			    const struct net_device *dev);
bool zx279133_usb_smac0_available(const struct zx279133_eth *eth);
int zx279133_usb_smac0_loopback_enable_locked(struct zx279133_eth *eth);
void zx279133_usb_smac0_loopback_disable_locked(struct zx279133_eth *eth);
void zx279133_usb_idm_egress_xmit(struct zx279133_eth *eth,
				  struct sk_buff *skb);
int zx279133_usb_init(struct zx279133_eth *eth);
void zx279133_usb_exit(struct zx279133_eth *eth);
int zx279133_usb_start_locked(struct zx279133_eth *eth);
void zx279133_usb_stop_locked(struct zx279133_eth *eth);
int zx279133_usb_on_hw_prepare_locked(struct zx279133_eth *eth);
void zx279133_usb_on_hw_unprepare_locked(struct zx279133_eth *eth);
int zx279133_np_usb_smac0_setup_locked(struct zx279133_eth *eth, bool enable);
int zx279133_np_usb_port_teardown(struct zx279133_eth *eth, u8 vport);
int zx279133_idm_usb_smac0_xmit(struct zx279133_eth *eth,
				struct sk_buff *skb, u8 hw_q);

#endif
