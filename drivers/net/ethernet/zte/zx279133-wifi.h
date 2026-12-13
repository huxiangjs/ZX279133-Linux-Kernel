/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_WIFI_H
#define _ZX279133_WIFI_H

#include <linux/netdevice.h>
#include <linux/platform_device.h>
#include <linux/skbuff.h>
#include <linux/types.h>
#include <linux/zte_woe.h>

struct zx279133_eth;
struct seq_file;

/* Hardware SPA & SDT 6 WiFi logical ports: 16..47 (32 vports) */
#define ZX279133_WIFI_VPORT_BASE	16U
#define ZX279133_WIFI_DYN_VPORT_MAX	46U
#define ZX279133_USB_WAN_VPORT		47U
#define ZX279133_WIFI_VPORT_MAX		47U
#define ZX279133_WIFI_DYN_VPORT_COUNT	31U
#define ZX279133_WIFI_VPORT_COUNT	32U
#define ZX279133_WIFI_MAX_WCIDS		1024U
#define ZX279133_WIFI_MAX_STA_SLOTS	148U /* SDT 0x67: 1200/8 = 150 (148..149 MC/BC) */
#define ZX279133_WIFI_MC_TID_SLOT(b)	(148U + ((b) & 1U))
#define ZX279133_WIFI_MAX_BAIDS		64U
#define ZX279133_WIFI_IDM_PUNT_Q	11U /* polled active IDM Q11 (Q16 is unpolled) */

/*
 * zfp-wifi PPU <-> IDM metadata signatures (zero 0x533, unified 133/132):
 *  - Downstream/cross-band egress (zfp-wifi-tx @ PC 10824..10839):
 *    desc->metadata[3] = 0x57468000 | (da_port & 0x3f)
 *    desc->length_flags[21:16] = da_port (16..47)
 *  - Native NP2/WOE downlink Wi-Fi TX trap (desc->metadata[0] & 0xff == 0x64):
 *    MUST be sent to target Wi-Fi egress via dev_queue_xmit(), NEVER netif_receive_skb().
 *  - zfp-woe-mtk-rx WOE RX punt traps: 0x62 (RX err/non-data 32B hdr), 0x63 (no-BA 48B hdr).
 *  - Upstream ingress (zfp-wifi-rx @ PC 10840..10847):
 *    desc->metadata[1] = 0x50000000 | ((in_port & 0x3f) << 16)
 */
#define ZX279133_PPU_META3_WIFI_MASK	0xffffffc0U
#define ZX279133_PPU_META3_WIFI_MAGIC	0x57468000U
#define ZX279133_IDM_TX_META1_WIFI_UP	0x50000000U
#define ZX279133_PPU_TRAP_WIFI_RX_ERR	0x62U
#define ZX279133_PPU_TRAP_WIFI_RX_NOBA	0x63U
#define ZX279133_PPU_TRAP_WIFI_TX	0x64U
#define ZX279133_PPU_TRAP_WIFI_RX	0x65U

/* SDT 0x6e (staid): width=2 (256-bit, 8 words), age=0, hash_id=0, footer=0xc0 */
#define ZX279133_WLTBL_STAID_FOOTER	0xc0U
#define ZX279133_WLTBL_STAID_SELECTOR	0x00U

/* SDT 0x6f (tm_wifi_mul): width=1 (128-bit, 4 words), age=0, hash_id=7, footer=0xa7 */
#define ZX279133_WLTBL_MUL_FOOTER	0xa7U
#define ZX279133_WLTBL_MUL_SELECTOR	0x07U

/* SDT 0x65 (bssid) bnode[3] (r36) Phase C zfp-wmm per-VAP policy bits */
#define ZX279133_WIFI_VPORT_F_ISOLATE		BIT(24)	/* zfp-wmm: 0-CPU hairpin DROP -> PC 4256 */
#define ZX279133_WIFI_VPORT_F_HAIRPIN_CPU	BIT(23)	/* zfp-wmm: hairpin CPU 0x65 trap -> PC 4789 */
#define ZX279133_WIFI_VPORT_F_MC2UC		BIT(22)	/* zfp-wmm: per-VAP SDT 0x6f MC-to-UC gate */

/* SDT 0x64 (global) gnode[1] (r32) Phase C zfp-wmm SQM->WMM QoS gate bit */
#define ZX279133_WIFI_GLOBAL_F_WMM_QOS		BIT(28)

struct zx279133_wifi_sta_entry {
	u16 wcid;
	u16 sta_slot;
	u8 vport;
	u8 bss_idx;
	u8 band_idx;
	u8 mac[ETH_ALEN];
	u8 zblock;
	u8 zcell;
	u8 zaddr;
	u8 mul_zblock;
	u8 mul_zcell;
	u8 mul_zaddr;
	u8 dl_plcr_bucket;
	bool dl_plcr_en;
	unsigned long last_hw_active;
	bool valid;
	bool zcam_valid;
	bool mul_zcam_valid;
	bool hw_programmed;
	bool dirty;
};

struct zx279133_wifi_ba_entry {
	u16 wcid;
	u8 vport;
	u8 tid;
	u16 win_size;
	u16 ssn;
	u16 bar_ssn;
	u8 max_amsdu;
	bool valid;
	bool hw_programmed;
	bool setup_pending;
	bool dual_slot;
	bool companion_reserved;
	bool dirty;
	bool bar_dirty;
};

#define ZX279133_WIFI_MAX_RLS_RINGS	3U

/* WLTBL ERAM post-QMG base blocks (auto-shifted by -192 on ZX279132) */
#define ZX279133_WLTBL_GLOBAL_BASE_BLK	27378U	/* SDT 0x64: 1x 64b */
#define ZX279133_WLTBL_BSSID_BASE_BLK	27379U	/* SDT 0x65: 33x 128b */
#define ZX279133_WLTBL_BAID_BASE_BLK	27412U	/* SDT 0x66: 64x 32b (16 blks) */
#define ZX279133_WLTBL_TID_BASE_BLK	27428U	/* SDT 0x67: 1200x 64b (600 blks) */
#define ZX279133_WLTBL_SSID_BASE_BLK	28028U	/* SDT 0x68: 64x 32b (16 blks) */

struct zx279133_wifi_slot {
	struct net_device __rcu *ndev;
	int ifindex;
	u8 vport;
	u8 band_idx;
	u8 bss_idx;
	bool used;
	bool explicit_reg;
	bool up;
	bool is_wan;
	bool is_usb;
	bool hw_programmed;
	bool isolate;
	bool hairpin_cpu;
	bool mc2uc;
	bool is_mesh_backhaul;
	bool gro_disabled;
	netdev_features_t gro_lro_saved;
	u8 bssid[ETH_ALEN];
	char ifname[IFNAMSIZ];
	atomic64_t up_ppu_packets;
	atomic64_t up_ppu_bytes;
	atomic64_t up_punt_packets;
	atomic64_t up_fakeip_bypass_packets;
	atomic64_t up_tun_packets;
	atomic64_t up_tun_bytes;
	atomic64_t dn_xmit_packets;
	atomic64_t dn_xmit_bytes;
	atomic64_t dn_drop_packets;
};

int zx279133_wifi_init(struct zx279133_eth *eth);
int zx279133_wifi_bind_usb_vport(struct zx279133_eth *eth,
				 struct net_device *ndev, u8 *vport);
void zx279133_wifi_unbind_usb_vport(struct zx279133_eth *eth,
				    struct net_device *ndev);
void zx279133_wifi_set_usb_slot_up(struct zx279133_eth *eth, bool up);
void zx279133_wifi_sync_usb_ifname(struct zx279133_eth *eth,
				   struct net_device *ndev);
void zx279133_wifi_hw_reprogram_locked(struct zx279133_eth *eth);
int zx279133_wifi_dev_vport(const struct zx279133_eth *eth,
			    const struct net_device *dev,
			    u8 *vport, bool *is_wan);
bool zx279133_wifi_dev_owned(const struct zx279133_eth *eth,
			     const struct net_device *dev);
bool zx279133_wifi_dev_tun_lan_vport(const struct zx279133_eth *eth,
				     const struct net_device *dev,
				     u8 *vport_out);
struct net_device *zx279133_wifi_vport_ndev_rcu(const struct zx279133_eth *eth,
						u8 vport);
void zx279133_wifi_idm_egress_xmit(struct zx279133_eth *eth,
				   struct sk_buff *skb, u8 vport);
void zx279133_wifi_note_punt(struct zx279133_eth *eth, u8 vport);
void zx279133_wifi_note_tun_xmit(struct zx279133_eth *eth, u8 vport,
				 unsigned int len);
void zx279133_wifi_notify_woe_mode(bool woe_hw_active);
u32 zx279133_wifi_roam_flush_mac(struct zx279133_eth *eth, const u8 *mac,
				 bool all_backhaul);
void zx279133_wifi_sync_rls_irq(void);
void __iomem *zx279133_wifi_get_nppt_base(void);
bool zte_woe_get_reorder_ddr(phys_addr_t *pa, size_t *sz);

/* NP & IDM helpers in zx279133-np.c / zx279133-idm.c */
int zx279133_np_wifi_port_setup(struct zx279133_eth *eth, u8 vport, bool wan);
int zx279133_np_wltbl_init_locked(struct zx279133_eth *eth, bool woe_hw_active,
				  bool wmm_qos_en, bool mul_to_uni_en);
int zx279133_np_wltbl_bssid_write_locked(struct zx279133_eth *eth, u8 vport,
					 const u8 *bssid, u8 band_idx,
					 u8 bss_idx, u32 extra_flags,
					 bool valid);
void zx279133_wifi_sync_global_locked(struct zx279133_eth *eth);
int zx279133_np_wltbl_tid_write_locked(struct zx279133_eth *eth, u16 tid_idx,
				       u8 band_idx, u8 baid, bool baid_valid,
				       bool valid);
int zx279133_np_wltbl_baid_update_locked(struct zx279133_eth *eth, u8 baid,
					 u16 wcid, u8 vport, u8 tid,
					 bool valid);
int zx279133_np_reorder_init_locked(struct zx279133_eth *eth, bool enable,
				    u32 max_active_baids);
int zx279133_np_reorder_ba_cmd_locked(struct zx279133_eth *eth, u8 baid,
				      u8 cmd, u16 win_size, u16 ssn,
				      u8 max_amsdu);
int zx279133_np_reorder_bar_ssn_sync(struct zx279133_eth *eth, u8 baid,
				     u16 ssn);
int zx279133_tm_woe_red_relax_locked(struct zx279133_eth *eth, bool enable);
void zx279133_tm_woe_red_stats(struct zx279133_eth *eth, u32 woe_id,
			       u32 *enq, u32 *prob, u32 *pass, u32 *tail);
int zx279133_np_wifi_woe_mode_sync_locked(struct zx279133_eth *eth,
					  bool woe_hw_active);
int zx279133_idm_wifi_xmit_ppu(struct zx279133_eth *eth, struct sk_buff *skb,
			       u8 vport);
struct zx279133_wifi_sta_snap {
	u8 mac[ETH_ALEN];
	u8 vport;
};

struct zte_woe_ops {
	const char *name;
	bool (*available)(struct zx279133_eth *eth);
	bool (*any_enabled)(struct zx279133_eth *eth);
	void (*sync_global_locked)(struct zx279133_eth *eth);
	void (*hw_reprogram_locked)(struct zx279133_eth *eth);
	void (*quiesce_locked)(struct zx279133_eth *eth);
	bool (*dev_owned)(const struct zx279133_eth *eth,
			  const struct net_device *dev);
	int (*dev_vport)(const struct zx279133_eth *eth,
			 const struct net_device *dev,
			 u8 *vport, bool *is_wan);
	struct net_device *(*vport_ndev_rcu)(const struct zx279133_eth *eth,
					     u8 vport);
	bool (*sta_present)(const struct zx279133_eth *eth,
			    const struct net_device *dev, const u8 *mac);
	unsigned int (*sta_snapshot)(const struct zx279133_eth *eth,
				     struct zx279133_wifi_sta_snap *out,
				     unsigned int max_entries);
	void (*netdev_event)(struct zx279133_eth *eth, unsigned long event,
			     struct net_device *dev);
	void (*switchdev_event)(struct zx279133_eth *eth, unsigned long event,
				void *ptr);
	void (*debugfs_show)(struct seq_file *s, struct zx279133_eth *eth);
};

bool zx279133_wifi_wmm_qos_enabled(void);
bool zx279133_wifi_compute_is_wan(struct net_device *dev);
void zx279133_wifi_hw_quiesce_locked(struct zx279133_eth *eth);
bool zx279133_wifi_sta_present(const struct zx279133_eth *eth,
			       const struct net_device *dev, const u8 *mac);
void zx279133_wifi_note_sta_active(struct zx279133_eth *eth, const u8 *mac);
bool zx279133_wifi_sta_on_vport(const struct zx279133_eth *eth,
				u16 vport, const u8 *mac);
unsigned int zx279133_wifi_sta_snapshot(const struct zx279133_eth *eth,
					struct zx279133_wifi_sta_snap *out,
					unsigned int max_entries);
void zx279133_idm_poll_wifi_rls_ring(struct zx279133_eth *eth, u32 ring);

extern const struct zte_woe_ops zx279133_mtk_woe_ops;
extern struct platform_driver zx279133_woe_driver;

struct zte_nppt_woe;
struct zx279133_idm_desc;

struct zx279133_woe_ap_row {
	u32 saved[4];
	u32 installed[4];
	bool dirty;
};

struct zx279133_woe_tid {
	u32 saved[4][4];
	u32 installed[4];
	u8 dirty;
};

int zx279133_qca_woe_init(struct zx279133_eth *eth);
bool zx279133_qca_woe_rx_raw_trap(struct zx279133_eth *eth, const __le32 *reo);
bool zx279133_qca_woe_rx_copy(struct zx279133_eth *eth, struct napi_struct *napi,
			      const struct zx279133_idm_desc *desc,
			      struct sk_buff *skb);
int zx279133_np_qca_woe_mode_sync_locked(struct zx279133_eth *eth, bool active);
int zx279133_qca_woe_global_update(struct zx279133_eth *eth,
				   struct zx279133_woe_ap_row *entry, bool add);
int zx279133_qca_woe_global_sync_wmm(struct zx279133_eth *eth,
				     struct zx279133_woe_ap_row *entry);
int zx279133_qca_woe_ap_row_update(struct zx279133_eth *eth, u8 index,
				   struct zx279133_woe_ap_row *entry,
				   bool bssid, bool add);
int zx279133_qca_woe_bssid_sync_flags(struct zx279133_eth *eth, u8 index,
				      struct zx279133_woe_ap_row *entry);
int zx279133_qca_woe_ap_ppuinit(struct zx279133_eth *eth, u8 port, bool is_wan,
				u8 *dirty, bool add);
int zx279133_qca_woe_tid_update(struct zx279133_eth *eth, u16 group,
				struct zx279133_woe_tid *tid,
				bool add, bool bssid);

#endif /* _ZX279133_WIFI_H */
