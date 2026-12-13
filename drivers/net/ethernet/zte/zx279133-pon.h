/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __ZX279133_PON_H
#define __ZX279133_PON_H

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/debugfs.h>
#include <linux/gpio/consumer.h>
#include <linux/i2c.h>
#include <linux/if_vlan.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <uapi/linux/zte_pon.h>

#include "zx279133.h"

#define ZX279133_PON_REGID_TEXT_LEN	76
#define ZX279133_PON_RX_RING_SIZE	64U
#define ZX279133_PON_TX_IDLE		0x080003ffU

/* Top-level PON interrupt bits at pon_base + 0x0040 / 0x0044 (1 = masked) */
#define ZX279133_PON_IRQ_GPON		BIT(0)
#define ZX279133_PON_IRQ_DYING_GASP	BIT(5)
#define ZX279133_PON_IRQ_XGMAC		BIT(7)
#define ZX279133_PON_IRQ_EPON		BIT(8)
#define ZX279133_PON_IRQ_XEUMAC		BIT(9)
#define ZX279133_PON_IRQ_XEDMAC		BIT(10)
#define ZX279133_PON_IRQ_PON_LP		BIT(11)

struct zx279133_pon_rx_slot {
	u16 len;
	u8 data[ZTE_PON_OMCI_MAX_PDU];
};

struct zx279133_pon_flow_entry {
	u16 alloc_id;
	u16 gem_id;
	u16 uni_vid;
	u16 ani_vid;
	u8 pbit_mask;
	u8 vlan_act;
	u8 tcont_idx;
	bool multicast;
	bool aes_enable;
};

struct zx279133_pon_file_priv {
	u32 seen_state_seq;
	bool is_master;
};

struct zx279133_pon {
	struct zx279133_eth *eth;
	struct device *dev;
	struct net_device *ndev;
	struct miscdevice miscdev;
	bool misc_registered;
	struct gpio_desc *txp;
	struct gpio_desc *xgpon_apd;
	struct gpio_desc *gpon_txp;
	struct gpio_desc *gpon_mux;
	struct gpio_desc *opsd;
	struct device_node *pri_i2c_np;
	struct i2c_adapter *pri_i2c_adap;
	struct device_node *gpon_i2c_np;
	struct i2c_adapter *gpon_i2c_adap;
	bool stopping;
#ifdef CONFIG_DEBUG_FS
	struct dentry *pon_debugfs;
#endif
	void __iomem *pon_base;
	void __iomem *pon_serdes_base;
	void __iomem *pon_serdes_pll_base;
	void __iomem *topcrm_base;
	void __iomem *pinctrl_base;
	bool is_zx279132;
	bool use_hw_i2c0;

	struct mutex config_lock;
	struct workqueue_struct *wq;
	struct delayed_work pon_work;
	int irq;
	bool irq_requested;
	bool reinit_in_progress;
	spinlock_t irq_lock;
	u32 irq_enable_mask;
	u64 irq_cnt;

	atomic_t master_open;
	u32 state_seq;

	spinlock_t omci_rx_q_lock;
	struct zx279133_pon_rx_slot *rx_ring;
	u16 rx_head;
	u16 rx_tail;
	u16 rx_count;
	u32 rx_ring_drops;

	struct zte_pon_omci_cap_entry cap_ring[ZTE_PON_OMCI_CAP_RING_SIZE];
	u32 cap_head;
	u32 cap_count;
	u32 cap_total;

	u8 pon_mode;
	bool pon_initialized;
	bool disabled;
	bool keep_txp_gpio_mux;
	bool defer_tx_until_configured;
	bool has_gpon_serdes_a0;
	u32 gpon_serdes_a0;
	bool has_aux_gpon_bob;
	bool aux_gpon_tx_synced;
	bool has_xgpon_apd_prop;
	bool xgpon_apd_high;
	u32 xgpon_apd_orig_mux;
	unsigned long xgpon_apd_los_since;
	u8 gpon_guard_bits;
	u8 gpon_t1_bits;
	u8 gpon_t2_bits;
	u8 gpon_t3_pat;
	u8 gpon_t3_sync_bytes;
	u8 gpon_t3_oper_bytes;
	u8 gpon_delim_len;
	u32 gpon_delim;
	u8 aux_bob_reg6e;
	bool aux_bob_reg6e_valid;
	u8 tx_power_mode;
	u16 gpon_omcc_port;
	u8 gpon_key_index;
	u8 gpon_aes_key[16];
	DECLARE_BITMAP(gpon_aes_ports, 4096);
	bool tx_enabled;
	bool tx_power_configured;
	bool emergency_stop;
	bool sf_cnt_primed;
	u32 last_sf_cnt;
	const char *init_stage;
	const char *serdes_sequence;
	int init_errno;
	u32 init_attempts;
	u32 first_pll_status;
	unsigned long ranging_deadline;
	unsigned long next_o5_wd_jiffies;
	u32 ranging_timeouts;
	u8 pon_onu_state;
	u16 pon_onu_id;
	u8 pon_sn_bytes[8];
	u8 pon_regid_bytes[36];
	u8 alt_regid_bytes[36];
	u32 pon_eqd;
	u32 pon_ploam_rx_cnt;
	u32 pon_ploam_tx_cnt;
	u8 pon_last_ploam_id;
	bool sn_burst_armed;
	u32 sn_burst_tx_cnt;
	u8 pon_tag[8];
	u8 custom_msk[16];
	bool has_custom_msk;
	u8 omci_ik[16];
	u8 prev_omci_ik[16];
	u8 pending_omci_ik[16];
	bool has_prev_omci_ik;
	u8 omci_ik_defer_pkts;
	u8 ploam_ik[16];
	u8 alt_ploam_ik[16];
	u8 kek[16];
	u8 alt_omci_ik[16];
	u8 alt_ploam_ik_init[16];
	u8 alt_kek[16];
	bool has_alt_msk;
	u8 uc_key[4][16];
	u8 uc_key_seq[4];
	bool uc_key_valid[4];
	u32 key_ctrl_rx_cnt;
	u32 key_report_tx_cnt;
	bool keys_derived;
	bool omci_mic_verified;
	bool service_ready;
	bool has_vlan_rewrite;
	u16 last_assigned_alloc_id;
	u16 ploam_alloc_ids[15];
	u16 omci_configured_onu_id;
	u32 omci_rx_cnt;
	u32 idm_omci_rx_cnt;
	u32 idm_omci_cb_cnt;
	u32 idm_omci_last_word1;
	u16 idm_omci_last_len;
	u8 idm_omci_last_hdr[8];
	u32 omci_tx_cnt;
	u32 last_tx_ctrl;
	u8 omci_active_tx_path;
	u32 o5_last_5949c;
	bool o5_5949c_primed;
	u32 o5_stall_recoveries;
	u32 deactivate_cnt;
	u32 disable_sn_cnt;
	u8 last_loid_auth_status;
	u16 last_omcc_onu_id;
	u32 last_ugem_c4;
	u32 last_ugem_c8;
	DECLARE_BITMAP(path_vlans, VLAN_N_VID);
	struct zx279133_pon_flow_entry flows[ZTE_PON_MAX_FLOWS];
	unsigned int flow_count;
	u32 omci_fifo_recoveries;
	spinlock_t path_lock;
	spinlock_t omci_tx_lock;
	spinlock_t omci_fifo_lock;
	u8 omci_tx_scratch[ZX279133_OMCI_TX_BUF_SIZE];
	u8 omci_rx_scratch[ZTE_PON_OMCI_MAX_PDU + 16];
	char pon_sn[20];
	char pon_loid[28];
	char pon_loid_passwd[16];
	char pon_regid[ZX279133_PON_REGID_TEXT_LEN];
	u32 pon_reg_triggers;
	/* EPON / 10G-EPON runtime state & diagnostic counters */
	u16 epon_assigned_llid;
	bool epon_connected;
	bool epon_fec_rx_en;
	bool epon_fec_tx_en;
	bool epon_churning_active;
	u8 epon_churning_key_idx;
	unsigned long epon_silence_until;
	unsigned long epon_last_rand_jiffies;
	u32 epon_eop_err_cnt;
	u32 epon_eop_err_total;
	bool epon_eop_err_wedged;
	u32 epon_mpcp_nack_cnt;
	u32 epon_mpcp_dereg_cnt;
	u32 epon_oam_rx_cnt;
	u32 epon_oam_tx_cnt;
	u32 epon_churning_keys_set;
	u32 epon_last_event;
	u32 epon_last_alarm;
	u32 epon_last_xed_sta;
	bool epon_usch_quiesced;
	u8 epon_usch_quiesced_llid;
	bool epon_usch_saved_pq_en;
	u32 epon_usch_saved_fill[8];
	u32 epon_usch_saved_cap[8];
	bool epon_irq_offline;
	bool epon_last_reg_ack_valid;
	u32 epon_last_reg_ack;
	u32 epon_stall_last_rx;
	u32 epon_stall_last_reg_req;
	u32 epon_stall_last_disgate;
	unsigned long epon_stall_since_jiffies;
	u8 epon_recov_stage;
	bool epon_recov_paused;
	u32 epon_l1_recov_cnt;
	u32 epon_l2_recov_cnt;
};

static inline bool zx279133_pon_mode_is_epon(u8 mode)
{
	return mode == ZTE_PON_MODE_EPON ||
	       mode == ZTE_PON_MODE_10GEPON_ASYM ||
	       mode == ZTE_PON_MODE_10GEPON_SYM;
}


struct zx279133_pon_serdes_desc {
	u8 mode;
	bool is_zx279132;
	bool is_epon;
	u8 mac_mode;
	u32 pll_cfg0;
	u32 pll_cfg1;
	const char *seq_name;
	const u32 *profile;
};

const struct zx279133_pon_serdes_desc *
zx279133_pon_serdes_lookup(bool is_zx279132, u8 *mode_inout);
void zx279133_pon_serdes_isolate(struct zx279133_pon *pon);
void zx279133_pon_serdes_unlock(struct zx279133_pon *pon);
int zx279133_pon_serdes_apply(struct zx279133_pon *pon,
			      const struct zx279133_pon_serdes_desc *desc,
			      bool keep_profile, bool force,
			      u32 saved_mux);

#endif /* __ZX279133_PON_H */
