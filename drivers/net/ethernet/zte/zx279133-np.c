// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/crc32.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/inetdevice.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/addrconf.h>
#endif
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/regmap.h>
#include <linux/seq_file.h>
#include <linux/unaligned.h>
#include <linux/zte_nppt_woe.h>

#include "zx279133.h"
#include "zx279133-native.h"
#include "zx279133-rx-hash.h"
#include "zx279133-rx-hash-ipv6.h"

/* Cold-load only: key layout and SE mask must never change under live flows. */
static bool vlan_offload = true;
module_param(vlan_offload, bool, 0444);
MODULE_PARM_DESC(vlan_offload, "Enable single-tag LAN/WAN IPv4 VID keys with calibrated firmware; cold load only");
/* Keep existing module options and read-only diagnostic scripts compatible. */
module_param_named(experimental_vid_key, vlan_offload, bool, 0444);
MODULE_PARM_DESC(experimental_vid_key, "Compatibility alias for vlan_offload");

static bool rx_hash = true;
module_param(rx_hash, bool, 0444);
MODULE_PARM_DESC(rx_hash, "Enable guarded RX flow hashing for the calibrated PPU firmware");
static bool rx_hash_ipv6 = true;
module_param(rx_hash_ipv6, bool, 0444);
MODULE_PARM_DESC(rx_hash_ipv6, "Enable IPv6 tuple hashing with the calibrated RX hash programs");
static bool rx_hash_esp = true;
module_param(rx_hash_esp, bool, 0444);
MODULE_PARM_DESC(rx_hash_esp, "Enable dual-stack IPsec ESP (proto 50) multi-core RSS hashing on ZX279133");

bool zx279133_np_esp_rss_enabled(void)
{
	return READ_ONCE(rx_hash_esp);
}

static uint pon_sdt_wan_port;
module_param(pon_sdt_wan_port, uint, 0644);
MODULE_PARM_DESC(pon_sdt_wan_port,
		 "SE ERAM SDT1 port_wan value when PON (hw_port 6) is WAN (default 0 per OEM glb_cfg_table_port_wan_set)");

static bool lan_up_port_zero_based = true;
module_param(lan_up_port_zero_based, bool, 0644);
MODULE_PARM_DESC(lan_up_port_zero_based,
		 "Use 0-based MAC index (hw_port - 1 = 0..4) in NPPT_GLB 0x10 per SG351 np_133.ko zte_api_sw_lan_up_set");

/* np.ko 0x7b5b8: PPS word 0x248b8 + 0x10 * field + 2 * ME.
 * fpga_read_reg(..., 1) selects PPS and scales word addresses by four.
 * No selector, counter-enable/clear, clock, interrupt or ME control writes.
 */
static u64 zx279133_ppu_stats_pair(struct zx279133_eth *eth, u32 offset)
{
	u32 low = readl(eth->pps_base + offset);
	u32 high = readl(eth->pps_base + offset + 4);

	/* Preserve the OEM low-then-high order; do not assume a latch protocol. */
	return (u64)high << 32 | low;
}

static int zx279133_ppu_me_stats_read(struct zx279133_eth *eth,
				      struct zte_nppt_me_stats *stats)
{
	unsigned int me;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->hardware_prepared || !eth->ppu_mcode_prepared)
		return -ENETDOWN;
	if (!stats)
		return -EINVAL;
	/* OEM cluster descriptor 27: RO, PPS word 0x24006, mask 0xff. */
	stats->not_idle = readl(eth->pps_base + 0x90018) & 0xff;
	for (me = 0; me < ZTE_NPPT_PPU_MES; me++) {
		struct zte_nppt_me_counters *c = &stats->me[me];
		u32 offset = 0x922e0 + me * 8;

		c->in_valid = zx279133_ppu_stats_pair(eth, offset);
		c->in_sop = zx279133_ppu_stats_pair(eth, offset + 0x40);
		c->in_eop = zx279133_ppu_stats_pair(eth, offset + 0x80);
		c->out_valid = zx279133_ppu_stats_pair(eth, offset + 0xc0);
		c->out_sop = zx279133_ppu_stats_pair(eth, offset + 0x100);
		c->out_eop = zx279133_ppu_stats_pair(eth, offset + 0x140);
	}
	return 0;
}

int zx279133_ppu_me_diagnostics_read(struct zx279133_eth *eth,
				     struct zte_nppt_me_diagnostics *diagnostics)
{
	unsigned int me;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->hardware_prepared || !eth->ppu_mcode_prepared)
		return -ENETDOWN;
	if (!diagnostics)
		return -EINVAL;
	ret = zx279133_ppu_me_stats_read(eth, &diagnostics->stats);
	if (ret)
		return ret;
	/* OEM cluster descriptors 45..47; global descriptors 35..39.
	 * Read whole words, preserving reserved bits for diagnostics only.
	 */
	diagnostics->active_cnt_en_raw = readl(eth->pps_base + 0x90448);
	diagnostics->grant_cnt_en_raw = readl(eth->pps_base + 0x9044c);
	diagnostics->bank_miss_cnt_en_raw = readl(eth->pps_base + 0x90450);
	diagnostics->stat_clock_raw = readl(eth->pps_base + 0x18);
	/* np.ko ppu_clutser_stats and ppu_me_stats, CPU133 branch. */
	diagnostics->thread_active_raw = zx279133_ppu_stats_pair(eth, 0x92720);
	diagnostics->cluster_grant_raw = zx279133_ppu_stats_pair(eth, 0x92768);
	for (me = 0; me < ZTE_NPPT_PPU_MES; me++) {
		diagnostics->state[me].ready =
			zx279133_ppu_stats_pair(eth, 0x92728 + me * 8);
		diagnostics->state[me].grant =
			zx279133_ppu_stats_pair(eth, 0x92770 + me * 8);
	}
	return 0;
}

void zx279133_route_set(struct zx279133_eth *eth, bool enabled)
{
	u32 value;

	if (eth->multi_port_mode) {
		/*
		 * Direct multi-port mode (np_133.ko:ponserdes_to_xmac1_en_set(0) @ 0x1c4):
		 *  - On ZX279133: greg_sdet_share_clk_cfg (0x1900019c BIT(0)) = 0;
		 *    on boards with an active PON port, route PON SerDes to PON MAC:
		 *    pon_glb + 0x80 = 1 and sdet_pon_select (0x19002438 BIT(2)) = 1.
		 *  - On ZX279132: XMAC1 and PON SerDes are physically separate;
		 *    0x1900019c and 0x19002438 BIT(2) are CPU133-only mux bits.
		 */
		if (eth->is_zx279132) {
			if (eth->has_pon_port)
				regmap_write(eth->pon_route, 0, 1);
			return;
		}
		value = readl(eth->base + ZX279133_ROUTE_CLK);
		writel(value & ~ZX279133_ROUTE_CLK_EN,
		       eth->base + ZX279133_ROUTE_CLK);
		if (eth->has_pon_port) {
			regmap_write(eth->pon_route, 0, 1);
			value = readl(eth->base + ZX279133_ROUTE_CTRL);
			writel(value | BIT(2), eth->base + ZX279133_ROUTE_CTRL);
		}
		return;
	}

	value = readl(eth->base + ZX279133_ROUTE_CLK);
	writel(enabled ? value | ZX279133_ROUTE_CLK_EN :
			 value & ~ZX279133_ROUTE_CLK_EN,
	       eth->base + ZX279133_ROUTE_CLK);

	regmap_write(eth->pon_route, 0, enabled ? 0 : 1);

	value = readl(eth->base + ZX279133_ROUTE_CTRL);
	writel(enabled ? value & ~ZX279133_ROUTE_XMAC1 :
			 value | ZX279133_ROUTE_XMAC1,
	       eth->base + ZX279133_ROUTE_CTRL);
}

static const u32 zx279133_smct_offsets[] = {
	ZX279133_SMCT_SEL_CFG0,
	ZX279133_SMCT_SEL_CFG1,
	ZX279133_SMCT_CTRL,
	ZX279133_SMCT_COS_TH0,
	ZX279133_SMCT_COS_TH0 + 0x4,
	ZX279133_SMCT_COS_TH0 + 0x8,
	ZX279133_SMCT_COS_TH0 + 0xc,
	ZX279133_SMCT_INPORT_TH0,
	ZX279133_SMCT_INPORT_TH0 + 0x4,
	ZX279133_SMCT_INPORT_TH0 + 0x8,
	ZX279133_SMCT_INPORT_TH0 + 0xc,
	ZX279133_SMCT_INPORT_TH0 + 0x10,
	ZX279133_SMCT_INPORT_TH0 + 0x14,
	ZX279133_SMCT_INPORT_TH0 + 0x18,
	ZX279133_SMCT_INPORT_TH0 + 0x1c,
	ZX279133_SMCT_MC_TH,
	ZX279133_SMCT_NP1_TH,
	ZX279133_SMCT_IDM_SSCH_TH,
};
static_assert(ARRAY_SIZE(zx279133_smct_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->smct_saved));

static inline u32 zx279133_smct_scale_th(u32 base_th, u32 delta)
{
	if (delta >= base_th || base_th - delta < 0x100U)
		return 0x100U;
	return (base_th - delta) & ZX279133_SMCT_MC_TH_MASK;
}

/*
 * F7005MV3 np.ko smct_init (0xd3a4..0xd698):
 *  - On 8,192-buffer BMU pools (delta = 0), program exact OEM watermarks
 *    (0x1a00..0x1fff).
 *  - On smaller BMU pools (e.g. 6,144 buffers, delta = 0x800), shift all
 *    14-bit watermarks down by delta (0x1200..0x17ff) so tail-drop always
 *    fires strictly before exhausting the physical BMU pool.
 */
static void zx279133_smct_prepare(struct zx279133_eth *eth)
{
	u32 normal_count = eth->bmu_normal_count ?: ZX279133_BMU_NORMAL_COUNT;
	u32 delta = (normal_count < ZX279133_BMU_SMCT_REF_COUNT) ?
		    (ZX279133_BMU_SMCT_REF_COUNT - normal_count) : 0;
	u32 sel_cfg0 = zx279133_smct_scale_th(ZX279133_SMCT_SEL_CFG0_VALUE,
					      delta);
	u32 sel_cfg1 = zx279133_smct_scale_th(ZX279133_SMCT_SEL_CFG1_VALUE,
					      delta);
	u32 cos_th = zx279133_smct_scale_th(ZX279133_SMCT_COS_TH_VALUE, delta);
	u32 cos7_th = zx279133_smct_scale_th(ZX279133_SMCT_COS7_TH_VALUE,
					     delta);
	u32 cos_last = zx279133_smct_scale_th(ZX279133_SMCT_COS_LAST_VALUE,
					      delta);
	u32 inport_th = zx279133_smct_scale_th(ZX279133_SMCT_INPORT_TH_VALUE,
					       delta);
	u32 mc_th = zx279133_smct_scale_th(ZX279133_SMCT_MC_TH_VALUE, delta);
	u32 np1_th = zx279133_smct_scale_th(ZX279133_SMCT_NP1_TH_VALUE, delta);
	u32 cos_pairs[4] = {
		cos_th | cos_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos_th | cos_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos_th | cos_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos_last | cos7_th << ZX279133_SMCT_PAIR_HI_SHIFT,
	};
	u32 inport_pairs[8] = {
		inport_th | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		inport_th | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		inport_th | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		inport_th | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos7_th | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		inport_th | cos7_th << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos_last | cos_last << ZX279133_SMCT_PAIR_HI_SHIFT,
		cos_last | inport_th << ZX279133_SMCT_PAIR_HI_SHIFT,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_smct_offsets); i++)
		eth->smct_saved[i] = readl(eth->base + zx279133_smct_offsets[i]);

	writel((eth->smct_saved[0] & ~ZX279133_SMCT_MC_TH_MASK) | sel_cfg0,
	       eth->base + ZX279133_SMCT_SEL_CFG0);
	writel((eth->smct_saved[1] & ~ZX279133_SMCT_MC_TH_MASK) | sel_cfg1,
	       eth->base + ZX279133_SMCT_SEL_CFG1);
	writel(ZX279133_SMCT_CTRL_VALUE, eth->base + ZX279133_SMCT_CTRL);
	for (i = 0; i < ARRAY_SIZE(cos_pairs); i++)
		writel((eth->smct_saved[3 + i] &
			ZX279133_SMCT_PAIR_PRESERVE_MASK) | cos_pairs[i],
		       eth->base + ZX279133_SMCT_COS_TH0 + 4 * i);
	for (i = 0; i < ARRAY_SIZE(inport_pairs); i++)
		writel((eth->smct_saved[7 + i] &
			ZX279133_SMCT_PAIR_PRESERVE_MASK) | inport_pairs[i],
		       eth->base + ZX279133_SMCT_INPORT_TH0 + 4 * i);
	writel((eth->smct_saved[15] & ~ZX279133_SMCT_MC_TH_MASK) | mc_th,
	       eth->base + ZX279133_SMCT_MC_TH);
	writel((eth->smct_saved[16] & ~ZX279133_SMCT_MC_TH_MASK) | np1_th,
	       eth->base + ZX279133_SMCT_NP1_TH);
	writel((eth->smct_saved[17] & ZX279133_SMCT_PAIR_PRESERVE_MASK) |
	       np1_th | np1_th << ZX279133_SMCT_PAIR_HI_SHIFT,
	       eth->base + ZX279133_SMCT_IDM_SSCH_TH);
	eth->smct_prepared = true;
}

static void zx279133_smct_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->smct_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_smct_offsets); i++)
		writel(eth->smct_saved[i], eth->base + zx279133_smct_offsets[i]);
	eth->smct_prepared = false;
}

static int
zx279133_ppu_inst_block(struct zx279133_eth *eth, u32 pc, const u32 *lo, const u32 *hi)
{
	u32 max_pc = eth->is_zx279132 ? 16384U : ZX279133_MCODE_INST_NUM;
	u32 value;
	int ret;
	int i;

	if (WARN_ON_ONCE((pc & 3U) || pc + 4U > max_pc))
		return -ERANGE;

	ret = readl_poll_timeout_atomic(eth->pps_base +
					ZX279133_PPU_CLUSTER_RDY,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "PPU cluster not ready: %#x\n", value);
	for (i = 0; i < 4; i++) {
		writel(lo[i],
		       eth->pps_base + ZX279133_PPU_CLUSTER_INST_LO + 8 * i);
		writel((readl(eth->pps_base + ZX279133_PPU_CLUSTER_INST_HI +
			      8 * i) & ~ZX279133_PPU_CLUSTER_HI_MASK) | hi[i],
		       eth->pps_base + ZX279133_PPU_CLUSTER_INST_HI + 8 * i);
	}
	writel((readl(eth->pps_base + ZX279133_PPU_CLUSTER_PC) &
		~ZX279133_PPU_CLUSTER_PC_MASK) | pc >> 2,
	       eth->pps_base + ZX279133_PPU_CLUSTER_PC);
	ret = readl_poll_timeout_atomic(eth->pps_base +
					ZX279133_PPU_CLUSTER_PC,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "PPU instruction block timeout: %#x\n",
				     value);

	return 0;
}

/*
 * CPU133's factory PPU image assigns every fourth flow to ME0.  The reset
 * value leaves the cluster with no executable ME for the CPU-TX flow, which
 * is reported later as a DMA drop.  This is the runtime table used by
 * ppu_cluster_set_me_val_by_flow_num(), not PPU microcode.
 */
static void zx279133_ppu_cluster_runtime_prepare(struct zx279133_eth *eth)
{
	unsigned int i;

	/*
	 * PPU_CLUSTER_ME_TABLE (0x90350..0x9038c) and PKT_TYPE_DETAIL
	 * (0x9045c) are ZX279133-only registers absent from ZX279132.
	 */
	if (eth->is_zx279132)
		return;

	for (i = 0; i < ZX279133_PPU_CLUSTER_ME_WORDS; i++)
		eth->ppu_cluster_me_saved[i] =
			readl(eth->pps_base + ZX279133_PPU_CLUSTER_ME_TABLE + 4 * i);
	eth->ppu_cluster_pkt_type_saved =
		readl(eth->pps_base + ZX279133_PPU_CLUSTER_PKT_TYPE_DETAIL);

	for (i = 0; i < ZX279133_PPU_CLUSTER_ME_WORDS; i++)
		writel(0x00000001,
		       eth->pps_base + ZX279133_PPU_CLUSTER_ME_TABLE + 4 * i);
	writel(1, eth->pps_base + ZX279133_PPU_CLUSTER_PKT_TYPE_DETAIL);
	eth->ppu_cluster_runtime_prepared = true;
}

static void zx279133_ppu_cluster_runtime_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->ppu_cluster_runtime_prepared)
		return;

	for (i = 0; i < ZX279133_PPU_CLUSTER_ME_WORDS; i++)
		writel(eth->ppu_cluster_me_saved[i],
		       eth->pps_base + ZX279133_PPU_CLUSTER_ME_TABLE + 4 * i);
	writel(eth->ppu_cluster_pkt_type_saved,
	       eth->pps_base + ZX279133_PPU_CLUSTER_PKT_TYPE_DETAIL);
	eth->ppu_cluster_runtime_prepared = false;
}

/*
 * Atomic leaf spinlock + per-bit nesting refcounts for shared clock auto-gate
 * registers NPPT+0x00b8 (OEM np.ko .bss+0x1048) and PPS+0x001c (.bss+0x1088).
 * Eliminates cross-lock RMW races and 32-bit stale snapshot overwrites across
 * SoftIRQ BAR sync, ZCAM flow teardown, SMMU0 stats/aging, SPA, RED, and SOPC.
 */
void zx279133_gate_refs_reset(struct zx279133_eth *eth)
{
	unsigned long flags;

	if (!eth)
		return;
	spin_lock_irqsave(&eth->gate_lock, flags);
	memset(eth->nppt_gate_ref, 0, sizeof(eth->nppt_gate_ref));
	memset(eth->pps_agclk_ref, 0, sizeof(eth->pps_agclk_ref));
	spin_unlock_irqrestore(&eth->gate_lock, flags);
}

static u32 zx279133_gate_reg_get(spinlock_t *lock, void __iomem *reg,
				 u16 refs[32], u32 mask)
{
	unsigned long flags;
	u32 cur, clear_mask = 0, acquired = 0, rem = mask;

	if (!reg || !rem)
		return 0;

	spin_lock_irqsave(lock, flags);
	cur = readl(reg);
	while (rem) {
		unsigned int b = __ffs(rem);
		u32 bit = BIT(b);

		rem &= ~bit;
		if (refs[b] > 0) {
			refs[b]++;
			acquired |= bit;
		} else if (cur & bit) {
			refs[b] = 1;
			clear_mask |= bit;
			acquired |= bit;
		}
	}
	if (clear_mask)
		writel(cur & ~clear_mask, reg);
	spin_unlock_irqrestore(lock, flags);
	return acquired;
}

static void zx279133_gate_reg_put(spinlock_t *lock, void __iomem *reg,
				  u16 refs[32], u32 acquired)
{
	unsigned long flags;
	u32 set_mask = 0, rem = acquired;

	if (!reg || !rem)
		return;

	spin_lock_irqsave(lock, flags);
	while (rem) {
		unsigned int b = __ffs(rem);
		u32 bit = BIT(b);

		rem &= ~bit;
		if (WARN_ON_ONCE(!refs[b]))
			continue;
		if (--refs[b] == 0)
			set_mask |= bit;
	}
	if (set_mask)
		writel(readl(reg) | set_mask, reg);
	spin_unlock_irqrestore(lock, flags);
}

u32 zx279133_nppt_gate_get(struct zx279133_eth *eth, u32 mask)
{
	if (!eth || !eth->base)
		return 0;
	return zx279133_gate_reg_get(&eth->gate_lock,
				     eth->base + ZX279133_SPA_AUTO_GATE,
				     eth->nppt_gate_ref, mask);
}
EXPORT_SYMBOL_GPL(zx279133_nppt_gate_get);

void zx279133_nppt_gate_put(struct zx279133_eth *eth, u32 acquired)
{
	if (!eth || !eth->base)
		return;
	zx279133_gate_reg_put(&eth->gate_lock,
			      eth->base + ZX279133_SPA_AUTO_GATE,
			      eth->nppt_gate_ref, acquired);
}
EXPORT_SYMBOL_GPL(zx279133_nppt_gate_put);

u32 zx279133_pps_agclk_get(struct zx279133_eth *eth, u32 mask)
{
	if (!eth || !eth->pps_base)
		return 0;
	if (eth->is_zx279132 && (mask & GENMASK(11, 4)))
		mask &= ~GENMASK(11, 4);
	return zx279133_gate_reg_get(&eth->gate_lock,
				     eth->pps_base + ZX279133_PPU_AGCLK_CFG,
				     eth->pps_agclk_ref, mask);
}
EXPORT_SYMBOL_GPL(zx279133_pps_agclk_get);

void zx279133_pps_agclk_put(struct zx279133_eth *eth, u32 acquired)
{
	if (!eth || !eth->pps_base)
		return;
	zx279133_gate_reg_put(&eth->gate_lock,
			      eth->pps_base + ZX279133_PPU_AGCLK_CFG,
			      eth->pps_agclk_ref, acquired);
}
EXPORT_SYMBOL_GPL(zx279133_pps_agclk_put);

static const u16 zx279132_ppu_entry_pcs[ZX279132_PPU_PROLOG_ENTRIES] = {
	0, 4, 5, 10, 546, 556, 561, 1802, 2056, 3270,
	3878, 3980, 4713, 4948, 5174,
	ZX279133_PPU_SG351_OMCI_RX_PC,
	ZX279133_PPU_SG351_XMAC0_CTRL_PC,
	ZX279132_PPU_WIFI_D16B_EXT_PC,
	ZX279133_PPU_USB_D22_PC,
};

static bool zx279132_ppu_entry_loaded(const struct zx279133_eth *eth, u16 pc)
{
	if (pc == ZX279133_PPU_SG351_OMCI_RX_PC)
		return eth->multi_port_mode && eth->has_pon_port;
	if (pc == ZX279133_PPU_SG351_XMAC0_CTRL_PC)
		return eth->multi_port_mode;
	if (pc == ZX279132_PPU_WIFI_D16B_EXT_PC)
		return eth->ppu_wifi_d16_loaded;
	if (pc == ZX279133_PPU_USB_D22_PC)
		return eth->ppu_usb_d22_loaded;
	return true;
}

static u16 zx279132_ppu_entry_remap(const struct zx279133_eth *eth, u16 pc)
{
	unsigned int i;

	if (!eth->ppu_prolog_active)
		return pc;
	for (i = 0; i < ARRAY_SIZE(zx279132_ppu_entry_pcs); i++) {
		if (zx279132_ppu_entry_pcs[i] == pc &&
		    zx279132_ppu_entry_loaded(eth, pc))
			return ZX279132_PPU_PROLOG_STUB_PC + 4U * i;
	}
	return pc;
}

static int __zx279133_spa_indirect_write(struct zx279133_eth *eth, u32 mem_id,
					 u32 addr, u32 value)
{
	u32 gate, status;
	int ret;

	if (eth->ppu_prolog_active) {
		if (mem_id < 64 && addr == 0 && (value & BIT(0))) {
			u16 pc = (value >> 1) & 0x3fffU;
			u16 tpc = zx279132_ppu_entry_remap(eth, pc);

			if (tpc != pc)
				value = (value & ~GENMASK(14, 1)) |
					((u32)tpc << 1);
		} else if (mem_id == 64 && (value & BIT(23))) {
			u16 pc = value & 0x3fffU;
			u16 tpc = zx279132_ppu_entry_remap(eth, pc);

			if (tpc != pc)
				value = (value & ~GENMASK(13, 0)) | tpc;
		}
	}

	gate = zx279133_nppt_gate_get(eth, ZX279133_SPA_AUTO_GATE_BIT);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_SPA_IND_STATUS,
					status, status & BIT(0), 1, 1000);
	if (ret) {
		dev_err_probe(eth->dev, ret,
			      "SPA indirect access not done: %#x\n", status);
		goto out;
	}
	writel((readl(eth->base + ZX279133_SPA_IND_CMD) &
		~ZX279133_SPA_IND_CMD_MASK) |
	       mem_id << 20 | addr,
	       eth->base + ZX279133_SPA_IND_CMD);
	writel(value, eth->base + ZX279133_SPA_IND_DATA);

out:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

static int zx279133_spa_indirect_write(struct zx279133_eth *eth, u32 mem_id,
				       u32 addr, u32 value)
{
	int ret;

	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_spa_indirect_write(eth, mem_id, addr, value);
	mutex_unlock(&eth->np_ind_lock);

	return ret;
}

static int __zx279133_spa_indirect_read(struct zx279133_eth *eth, u32 mem_id,
					u32 addr, u32 *value)
{
	u32 gate, status;
	int ret;

	gate = zx279133_nppt_gate_get(eth, ZX279133_SPA_AUTO_GATE_BIT);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_SPA_IND_STATUS,
					status, status & BIT(0), 1, 1000);
	if (ret) {
		dev_err_probe(eth->dev, ret,
			      "SPA indirect access not done: %#x\n", status);
		goto out;
	}
	writel((readl(eth->base + ZX279133_SPA_IND_CMD) &
		~ZX279133_SPA_IND_CMD_MASK) |
	       ZX279133_SPA_IND_READ | mem_id << 20 | addr,
	       eth->base + ZX279133_SPA_IND_CMD);
	ret = readl_poll_timeout_atomic(eth->base + ZX279133_SPA_IND_STATUS,
					status, status & BIT(0), 1, 1000);
	if (ret) {
		dev_err_probe(eth->dev, ret,
			      "SPA indirect read not done: %#x\n", status);
		goto out;
	}
	*value = readl(eth->base + ZX279133_SPA_IND_DATA);

out:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

static int zx279133_spa_indirect_read(struct zx279133_eth *eth, u32 mem_id,
				      u32 addr, u32 *value)
{
	int ret;

	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_spa_indirect_read(eth, mem_id, addr, value);
	mutex_unlock(&eth->np_ind_lock);

	return ret;
}

/*
 * SE SMMU0 indirect RAM access, recovered from np.ko se_smmu0_read()/
 * se_smmu0_write(): address, four data words and command live in the PPS
 * block; every transfer first polls the RAM-done status, and the SE i-key
 * auto-gate clock is quiesced around the access when enabled, exactly
 * like the vendor driver does.
 */
static int zx279133_smmu0_wait(struct zx279133_eth *eth)
{
	u32 status;

	return readl_poll_timeout_atomic(eth->pps_base +
					 ZX279133_SMMU0_RAM_DONE,
					 status, status & ZX279133_SMMU0_RAM_MASK,
					 1, 1000);
}

static int __zx279133_smmu0_read_active(struct zx279133_eth *eth, u32 addr_ind,
				 u32 *data, u32 words, u32 cmd)
{
	u32 reg;
	int ret;
	int i;

	ret = zx279133_smmu0_wait(eth);
	if (ret)
		goto out;

	reg = readl(eth->pps_base + ZX279133_SMMU0_ADDR);
	writel((addr_ind & ZX279133_SMMU0_ADDR_MASK) |
	       (reg & ~ZX279133_SMMU0_ADDR_MASK),
	       eth->pps_base + ZX279133_SMMU0_ADDR);
	reg = readl(eth->pps_base + ZX279133_SMMU0_CMD);
	writel((cmd & ZX279133_SMMU0_CMD_MASK) |
	       (reg & ~ZX279133_SMMU0_CMD_MASK),
	       eth->pps_base + ZX279133_SMMU0_CMD);
	ret = zx279133_smmu0_wait(eth);
	if (ret)
		goto out;
	for (i = 0; i < ZX279133_SMMU0_WORDS; i++)
		data[i] = readl(eth->pps_base + ZX279133_SMMU0_RDATA +
				4 * (ZX279133_SMMU0_WORDS - 1 - i));

out:
	return ret;
}

static bool zx279133_smmu0_clock_pause(struct zx279133_eth *eth)
{
	return zx279133_pps_agclk_get(eth, BIT(0)) != 0;
}

static void zx279133_smmu0_clock_resume(struct zx279133_eth *eth, bool paused)
{
	if (paused)
		zx279133_pps_agclk_put(eth, BIT(0));
}

static int __zx279133_smmu0_read(struct zx279133_eth *eth, u32 addr_ind,
			       u32 *data, u32 words, u32 cmd)
{
	bool paused = zx279133_smmu0_clock_pause(eth);
	int ret;

	ret = __zx279133_smmu0_read_active(eth, addr_ind, data, words, cmd);
	zx279133_smmu0_clock_resume(eth, paused);
	return ret;
}

static int zx279133_smmu0_read(struct zx279133_eth *eth, u32 addr_ind,
			       u32 *data, u32 words, u32 cmd)
{
	int ret;

	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_smmu0_read(eth, addr_ind, data, words, cmd);
	mutex_unlock(&eth->np_ind_lock);

	return ret;
}

static int __zx279133_smmu0_write(struct zx279133_eth *eth, u32 addr_ind,
				  const u32 *data, u32 words, u32 cmd)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(0));
	u32 reg;
	int ret;
	int i;

	ret = zx279133_smmu0_wait(eth);
	if (ret)
		goto out;

	reg = readl(eth->pps_base + ZX279133_SMMU0_ADDR);
	writel((addr_ind & ZX279133_SMMU0_ADDR_MASK) |
	       (reg & ~ZX279133_SMMU0_ADDR_MASK),
	       eth->pps_base + ZX279133_SMMU0_ADDR);
	for (i = words - 1; i >= 0; i--)
		writel(data[i], eth->pps_base + ZX279133_SMMU0_WDATA + 4 * i);
	reg = readl(eth->pps_base + ZX279133_SMMU0_CMD);
	writel((cmd & ZX279133_SMMU0_CMD_MASK) |
	       (reg & ~ZX279133_SMMU0_CMD_MASK),
	       eth->pps_base + ZX279133_SMMU0_CMD);
	ret = zx279133_smmu0_wait(eth);

out:
	zx279133_pps_agclk_put(eth, agclk);

	return ret;
}

static int zx279133_smmu0_write(struct zx279133_eth *eth, u32 addr_ind,
				const u32 *data, u32 words, u32 cmd)
{
	int ret;

	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_smmu0_write(eth, addr_ind, data, words, cmd);
	mutex_unlock(&eth->np_ind_lock);

	return ret;
}

/*
 * SPA port-attribute updates recovered from np.ko, entry 71 (memory
 * address 19), byte 2: mf_port_iswanport_set(0, 1) sets bit 1 on mem_id
 * 0 (companion 14) at np_nppu_init, and mf_port_ppuinit_set() sets bit 2
 * on the mem ids the vendor configures at np_init_done, including CPU
 * injection memory 15 (companion 10 for mem_id 5). Every update is
 * mirrored into the MF extension table, SE ERAM table 50: 64 entries of
 * 128 bits keyed by SPA memory id, word 3
 * carrying the port-attribute word the SPA multi-forward engine consults
 * to accept CPU-originated frames for a port.
 */
#define ZX279133_MF_ERAM_BASE_BLOCK	17106
#define ZX279133_VLAN_ERAM_BASE_BLOCK	12288
#define ZX279133_GLOBAL_ERAM_BASE_BLOCK	16384
#define ZX279133_WANID_BASE_BLOCK	16386

static const u32 zx279133_vlan0_entry[ZX279133_SMMU0_WORDS] = {
	0xffc00000, 0x0000ffff, 0xffffffff, 0x00003fff,
};

/*
 * np_ppu_init() tail recovered from np.ko: the i-key response FIFO almost
 * full config, the global L2 MTU (SE ERAM sdt 1) and the per-wanid L3 MTU
 * (SE ERAM sdt 2) settings.
 */

static void zx279133_spa_onu_mac_write(struct zx279133_eth *eth,
				       unsigned int slot, const u8 *addr)
{
	void __iomem *lo = eth->base + ZX279133_SPA_ONU_MAC_LO +
			   ZX279133_SPA_ONU_STRIDE * slot;

	writel(addr ? get_unaligned_be32(addr + 2) : ZX279133_SPA_MAC_HI_VALUE,
	       eth->base + ZX279133_SPA_ONU_MAC_HI +
	       ZX279133_SPA_ONU_STRIDE * slot);
	writel((readl(lo) & ~ZX279133_SPA_MAC_LO_MASK) |
	       (addr ? get_unaligned_be16(addr) : ZX279133_SPA_MAC_LO_VALUE),
	       lo);
	if (slot < ZX279133_SPA_ONU_MAC_SLOTS) {
		spin_lock_bh(&eth->spa_mac_lock);
		if (addr && is_valid_ether_addr(addr)) {
			ether_addr_copy(eth->spa_onu_macs[slot], addr);
			eth->spa_onu_mac_valid |= BIT(slot);
		} else {
			eth_zero_addr(eth->spa_onu_macs[slot]);
			eth->spa_onu_mac_valid &= ~BIT(slot);
		}
		spin_unlock_bh(&eth->spa_mac_lock);
	}
}

bool zx279133_wan_mac_admitted(struct zx279133_eth *eth, const u8 *mac)
{
	unsigned int slot;
	bool ok = false;

	if (!eth || !mac || !is_valid_ether_addr(mac))
		return false;

	spin_lock_bh(&eth->spa_mac_lock);
	for (slot = 0; slot < ZX279133_SPA_ONU_MAC_SLOTS; slot++) {
		if ((eth->spa_onu_mac_valid & BIT(slot)) &&
		    ether_addr_equal(eth->spa_onu_macs[slot], mac)) {
			ok = true;
			break;
		}
	}
	spin_unlock_bh(&eth->spa_mac_lock);
	return ok;
}

void zx279133_program_spa_cpu_mac(struct zx279133_eth *eth, const u8 *addr)
{
	u8 cpu_mac[ETH_ALEN];
	unsigned int i, count;

	count = eth->multi_port_mode ? 1 : ZX279133_WANID_CPU_MAC_COUNT;
	ether_addr_copy(cpu_mac, addr);
	for (i = 0; i < count; i++) {
		zx279133_spa_onu_mac_write(eth, i, cpu_mac);
		eth_addr_inc(cpu_mac);
	}
}

static bool zx279133_spa_mac_seen(const u8 addrs[][ETH_ALEN], unsigned int n,
				  const u8 *primary, const u8 *addr)
{
	unsigned int i;

	if (!is_valid_ether_addr(addr))
		return true;
	if (primary && ether_addr_equal(primary, addr))
		return true;
	for (i = 0; i < n; i++)
		if (ether_addr_equal(addrs[i], addr))
			return true;
	return false;
}

static void zx279133_spa_add_one_mac(struct net_device *src, const u8 *addr,
				     u8 addrs[][ETH_ALEN], unsigned int *n,
				     unsigned int max_n, const u8 *primary,
				     bool warn)
{
	if (!is_valid_ether_addr(addr) ||
	    zx279133_spa_mac_seen(addrs, *n, primary, addr))
		return;
	if (*n < max_n)
		ether_addr_copy(addrs[(*n)++], addr);
	else if (warn && src)
		netdev_warn_once(src, "SPA ONU MAC slots full\n");
}

bool zx279133_dev_has_routable_ip_rcu(struct net_device *dev)
{
	struct in_device *in_dev;
#if IS_ENABLED(CONFIG_IPV6)
	struct inet6_dev *in6_dev;
	struct inet6_ifaddr *ifp;
	bool has_v6 = false;
#endif

	if (!dev)
		return false;
	in_dev = __in_dev_get_rcu(dev);
	if (in_dev && rcu_access_pointer(in_dev->ifa_list))
		return true;
#if IS_ENABLED(CONFIG_IPV6)
	in6_dev = __in6_dev_get(dev);
	if (in6_dev) {
		read_lock_bh(&in6_dev->lock);
		list_for_each_entry(ifp, &in6_dev->addr_list, if_list) {
			if (!(ipv6_addr_type(&ifp->addr) & IPV6_ADDR_LINKLOCAL)) {
				has_v6 = true;
				break;
			}
		}
		read_unlock_bh(&in6_dev->lock);
		if (has_v6)
			return true;
	}
#endif
	return false;
}

bool zx279133_dev_has_pppoe_upper_rcu(struct net_device *target)
{
	struct net_device *ppp;

	if (!target)
		return false;
	for_each_netdev_rcu(dev_net(target), ppp) {
		struct net_device_path_ctx ctx = {};
		struct net_device_path path = {};

		if (ppp->type != ARPHRD_PPP || !netif_running(ppp) ||
		    !ppp->netdev_ops || !ppp->netdev_ops->ndo_fill_forward_path)
			continue;
		ctx.dev = ppp;
		if (!ppp->netdev_ops->ndo_fill_forward_path(&ctx, &path) &&
		    ctx.dev == target)
			return true;
	}
	return false;
}

static bool zx279133_dev_self_terminates_l3_rcu(struct net_device *dev)
{
	if (!dev || netdev_master_upper_dev_get_rcu(dev))
		return false;
	return dev->type == ARPHRD_PPP || netif_is_macvlan(dev) ||
	       zx279133_dev_has_routable_ip_rcu(dev) ||
	       zx279133_dev_has_pppoe_upper_rcu(dev);
}

static bool zx279133_dev_terminates_l3_depth_rcu(struct net_device *dev,
						 unsigned int depth)
{
	struct net_device *upper;
	struct list_head *iter;

	if (!dev || depth > 3 || netdev_master_upper_dev_get_rcu(dev))
		return false;
	if (zx279133_dev_self_terminates_l3_rcu(dev))
		return true;
	netdev_for_each_upper_dev_rcu(dev, upper, iter) {
		if (netif_is_bridge_master(upper) ||
		    netdev_master_upper_dev_get_rcu(upper))
			continue;
		if (zx279133_dev_terminates_l3_depth_rcu(upper, depth + 1))
			return true;
	}
	return false;
}

bool zx279133_dev_terminates_l3_rcu(struct net_device *dev)
{
	return zx279133_dev_terminates_l3_depth_rcu(dev, 0);
}

static void zx279133_spa_add_l3_upper_macs_rcu(struct net_device *dev,
					       u8 addrs[][ETH_ALEN],
					       unsigned int *n,
					       unsigned int max_n,
					       const u8 *primary,
					       unsigned int depth)
{
	struct net_device *upper;
	struct list_head *iter;

	if (!dev || depth > 3 || netdev_master_upper_dev_get_rcu(dev))
		return;
	if (zx279133_dev_self_terminates_l3_rcu(dev))
		zx279133_spa_add_one_mac(dev, dev->dev_addr, addrs, n, max_n,
					 primary, true);
	netdev_for_each_upper_dev_rcu(dev, upper, iter) {
		if (netif_is_bridge_master(upper) ||
		    netdev_master_upper_dev_get_rcu(upper))
			continue;
		zx279133_spa_add_l3_upper_macs_rcu(upper, addrs, n, max_n,
						   primary, depth + 1);
	}
}

static void zx279133_spa_add_bridge_macs_rcu(struct net_device *br,
					     u8 addrs[][ETH_ALEN],
					     unsigned int *n,
					     unsigned int max_n,
					     const u8 *primary)
{
	struct net_device *br_upper;
	struct netdev_hw_addr *ha;
	struct list_head *iter;

	if (!br || !zx279133_dev_terminates_l3_rcu(br))
		return;
	if (zx279133_dev_self_terminates_l3_rcu(br))
		zx279133_spa_add_one_mac(br, br->dev_addr, addrs, n, max_n,
					 primary, true);
	netdev_for_each_upper_dev_rcu(br, br_upper, iter) {
		if (netif_is_bridge_master(br_upper) ||
		    netdev_master_upper_dev_get_rcu(br_upper))
			continue;
		zx279133_spa_add_l3_upper_macs_rcu(br_upper, addrs, n, max_n,
						   primary, 1);
	}
	netif_addr_lock_bh(br);
	netdev_for_each_uc_addr(ha, br)
		zx279133_spa_add_one_mac(br, ha->addr, addrs, n, max_n,
					 primary, true);
	netif_addr_unlock_bh(br);
}

static void zx279133_spa_add_l3_macs(struct net_device *ndev,
				     u8 addrs[][ETH_ALEN], unsigned int *n,
				     unsigned int max_n, const u8 *primary)
{
	struct net_device *upper, *master, *umaster;
	struct list_head *iter;
	bool has_bridged_upper = false;

	if (!ndev)
		return;
	rcu_read_lock();
	master = netdev_master_upper_dev_get_rcu(ndev);
	if (master)
		zx279133_spa_add_bridge_macs_rcu(master, addrs, n, max_n,
						 primary);
	netdev_for_each_upper_dev_rcu(ndev, upper, iter) {
		if (upper == master)
			continue;
		umaster = netdev_master_upper_dev_get_rcu(upper);
		if (umaster) {
			has_bridged_upper = true;
			zx279133_spa_add_bridge_macs_rcu(umaster, addrs, n,
							 max_n, primary);
		} else {
			zx279133_spa_add_l3_upper_macs_rcu(upper, addrs, n,
							   max_n, primary, 1);
		}
	}
	if (!master &&
	    (!has_bridged_upper || zx279133_dev_self_terminates_l3_rcu(ndev)))
		zx279133_spa_add_one_mac(ndev, ndev->dev_addr, addrs, n,
					 max_n, primary, true);
	rcu_read_unlock();
}

static void zx279133_spa_add_dev_macs(struct net_device *ndev,
				      u8 addrs[][ETH_ALEN], unsigned int *n,
				      unsigned int max_n, const u8 *primary)
{
	struct net_device *upper, *master, *umaster;
	struct netdev_hw_addr *ha;
	struct list_head *iter;
	bool has_bridged_upper = false;
	bool allow_self_mac = false;

	if (!ndev)
		return;
	rcu_read_lock();
	master = netdev_master_upper_dev_get_rcu(ndev);
	if (master)
		zx279133_spa_add_bridge_macs_rcu(master, addrs, n, max_n,
						 primary);
	netdev_for_each_upper_dev_rcu(ndev, upper, iter) {
		if (upper == master)
			continue;
		umaster = netdev_master_upper_dev_get_rcu(upper);
		if (umaster) {
			has_bridged_upper = true;
			zx279133_spa_add_bridge_macs_rcu(umaster, addrs, n,
							 max_n, primary);
		} else {
			zx279133_spa_add_l3_upper_macs_rcu(upper, addrs, n,
							   max_n, primary, 1);
		}
	}
	allow_self_mac = !master &&
			 (!has_bridged_upper ||
			  zx279133_dev_self_terminates_l3_rcu(ndev));
	if (allow_self_mac)
		zx279133_spa_add_one_mac(ndev, ndev->dev_addr, addrs, n,
					 max_n, primary, true);
	rcu_read_unlock();

	if (!allow_self_mac)
		return;

	netif_addr_lock_bh(ndev);
	netdev_for_each_uc_addr(ha, ndev) {
		if (zx279133_spa_mac_seen(addrs, *n, primary, ha->addr))
			continue;
		if (*n == max_n) {
			netdev_warn_once(ndev,
					 "%u unicast addresses, SPA ONU MAC slots full\n",
					 netdev_uc_count(ndev));
			break;
		}
		ether_addr_copy(addrs[(*n)++], ha->addr);
	}
	netif_addr_unlock_bh(ndev);
}

/*
 * The WAN ingress program forwards a frame in hardware only when its
 * destination is one of the ONU MAC slots; anything else goes to the CPU.
 * Slots 0 and 1 hold the WAN address. A macvlan on the WAN, such as one
 * PPPoE session of several each with its own MAC, puts its address on the
 * unicast list of the WAN device: give those the remaining slots, so that
 * their offloaded flows are forwarded downstream too. On multi-port SG351,
 * direct GE ports also run the direct PPU ingress program, so slots 1..7
 * must hold every LAN/WAN physical port MAC, bridge MAC, and unicast MAC.
 * Caller holds datapath_lock, with the hardware prepared.
 */
void zx279133_program_spa_uc_macs(struct zx279133_eth *eth)
{
	u8 addrs[ZX279133_SPA_ONU_MAC_SLOTS - 1][ETH_ALEN];
	struct net_device *ndev = eth->ndev;
	struct netdev_hw_addr *ha;
	unsigned int base_slot, max_slots, i, n = 0;

	if (eth->multi_port_mode) {
		struct net_device *pon = READ_ONCE(eth->pon_ndev);
		unsigned long wan_mask = READ_ONCE(eth->multi_wan_ports);

		zx279133_program_spa_cpu_mac(eth, ndev->dev_addr);
		base_slot = 1;
		max_slots = ZX279133_SPA_ONU_MAC_SLOTS - base_slot;

		/*
		 * Tier 1: Active WAN interfaces (PON and WAN-assigned Ethernet
		 * ports + their VLAN/macvlan uppers and uc lists).
		 * Tier 2: Active L3 bridge masters (br-lan, br-iptv) and
		 * standalone L3/VLAN upper MACs so br-iptv never gets evicted
		 * by unused slave random MACs on 5-port + multi-VLAN setups.
		 * Tier 3: Remaining spare slots for enslaved port MACs.
		 */
		if (READ_ONCE(eth->usb.smac0_active)) {
			struct net_device *usb = rcu_access_pointer(eth->usb.usb_ndev);

			zx279133_spa_add_dev_macs(usb, addrs, &n, max_slots,
						  ndev->dev_addr);
		}
		if (pon && (wan_mask & BIT(zx279133_pon_hw_port(eth))))
			zx279133_spa_add_dev_macs(pon, addrs, &n, max_slots,
						  ndev->dev_addr);
		if (wan_mask & BIT(eth->primary_hw_port))
			zx279133_spa_add_dev_macs(ndev, addrs, &n, max_slots,
						  ndev->dev_addr);
		for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
			if (wan_mask & BIT(eth->phys_ports[i].hw_port))
				zx279133_spa_add_dev_macs(
					READ_ONCE(eth->phys_ports[i].ndev),
					addrs, &n, max_slots, ndev->dev_addr);
		}

		zx279133_spa_add_l3_macs(pon, addrs, &n, max_slots,
					 ndev->dev_addr);
		zx279133_spa_add_l3_macs(ndev, addrs, &n, max_slots,
					 ndev->dev_addr);
		for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++)
			zx279133_spa_add_l3_macs(
				READ_ONCE(eth->phys_ports[i].ndev),
				addrs, &n, max_slots, ndev->dev_addr);

		zx279133_spa_add_dev_macs(pon, addrs, &n, max_slots,
					  ndev->dev_addr);
		zx279133_spa_add_dev_macs(ndev, addrs, &n, max_slots,
					  ndev->dev_addr);
		for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++)
			zx279133_spa_add_dev_macs(
				READ_ONCE(eth->phys_ports[i].ndev),
				addrs, &n, max_slots, ndev->dev_addr);

		for (i = 0; i < max_slots; i++)
			zx279133_spa_onu_mac_write(eth, base_slot + i,
						   i < n ? addrs[i] : NULL);
		return;
	}

	base_slot = ZX279133_WANID_CPU_MAC_COUNT;
	max_slots = ZX279133_SPA_ONU_MAC_SLOTS - base_slot;
	{
		struct net_device *upper, *d;
		struct list_head *iter;
		u8 cpu_mac1[ETH_ALEN];

		ether_addr_copy(cpu_mac1, ndev->dev_addr);
		eth_addr_inc(cpu_mac1);

		netif_addr_lock_bh(ndev);
		netdev_for_each_uc_addr(ha, ndev) {
			if (zx279133_spa_mac_seen(addrs, n, ndev->dev_addr,
						  ha->addr) ||
			    ether_addr_equal(cpu_mac1, ha->addr))
				continue;
			if (n == max_slots) {
				netdev_warn(ndev,
					    "%u unicast addresses, only %u forwarded in hardware\n",
					    netdev_uc_count(ndev), max_slots);
				break;
			}
			ether_addr_copy(addrs[n++], ha->addr);
		}
		netif_addr_unlock_bh(ndev);

		rcu_read_lock();
		netdev_for_each_upper_dev_rcu(ndev, upper, iter) {
			if (n >= max_slots)
				break;
			if (!zx279133_spa_mac_seen(addrs, n, ndev->dev_addr,
						   upper->dev_addr) &&
			    !ether_addr_equal(cpu_mac1, upper->dev_addr))
				ether_addr_copy(addrs[n++], upper->dev_addr);
		}
		if (eth->lan_ndev && n < max_slots) {
			for_each_netdev_rcu(&init_net, d) {
				if (n >= max_slots)
					break;
				if (!netif_is_bridge_master(d))
					continue;
				if (!zx279133_spa_mac_seen(addrs, n,
							   ndev->dev_addr,
							   d->dev_addr) &&
				    !ether_addr_equal(cpu_mac1, d->dev_addr))
					ether_addr_copy(addrs[n++], d->dev_addr);
			}
		}
		rcu_read_unlock();
	}

	for (i = 0; i < max_slots; i++)
		zx279133_spa_onu_mac_write(eth, base_slot + i,
					   i < n ? addrs[i] : NULL);
}
EXPORT_SYMBOL_GPL(zx279133_program_spa_uc_macs);

static int __zx279133_program_one_wanid_cpu_mac(struct zx279133_eth *eth,
						unsigned int wanid,
						const u8 *addr)
{
	struct zx279133_wanid_slot *slot = &eth->wanid[wanid];
	u32 data[4];
	int ret;

	/* Flows own the MAC of a lent entry; change what it returns to. */
	if (slot->users) {
		slot->saved[2] = get_unaligned_be32(addr + 2);
		slot->saved[3] = (slot->saved[3] & ~GENMASK(15, 0)) |
				 get_unaligned_be16(addr);
		return 0;
	}
	ret = zx279133_smmu0_read(eth,
				  (zx279133_eram_pre_qmg_block(eth, ZX279133_WANID_BASE_BLOCK) +
				   wanid) << 7,
				  data, 4, ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	data[2] = get_unaligned_be32(addr + 2);
	data[3] = (data[3] & ~GENMASK(15, 0)) | get_unaligned_be16(addr);
	return zx279133_smmu0_write(eth,
				    (zx279133_eram_pre_qmg_block(eth, ZX279133_WANID_BASE_BLOCK) +
				     wanid) << 7,
				    data, 4, ZX279133_SMMU0_CMD_WRITE);
}

static int zx279133_program_one_wanid_cpu_mac(struct zx279133_eth *eth,
					      unsigned int wanid,
					      const u8 *addr)
{
	int ret;

	mutex_lock(&eth->wanid_lock);
	ret = __zx279133_program_one_wanid_cpu_mac(eth, wanid, addr);
	mutex_unlock(&eth->wanid_lock);

	return ret;
}

int zx279133_program_wanid_cpu_mac(struct zx279133_eth *eth, const u8 *addr)
{
	u8 cpu_mac[ETH_ALEN];
	int i, ret;

	ether_addr_copy(cpu_mac, addr);
	for (i = 0; i < ZX279133_WANID_CPU_MAC_COUNT; i++) {
		ret = zx279133_program_one_wanid_cpu_mac(eth, i, cpu_mac);
		if (ret)
			return ret;
		eth_addr_inc(cpu_mac);
	}

	/* WAN-to-LAN routes select WANID16. */
	return zx279133_program_one_wanid_cpu_mac(eth, 16, addr);
}

/* np.ko dslite_sip_table_set (SDT 0x14) / dslite_dip_table_set (SDT 0x15) /
 * dslite_hl_table_set (SDT 0x19, 32 x 64-bit packed 2-per-128b SMMU0 row).
 */
#define ZX279133_NAT66_SIP_BASE_BLOCK	16418
#define ZX279133_NAT66_DIP_BASE_BLOCK	16450
#define ZX279133_DSLITE_HL_BASE_BLOCK	16482
#define ZX279133_DSLITE_HL_HOPLIMIT	GENMASK(31, 24)
#define ZX279133_DSLITE_HL_FLOWLABEL	GENMASK(31, 12)
#define ZX279133_DSLITE_HL_TCLASS	GENMASK(11, 4)
#define ZX279133_WANID_PPPOE_SID	GENMASK(31, 16)
#define ZX279133_WANID_4IN6_MODE	GENMASK(31, 30)
#define ZX279133_WANID_VXLAN_MODE	GENMASK(25, 24)
#define ZX279133_WANID_PPPOE_MODE	GENMASK(27, 26)
#define ZX279133_WANID_NAT_MASK		(ZX279133_WANID_USER_SNAT | \
					 ZX279133_WANID_USER_SNAT6 | \
					 ZX279133_WANID_USER_DNAT6 | \
					 ZX279133_WANID_USER_4IN6)

static int zx279133_wanid_ext_write(struct zx279133_eth *eth, u32 base_block,
				    unsigned int wanid, const u32 *words)
{
	u32 blk = zx279133_eram_pre_qmg_block(eth, base_block) + wanid;

	return zx279133_smmu0_write(eth, blk << 7, words,
				    ZX279133_SMMU0_WORDS,
				    ZX279133_SMMU0_CMD_WRITE);
}

static int zx279133_wanid_ext_read(struct zx279133_eth *eth, u32 base_block,
				   unsigned int wanid, u32 *words)
{
	u32 blk = zx279133_eram_pre_qmg_block(eth, base_block) + wanid;

	return zx279133_smmu0_read(eth, blk << 7, words,
				   ZX279133_SMMU0_WORDS,
				   ZX279133_SMMU0_CMD_READ);
}

/* Caller holds eth->wanid_lock to serialize even/odd half-block RMW. */
static int zx279133_wanid_hl_read(struct zx279133_eth *eth, unsigned int wanid,
				  u32 hl[2])
{
	u32 block = zx279133_eram_pre_qmg_block(eth, ZX279133_DSLITE_HL_BASE_BLOCK) +
		    (wanid >> 1);
	u32 row[ZX279133_SMMU0_WORDS];
	int ret;

	ret = zx279133_smmu0_read(eth, block << 7, row, ARRAY_SIZE(row),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;

	if ((wanid & 1) == 0) {
		hl[0] = row[0];
		hl[1] = row[1];
	} else {
		hl[0] = row[2];
		hl[1] = row[3];
	}
	return 0;
}

static int zx279133_wanid_hl_write(struct zx279133_eth *eth, unsigned int wanid,
				   const u32 hl[2])
{
	u32 block = zx279133_eram_pre_qmg_block(eth, ZX279133_DSLITE_HL_BASE_BLOCK) +
		    (wanid >> 1);
	u32 row[ZX279133_SMMU0_WORDS];
	int ret;

	ret = zx279133_smmu0_read(eth, block << 7, row, ARRAY_SIZE(row),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;

	if ((wanid & 1) == 0) {
		row[0] = hl[0];
		row[1] = hl[1];
	} else {
		row[2] = hl[0];
		row[3] = hl[1];
	}

	return zx279133_smmu0_write(eth, block << 7, row, ARRAY_SIZE(row),
				    ZX279133_SMMU0_CMD_WRITE);
}

static int zx279133_wanid_write(struct zx279133_eth *eth, unsigned int wanid,
				const struct zx279133_wanid_profile *profile,
				const u32 *base)
{
	u32 data[ZX279133_SMMU0_WORDS], rd[ZX279133_SMMU0_WORDS];
	u16 mtu = profile->mtu ?: ZX279133_WANID_L3_MTU;
	u8 nat = profile->nat_users |
		 (profile->sip ? ZX279133_WANID_USER_SNAT : 0);
	int ret;

	memcpy(data, base, sizeof(data));
	data[0] &= ~(ZX279133_WANID_PPPOE_SID | GENMASK(15, 0));
	data[0] |= FIELD_PREP(ZX279133_WANID_PPPOE_SID, profile->sid) | mtu;
	data[1] = (nat & ZX279133_WANID_USER_SNAT) ? profile->sip : 0;
	data[2] = get_unaligned_be32(profile->mac + 2);
	data[3] &= ~(ZX279133_WANID_4IN6_MODE | ZX279133_WANID_PPPOE_MODE |
		     ZX279133_WANID_VXLAN_MODE | GENMASK(15, 0));
	data[3] |= FIELD_PREP(ZX279133_WANID_4IN6_MODE, profile->tun_4in6) |
		   FIELD_PREP(ZX279133_WANID_PPPOE_MODE, profile->pppoe) |
		   get_unaligned_be16(profile->mac);

	ret = zx279133_smmu0_write(eth,
				   (zx279133_eram_pre_qmg_block(eth, ZX279133_WANID_BASE_BLOCK) +
				    wanid) << 7,
				   data, ARRAY_SIZE(data),
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;
	ret = zx279133_smmu0_read(eth,
				  (zx279133_eram_pre_qmg_block(eth, ZX279133_WANID_BASE_BLOCK) +
				   wanid) << 7,
				  rd, ARRAY_SIZE(rd),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	return memcmp(rd, data, sizeof(data)) ? -EIO : 0;
}

/*
 * A flow may share an entry whose MAC, PPPoE and 4in6 mode match its own.
 * Keep IPv4 SNAT (nonzero sip in word 1) and non-SNAT (e.g. IPv6 PPPoE with
 * sip = 0) in separate WANID slots so dual-stack PPPoE never mutates word 1
 * in place under active hardware traffic. NAT66 (<= /64 prefix rewrite) and
 * upstream 4in6 encapsulation both consume SDT 0x14/0x15, so they are strictly
 * mutually exclusive per WANID slot.
 */
static bool zx279133_wanid_fits(const struct zx279133_wanid_slot *slot,
				const struct zx279133_wanid_profile *profile)
{
	u8 nat = profile->nat_users |
		 (profile->sip ? ZX279133_WANID_USER_SNAT : 0);

	if ((nat & ZX279133_WANID_USER_4IN6) &&
	    (slot->snat6_users || slot->dnat6_users))
		return false;
	if ((nat & (ZX279133_WANID_USER_SNAT6 | ZX279133_WANID_USER_DNAT6)) &&
	    slot->tun4in6_users)
		return false;
	if ((nat & ZX279133_WANID_USER_4IN6) &&
	    profile->tun_4in6 == ZX279133_WANID_4IN6_ENCAP &&
	    slot->tun4in6_users &&
	    (memcmp(slot->profile.sipv6, profile->sipv6,
		    sizeof(profile->sipv6)) ||
	     memcmp(slot->profile.dipv6, profile->dipv6,
		    sizeof(profile->dipv6)) ||
	     memcmp(slot->profile.hl_words, profile->hl_words,
		    sizeof(profile->hl_words))))
		return false;

	return ether_addr_equal(slot->profile.mac, profile->mac) &&
	       (slot->profile.mtu ?: ZX279133_WANID_L3_MTU) ==
	       (profile->mtu ?: ZX279133_WANID_L3_MTU) &&
	       slot->profile.pppoe == profile->pppoe &&
	       slot->profile.tun_4in6 == profile->tun_4in6 &&
	       slot->profile.sid == profile->sid &&
	       (!!(nat & ZX279133_WANID_USER_SNAT) == !!slot->snat_users) &&
	       (!(nat & ZX279133_WANID_USER_SNAT) ||
		slot->profile.sip == profile->sip) &&
	       (!(nat & ZX279133_WANID_USER_SNAT6) || !slot->snat6_users ||
		!memcmp(slot->profile.snat6, profile->snat6,
			sizeof(profile->snat6))) &&
	       (!(nat & ZX279133_WANID_USER_DNAT6) || !slot->dnat6_users ||
		!memcmp(slot->profile.dnat6, profile->dnat6,
			sizeof(profile->dnat6)));
}

/*
 * Lend a flow the WANID entry for its profile. Upstream flows take entries
 * 0 to 15 and downstream flows 16 to 31, as np.ko's index | direction << 4
 * does; the lowest free entry is taken, so one profile per direction keeps
 * using WANID 0 and 16.
 */
int zx279133_wanid_get(struct zx279133_eth *eth, bool downstream,
		       const struct zx279133_wanid_profile *profile, u8 *wanid)
{
	unsigned int first = downstream ? ZX279133_WANID_DOWNSTREAM : 0;
	unsigned int i, free = ZX279133_WANID_COUNT;
	struct zx279133_wanid_slot *slot;
	u8 nat = profile->nat_users |
		 (profile->sip ? ZX279133_WANID_USER_SNAT : 0);
	bool encap_4in6;
	int ret = 0;

	if (profile->pppoe > 3 ||
	    profile->tun_4in6 > ZX279133_WANID_4IN6_DECAP ||
	    (nat & ~ZX279133_WANID_NAT_MASK) ||
	    ((nat & ZX279133_WANID_USER_SNAT) && (!profile->sip || downstream)) ||
	    (!!profile->tun_4in6 != !!(nat & ZX279133_WANID_USER_4IN6)) ||
	    ((nat & ZX279133_WANID_USER_4IN6) &&
	     (nat & (ZX279133_WANID_USER_SNAT6 | ZX279133_WANID_USER_DNAT6))) ||
	    (profile->tun_4in6 == ZX279133_WANID_4IN6_ENCAP && downstream) ||
	    (profile->tun_4in6 == ZX279133_WANID_4IN6_DECAP && !downstream))
		return -EINVAL;

	encap_4in6 = profile->tun_4in6 == ZX279133_WANID_4IN6_ENCAP;

	mutex_lock(&eth->wanid_lock);
	for (i = first; i < first + ZX279133_WANID_DOWNSTREAM; i++) {
		slot = &eth->wanid[i];
		if (!slot->users) {
			if (free == ZX279133_WANID_COUNT)
				free = i;
			continue;
		}
		if (zx279133_wanid_fits(slot, profile))
			break;
	}

	if (i < first + ZX279133_WANID_DOWNSTREAM) {
		bool saved_s6_now = false, saved_d6_now = false;
		bool upd_sip = (nat & ZX279133_WANID_USER_SNAT) &&
			       slot->profile.sip != profile->sip;
		bool upd_s6 = (nat & ZX279133_WANID_USER_SNAT6) &&
			      (!slot->snat6_users ||
			       memcmp(slot->profile.snat6, profile->snat6,
				      sizeof(profile->snat6)));
		bool upd_d6 = (nat & ZX279133_WANID_USER_DNAT6) &&
			      (!slot->dnat6_users ||
			       memcmp(slot->profile.dnat6, profile->dnat6,
				      sizeof(profile->dnat6)));

		if (upd_s6 && !slot->snat6_saved) {
			ret = zx279133_wanid_ext_read(eth,
						      ZX279133_NAT66_SIP_BASE_BLOCK,
						      i, slot->saved_snat6);
			if (ret)
				goto out_unlock;
			saved_s6_now = true;
		}
		if (upd_d6 && !slot->dnat6_saved) {
			ret = zx279133_wanid_ext_read(eth,
						      ZX279133_NAT66_DIP_BASE_BLOCK,
						      i, slot->saved_dnat6);
			if (ret)
				goto out_unlock;
			saved_d6_now = true;
		}

		if (upd_sip) {
			struct zx279133_wanid_profile update = slot->profile;

			update.sip = profile->sip;
			ret = zx279133_wanid_write(eth, i, &update, slot->saved);
			if (ret)
				goto out_unlock;
		}
		if (upd_s6) {
			ret = zx279133_wanid_ext_write(eth,
						       ZX279133_NAT66_SIP_BASE_BLOCK,
						       i, profile->snat6);
			if (ret) {
				if (upd_sip)
					zx279133_wanid_write(eth, i,
							     &slot->profile,
							     slot->saved);
				goto out_unlock;
			}
		}
		if (upd_d6) {
			ret = zx279133_wanid_ext_write(eth,
						       ZX279133_NAT66_DIP_BASE_BLOCK,
						       i, profile->dnat6);
			if (ret) {
				if (upd_s6)
					zx279133_wanid_ext_write(eth,
						ZX279133_NAT66_SIP_BASE_BLOCK, i,
						slot->snat6_users ?
						slot->profile.snat6 :
						slot->saved_snat6);
				if (upd_sip)
					zx279133_wanid_write(eth, i,
							     &slot->profile,
							     slot->saved);
				goto out_unlock;
			}
		}
		if (saved_s6_now)
			slot->snat6_saved = true;
		if (saved_d6_now)
			slot->dnat6_saved = true;
		if (upd_sip)
			slot->profile.sip = profile->sip;
		if (upd_s6)
			memcpy(slot->profile.snat6, profile->snat6,
			       sizeof(slot->profile.snat6));
		if (upd_d6)
			memcpy(slot->profile.dnat6, profile->dnat6,
			       sizeof(slot->profile.dnat6));
		slot->profile.nat_users |= nat;
	} else {
		bool need_s6 = (nat & ZX279133_WANID_USER_SNAT6) || encap_4in6;
		bool need_d6 = (nat & ZX279133_WANID_USER_DNAT6) || encap_4in6;

		if (free == ZX279133_WANID_COUNT) {
			ret = -ENOSPC;
			goto out_unlock;
		}
		i = free;
		slot = &eth->wanid[i];
		ret = zx279133_wanid_ext_read(eth, ZX279133_WANID_BASE_BLOCK,
					      i, slot->saved);
		if (ret)
			goto out_unlock;
		if (need_s6) {
			ret = zx279133_wanid_ext_read(eth,
						      ZX279133_NAT66_SIP_BASE_BLOCK,
						      i, slot->saved_snat6);
			if (ret)
				goto out_unlock;
		}
		if (need_d6) {
			ret = zx279133_wanid_ext_read(eth,
						      ZX279133_NAT66_DIP_BASE_BLOCK,
						      i, slot->saved_dnat6);
			if (ret)
				goto out_unlock;
		}
		if (encap_4in6) {
			ret = zx279133_wanid_hl_read(eth, i, slot->saved_hl);
			if (ret)
				goto out_unlock;
		}

		/* Program SDT 0x14/0x15/0x19 before activating SDT 0x02 mode. */
		if (need_s6) {
			const u32 *s6_words = encap_4in6 ? profile->sipv6 :
							   profile->snat6;

			ret = zx279133_wanid_ext_write(eth,
						       ZX279133_NAT66_SIP_BASE_BLOCK,
						       i, s6_words);
			if (ret)
				goto out_unlock;
		}
		if (need_d6) {
			const u32 *d6_words = encap_4in6 ? profile->dipv6 :
							   profile->dnat6;

			ret = zx279133_wanid_ext_write(eth,
						       ZX279133_NAT66_DIP_BASE_BLOCK,
						       i, d6_words);
			if (ret) {
				if (need_s6)
					zx279133_wanid_ext_write(eth,
						ZX279133_NAT66_SIP_BASE_BLOCK,
						i, slot->saved_snat6);
				goto out_unlock;
			}
		}
		if (encap_4in6) {
			ret = zx279133_wanid_hl_write(eth, i, profile->hl_words);
			if (ret) {
				zx279133_wanid_ext_write(eth,
					ZX279133_NAT66_DIP_BASE_BLOCK,
					i, slot->saved_dnat6);
				zx279133_wanid_ext_write(eth,
					ZX279133_NAT66_SIP_BASE_BLOCK,
					i, slot->saved_snat6);
				goto out_unlock;
			}
		}

		ret = zx279133_wanid_write(eth, i, profile, slot->saved);
		if (ret) {
			if (encap_4in6)
				zx279133_wanid_hl_write(eth, i, slot->saved_hl);
			if (need_d6)
				zx279133_wanid_ext_write(eth,
					ZX279133_NAT66_DIP_BASE_BLOCK,
					i, slot->saved_dnat6);
			if (need_s6)
				zx279133_wanid_ext_write(eth,
					ZX279133_NAT66_SIP_BASE_BLOCK,
					i, slot->saved_snat6);
			goto out_unlock;
		}

		slot->snat6_saved = need_s6;
		slot->dnat6_saved = need_d6;
		slot->hl_saved = encap_4in6;
		slot->profile = *profile;
		slot->profile.nat_users = nat;
	}

	slot->users++;
	if (nat & ZX279133_WANID_USER_SNAT)
		slot->snat_users++;
	if (nat & ZX279133_WANID_USER_SNAT6)
		slot->snat6_users++;
	if (nat & ZX279133_WANID_USER_DNAT6)
		slot->dnat6_users++;
	if (nat & ZX279133_WANID_USER_4IN6)
		slot->tun4in6_users++;
	*wanid = i;

out_unlock:
	mutex_unlock(&eth->wanid_lock);
	return ret;
}

void zx279133_wanid_put(struct zx279133_eth *eth, u8 wanid, u8 nat_users)
{
	struct zx279133_wanid_slot *slot;

	if (WARN_ON(wanid >= ZX279133_WANID_COUNT))
		return;
	slot = &eth->wanid[wanid];

	mutex_lock(&eth->wanid_lock);
	if (WARN_ON(!slot->users ||
		    ((nat_users & ZX279133_WANID_USER_SNAT) && !slot->snat_users) ||
		    ((nat_users & ZX279133_WANID_USER_SNAT6) && !slot->snat6_users) ||
		    ((nat_users & ZX279133_WANID_USER_DNAT6) && !slot->dnat6_users) ||
		    ((nat_users & ZX279133_WANID_USER_4IN6) && !slot->tun4in6_users)))
		goto out_unlock;
	if ((nat_users & ZX279133_WANID_USER_SNAT) && !--slot->snat_users)
		slot->profile.nat_users &= ~ZX279133_WANID_USER_SNAT;
	if ((nat_users & ZX279133_WANID_USER_SNAT6) && !--slot->snat6_users) {
		if (slot->users > 1 && slot->snat6_saved) {
			if (zx279133_wanid_ext_write(eth,
						     ZX279133_NAT66_SIP_BASE_BLOCK,
						     wanid, slot->saved_snat6))
				dev_warn(eth->dev,
					 "failed to restore WANID %u SDT 0x14\n",
					 wanid);
			slot->snat6_saved = false;
		}
		memset(slot->profile.snat6, 0, sizeof(slot->profile.snat6));
		slot->profile.nat_users &= ~ZX279133_WANID_USER_SNAT6;
	}
	if ((nat_users & ZX279133_WANID_USER_DNAT6) && !--slot->dnat6_users) {
		if (slot->users > 1 && slot->dnat6_saved) {
			if (zx279133_wanid_ext_write(eth,
						     ZX279133_NAT66_DIP_BASE_BLOCK,
						     wanid, slot->saved_dnat6))
				dev_warn(eth->dev,
					 "failed to restore WANID %u SDT 0x15\n",
					 wanid);
			slot->dnat6_saved = false;
		}
		memset(slot->profile.dnat6, 0, sizeof(slot->profile.dnat6));
		slot->profile.nat_users &= ~ZX279133_WANID_USER_DNAT6;
	}
	if ((nat_users & ZX279133_WANID_USER_4IN6) && !--slot->tun4in6_users)
		slot->profile.nat_users &= ~ZX279133_WANID_USER_4IN6;
	if (--slot->users)
		goto out_unlock;
	/* Deactivate SDT 0x02 mode first before restoring SDT 0x19/0x15/0x14. */
	if (zx279133_wanid_ext_write(eth, ZX279133_WANID_BASE_BLOCK, wanid,
				     slot->saved))
		dev_warn(eth->dev, "failed to restore WANID %u\n", wanid);
	if (slot->hl_saved) {
		if (zx279133_wanid_hl_write(eth, wanid, slot->saved_hl))
			dev_warn(eth->dev,
				 "failed to restore WANID %u SDT 0x19\n",
				 wanid);
		slot->hl_saved = false;
	}
	if (slot->dnat6_saved) {
		if (zx279133_wanid_ext_write(eth, ZX279133_NAT66_DIP_BASE_BLOCK,
					     wanid, slot->saved_dnat6))
			dev_warn(eth->dev,
				 "failed to restore WANID %u SDT 0x15\n",
				 wanid);
		slot->dnat6_saved = false;
	}
	if (slot->snat6_saved) {
		if (zx279133_wanid_ext_write(eth, ZX279133_NAT66_SIP_BASE_BLOCK,
					     wanid, slot->saved_snat6))
			dev_warn(eth->dev,
				 "failed to restore WANID %u SDT 0x14\n",
				 wanid);
		slot->snat6_saved = false;
	}
	memset(&slot->profile, 0, sizeof(slot->profile));

out_unlock:
	mutex_unlock(&eth->wanid_lock);
}

#ifdef CONFIG_DEBUG_FS
/* One line per WANID: the hardware entry decoded, then who borrows it. */
static int zx279133_wanid_show(struct seq_file *s, void *unused)
{
	struct zx279133_eth *eth = s->private;
	u32 data[ZX279133_SMMU0_WORDS];
	u32 s6[ZX279133_SMMU0_WORDS], d6[ZX279133_SMMU0_WORDS];
	u32 hl[2];
	unsigned int i;
	__be32 sip;
	u8 mac[ETH_ALEN];
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (!READ_ONCE(eth->hardware_prepared)) {
		seq_puts(s, "hardware not prepared\n");
		goto out_unlock;
	}
	mutex_lock(&eth->wanid_lock);
	for (i = 0; i < ZX279133_WANID_COUNT; i++) {
		const struct zx279133_wanid_slot *slot = &eth->wanid[i];
		unsigned long mode4in6;

		ret = zx279133_wanid_ext_read(eth, ZX279133_WANID_BASE_BLOCK,
					      i, data);
		if (ret)
			break;
		ret = zx279133_wanid_ext_read(eth, ZX279133_NAT66_SIP_BASE_BLOCK,
					      i, s6);
		if (ret)
			break;
		ret = zx279133_wanid_ext_read(eth, ZX279133_NAT66_DIP_BASE_BLOCK,
					      i, d6);
		if (ret)
			break;
		ret = zx279133_wanid_hl_read(eth, i, hl);
		if (ret)
			break;
		put_unaligned_be16(data[3], mac);
		put_unaligned_be32(data[2], mac + 2);
		sip = cpu_to_be32(data[1]);
		mode4in6 = FIELD_GET(ZX279133_WANID_4IN6_MODE, data[3]);
		seq_printf(s, "%2u %08x %08x %08x %08x mtu %lu sid %lu sip %pI4 mac %pM pppoe %lu 4in6 %lu users %u snat %u snat6 %u dnat6 %u tun4in6 %u",
			   i, data[0], data[1], data[2], data[3],
			   data[0] & GENMASK(15, 0),
			   FIELD_GET(ZX279133_WANID_PPPOE_SID, data[0]),
			   &sip, mac,
			   FIELD_GET(ZX279133_WANID_PPPOE_MODE, data[3]),
			   mode4in6, slot->users, slot->snat_users,
			   slot->snat6_users, slot->dnat6_users,
			   slot->tun4in6_users);
		if (slot->snat6_users || slot->dnat6_users)
			seq_printf(s, " s6 %08x:%08x/%08x:%08x d6 %08x:%08x/%08x:%08x",
				   s6[3], s6[2], s6[1], s6[0],
				   d6[3], d6[2], d6[1], d6[0]);
		if (slot->tun4in6_users && mode4in6 == ZX279133_WANID_4IN6_ENCAP) {
			struct in6_addr sip6, dip6;

			put_unaligned_be32(s6[3], &sip6.s6_addr[0]);
			put_unaligned_be32(s6[2], &sip6.s6_addr[4]);
			put_unaligned_be32(s6[1], &sip6.s6_addr[8]);
			put_unaligned_be32(s6[0], &sip6.s6_addr[12]);
			put_unaligned_be32(d6[3], &dip6.s6_addr[0]);
			put_unaligned_be32(d6[2], &dip6.s6_addr[4]);
			put_unaligned_be32(d6[1], &dip6.s6_addr[8]);
			put_unaligned_be32(d6[0], &dip6.s6_addr[12]);
			seq_printf(s, " sip6 %pI6c dip6 %pI6c hl %lu tc %#lx label %#lx",
				   &sip6, &dip6,
				   FIELD_GET(ZX279133_DSLITE_HL_HOPLIMIT, hl[0]),
				   FIELD_GET(ZX279133_DSLITE_HL_TCLASS, hl[1]),
				   FIELD_GET(ZX279133_DSLITE_HL_FLOWLABEL, hl[1]));
		}
		seq_putc(s, '\n');
	}
	mutex_unlock(&eth->wanid_lock);
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_wanid);

static int zx279133_tm_debug_show(struct seq_file *s, void *unused)
{
	struct zx279133_eth *eth = s->private;
	u32 smct_c108, smct_c150, red_c0, red_bc;
	unsigned int q;

	mutex_lock(&eth->datapath_lock);
	if (!READ_ONCE(eth->hardware_prepared)) {
		seq_puts(s, "hardware not prepared\n");
		goto out_unlock;
	}

	smct_c108 = readl(eth->base + 0xc108);
	smct_c150 = readl(eth->base + 0xc150);
	red_c0 = readl(eth->base + 0x200c0);
	red_bc = readl(eth->base + 0x200bc);

	seq_printf(s, "bmu normal_count=%u reg_20030=%u jumbo_20034=%u enable=%#x cfg=%08x idx_max=%u rls=%08x bppe_cnt=%u bppi_cnt=%u bppi_ptr=%08x fifo_cnt=%u\n",
		   eth->bmu_normal_count,
		   readl(eth->base + ZX279133_BMU_NORMAL_COUNT_REG),
		   readl(eth->base + ZX279133_BMU_JUMBO_COUNT_REG),
		   readl(eth->base + ZX279133_BMU_ENABLE),
		   readl(eth->base + ZX279133_BMU_NORMAL_CFG),
		   readl(eth->base + ZX279133_BMU_NORMAL_INDEX_MAX),
		   readl(eth->base + ZX279133_BMU_NORMAL_RLS_CFG),
		   (u32)(readl(eth->base + ZX279133_BMU_BPPE_CNT) & 0x3fffU),
		   (u32)(readl(eth->base + ZX279133_BMU_BPPI_CNT) & 0x3fffU),
		   readl(eth->base + ZX279133_BMU_BPPI_PTR),
		   (u32)(readl(eth->base + ZX279133_BMU_FIFO_STATUS) & 0xffU));
	seq_printf(s, "smct sel0=%04x sel1=%04x ctrl=%#x mc=%04x np1=%04x idm_ssch=%08x c108=%08x(eth_eop=%u,eth_sop=%u,np1_eop=%u,np1_sop=%u) c150=%08x(omci_bud=%u,omci_drop=%u)\n",
		   readl(eth->base + ZX279133_SMCT_SEL_CFG0),
		   readl(eth->base + ZX279133_SMCT_SEL_CFG1),
		   readl(eth->base + ZX279133_SMCT_CTRL),
		   (u32)(readl(eth->base + ZX279133_SMCT_MC_TH) &
			 ZX279133_SMCT_MC_TH_MASK),
		   readl(eth->base + ZX279133_SMCT_NP1_TH),
		   readl(eth->base + ZX279133_SMCT_IDM_SSCH_TH),
		   smct_c108, (smct_c108 >> 24) & 0xffU,
		   (smct_c108 >> 16) & 0xffU,
		   (smct_c108 >> 8) & 0xffU, smct_c108 & 0xffU,
		   smct_c150, smct_c150 & 0xffffU, smct_c150 >> 16);
	seq_printf(s, "red cfg=%#x in_share=%#x up_in_share=%#x c0=%08x(dn=%u,up=%u) bc=%08x(omci_drop=%u)\n",
		   (u32)(readl(eth->base + ZX279133_RED_CFG) &
			 ZX279133_RED_CFG_MASK),
		   (u32)(readl(eth->base + ZX279133_RED_IN_SHARE_MAX) &
			 ZX279133_RED_SHARE14_MASK),
		   (u32)(readl(eth->base + ZX279133_RED_UP_IN_SHARE_MAX) &
			 ZX279133_RED_SHARE14_MASK),
		   red_c0, red_c0 & 0xffffU, red_c0 >> 16,
		   red_bc, red_bc & 0xffffU);
	for (q = 0; q < ZX279133_RED_NP1_QUEUE_COUNT; q++) {
		u32 q_th = readl(eth->base +
				 (q ? (ZX279133_RED_NP1_Q1_TH + 4 * (q - 1)) :
				      ZX279133_RED_NP1_Q0_TH));
		u32 desc_wm = readl(eth->base + ZX279133_RED_NP1_DESC_WM +
				    4 * q);
		u32 left_isu = readl(eth->base + ZX279133_RED_NP1_ISU_TH +
				     4 * q);

		seq_printf(s, "np1_q%u th=%u desc_wm=%#x left_th=%u isu_th=%#x wsch_fill=%#x wsch_max=%#x\n",
			   q,
			   (u32)(q_th & ZX279133_RED_NP1_TH_MASK),
			   (u32)(desc_wm & ZX279133_RED_NP1_DESC_MASK),
			   (u32)FIELD_GET(ZX279133_RED_NP1_LEFT_MASK, left_isu),
			   (u32)(left_isu & ZX279133_RED_NP1_TH_MASK),
			   (u32)(readl(eth->base + ZX279133_WSCH_NP1_FILL(q)) &
				 ZX279133_WSCH_NP1_FILL_MASK),
			   (u32)(readl(eth->base + ZX279133_WSCH_NP1_MAX(q)) &
				 ZX279133_WSCH_NP1_MAX_MASK));
	}
	seq_printf(s, "wsch cfg=%08x spend_byte=%04x fill_time=%#x\n",
		   readl(eth->base + ZX279133_WSCH_CFG),
		   (u32)(readl(eth->base + ZX279133_WSCH_SPEND_BYTE) &
			 ZX279133_WSCH_SPEND_BYTE_MASK),
		   (u32)(readl(eth->base + ZX279133_WSCH_FILL_TIME) &
			 ZX279133_WSCH_FILL_TIME_MASK));

out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_tm_debug);

static const char *zx279133_l2br_reject_str(u8 reason)
{
	switch (reason) {
	case ZX279133_L2BR_REJ_PON_UNREADY:
		return "pon_unready";
	case ZX279133_L2BR_REJ_PON_PORT_INVALID:
		return "pon_port_invalid";
	case ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED:
		return "pon_omci_unmapped";
	case ZX279133_L2BR_REJ_MULTI_PON_PORTS:
		return "multi_pon_ports";
	case ZX279133_L2BR_REJ_NO_LAN_PORTS:
		return "no_lan_ports";
	case ZX279133_L2BR_REJ_LAN_VLAN_INVALID:
		return "lan_vlan_invalid";
	case ZX279133_L2BR_REJ_SLOT_CONFLICT:
		return "slot_conflict";
	case ZX279133_L2BR_REJ_SLOTS_FULL:
		return "slots_full";
	case ZX279133_L2BR_REJ_HW_VLAN_APPLY:
		return "hw_vlan_apply_failed";
	default:
		return "unknown";
	}
}

static int zx279133_l2br_debug_show(struct seq_file *s, void *unused)
{
	struct zx279133_eth *eth = s->private;
	u16 slot_learned[ZX279133_MAX_L2_PON_BRIDGES] = {};
	u16 slot_hw[ZX279133_MAX_L2_PON_BRIDGES] = {};
	u16 cache_used = 0, hw_prog = 0;
	unsigned int k;

	mutex_lock(&eth->datapath_lock);
	zx279133_nppt_l2br_fdb_stats(eth, &cache_used, &hw_prog,
				     slot_learned, slot_hw);
	seq_printf(s, "ppu_armed=%u d13u_armed=%u vid_key_active=%u active_wan_port=%u active_count=%u pon_active_count=%u fdb_cache=%u fdb_hw=%u\n",
		   READ_ONCE(eth->ppu_l2br_ext_active) ? 1U : 0U,
		   READ_ONCE(eth->ppu_l2br_d13u_active) ? 1U : 0U,
		   READ_ONCE(eth->vid_key_active) ? 1U : 0U,
		   (unsigned int)READ_ONCE(eth->active_global_wan_port),
		   (unsigned int)READ_ONCE(eth->l2br_active_count),
		   (unsigned int)READ_ONCE(eth->l2br_pon_active_count),
		   (unsigned int)cache_used, (unsigned int)hw_prog);
	rcu_read_lock();
	for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
		const struct zx279133_l2br_slot *sl = &eth->l2br_slots[k];
		struct net_device *br_nd, *pon_nd, *mc_nd;
		char ports_str[128];

		if (!sl->active)
			continue;
		br_nd = sl->br_ifindex > 0 ?
			dev_get_by_index_rcu(&init_net, sl->br_ifindex) : NULL;
		pon_nd = sl->pon_ifindex > 0 ?
			 dev_get_by_index_rcu(&init_net, sl->pon_ifindex) : NULL;
		mc_nd = sl->mcast_pon_ifindex > 0 ?
			dev_get_by_index_rcu(&init_net, sl->mcast_pon_ifindex) : NULL;
		zx279133_format_l2br_lan_ports_rcu(eth, sl, ports_str,
						   sizeof(ports_str));
		seq_printf(s, "slot[%u] mode=%s%s l3=%u br=%s pon=%s mcast=%s ports=%s vf=%u br_vid=%u uni=%u wire=%u mc_vid=%u lan_vid=%u act=%u pon_tci=%#06x lan_tci=%#06x gem=%u tcont=%u usch=%u untag=%#x tag=%#x fdb_sw=%u fdb_hw=%u\n",
			   k, sl->has_pon ? "pon" : "local",
			   sl->pon_untagged ? "-untagged" : "",
			   sl->terminates_l3 ? 1U : 0U,
			   br_nd ? br_nd->name : "-",
			   pon_nd ? pon_nd->name : "-",
			   mc_nd ? mc_nd->name : "-",
			   ports_str,
			   sl->vlan_filtered ? 1U : 0U,
			   sl->br_vid, sl->uni_vid, sl->wire_vid,
			   sl->mcast_vid, sl->lan_vid, sl->vlan_act,
			   sl->pon_tci, sl->lan_tci, sl->gem_id,
			   sl->tcont_idx, sl->usch_qid,
			   sl->lan_untag_mask, sl->lan_tag_mask,
			   slot_learned[k], slot_hw[k]);
	}
	for (k = 0; k < READ_ONCE(eth->l2br_diag_count) &&
		    k < ZX279133_MAX_L2BR_DIAGS; k++) {
		const struct zx279133_l2br_diag *dg = &eth->l2br_diags[k];
		struct net_device *nd = dg->br_ifindex > 0 ?
			dev_get_by_index_rcu(&init_net, dg->br_ifindex) : NULL;

		if (!dg->reason)
			continue;
		seq_printf(s, "reject[%u] dev=%s vf=%u br_vid=%u detail=%u reason=%s\n",
			   k, nd ? nd->name : "-",
			   dg->vlan_filtered ? 1U : 0U,
			   dg->br_vid, dg->detail_vid,
			   zx279133_l2br_reject_str(dg->reason));
	}
	rcu_read_unlock();
	mutex_unlock(&eth->datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_l2br_debug);

static void zx279133_wanid_debugfs_remove(void *data)
{
	debugfs_remove(data);
}

int zx279133_wanid_debugfs_init(struct zx279133_eth *eth)
{
	struct dentry *dentry, *tm_dentry, *l2_dentry;
	int ret;

	dentry = debugfs_create_file("zx279133-wanid", 0400, NULL, eth,
				     &zx279133_wanid_fops);
	ret = devm_add_action_or_reset(eth->dev,
				       zx279133_wanid_debugfs_remove, dentry);
	if (ret)
		return ret;

	tm_dentry = debugfs_create_file("zx279133-tm", 0400, NULL, eth,
					&zx279133_tm_debug_fops);
	ret = devm_add_action_or_reset(eth->dev,
				       zx279133_wanid_debugfs_remove,
				       tm_dentry);
	if (ret)
		return ret;

	l2_dentry = debugfs_create_file("zx279133-l2br", 0400, NULL, eth,
					&zx279133_l2br_debug_fops);
	return devm_add_action_or_reset(eth->dev,
					zx279133_wanid_debugfs_remove,
					l2_dentry);
}
#endif

#define ZX279133_FAST_IKEY_BASE_BLOCK	23186
#define ZX279133_FAST_STAT_BASE_BLOCK	0x9081
#define ZX279133_FAST_STAT_ENTRY_STRIDE	64
#define ZX279133_SMMU0_CMD_READ64	0x08000000
#define ZX279133_SMMU0_CMD_READ_CLEAR	0x40000000

int zx279133_fast_ikey_write(struct zx279133_eth *eth, u32 index,
			     const u32 *data)
{
	u32 blk = zx279133_eram_post_qmg_block(eth, ZX279133_FAST_IKEY_BASE_BLOCK) +
		  index;

	return zx279133_smmu0_write(eth, blk << 7, data, ZX279133_SMMU0_WORDS,
				    ZX279133_SMMU0_CMD_WRITE);
}

int zx279133_fast_ikey_read(struct zx279133_eth *eth, u32 index, u32 *data)
{
	u32 blk;

	if (!data || index >= 4096)
		return -EINVAL;
	blk = zx279133_eram_post_qmg_block(eth, ZX279133_FAST_IKEY_BASE_BLOCK) +
	      index;
	return zx279133_smmu0_read(eth, blk << 7, data, ZX279133_SMMU0_WORDS,
				   ZX279133_SMMU0_CMD_READ);
}

static int zx279133_fast_stat_counter_read(struct zx279133_eth *eth,
					   u32 index, u64 *counter)
{
	u32 data[ZX279133_SMMU0_WORDS];
	int ret;

	/* A 64-bit SDT read returns the selected entry in words 2 and 3. */
	ret = zx279133_smmu0_read(eth,
				  (ZX279133_FAST_STAT_BASE_BLOCK << 7) +
				  index * ZX279133_FAST_STAT_ENTRY_STRIDE,
				  data, ARRAY_SIZE(data),
				  ZX279133_SMMU0_CMD_READ64);
	if (ret)
		return ret;
	*counter = (u64)data[3] << 32 | data[2];

	return 0;
}

int zx279133_fast_stats_read(struct zx279133_eth *eth, u16 flow_id,
			     u64 *packets, u64 *bytes)
{
	int ret;

	if (flow_id >= ZX279133_FAST_STAT_DEPTH)
		return -EINVAL;
	ret = zx279133_fast_stat_counter_read(eth, 2 * flow_id, packets);
	if (ret)
		return ret;

	return zx279133_fast_stat_counter_read(eth, 2 * flow_id + 1, bytes);
}

int zx279133_fast_age_read_clear(struct zx279133_eth *eth, u32 age,
				 bool *used)
{
	u32 data[ZX279133_SMMU0_WORDS];
	bool first, paused;
	int ret;

	if (age >= ZX279133_SE_AGE_HW_DEPTH)
		return -EINVAL;
	/* Preserve both vendor READ_CLEARs in one serialized clock window. */
	mutex_lock(&eth->np_ind_lock);
	paused = zx279133_smmu0_clock_pause(eth);
	ret = __zx279133_smmu0_read_active(eth, age, data, ARRAY_SIZE(data),
				  ZX279133_SMMU0_CMD_READ_CLEAR);
	if (ret)
		goto out;
	first = data[3] >> 31;
	ret = __zx279133_smmu0_read_active(eth, age, data, ARRAY_SIZE(data),
				  ZX279133_SMMU0_CMD_READ_CLEAR);
	if (ret)
		goto out;
	*used = first || data[3] >> 31;

out:
	zx279133_smmu0_clock_resume(eth, paused);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_vlan_runtime_prepare(struct zx279133_eth *eth)
{
	u32 vlan_base = zx279133_eram_pre_qmg_block(eth,
						    ZX279133_VLAN_ERAM_BASE_BLOCK);
	u16 vid;
	int ret;

	/*
	 * On ZX279132, ERAM SDT0 (blocks 4096..8191) is not zeroed by hardware
	 * or U-Boot; clear stale VID 1..4095 rows so br-lan PVID/VLAN admission
	 * does not fail with -EBUSY on stale non-zero ERAM rows.
	 */
	if (eth->is_zx279132) {
		static const u32 zero_row[ZX279133_SMMU0_WORDS] = { 0, 0, 0, 0 };
		bool paused;

		mutex_lock(&eth->np_ind_lock);
		paused = zx279133_smmu0_clock_pause(eth);
		ret = 0;
		for (vid = 1; vid < 4096; vid++) {
			ret = __zx279133_smmu0_write(eth,
						     (vlan_base + vid) << 7,
						     zero_row,
						     ZX279133_SMMU0_WORDS,
						     ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				break;
		}
		zx279133_smmu0_clock_resume(eth, paused);
		mutex_unlock(&eth->np_ind_lock);
		if (ret)
			return ret;
	}

	/* SDT0 is a 4096-entry, 128-bit VLAN action table. Apply the board-proven
	 * port policy to VID 0 and, on DSA-switched boards, to VIDs 59..62.
	 */
	ret = zx279133_smmu0_write(eth,
				  vlan_base << 7,
				  zx279133_vlan0_entry,
				  ARRAY_SIZE(zx279133_vlan0_entry),
				  ZX279133_SMMU0_CMD_WRITE);
	if (ret || eth->multi_port_mode)
		return ret;

	for (vid = ZX279133_LAN_TRANSPORT_VID_MIN;
	     vid <= ZX279133_LAN_TRANSPORT_VID_MAX; vid++) {
		ret = zx279133_smmu0_write(eth,
					  (vlan_base << 7) + vid * 128,
					  zx279133_vlan0_entry,
					  ARRAY_SIZE(zx279133_vlan0_entry),
					  ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	}

	return 0;
}

static int zx279133_np_ppu_init_tail(struct zx279133_eth *eth)
{
	/*
	 * Full-application runtime image from global_table_print() and a
	 * byte-exact factory SMMU0 capture. Besides the 1996-byte L2 MTU it
	 * selects switch UNI5/memory 6 as the external WAN input.
	 */
	/*
	 * se_smmu0_write() maps data[0..3] to WDATA0..3.  RDATA is exposed
	 * in reverse order from WDATA.  global_mf_cnt is the low nibble of
	 * data[0].
	 */
	u32 data[4] = { 0x04500600, 0x01f30036, 0, 0x40905400 };
	u32 reg;
	int ret, i;

	{
		u8 *bytes = (u8 *)data;

		if (eth->multi_port_mode) {
			u8 active = zx279133_multi_active_wan_port(eth);
			u8 sdt_wan = (active == ZX279133_WAN_PORT_NONE) ? 0x3fU :
				     (zx279133_is_pon_hw_port(eth, active) ?
				      (READ_ONCE(pon_sdt_wan_port) & 0x3fU) :
				      ((eth->zx201_tagging &&
					active == eth->primary_hw_port) ?
				       ZX279133_ZX201_UNI_PORT :
				       (active & 0x3fU)));

			data[0] = (u32)sdt_wan << 8;
			if (eth->zx201_tagging)
				data[0] |= (2U << 26) | ((u32)eth->primary_hw_port << 20);
			if (!zx279133_qos_enabled())
				data[3] &= ~BIT(26);
		}
		/*
		 * Keep hardware pure-TCP-ACK up/dn queue override [5:0] at Q0
		 * (mcode_intel.bin PC 346 & PC 923) across ALL boards so flat-Q0
		 * mode never leaks pure ACKs into Q6, and sync SDT1 QoS gates.
		 */
		data[1] &= ~GENMASK(5, 0);
		if (zx279133_qos_enabled()) {
			bytes[14] |= 0x04U;
			bytes[15] |= 0x10U;
		} else {
			bytes[14] &= ~0x04U;
			bytes[15] &= ~0x10U;
		}
	}

	/* ppu_cluster_set_ikey_rsp_fifo_afull_cfg(0): PPS 0x9043c [4:0]. */
	reg = readl(eth->pps_base + 0x9043c);
	writel(reg & ~0x1f, eth->pps_base + 0x9043c);

	/* SE ERAM sdt 1, entry 0, block 16384 (133) / 8192 (132). */
	ret = zx279133_smmu0_write(eth,
				   zx279133_eram_pre_qmg_block(eth, ZX279133_GLOBAL_ERAM_BASE_BLOCK) << 7,
				   data, 4, ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;

	/*
	 * The vendor cspd runtime WANID image uses a 1996-byte L3 limit.
	 * Keep that vendor-compatible CPU-WAN limit; it is not a 9K datapath
	 * configuration. WANIDs 0 and 1 still carry the two CPU MACs.
	 */
	for (i = 0; i < ZX279133_WANID_COUNT; i++) {
		u32 wblk = zx279133_eram_pre_qmg_block(eth, ZX279133_WANID_BASE_BLOCK) + i;

		ret = zx279133_smmu0_read(eth, wblk << 7, data, 4,
					  ZX279133_SMMU0_CMD_READ);
		if (ret)
			return ret;
		data[0] = (data[0] & ~GENMASK(15, 0)) |
			  ZX279133_WANID_L3_MTU;
		ret = zx279133_smmu0_write(eth, wblk << 7, data, 4,
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	}
	ret = zx279133_program_wanid_cpu_mac(eth, eth->ndev->dev_addr);
	if (ret)
		return ret;

	/* Runtime P2P flow dispatch and packet-type detail used by the ME. */
	zx279133_ppu_cluster_runtime_prepare(eth);

	return 0;
}

static int zx279133_mf_eram_entry_write(struct zx279133_eth *eth, u32 mem_id,
					const u32 *data)
{
	u32 addr_ind = (mem_id +
			zx279133_eram_pre_qmg_block(eth, ZX279133_MF_ERAM_BASE_BLOCK)) << 7;
	u32 rd[ZX279133_SMMU0_WORDS];
	int ret;

	ret = zx279133_smmu0_write(eth, addr_ind, data,
				   ZX279133_SMMU0_WORDS,
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;

	/* Preserve the write/readback failure check without production noise. */
	ret = zx279133_smmu0_read(eth, addr_ind, rd, ZX279133_SMMU0_WORDS,
				  ZX279133_SMMU0_CMD_READ);
	if (ret) {
		dev_err(eth->dev, "MF ERAM readback failed: %d\n", ret);
		return ret;
	}
	dev_dbg(eth->dev,
		"MF ERAM mem %u ind 0x%x read %08x %08x %08x %08x\n",
		mem_id, addr_ind, rd[0], rd[1], rd[2], rd[3]);

	return 0;
}

static int zx279133_mf_eram_attr_set(struct zx279133_eth *eth, u32 mem_id,
				     u32 attr)
{
	u32 data[ZX279133_SMMU0_WORDS];
	u32 addr_ind = (mem_id +
			zx279133_eram_pre_qmg_block(eth, ZX279133_MF_ERAM_BASE_BLOCK)) << 7;
	int ret;

	ret = zx279133_smmu0_read(eth, addr_ind, data, ARRAY_SIZE(data),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	data[3] = attr;

	return zx279133_mf_eram_entry_write(eth, mem_id, data);
}

static int zx279133_mf_port_attr_set(struct zx279133_eth *eth, u32 mem_id,
				     u32 companion, u32 bit)
{
	u32 attr;
	int ret;

	ret = zx279133_spa_indirect_read(eth, mem_id, 19, &attr);
	if (ret)
		return ret;
	attr |= bit;
	ret = zx279133_spa_indirect_write(eth, mem_id, 19, attr);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, companion, 19, attr);
	if (ret)
		return ret;
	return zx279133_mf_eram_attr_set(eth, mem_id, attr);
}

static int zx279133_mf_port_ppuinit(struct zx279133_eth *eth)
{
	unsigned int mem_id;
	int ret;

	ret = zx279133_mf_port_attr_set(eth, 0, 14, BIT(17) | BIT(18));
	if (ret)
		return ret;

	for (mem_id = 1; mem_id <= 5; mem_id++) {
		ret = zx279133_mf_port_attr_set(eth, mem_id,
						mem_id == 5 ? 10 : mem_id,
						BIT(18));
		if (ret)
			return ret;
	}
	if (eth->multi_port_mode && eth->primary_hw_port == 6) {
		ret = zx279133_mf_port_attr_set(eth, 6, 12, BIT(18));
		if (ret)
			return ret;
	}

	/* CPU-originated IDM frames enter the PPU through logical port 15. */
	ret = zx279133_mf_port_attr_set(eth, 15, 15, BIT(18));
	if (ret)
		return ret;

	return 0;
}

/*
 * WAN port bring-up recovered from np.ko tm_sw_lan_up_pon_set(): when the
 * switch-side WAN port (5, PPU memory id 6) comes up the vendor driver
 * copies the CPU port's SPA start-PC attribute tables (1/3/4 at memory
 * address 0), flags the port as the WAN port in the SPA attribute table
 * and the MF extension table, installs the WAN port's 128-entry PRO table
 * (SE ERAM table 4, 16-bit entries), and enables the LAN-up port in the
 * NPPT globals. The CPU-originated frames then carry port 6.
 */
static int zx279133_mf_port_startpc_copy(struct zx279133_eth *eth,
					 u32 dst_mem, u32 src_mem)
{
	u32 src, dst;
	int ret;

	ret = zx279133_spa_indirect_read(eth, src_mem, 0, &src);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_read(eth, dst_mem, 0, &dst);
	if (ret)
		return ret;
	dst = (dst & ~GENMASK(23, 0)) | (src & GENMASK(23, 0));

	return zx279133_spa_indirect_write(eth, dst_mem, 0, dst);
}

#define ZX279133_PRO_ERAM_BASE_BLOCK	21266
#define ZX279133_PRO_BLOCKS_PER_PORT	16
#define ZX279133_LAN_INGRESS_PPU_PORT	0
#define ZX279133_LAN_PPU_PORT		5
#define ZX279133_WAN_PPU_PORT		6
#define ZX279133_LAN_COMPANION_PORT	10
/* PC 10 uses the transport VID of a LAN port as its logical PPU port. */
#define ZX279133_LAN_VPORT_FIRST	ZX279133_LAN_TRANSPORT_VID_MIN
#define ZX279133_LAN_VPORT_LAST		ZX279133_LAN_TRANSPORT_VID_MAX

static const u32 zx279133_wan_proto_table[ZX279133_PRO_BLOCKS_PER_PORT]
					     [ZX279133_SMMU0_WORDS] = {
	{ 0x7c3c7c3c, 0x30307c3c, 0x70303030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307434 },
	{ 0x74347030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70303030, 0x30303030 },
	{ 0x30307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x78387838, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x30307030 },
	{ 0x2c2c7030, 0x2c2c6022, 0x70302c2c, 0x6c2c6c2c },
	{ 0x70307030, 0x70307030, 0x70306030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x6c2c6c2c, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
	{ 0x70307030, 0x70307030, 0x70307030, 0x70307030 },
};

static const u32 zx279133_lan_proto_table[ZX279133_PRO_BLOCKS_PER_PORT]
					     [ZX279133_SMMU0_WORDS] = {
	{ 0x40024002, 0x14144002, 0x58181818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185010 },
	{ 0x50105818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58181818, 0x18181818 },
	{ 0x18185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x18185818 },
	{ 0x08085818, 0x48084002, 0x58180808, 0x48084808 },
	{ 0x54145414, 0x58185414, 0x58184014, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x48084808, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
	{ 0x58185818, 0x58185818, 0x58185818, 0x58185818 },
};

static int
zx279133_proto_table_write(struct zx279133_eth *eth, u32 port,
			   const u32 table[][ZX279133_SMMU0_WORDS])
{
	u32 block = zx279133_eram_post_qmg_block(eth, ZX279133_PRO_ERAM_BASE_BLOCK) +
		    port * ZX279133_PRO_BLOCKS_PER_PORT;
	int i;
	int ret;

	for (i = 0; i < ZX279133_PRO_BLOCKS_PER_PORT; i++) {
		ret = zx279133_smmu0_write(eth, (block + i) << 7,
					   table[i],
					   ZX279133_SMMU0_WORDS,
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	}

	return 0;
}

int zx279133_spa_pkt_type_runtime(struct zx279133_eth *eth)
{
	static const u16 idx[] = { 0, 1, 128, 129 };
	static const u16 omci_idx[] = { 256, 257, 384, 385 };
	int i;

	for (i = 0; i < ARRAY_SIZE(idx); i++) {
		int ret = zx279133_spa_indirect_write(eth, 0x40, idx[i],
						      0x00f7c000);

		if (ret)
			return ret;
	}

	/*
	 * Ported from SG351 OEM mcode_133.bin (CRC32 0xf2fa4853, v0x10108):
	 *  - PKT_TYPE[0, 1, 128, 129] (BIT(8)=0) handles CPU IDM TX (both
	 *    Ethernet TX and bare upstream OMCI TX via PC 0 -> PC 1916 ->
	 *    PC 1937 -> PC 2008..2020 on mcode_intel.bin).
	 *  - PKT_TYPE[256, 257, 384, 385] (BIT(8)=1) is the downstream PON
	 *    OMCI RX entry (SG351 PC 3974 -> PC 4170..4210 -> CPU IDM RX Q7).
	 * mcode_intel.bin leaves {256, 257, 384, 385} zeroed because SR1010
	 * has no PON; route them directly via 14-bit SPA PKT_TYPE[13:0] to our
	 * Zone E1 downstream OMCI RX trampoline at PC 8944 (0x00f7e2f0).
	 */
	if (eth->multi_port_mode && eth->has_pon_port) {
		u32 omci_entry = 0x00f7c000U |
				 (ZX279133_PPU_SG351_OMCI_RX_PC & 0x3fffU);

		for (i = 0; i < ARRAY_SIZE(omci_idx); i++) {
			int ret = zx279133_spa_indirect_write(eth, 0x40,
							      omci_idx[i],
							      omci_entry);

			if (ret)
				return ret;
		}
	}

	return 0;
}

/*
 * The logical LAN ports of PC 10. Their protocol actions are those of the
 * LAN port, except that reasons 30 and 33 (frames for the router itself)
 * also select a packet-rate limit set, and their MF extension entries carry
 * the per-port user-defined areas the factory driver copies from its SPA
 * attributes (words 1..3 = attributes 69..71).
 */
static const u32 zx279133_lan_vport_mf[][ZX279133_SMMU0_WORDS] = {
	{ 0, 0x2f235600, 0x00000a38, 0x1c8c2800 },	/* VID 59, lan4 */
	{ 0, 0x2fc36000, 0x00000a60, 0x1c8c2800 },	/* VID 60, lan3 */
	{ 0, 0x30636a00, 0x00000a88, 0x1c8c2800 },	/* VID 61, lan2 */
	{ 0, 0x31037400, 0x00000ab0, 0x1c8c2800 },	/* VID 62, lan1 */
};

/* SDT 6: one entry per logical port; bit 31 of word 3 marks a LAN port. */
#define ZX279133_PORT_TYPE_ERAM_BASE_BLOCK	23026
#define ZX279133_PORT_TYPE_LAN			BIT(31)
/*
 * MF extension word 3 of a WAN-type logical port, as the factory system sets
 * it for VID 59 (lan4) when that port becomes its "WAN2": 0x1c8c2800 turns
 * into 0x148e2000, the kind of value of the WAN port itself (0x148e0000).
 * Measured for VID 59 only; the same flip for 60..62 is an inference.
 */
#define ZX279133_LAN_VPORT_MF_WAN_FLIP		0x08020800

/*
 * Make a logical LAN port LAN-type or WAN-type. The factory system turns a
 * LAN port into a second WAN this way: it gives the port the protocol
 * actions of the WAN port, flips its MF extension entry to the WAN kind and
 * clears its LAN mark in SDT 6. Frames from it then take the WAN path of the
 * PPU: the PPPoE header is removed on the way in and added on the way out,
 * neither of which a LAN-type port does.
 */
static int zx279133_lan_vport_mode_write(struct zx279133_eth *eth, u16 vport,
					 bool wan)
{
	u32 table[ZX279133_PRO_BLOCKS_PER_PORT][ZX279133_SMMU0_WORDS];
	u32 addr = (zx279133_eram_post_qmg_block(eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) +
		    vport) << 7;
	u32 mf[ZX279133_SMMU0_WORDS], type[ZX279133_SMMU0_WORDS];
	int ret;

	memcpy(table, wan ? zx279133_wan_proto_table : zx279133_lan_proto_table,
	       sizeof(table));
	/*
	 * Reasons 30 and 33 (frames for the router itself) also select a
	 * packet-rate limit set. Reason r is half r % 2 of word (r % 8) / 2
	 * of block r / 8.
	 */
	table[30 / 8][(30 % 8) / 2] |= BIT(1);
	table[33 / 8][(33 % 8) / 2] |= BIT(17);
	ret = zx279133_proto_table_write(eth, vport, table);
	if (ret)
		return ret;

	memcpy(mf, zx279133_lan_vport_mf[vport - ZX279133_LAN_VPORT_FIRST],
	       sizeof(mf));
	if (wan) {
		mf[3] ^= ZX279133_LAN_VPORT_MF_WAN_FLIP;
		mf[2] |= BIT(0);
	}
	ret = zx279133_mf_eram_entry_write(eth, vport, mf);
	if (ret)
		return ret;

	ret = zx279133_smmu0_read(eth, addr, type, ARRAY_SIZE(type),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	if (wan)
		type[3] &= ~ZX279133_PORT_TYPE_LAN;
	else
		type[3] |= ZX279133_PORT_TYPE_LAN;

	return zx279133_smmu0_write(eth, addr, type, ARRAY_SIZE(type),
				    ZX279133_SMMU0_CMD_WRITE);
}

static int zx279133_lan_vport_bringup(struct zx279133_eth *eth)
{
	unsigned int port;
	bool wan;
	int ret;

	for (port = ZX279133_LAN_VPORT_FIRST; port <= ZX279133_LAN_VPORT_LAST;
	     port++) {
		wan = test_bit(port - ZX279133_LAN_VPORT_FIRST,
			       &eth->lan_wan_vports);
		ret = zx279133_lan_vport_mode_write(eth, port, wan);
		if (ret)
			return ret;
	}

	return 0;
}

/*
 * Switch one LAN port between LAN-type and WAN-type. Its offloaded flows were
 * built for the old type, so they all go; nf_flow_table offers them again.
 */
int zx279133_lan_vport_wan_set(struct zx279133_eth *eth, u16 vport, bool wan)
{
	unsigned int bit = vport - ZX279133_LAN_VPORT_FIRST;
	int ret = 0;

	if (eth->multi_port_mode)
		return -EOPNOTSUPP;
	if (vport < ZX279133_LAN_VPORT_FIRST || vport > ZX279133_LAN_VPORT_LAST)
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	if (test_bit(bit, &eth->lan_wan_vports) == wan)
		goto out_unlock;
	/* Rules contain the old port role. Do not change it on failed deletion. */
	ret = zx279133_flow_offload_reset(eth);
	if (ret)
		goto out_unlock;
	if (eth->hardware_prepared) {
		ret = zx279133_lan_vport_mode_write(eth, vport, wan);
		if (ret)
			goto out_unlock;
	}
	if (wan)
		set_bit(bit, &eth->lan_wan_vports);
	else
		clear_bit(bit, &eth->lan_wan_vports);
	zx279133_tun_schedule_refresh(eth);
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

bool zx279133_multi_hw_port_present(const struct zx279133_eth *eth, u8 hw_port)
{
	int p;

	if (!eth || !eth->multi_port_mode)
		return false;
	if (hw_port == eth->primary_hw_port)
		return !!eth->ndev;
	if (hw_port == 0 || (hw_port == 6 && eth->primary_hw_port != 6))
		return eth->has_pon_port;
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) &&
		    eth->phys_ports[p].hw_port == hw_port)
			return true;
	}
	return false;
}
EXPORT_SYMBOL_GPL(zx279133_multi_hw_port_present);

static bool zx279133_multi_eth_port_link_up(const struct zx279133_eth *eth,
					    u8 hw_port)
{
	int p;

	if (hw_port == eth->primary_hw_port)
		return READ_ONCE(eth->primary_link_up) ||
		       (eth->ndev && netif_carrier_ok(eth->ndev));

	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		if (READ_ONCE(eth->phys_ports[p].ndev) &&
		    eth->phys_ports[p].hw_port == hw_port)
			return eth->phys_ports[p].link_up;
	}
	return false;
}

static bool zx279133_multi_eth_port_bridged(const struct zx279133_eth *eth,
					    u8 hw_port)
{
	int p;

	if (hw_port == eth->primary_hw_port)
		return eth->ndev && netif_is_bridge_port(eth->ndev);

	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		struct net_device *ndev = READ_ONCE(eth->phys_ports[p].ndev);

		if (ndev && eth->phys_ports[p].hw_port == hw_port)
			return netif_is_bridge_port(ndev);
	}
	return false;
}

static bool zx279133_multi_pon_port_link_up(const struct zx279133_eth *eth)
{
	struct net_device *pon;
	bool up;

	if (!eth->has_pon_port)
		return false;

	rcu_read_lock();
	pon = READ_ONCE(eth->pon_ndev);
	if (pon)
		/* Keep PON primary while ADMIN UP (O1..O5) to protect ranging */
		up = netif_running(pon);
	else
		up = true;
	rcu_read_unlock();
	return up;
}

u8 zx279133_multi_active_wan_port(const struct zx279133_eth *eth)
{
	static const u8 eth_ports[] = { 6, 5, 4, 3, 2, 1 };
	u8 pon_port = zx279133_pon_hw_port(eth);
	unsigned long wan_mask;
	unsigned int i;

	wan_mask = READ_ONCE(eth->multi_wan_ports);
	if (eth->has_pon_port) {
		/*
		 * Keep PON as the primary USCH/UOPC WAN port when any pure-L2
		 * PON optical bridge (zfp-l2b) is active, when no Ethernet L3 WAN
		 * is configured, or while PON is configured as an L3 WAN and
		 * ADMIN UP (protecting O1..O4 ranging from Ethernet preemption).
		 *
		 * Yield global WAN to Ethernet only when PON is not in wan_mask
		 * or explicitly ADMIN DOWN (Ethernet WAN egress uses SSCH).
		 */
		if (READ_ONCE(eth->l2br_pon_active_count) > 0 ||
		    !(wan_mask & ~BIT(pon_port)) ||
		    ((wan_mask & BIT(pon_port)) &&
		     zx279133_multi_pon_port_link_up(eth)))
			return pon_port;
	}

	for (i = 0; i < ARRAY_SIZE(eth_ports); i++) {
		u8 p = eth_ports[i];

		if (eth->has_pon_port && p == pon_port)
			continue;
		if ((wan_mask & BIT(p)) &&
		    zx279133_multi_hw_port_present(eth, p) &&
		    zx279133_multi_eth_port_link_up(eth, p))
			return p;
	}

	if (eth->has_pon_port && (wan_mask & BIT(pon_port)))
		return pon_port;

	for (i = 0; i < ARRAY_SIZE(eth_ports); i++) {
		u8 p = eth_ports[i];

		if (eth->has_pon_port && p == pon_port)
			continue;
		if ((wan_mask & BIT(p)) &&
		    zx279133_multi_hw_port_present(eth, p))
			return p;
	}

	return eth->has_pon_port ? pon_port : ZX279133_WAN_PORT_NONE;
}

int zx279133_np_set_global_wan_port(struct zx279133_eth *eth, u8 hw_port)
{
	bool no_wan;
	bool is_pon_wan;
	u8 sdt_wan;
	u8 down_port;
	u32 data[4];
	u32 reg;
	int ret;

	no_wan = (hw_port == ZX279133_WAN_PORT_NONE);
	is_pon_wan = !no_wan && zx279133_is_pon_hw_port(eth, hw_port);
	sdt_wan = no_wan ? 0x3fU :
		  (is_pon_wan ? (READ_ONCE(pon_sdt_wan_port) & 0x3fU) :
		   (hw_port & 0x3fU));
	down_port = no_wan ? 0x3fU :
		    (is_pon_wan ? 0U : (hw_port & 0x3fU));

	/*
	 * Read-modify-write SDT 1 (block 16384), clearing SR1010's external
	 * switch inlink_mode [29:26] + inlink_port [25:20], updating m_wanport0
	 * [13:8], clamping pure-TCP-ACK up/dn queues [5:0] to Q0 (PC 346/923),
	 * and keeping QoS / MAC-policer gates off in flat Q0 mode.
	 */
	ret = zx279133_smmu0_read(eth,
				  zx279133_eram_pre_qmg_block(eth, ZX279133_GLOBAL_ERAM_BASE_BLOCK) << 7,
				  data, 4, ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	if (eth->zx201_tagging && !no_wan && !is_pon_wan &&
	    hw_port == eth->primary_hw_port)
		sdt_wan = ZX279133_ZX201_UNI_PORT;
	data[0] &= ~(GENMASK(29, 20) | GENMASK(13, 8));
	data[0] |= (u32)sdt_wan << 8;
	if (eth->zx201_tagging)
		data[0] |= (2U << 26) | ((u32)eth->primary_hw_port << 20);
	data[1] &= ~GENMASK(5, 0);
	{
		u8 *bytes = (u8 *)data;

		if (zx279133_qos_enabled()) {
			bytes[14] |= 0x04U;
			bytes[15] |= 0x10U;
		} else {
			bytes[14] &= ~0x04U;
			bytes[15] &= ~0x10U;
		}
	}

	reg = readl(eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	writel((reg & ~(GENMASK(11, 6) | BIT(27))) | ((u32)down_port << 6),
	       eth->base + ZX279133_SPA_IPV6_CRC_MODE);

	/*
	 * Vendor np_133.ko:zte_api_sw_lan_up_set (0x121fc4) &
	 * nppt_glb_lan_up_port_set (0x57b20, .rodata = {1,1,1,1,1,1,0}):
	 *  - Ethernet UNI ports (SMAC0..3 = hw_port 1..4, XMAC0 = hw_port 5)
	 *    pass w22 = chip_port - 1 (0..4) to nppt_glb_lan_up_port_set(),
	 *    requiring BIT(8) (0x100) + BIT(3) (lan_up_en) in 0x19000010.
	 *  - When PON (hw_port == 6) or no WAN port is active, lan_up_en = 0.
	 */
	reg = readl(eth->base + 0x10);
	reg &= ~(0x107U | BIT(3));
	if (!eth->is_zx279132) {
		reg &= ~ZX279133_GLB_OAM_MASK;
		reg |= ZX279133_GLB_OAM_SG351_VALUE;
	}
	if (!no_wan && !is_pon_wan &&
	    ((hw_port >= 1 && hw_port <= 5) ||
	     (hw_port == 6 && eth->primary_hw_port == 6))) {
		u8 up_idx = READ_ONCE(lan_up_port_zero_based) ?
			    (hw_port - 1U) : hw_port;

		reg |= 0x100U | (up_idx & 0x7U) | BIT(3);
	}
	writel(reg, eth->base + 0x10);

	ret = zx279133_uopc_apply_wan_mode(eth,
					   is_pon_wan ||
					   READ_ONCE(eth->l2br_pon_active_count) > 0 ||
					   (eth->has_pon_port && no_wan));
	if (ret)
		return ret;

	ret = zx279133_smmu0_write(eth,
				   zx279133_eram_pre_qmg_block(eth, ZX279133_GLOBAL_ERAM_BASE_BLOCK) << 7,
				   data, 4, ZX279133_SMMU0_CMD_WRITE);
	if (!ret)
		WRITE_ONCE(eth->active_global_wan_port, hw_port);
	return ret;
}
EXPORT_SYMBOL_GPL(zx279133_np_set_global_wan_port);

void zx279133_np_set_pon_mode(struct zx279133_eth *eth, u8 pon_mode)
{
	bool is_epon = (pon_mode == 0 || pon_mode == 1 || pon_mode == 4);
	bool changed;

	if (!eth)
		return;
	lockdep_assert_held(&eth->datapath_lock);
	changed = READ_ONCE(eth->pon_mode) != pon_mode;
	if (!changed && !is_epon)
		return;
	WRITE_ONCE(eth->pon_mode, pon_mode);
	if (eth->multi_port_mode && eth->hardware_prepared) {
		u8 active_wan = READ_ONCE(eth->active_global_wan_port);

		if (is_epon) {
			u32 jlen = readl(eth->base + 0x20078);
			u32 jen = readl(eth->base + 0x2007c);

			/*
			 * OEM np.ko (both ZX279133 f7005mv3 and ZX279132 g7615-ct):
			 * spa_pon_static_llid_set(0..3) and tm_jumbo_init()
			 * RED PON jumbo (0x20078/0x2007c) + 10G US FEC overhead (0x20080).
			 */
			writel(0x00010000U, eth->base + 0x08068);
			writel(0x00030002U, eth->base + 0x0806c);
			writel((jlen & ~0x3fffU) | 2001U, eth->base + 0x20078);
			writel(jen | BIT(0), eth->base + 0x2007c);
			/*
			 * Only 10G-EPON Sym (mode 4) enables 10G US FEC at cold init;
			 * 10G-EPON Asym (mode 1) & 1G-EPON (mode 0) start with 0x20080=0
			 * matching OEM xemac_init and toggle via CTC OAM epon_set_fec().
			 */
			writel((pon_mode == 4) ? 1U : 0U,
			       eth->base + 0x20080);
		} else {
			u32 jen = readl(eth->base + 0x2007c);

			writel(jen & ~BIT(0), eth->base + 0x2007c);
			writel(0U, eth->base + 0x20080);
		}

		if (changed || (is_epon && !eth->usch_epon_layout) ||
		    ((pon_mode == 0 || pon_mode == 1) &&
		     !READ_ONCE(eth->epon_1g_cap_applied))) {
			if (zx279133_is_pon_hw_port(eth, active_wan) ||
			    READ_ONCE(eth->l2br_pon_active_count) > 0 ||
			    (eth->has_pon_port &&
			     active_wan == ZX279133_WAN_PORT_NONE))
				zx279133_uopc_apply_wan_mode(eth, true);
			else if (eth->has_pon_port && eth->usch_prepared)
				(void)zx279133_native_usch_sync_tcont0(
					eth, is_epon);
			zx279133_qos_sync_pon_mode(eth);
		}
	}
}
EXPORT_SYMBOL_GPL(zx279133_np_set_pon_mode);

/*
 * Program per-port WAN vs LAN PPU role on direct SG351 ports matching
 * mcode_intel.bin np.ko:tm_port_wanpara_set() @ 0xe61f8 and
 * mf_port_iswanport_set() @ 0xad254:
 *  - Protocol table: wan_proto_table (WAN) vs lan_proto_table + self rate-limit
 *  - SPA attr 19 & MF ERAM word 3: BIT(17) (iswanport) = 1 (0x148e0000) vs
 *    0 (0x148c0000), mirrored to SPA mem 10 (port 5) and mem 14 (port 0)
 *  - SDT 6 word 3: 0 (WAN) vs ZX279133_PORT_TYPE_LAN (BIT(31), LAN)
 */
static int zx279133_direct_port_mode_write(struct zx279133_eth *eth,
					   u32 hw_port, bool wan)
{
	u32 table[ZX279133_PRO_BLOCKS_PER_PORT][ZX279133_SMMU0_WORDS];
	bool comp_phys = eth->zx201_tagging && hw_port == eth->primary_hw_port;
	u32 attr19 = wan ? 0x148e0000U : 0x148c0000U;
	u32 attr19_phys = comp_phys ? (attr19 | BIT(13)) : attr19;
	u32 mf_entry[ZX279133_SMMU0_WORDS] = {
		0, 0x0e014400, 0x000001f1, attr19_phys,
	};
	u32 sdt6_entry[ZX279133_SMMU0_WORDS] = {
		0x00000040, 0, 0, wan ? 0U : ZX279133_PORT_TYPE_LAN,
	};
	bool is_eth = (hw_port >= 1 && hw_port <= 5) ||
		      (hw_port == 6 && eth->primary_hw_port == 6);
	int ret;

	memcpy(table, wan ? zx279133_wan_proto_table : zx279133_lan_proto_table,
	       sizeof(table));
	if (is_eth) {
		table[30 / 8][(30 % 8) / 2] |= BIT(1);
		table[33 / 8][(33 % 8) / 2] |= BIT(17);
	}
	ret = zx279133_proto_table_write(eth, hw_port, table);
	if (ret)
		return ret;

	ret = zx279133_spa_indirect_write(eth, hw_port, 19, attr19_phys);
	if (ret)
		return ret;
	if (hw_port == 5 || (hw_port == 6 && eth->primary_hw_port == 6)) {
		/*
		 * XMAC0 (hw_port 5 -> companion SPA mem[10]) and ZX279132 XMAC1
		 * (hw_port 6 -> companion SPA mem[12]) TCP SYN/FIN/RST frames
		 * enter companion SPA mem via SPA_IPV6_CRC_MODE tcp_ctrl_mask=7.
		 * Route companion addr 0 via 14-bit SPA PORT_FLOW[14:1] to Zone E1
		 * PC 8936 (0x00c045d1: attr4=6, flow=0, start_pc=8936, vld=1), where
		 * PC 8938 stamps primary_hw_port (5 or 6) before jumping to PC 561!
		 */
		static const struct {
			u8 word;
			u32 val;
		} comp_cfg[] = {
			{ 0, 0x00c00000U |
			     ((ZX279133_PPU_SG351_XMAC0_CTRL_PC & 0x3fffU) << 1) |
			     BIT(0) },
			{ 1, 0x0000088eU },
			{ 10, 0x01f4000cU },
			{ 13, 0x00008008U },
			{ 17, 0x0e014400U },
			{ 18, 0x000001f1U },
		};
		u32 comp_mem = (hw_port == 5) ?
			       ZX279133_LAN_COMPANION_PORT : 12U;
		unsigned int k;

		ret = zx279133_proto_table_write(eth, comp_mem, table);
		if (ret)
			return ret;
		for (k = 0; k < ARRAY_SIZE(comp_cfg); k++) {
			u32 cval = comp_cfg[k].val;

			if (comp_phys && comp_cfg[k].word == 13)
				cval |= 6U << 6;
			ret = zx279133_spa_indirect_write(eth, comp_mem,
							  comp_cfg[k].word, cval);
			if (ret)
				return ret;
		}
		ret = zx279133_spa_indirect_write(eth, comp_mem, 19, attr19_phys);
		if (ret)
			return ret;
		ret = zx279133_mf_eram_entry_write(eth, comp_mem, mf_entry);
		if (ret)
			return ret;
		ret = zx279133_smmu0_write(eth,
					   (zx279133_eram_post_qmg_block(eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) +
					    comp_mem) << 7,
					   sdt6_entry, ARRAY_SIZE(sdt6_entry),
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	} else if (hw_port == 0) {
		static const struct {
			u8 word;
			u32 val;
		} mem14_cfg[] = {
			{ 0, 0x00c00459U },
			{ 1, 0x0000088eU },
			{ 10, 0x01f4000cU },
			{ 13, 0x00008008U },
			{ 17, 0x0e014400U },
			{ 18, 0x000001f1U },
		};
		unsigned int k;

		ret = zx279133_proto_table_write(eth, 14, table);
		if (ret)
			return ret;
		for (k = 0; k < ARRAY_SIZE(mem14_cfg); k++) {
			ret = zx279133_spa_indirect_write(eth, 14,
							  mem14_cfg[k].word,
							  mem14_cfg[k].val);
			if (ret)
				return ret;
		}
		ret = zx279133_spa_indirect_write(eth, 14, 19, attr19);
		if (ret)
			return ret;
		ret = zx279133_mf_eram_entry_write(eth, 14, mf_entry);
		if (ret)
			return ret;
		ret = zx279133_smmu0_write(eth,
					   (zx279133_eram_post_qmg_block(eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) +
					    14) << 7,
					   sdt6_entry, ARRAY_SIZE(sdt6_entry),
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	}

	ret = zx279133_mf_eram_entry_write(eth, hw_port, mf_entry);
	if (ret)
		return ret;

	ret = zx279133_smmu0_write(eth,
				   (zx279133_eram_post_qmg_block(eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) +
				    hw_port) << 7,
				   sdt6_entry, ARRAY_SIZE(sdt6_entry),
				   ZX279133_SMMU0_CMD_WRITE);
	if (!ret && comp_phys) {
		u32 uni_mf[ZX279133_SMMU0_WORDS] = {
			0, 0x0e014400, 0x000001f1, attr19,
		};

		ret = zx279133_proto_table_write(eth, ZX279133_ZX201_UNI_PORT,
						 table);
		if (!ret)
			ret = zx279133_spa_indirect_write(eth,
				ZX279133_ZX201_UNI_PORT, 19, attr19);
		if (!ret)
			ret = zx279133_mf_eram_entry_write(eth,
				ZX279133_ZX201_UNI_PORT, uni_mf);
		if (!ret)
			ret = zx279133_smmu0_write(eth,
				(zx279133_eram_post_qmg_block(eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) +
				 ZX279133_ZX201_UNI_PORT) << 7,
				sdt6_entry, ARRAY_SIZE(sdt6_entry),
				ZX279133_SMMU0_CMD_WRITE);
	}
	if (!ret && is_eth) {
		if (wan)
			eth->programmed_port_wan_mask |= BIT(hw_port);
		else
			eth->programmed_port_wan_mask &= ~BIT(hw_port);
	}
	return ret;
}

int zx279133_multi_sync_port_modes(struct zx279133_eth *eth, u8 active_wan)
{
	unsigned int p;
	int ret;

	if (!eth->multi_port_mode || !eth->hardware_prepared)
		return 0;

	for (p = 1; p <= 6; p++) {
		bool want_wan;
		bool cur_wan;

		if (p == 6 && eth->primary_hw_port != 6)
			continue;
		/*
		 * Program wan_proto_table + SPA attr 19 BIT(17) (iswanport) on
		 * every unbridged Ethernet WAN port, including an Ethernet WAN
		 * coexisting with a zfp-l2b optical L2 bridge (where USCH/UOPC
		 * stays on PON) or a secondary Ethernet WAN in Dual-WAN.
		 */
		want_wan = test_bit(p, &eth->multi_wan_ports) &&
			   !zx279133_multi_eth_port_bridged(eth, p);
		cur_wan = !!(eth->programmed_port_wan_mask & BIT(p));

		if (!zx279133_multi_hw_port_present(eth, p))
			continue;
		if (want_wan == cur_wan)
			continue;
		ret = zx279133_direct_port_mode_write(eth, p, want_wan);
		if (ret)
			return ret;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(zx279133_multi_sync_port_modes);

static int zx279133_multi_port_wan_apply_mask_locked(struct zx279133_eth *eth,
						     unsigned long new_mask)
{
	unsigned long old_mask = READ_ONCE(eth->multi_wan_ports);
	unsigned long changed = old_mask ^ new_mask;
	int ret = 0;

	lockdep_assert_held(&eth->datapath_lock);

	if (!changed) {
		if (eth->hardware_prepared) {
			u8 target = zx279133_multi_active_wan_port(eth);

			if (target != READ_ONCE(eth->active_global_wan_port)) {
				ret = zx279133_flow_offload_reset(eth);
				if (!ret)
					ret = zx279133_multi_sync_port_modes(
						eth, target);
				if (!ret)
					ret = zx279133_np_set_global_wan_port(
						eth, target);
			} else {
				ret = zx279133_multi_sync_port_modes(eth,
								     target);
			}
			zx279133_program_spa_uc_macs(eth);
		}
		return ret;
	}

	/* Rules contain the old port role; clear them before flipping role. */
	ret = zx279133_flow_offload_reset(eth);
	if (ret)
		return ret;

	WRITE_ONCE(eth->multi_wan_ports, new_mask);
	if (eth->hardware_prepared) {
		u8 target = zx279133_multi_active_wan_port(eth);

		if ((changed & BIT(6)) && eth->primary_hw_port != 6) {
			ret = zx279133_direct_port_mode_write(eth, 0, true);
			if (!ret)
				ret = zx279133_direct_port_mode_write(eth, 6,
								      true);
		}
		if (!ret)
			ret = zx279133_multi_sync_port_modes(eth, target);
		if (!ret)
			ret = zx279133_np_set_global_wan_port(eth, target);
		if (ret) {
			u8 rollback_target;

			WRITE_ONCE(eth->multi_wan_ports, old_mask);
			rollback_target = zx279133_multi_active_wan_port(eth);
			(void)zx279133_multi_sync_port_modes(eth,
							     rollback_target);
			(void)zx279133_np_set_global_wan_port(eth,
							      rollback_target);
		}
		zx279133_program_spa_uc_macs(eth);
	}
	return ret;
}

int zx279133_multi_port_wan_set(struct zx279133_eth *eth, u8 hw_port, bool wan)
{
	unsigned long new_mask;
	int ret;

	if (!eth->multi_port_mode || hw_port > 6)
		return -EINVAL;
	if (!zx279133_multi_hw_port_present(eth, hw_port))
		return -ENODEV;

	mutex_lock(&eth->datapath_lock);
	new_mask = READ_ONCE(eth->multi_wan_ports);
	if (wan)
		new_mask |= BIT(hw_port);
	else
		new_mask &= ~BIT(hw_port);
	ret = zx279133_multi_port_wan_apply_mask_locked(eth, new_mask);
	mutex_unlock(&eth->datapath_lock);
	if (!ret) {
		zx279133_tun_schedule_refresh(eth);
		if (eth->has_pon_port)
			zx279133_wan_port_schedule_sync(eth);
	}
	return ret;
}

int zx279133_multi_port_wan_sync_mask(struct zx279133_eth *eth,
				      unsigned long new_mask)
{
	unsigned long mask = 0;
	u8 hw_port;
	int ret;

	if (!eth->multi_port_mode)
		return -EINVAL;
	for (hw_port = 0; hw_port <= 6; hw_port++) {
		if (!(new_mask & BIT(hw_port)))
			continue;
		if (!zx279133_multi_hw_port_present(eth, hw_port))
			return -ENODEV;
		mask |= BIT(hw_port);
	}
	if (new_mask & ~mask)
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	ret = zx279133_multi_port_wan_apply_mask_locked(eth, mask);
	mutex_unlock(&eth->datapath_lock);
	if (!ret) {
		zx279133_tun_schedule_refresh(eth);
		if (eth->has_pon_port)
			zx279133_wan_port_schedule_sync(eth);
	}
	return ret;
}

/*
 * LAN-side PPU state: the ingress start PC of the RTL8372N path, the protocol
 * action tables of the LAN ports and the SPA attributes of their memories.
 *
 * LAN frames reach XMAC0 (SPA memory 5) with the RTL8372N transport VLAN
 * (VID 59..62, one per LAN port) still in front of the payload. The factory
 * entry PC 10 removes it and carries on with the VID as the logical source
 * port: it looks the port up in the MF extension table and in the protocol
 * action tables, and a flow it routes to the WAN can have a PPPoE header
 * pushed, which the ordinary-Ethernet program (PC 561) never does. Those
 * per-port tables must therefore exist for the logical ports 59..62 as well;
 * without them every frame for the router itself is forwarded and lost.
 *
 * The LAN carries traffic whether or not the WAN has a link, so this belongs
 * to the shared data path and is programmed before RX is enabled. It used to
 * be done by the WAN link-up. With no WAN link the LAN then stayed on the
 * factory defaults (empty protocol tables), and every LAN frame went through
 * the default path to queue 0 and CPU0. The entry PC, the protocol tables and
 * the attributes belong together: the entry program relies on the tables, so
 * none of them can be moved on its own.
 */
static int zx279133_lan_port_bringup(struct zx279133_eth *eth)
{
	u32 reg;
	int ret;

	/* Table valid, start PC 10, flow number 1, as on the factory system. */
	ret = zx279133_spa_indirect_read(eth, 5, 0, &reg);
	if (ret)
		return ret;
	reg = (reg & ~GENMASK(23, 0)) | 0x8015;
	ret = zx279133_spa_indirect_write(eth, 5, 0, reg);
	if (ret)
		return ret;

	/*
	 * RTL8372N ingress reaches the PPU through port 0; ports 5 and 10 cover
	 * the CPU-facing and companion LAN paths.
	 */
	ret = zx279133_proto_table_write(eth, ZX279133_LAN_INGRESS_PPU_PORT,
					 zx279133_lan_proto_table);
	if (ret)
		return ret;
	ret = zx279133_proto_table_write(eth, ZX279133_LAN_PPU_PORT,
					 zx279133_lan_proto_table);
	if (ret)
		return ret;
	ret = zx279133_proto_table_write(eth, ZX279133_LAN_COMPANION_PORT,
					 zx279133_lan_proto_table);
	if (ret)
		return ret;

	ret = zx279133_spa_indirect_write(eth, 10, 0, 0x00c0800b);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 10, 1, 0x0000088e);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 10, 10, 0x01f4000c);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 10, 13,
		eth->zx201_tagging ? (0x00008008U | (6U << 6)) : 0x00008008U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 10, 19, 0x00042000);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 15, 10, 0x01f4000c);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 5, 1, 0x0000088f);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 5, 10, 0x01f4000c);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 5, 13,
		eth->zx201_tagging ?
		((0x00650650U & ~GENMASK(8, 6)) | (6U << 6)) : 0x00650650U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 5, 14, 0x00650650);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 5, 19, 0x00042000);
	if (ret)
		return ret;
	ret = zx279133_mf_eram_attr_set(eth, 5, 0x00042000);
	if (ret)
		return ret;

	return zx279133_lan_vport_bringup(eth);
}

int zx279133_direct_port_bringup(struct zx279133_eth *eth, u32 hw_port)
{
	u8 active_wan = zx279133_multi_active_wan_port(eth);
	bool is_pon = (hw_port == 0) ||
		      (hw_port == 6 && eth->primary_hw_port != 6);
	bool wan = is_pon ?
		   true : (test_bit(hw_port, &eth->multi_wan_ports) &&
			   hw_port == active_wan);
	u32 reg;
	int ret;

	/* Program CPU port memory 0 with start PC 561 (0x463) */
	ret = zx279133_spa_indirect_read(eth, 0, 0, &reg);
	if (ret)
		return ret;
	reg = (reg & ~GENMASK(23, 0)) | 0x463;
	ret = zx279133_spa_indirect_write(eth, 0, 0, reg);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 0, 10, 0x01f4000c);
	if (ret)
		return ret;

	ret = zx279133_mf_port_startpc_copy(eth, hw_port, 0);
	if (ret)
		return ret;

	ret = zx279133_spa_indirect_write(eth, hw_port, 1, 0x0000088f);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, hw_port, 10, 0x01f4000c);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, hw_port, 13,
		(eth->zx201_tagging && hw_port == eth->primary_hw_port) ?
		(0x00008008U | (6U << 6)) : 0x00008008U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, hw_port, 17, 0x0e014400);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, hw_port, 18, 0x000001f1);
	if (ret)
		return ret;

	ret = zx279133_direct_port_mode_write(eth, hw_port, wan);
	if (ret)
		return ret;

	ret = zx279133_spa_pkt_type_runtime(eth);
	if (!ret && hw_port <= 6)
		eth->brought_up_port_mask |= BIT(hw_port);
	return ret;
}

int zx279133_np_usb_smac0_setup_locked(struct zx279133_eth *eth, bool enable)
{
	static const u8 spa_addrs[ZX279133_USB_SPA1_SAVED_WORDS] = {
		0, 1, 10, 13, 17, 18, 19,
	};
	struct zx279133_usb_state *usb = &eth->usb;
	u32 table[ZX279133_PRO_BLOCKS_PER_PORT][ZX279133_SMMU0_WORDS];
	u32 mf[ZX279133_SMMU0_WORDS];
	u32 mf_addr = (1U + zx279133_eram_pre_qmg_block(
		eth, ZX279133_MF_ERAM_BASE_BLOCK)) << 7;
	u32 pro_block = zx279133_eram_post_qmg_block(
		eth, ZX279133_PRO_ERAM_BASE_BLOCK) + ZX279133_PRO_BLOCKS_PER_PORT;
	u16 d22_pc = zx279132_ppu_entry_remap(eth, ZX279133_PPU_USB_D22_PC);
	u32 start = 0x00c00000U | (((u32)d22_pc & 0x3fffU) << 1) | BIT(0);
	unsigned int idx, word, block;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!zx279133_usb_smac0_available(eth))
		return -EBUSY;
	if (!enable) {
		if (!usb->np_saved)
			return 0;
		ret = zx279133_spa_indirect_write(eth, 1, 0, 0);
		if (ret)
			return ret;
		ret = zx279133_proto_table_write(eth, 1, usb->proto_saved);
		if (ret)
			return ret;
		ret = zx279133_mf_eram_entry_write(eth, 1, usb->mf_saved);
		if (ret)
			return ret;
		for (idx = 1; idx < ARRAY_SIZE(spa_addrs); idx++) {
			ret = zx279133_spa_indirect_write(eth, 1, spa_addrs[idx],
							  usb->spa_saved[idx]);
			if (ret)
				return ret;
		}
		ret = zx279133_spa_indirect_write(eth, 1, 0, usb->spa_saved[0]);
		if (!ret)
			usb->np_saved = false;
		return ret;
	}
	if (!eth->ppu_usb_d22_loaded)
		return -EOPNOTSUPP;
	if (usb->np_saved)
		return -EBUSY;
	for (idx = 0; idx < ARRAY_SIZE(spa_addrs); idx++) {
		ret = zx279133_spa_indirect_read(eth, 1, spa_addrs[idx],
						 &usb->spa_saved[idx]);
		if (ret)
			return ret;
	}
	ret = zx279133_smmu0_read(eth, mf_addr, usb->mf_saved,
				  ARRAY_SIZE(usb->mf_saved),
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	for (block = 0; block < ARRAY_SIZE(usb->proto_saved); block++) {
		ret = zx279133_smmu0_read(eth, (pro_block + block) << 7,
					  usb->proto_saved[block],
					  ZX279133_SMMU0_WORDS,
					  ZX279133_SMMU0_CMD_READ);
		if (ret)
			return ret;
	}
	usb->np_saved = true;
	ret = zx279133_spa_indirect_write(eth, 1, 0, 0);
	if (ret)
		return ret;
	for (block = 0; block < ARRAY_SIZE(table); block++)
		for (word = 0; word < ZX279133_SMMU0_WORDS; word++)
			table[block][word] = 0x30303030U;
	ret = zx279133_proto_table_write(eth, 1, table);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 1, 0x0000088eU);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 10, 0x01f4000cU);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 13, 0x00008008U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 17, 0x0e014400U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 18, 0x000001f1U);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 1, 19, 0x148c0000U);
	if (ret)
		return ret;
	mf[0] = start;
	mf[1] = 0x0e014400U;
	mf[2] = 0x000001f1U;
	mf[3] = 0x148c0000U;
	ret = zx279133_mf_eram_entry_write(eth, 1, mf);
	if (ret)
		return ret;
	return zx279133_spa_indirect_write(eth, 1, 0, start);
}

int zx279133_direct_ports_bringup(struct zx279133_eth *eth)
{
	u8 active_wan;
	u8 p;
	int ret;

	eth->brought_up_port_mask = 0;
	for (p = 0; p <= 6; p++) {
		if (!zx279133_multi_hw_port_present(eth, p))
			continue;
		ret = zx279133_direct_port_bringup(eth, p);
		if (ret)
			return ret;
	}

	active_wan = zx279133_multi_active_wan_port(eth);
	ret = zx279133_multi_sync_port_modes(eth, active_wan);
	if (ret)
		return ret;
	return zx279133_np_set_global_wan_port(eth, active_wan);
}

int zx279133_wan_port_bringup(struct zx279133_eth *eth)
{
	u32 reg;
	int ret;

	/*
	 * The vendor runtime (switch.ko port init) programs the CPU port
	 * memory 0 with Tbl Vld + start Pc 561 (SPA address 0 = 0x463,
	 * observed on the factory system); the start-PC copy below then
	 * propagates it to the WAN port. The switch-side UNI 5 maps to PPU
	 * port and SPA memory 6 (getPort(5) = 6). The factory's final
	 * memory-5 LAN state remains address 0 = 0x8015 (Pc 10, flow 1),
	 * address 10 = 0x01F4000C and address 19 = 0x42000.
	 * Forcing start-PC 0 to match vendor ODMA start_pc broke even 56-byte
	 * RX; ODMA start_pc=0 is post-PPU, not the ingress SPA start.
	 */
	ret = zx279133_spa_indirect_read(eth, 0, 0, &reg);
	if (ret)
		return ret;
	reg = (reg & ~GENMASK(23, 0)) | 0x463;
	ret = zx279133_spa_indirect_write(eth, 0, 0, reg);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 0, 10, 0x01f4000c);
	if (ret)
		return ret;

	ret = zx279133_mf_port_startpc_copy(eth, 6, 0);
	if (ret)
		return ret;
	ret = zx279133_proto_table_write(eth, ZX279133_WAN_PPU_PORT,
					 zx279133_wan_proto_table);
	if (ret)
		return ret;

	/*
	 * PPU port 6's final factory WAN state: MF attribute
	 * 0x148e0000 = iswanport | ppuinit | onumode | isolate |
	 * smac_learn | bit 26 (observed live on the factory system).
	 */
	ret = zx279133_spa_indirect_write(eth, 6, 1, 0x0000088f);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 6, 10, 0x01f4000c);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 6, 13, 0x00008008);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 6, 17, 0x0e014400);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 6, 18, 0x000001f1);
	if (ret)
		return ret;
	ret = zx279133_spa_indirect_write(eth, 6, 19, 0x148e0000);
	if (ret)
		return ret;
	{
		const u32 mf6[ZX279133_SMMU0_WORDS] = {
			0, 0x0e014400, 0x000001f1, 0x148e0000,
		};

		ret = zx279133_mf_eram_entry_write(eth, 6, mf6);
	}
	if (ret)
		return ret;

	/*
	 * The factory's runtime pkt-type table holds only the four
	 * entries below (0x00f7c000); the SPA uses them to tag CPU TX
	 * frames with the forwarding flow instead of the CPU exception
	 * flow.
	 */
	ret = zx279133_spa_pkt_type_runtime(eth);
	if (ret)
		return ret;

	/* spa_set_down_port_config(6): NPPT 0x8000 bits [11:6]. */
	reg = readl(eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	writel((reg & ~(GENMASK(11, 6) | BIT(27))) | 6 << 6,
	       eth->base + ZX279133_SPA_IPV6_CRC_MODE);

	/*
	 * nppt_glb_lan_up_port_set(6) + nppt_glb_lan_up_en_set(1) +
	 * the OAM enables (mpcp/epon_oam/gpon_oam/omci_plus/omci,
	 * np_nppu_init): the CPU133 port table's byte for PPU port 6 is
	 * zero, so the port helper writes value 6 (not 0x106) into the
	 * NPPT 0x10 field; the enable helper sets bit 3 and the OAM
	 * helpers set bits [19:15].
	 */
	reg = readl(eth->base + 0x10);
	reg = (reg & ~0x107) | 0x006 | BIT(3) | GENMASK(19, 15);
	writel(reg, eth->base + 0x10);

	return 0;
}

/*
 * SE core SDT creation recovered from np.ko se_sdt_core_sdt_init() over
 * g_core_sdt_info_133. The ERAM pool starts at block 12288 (4096 age
 * blocks plus 8192 blocks skipped for the QMG) and the allocator is
 * strictly sequential. ERAM (type 1), hash (type 3), statistics (type 4),
 * and WRAM (type 5) descriptors are created below. SDT14 keeps the
 * factory's 512-bit fast-flow format but stores its response inline so
 * PPPoE can retain the len_changed field omitted by compact SDT43.
 */
/* Keep the configured statistics SDT and allocator geometry consistent.
 * Flowtable rules share slots by accounting scope instead of enlarging SRAM.
 */
static_assert(ZX279133_FAST_STAT_DEPTH <= 0xffff);
static_assert(ZX279133_FAST_STAT_COUNTERS % 2 == 0);

static const u32 zx279133_core_sdt_info[][4] = {
	{ 0x0,  1, 0x3, 0x1000 },  { 0x1,  1, 0x3, 0x1 },
	{ 0x37, 1, 0x3, 0x1 },     { 0x2,  1, 0x3, 0x20 },
	{ 0x14, 1, 0x3, 0x20 },    { 0x15, 1, 0x3, 0x20 },
	{ 0x19, 1, 0x2, 0x20 },    { 0x40, 1, 0x3, 0x20 },
	{ 0x41, 1, 0x3, 0x20 },    { 0x42, 1, 0x3, 0x20 },
	{ 0x2e, 5, 0x3, 0x100 },   { 0x2f, 5, 0x3, 0x100 },
	{ 0x32, 1, 0x3, 0x40 },    { 0x3,  1, 0x1, 0x4000 },
	{ 0x4,  1, 0x7, 0x2000 },  { 0x8,  1, 0x0, 0x10000 },
	{ 0x16, 1, 0x3, 0x20 },    { 0x18, 1, 0x3, 0x20 },
	{ 0xf,  1, 0x3, 0x20 },    { 0x10, 1, 0x3, 0x20 },
	{ 0x11, 1, 0x3, 0x20 },    { 0x27, 1, 0x6, 0x400 },
	{ 0x6,  1, 0x3, 0x40 },    { 0x28, 1, 0x2, 0x40 },
	{ 0x29, 1, 0x3, 0x20 },    { 0x2a, 1, 0x3, 0x20 },
	{ 0x2c, 1, 0x3, 0x1000 },  { 0x44, 1, 0x3, 0x20 },
	{ 0x45, 1, 0x3, 0x20 },    { 0x46, 1, 0x3, 0x20 },
	{ 0x9,  3, 0x8, 0x64 },    { 0xa,  3, 0xa, 0x94 },
	{ 0xb,  3, 0x22, 0xd4 },   { 0xd,  3, 0x30, 0xd8 },
	{ 0xe,  3, 0x10, 0xed },   { 0x2b, 3, 0x10, 0xb8 },
	{ 0x43, 3, 0x30, 0xd8 },   { 0x2d, 3, 0x2, 0x40 },
	{ 0x1e, 3, 0x6, 0x1000054 }, { 0x33, 3, 0x6, 0x54 },
	{ 0x21, 3, 0x4, 0x44 },    { 0x24, 3, 0x4, 0x40 },
	{ 0xc,  3, 0x8, 0x45 },    { 0x13, 3, 0x4, 0x41 },
	{ 0x1a, 4, 0x1, 0x60000000 }, { 0x1b, 4, 0xc0, 0x40000000 },
	{ 0x1c, 4, 0x40, 0x40000000 }, { 0x1d, 4, ZX279133_FAST_STAT_COUNTERS, 0x40000000 },
	{ 0x38, 4, 0x80, 0x40000000 }, { 0x3b, 4, 0x40, 0x40000000 },
	{ 0x3c, 4, 0x40, 0x40000000 }, { 0x3d, 4, 0x40, 0x40000000 },
	{ 0x3e, 4, 0x800, 0x40000000 }, { 0x3f, 4, 0x800, 0x40000000 },
	{ 0x1f, 4, 0xc, 0x20000000 }, { 0x20, 4, 0x2, 0x40000000 },
	{ 0x22, 4, 0x88, 0x20000000 }, { 0x23, 4, 0x22, 0x40000000 },
	{ 0x25, 4, 0x20, 0x40000000 }, { 0x26, 4, 0x10, 0x20000000 },
	{ 0x12, 4, 0x8, 0x20000000 }, { 0x31, 4, 0x8, 0x20000000 },
	{ 0x64, 1, 0x2, 0x1 },     { 0x65, 1, 0x3, 0x21 },
	{ 0x66, 1, 0x1, 0x40 },    { 0x67, 1, 0x2, 0x4b0 },
	{ 0x68, 1, 0x1, 0x40 },
	{ 0x6e, 3, 0x6, 0x88 },    { 0x6b, 3, 0x4, 0x45 },
	{ 0x6f, 3, 0x4, 0x44 },
	{ 0x69, 4, 0xa0, 0x40000000 },
	{ 0x34, 1, 0x7, 0x8 },
};

static const u32 zx279133_se_sdt_bit_len[8] = {
	1, 32, 64, 128, 2, 4, 8, 16
};

static int zx279133_se_sdt_eram_write(struct zx279133_eth *eth, u32 sdt_no,
				      u32 depth, u32 base, u32 mode)
{
	u32 node[2];

	node[0] = depth << 2;
	node[1] = (16 * (base & 0xffff)) |
		  ((0x10 | (mode << 1)) << 24);

	return zx279133_smmu0_write(eth, sdt_no, node, 2, 0xa8000000);
}

static int zx279133_se_parser_write(struct zx279133_eth *eth, u32 cmd,
				    const u32 *data, u32 words)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(1));
	u32 type = (cmd >> 9) & 7;
	u32 status, reg;
	int ret, i;

	ret = readl_poll_timeout_atomic(eth->pps_base + 0x40000, status,
					status & BIT(type), 1, 1000);
	if (!ret) {
		for (i = 0; i < words; i++)
			writel(data[i], eth->pps_base + 0x40040 + 4 * i);
		reg = readl(eth->pps_base + 0x40004);
		writel((cmd & 0xffff) | (reg & ~0xffff),
		       eth->pps_base + 0x40004);
	}

	zx279133_pps_agclk_put(eth, agclk);

	return ret;
}

int zx279133_se_parser_sdt_write(struct zx279133_eth *eth,
				 u32 sdt_no, const u32 *node)
{
	return zx279133_se_parser_write(eth, sdt_no | 0x8000, node, 2);
}

static int zx279133_se_stat_sdt_write(struct zx279133_eth *eth, u32 sdt_no,
				      const u32 *node)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(2));
	u32 reg;
	int ret = 0;

	writel(node[0], eth->pps_base + 0x58808);
	writel(node[1], eth->pps_base + 0x5880c);
	writel((sdt_no & 0xff) | 0x300, eth->pps_base + 0x58804);
	ret = readl_poll_timeout_atomic(eth->pps_base + 0x58818, reg, reg != 0,
					1, 1000);

	zx279133_pps_agclk_put(eth, agclk);

	return ret;
}

static int zx279133_se_hash_sdt_create(struct zx279133_eth *eth, u32 sdt_no,
				       u32 key_len, u32 tf)
{
	static const u32 key_base_tab[4] = { 4, 1, 2, 4 };
	u32 low = tf & 0xff;
	u32 width = (low >> 6) & 3;
	u32 as_rsp = (low >> 2) & 3;
	u32 multi = (tf >> 4) & 1;
	u32 age = (tf >> 5) & 1;
	u32 node[2], data = 0;
	u32 t, field;
	int ret, i;

	if (multi) {
		t = ffs(~eth->se_multi_idx_map) - 1;
		if (t >= 32)
			return -ENOSPC;
		eth->se_multi_idx_map |= BIT(t);
		t <<= 4;
		field = (t >> 5) & 0xf;
	} else {
		u32 key_base = key_base_tab[width];

		if (!key_len || ((key_base - 1) & key_len))
			return -EINVAL;
		t = ffs(~eth->se_hash_id_map[width]) - 1;
		if (t >= 32)
			return -ENOSPC;
		eth->se_hash_id_map[width] |= BIT(t);
		field = (key_len / key_base) & 0xf;
	}

	if (age && !eth->se_age_done) {
		/*
		 * se_hash_creat_age_sdt: one 1-bit x (0x1000<<7) age table
		 * at age pool block 0 (262144 bits); 32 parser base-address writes,
		 * each with the age base (0).
		 */
		for (i = 0; i < 32; i++) {
			ret = zx279133_se_parser_write(eth, i | 0x8400,
						       &data, 1);
			if (ret)
				return ret;
		}
		eth->se_age_done = true;
	}

	node[0] = ((age << 3) | (multi << 2) | (((tf >> 24) & 1) << 4)) << 8;
	node[1] = 0x30000000 |
		  (((field << 3) | ((t >> 2) & 7)) << 16) |
		  ((width & 3) << 23) | ((tf & 1) << 25) |
		  (((as_rsp << 4) | ((t & 3) << 6)) << 8);

	ret = zx279133_se_parser_write(eth, sdt_no | 0x8000, node, 2);
	if (ret)
		return ret;

	if (!multi) {
		if (sdt_no == 0x6bU)
			eth->woe_staid_v2_table_id = (u8)t;
		else if (sdt_no == 0x6eU)
			eth->woe_staid_mac_table_id = (u8)t;
	}

	/* hash_multi_index_info_hw_set_default(): zero the HW index info. */
	if (multi)
		return zx279133_se_parser_write(eth, t | 0x8600, &data, 1);

	return 0;
}

static int zx279133_se_fast_multi_prepare(struct zx279133_eth *eth)
{
	u32 config[] = {
		0xff000000, 0xffffffff, 0xffffffff, 0xffffffff,
		0, 0, 0, 0, 0, 0, 0, 0,
		0x01000344,
	};
	u32 index = 0x8000;
	int ret;

	/* SDT 43 starts at multi-hash index 48.  Config table 0 extracts the
	 * 16-byte IPv4 fast-flow key and selects 256-bit hash table ID 1.
	 */
	/* Linux key bytes 0..1 carry VID, as verified by R16 captures.
	 * Other parser/key layouts remain unchanged; VID0 is the legacy key.
	 */
	if (vlan_offload)
		config[0] |= 0x00000fff;
	ret = zx279133_se_parser_write(eth, 0x8800, config,
				       ARRAY_SIZE(config));
	if (ret)
		return ret;

	return zx279133_se_parser_write(eth, 0x8630, &index, 1);
}

static int zx279133_se_plcr_write(struct zx279133_eth *eth, u32 addr,
				  u32 value)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(2));

	writel(addr & 0xffffff, eth->pps_base + 0x58004);
	writel(value, eth->pps_base + 0x58008);
	writel(1, eth->pps_base + 0x58000);

	zx279133_pps_agclk_put(eth, agclk);

	return 0;
}

static int zx279133_se_plcr_read(struct zx279133_eth *eth, u32 addr,
				 u32 *value)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(2));

	writel((addr & 0xffffff) | 0x80000000, eth->pps_base + 0x58004);
	writel(1, eth->pps_base + 0x58000);
	*value = readl(eth->pps_base + 0x5800c);

	zx279133_pps_agclk_put(eth, agclk);

	return 0;
}

static int zx279133_se_plcr_init(struct zx279133_eth *eth)
{
	u32 status;
	int ret, i;

	/* 4096-flow policer table, mode 3: base 45056 on ZX279132 vs 40960 on ZX279133. */
	ret = zx279133_se_plcr_write(eth, 0x280017,
				     eth->is_zx279132 ? 45056U : 40960U);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x280016, 3);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x280018, 62500);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x280015, 1);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x30000e, 24);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x300010, 8000);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x28001f, 16000);
	if (ret)
		return ret;
	ret = zx279133_se_plcr_write(eth, 0x280014, 33000);
	if (ret)
		return ret;

	for (i = 0; i < 20; i++) {
		ret = zx279133_se_plcr_read(eth, 0x30000f, &status);
		if (ret)
			return ret;
		if (status & BIT(0))
			return 0;
	}

	return dev_err_probe(eth->dev, -ETIMEDOUT,
			     "SE PLCR init done status %#x\n", status);
}

static int zx279133_se_sdt_create(struct zx279133_eth *eth)
{
	u32 eram_base = zx279133_smmu0_eram_start(eth);
	u32 stat_base = 9 << 12;
	u32 depth, base, bit_len;
	u32 node[2];
	unsigned int i;
	int ret;

	/* se_age_manage_init: parser age table depth register. */
	writel(2047, eth->pps_base + 0x400c4);

	for (i = 0; i < ARRAY_SIZE(zx279133_core_sdt_info); i++) {
		u32 sdt_no = zx279133_core_sdt_info[i][0];
		u32 type = zx279133_core_sdt_info[i][1];
		u32 a = zx279133_core_sdt_info[i][2];
		u32 b = zx279133_core_sdt_info[i][3];

		if (sdt_no == 0x34 && !eth->zx201_tagging)
			continue;

		switch (type) {
		case 1:
		case 5:
			bit_len = zx279133_se_sdt_bit_len[a & 7];
			depth = (bit_len * b + 127) >> 7;
			base = zx279133_smmu0_eram_alloc(eth, &eram_base, depth);
			ret = zx279133_se_sdt_eram_write(eth, sdt_no, depth,
							 base, a);
			if (ret)
				return dev_err_probe(eth->dev, ret,
					"SE ERAM SDT %#x write failed\n",
					sdt_no);
			if (sdt_no == 0x34) {
				u32 tag_map[ZX279133_SMMU0_WORDS] = {
					0xc0450000U, 0x80398045U,
					0x0000a045U, 0U,
				};

				ret = zx279133_smmu0_write(eth, base << 7,
							   tag_map,
							   ARRAY_SIZE(tag_map),
							   ZX279133_SMMU0_CMD_WRITE);
				if (ret)
					return dev_err_probe(eth->dev, ret,
						"SE SDT 0x34 companion tag map write failed\n");
			}
			if (type == 5) {
				node[0] = depth << 2;
				node[1] = (16 * (base & 0xffff)) |
					  ((0x10 | (a << 1)) << 24);
				ret = zx279133_se_parser_sdt_write(eth, sdt_no,
								   node);
				if (ret)
					return dev_err_probe(eth->dev, ret,
						"SE parser SDT %#x write failed\n",
						sdt_no);
			}
			break;
		case 3:
			ret = zx279133_se_hash_sdt_create(eth, sdt_no, a, b);
			if (ret)
				return dev_err_probe(eth->dev, ret,
					"SE hash SDT %#x create failed\n",
					sdt_no);
			break;
		case 4: {
			u32 st_mode = (b >> 24) >> 5;

			bit_len = zx279133_se_sdt_bit_len[st_mode];
			depth = (bit_len * a + 127) >> 7;
			base = stat_base;
			stat_base += depth;
			node[0] = depth << 12;
			node[1] = (base & 0xfffff) |
				  ((0x40 | (st_mode << 1)) << 24);
			ret = zx279133_se_stat_sdt_write(eth, sdt_no, node);
			if (ret)
				return dev_err_probe(eth->dev, ret,
					"SE stat SDT %#x write failed\n",
					sdt_no);
			break;
		}
		default:
			break;
		}
	}

	ret = zx279133_se_fast_multi_prepare(eth);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "SE fast multi-hash setup failed\n");

	/*
	 * The factory's runtime SE table contents captured live: sdt 6 (the
	 * 64-entry port table) and sdt 0x10 entry 4. The patterns below are
	 * the app's P2P-mode values; the microcode reads these directly.
	 */
	{
		static const struct {
			u32 blk, w0, w1, w2, w3;
		} tabs[] = {
			{ 22898 + 4, 0x54145414, 0x58185414, 0x581a4014, 0x581a581a },
			{ 23026 + 1, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 2, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 3, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 4, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 5, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 6, 0x00000040, 0, 0, 0 },
			{ 23026 + 7, 0xffff0140, 0x7801ffff, 0, 0 },
			{ 23026 + 8, 0, 0, 0, 0x80000000 },
		};
		u32 pt_base = zx279133_eram_post_qmg_block(
			eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK);
		u32 idx;

		for (idx = 0; idx < ARRAY_SIZE(tabs); idx++) {
			u32 node[4] = { tabs[idx].w0, tabs[idx].w1,
					tabs[idx].w2, tabs[idx].w3 };
			u32 blk = zx279133_eram_post_qmg_block(eth,
							       tabs[idx].blk);

			ret = zx279133_smmu0_write(eth, blk << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		for (idx = 0; idx < 16; idx++) {
			u32 node[4] = { 0x10000 << idx, 0, 0, 0 };

			ret = zx279133_smmu0_write(eth,
						   (pt_base + 16 + idx) << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		for (idx = 0; idx < 16; idx++) {
			u32 node[4] = { 0, 1 << idx, 0, 0 };

			ret = zx279133_smmu0_write(eth,
						   (pt_base + 32 + idx) << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		if (!eth->multi_port_mode) {
			for (idx = 0; idx < 4; idx++) {
				u32 node[4] = { 0, 0, 0, 0x82000000 };

				ret = zx279133_smmu0_write(eth,
							   (pt_base + 59 + idx) << 7,
							   node, 4,
							   ZX279133_SMMU0_CMD_WRITE);
				if (ret)
					return ret;
			}
		}
	}

	return 0;
}

static void zx279133_se_stat_runtime_prepare(struct zx279133_eth *eth)
{
	u32 agclk = zx279133_pps_agclk_get(eth, BIT(2));
	u32 value;

	/* stat_init()'s isCpuType_133() path enables every stat RAM client. */
	value = readl(eth->pps_base + ZX279133_SE_STAT_RUNTIME_CFG);
	writel(value | ZX279133_SE_STAT_RUNTIME_MASK,
	       eth->pps_base + ZX279133_SE_STAT_RUNTIME_CFG);

	zx279133_pps_agclk_put(eth, agclk);

	if (!eth->is_zx279132) {
		value = readl(eth->pps_base + ZX279133_SE_PARSER_G988_CFG);
		writel(value | BIT(1),
		       eth->pps_base + ZX279133_SE_PARSER_G988_CFG);
	}
}

static int zx279133_ppu_dup_entry(struct zx279133_eth *eth, u32 index,
				  u32 value)
{
	u32 agclk;
	u32 status;
	int ret;

	if (eth->ppu_prolog_active && (value & BIT(23))) {
		u16 pc = (value >> 6) & 0xffffU;
		u16 tpc = zx279132_ppu_entry_remap(eth, pc);

		if (tpc != pc)
			value = (value & ~GENMASK(21, 6)) | ((u32)tpc << 6);
	}

	agclk = zx279133_pps_agclk_get(eth, ZX279133_PPU_REORDER_AGCLK);

	ret = readl_poll_timeout_atomic(eth->pps_base +
					ZX279133_PPU_BLOCK_RDY,
					status, status & BIT(0), 1, 1000);
	if (ret) {
		dev_err_probe(eth->dev, ret,
			      "PPU block not ready: %#x\n", status);
		goto out_gate;
	}
	writel((readl(eth->pps_base + ZX279133_PPU_BLOCK_DATA) &
		~ZX279133_PPU_BLOCK_DATA_MASK) | value,
		eth->pps_base + ZX279133_PPU_BLOCK_DATA);
	writel((readl(eth->pps_base + ZX279133_PPU_BLOCK_INDEX) &
		~ZX279133_PPU_BLOCK_INDEX_MASK) | index,
		eth->pps_base + ZX279133_PPU_BLOCK_INDEX);

out_gate:
	zx279133_pps_agclk_put(eth, agclk);

	return ret;
}

static int zx279133_ppu_hash_write(struct zx279133_eth *eth, u32 pc,
				   const u64 *inst)
{
	u32 lo[4], hi[4], value;
	int i, ret;

	for (i = 0; i < 4; i++) {
		lo[i] = lower_32_bits(inst[i]);
		hi[i] = upper_32_bits(inst[i]);
	}
	ret = zx279133_ppu_inst_block(eth, pc, lo, hi);
	if (ret)
		return ret;
	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_PPU_CLUSTER_RDY,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return ret;
	/* Read command and result window calibrated against all loaded words. */
	writel((readl(eth->pps_base + ZX279133_PPU_CLUSTER_PC) &
		~ZX279133_PPU_CLUSTER_PC_MASK) | BIT(12) | pc >> 2,
	       eth->pps_base + ZX279133_PPU_CLUSTER_PC);
	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_PPU_CLUSTER_PC,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return ret;
	for (i = 0; i < 4; i++) {
		u64 actual = (u64)(readl(eth->pps_base + 0x90d5c + i * 8) &
				  ZX279133_PPU_CLUSTER_HI_MASK) << 32 |
			     readl(eth->pps_base + 0x90d58 + i * 8);

		if (actual != inst[i])
			return -EIO;
	}
	return 0;
}

/* A bounded version of the calibrated author tracer. No arbitrary PC,
 * instruction, MMIO address, persistent breakpoint or background worker ABI.
 */
static int zx279133_ppu_instruction_read(struct zx279133_eth *eth, u16 pc,
				       u64 block[4])
{
	u32 max_pc = eth->is_zx279132 ? 16384U : ZX279133_MCODE_INST_NUM;
	u32 value;
	unsigned int i;
	int ret;

	if (WARN_ON_ONCE((pc & 3U) || (u32)pc + 4U > max_pc))
		return -ERANGE;

	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_PPU_CLUSTER_RDY,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return ret;
	writel((readl(eth->pps_base + ZX279133_PPU_CLUSTER_PC) &
		~ZX279133_PPU_CLUSTER_PC_MASK) | BIT(12) | pc >> 2,
	       eth->pps_base + ZX279133_PPU_CLUSTER_PC);
	ret = readl_poll_timeout_atomic(eth->pps_base + ZX279133_PPU_CLUSTER_PC,
					value, value & BIT(0), 1, 1000);
	if (ret)
		return ret;
	for (i = 0; i < 4; i++)
		block[i] = (u64)(readl(eth->pps_base + 0x90d5c + i * 8) &
				ZX279133_PPU_CLUSTER_HI_MASK) << 32 |
			   readl(eth->pps_base + 0x90d58 + i * 8);
	return 0;
}

/* np.ko ppu_get_key_mem: 3 debug groups, current thread bank from
 * cluster word 0x24032. Command/data descriptors are .data+0xe080 rows
 * 17..21; PPS addresses here are bytes, not the OEM word indices.
 */
static int zx279133_ppu_query_key_read(struct zx279133_eth *eth, u8 me,
				     struct zte_nppt_ppu_context *context)
{
	u32 command, ready;
	unsigned int group, i;
	int ret;

	context->key_bank = (readl(eth->pps_base + 0x900c8) >> (me * 4)) & 0xf;
	for (group = 0; group < 3; group++) {
		command = BIT(24) | (u32)me << 16 |
			  (context->key_bank & 7) << 8 | group;
		writel(command, eth->pps_base + 0x94004);
		ret = readl_poll_timeout_atomic(eth->pps_base + 0x94008,
						ready, ready & BIT(2 - group), 1, 1000);
		if (ret)
			return ret;
		if (!group)
			context->key[0] = readl(eth->pps_base + 0x94080);
		else if (group == 1)
			for (i = 0; i < 12; i++)
				context->key[2 + i] = readl(eth->pps_base + 0x94028 + i * 4);
		else
			for (i = 0; i < 3; i++)
				context->key[14 + i] = readl(eth->pps_base + 0x94084 + i * 4);
	}
	return 0;
}

static int zx279133_ppu_capture_mode(struct zx279133_eth *eth, u16 pc,
				     u8 *selected,
				     struct zte_nppt_ppu_context *context,
				     bool vid_probe)
{
	u64 query;
	u64 original[4], block[4], key_original[4], key_block[4];
	unsigned long deadline;
	u32 gate, mask, now, interrupt_mask = 0;
	bool mask_changed = false;
	unsigned int me, i, pass;
	int ret, restored = -EIO;
	bool patched = false, key_patched = false;
	int key_restored = 0;

	switch (pc) {
	case 10:
	case 561:
		query = 0x0701000018380523ULL;
		break;
	case 77:
	case 106:
		query = 0x0018000120800004ULL;
		break;
	case 78:
		query = 0x01080027823ccbe0ULL;
		break;
	case 107:
		query = 0x01080036024d4be0ULL;
		break;
	/* R12/R13: sample the IPv4 constructor before each instruction.
	 * The displaced instruction is replayed by the existing restore path.
	 * This does not change the query layout or enable VLAN classification.
	 */
	case 133:
		query = 0x0750000028122880ULL;
		break;
	case 134:
		query = 0x0750100028182887ULL;
		break;
	case 135:
		query = 0x07500000280c2860ULL;
		break;
	case 136:
		query = 0x0750100018782863ULL;
		break;
	case 137:
		query = 0x0750500018702863ULL;
		break;
	case 138:
		query = 0x0750900008000523ULL;
		break;
	case 139:
	case 650:
		query = READ_ONCE(eth->vid_key_active) ?
			0x0500c09c0000852bULL : 0x0010c0000000001fULL;
		break;
	case 140:
		query = 0x0000000000000000ULL;
		break;
	case 141:
		query = 0x0550d01800000522ULL;
		break;

	case 142:
	case 653:
	case 2949:
	case 3398:
		query = 0x0018000560800004ULL;
		break;
	case 143:
		query = 0x01080048004b4be0ULL;
		break;
	case 150:
	case 661:
	case 2957:
	case 3406:
		query = 0x00180001c0800004ULL;
		break;
	case 151:
		query = 0x0108004c0304cbe0ULL;
		break;
	case 1277:
	case 1482:
	case 1489:
	case 1788:
		query = 0x00180081a9000004ULL;
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (READ_ONCE(eth->ppu_firmware_crc32) != 0xef1d7647)
		return -ESTALE;
	*selected = 0xff;
	context->key_rc = -ENODATA;
	context->firmware_crc = READ_ONCE(eth->ppu_firmware_crc32);
	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);
	if (readl(eth->pps_base + 0x90004) & 0xff) {
		ret = -EBUSY;
		goto out_gate;
	}
	/* Factory normal snapshots mask all MEs (0xff); the successful
	 * author's single-step snapshots unmask them (0). Own only low 8 bits.
	 */
	interrupt_mask = readl(eth->pps_base + 0x90008);
	context->interrupt_mask = interrupt_mask;
	mask_changed = true;
	writel(interrupt_mask & ~0xff, eth->pps_base + 0x90008);
	if (readl(eth->pps_base + 0x90008) & 0xff) {
		ret = -EIO;
		goto out_gate;
	}
	ret = zx279133_ppu_instruction_read(eth, pc & ~3, original);
	if (ret)
		goto out_gate;
	if (original[pc & 3] != query) {
		ret = -ESTALE;
		goto out_gate;
	}
	/* R15 proved SPR19 contains business VID while SPR3/key tail stay zero.
	 * Reuse the exact factory PC57 extraction at PC139 for one bounded
	 * capture. This is an experiment, not a production VLAN key contract.
	 * Both instruction blocks are restored before resuming trapped MEs.
	 */
	if (vid_probe) {
		ret = zx279133_ppu_instruction_read(eth, 136, key_original);
		if (ret)
			goto out_gate;
		if (key_original[3] != 0x0010c0000000001fULL) {
			ret = -ESTALE;
			goto out_gate;
		}
		memcpy(key_block, key_original, sizeof(key_block));
		key_block[3] = 0x0500c09c0000852bULL;
		key_patched = true;
		ret = zx279133_ppu_hash_write(eth, 136, key_block);
		if (ret)
			goto restore;
	}
	context->stage = 1;
	memcpy(block, original, sizeof(block));
	block[pc & 3] = 0x0080000017d80000ULL;
	/* A partial failed write must also go through the restore path. */
	patched = true;
	ret = zx279133_ppu_hash_write(eth, pc & ~3, block);
	if (ret)
		goto restore;
	context->stage = 2;
	ret = -ETIMEDOUT;
	deadline = jiffies + msecs_to_jiffies(100);
	do {
		mask = readl(eth->pps_base + 0x90004) & 0xff;
		for (me = 0; me < 8; me++) {
			if (!(mask & BIT(me)))
				continue;
			now = readl(eth->pps_base + 0x90100 + me * 4) & 0xffff;
			if (now != pc)
				continue;
			*selected = me;
			context->captured = true;
			context->stage = 3;
			context->stopped_before = mask;
			context->pc_before = now;
			for (i = 0; i < ARRAY_SIZE(context->words); i++)
				context->words[i] = readl(eth->pps_base + 0x94400 +
							me * 0x400 + i * 4);
			context->pc_after = readl(eth->pps_base + 0x90100 + me * 4) & 0xffff;
			context->stopped_after = readl(eth->pps_base + 0x90004) & 0xff;
			context->key_rc = zx279133_ppu_query_key_read(eth, me, context);
			if (!context->key_rc)
				context->stage = 4;
			ret = 0;
			goto restore;
		}
		usleep_range(100, 200);
	} while (time_before(jiffies, deadline));
restore:
	if (key_patched) {
		key_restored = -EIO;
		for (pass = 0; pass < 3; pass++) {
			key_restored = zx279133_ppu_hash_write(eth, 136,
							 key_original);
			if (!key_restored)
				break;
		}
		if (key_restored)
			ret = key_restored;
		context->restore_verified = !key_restored;
	}
	if (patched) {
		for (pass = 0; pass < 3; pass++) {
			restored = zx279133_ppu_hash_write(eth, pc & ~3, original);
			if (!restored)
				break;
		}
		/* Restore the SRAM before resuming, including a late-arriving ME.
		 * The latch executes the displaced query once, as in ppu-trace.
		 */
		for (pass = 0; pass < 3; pass++) {
			mask = readl(eth->pps_base + 0x90004) & 0xff;
			for (me = 0; me < 8; me++) {
				if (!(mask & BIT(me)) ||
				    (readl(eth->pps_base + 0x90100 + me * 4) & 0xffff) != pc)
					continue;
				writel(lower_32_bits(query), eth->pps_base + 0x900cc);
				writel(upper_32_bits(query), eth->pps_base + 0x900d0);
				writel(BIT(me), eth->pps_base + 0x900c0);
			}
			usleep_range(1000, 1100);
		}
		context->restore_verified = !restored && !key_restored;
		context->resume_verified = true;
		if (restored) {
			dev_err(eth->dev, "PPU query capture restore failed at PC %u: %d\n",
				pc, restored);
			ret = restored;
		}
		mask = readl(eth->pps_base + 0x90004) & 0xff;
		for (me = 0; me < 8; me++)
			if ((mask & BIT(me)) &&
			    (readl(eth->pps_base + 0x90100 + me * 4) & 0xffff) == pc)
				context->resume_verified = false;
		if (!context->resume_verified)
			ret = -EIO;
	}
out_gate:
	if (key_patched && !patched)
		context->resume_verified = true;
	if (mask_changed) {
		context->stopped_final = readl(eth->pps_base + 0x90004) & 0xff;
		if (context->stopped_final) {
			context->resume_verified = false;
			ret = -EIO;
		}
		writel((readl(eth->pps_base + 0x90008) & ~0xff) |
		       (interrupt_mask & 0xff), eth->pps_base + 0x90008);
		context->mask_restored = (readl(eth->pps_base + 0x90008) & 0xff) ==
					(interrupt_mask & 0xff);
		if (!context->mask_restored)
			ret = -EIO;
	}
	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_ppu_capture(struct zx279133_eth *eth, u16 pc, u8 *selected,
			 struct zte_nppt_ppu_context *context)
{
	return zx279133_ppu_capture_mode(eth, pc, selected, context, false);
}

int zx279133_ppu_vid_probe(struct zx279133_eth *eth, u8 *selected,
			   struct zte_nppt_ppu_context *context)
{
	if (READ_ONCE(eth->vid_key_active))
		return -EBUSY;
	return zx279133_ppu_capture_mode(eth, 142, selected, context, true);
}

#define ZX279133_PPU_BR_INSN(yes_pc, no_pc, cond) \
	(0x0108000000000000ULL | ((u64)(no_pc) << 31) | \
	 ((u64)(yes_pc) << 15) | ((u64)(cond) & 0x7fffULL))
#define ZX279133_PPU_JMP_INSN(target_pc, cur_pc) \
	ZX279133_PPU_BR_INSN((target_pc), (cur_pc) + 1U, 0x0520U)
#define ZX279133_PPU_CALL_INSN(target_pc) \
	(0x0110000000000520ULL | ((u64)(target_pc) << 15))

#define ZX279133_PPU_IDLE_INSN		0x0018000000000040ULL
#define ZX279133_PPU_OEM_TAIL_START	12208U

#define ZFP_LD_PKT32_L3_INSN(dst_spr, byte_off) \
	(0x0700000000000523ULL | ((u64)((dst_spr) & 0x1fU) << 42) | \
	 ((u64)(0x2800U | (((u32)(byte_off) << 1) & 0x7ffU)) << 16))
#define ZFP_XOR32_R2_R16_INSN		0x06208010100003ffULL
#define ZFP_CBR_INSN(target_pc, src, lsb, width, imm16, cmp_op) \
	(0x0290000000000000ULL | (((u64)((target_pc) >> 6) & 0x7fULL) << 41) | \
	 ((u64)((src) & 0x3fU) << 35) | ((u64)((lsb) & 0x1fU) << 30) | \
	 (((u64)((imm16) >> 5) & 0x7ffULL) << 19) | \
	 (((u64)(target_pc) & 0x3fULL) << 13) | (((u64)(cmp_op) & 7ULL) << 10) | \
	 (((u64)(imm16) & 0x1fULL) << 5) | ((u64)(((width) - 1U) & 0x1fU)))
#define ZFP_CBR_CMP_INSN(target_pc, src, lsb, width, imm16, cmp_op) \
	(0x0008000000000000ULL | ZFP_CBR_INSN(target_pc, src, lsb, width, imm16, cmp_op))
#define ZFP_MOVI_INSN(dst, dst_bit, width, imm16) \
	(0x0100000000000520ULL | ((u64)((dst) & 0x1fU) << 46) | \
	 ((u64)((dst_bit) & 0x1fU) << 41) | \
	 ((u64)((imm16) & (((width) >= 16U) ? 0xffffU : ((1U << (width)) - 1U))) << 25) | \
	 ((u64)(((width) - 1U) & 0x1fU)))

static int zx279133_ppu_scrub_idle_range(struct zx279133_eth *eth,
					 u32 start_pc, u32 words)
{
	static const u64 idle_blk[4] = {
		ZX279133_PPU_IDLE_INSN,
		ZX279133_PPU_IDLE_INSN,
		ZX279133_PPU_IDLE_INSN,
		ZX279133_PPU_IDLE_INSN,
	};
	u32 i;
	int ret;

	if (WARN_ON_ONCE((start_pc & 3U) || (words & 3U)))
		return -EINVAL;
	for (i = 0; i < words; i += 4U) {
		ret = zx279133_ppu_hash_write(eth, (u16)(start_pc + i), idle_blk);
		if (ret)
			return ret;
	}
	return 0;
}

/* Compile-time v3.0 4-zone ZFP PPU slot alignment, overlay & non-overlap locks */
static_assert((ZFP_ESP_PC % 4U) == 0U && ZFP_ESP_PC == ZFP_ZONE_G_START);
static_assert(ZFP_ESP_PC + ZFP_ESP_WORDS == ZFP_PPPOE_PROTO_PC);
static_assert(ZFP_PPPOE_PROTO_PC + ZFP_PPPOE_PROTO_WORDS == ZFP_PPPOE_MAIN_PC);
static_assert(ZFP_PPPOE_MAIN_PC + ZFP_PPPOE_MAIN_WORDS == ZFP_DISP_1936_PC);
static_assert(ZFP_DISP_1936_PC + ZFP_DISP_1936_WORDS == ZFP_X2G5_CORE_PC);
static_assert(ZFP_X2G5_CORE_PC + ZFP_X2G5_CORE_WORDS == ZFP_X2G5_STUB_C_PC);
static_assert(ZFP_X2G5_STUB_C_PC + ZFP_X2G5_STUB_C_WORDS == ZFP_L2B_PC);
static_assert(ZFP_L2B_PC + ZFP_L2B_WORDS == ZFP_L2B_EXT_PC);
static_assert(ZFP_L2B_EXT_PC + ZFP_L2B_EXT_WORDS == ZFP_L2B_EPON_IN_PC);
static_assert(ZFP_L2B_EPON_IN_PC + ZFP_L2B_EPON_IN_WORDS == ZFP_WOE_LOW_OVERLAY_PC);
static_assert(ZFP_WOE_MTK_TX_LOW_PC == ZFP_WOE_LOW_OVERLAY_PC &&
	      ZFP_WOE_QCA_RX_LOW_PC == ZFP_WOE_LOW_OVERLAY_PC);
static_assert((ZFP_WOE_MTK_TX_LOW_WORDS % 4U) == 0U &&
	      (ZFP_WOE_MTK_TX_LOW_132_WORDS % 4U) == 0U &&
	      ZFP_WOE_MTK_TX_LOW_132_WORDS <= ZFP_WOE_MTK_TX_LOW_WORDS);
static_assert(ZFP_WOE_MTK_TX_LOW_PC + ZFP_WOE_MTK_TX_LOW_WORDS == ZFP_WOE_MTK_RX_LOW_PC);
static_assert(ZFP_WOE_MTK_RX_LOW_PC + ZFP_WOE_MTK_RX_UC_LOW_WORDS ==
	      ZFP_WOE_MTK_RX_CBR_LOW_PC &&
	      ZFP_WOE_MTK_RX_UC_LOW_WORDS + ZFP_WOE_MTK_RX_CBR_LOW_WORDS ==
	      ZFP_WOE_MTK_RX_LOW_WORDS);
static_assert(ZFP_WOE_MTK_RX_LOW_PC + ZFP_WOE_MTK_RX_LOW_WORDS == ZFP_TNL_DISP_PC &&
	      ZFP_WOE_LOW_OVERLAY_PC + ZFP_WOE_LOW_OVERLAY_WORDS == ZFP_TNL_DISP_PC);
static_assert((ZFP_WOE_QCA_RX_LOW_WORDS % 4U) == 0U &&
	      ZFP_WOE_QCA_RX_LOW_PC + ZFP_WOE_QCA_RX_LOW_WORDS <= ZFP_TNL_DISP_PC);
static_assert((ZFP_TNL_DISP_PC % 4U) == 0U &&
	      ZFP_TNL_DISP_PC + ZFP_TNL_DISP_WORDS == ZFP_TNL_RSS_DISP_PC &&
	      (ZFP_TNL_RSS_DISP_PC % 4U) == 0U &&
	      ZFP_TNL_RSS_DISP_PC + ZFP_TNL_RSS_DISP_WORDS == ZFP_GOLDEN_RESERVE_PC &&
	      ZFP_GOLDEN_RESERVE_PC < ZFP_CBR_TARGET_LIMIT);
static_assert(ZFP_RSS0_PC == ZFP_ZONE_E1_START &&
	      ZFP_RSS0_PC + ZFP_RSS0_WORDS == ZFP_RSS1_PC &&
	      ZFP_RSS1_PC + ZFP_RSS1_WORDS == ZFP_RSS2_PC &&
	      ZFP_RSS2_PC + ZFP_RSS2_WORDS == ZFP_ONU_V4_PREP_PC);
static_assert(ZFP_ONU_EXT_END_PC == ZX279132_PPU_SE_TRAMP_PC &&
	      ZX279132_PPU_SE_TRAMP_PC + 4U * ZX279132_PPU_SE_TRAMP_MAX ==
	      ZX279132_PPU_PROLOG_SUB_PC &&
	      ZX279132_PPU_PROLOG_SUB_PC + ZX279132_PPU_PROLOG_SUB_WORDS ==
	      ZX279132_PPU_PROLOG_STUB_PC &&
	      (ZX279132_PPU_PROLOG_SUB_PC % 4U) == 0U &&
	      (ZX279132_PPU_PROLOG_STUB_PC % 4U) == 0U &&
	      ZX279132_PPU_PROLOG_STUB_PC +
	      4U * ARRAY_SIZE(zx279132_ppu_entry_pcs) <= ZFP_ZONE_E1_END);
static_assert(ZFP_SQM_PC == ZFP_ZONE_E2A_START &&
	      ZFP_SQM_PC + ZFP_SQM_WORDS == ZFP_ACL_PC &&
	      ZFP_ACL_PC + ZFP_ACL_WORDS == ZFP_WIFI_TX_PC &&
	      ZFP_WIFI_TX_PC + ZFP_WIFI_TX_WORDS == ZFP_WIFI_RX_PC &&
	      ZFP_WIFI_RX_PC + ZFP_WIFI_RX_WORDS == ZFP_WMM_PC &&
	      ZFP_WMM_PC + ZFP_WMM_WORDS == ZFP_WOE_PUNT_PC &&
	      ZFP_WOE_PUNT_PC + ZFP_WOE_PUNT_WORDS == ZFP_WOE_HIGH_OVERLAY_PC);
static_assert(ZFP_WOE_MTK_TX_EXT_PC == ZFP_WOE_HIGH_OVERLAY_PC &&
	      ZFP_WOE_QCA_TX_PC == ZFP_WOE_HIGH_OVERLAY_PC &&
	      ZFP_WOE_MTK_TX_EXT_PC + ZFP_WOE_MTK_TX_EXT_WORDS == ZFP_WOE_MTK_RX_EXT_PC &&
	      ZFP_WOE_MTK_TX_EXT_PC + ZFP_WOE_MTK_TX_EXT_132_WORDS == ZFP_WOE_MTK_RX_EXT_132_PC &&
	      ZFP_WOE_MTK_RX_EXT_PC + ZFP_WOE_MTK_RX_EXT_WORDS ==
	      ZFP_WOE_HIGH_OVERLAY_PC + ZFP_WOE_HIGH_OVERLAY_WORDS &&
	      ZFP_WOE_MTK_RX_EXT_132_PC + ZFP_WOE_MTK_RX_EXT_WORDS <=
	      ZFP_WOE_HIGH_OVERLAY_PC + ZFP_WOE_HIGH_OVERLAY_WORDS &&
	      ZFP_WOE_QCA_TX_PC + ZFP_WOE_QCA_TX_WORDS == ZFP_WOE_QCA_RX_EXT_PC &&
	      ZFP_WOE_QCA_RX_EXT_PC + ZFP_WOE_QCA_RX_EXT_WORDS <=
	      ZFP_WOE_HIGH_OVERLAY_PC + ZFP_WOE_HIGH_OVERLAY_WORDS);
static_assert(ZFP_WOE_HIGH_OVERLAY_PC + ZFP_WOE_HIGH_OVERLAY_WORDS == ZFP_L2B_WIFI_PC &&
	      ZFP_L2B_WIFI_PC + ZFP_L2B_WIFI_WORDS == ZFP_L2B_EPON_EG_PC &&
	      ZFP_L2B_EPON_EG_PC + ZFP_L2B_EPON_EG_WORDS == ZFP_X2G5_IN_PC &&
	      ZFP_X2G5_IN_PC + ZFP_X2G5_IN_WORDS == ZFP_USB_PC &&
	      ZFP_USB_PC + 12U == ZFP_USB_IN_PC &&
	      ZFP_USB_PC + ZFP_USB_WORDS == ZFP_X2G5_STUB_A_PC &&
	      ZFP_X2G5_STUB_A_PC + ZFP_X2G5_STUB_A_WORDS == ZFP_X2G5_STUB_B_PC &&
	      ZFP_X2G5_STUB_B_PC + ZFP_X2G5_STUB_B_WORDS == ZFP_MESH_PC &&
	      ZFP_MESH_PC + ZFP_MESH_WORDS == ZFP_TNL_RET_PC &&
	      ZFP_TNL_RET_PC + ZFP_TNL_RET_WORDS == ZFP_TNL_RSS_BODY_PC &&
	      (ZFP_TNL_RSS_BODY_WORDS % 4U) == 0U &&
	      ZFP_TNL_RSS_BODY_PC + ZFP_TNL_RSS_BODY_WORDS <= ZFP_ZONE_E2A_END);
static_assert(ZFP_ZONE_E2A_END == ZFP_ZONE_E2B_START &&
	      ZFP_TUN_PC == ZFP_ZONE_E2B_START &&
	      ZFP_TUN_PC + ZFP_TUN_WORDS == ZFP_FRAG_PC &&
	      ZFP_FRAG_PC + ZFP_FRAG_WORDS <= ZFP_ZONE_E2B_END &&
	      ZFP_ZONE_E2B_END == ZX279133_PPU_OEM_TAIL_START);

#define ZX279133_PPU_RX_HASH2_TUN_BLK_PC	8776U
#define ZX279133_PPU_RX_HASH2_KEEP_BLK_PC	8880U
#define ZX279133_PPU_PC8196_ORIG	ZX279133_PPU_BR_INSN(8197U, 8456U, 0x28c0U)
#define ZX279133_PPU_PC8196_HOOK	ZX279133_PPU_BR_INSN(8197U, 5272U, 0x28c0U)
#define ZX279133_PPU_PC8464_ORIG	ZX279133_PPU_BR_INSN(8465U, 8730U, 0x28c0U)
#define ZX279133_PPU_PC8464_HOOK	ZX279133_PPU_BR_INSN(8465U, 5282U, 0x28c0U)
#define ZX279133_PPU_PC8740_ORIG	ZX279133_PPU_BR_INSN(8741U, 8893U, 0x28c0U)
#define ZX279133_PPU_PC8740_HOOK	ZX279133_PPU_BR_INSN(8741U, 5293U, 0x28c0U)
#define ZX279133_PPU_PC8779_ORIG	ZX279133_PPU_BR_INSN(8813U, 8780U, 0x2860U)
#define ZX279133_PPU_PC8779_HOOK	ZX279133_PPU_JMP_INSN(ZFP_TUN_PC, 8779U)
#define ZX279133_PPU_PC8883_CLEAR_TUN	0x0107fa0008000522ULL
#define ZX279133_PPU_PC8883_KEEP_TUN	0x0107fe0002000520ULL

/*
 * zfp-esp @ PC 5272..5303 (32 slots in Zone G, hooks zfp-rss @ 8196/8464/8740):
 * Role-inverted dual-stack IPsec ESP (IPPROTO_ESP = 50) symmetric RSS bounce.
 * Relocating zero-CBR zfp-rss (716 slots) to Zone E1 (8192..8907) while keeping
 * this 32-slot `cbr != 50` discriminator in Zone G (< 8192) saves 768 golden
 * slots. Sub0/Sub1 use SPR[16]; Sub2 uses SPR[2] to preserve live SPR[16] QID.
 *
 * Sub0 (PC 8196 <- OEM PC 1558) inherits SPR[6][23:16] = L3_off from OEM PC 131
 * / PC 642. Sub1 (PC 8464 <- OEM PC 1893) and Sub2 (PC 8740 <- OEM PC 2216) are
 * reached by non-TCP/UDP packets that bypassed PC 642 (SPR[6][23:16] == 0), so
 * both prime SPR[6][23:16] = SPR[18][15:8] + SPR[20][23:16] before LD_PKT using
 * the is_ipv6 branch as the 1-cycle RAW guard (also feeding zfp-tnl-rss).
 */
static const u64 zx279133_esp_rss_ext_prog[ZFP_ESP_WORDS] = {
	/* Sub-block 0 @ PC 5272..5281 (caller: PC 8196 no_pc; scratch SPR[16]) */
	0x01080a4c8a4ea860ULL, /* 5272: branch is_ipv6 -> 5277 : 5273 */
	0x0704000028120520ULL, /* 5273: LD_PKT SPR[16] <- L3+9 (v4 proto) */
	0x0000000000000000ULL, /* 5274: NOP (RAW guard) */
	0x0290a480000c2647ULL, /* 5275: cbr SPR[16]!=50 -> PC 5281 */
	0x01080a4e90030520ULL, /* 5276: JMP -> PC 8198 (v4 ESP hit) */
	0x07040000280c0520ULL, /* 5277: LD_PKT SPR[16] <- L3+6 (v6 nexthdr) */
	0x0000000000000000ULL, /* 5278: NOP (RAW guard) */
	0x0290a480000c2647ULL, /* 5279: cbr SPR[16]!=50 -> PC 5281 */
	0x01080a5090138520ULL, /* 5280: JMP -> PC 8231 (v6 ESP hit) */
	0x01080a5110840520ULL, /* 5281: JMP -> PC 8456 (non-ESP miss / zfp-tnl-rss Sub0) */
	/* Sub-block 1 @ PC 5282..5292 (caller: PC 8464 no_pc; scratch SPR[16]) */
	0x0601a092148000e7ULL, /* 5282: SPR[6][23:16] = SPR[18][15:8] + SPR[20][23:16] (L3_off) */
	0x01080a520a542860ULL, /* 5283: branch is_ipv6 -> 5288 : 5284 (RAW guard) */
	0x0704000028120520ULL, /* 5284: LD_PKT SPR[16] <- L3+9 */
	0x0000000000000000ULL, /* 5285: NOP (RAW guard) */
	0x0290a480000d8647ULL, /* 5286: cbr SPR[16]!=50 -> PC 5292 */
	0x01080a5410888520ULL, /* 5287: JMP -> PC 8465 (ESP hit) */
	0x07040000280c0520ULL, /* 5288: LD_PKT SPR[16] <- L3+6 */
	0x0000000000000000ULL, /* 5289: NOP (RAW guard) */
	0x0290a480000d8647ULL, /* 5290: cbr SPR[16]!=50 -> PC 5292 */
	0x01080a5610888520ULL, /* 5291: JMP -> PC 8465 (ESP hit) */
	0x01080a56910d0520ULL, /* 5292: JMP -> PC 8730 (non-ESP miss / zfp-tnl-rss Sub1) */
	/* Sub-block 2 @ PC 5293..5303 (caller: PC 8740 no_pc; MUST use SPR[2]!) */
	0x0601a092148000e7ULL, /* 5293: SPR[6][23:16] = SPR[18][15:8] + SPR[20][23:16] (L3_off) */
	0x01080a578a59a860ULL, /* 5294: branch is_ipv6 -> 5299 : 5295 (RAW guard) */
	0x0700800028120520ULL, /* 5295: LD_PKT SPR[2] <- L3+9 */
	0x0000000000000000ULL, /* 5296: NOP (RAW guard) */
	0x0290a410000ee647ULL, /* 5297: cbr SPR[2]!=50 -> PC 5303 */
	0x01080a5991128520ULL, /* 5298: JMP -> PC 8741 (ESP hit) */
	0x07008000280c0520ULL, /* 5299: LD_PKT SPR[2] <- L3+6 */
	0x0000000000000000ULL, /* 5300: NOP (RAW guard) */
	0x0290a410000ee647ULL, /* 5301: cbr SPR[2]!=50 -> PC 5303 */
	0x01080a5b91128520ULL, /* 5302: JMP -> PC 8741 (ESP hit) */
	0x01080a5c17280520ULL, /* 5303: JMP -> PC 11856 (zfp-frag L3_UNFRAG / zfp-tnl-rss Sub2) */
};

/* zfp-frag @ PC 11856..11867 (Zone E2B): unfragmented non-TCP/UDP/ESP L3 stamp -> PC 8903 */
static const u64 zx279133_l3_unfrag_d12_prog[ZFP_FRAG_WORDS] = {
	0x0700800018600523ULL, /* 11856: LD_META SPR[2] <- meta[0x1860] */
	0x0000000000000000ULL, /* 11857: NOP (RAW guard) */
	0x0100ba0002000520ULL, /* 11858: MOVI SPR[2][29] <- 1 (L3_UNFRAG) */
	0x0100bc0000000521ULL, /* 11859: MOVI SPR[2][31:30] <- 0b00 */
	0x0000000000000000ULL, /* 11860: NOP (RAW guard) */
	0x040000100000061bULL, /* 11861: ST_META meta[0x1860] <- SPR[2] */
	0x0000000000000000ULL, /* 11862: NOP (store guard) */
	0x0108172c11638520ULL, /* 11863: JMP -> PC 8903 (skip 8897 clear) */
	0x0000000000000000ULL, /* 11864: pad */
	0x0000000000000000ULL, /* 11865: pad */
	0x0000000000000000ULL, /* 11866: pad */
	0x0000000000000000ULL, /* 11867: pad */
};


/*
 * zfp-tnl-rss @ Zone G PC 5724..5747 (24 slots) + Zone E2 PC 11200..11315
 * (116 slots, 0 CALL / SPR[1] preserved): symmetric inner-IP (SIP ^ DIP)
 * multi-core RSS hashing for outer protocols 4 (IPIP/4in6), 41 (SIT 6rd/6in6)
 * and 47 (GREv4/GREv6). Reuses outer protocol already loaded by zfp-esp.
 */
#define ZFP_TNL_HASH_PAIR(base_pc, off_a, off_b, fold_pc) \
	ZFP_LD_PKT32_L3_INSN(2U, (off_a)), \
	ZFP_LD_PKT32_L3_INSN(16U, (off_b)), \
	0x0000000000000000ULL, \
	ZFP_XOR32_R2_R16_INSN, \
	ZX279133_PPU_JMP_INSN((fold_pc), (base_pc) + 4U)

#define ZFP_TNL_PROTO_BLK(base_pc, v4_a, v4_b, v6_a, v6_b, fold_pc) \
	ZX279133_PPU_BR_INSN((base_pc) + 6U, (base_pc) + 1U, 0x2860U), \
	ZFP_TNL_HASH_PAIR((base_pc) + 1U, (v4_a), (v4_b), (fold_pc)), \
	ZFP_TNL_HASH_PAIR((base_pc) + 6U, (v6_a), (v6_b), (fold_pc))

#define ZFP_TNL_SUB2_PROTO_BLK(base_pc, v4_a, v4_b, v6_a, v6_b) \
	0x040000f80000069bULL, /* ST_META meta[0x1868] <- SPR[31] */ \
	0x0000000000000000ULL, /* NOP */ \
	0x0507c0800000053fULL, /* SPR[31] <- SPR[16] */ \
	ZFP_TNL_PROTO_BLK((base_pc) + 3U, (v4_a), (v4_b), (v6_a), (v6_b), ZFP_RSS2_PC + 60U)

static const u64 zx279133_zfp_tnl_rss_disp_prog[ZFP_TNL_RSS_DISP_WORDS] = {
	/* Sub0 @ 5724..5731 (proto in SPR[16][7:0]; miss -> 8456) */
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 4U, 16U, 0U, 8U, 4U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 5U, 16U, 0U, 8U, 41U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 6U, 16U, 0U, 8U, 47U, 0U),
	ZX279133_PPU_JMP_INSN(ZFP_RSS0_PC + 264U, ZFP_TNL_RSS_DISP_PC + 3U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 0U, ZFP_TNL_RSS_DISP_PC + 4U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 11U, ZFP_TNL_RSS_DISP_PC + 5U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 22U, ZFP_TNL_RSS_DISP_PC + 6U),
	0x0000000000000000ULL,
	/* Sub1 @ 5732..5739 (proto in SPR[16][7:0]; miss -> 8730) */
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 12U, 16U, 0U, 8U, 4U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 13U, 16U, 0U, 8U, 41U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 14U, 16U, 0U, 8U, 47U, 0U),
	ZX279133_PPU_JMP_INSN(ZFP_RSS1_PC + 270U, ZFP_TNL_RSS_DISP_PC + 11U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 36U, ZFP_TNL_RSS_DISP_PC + 12U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 47U, ZFP_TNL_RSS_DISP_PC + 13U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 58U, ZFP_TNL_RSS_DISP_PC + 14U),
	0x0000000000000000ULL,
	/* Sub2 @ 5740..5747 (proto in SPR[2][7:0], SPR[16] LIVE; miss -> ZFP_FRAG_PC) */
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 20U, 2U, 0U, 8U, 4U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 21U, 2U, 0U, 8U, 41U, 0U),
	ZFP_CBR_INSN(ZFP_TNL_RSS_DISP_PC + 22U, 2U, 0U, 8U, 47U, 0U),
	ZX279133_PPU_JMP_INSN(ZFP_FRAG_PC, ZFP_TNL_RSS_DISP_PC + 19U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 72U, ZFP_TNL_RSS_DISP_PC + 20U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 86U, ZFP_TNL_RSS_DISP_PC + 21U),
	ZX279133_PPU_JMP_INSN(ZFP_TNL_RSS_BODY_PC + 100U, ZFP_TNL_RSS_DISP_PC + 22U),
	0x0000000000000000ULL,
};

static const u64 zx279133_zfp_tnl_rss_body_prog[ZFP_TNL_RSS_BODY_WORDS] = {
	/* Sub0 @ 11200..11235 -> fold @ 8214 */
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 0U,  32U, 36U, 52U, 56U, ZFP_RSS0_PC + 22U),
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 11U, 40U, 56U, 60U, 76U, ZFP_RSS0_PC + 22U),
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 22U, 36U, 40U, 56U, 60U, ZFP_RSS0_PC + 22U),
	0ULL, 0ULL, 0ULL,
	/* Sub1 @ 11236..11271 -> fold @ 8486 */
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 36U, 32U, 36U, 52U, 56U, ZFP_RSS1_PC + 26U),
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 47U, 40U, 56U, 60U, 76U, ZFP_RSS1_PC + 26U),
	ZFP_TNL_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 58U, 36U, 40U, 56U, 60U, ZFP_RSS1_PC + 26U),
	0ULL, 0ULL, 0ULL,
	/* Sub2 @ 11272..11315 -> save SPR[31]/SPR[16] + fold @ 8796 */
	ZFP_TNL_SUB2_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 72U,  32U, 36U, 52U, 56U),
	ZFP_TNL_SUB2_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 86U,  40U, 56U, 60U, 76U),
	ZFP_TNL_SUB2_PROTO_BLK(ZFP_TNL_RSS_BODY_PC + 100U, 36U, 40U, 56U, 60U),
	0ULL, 0ULL,
};

static int zx279133_ppu_check_idle_range(const struct firmware *fw,
					 u32 start_pc, u32 words)
{
	u32 i;

	if (fw->size != 103456 || 16U + (start_pc + words) * 8U > fw->size)
		return -ESTALE;
	for (i = 0; i < words; i++) {
		if (get_unaligned_be64(fw->data + 16 + (start_pc + i) * 8) !=
		    ZX279133_PPU_IDLE_INSN)
			return -ESTALE;
	}
	return 0;
}

static int zx279133_ppu_rx_hash_prepare(struct zx279133_eth *eth,
					const struct firmware *fw,
					bool *esp_active)
{
	static const u64 esp_hooks[3] = {
		ZX279133_PPU_PC8196_HOOK,
		ZX279133_PPU_PC8464_HOOK,
		ZX279133_PPU_PC8740_HOOK,
	};
	const struct zx279133_rx_hash_program *programs = rx_hash_ipv6 ?
		zx279133_rx_hash_ipv6_programs : zx279133_rx_hash_programs;
	bool want_esp = rx_hash_ipv6 && rx_hash_esp;
	unsigned int which, i;
	int ret;

	*esp_active = false;
	if (want_esp) {
		if (programs[0].inst[4] != ZX279133_PPU_PC8196_ORIG ||
		    programs[1].inst[4] != ZX279133_PPU_PC8464_ORIG ||
		    programs[2].inst[4] != ZX279133_PPU_PC8740_ORIG ||
		    zx279133_ppu_check_idle_range(fw, ZFP_ESP_PC,
						  ZFP_ESP_WORDS) ||
		    zx279133_ppu_check_idle_range(fw, ZFP_FRAG_PC,
						  ZFP_FRAG_WORDS)) {
			dev_warn(eth->dev,
				 "RX hash ESP anchor mismatch; retaining TCP/UDP RSS only\n");
			want_esp = false;
		} else {
			u64 esp_img[ZFP_ESP_WORDS];
			bool want_tnl_rss =
				!zx279133_ppu_check_idle_range(
					fw, ZFP_TNL_RSS_DISP_PC,
					ZFP_TNL_RSS_DISP_WORDS) &&
				!zx279133_ppu_check_idle_range(
					fw, ZFP_TNL_RSS_BODY_PC,
					ZFP_TNL_RSS_BODY_WORDS);

			memcpy(esp_img, zx279133_esp_rss_ext_prog,
			       sizeof(esp_img));
			for (i = 0; i < ARRAY_SIZE(zx279133_l3_unfrag_d12_prog);
			     i += 4) {
				ret = zx279133_ppu_hash_write(
					eth, ZFP_FRAG_PC + i,
					&zx279133_l3_unfrag_d12_prog[i]);
				if (ret)
					return ret;
			}
			if (want_tnl_rss) {
				for (i = 0; i < ARRAY_SIZE(zx279133_zfp_tnl_rss_body_prog);
				     i += 4) {
					ret = zx279133_ppu_hash_write(
						eth, ZFP_TNL_RSS_BODY_PC + i,
						&zx279133_zfp_tnl_rss_body_prog[i]);
					if (ret)
						return ret;
				}
				for (i = 0; i < ARRAY_SIZE(zx279133_zfp_tnl_rss_disp_prog);
				     i += 4) {
					ret = zx279133_ppu_hash_write(
						eth, ZFP_TNL_RSS_DISP_PC + i,
						&zx279133_zfp_tnl_rss_disp_prog[i]);
					if (ret)
						return ret;
				}
				esp_img[9] = ZX279133_PPU_JMP_INSN(
					ZFP_TNL_RSS_DISP_PC + 0U, ZFP_ESP_PC + 9U);
				esp_img[20] = ZX279133_PPU_JMP_INSN(
					ZFP_TNL_RSS_DISP_PC + 8U, ZFP_ESP_PC + 20U);
				esp_img[31] = ZX279133_PPU_JMP_INSN(
					ZFP_TNL_RSS_DISP_PC + 16U, ZFP_ESP_PC + 31U);
				WRITE_ONCE(eth->zfp_tnl_rss_active, true);
			}
			for (i = 0; i < ARRAY_SIZE(esp_img); i += 4) {
				ret = zx279133_ppu_hash_write(
					eth, ZFP_ESP_PC + i, &esp_img[i]);
				if (ret)
					return ret;
			}
		}
	}

	/* Publish and verify all rx_hash bodies in Zone E1 (8192..8907) before hooks. */
	for (which = 0; which < ARRAY_SIZE(zx279133_rx_hash_programs); which++) {
		const struct zx279133_rx_hash_program *p = &programs[which];
		u64 block[4];
		unsigned int j;

		ret = zx279133_ppu_check_idle_range(fw, p->start, p->count);
		if (ret)
			return ret;
		for (i = 0; i < p->count; i += 4) {
			memcpy(block, p->inst + i, sizeof(block));
			if (want_esp && i == 4)
				block[0] = esp_hooks[which];
			for (j = 0; j < p->map_count; j++) {
				unsigned int offset = p->map[j].offset;
				u8 map = eth->rx_rss_map[p->map[j].port];

				if (offset < i || offset >= i + 4)
					continue;
				block[offset - i] &= ~BIT_ULL(27);
				block[offset - i] |=
					(u64)((map >> p->map[j].bucket) & 1) << 27;
			}
			ret = zx279133_ppu_hash_write(eth, p->start + i, block);
			if (ret)
				return ret;
		}
	}
	for (which = 0; which < ARRAY_SIZE(zx279133_rx_hash_programs); which++) {
		const struct zx279133_rx_hash_program *p = &programs[which];
		u64 block[4];

		for (i = 0; i < 4; i++)
			block[i] = get_unaligned_be64(fw->data + 16 + ((p->hook & ~3) + i) * 8);
		block[p->hook & 3] = ZX279133_PPU_JMP_INSN(p->start, p->hook);
		ret = zx279133_ppu_hash_write(eth, p->hook & ~3, block);
		if (ret)
			return ret;
	}
	*esp_active = want_esp;
	return 0;
}

/*
 * SoC-level IPv6 / 4in6 outer-VID key injection for mcode_intel.bin
 * (PC 2914/2943 4in6 + PC 3271/3326/3384/3393 IPv6 Pass 1). Applies across
 * both DSA-switched (SR1010 / SR1010 Max) and direct multi-port/PON boards.
 */
static int zx279133_ppu_v6_vid_prepare(struct zx279133_eth *eth,
				       const struct firmware *fw)
{
	static const struct {
		u16 base_pc;
		u8 slot;
		u64 word;
	} v6_vid_patches[] = {
		{ 2912, 2, 0x0500c09c0000852bULL },
		{ 2940, 3, 0x0500c09c0000852bULL },
		{ 3268, 3, 0x0704c00018680523ULL },
		{ 3324, 2, 0x0500c09c0000852bULL },
		{ 3384, 0, 0x0500c09c0000852bULL },
		{ 3392, 1, 0x0500c09c0000852bULL },
	};
	u64 block[4];
	unsigned int p, i;
	int ret;

	if (fw->size != 103456 ||
	    get_unaligned_be64(fw->data + 16 + 2914 * 8) !=
		    0x0010c0000000001fULL ||
	    get_unaligned_be64(fw->data + 16 + 2943 * 8) !=
		    0x0010c0000000001fULL ||
	    get_unaligned_be64(fw->data + 16 + 3271 * 8) !=
		    0x0000000000000000ULL ||
	    get_unaligned_be64(fw->data + 16 + 3326 * 8) !=
		    0x0010c0000000001fULL ||
	    get_unaligned_be64(fw->data + 16 + 3384 * 8) !=
		    0x0010c0000000001fULL ||
	    get_unaligned_be64(fw->data + 16 + 3393 * 8) !=
		    0x0010c0000000001fULL)
		return -ESTALE;

	for (p = 0; p < ARRAY_SIZE(v6_vid_patches); p++) {
		u16 bpc = v6_vid_patches[p].base_pc;

		for (i = 0; i < 4; i++)
			block[i] = get_unaligned_be64(
				fw->data + 16 + (bpc + i) * 8);
		block[v6_vid_patches[p].slot] = v6_vid_patches[p].word;
		ret = zx279133_ppu_hash_write(eth, bpc, block);
		if (ret)
			return ret;
	}

	return 0;
}

static int zx279133_ppu_sg351_pppoe_prepare(struct zx279133_eth *eth,
					    const struct firmware *fw)
{
	/* Zone E1 (8944..8955): SPA PKT_TYPE[256,257,384,385] = 0x00f7e2f0 */
	static const u64 sg351_omci_rx_tramp[12] = {
		0x0701400018280523ULL, /* 8944: LD_META SPR[5]  <- meta[0x1828] */
		0x0707800018100523ULL, /* 8945: LD_META SPR[30] <- meta[0x1810] */
		0x0704000018580523ULL, /* 8946: LD_META SPR[16] <- meta[0x1858] */
		0x010144001e000525ULL, /* 8947: MOVI SPR[5][2+:6]  <- 0x0f (CPU) */
		0x01078e0334000528ULL, /* 8948: MOVI SPR[30][7+:9] <- 0x19a (Q7) */
		0x0000000000000000ULL, /* 8949: NOP (pipeline hazard guard) */
		0x040000280000029bULL, /* 8950: ST_META meta[0x1828] <- SPR[5] */
		0x040000f00000011bULL, /* 8951: ST_META meta[0x1810] <- SPR[30] */
		0x0400008000000799ULL, /* 8952: ST_META meta[0x1878] <- SPR[16] */
		0x0018000000000000ULL, /* 8953: COMMIT_EOP */
		0x0000000000000000ULL, /* 8954: pad */
		0x0000000000000000ULL, /* 8955: pad */
	};
	/* Zone G (5308..5315): self-CBR tun_4in6==2 -> 5311 (< 8192) */
	static const u64 sg351_pppoe_tramp[8] = {
		0x001080000000001fULL, /* 5308: SPR[2] = 0 (IPv4 / 4in6 default) */
		0x0290a5078007e041ULL, /* 5309: if WANID.tun_4in6 == 2 -> 5311 */
		0x0100800004002867ULL, /* 5310: if SPR[10][3] == 0 (single-pass IPv6) SPR[2]=2 */
		0x0290230680014041ULL, /* 5311: if WANID.pppoe == 2 (POP)  -> PC 1098 */
		0x0290230680036021ULL, /* 5312: if WANID.pppoe == 1 (PUSH) -> PC 1115 */
		0x01080a6101940520ULL, /* 5313: else -> PC 808 */
		0x0000000000000000ULL, /* 5314: pad */
		0x0000000000000000ULL, /* 5315: pad */
	};
	/* Zone E1 (8908..8911): zero CBR */
	static const u64 sg351_v4_up_prep_tramp[4] = {
		0x0503c13000000525ULL, /* 8908: SPR[15][5:0] = fast[20][5:0] */
		0x050401300000052fULL, /* 8909: SPR[16][15:0] = fast[20..21] (gemport) */
		0x0103c00000004d25ULL, /* 8910: Active-Low: fast[29] BIT(1)==0 -> SPR[15]=0 */
		0x01081168014e8520ULL, /* 8911: -> PC 669 */
	};
	/* Zone E1 (8912..8915): zero CBR */
	static const u64 sg351_v6_up_prep_tramp[4] = {
		0x0503c0d800000525ULL, /* 8912: SPR[15][5:0] = SPR[27][5:0] */
		0x050400d80000052fULL, /* 8913: SPR[16][15:0] = SPR[27][15:0] (gemport) */
		0x0103c00000002525ULL, /* 8914: Active-Low: SPR[9] BIT(9)==0 -> SPR[15]=0 */
		0x0108116a06d10520ULL, /* 8915: -> PC 3490 */
	};
	/* Zone E1 (8916..8919): CBR target 362 < 8192 */
	static const u64 sg351_up_egress_tramp[4] = {
		0x02900a7800054007ULL, /* 8916: if SPR[15] == 0 -> PC 362 (TM USCH/UOPC) */
		0x010801a608e05820ULL, /* 8917: else original PC 843 -> PC 4544 / PC 844 */
		0x0000000000000000ULL,
		0x0000000000000000ULL,
	};
	/* Zone E1 (8920..8923): CBR target 1104 < 8192 */
	static const u64 sg351_pppoe_pop_proto_tramp[4] = {
		0x0290221000020007ULL, /* 8920: if SPR[2].0 == 0 -> PC 1104 (0x0800) */
		0x0100c10dba00052fULL, /* 8921: IPv6: SPR[3][15:0] = 0x86dd */
		0x0108116d82280520ULL, /* 8922: -> PC 1104 */
		0x0000000000000000ULL, /* 8923: pad */
	};
	/* Zone G (5304..5307): self-CBR tun_4in6==1 -> 5306 (< 8192) */
	static const u64 sg351_pppoe_proto_tramp[4] = {
		0x0290a50780074021ULL, /* 5304: if WANID.tun_4in6 == 1 -> PC 5306 */
		0x0290221000068007ULL, /* 5305: if SPR[2].0 == 0 -> PC 1140 (0x0021) */
		0x0107c000ae00052fULL, /* 5306: IPv6 / 4in6: SPR[31][15:0] = 0x0057 */
		0x01080a5e023a0520ULL, /* 5307: -> PC 1140 */
	};
	/* Zone E1 (8924..8927): CBR target 808 < 8192 */
	static const u64 sg351_pppoe_ret_tramp[4] = {
		0x0290181000050007ULL, /* 8924: if SPR[2] == 0 -> PC 808 (IPv4 / 4in6) */
		0x0290181000050047ULL, /* 8925: if SPR[2] == 2 -> PC 808 (single-pass IPv6) */
		0x050180a400000527ULL, /* 8926: Pass-2 IPv6: displaced PC 3579 */
		0x0108117006fe0520ULL, /* 8927: -> PC 3580 */
	};
	/* Zone E1 (8928..8935): CBR targets 1098/1115 < 8192 */
	static const u64 sg351_v6_pppoe_tramp[8] = {
		0x0100800002000527ULL, /* 8928: SPR[2].0 = 1 (IPv6 caller at PC 3579) */
		0x0290230680014041ULL, /* 8929: if WANID.pppoe == 2 (POP)  -> PC 1098 */
		0x0290230680036021ULL, /* 8930: if WANID.pppoe == 1 (PUSH) -> PC 1115 */
		0x050180a400000527ULL, /* 8931: displaced PC 3579: SPR[6] = SPR[20].2 */
		0x0108117286fe0520ULL, /* 8932: -> PC 3580 */
		0x0000000000000000ULL, /* 8933: pad */
		0x0000000000000000ULL, /* 8934: pad */
		0x0000000000000000ULL, /* 8935: pad */
	};
	/* Zone E1 (8936..8943): SPA mem[10/12] addr 0 = 0x00c045d1 */
	u64 sg351_xmac0_ctrl_tramp[8] = {
		0x0700c00018580523ULL, /* 8936: LD_META SPR[3] <- meta[0x1858] */
		0x0000000000000000ULL, /* 8937: NOP */
		0x0100f40000000525ULL | ((u64)(eth->primary_hw_port & 0x3fU) << 25),
				       /* 8938: MOVI SPR[3][31:26] <- primary_hw_port */
		0x0000000000000000ULL, /* 8939: NOP */
		0x040000180000059bULL, /* 8940: ST_META meta[0x1858] <- SPR[3] */
		0x0108117701188520ULL, /* 8941: JMP -> PC 561 */
		0x0000000000000000ULL, /* 8942: pad */
		0x0000000000000000ULL, /* 8943: pad */
	};
	/*
	 * zfp-acl @ PC 10808..10823 (Zone E2, hook PC 612 My-MAC==1: 622 -> 10808):
	 * Direct multi-port L3/PPPoE-only LAN ingress SMAC upload PLCR (CALL 2450).
	 * Zero CBR and zero 0x533/0x30..0x33 -> native on ZX279133 & ZX279132.
	 */
	static const u64 sg351_mac_up_plcr_v2_tramp[16] = {
		0x0108151c81375f40ULL, /* 10808: if !mac_global -> PC 622 */
		0x0108151d01373220ULL, /* 10809: if iswanport  -> PC 622 */
		0x0010c0000000001fULL, /* 10810: MOVI SPR[3] <- 0 (OEM PC 598) */
		0x0500c09c00005a0bULL, /* 10811: copy SPR[3][11:0] <- SPR[19] VID if vid_en */
		0x0000000000000000ULL, /* 10812: NOP (RAW guard) */
		0x0550001800000521ULL, /* 10813: copy KEY[0..1] <- SPR[3][15:0] */
		0x07502000080c0525ULL, /* 10814: LD KEY[2..7] <- PKT[L2+6] SA MAC */
		0x0018000120800004ULL, /* 10815: ZCAM SDT 9 lookup -> RES[4..7] */
		0x0108152081374be0ULL, /* 10816: if SDT 9 miss -> PC 622 */
		0x0502012fc0000520ULL, /* 10817: SPR[8][0] <- RES[5][31] (upload_limit) */
		0x0000000000000000ULL, /* 10818: NOP (RAW guard) */
		0x0110000004c91800ULL, /* 10819: CALL 2450 if SPR[8][0]==1 */
		0x0102000000000520ULL, /* 10820: MOVI SPR[8][0] <- 0 */
		0x0108152301370520ULL, /* 10821: JMP -> PC 622 */
		0x0000000000000000ULL, /* 10822: pad */
		0x0000000000000000ULL, /* 10823: pad */
	};
	u64 block[4];
	unsigned int i;
	int ret;

	if (get_unaligned_be64(fw->data + 16 + 5 * 8) !=
		    0x0700c00018580523ULL ||
	    get_unaligned_be64(fw->data + 16 + 7 * 8) !=
		    0x0100f4000a000525ULL ||
	    get_unaligned_be64(fw->data + 16 + 9 * 8) !=
		    0x040000180000059bULL ||
	    get_unaligned_be64(fw->data + 16 + 606 * 8) !=
		    0x0108012f88114bc0ULL ||
	    get_unaligned_be64(fw->data + 16 + 607 * 8) !=
		    0x0290128c00144127ULL ||
	    get_unaligned_be64(fw->data + 16 + 612 * 8) !=
		    0x0108013281372840ULL ||
	    get_unaligned_be64(fw->data + 16 + 668 * 8) !=
		    0x0503c13000000525ULL ||
	    get_unaligned_be64(fw->data + 16 + 807 * 8) !=
		    0x0290230680014041ULL ||
	    get_unaligned_be64(fw->data + 16 + 843 * 8) !=
		    0x010801a608e05820ULL ||
	    get_unaligned_be64(fw->data + 16 + 1103 * 8) !=
		    0x0100c10dba00286fULL ||
	    get_unaligned_be64(fw->data + 16 + 1114 * 8) !=
		    0x0108022d81940520ULL ||
	    get_unaligned_be64(fw->data + 16 + 1138 * 8) !=
		    0x0107c000ae00286fULL ||
	    get_unaligned_be64(fw->data + 16 + 1144 * 8) !=
		    0x0108023c80918520ULL ||
	    get_unaligned_be64(fw->data + 16 + 3489 * 8) !=
		    0x0503c0d800000525ULL ||
	    get_unaligned_be64(fw->data + 16 + 3579 * 8) !=
		    0x050180a400000527ULL ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_SG351_PPPOE_PROTO_PC, 12U) ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_SG351_V4_PREP_PC, 48U) ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_SG351_D14_V2_PC, 16U))
		return -ESTALE;

	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_V4_PREP_PC,
				      sg351_v4_up_prep_tramp);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_V6_PREP_PC,
				      sg351_v6_up_prep_tramp);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_UP_EGRESS_PC,
				      sg351_up_egress_tramp);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_POP_PROTO_PC,
				      sg351_pppoe_pop_proto_tramp);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_PPPOE_PROTO_PC,
				      sg351_pppoe_proto_tramp);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SG351_PPPOE_RET_PC,
				      sg351_pppoe_ret_tramp);
	if (ret)
		return ret;
	if (eth->has_pon_port) {
		for (i = 0; i < ARRAY_SIZE(sg351_omci_rx_tramp); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_SG351_OMCI_RX_PC + i,
				&sg351_omci_rx_tramp[i]);
			if (ret)
				return ret;
		}
	}
	for (i = 0; i < ARRAY_SIZE(sg351_v6_pppoe_tramp); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZX279133_PPU_SG351_V6_PPPOE_PC + i,
			&sg351_v6_pppoe_tramp[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(sg351_xmac0_ctrl_tramp); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZX279133_PPU_SG351_XMAC0_CTRL_PC + i,
			&sg351_xmac0_ctrl_tramp[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(sg351_pppoe_tramp); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZX279133_PPU_SG351_PPPOE_MAIN_PC + i,
			&sg351_pppoe_tramp[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(sg351_mac_up_plcr_v2_tramp); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZX279133_PPU_SG351_D14_V2_PC + i,
			&sg351_mac_up_plcr_v2_tramp[i]);
		if (ret)
			return ret;
	}

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (604 + i) * 8);
	/* PC 606: no_pc -> 607, yes_pc -> 1145 (RES[4][30] sa_drop; PC 605 punts roam) */
	block[2] = 0x0108012f823ccbc0ULL;
	ret = zx279133_ppu_hash_write(eth, 604, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (612 + i) * 8);
	/* PC 612: My-MAC==1 -> 10808 (zfp-acl L3/PPPoE upload PLCR), no -> 613 */
	block[0] = ZX279133_PPU_BR_INSN(ZX279133_PPU_SG351_D14_V2_PC, 613U, 0x2840U);
	ret = zx279133_ppu_hash_write(eth, 612, block);
	if (ret)
		return ret;

	/*
	 * zfp-tnl @ Zone G PC 5716..5723 (8 slots) + Zone E2 PC 11196..11199
	 * (4 slots): closes the single-pass 4in6 & PPPoE+4in6 encapsulation gap
	 * at PC 805 -> PC 3079..3130 -> ZFP_PPPOE_MAIN_PC (5308) across all
	 * direct multi-port / PON boards while preserving SPR[2][1:0] via BIT(2).
	 */
	if (get_unaligned_be64(fw->data + 16 + 805 * 8) ==
		    0x02905f078004e041ULL &&
	    get_unaligned_be64(fw->data + 16 + 3079 * 8) ==
		    0x0108060400912c80ULL &&
	    get_unaligned_be64(fw->data + 16 + 3120 * 8) ==
		    0x0108061880910520ULL &&
	    get_unaligned_be64(fw->data + 16 + 3130 * 8) ==
		    0x0108061d80910520ULL &&
	    !zx279133_ppu_check_idle_range(fw, ZFP_TNL_DISP_PC,
					   ZFP_TNL_DISP_WORDS) &&
	    !zx279133_ppu_check_idle_range(fw, ZFP_TNL_RET_PC,
					   ZFP_TNL_RET_WORDS)) {
		static const u64 zfp_tnl_disp[ZFP_TNL_DISP_WORDS] = {
			0x02905f078004e041ULL, /* 5716: r32[31:30]==2 -> 3047 (DECAP) */
			ZFP_CBR_INSN(ZFP_TNL_DISP_PC + 4U, 32U, 30U, 2U, 1U, 0U),
			ZX279133_PPU_JMP_INSN(806U, ZFP_TNL_DISP_PC + 2U),
			0x0000000000000000ULL,
			ZFP_MOVI_INSN(2U, 2U, 1U, 1U), /* 5720: SPR[2][2] <- 1 */
			ZX279133_PPU_JMP_INSN(3079U, ZFP_TNL_DISP_PC + 5U),
			0x0000000000000000ULL,
			0x0000000000000000ULL,
		};
		static const u64 zfp_tnl_ret[ZFP_TNL_RET_WORDS] = {
			ZFP_CBR_INSN(290U, 2U, 2U, 1U, 0U, 0U),
			ZFP_MOVI_INSN(2U, 2U, 1U, 0U), /* 11197: SPR[2][2] <- 0 */
			ZX279133_PPU_JMP_INSN(ZFP_PPPOE_MAIN_PC,
					      ZFP_TNL_RET_PC + 2U),
			0x0000000000000000ULL,
		};
		u64 rblk[4];

		for (i = 0; i < ARRAY_SIZE(zfp_tnl_disp); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZFP_TNL_DISP_PC + i, &zfp_tnl_disp[i]);
			if (ret)
				return ret;
		}
		ret = zx279133_ppu_hash_write(eth, ZFP_TNL_RET_PC, zfp_tnl_ret);
		if (ret)
			return ret;

		ret = zx279133_ppu_instruction_read(eth, 3076, rblk);
		if (ret)
			return ret;
		rblk[3] = ZX279133_PPU_BR_INSN(ZFP_TNL_RET_PC, 3080U, 0x2c80U);
		ret = zx279133_ppu_hash_write(eth, 3076, rblk);
		if (ret)
			return ret;

		ret = zx279133_ppu_instruction_read(eth, 3120, rblk);
		if (ret)
			return ret;
		rblk[0] = ZX279133_PPU_JMP_INSN(ZFP_TNL_RET_PC, 3120U);
		ret = zx279133_ppu_hash_write(eth, 3120, rblk);
		if (ret)
			return ret;

		ret = zx279133_ppu_instruction_read(eth, 3128, rblk);
		if (ret)
			return ret;
		rblk[2] = ZX279133_PPU_JMP_INSN(ZFP_TNL_RET_PC, 3130U);
		ret = zx279133_ppu_hash_write(eth, 3128, rblk);
		if (ret)
			return ret;

		WRITE_ONCE(eth->zfp_tnl_4in6_active, true);
	}

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (804 + i) * 8);
	if (READ_ONCE(eth->zfp_tnl_4in6_active))
		block[1] = ZX279133_PPU_JMP_INSN(ZFP_TNL_DISP_PC, 805U);
	block[3] = ZX279133_PPU_JMP_INSN(ZFP_PPPOE_MAIN_PC, 807U);
	ret = zx279133_ppu_hash_write(eth, 804, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (1100 + i) * 8);
	block[3] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_POP_PROTO_PC, 1103U);
	ret = zx279133_ppu_hash_write(eth, 1100, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (1112 + i) * 8);
	block[2] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_PPPOE_RET_PC, 1114U);
	ret = zx279133_ppu_hash_write(eth, 1112, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (1136 + i) * 8);
	block[2] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_PPPOE_PROTO_PC, 1138U);
	ret = zx279133_ppu_hash_write(eth, 1136, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (1144 + i) * 8);
	block[0] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_PPPOE_RET_PC, 1144U);
	ret = zx279133_ppu_hash_write(eth, 1144, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (668 + i) * 8);
	block[0] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_V4_PREP_PC, 668U);
	ret = zx279133_ppu_hash_write(eth, 668, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (3488 + i) * 8);
	block[1] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_V6_PREP_PC, 3489U);
	ret = zx279133_ppu_hash_write(eth, 3488, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (3576 + i) * 8);
	block[3] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_V6_PPPOE_PC, 3579U);
	ret = zx279133_ppu_hash_write(eth, 3576, block);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		block[i] = get_unaligned_be64(fw->data + 16 + (840 + i) * 8);
	block[3] = ZX279133_PPU_JMP_INSN(ZX279133_PPU_SG351_UP_EGRESS_PC, 843U);
	return zx279133_ppu_hash_write(eth, 840, block);
}

/* zfp-sqm @ PC 10800..10807 (Zone E2, hooked at PC 2334 when NPU-SQM enabled) */
#define ZX279133_PPU_PC289_ORIG		0x029064efc0000020ULL
#define ZX279133_PPU_PC806_ORIG		0x029062e7c0036020ULL
#define ZX279133_PPU_PC2334_ORIG	0x050640e680008524ULL
#define ZX279133_PPU_PC2334_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_SQM_D07_PC, 2334U)

static const u64 zx279133_sqm_ext_prog[ZX279133_PPU_SQM_D07_WORDS] = {
	0x050640e680008524ULL, /* 10800: zfp-sqm: copy SPR[25][4:0] <- SPR[28][30:26], clr=1 */
	0x029048e7c0040000ULL, /* 10801: zfp-sqm: cbr SPR[28][31]==0 -> PC 2336 (<8192) */
	0x05064aee80000525ULL, /* 10802: zfp-sqm: copy SPR[25][10:5] <- SPR[29][31:26], clr=0 */
	0x0000000000000000ULL, /* 10803: zfp-sqm: NOP (RAW guard) */
	0x050656e7c0000520ULL, /* 10804: zfp-sqm: copy SPR[25][11] <- SPR[28][31] (=1), clr=0 */
	0x0108151b04908520ULL, /* 10805: zfp-sqm: branch -> PC 2337 */
	0x0000000000000000ULL, /* 10806: zfp-sqm: pad */
	0x0000000000000000ULL, /* 10807: zfp-sqm: pad */
};

static int zx279133_ppu_sqm_ext_prepare(struct zx279133_eth *eth,
					const struct firmware *fw)
{
	unsigned int i;
	int ret;

	eth->ppu_sqm_ext_loaded = false;
	WRITE_ONCE(eth->ppu_sqm_ext_active, false);
	if (fw->size != 103456 ||
	    get_unaligned_be64(fw->data + 16 + 2334 * 8) !=
		    ZX279133_PPU_PC2334_ORIG ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_SQM_D07_PC,
					  ZX279133_PPU_SQM_D07_WORDS))
		return 0;

	for (i = 0; i < ARRAY_SIZE(zx279133_sqm_ext_prog); i += 4) {
		ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_SQM_D07_PC + i,
					      &zx279133_sqm_ext_prog[i]);
		if (ret)
			return ret;
	}
	eth->ppu_sqm_ext_loaded = true;
	return 0;
}

#define ZX279133_PPU_PC1936_ORIG	0x02903e4e40068020ULL
#define ZX279133_PPU_PC4842_ORIG	0x01100000051131e0ULL
#define ZX279133_PPU_PC1936_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_DISP_1936_PC, 1936U)
#define ZX279133_PPU_PC4842_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D15A_PC, 4842U)
#define ZX279133_PPU_DISP1936_USB_CBR	0x0290a64f000120c3ULL

/*
 * Unified PC 1936 flat dispatcher @ PC 5316..5323 (8 golden slots total):
 *  - 5316: SPR[9][31:28] == 0x5 (Wi-Fi) -> 5320 -> 10840 (D-15b_body_ext)
 *  - 5317: SPR[9][31:28] == 0x6 (USB)   -> 5321 -> 11148 (D-22c_body_ext;
 *          armed by usb_d22_prepare after 11136..11163 is verified in IRAM)
 */
static const u64 zx279133_disp_1936_prog[ZX279133_PPU_DISP_1936_WORDS] = {
	0x0290a64f000100a3ULL, /* 5316: if SPR[9][31:28] == 0x5 -> PC 5320 */
	0x0000000000000000ULL, /* 5317: USB slot (armed when usb_d22_loaded) */
	0x02903e4e40068020ULL, /* 5318: replay OEM PC 1936 (SPR[9][25]==1 -> 2036) */
	ZX279133_PPU_JMP_INSN(1937U, ZX279133_PPU_DISP_1936_PC + 3U),
	ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D15B_PC,
			      ZX279133_PPU_DISP_1936_PC + 4U),
	ZX279133_PPU_JMP_INSN(ZX279133_PPU_USB_D22C_PC,
			      ZX279133_PPU_DISP_1936_PC + 5U),
	0x0000000000000000ULL, /* 5322: pad */
	0x0000000000000000ULL, /* 5323: pad */
};

/* D-15a_ext (10824..10839) + D-15b_body_ext (10840..10847): 0 golden slots */
static const u64 zx279133_wifi_d15_ext_prog[ZX279133_PPU_WIFI_D15A_WORDS +
					    ZX279133_PPU_WIFI_D15B_WORDS] = {
	/* D-15a_ext @ PC 10824..10839: WiFi egress -> IDM Q11/Q15 via [r2.0] branch */
	0x010401000000052fULL, /* 10824: MOVI SPR[16][15:0]  <- 0x8000 */
	0x010420ae8c00052fULL, /* 10825: MOVI SPR[16][31:16] <- 0x5746 ('WF') */
	0x0504007800000525ULL, /* 10826: copy SPR[16][5:0]   <- SPR[15][5:0] (da_port) */
	0x0500807800008520ULL, /* 10827: copy SPR[2][0]      <- SPR[15][0], clr=1 (RAW slot) */
	0x040000800000061bULL, /* 10828: ST_META meta[0x1860] <- SPR[16] */
	0x01046000c8000527ULL, /* 10829: MOVI SPR[17][23:16] <- 0x64 (2-cycle r2 guard) */
	0x0108152795289000ULL, /* 10830: [r2.0] yes=10833 (odd) no=10831 (even) */
	0x010420033c00052fULL, /* 10831: even vport: SPR[16][31:16] <- 0x019e (Q11, CPU1) */
	0x0108152895290520ULL, /* 10832: JMP -> PC 10834 */
	0x010420034400052fULL, /* 10833: odd vport:  SPR[16][31:16] <- 0x01a2 (Q15, CPU0) */
	0x0102a40000000520ULL, /* 10834: MOVI SPR[10][18] <- 0 (OEM PC 4921) */
	0x0105e00000000527ULL, /* 10835: MOVI SPR[23][23:16] <- 0 */
	0x0108152a84698520ULL, /* 10836: JMP -> PC 2259 (VLAN commit + EOP) */
	0x0000000000000000ULL, /* 10837: pad */
	0x0000000000000000ULL, /* 10838: pad */
	0x0000000000000000ULL, /* 10839: pad */
	/* D-15b_body_ext @ PC 10840..10847: WiFi upstream ingress -> PC 561 */
	0x0700c00018580523ULL, /* 10840: LD_META SPR[3] <- meta[0x1858] */
	0x010400000000052fULL, /* 10841: MOVI SPR[16][15:0]  <- 0 (delay slot) */
	0x010420000000052fULL, /* 10842: MOVI SPR[16][31:16] <- 0 */
	0x0500f44c00000525ULL, /* 10843: copy SPR[3][31:26] <- SPR[9][21:16] (vport) */
	0x0408000018d8061fULL, /* 10844: CLR meta[0x18d8] (+ RAW guard) */
	0x040000180000059bULL, /* 10845: ST_META meta[0x1858] <- SPR[3] */
	0x040000800000061bULL, /* 10846: ST_META meta[0x1860] <- SPR[16] */
	0x0108153001188520ULL, /* 10847: JMP -> PC 561 */
};

/*
 * Hardware-gated WOE PPU trampolines (loaded only when DT `&woe` and >= 1 PCIe
 * controller are available; 0 WOE slots loaded on non-Wi-Fi / PCIe-disabled boards):
 *  - Shared Zone E2 resident blocks (both MT7916 & QCN9224):
 *      * D-17_ext @ PC 10848..10875 (28 slots): isolation/hairpin/WMM/MC2UC
 *      * D-16b_punt_stub @ PC 10876..10895 (20 slots): clean 0x62/0x63 punt
 *  - Mutually-exclusive dual overlay across Zone G (5640..5715) & Zone E2 (10896..11099):
 *      * Variant A (!woe_ext_desc_32b, mt76 MT7916): Zone G 5640..5715 (76/72) + Zone E2 10896..11099 (204/192)
 *      * Variant B (woe_ext_desc_32b, ath12k QCN9224): Zone G 5640..5647 (8) + Zone E2 10896..11027 (132)
 */
#define ZX279133_PPU_WOE_RX_ORIG_PC		5174U
#define ZX279133_PPU_PC4757_ORIG		0x0108094b00053620ULL
#define ZX279133_PPU_PC4757_MP_HOOK		ZX279133_PPU_JMP_INSN(561U, 4757U)
#define ZX279133_PPU_Q16_TRAP			0x0104200020008524ULL
#define ZX279133_PPU_Q11_TRAP			0x0104200016008524ULL
#define ZX279133_PPU_PC4899_ORIG		0x010809920a380520ULL
#define ZX279133_PPU_PC4902_ORIG		0x010809938a4a8520ULL
#define ZX279133_PPU_PC4899_D16_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D16A_EXT_PC, 4899U)
#define ZX279133_PPU_PC4902_D16_133_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D16A_MC_EXT_PC, 4902U)
#define ZX279133_PPU_PC4902_D16_132_HOOK	ZX279133_PPU_JMP_INSN(ZX279132_PPU_WIFI_D16A_MC_EXT_PC, 4902U)
#define ZX279133_PPU_PC4960_ORIG		0x010809b084680520ULL
#define ZX279133_PPU_PC4960_PUNT_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D16B_PUNT_PC, 4960U)
#define ZX279133_PPU_PC4766_ORIG		0x0701000018500523ULL
#define ZX279133_PPU_PC4766_D17A_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D17_PC, 4766U)
#define ZX279133_PPU_PC4875_ORIG		0x01080986099e3bc0ULL
#define ZX279133_PPU_PC4875_D17C_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D17_PC + 24U, 4875U)
#define ZX279133_PPU_PC4878_ORIG		0x01080987885653e0ULL
#define ZX279133_PPU_PC4878_SAFE_TRAP		0x01080987899e53e0ULL
#define ZX279133_PPU_PC4886_ORIG		0x02909b720006c020ULL
#define ZX279133_PPU_PC4886_D17B_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D17_PC + 4U, 4886U)

static const u64 zx279133_ppu_d17[ZX279133_PPU_WIFI_D17_WORDS] = {
	/* 10848 */ 0x0108153088504b00ULL, 0x01081531095acae0ULL, 0x0701000018500523ULL, 0x01081532094f8520ULL,
	/* 10852 */ 0x01081532953abf80ULL, 0x0500808400008528ULL, 0x0000000000000000ULL, 0x01081534153a9500ULL,
	/* 10856 */ 0x0108153495379040ULL, 0x0108153515361020ULL, 0x0106400060008525ULL, 0x0108153609bb8520ULL,
	/* 10860 */ 0x0108153695399000ULL, 0x0106400040008525ULL, 0x0108153789bb8520ULL, 0x0108153815389020ULL,
	/* 10864 */ 0x0108153895399400ULL, 0x0106400010008525ULL, 0x0108153989bb8520ULL, 0x0106400000008525ULL,
	/* 10868 */ 0x0108153a89bb8520ULL, 0x02909b720006c020ULL, 0x0108153b898b8520ULL, 0x0000000000000000ULL,
	/* 10872 */ 0x0108153c899e3bc0ULL, 0x0108153d099e4ec0ULL, 0x0108153d89860520ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16b_punt_stub[ZX279133_PPU_WIFI_D16B_PUNT_WORDS] = {
	/* 10876 */ 0x0102800000000520ULL, 0x0701000018380523ULL, 0x0701400018280523ULL, 0x0707800018100523ULL,
	/* 10880 */ 0x0706000018400523ULL, 0x0501205000000520ULL, 0x010144001e000525ULL, 0x050150a400000527ULL,
	/* 10884 */ 0x05078e8400000528ULL, 0x050624a00000052dULL, 0x040000200000039bULL, 0x040000280000029bULL,
	/* 10888 */ 0x040000f00000011bULL, 0x040000c00000041bULL, 0x0400008000000799ULL, 0x0400008c000007d9ULL,
	/* 10892 */ 0x0018000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

/*
 * Basic-block-dissected MT7916 (mt76) 0-CPU WOE microcode (v2.0):
 *  - Only basic blocks directly targeted by 13-bit CBR (0x0290/0x0298) reside
 *    in Zone G WOE_LOW_OVERLAY (PC 5640..5715, 76 words total: d16a_commit [24],
 *    d16b_uc_commit [40], d16b_cbr_traps [12]).
 *  - All 14/16-bit SPA/JMP/BR-entered blocks sink into Zone E2 WOE_HIGH_OVERLAY
 *    (PC 10896..11099, 204 words on 133 / 192 words on 132) with 0 extra cycles.
 */
static const u64 zx279133_ppu_d16a_low_133[ZX279133_PPU_WIFI_D16A_LOW_WORDS] = {
	/*  5640 */ 0x040000e400000619ULL, 0x040000d000000659ULL, 0x040000e400000699ULL, 0x040000e8000006dbULL,
	/*  5644 */ 0x0700c00018100523ULL, 0x0701000018280523ULL, 0x0701400018400523ULL, 0x0707800018000523ULL,
	/*  5648 */ 0x0500cf4b40000528ULL, 0x0501052980000525ULL, 0x050110a400000527ULL, 0x050122ba00000524ULL,
	/*  5652 */ 0x05012c5080000520ULL, 0x050164a00000052dULL, 0x0507954200000520ULL, 0x0507814d80000529ULL,
	/*  5656 */ 0x040000180000011bULL, 0x040000200000029bULL, 0x040000280000041bULL, 0x040000f00000001bULL,
	/*  5660 */ 0x0018000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16a_ext_133[ZX279133_PPU_WIFI_D16A_EXT_WORDS] = {
	/* 10896 */ 0x0507516200008529ULL, 0x01075007fe004f69ULL, 0x0106be0000008520ULL, 0x0106fe0002008520ULL,
	/* 10900 */ 0x020680a0000801efULL, 0x050720a00000852fULL, 0x0507412000000527ULL, 0x0107700002000527ULL,
	/* 10904 */ 0x050640a00000852fULL, 0x0298b0a000111d0fULL, 0x010640009000852fULL, 0x0108154e0b040520ULL,
	/* 10908 */ 0x0507512d40008529ULL, 0x0108154f15490520ULL, 0x0011a0000000000fULL, 0x0601a092148000e7ULL,
	/* 10912 */ 0x0500c1340000852fULL, 0x0701000028022880ULL, 0x0701000028002861ULL, 0x0000000000000000ULL,
	/* 10916 */ 0x0500c02140002882ULL, 0x0500c02240002862ULL, 0x0540001800000523ULL, 0x0018000ce1000002ULL,
	/* 10920 */ 0x0108155489a554e0ULL, 0x01081555154e0520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16a_low_132[ZX279132_PPU_WIFI_D16A_LOW_WORDS] = {
	/*  5640 */ 0x040000c80000061bULL, 0x040000d80000069fULL, 0x040000e80000079fULL, 0x0700c00018100523ULL,
	/*  5644 */ 0x0701000018280523ULL, 0x0701400018400523ULL, 0x0707800018500523ULL, 0x0500cf2b00000528ULL,
	/*  5648 */ 0x0501052980000525ULL, 0x050110a400000527ULL, 0x050122ba00000523ULL, 0x050164a00000052dULL,
	/*  5652 */ 0x0507b05080000520ULL, 0x040000180000011bULL, 0x040000200000029bULL, 0x040000280000041bULL,
	/*  5656 */ 0x040000f00000051bULL, 0x0018000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16a_ext_132[ZX279132_PPU_WIFI_D16A_EXT_WORDS] = {
	/* 10896 */ 0x0507516200008529ULL, 0x01075007fe004f69ULL, 0x0106be0000008520ULL, 0x0106fe0002008520ULL,
	/* 10900 */ 0x020680a0000801efULL, 0x050720a00000852fULL, 0x0507412000000527ULL, 0x0107700002000527ULL,
	/* 10904 */ 0x050640a00000852fULL, 0x0298b0a000111d0fULL, 0x010640009000852fULL, 0x0108154e0b040520ULL,
	/* 10908 */ 0x0507512d40008529ULL, 0x0108154f15490520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16b_low_133[ZX279133_PPU_WIFI_D16B_LOW_WORDS] = {
	/*  5664 */ 0x0700c00019620523ULL, 0x05041d4600008525ULL, 0x050428190000052bULL, 0x0504014780000521ULL,
	/*  5668 */ 0x0700c00018580523ULL, 0x0504756080008525ULL, 0x05045a1e00000521ULL, 0x0704800019020523ULL,
	/*  5672 */ 0x0700c00019420523ULL, 0x0504f07c00008527ULL, 0x0504d4780000052dULL, 0x0504d01800000521ULL,
	/*  5676 */ 0x0505316740008521ULL, 0x05052c4a00000521ULL, 0x0505166400000523ULL, 0x050501620000052aULL,
	/*  5680 */ 0x05057f4200008520ULL, 0x0505514d80000529ULL, 0x0105500002000520ULL, 0x0015c0000001001fULL,
	/*  5684 */ 0x0505b16800000527ULL, 0x01080b1b156c5640ULL, 0x040000880000101fULL, 0x040000980000111fULL,
	/*  5688 */ 0x040000a80000121fULL, 0x040000b80000131fULL, 0x0700c00018400523ULL, 0x0000000000000000ULL,
	/*  5692 */ 0x0100e4004000052dULL, 0x0500c09a8000052dULL, 0x0000000000000000ULL, 0x040000180000041bULL,
	/*  5696 */ 0x0701000018100523ULL, 0x0701400018280523ULL, 0x01010e0356000528ULL, 0x010144001e000525ULL,
	/*  5700 */ 0x040000200000011bULL, 0x040000280000029bULL, 0x0018000000000000ULL, 0x0000000000000000ULL,
	/*  5704 */ 0x010470002e000526ULL, 0x01080b25157a0520ULL, 0x0104700028000526ULL, 0x01080b26157a0520ULL,
	/*  5708 */ 0x0104700026000526ULL, 0x01080b27157a0520ULL, 0x0104700034000526ULL, 0x01080b28157a0520ULL,
	/*  5712 */ 0x0104700024000526ULL, 0x01080b29157a0520ULL, 0x0104700044000526ULL, 0x01080b2a157a0520ULL,
};

static const u64 zx279133_ppu_d16b_ext_133[ZX279133_PPU_WIFI_D16B_EXT_WORDS] = {
	/* 10924 */ 0x0000000000000000ULL, 0x0140000000000523ULL, 0x0018000c80000002ULL, 0x010815580b263fe0ULL,
	/* 10928 */ 0x0703400019000520ULL, 0x0702c00019220527ULL, 0x0108155995737000ULL, 0x0703400019320527ULL,
	/* 10932 */ 0x0290b25700010421ULL, 0x0290b25e00018403ULL, 0x0013e0000000000fULL, 0x0520c85cc9638520ULL,
	/* 10936 */ 0x0521085cd9c38520ULL, 0x0103e000900031efULL, 0x0503e26380000521ULL, 0x0600c018040001efULL,
	/* 10940 */ 0x0203e07c000601efULL, 0x0000000000000000ULL, 0x0603e07c030001efULL, 0x0702400019520523ULL,
	/* 10944 */ 0x0613c0500f8001efULL, 0x0000000000000000ULL, 0x0290b2780001c00fULL, 0x0108156215868da0ULL,
	/* 10948 */ 0x0290b265c0018402ULL, 0x010815630b2632e0ULL, 0x01081563957435c0ULL, 0x0108156415762140ULL,
	/* 10952 */ 0x01081564957724e0ULL, 0x0750000019540520ULL, 0x0750100019520520ULL, 0x0750200019600520ULL,
	/* 10956 */ 0x07503000195e0520ULL, 0x07504000195c0520ULL, 0x07505000195a0520ULL, 0x0018000dc1800004ULL,
	/* 10960 */ 0x0108156895785be0ULL, 0x0290b36700020041ULL, 0x0500c16c0000852fULL, 0x0500c06400000522ULL,
	/* 10964 */ 0x0540001800000523ULL, 0x0018000ce1000002ULL, 0x0108156b957854e0ULL, 0x01080b10157ebb00ULL,
	/* 10968 */ 0x040800001902141fULL, 0x040800001912151fULL, 0x040000880000101fULL, 0x040000980000111fULL,
	/* 10972 */ 0x040000a80000121fULL, 0x040000b80000131fULL, 0x010500006000052dULL, 0x01046000c6000527ULL,
	/* 10976 */ 0x010470002c000526ULL, 0x001420000000000fULL, 0x0104200016008524ULL, 0x0000000000000000ULL,
	/* 10980 */ 0x020420840064c1efULL, 0x01081573153e0520ULL, 0x0104700020000526ULL, 0x01081574157a0520ULL,
	/* 10984 */ 0x0104700030000526ULL, 0x01081575157a0520ULL, 0x0104700032000526ULL, 0x01081576157a0520ULL,
	/* 10988 */ 0x0104700022000526ULL, 0x01081577157a0520ULL, 0x010470002a000526ULL, 0x01081578157a0520ULL,
	/* 10992 */ 0x0104700008000526ULL, 0x01081579157a0520ULL, 0x0104700038000526ULL, 0x0108157a157a0520ULL,
	/* 10996 */ 0x040800001902101fULL, 0x040800001912111fULL, 0x010500004000052dULL, 0x001420000000000fULL,
	/* 11000 */ 0x0104200016008524ULL, 0x0000000000000000ULL, 0x020420840064c1efULL, 0x01046000c4000527ULL,
	/* 11004 */ 0x0108157e953e0520ULL, 0x0108157f0b1035a0ULL, 0x000e400000037f1fULL, 0x001140000001001fULL,
	/* 11008 */ 0x0500c0c80000852bULL, 0x0100ee003e000525ULL, 0x0548402800000527ULL, 0x0548001800000523ULL,
	/* 11012 */ 0x0018000340000003ULL, 0x0290b103c0040401ULL, 0x0100600008000527ULL, 0x0018000000000007ULL,
	/* 11016 */ 0x0108158495853be0ULL, 0x02c000082b071620ULL, 0x0300000000080fd9ULL, 0x0018000000000601ULL,
	/* 11020 */ 0x010815868b100520ULL, 0x001180000000001fULL, 0x0201807c002440e7ULL, 0x0000000000000000ULL,
	/* 11024 */ 0x028a007c40004000ULL, 0x0700c00008060520ULL, 0x0700c0000ffe1800ULL, 0x0000000000000000ULL,
	/* 11028 */ 0x0290b21800214487ULL, 0x07503000081c0520ULL, 0x0750300008141800ULL, 0x07502000081e0520ULL,
	/* 11032 */ 0x0750200008161800ULL, 0x0750100008100520ULL, 0x0750100008181800ULL, 0x0750000008120520ULL,
	/* 11036 */ 0x07500000081a1800ULL, 0x0750500008180520ULL, 0x0750500008201800ULL, 0x07504000081a0520ULL,
	/* 11040 */ 0x0750400008221800ULL, 0x0018000dc1800004ULL, 0x0108159195785be0ULL, 0x0290b36700020041ULL,
	/* 11044 */ 0x0700c00008240520ULL, 0x0700c000081c1800ULL, 0x0501016c0000852fULL, 0x0501001900000522ULL,
	/* 11048 */ 0x0503201900000523ULL, 0x0540002000000523ULL, 0x0018000ce1000002ULL, 0x01081596157854e0ULL,
	/* 11052 */ 0x0108159695795640ULL, 0x0290b34780024021ULL, 0x0010c0000000001fULL, 0x0700c00008200521ULL,
	/* 11056 */ 0x0700c00008281801ULL, 0x0000000000000000ULL, 0x0210c8190000416bULL, 0x0000000000000000ULL,
	/* 11060 */ 0x0100c81ffe00002bULL, 0x05041d4600008525ULL, 0x050428190000052bULL, 0x0104040002000520ULL,
	/* 11064 */ 0x0104000006000521ULL, 0x0700c00018580523ULL, 0x0504756080008525ULL, 0x05045a1e00000521ULL,
	/* 11068 */ 0x0704800019020523ULL, 0x0504f07c00008527ULL, 0x0504d4780000052dULL, 0x0104d00000000521ULL,
	/* 11072 */ 0x0505316740008521ULL, 0x05052c4a00000521ULL, 0x0105240002000520ULL, 0x0505166400000523ULL,
	/* 11076 */ 0x050501620000052aULL, 0x05057f4200008520ULL, 0x0505514d80000529ULL, 0x0105500002000520ULL,
	/* 11080 */ 0x0015c0000001001fULL, 0x040000880000101fULL, 0x040000980000111fULL, 0x040000a80000121fULL,
	/* 11084 */ 0x040000b80000131fULL, 0x0700c00018400523ULL, 0x0000000000000000ULL, 0x0100e4004000052dULL,
	/* 11088 */ 0x0500c09a8000052dULL, 0x0000000000000000ULL, 0x040000180000041bULL, 0x0701000018100523ULL,
	/* 11092 */ 0x0701400018280523ULL, 0x01010e0356000528ULL, 0x010144001e000525ULL, 0x040000200000011bULL,
	/* 11096 */ 0x040000280000029bULL, 0x0018000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16b_low_132[ZX279133_PPU_WIFI_D16B_LOW_WORDS] = {
	/*  5664 */ 0x0700c00019620523ULL, 0x05041d4600008525ULL, 0x050428190000052bULL, 0x0504014780000521ULL,
	/*  5668 */ 0x0700c00018580523ULL, 0x0504756080008525ULL, 0x028c5c1e800c8005ULL, 0x0704800019020523ULL,
	/*  5672 */ 0x0700c00019420523ULL, 0x0504f07c00008527ULL, 0x0504d4780000052dULL, 0x0504d01800000521ULL,
	/*  5676 */ 0x0505316740008521ULL, 0x05052c4a00000521ULL, 0x0505166400000523ULL, 0x050501620000052aULL,
	/*  5680 */ 0x0105700000008527ULL, 0x05054b4cc000052cULL, 0x0015c0000001001fULL, 0x0505b16800000527ULL,
	/*  5684 */ 0x01080b1a95665640ULL, 0x040000880000101fULL, 0x040000980000111fULL, 0x040000a80000121fULL,
	/*  5688 */ 0x040000b80000131fULL, 0x0700c00018400523ULL, 0x0000000000000000ULL, 0x0100e4004000052dULL,
	/*  5692 */ 0x0000000000000000ULL, 0x040000180000041bULL, 0x0701000018100523ULL, 0x0701400018280523ULL,
	/*  5696 */ 0x0707800018500523ULL, 0x01010e0356000528ULL, 0x010144001e000525ULL, 0x0107b00000000520ULL,
	/*  5700 */ 0x040000200000011bULL, 0x040000280000029bULL, 0x040000f00000051bULL, 0x0018000000000000ULL,
	/*  5704 */ 0x010470002e000526ULL, 0x01080b2515740520ULL, 0x0104700028000526ULL, 0x01080b2615740520ULL,
	/*  5708 */ 0x0104700026000526ULL, 0x01080b2715740520ULL, 0x0104700034000526ULL, 0x01080b2815740520ULL,
	/*  5712 */ 0x0104700024000526ULL, 0x01080b2915740520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static const u64 zx279133_ppu_d16b_ext_132[ZX279133_PPU_WIFI_D16B_EXT_WORDS] = {
	/* 10912 */ 0x0000000000000000ULL, 0x0140000000000523ULL, 0x0018000c80000002ULL, 0x010815520b263fe0ULL,
	/* 10916 */ 0x0703400019000520ULL, 0x0702c00019220527ULL, 0x01081553956d7000ULL, 0x0703400019320527ULL,
	/* 10920 */ 0x0290b25700010421ULL, 0x0290b25e00018403ULL, 0x0290b265c0018402ULL, 0x0013e0000000000fULL,
	/* 10924 */ 0x0520c85cc9638520ULL, 0x0521085cd9c38520ULL, 0x0103e000900031efULL, 0x0503e26380000521ULL,
	/* 10928 */ 0x0600c018040001efULL, 0x0203e07c000601efULL, 0x0000000000000000ULL, 0x0603e07c030001efULL,
	/* 10932 */ 0x0702400019520523ULL, 0x0613c0500f8001efULL, 0x0000000000000000ULL, 0x0290b2780001c00fULL,
	/* 10936 */ 0x0108155c95808da0ULL, 0x0108155d0b2632e0ULL, 0x0108155d956e35c0ULL, 0x0108155e15702140ULL,
	/* 10940 */ 0x0108155e957124e0ULL, 0x0750000019540520ULL, 0x0750100019520520ULL, 0x0750200019600520ULL,
	/* 10944 */ 0x07503000195e0520ULL, 0x07504000195c0520ULL, 0x07505000195a0520ULL, 0x0018000dc1800004ULL,
	/* 10948 */ 0x0108156295725be0ULL, 0x0290b36700020041ULL, 0x0500c16c0000852fULL, 0x0500c06400000522ULL,
	/* 10952 */ 0x0000000000000000ULL, 0x0540001800000523ULL, 0x0018000ce1000002ULL, 0x01080b101578bb00ULL,
	/* 10956 */ 0x040800001902141fULL, 0x040800001912151fULL, 0x040000880000101fULL, 0x040000980000111fULL,
	/* 10960 */ 0x040000a80000121fULL, 0x040000b80000131fULL, 0x010500006000052dULL, 0x01046000c6000527ULL,
	/* 10964 */ 0x010470002c000526ULL, 0x001420000000000fULL, 0x0104200016008524ULL, 0x0000000000000000ULL,
	/* 10968 */ 0x020420840064c1efULL, 0x0108156d153e0520ULL, 0x0104700020000526ULL, 0x0108156e15740520ULL,
	/* 10972 */ 0x0104700030000526ULL, 0x0108156f15740520ULL, 0x0104700032000526ULL, 0x0108157015740520ULL,
	/* 10976 */ 0x0104700022000526ULL, 0x0108157115740520ULL, 0x010470002a000526ULL, 0x0108157215740520ULL,
	/* 10980 */ 0x0104700008000526ULL, 0x0108157315740520ULL, 0x0104700038000526ULL, 0x0108157415740520ULL,
	/* 10984 */ 0x040800001902101fULL, 0x040800001912111fULL, 0x010500004000052dULL, 0x001420000000000fULL,
	/* 10988 */ 0x0104200016008524ULL, 0x0000000000000000ULL, 0x020420840064c1efULL, 0x01046000c4000527ULL,
	/* 10992 */ 0x01081578953e0520ULL, 0x010815790b1035a0ULL, 0x000e400000037f1fULL, 0x001140000001001fULL,
	/* 10996 */ 0x0500c0c80000852bULL, 0x0100ee003e000525ULL, 0x0548402800000527ULL, 0x0548001800000523ULL,
	/* 11000 */ 0x0018000340000003ULL, 0x0290b103c0040401ULL, 0x0100600008000527ULL, 0x0018000000000007ULL,
	/* 11004 */ 0x0108157e957f3be0ULL, 0x02c000082afb1620ULL, 0x0300000000080fd9ULL, 0x0018000000000601ULL,
	/* 11008 */ 0x010815808b100520ULL, 0x001180000000001fULL, 0x0201807c002440e7ULL, 0x0000000000000000ULL,
	/* 11012 */ 0x028a007c40004000ULL, 0x0700c00008060520ULL, 0x0700c0000ffe1800ULL, 0x0000000000000000ULL,
	/* 11016 */ 0x0290b21800214487ULL, 0x07503000081c0520ULL, 0x0750300008141800ULL, 0x07502000081e0520ULL,
	/* 11020 */ 0x0750200008161800ULL, 0x0750100008100520ULL, 0x0750100008181800ULL, 0x0750000008120520ULL,
	/* 11024 */ 0x07500000081a1800ULL, 0x0750500008180520ULL, 0x0750500008201800ULL, 0x07504000081a0520ULL,
	/* 11028 */ 0x0750400008221800ULL, 0x0018000dc1800004ULL, 0x0108158b95725be0ULL, 0x0290b36700020041ULL,
	/* 11032 */ 0x0700c00008240520ULL, 0x0700c000081c1800ULL, 0x0501016c0000852fULL, 0x0501001900000522ULL,
	/* 11036 */ 0x0503201900000523ULL, 0x0540002000000523ULL, 0x0018000ce1000002ULL, 0x0108159015735640ULL,
	/* 11040 */ 0x0010c0000000001fULL, 0x0700c00008200521ULL, 0x0700c00008281801ULL, 0x0000000000000000ULL,
	/* 11044 */ 0x0210c8190000416bULL, 0x0000000000000000ULL, 0x0100c81ffe00002bULL, 0x05041d4600008525ULL,
	/* 11048 */ 0x050428190000052bULL, 0x0104040002000520ULL, 0x0104000006000521ULL, 0x0700c00018580523ULL,
	/* 11052 */ 0x0504756080008525ULL, 0x028c5c1e800c8005ULL, 0x0704800019020523ULL, 0x0504f07c00008527ULL,
	/* 11056 */ 0x0504d4780000052dULL, 0x0104d00000000521ULL, 0x0505316740008521ULL, 0x05052c4a00000521ULL,
	/* 11060 */ 0x0105240002000520ULL, 0x0505166400000523ULL, 0x050501620000052aULL, 0x0105700000008527ULL,
	/* 11064 */ 0x05054b4cc000052cULL, 0x0015c0000001001fULL, 0x040000880000101fULL, 0x040000980000111fULL,
	/* 11068 */ 0x040000a80000121fULL, 0x040000b80000131fULL, 0x0700c00018400523ULL, 0x0000000000000000ULL,
	/* 11072 */ 0x0100e4004000052dULL, 0x0000000000000000ULL, 0x040000180000041bULL, 0x0701000018100523ULL,
	/* 11076 */ 0x0701400018280523ULL, 0x0707800018500523ULL, 0x01010e0356000528ULL, 0x010144001e000525ULL,
	/* 11080 */ 0x0107b00000000520ULL, 0x040000200000011bULL, 0x040000280000029bULL, 0x040000f00000051bULL,
	/* 11084 */ 0x0018000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

/*
 * Basic-block-dissected QCN9224 (ath12k) Stock Direct WOE microcode (v2.0):
 *  - Zone G WOE_LOW_OVERLAY (PC 5640..5647, 8 words): 4 CBR-targeted REO trap
 *    reason stubs + JMP -> 11005 (dead post-EOP PC 2172 tail retired).
 *  - Zone E2 WOE_HIGH_OVERLAY (PC 10896..11027, 132 words, mutually-exclusive
 *    with mt76): zfp-woe-qca-tx TCL3 TX (10896..10935, 40 words) + zfp-woe-qca-rx REO8 0-CPU RX
 *    fastpath & trap62 commit body (10936..11027, 92 words), 0 fastpath cycles.
 */
#define ZX279133_PPU_PC4899_D18_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_WIFI_D18A_PC, 4899U)
#define ZX279133_PPU_PC4902_D18_HOOK		ZX279133_PPU_JMP_INSN(4924U, 4902U)

static const u64 zx279133_ppu_d18a[ZX279133_PPU_WIFI_D18A_WORDS] = {
	/* 10896 */ 0x0011a0000000000fULL, 0x0601a092148000e7ULL, 0x0000000000000000ULL, 0x0700e00028002860ULL,
	/* 10900 */ 0x0700c00028022880ULL, 0x0000000000000000ULL, 0x0500c81c00002863ULL, 0x0506812280008522ULL,
	/* 10904 */ 0x0506809f40004b42ULL, 0x0506801940004b22ULL, 0x0106c00002008521ULL, 0x050701680000852fULL,
	/* 10908 */ 0x0107400002008520ULL, 0x0506c72000000527ULL, 0x050748d000000523ULL, 0x0506d72500000521ULL,
	/* 10912 */ 0x0507532480000521ULL, 0x0506e52bc0000525ULL, 0x0507712000000527ULL, 0x040000a000000619ULL,
	/* 10916 */ 0x040000d80000071bULL, 0x040000e0000007dbULL, 0x040000e80000085bULL, 0x0700c00018100523ULL,
	/* 10920 */ 0x0701000018280523ULL, 0x0701400018400523ULL, 0x0707800018000523ULL, 0x0500cf4b40000528ULL,
	/* 10924 */ 0x0501052980000525ULL, 0x050110a400000527ULL, 0x050122ba00000524ULL, 0x05012c5080000520ULL,
	/* 10928 */ 0x050164a00000052dULL, 0x0507954200000520ULL, 0x0507814d80000529ULL, 0x040000180000011bULL,
	/* 10932 */ 0x040000200000029bULL, 0x040000280000041bULL, 0x040000f00000001bULL, 0x0018000000000000ULL,
};

static const u64 zx279133_ppu_d18b_low[ZX279133_PPU_WIFI_D18B_LOW_WORDS] = {
	/*  5640 */ 0x0104700020000526ULL, 0x01080b05157e8520ULL, 0x0104700024000526ULL, 0x01080b06157e8520ULL,
	/*  5644 */ 0x0104700028000526ULL, 0x01080b07157e8520ULL, 0x010470002a000526ULL, 0x01080b08157e8520ULL,
};

static const u64 zx279133_ppu_d18b_ext[ZX279133_PPU_WIFI_D18B_EXT_WORDS] = {
	/* 10936 */ 0x0000000000000000ULL, 0x0140000000000523ULL, 0x0018000c80000002ULL, 0x0108155e157cbfe0ULL,
	/* 10940 */ 0x0701000019000523ULL, 0x0701400019080523ULL, 0x0703000019100523ULL, 0x0702800019180523ULL,
	/* 10944 */ 0x0702c00019200523ULL, 0x0700c00019380523ULL, 0x0000000000000000ULL, 0x0290b0588001c400ULL,
	/* 10948 */ 0x0290b01800010442ULL, 0x0290b01b00010400ULL, 0x0290b0620001c400ULL, 0x0290b0638001c400ULL,
	/* 10952 */ 0x0290b062c0014400ULL, 0x0290b05c40010400ULL, 0x0290b05d8001c401ULL, 0x0290b05f40014441ULL,
	/* 10956 */ 0x0298b058c00199cdULL, 0x0298b058c1d9918dULL, 0x0290b02800010407ULL, 0x0290b0200001001fULL,
	/* 10960 */ 0x0500c05000008535ULL, 0x0000000000000000ULL, 0x0550001800000523ULL, 0x0018000d61800004ULL,
	/* 10964 */ 0x0108156a957ddbe0ULL, 0x0108156b157ddfc0ULL, 0x0500c1600000852fULL, 0x0500c06700000522ULL,
	/* 10968 */ 0x0000000000000000ULL, 0x0540001800000523ULL, 0x0018000ce1000002ULL, 0x0108156e157dd4e0ULL,
	/* 10972 */ 0x0700c00018580523ULL, 0x0104000002008521ULL, 0x0504756400008525ULL, 0x050480200000053fULL,
	/* 10976 */ 0x0104f00100008527ULL, 0x05045a1e00000521ULL, 0x0504f25d40000520ULL, 0x0504d458c000052dULL,
	/* 10980 */ 0x050500500000852dULL, 0x05057f4200008520ULL, 0x0505514d80000529ULL, 0x0105500002000520ULL,
	/* 10984 */ 0x001580000000001fULL, 0x0015c0000000001fULL, 0x040000880000101fULL, 0x040000980000111fULL,
	/* 10988 */ 0x040000a80000121fULL, 0x040000b80000131fULL, 0x0700c00018400523ULL, 0x0701000018100523ULL,
	/* 10992 */ 0x0701400018280523ULL, 0x0100e4004000052dULL, 0x0500c09a8000052dULL, 0x01010e0356000528ULL,
	/* 10996 */ 0x010144001e000525ULL, 0x040000180000041bULL, 0x040000200000011bULL, 0x040000280000029bULL,
	/* 11000 */ 0x0018000000000000ULL, 0x010470000e000526ULL, 0x0108157d957e8520ULL, 0x0104700008000526ULL,
	/* 11004 */ 0x0108157e957e8520ULL, 0x010500004000052dULL, 0x001420000000000fULL, 0x0104200016008524ULL,
	/* 11008 */ 0x01046000c4000527ULL, 0x020420840064c1efULL, 0x0102800000000520ULL, 0x0701000018380523ULL,
	/* 11012 */ 0x0701400018280523ULL, 0x0707800018100523ULL, 0x0706000018400523ULL, 0x0501205000000520ULL,
	/* 11016 */ 0x010144001e000525ULL, 0x050150a400000527ULL, 0x05078e8400000528ULL, 0x050624a00000052dULL,
	/* 11020 */ 0x040000200000039bULL, 0x040000280000029bULL, 0x040000f00000011bULL, 0x040000c00000041bULL,
	/* 11024 */ 0x0400008000000799ULL, 0x0400008c000007d9ULL, 0x0018000000000000ULL, 0x0000000000000000ULL,
};

static int zx279133_ppu_wifi_d15_prepare(struct zx279133_eth *eth,
					 const struct firmware *fw)
{
	u64 blk1936[4], blk4840[4];
	unsigned int i;
	int ret;

	eth->ppu_wifi_d15_loaded = false;
	eth->ppu_wifi_d16_loaded = false;
	eth->ppu_wifi_d17_loaded = false;
	eth->ppu_wifi_d18_loaded = false;
	WRITE_ONCE(eth->wifi_woe_ppu_armed, false);
	if (fw->size != 103456 ||
	    get_unaligned_be64(fw->data + 16 + 1936 * 8) !=
		    ZX279133_PPU_PC1936_ORIG ||
	    get_unaligned_be64(fw->data + 16 + 4842 * 8) !=
		    ZX279133_PPU_PC4842_ORIG ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_DISP_1936_PC,
					  ZX279133_PPU_DISP_1936_WORDS) ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WIFI_D15A_PC,
					  ARRAY_SIZE(zx279133_wifi_d15_ext_prog)))
		return 0;

	for (i = 0; i < ARRAY_SIZE(zx279133_disp_1936_prog); i += 4) {
		ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_DISP_1936_PC + i,
					      &zx279133_disp_1936_prog[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(zx279133_wifi_d15_ext_prog); i += 4) {
		ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_WIFI_D15A_PC + i,
					      &zx279133_wifi_d15_ext_prog[i]);
		if (ret)
			return ret;
	}

	for (i = 0; i < 4; i++) {
		blk1936[i] = get_unaligned_be64(fw->data + 16 + (1936 + i) * 8);
		blk4840[i] = get_unaligned_be64(fw->data + 16 + (4840 + i) * 8);
	}
	blk1936[0] = ZX279133_PPU_PC1936_HOOK;
	/* Always arm zfp-wifi-tx first; WOE activates post-SPA in woe_mode_sync */
	blk4840[2] = ZX279133_PPU_PC4842_HOOK;

	ret = zx279133_ppu_hash_write(eth, 1936, blk1936);
	if (ret)
		return ret;
	ret = zx279133_ppu_hash_write(eth, 4840, blk4840);
	if (ret)
		return ret;

	eth->ppu_wifi_d15_loaded = true;

	/* Non-WOE boards keep Zone G 5640..5715 & Zone E2 10848..11099 100% IDLE */
	if (!eth->has_hw_woe)
		return 0;

	if (get_unaligned_be64(fw->data + 16 + 4899 * 8) !=
		    ZX279133_PPU_PC4899_ORIG ||
	    get_unaligned_be64(fw->data + 16 + 4902 * 8) !=
		    ZX279133_PPU_PC4902_ORIG ||
	    get_unaligned_be64(fw->data + 16 + 4960 * 8) !=
		    ZX279133_PPU_PC4960_ORIG ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WIFI_D16B_PUNT_PC,
					  ZX279133_PPU_WIFI_D16B_PUNT_WORDS))
		return 0;

	for (i = 0; i < ARRAY_SIZE(zx279133_ppu_d16b_punt_stub); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZX279133_PPU_WIFI_D16B_PUNT_PC + i,
			&zx279133_ppu_d16b_punt_stub[i]);
		if (ret)
			return ret;
	}

	if (get_unaligned_be64(fw->data + 16 + 4766 * 8) ==
		    ZX279133_PPU_PC4766_ORIG &&
	    get_unaligned_be64(fw->data + 16 + 4875 * 8) ==
		    ZX279133_PPU_PC4875_ORIG &&
	    get_unaligned_be64(fw->data + 16 + 4878 * 8) ==
		    ZX279133_PPU_PC4878_ORIG &&
	    get_unaligned_be64(fw->data + 16 + 4886 * 8) ==
		    ZX279133_PPU_PC4886_ORIG &&
	    !zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WIFI_D17_PC,
					   ZX279133_PPU_WIFI_D17_WORDS)) {
		for (i = 0; i < ARRAY_SIZE(zx279133_ppu_d17); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D17_PC + i,
				&zx279133_ppu_d17[i]);
			if (ret)
				return ret;
		}
		eth->ppu_wifi_d17_loaded = true;
	}

	if (eth->woe_ext_desc_32b) {
		/* Dual Overlay Variant B: ath12k QCN9224 (Zone G 8 + Zone E2 132) */
		if (eth->is_zx279132 ||
		    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WIFI_D18B_LOW_PC,
						  ZX279133_PPU_WIFI_D18B_LOW_WORDS) ||
		    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WIFI_D18A_PC,
						  ZX279133_PPU_WIFI_D18A_WORDS +
						  ZX279133_PPU_WIFI_D18B_EXT_WORDS))
			return 0;
		for (i = 0; i < ARRAY_SIZE(zx279133_ppu_d18b_low); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D18B_LOW_PC + i,
				&zx279133_ppu_d18b_low[i]);
			if (ret)
				return ret;
		}
		for (i = 0; i < ARRAY_SIZE(zx279133_ppu_d18a); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D18A_PC + i,
				&zx279133_ppu_d18a[i]);
			if (ret)
				return ret;
		}
		for (i = 0; i < ARRAY_SIZE(zx279133_ppu_d18b_ext); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D18B_EXT_PC + i,
				&zx279133_ppu_d18b_ext[i]);
			if (ret)
				return ret;
		}
		eth->ppu_wifi_d18_loaded = true;
	} else {
		/* Dual Overlay Variant A: mt76 MT7916 (Zone G 76/72 + Zone E2 204/192) */
		const u64 *d16a_low = eth->is_zx279132 ?
				      zx279133_ppu_d16a_low_132 :
				      zx279133_ppu_d16a_low_133;
		size_t d16a_low_len = eth->is_zx279132 ?
				      ARRAY_SIZE(zx279133_ppu_d16a_low_132) :
				      ARRAY_SIZE(zx279133_ppu_d16a_low_133);
		const u64 *d16a_ext = eth->is_zx279132 ?
				      zx279133_ppu_d16a_ext_132 :
				      zx279133_ppu_d16a_ext_133;
		size_t d16a_ext_len = eth->is_zx279132 ?
				      ARRAY_SIZE(zx279133_ppu_d16a_ext_132) :
				      ARRAY_SIZE(zx279133_ppu_d16a_ext_133);
		const u64 *d16b_low = eth->is_zx279132 ?
				      zx279133_ppu_d16b_low_132 :
				      zx279133_ppu_d16b_low_133;
		const u64 *d16b_ext = eth->is_zx279132 ?
				      zx279133_ppu_d16b_ext_132 :
				      zx279133_ppu_d16b_ext_133;
		u32 d16b_ext_pc = eth->is_zx279132 ?
				  ZX279132_PPU_WIFI_D16B_EXT_PC :
				  ZX279133_PPU_WIFI_D16B_EXT_PC;

		if (zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WOE_LOW_OVERLAY_PC,
						  ZX279133_PPU_WOE_LOW_OVERLAY_WORDS) ||
		    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_WOE_HIGH_OVERLAY_PC,
						  ZX279133_PPU_WOE_HIGH_OVERLAY_WORDS))
			return 0;
		for (i = 0; i < d16a_low_len; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D16A_LOW_PC + i,
				&d16a_low[i]);
			if (ret)
				return ret;
		}
		for (i = 0; i < ZX279133_PPU_WIFI_D16B_LOW_WORDS; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D16B_LOW_PC + i,
				&d16b_low[i]);
			if (ret)
				return ret;
		}
		for (i = 0; i < d16a_ext_len; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_WIFI_D16A_EXT_PC + i,
				&d16a_ext[i]);
			if (ret)
				return ret;
		}
		for (i = 0; i < ZX279133_PPU_WIFI_D16B_EXT_WORDS; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, d16b_ext_pc + i, &d16b_ext[i]);
			if (ret)
				return ret;
		}
		eth->ppu_wifi_d16_loaded = true;
	}
	return 0;
}

static int zx279133_ppu_patch_slot_locked(struct zx279133_eth *eth,
					  u32 blk_pc, unsigned int slot,
					  u64 target)
{
	u64 blk[4];
	int ret;

	ret = zx279133_ppu_instruction_read(eth, blk_pc, blk);
	if (ret || blk[slot] == target)
		return ret;
	blk[slot] = target;
	return zx279133_ppu_hash_write(eth, blk_pc, blk);
}

static int zx279133_spa_woe_rx_pc_set_locked(struct zx279133_eth *eth,
					     u32 start_pc)
{
	u32 max_mem = eth->is_zx279132 ? 50U : 54U;
	u32 remapped = zx279132_ppu_entry_remap(eth, (u16)start_pc);
	u32 mem_id;

	for (mem_id = 49U; mem_id <= max_mem; mem_id++) {
		u32 v, nv;
		int ret;

		ret = __zx279133_spa_indirect_read(eth, mem_id, 0, &v);
		if (ret)
			return ret;
		nv = (v & ~GENMASK(14, 1)) | ((remapped & 0x3fffU) << 1) | BIT(0);
		if (nv != v) {
			ret = __zx279133_spa_indirect_write(eth, mem_id, 0, nv);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int zx279133_np_wifi_woe_restore_hooks_locked(struct zx279133_eth *eth,
						     bool d17_c)
{
	int ret;

	ret = zx279133_ppu_patch_slot_locked(
		eth, 4840, 2, ZX279133_PPU_PC4842_HOOK);
	if (!ret)
		ret = zx279133_spa_woe_rx_pc_set_locked(
			eth, ZX279133_PPU_WOE_RX_ORIG_PC);
	if (!ret && eth->ppu_wifi_d17_loaded) {
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4884, 2, ZX279133_PPU_PC4886_ORIG);
		if (!ret && d17_c)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4872, 3, ZX279133_PPU_PC4875_ORIG);
		if (!ret && d17_c)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4876, 2, ZX279133_PPU_PC4878_ORIG);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4764, 2, ZX279133_PPU_PC4766_ORIG);
	}
	if (!ret && eth->multi_port_mode)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4756, 1, ZX279133_PPU_PC4757_ORIG);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4960, 0, ZX279133_PPU_PC4960_ORIG);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4956, 0, ZX279133_PPU_Q16_TRAP);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4916, 2, ZX279133_PPU_Q16_TRAP);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4796, 3, ZX279133_PPU_Q16_TRAP);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4896, 3, ZX279133_PPU_PC4899_ORIG);
	if (!ret)
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4900, 2, ZX279133_PPU_PC4902_ORIG);
	return ret;
}

int zx279133_np_wifi_woe_mode_sync_locked(struct zx279133_eth *eth,
					  bool woe_hw_active)
{
	u64 hook_4902 = eth->is_zx279132 ? ZX279133_PPU_PC4902_D16_132_HOOK :
					   ZX279133_PPU_PC4902_D16_133_HOOK;
	u32 d16b_entry_pc = eth->is_zx279132 ? ZX279132_PPU_WIFI_D16B_EXT_PC :
					       ZX279133_PPU_WIFI_D16B_EXT_PC;
	u32 gate;
	int ret;

	if (!eth || !eth->ppu_wifi_d15_loaded)
		return 0;
	/* Never touch PPU/SPA on non-Wi-Fi boards when WOE was never armed */
	if (!woe_hw_active && !READ_ONCE(eth->wifi_woe_ppu_armed))
		return 0;
	/* Never unhook PC 4842 into Intel WAV600 TX unless zfp-woe-mtk is loaded */
	if (woe_hw_active && !eth->ppu_wifi_d16_loaded)
		return -EOPNOTSUPP;

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);

	if (woe_hw_active) {
		/*
		 * Race-free enable: arm zfp-woe-mtk-tx hooks (4899/4902 -> Zone E2),
		 * remap Q16 Wi-Fi traps (4799/4918/4956 -> Q11), route DUP[3]
		 * 0x62 trap (4960) to clean punt stub 10876, force multi-port
		 * post-Reorder WOE RX (4757) into PC 561, and point RX SPA
		 * entries (mem[49..54/50] -> Zone E2 zfp-woe-mtk-rx entry) BEFORE
		 * unhooking PC 4842. Roll back atomically on any mid-way error.
		 */
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4896, 3, ZX279133_PPU_PC4899_D16_HOOK);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4900, 2, hook_4902);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4796, 3, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4916, 2, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4956, 0, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4960, 0, ZX279133_PPU_PC4960_PUNT_HOOK);
		if (!ret && eth->multi_port_mode)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4756, 1, ZX279133_PPU_PC4757_MP_HOOK);
		if (!ret && eth->ppu_wifi_d17_loaded) {
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4764, 2, ZX279133_PPU_PC4766_D17A_HOOK);
			if (!ret)
				ret = zx279133_ppu_patch_slot_locked(
					eth, 4876, 2,
					ZX279133_PPU_PC4878_SAFE_TRAP);
			if (!ret)
				ret = zx279133_ppu_patch_slot_locked(
					eth, 4872, 3,
					ZX279133_PPU_PC4875_D17C_HOOK);
			if (!ret)
				ret = zx279133_ppu_patch_slot_locked(
					eth, 4884, 2,
					ZX279133_PPU_PC4886_D17B_HOOK);
		}
		if (!ret)
			ret = zx279133_spa_woe_rx_pc_set_locked(eth,
								d16b_entry_pc);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4840, 2, ZX279133_PPU_PC4842_ORIG);
		if (ret)
			(void)zx279133_np_wifi_woe_restore_hooks_locked(eth,
									true);
	} else {
		ret = zx279133_np_wifi_woe_restore_hooks_locked(eth, true);
	}

	if (!ret)
		WRITE_ONCE(eth->wifi_woe_ppu_armed, woe_hw_active);

	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_np_wifi_port_setup(struct zx279133_eth *eth, u8 vport, bool wan)
{
	u32 table[ZX279133_PRO_BLOCKS_PER_PORT][ZX279133_SMMU0_WORDS];
	u32 attr19 = wan ? 0x148e0000U : 0x148c0000U;
	u32 mf_entry[ZX279133_SMMU0_WORDS] = {
		0, 0x0e014400U, 0x000001f1U, attr19 | BIT(18),
	};
	u32 sdt6_entry[ZX279133_SMMU0_WORDS] = {
		vport < 32U ? (0x10000U << (vport - 16U)) : 0U,
		vport >= 32U ? (1U << (vport - 32U)) : 0U,
		0U,
		wan ? 0U : ZX279133_PORT_TYPE_LAN,
	};
	u32 pt_blk;
	int ret;

	if (!eth || vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return -EINVAL;

	memcpy(table, wan ? zx279133_wan_proto_table : zx279133_lan_proto_table,
	       sizeof(table));
	table[30 / 8][(30 % 8) / 2] |= BIT(1);
	table[33 / 8][(33 % 8) / 2] |= BIT(17);
	/* Reason 0x54 (fast-flow miss) & 0x60 (SSID BC/MC miss): punt to CPU */
	table[0x54U / 8U][(0x54U % 8U) / 2U] =
		(table[0x54U / 8U][(0x54U % 8U) / 2U] & 0xffff0000U) | 0x4014U;
	table[0x60U / 8U][(0x60U % 8U) / 2U] =
		(table[0x60U / 8U][(0x60U % 8U) / 2U] & 0xffff0000U) | 0x4014U;
	ret = zx279133_proto_table_write(eth, vport, table);
	if (ret)
		return ret;

	pt_blk = zx279133_eram_post_qmg_block(
		eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) + vport;
	ret = zx279133_smmu0_write(eth, pt_blk << 7, sdt6_entry, 4,
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;
	ret = zx279133_mf_eram_entry_write(eth, vport, mf_entry);
	if (ret)
		return ret;

	return zx279133_spa_indirect_write(eth, vport, 19, attr19 | BIT(18));
}

int zx279133_np_usb_port_teardown(struct zx279133_eth *eth, u8 vport)
{
	u32 mf_entry[ZX279133_SMMU0_WORDS] = {
		0, 0x0e014400U, 0x000001f1U, 0x148c0000U,
	};
	u32 sdt6_entry[ZX279133_SMMU0_WORDS] = {
		vport < 32U ? (0x10000U << (vport - 16U)) : 0U,
		vport >= 32U ? (1U << (vport - 32U)) : 0U,
		0U, ZX279133_PORT_TYPE_LAN,
	};
	u32 pt_blk;
	int ret;

	if (!eth || vport != ZX279133_USB_WAN_VPORT)
		return -EINVAL;
	ret = zx279133_spa_indirect_write(eth, vport, 19, 0x148c0000U);
	if (ret)
		return ret;
	ret = zx279133_mf_eram_entry_write(eth, vport, mf_entry);
	if (ret)
		return ret;
	pt_blk = zx279133_eram_post_qmg_block(
		eth, ZX279133_PORT_TYPE_ERAM_BASE_BLOCK) + vport;
	ret = zx279133_smmu0_write(eth, pt_blk << 7, sdt6_entry, 4,
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;
	return zx279133_proto_table_write(eth, vport, zx279133_lan_proto_table);
}

int zx279133_np_qca_woe_mode_sync_locked(struct zx279133_eth *eth, bool active)
{
	u32 gate;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth || eth->is_zx279132 || !eth->woe_ext_desc_32b ||
	    !eth->ppu_wifi_d15_loaded)
		return 0;
	if (!active && !READ_ONCE(eth->wifi_woe_ppu_armed))
		return 0;
	if (active && !eth->ppu_wifi_d18_loaded)
		return -EOPNOTSUPP;

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);

	if (active) {
		ret = zx279133_ppu_patch_slot_locked(
			eth, 4896, 3, ZX279133_PPU_PC4899_D18_HOOK);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4900, 2, ZX279133_PPU_PC4902_D18_HOOK);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4796, 3, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4916, 2, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4956, 0, ZX279133_PPU_Q11_TRAP);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4960, 0, ZX279133_PPU_PC4960_PUNT_HOOK);
		if (!ret && eth->multi_port_mode)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4756, 1, ZX279133_PPU_PC4757_MP_HOOK);
		if (!ret && eth->ppu_wifi_d17_loaded) {
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4764, 2, ZX279133_PPU_PC4766_D17A_HOOK);
			if (!ret)
				ret = zx279133_ppu_patch_slot_locked(
					eth, 4884, 2,
					ZX279133_PPU_PC4886_D17B_HOOK);
		}
		if (!ret)
			ret = zx279133_spa_woe_rx_pc_set_locked(
				eth, ZX279133_PPU_WIFI_D18B_EXT_PC);
		if (!ret)
			ret = zx279133_ppu_patch_slot_locked(
				eth, 4840, 2, ZX279133_PPU_PC4842_ORIG);
		if (ret)
			(void)zx279133_np_wifi_woe_restore_hooks_locked(eth,
									false);
	} else {
		ret = zx279133_np_wifi_woe_restore_hooks_locked(eth, false);
	}

	if (!ret)
		WRITE_ONCE(eth->wifi_woe_ppu_armed, active);

	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

#define ZX279133_QCA_TID_VALID		BIT(7)
#define ZX279133_QCA_TID_STAT_133	BIT(8)
#define ZX279133_QCA_TID_BSSID		BIT(9)
#define ZX279133_QCA_TID_REORDER	BIT(18)

static int zx279133_qca_row_write_verify(struct zx279133_eth *eth, u32 block,
					 const u32 *data)
{
	u32 check[4];
	int ret;

	ret = __zx279133_smmu0_write(eth, block << 7, data, 4,
				     ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;
	ret = __zx279133_smmu0_read(eth, block << 7, check, 4,
				    ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	return memcmp(check, data, sizeof(check)) ? -EIO : 0;
}

static int zx279133_qca_eram_update(struct zx279133_eth *eth, u32 base_blk,
				    u8 index, u8 words,
				    struct zx279133_woe_ap_row *entry, bool add)
{
	u32 row[4], block, lane = (index * words) % ARRAY_SIZE(row);
	size_t bytes = words * sizeof(*row);
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (index > 15U || add == entry->dirty)
		return -EINVAL;
	block = zx279133_eram_post_qmg_block(eth, base_blk) +
		(index * words) / ARRAY_SIZE(row);

	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_smmu0_read(eth, block << 7, row, 4,
				    ZX279133_SMMU0_CMD_READ);
	if (ret)
		goto out;
	if (add) {
		if (base_blk == ZX279133_WLTBL_GLOBAL_BASE_BLK &&
		    !memcmp(row + lane, entry->installed, bytes))
			goto out;
		if (row[lane + words - 1] & BIT(31)) {
			ret = -EEXIST;
			goto out;
		}
		memcpy(entry->saved, row + lane, bytes);
		entry->dirty = true;
		memcpy(row + lane, entry->installed, bytes);
	} else if (!memcmp(row + lane, entry->saved, bytes)) {
		entry->dirty = false;
		goto out;
	} else if (!memcmp(row + lane, entry->installed, bytes)) {
		memcpy(row + lane, entry->saved, bytes);
	} else {
		ret = -ESTALE;
		goto out;
	}
	ret = zx279133_qca_row_write_verify(eth, block, row);
	if (!ret && !add)
		entry->dirty = false;
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_qca_woe_global_update(struct zx279133_eth *eth,
				   struct zx279133_woe_ap_row *entry, bool add)
{
	u32 r32 = BIT(31) | BIT(30) |
		  FIELD_PREP(GENMASK(13, 9), ZX279133_WIFI_IDM_PUNT_Q) |
		  ZTE_NPPT_WOE_TID_GROUPS;

	if (zx279133_wifi_wmm_qos_enabled() && eth->ppu_wifi_d17_loaded)
		r32 |= ZX279133_WIFI_GLOBAL_F_WMM_QOS;
	entry->installed[0] = FIELD_PREP(GENMASK(31, 16),
					 ZTE_NPPT_WOE_PAYLOAD_BYTES);
	entry->installed[1] = r32;
	return zx279133_qca_eram_update(eth, ZX279133_WLTBL_GLOBAL_BASE_BLK,
					0, 2, entry, add);
}

int zx279133_qca_woe_global_sync_wmm(struct zx279133_eth *eth,
				     struct zx279133_woe_ap_row *entry)
{
	u32 block, row[4];
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!entry->dirty)
		return 0;
	if (zx279133_wifi_wmm_qos_enabled() && eth->ppu_wifi_d17_loaded)
		entry->installed[1] |= ZX279133_WIFI_GLOBAL_F_WMM_QOS;
	else
		entry->installed[1] &= ~ZX279133_WIFI_GLOBAL_F_WMM_QOS;

	block = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_GLOBAL_BASE_BLK);
	mutex_lock(&eth->np_ind_lock);
	ret = __zx279133_smmu0_read(eth, block << 7, row, 4,
				    ZX279133_SMMU0_CMD_READ);
	if (!ret) {
		row[0] = entry->installed[0];
		row[1] = entry->installed[1];
		ret = zx279133_qca_row_write_verify(eth, block, row);
	}
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_qca_woe_ap_row_update(struct zx279133_eth *eth, u8 index,
				   struct zx279133_woe_ap_row *entry,
				   bool bssid, bool add)
{
	return zx279133_qca_eram_update(
		eth, bssid ? ZX279133_WLTBL_BSSID_BASE_BLK :
			     ZX279133_WLTBL_SSID_BASE_BLK,
		index, bssid ? 4 : 1, entry, add);
}

int zx279133_qca_woe_bssid_sync_flags(struct zx279133_eth *eth, u8 index,
				      struct zx279133_woe_ap_row *entry)
{
	u32 block;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!entry->dirty || index > 15U)
		return 0;
	block = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_BSSID_BASE_BLK) +
		index;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_qca_row_write_verify(eth, block, entry->installed);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_qca_woe_ap_ppuinit(struct zx279133_eth *eth, u8 port, bool is_wan,
				u8 *dirty, bool add)
{
	u32 attr19 = is_wan ? 0x148e0000U : 0x148c0000U;
	u32 mf_entry[ZX279133_SMMU0_WORDS] = {
		0, 0x0e014400U, 0x000001f1U, attr19,
	};
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (port < 16U || port > 31U || (port > 20U && port < 27U))
		return -EINVAL;
	if (add) {
		ret = zx279133_np_wifi_port_setup(eth, port, is_wan);
		if (!ret)
			*dirty = 1U;
		return ret;
	}
	if (!*dirty)
		return 0;
	ret = zx279133_spa_indirect_write(eth, port, 19, attr19);
	if (ret)
		return ret;
	ret = zx279133_mf_eram_entry_write(eth, port, mf_entry);
	if (!ret)
		*dirty = 0U;
	return ret;
}

static int zx279133_qca_tid_restore(struct zx279133_eth *eth, u32 block,
				    struct zx279133_woe_tid *tid)
{
	u32 row[4];
	int i, ret;

	for (i = 0; i < ARRAY_SIZE(tid->saved); i++) {
		if (!(tid->dirty & BIT(i)))
			continue;
		ret = __zx279133_smmu0_read(eth, (block + i) << 7, row, 4,
					    ZX279133_SMMU0_CMD_READ);
		if (ret)
			return ret;
		if (memcmp(row, tid->saved[i], sizeof(row))) {
			if (memcmp(row, tid->installed, sizeof(row)))
				return -ESTALE;
			ret = zx279133_qca_row_write_verify(eth, block + i,
							    tid->saved[i]);
			if (ret)
				return ret;
		}
		tid->dirty &= ~BIT(i);
	}
	return 0;
}

int zx279133_qca_woe_tid_update(struct zx279133_eth *eth, u16 group,
				struct zx279133_woe_tid *tid,
				bool add, bool bssid)
{
	u32 block, *row;
	int i, ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (group >= ZTE_NPPT_WOE_TID_GROUPS)
		return -EINVAL;
	block = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_TID_BASE_BLK) +
		group * 4U;

	mutex_lock(&eth->np_ind_lock);
	if (!add) {
		ret = zx279133_qca_tid_restore(eth, block, tid);
		goto out;
	}
	if (tid->dirty) {
		ret = -EBUSY;
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(tid->saved); i++) {
		row = tid->saved[i];
		ret = __zx279133_smmu0_read(eth, (block + i) << 7, row, 4,
					    ZX279133_SMMU0_CMD_READ);
		if (ret)
			goto out;
		if ((row[1] | row[3]) &
		    (ZX279133_QCA_TID_VALID | ZX279133_QCA_TID_REORDER)) {
			ret = -EEXIST;
			goto out;
		}
	}
	tid->installed[0] = FIELD_PREP(GENMASK(31, 22), 0x300U) |
			    FIELD_PREP(GENMASK(21, 13), 433U) |
			    FIELD_PREP(GENMASK(12, 9), 7U);
	tid->installed[1] = FIELD_PREP(GENMASK(23, 19),
				       ZX279133_WIFI_IDM_PUNT_Q) |
			    ZX279133_QCA_TID_STAT_133 |
			    ZX279133_QCA_TID_VALID |
			    (bssid ? ZX279133_QCA_TID_BSSID : 0U);
	tid->installed[2] = tid->installed[0];
	tid->installed[3] = tid->installed[1];
	for (i = 0; i < ARRAY_SIZE(tid->saved); i++) {
		tid->dirty |= BIT(i);
		ret = zx279133_qca_row_write_verify(eth, block + i,
						    tid->installed);
		if (ret) {
			if (zx279133_qca_tid_restore(eth, block, tid))
				ret = -EUCLEAN;
			break;
		}
	}
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_np_wltbl_init_locked(struct zx279133_eth *eth, bool woe_hw_active,
				  bool wmm_qos_en, bool mul_to_uni_en)
{
	u32 gblk = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_GLOBAL_BASE_BLK);
	/*
	 * SDT 0x64 (global) is 64-bit ERAM idx=0 (even): SMMU0 maps
	 * gnode[1] -> r32 (wifi_exist[31], mul_to_uni_dis[30], wmm_qos[28],
	 * idm_q[13:9], staid_num[8:0]) and gnode[0] -> r33 (mtu[31:16],
	 * r33[11:4]=0).
	 * Only clear mul_to_uni_dis (BIT(30)) when zfp-wmm (PC 4878 safe trap)
	 * is loaded so SDT 0x6f misses punt cleanly to CPU instead of dropping.
	 */
	u32 r32 = 0U;
	u32 gnode[4] = {};

	if (woe_hw_active) {
		r32 = BIT(31) | (ZX279133_WIFI_IDM_PUNT_Q << 9) | 150U;
		if (!(mul_to_uni_en && eth->ppu_wifi_d17_loaded))
			r32 |= BIT(30);
		if (wmm_qos_en && eth->ppu_wifi_d17_loaded)
			r32 |= ZX279133_WIFI_GLOBAL_F_WMM_QOS;
		gnode[0] = 2048U << 16;
		gnode[1] = r32;
	}

	return zx279133_smmu0_write(eth, gblk << 7, gnode, 4,
				    ZX279133_SMMU0_CMD_WRITE);
}

int zx279133_np_wltbl_bssid_write_locked(struct zx279133_eth *eth, u8 vport,
					 const u8 *bssid, u8 band_idx,
					 u8 bss_idx, u32 extra_flags,
					 bool valid)
{
	u32 idx = vport - ZX279133_WIFI_VPORT_BASE;
	u32 bblk = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_BSSID_BASE_BLK) +
		   idx;
	u32 sblk = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_SSID_BASE_BLK) +
		   (idx / 4U);
	u32 bnode[4] = {};
	u32 snode[4] = {};
	int ret;

	/*
	 * SDT 0x65 (bssid) is 128-bit ERAM: bnode[3..0] -> r36..r39.
	 *  r36: [31] valid | [30] woe1 | [27] valid_wcid | [25] qos_dscp |
	 *       [24] isolate | [23] hairpin_cpu | [22] mc2uc |
	 *       [17:16]=0 (bypass Intel WAV600 hooks) | [7:0] wifi_bss_idx
	 *  r37: [30:21] mc_wcid (0x3ff) | [20:12] 132 woe_qid (0x191/0x192) |
	 *       [11:6] woe_port (0x31/0x32) | [5:1] idm_queue (11)
	 *  r38: [31:16] mc_tid_addr | [15:0] bssid[0..1]
	 *  r39: [31:0]  bssid[2..5]
	 */
	if (valid) {
		u32 woe_qid_132 = (band_idx & 1U) ? 0x192U : 0x191U;
		u32 woe_port = (band_idx & 1U) ? 0x32U : 0x31U;
		u16 mc_tid_addr = ZX279133_WIFI_MC_TID_SLOT(band_idx) * 8U;
		u32 policy_flags = extra_flags &
				   (ZX279133_WIFI_VPORT_F_ISOLATE |
				    ZX279133_WIFI_VPORT_F_HAIRPIN_CPU |
				    ZX279133_WIFI_VPORT_F_MC2UC);

		bnode[3] = BIT(31) | ((u32)(band_idx & 1U) << 30) |
			   BIT(27) | BIT(25) | policy_flags | (u32)bss_idx;
		bnode[2] = (0x3ffU << 21) | (woe_qid_132 << 12) |
			   (woe_port << 6) |
			   (ZX279133_WIFI_IDM_PUNT_Q << 1);
		bnode[1] = ((u32)mc_tid_addr << 16);
		if (bssid) {
			bnode[1] |= ((u32)bssid[0] << 8) | bssid[1];
			bnode[0] = ((u32)bssid[2] << 24) |
				   ((u32)bssid[3] << 16) |
				   ((u32)bssid[4] << 8) | bssid[5];
		}
	}
	ret = zx279133_smmu0_write(eth, bblk << 7, bnode, 4,
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;

	ret = zx279133_smmu0_read(eth, sblk << 7, snode, 4,
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	snode[idx & 3U] = valid ? (BIT(31) | ((u32)(band_idx & 0x1U) << 24) |
				   vport) : 0U;
	return zx279133_smmu0_write(eth, sblk << 7, snode, 4,
				    ZX279133_SMMU0_CMD_WRITE);
}

/*
 * SDT 0x67 (tid): 64-bit ERAM x 1200 (150 STAs x 8 TIDs).
 * Even idx -> node[1]=r40, node[0]=r41; odd idx -> node[3]=r40, node[2]=r41.
 */
int zx279133_np_wltbl_tid_write_locked(struct zx279133_eth *eth, u16 tid_idx,
				       u8 band_idx, u8 baid, bool baid_valid,
				       bool valid)
{
	u32 blk, r40 = 0U, r41 = 0U;
	u32 node[4] = {};
	int ret;

	if (tid_idx >= 1200U)
		return -EINVAL;

	blk = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_TID_BASE_BLK) +
	      (tid_idx >> 1);
	ret = zx279133_smmu0_read(eth, blk << 7, node, 4,
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;

	if (valid) {
		r40 = BIT(7) | (eth->is_zx279132 ? BIT(9) : BIT(8)) |
		      (ZX279133_WIFI_IDM_PUNT_Q << 19);
		if (baid_valid)
			r40 |= BIT(18) | (((u32)(baid & 0x3fU)) << 24);
		if (!eth->is_zx279132) {
			u32 woe_qid_133 = (band_idx & 1U) ? 0x1b3U : 0x1b1U;

			r41 = (0x300U << 22) | (woe_qid_133 << 13);
		}
	}

	if (tid_idx & 1U) {
		node[3] = r40;
		node[2] = r41;
	} else {
		node[1] = r40;
		node[0] = r41;
	}

	return zx279133_smmu0_write(eth, blk << 7, node, 4,
				    ZX279133_SMMU0_CMD_WRITE);
}

/*
 * P0 Guardrail #5: SDT 0x66 (102) BAID entry read-back ownership verification.
 * Format (32-bit per BAID, 4 entries per 128-bit ERAM block):
 *   BIT(31) valid | [21:16] vport | [15:12] tid | [9:0] wcid
 * Clearing refuses to wipe an entry already reassigned after 2.4G<->5G roam.
 */
int zx279133_np_wltbl_baid_update_locked(struct zx279133_eth *eth, u8 baid,
					 u16 wcid, u8 vport, u8 tid,
					 bool valid)
{
	u32 blk, slot, cur, expected;
	u32 node[4] = {};
	int ret;

	if (baid >= ZX279133_WIFI_MAX_BAIDS)
		return -EINVAL;

	blk = zx279133_eram_post_qmg_block(eth, ZX279133_WLTBL_BAID_BASE_BLK) +
	      (baid / 4U);
	slot = baid & 3U;

	ret = zx279133_smmu0_read(eth, blk << 7, node, 4,
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;

	expected = BIT(31) | (((u32)(vport & 0x3fU)) << 16) |
		   (((u32)(tid & 0xfU)) << 12) | (wcid & 0x3ffU);

	if (!valid) {
		cur = node[slot];
		if (!(cur & BIT(31)))
			return 0;
		/* Verify both wcid & vport ownership before clearing */
		if ((cur & 0x3ffU) != (wcid & 0x3ffU) ||
		    ((cur >> 16) & 0x3fU) != (vport & 0x3fU))
			return 0;
		node[slot] = 0U;
	} else {
		node[slot] = expected;
	}

	return zx279133_smmu0_write(eth, blk << 7, node, 4,
				    ZX279133_SMMU0_CMD_WRITE);
}

static inline u32 zx279133_reorder_win_code(u16 win_size)
{
	switch (win_size) {
	case 8:
		return 0U;
	case 16:
		return 1U;
	case 32:
		return 2U;
	case 64:
		return 3U;
	case 128:
		return 4U;
	case 256:
		return 5U;
	default:
		return 3U;
	}
}

static inline u32 zx279133_reorder_gate_enter(struct zx279133_eth *eth)
{
	if (eth->is_zx279132)
		return 0;
	return zx279133_nppt_gate_get(eth, BIT(3));
}

static inline void zx279133_reorder_gate_exit(struct zx279133_eth *eth,
					      u32 saved)
{
	if (!eth->is_zx279132 && saved)
		zx279133_nppt_gate_put(eth, saved);
}

/*
 * P0 Guardrail #5: Hardware 802.11 BA Reorder engine (NPPT + 0x18000).
 * Verified on both ZX279132 and ZX279133 factory np.ko / wltbl.ko:
 *  - ZTE_REORDER_EN (0x18004) MUST be RMW preserving eco_en [5:1] (0x3eU) per
 *    np.ko:reorder_set_en @ 0x41e80..0x41ef8 (raw writel(0/1) wipes hardware
 *    ECO bug-fix bits and freezes timeout aging);
 *  - REORDER_RAM_INIT (0x18008) MUST be written with 0xff (all 8 SRAM banks);
 *  - Each active BAID requires 0x5a800 (132) / 0x5b000 (133) bytes of 16B-
 *    aligned DDR carved from woe_ddr and programmed via IND_CMD table_sel=4;
 *  - Thresholds (10/100/250/500), non-zero TU_TIME (0x1805c), and
 *    amsdu_miss_en0/1 = 0 must be set before EN BIT(0)=1.
 */
int zx279133_np_reorder_init_locked(struct zx279133_eth *eth, bool enable,
				    u32 max_active_baids)
{
	phys_addr_t ba_ddr_pa = 0;
	size_t ba_ddr_sz = 0;
	unsigned long rflags;
	u32 stride, cap, baid, done = 0, sta = 0, saved_gate, en_reg, tu;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->hardware_prepared)
		return -ENODEV;

	if (!enable) {
		spin_lock_irqsave(&eth->wifi_reorder_lock, rflags);
		saved_gate = zx279133_reorder_gate_enter(eth);
		en_reg = readl(eth->base + ZTE_REORDER_EN) &
			 ZTE_REORDER_ECO_MASK;
		writel(en_reg, eth->base + ZTE_REORDER_EN);
		zx279133_reorder_gate_exit(eth, saved_gate);
		eth->wifi_reorder_enabled = false;
		eth->wifi_reorder_max_baids = 0;
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);
		return 0;
	}

	stride = eth->is_zx279132 ? ZTE_REORDER_BA_STRIDE_132 :
				    ZTE_REORDER_BA_STRIDE_133;
	if (!zte_woe_get_reorder_ddr(&ba_ddr_pa, &ba_ddr_sz) ||
	    ba_ddr_sz < stride) {
		dev_warn(eth->dev,
			 "BA Reorder skipped: insufficient woe_ddr pool (%zu B)\n",
			 ba_ddr_sz);
		return -ENOMEM;
	}

	cap = min_t(u32, (u32)(ba_ddr_sz / stride), ZTE_WOE_REORDER_MAX_BAIDS);
	if (!max_active_baids)
		max_active_baids = ZTE_WOE_REORDER_DEFAULT_BAIDS;
	if (max_active_baids > cap)
		max_active_baids = cap;

	spin_lock_irqsave(&eth->wifi_reorder_lock, rflags);
	eth->wifi_reorder_enabled = false;
	eth->wifi_reorder_max_baids = 0;
	saved_gate = zx279133_reorder_gate_enter(eth);
	en_reg = readl(eth->base + ZTE_REORDER_EN) & ZTE_REORDER_ECO_MASK;
	writel(en_reg, eth->base + ZTE_REORDER_EN);
	spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);

	writel(ZTE_REORDER_RAM_INIT_ALL, eth->base + ZTE_REORDER_RAM_INIT);
	ret = readl_poll_timeout(eth->base + ZTE_REORDER_RAM_INIT_DONE,
				 done,
				 (done & ZTE_REORDER_RAM_INIT_ALL) ==
				 ZTE_REORDER_RAM_INIT_ALL,
				 50, 20000);
	if (ret) {
		zx279133_reorder_gate_exit(eth, saved_gate);
		dev_warn(eth->dev,
			 "BA Reorder SRAM init (0xff) timed out (done=0x%08x)\n",
			 done);
		return ret;
	}

	for (baid = 0; baid < max_active_baids; baid++) {
		phys_addr_t slot_pa = ba_ddr_pa + (phys_addr_t)baid * stride;

		ret = readl_poll_timeout(eth->base + ZTE_REORDER_IND_STA,
					 sta, sta & BIT(0), 10, 5000);
		if (ret)
			break;
		writel((4U << 14) | (baid & 0x3fffU),
		       eth->base + ZTE_REORDER_IND_CMD);
		ret = readl_poll_timeout(eth->base + ZTE_REORDER_IND_STA,
					 sta, sta & BIT(0), 10, 5000);
		if (ret)
			break;
		writel(lower_32_bits(slot_pa),
		       eth->base + ZTE_REORDER_IND_DATA0);
		ret = readl_poll_timeout(eth->base + ZTE_REORDER_IND_STA,
					 sta, sta & BIT(0), 10, 5000);
		if (ret)
			break;
	}
	if (ret) {
		zx279133_reorder_gate_exit(eth, saved_gate);
		dev_warn(eth->dev,
			 "BA Reorder DDR base prog failed at baid=%u\n", baid);
		return ret;
	}

	writel(10U, eth->base + ZTE_REORDER_LPKT_MISS);
	writel(100U, eth->base + ZTE_REORDER_FLUSH_ONE);
	writel(250U, eth->base + ZTE_REORDER_FLUSH_ALL);
	writel(500U, eth->base + ZTE_REORDER_FPKT_MISS);
	writel(0U, eth->base + ZTE_REORDER_AMSDU_MISS_EN0);
	writel(0U, eth->base + ZTE_REORDER_AMSDU_MISS_EN1);
	tu = readl(eth->base + ZTE_REORDER_TU_TIME) & 0xffffU;
	if (!tu) {
		tu = 0x400U;
		writel(tu, eth->base + ZTE_REORDER_TU_TIME);
	}

	spin_lock_irqsave(&eth->wifi_reorder_lock, rflags);
	en_reg = (readl(eth->base + ZTE_REORDER_EN) & ZTE_REORDER_ECO_MASK) |
		 BIT(0);
	writel(en_reg, eth->base + ZTE_REORDER_EN);
	eth->wifi_reorder_max_baids = max_active_baids;
	eth->wifi_reorder_enabled = true;
	zx279133_reorder_gate_exit(eth, saved_gate);
	spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);

	dev_info(eth->dev,
		 "Hardware BA Reorder enabled (en=%#x, tu=%#x, ram_init=0xff, ba_ddr=%pa, baids=%u x %uKiB)\n",
		 en_reg, tu, &ba_ddr_pa, max_active_baids, stride >> 10);
	return 0;
}

static int zx279133_np_reorder_ba_exec_atomic(struct zx279133_eth *eth, u32 val)
{
	u32 reg;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZTE_REORDER_BA_CMD,
					reg, !(reg & BIT(31)), 1, 2000);
	if (ret)
		return ret;
	writel(val, eth->base + ZTE_REORDER_BA_CMD);
	return readl_poll_timeout_atomic(eth->base + ZTE_REORDER_BA_CMD,
					 reg, !(reg & BIT(31)), 1, 2000);
}

static int __zx279133_np_reorder_bar_ssn_atomic(struct zx279133_eth *eth,
						u8 baid, u16 ssn)
{
	u32 sta, d0, d1, cur_ssn, delta, val;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZTE_REORDER_IND_STA,
					sta, sta & BIT(0), 1, 1000);
	if (ret)
		return ret;
	writel(BIT(17) | (baid & 0x3fffU), eth->base + ZTE_REORDER_IND_CMD);
	ret = readl_poll_timeout_atomic(eth->base + ZTE_REORDER_IND_STA,
					sta, sta & BIT(0), 1, 1000);
	if (ret)
		return ret;
	d0 = readl(eth->base + ZTE_REORDER_IND_DATA0);
	d1 = readl(eth->base + ZTE_REORDER_IND_DATA1);
	if (!(d1 & BIT(2))) {
		atomic64_inc(&eth->wifi_bar_stale_ignored);
		return 0;
	}
	cur_ssn = (u32)((((u64)d1 << 32) | d0) >> 21) & 0xfffU;
	delta = (ssn - cur_ssn) & 0xfffU;
	if (!delta || delta > 0x7ffU) {
		atomic64_inc(&eth->wifi_bar_stale_ignored);
		return 0;
	}
	val = BIT(31) | ((u32)(baid & 0x3fU) << 25) |
	      (ZTE_REORDER_CMD_BAR_SSN << 23) | (ssn & 0xfffU);
	ret = zx279133_np_reorder_ba_exec_atomic(eth, val);
	if (!ret)
		atomic64_inc(&eth->wifi_bar_sync_updates);
	return ret;
}

int zx279133_np_reorder_bar_ssn_sync(struct zx279133_eth *eth, u8 baid, u16 ssn)
{
	unsigned long flags;
	u32 saved_gate;
	int ret;

	if (!eth)
		return -ENODEV;

	spin_lock_irqsave(&eth->wifi_reorder_lock, flags);
	if (!READ_ONCE(eth->hardware_prepared) || !eth->wifi_reorder_enabled) {
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, flags);
		return -ENODEV;
	}
	if (baid >= eth->wifi_reorder_max_baids) {
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, flags);
		return -EINVAL;
	}
	saved_gate = zx279133_reorder_gate_enter(eth);
	ret = __zx279133_np_reorder_bar_ssn_atomic(eth, baid, ssn);
	zx279133_reorder_gate_exit(eth, saved_gate);
	spin_unlock_irqrestore(&eth->wifi_reorder_lock, flags);
	return ret;
}

int zx279133_np_reorder_ba_cmd_locked(struct zx279133_eth *eth, u8 baid,
				      u8 cmd, u16 win_size, u16 ssn,
				      u8 max_amsdu)
{
	u32 sta_off = (baid < 32U) ? ZTE_REORDER_STA_31_0 :
				     ZTE_REORDER_STA_63_32;
	u32 bit = BIT(baid & 31U);
	unsigned long rflags;
	u32 sta, saved_gate, val = 0;
	int ret = 0;

	lockdep_assert_held(&eth->datapath_lock);
	spin_lock_irqsave(&eth->wifi_reorder_lock, rflags);
	if (!eth->hardware_prepared || !eth->wifi_reorder_enabled) {
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);
		return -ENODEV;
	}
	if (baid >= eth->wifi_reorder_max_baids) {
		spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);
		return -EINVAL;
	}

	saved_gate = zx279133_reorder_gate_enter(eth);

	if (cmd == ZTE_REORDER_CMD_SETUP) {
		if (readl(eth->base + sta_off) & bit) {
			(void)zx279133_np_reorder_ba_exec_atomic(
				eth, BIT(31) | ((u32)(baid & 0x3fU) << 25) |
				     (ZTE_REORDER_CMD_FLUSH << 23));
			(void)zx279133_np_reorder_ba_exec_atomic(
				eth, BIT(31) | ((u32)(baid & 0x3fU) << 25) |
				     (ZTE_REORDER_CMD_DELETE << 23));
		}
		ret = readl_poll_timeout_atomic(eth->base + sta_off,
						sta, !(sta & bit), 1, 2000);
		if (ret)
			goto out;
		if (!max_amsdu || max_amsdu > 178U)
			max_amsdu = 0xb1U;
		val = BIT(31) | ((u32)(baid & 0x3fU) << 25) |
		      (ZTE_REORDER_CMD_SETUP << 23) |
		      ((u32)max_amsdu << 15) |
		      (zx279133_reorder_win_code(win_size) << 12) |
		      (ssn & 0xfffU);
		ret = zx279133_np_reorder_ba_exec_atomic(eth, val);
	} else if (cmd == ZTE_REORDER_CMD_BAR_SSN) {
		ret = __zx279133_np_reorder_bar_ssn_atomic(eth, baid, ssn);
	} else if (cmd == ZTE_REORDER_CMD_DELETE) {
		if (readl(eth->base + sta_off) & bit)
			(void)zx279133_np_reorder_ba_exec_atomic(
				eth, BIT(31) | ((u32)(baid & 0x3fU) << 25) |
				     (ZTE_REORDER_CMD_FLUSH << 23));
		val = BIT(31) | ((u32)(baid & 0x3fU) << 25) |
		      (ZTE_REORDER_CMD_DELETE << 23);
		ret = zx279133_np_reorder_ba_exec_atomic(eth, val);
		if (!ret)
			ret = readl_poll_timeout_atomic(eth->base + sta_off,
							sta, !(sta & bit),
							1, 2000);
	} else if (cmd == ZTE_REORDER_CMD_FLUSH) {
		val = BIT(31) | ((u32)(baid & 0x3fU) << 25) |
		      (ZTE_REORDER_CMD_FLUSH << 23);
		ret = zx279133_np_reorder_ba_exec_atomic(eth, val);
	} else {
		ret = -EINVAL;
	}

out:
	zx279133_reorder_gate_exit(eth, saved_gate);
	spin_unlock_irqrestore(&eth->wifi_reorder_lock, rflags);
	return ret;
}

static int zx279133_ppu_sqm_write_checked(struct zx279133_eth *eth, u32 pc_base,
					  const u64 blk[4], unsigned int slot,
					  u64 expected)
{
	u64 verify[4];
	int ret;

	ret = zx279133_ppu_hash_write(eth, pc_base, blk);
	if (ret)
		return ret;
	ret = zx279133_ppu_instruction_read(eth, pc_base, verify);
	if (ret)
		return ret;
	return verify[slot] == expected ? 0 : -EIO;
}

int zx279133_ppu_sqm_hooks_set(struct zx279133_eth *eth, bool arm)
{
	u64 blk288[4], orig288[4];
	u64 blk804[4], orig804[4];
	u64 blk2332[4], orig2332[4];
	bool wrote_288 = false, wrote_804 = false, wrote_2332 = false;
	bool prev_active = READ_ONCE(eth->ppu_sqm_ext_active);
	bool disarm_2332_ok = false;
	unsigned int i;
	u32 gate;
	int ret = 0;

	if (!arm) {
		WRITE_ONCE(eth->ppu_sqm_ext_active, false);
		synchronize_rcu();
	}

	if (!eth->ppu_mcode_prepared || !eth->ppu_sqm_ext_loaded) {
		WRITE_ONCE(eth->ppu_sqm_ext_active, false);
		return 0;
	}

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);

	ret = zx279133_ppu_instruction_read(eth, 288, blk288);
	if (ret)
		goto out_gate;
	if (blk288[1] != ZX279133_PPU_PC289_ORIG && blk288[1] != 0ULL) {
		ret = -ESTALE;
		goto out_gate;
	}
	memcpy(orig288, blk288, sizeof(orig288));
	orig288[1] = ZX279133_PPU_PC289_ORIG;

	ret = zx279133_ppu_instruction_read(eth, 804, blk804);
	if (ret)
		goto out_gate;
	if (blk804[2] != ZX279133_PPU_PC806_ORIG && blk804[2] != 0ULL) {
		ret = -ESTALE;
		goto out_gate;
	}
	/* Preserve blk804[3] (PC 807) which holds sg351_pppoe_tramp in multi_port_mode. */
	memcpy(orig804, blk804, sizeof(orig804));
	orig804[2] = ZX279133_PPU_PC806_ORIG;

	ret = zx279133_ppu_instruction_read(eth, 2332, blk2332);
	if (ret)
		goto out_gate;
	if (blk2332[2] != ZX279133_PPU_PC2334_ORIG &&
	    blk2332[2] != ZX279133_PPU_PC2334_HOOK) {
		ret = -ESTALE;
		goto out_gate;
	}
	memcpy(orig2332, blk2332, sizeof(orig2332));
	orig2332[2] = ZX279133_PPU_PC2334_ORIG;

	if (arm) {
		/*
		 * Never overwrite live PC 10800..10807 IRAM while PC 2334 is
		 * already armed: disarm first and drain in-flight PPU threads.
		 */
		if (blk2332[2] == ZX279133_PPU_PC2334_HOOK) {
			(void)zx279133_ppu_hash_write(eth, 2332, orig2332);
			usleep_range(10, 20);
		}

		for (i = 0; i < ARRAY_SIZE(zx279133_sqm_ext_prog); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_SQM_D07_PC + i,
				&zx279133_sqm_ext_prog[i]);
			if (ret)
				goto out_gate;
		}

		/*
		 * zfp-sqm extended PLCR-4K (2100..4095) sets fast[19] BIT(7)
		 * (SPR[28][31]) and fast[3][7:2] (SPR[29][31:26]). NOP the
		 * unused OEM tunnel encap/decap branches at PC 289 (SPR[29][31]
		 * -> PC 3200) and PC 806 (SPR[28][31] -> PC 3163) BEFORE
		 * arming zfp-sqm so extended policer flows are never corrupted.
		 */
		blk288[1] = 0ULL;
		wrote_288 = true;
		ret = zx279133_ppu_sqm_write_checked(eth, 288, blk288, 1, 0ULL);
		if (ret)
			goto err_rollback;

		blk804[2] = 0ULL;
		wrote_804 = true;
		ret = zx279133_ppu_sqm_write_checked(eth, 804, blk804, 2, 0ULL);
		if (ret)
			goto err_rollback;

		blk2332[2] = ZX279133_PPU_PC2334_HOOK;
		wrote_2332 = true;
		ret = zx279133_ppu_sqm_write_checked(eth, 2332, blk2332, 2,
						     blk2332[2]);
		if (ret)
			goto err_rollback;
		goto out_gate;
	}

	/* Disarm path: unhook zfp-sqm at PC 2334, drain, then restore PC 806/289. */
	{
		int r_sub;

		r_sub = zx279133_ppu_sqm_write_checked(eth, 2332, orig2332, 2,
						       orig2332[2]);
		if (r_sub)
			ret = r_sub;
		else
			disarm_2332_ok = true;

		usleep_range(10, 20);

		if (disarm_2332_ok) {
			r_sub = zx279133_ppu_sqm_write_checked(eth, 804, orig804,
							       2, orig804[2]);
			if (r_sub && !ret)
				ret = r_sub;
			r_sub = zx279133_ppu_sqm_write_checked(eth, 288, orig288,
							       1, orig288[1]);
			if (r_sub && !ret)
				ret = r_sub;
		}
	}
	goto out_gate;

err_rollback:
	if (arm) {
		if (wrote_2332) {
			(void)zx279133_ppu_hash_write(eth, 2332, orig2332);
			usleep_range(10, 20);
		}
		if (wrote_804)
			(void)zx279133_ppu_hash_write(eth, 804, orig804);
		if (wrote_288)
			(void)zx279133_ppu_hash_write(eth, 288, orig288);
	}

out_gate:
	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);

	if (!ret && arm) {
		synchronize_rcu();
		WRITE_ONCE(eth->ppu_sqm_ext_active, true);
	} else if (arm && ret) {
		WRITE_ONCE(eth->ppu_sqm_ext_active, false);
	} else if (!arm) {
		if (!disarm_2332_ok) {
			/* PC 2334 hook could not be removed; preserve state so
			 * callers do not treat a still-armed hook as disarmed.
			 */
			WRITE_ONCE(eth->ppu_sqm_ext_active, prev_active);
			dev_warn(eth->dev,
				 "PPU SQM disarm failed at PC 2334 (%d); hook remains active=%u\n",
				 ret, prev_active);
		} else {
			WRITE_ONCE(eth->ppu_sqm_ext_active, false);
			if (ret)
				dev_warn(eth->dev,
					 "PPU SQM disarm restored PC 2334 but PC 804/288 failed (%d)\n",
					 ret);
		}
	}
	return ret;
}

int zx279133_np_sqm_runtime_sync(struct zx279133_eth *eth, bool enabled)
{
	u32 data[4], sdt1_orig[4];
	u32 ssch_orig = 0;
	bool hooks_armed = false, ssch_changed = false, sdt1_changed = false;
	u32 sdt1_addr;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth || !eth->hardware_prepared)
		return 0;

	sdt1_addr = zx279133_eram_pre_qmg_block(eth, ZX279133_GLOBAL_ERAM_BASE_BLOCK) << 7;

	if (!enabled) {
		WRITE_ONCE(eth->ppu_sqm_ext_active, false);
		synchronize_rcu();
		zx279133_flow_offload_sqm_sync(eth, false);
		zx279133_qos_stop(eth);
	}

	ret = zx279133_ppu_sqm_hooks_set(eth, enabled);
	if (ret && enabled)
		return ret;
	if (enabled)
		hooks_armed = true;

	if (eth->ssch_prepared) {
		u32 ssch;

		mutex_lock(&eth->np_ind_lock);
		ssch = readl(eth->base + ZX279133_SSCH_CFG);
		ssch_orig = ssch;
		if (enabled || eth->zx201_tagging)
			ssch |= BIT(0) | BIT(1);
		else
			ssch = (ssch & ~BIT(0)) | BIT(1);
		writel(ssch, eth->base + ZX279133_SSCH_CFG);
		mutex_unlock(&eth->np_ind_lock);
		ssch_changed = true;
	}

	if (eth->multi_port_mode && eth->usch_prepared && !enabled) {
		mutex_lock(&eth->np_ind_lock);
		writel((eth->usch_saved[0] &
			~(ZX279133_USCH_PON_SHARP_EN |
			  ZX279133_USCH_CFG_MASK)) |
		       ZX279133_USCH_FLAT_CFG_MASK,
		       eth->base + ZX279133_USCH_CFG);
		mutex_unlock(&eth->np_ind_lock);
	}
	{
		u8 *bytes = (u8 *)data;

		ret = zx279133_smmu0_read(eth, sdt1_addr, data, 4,
					  ZX279133_SMMU0_CMD_READ);
		if (ret)
			goto err_rollback;
		memcpy(sdt1_orig, data, sizeof(sdt1_orig));
		data[1] &= ~GENMASK(5, 0);
		/*
		 * Never set SDT 1 pure-ACK / DSCP hardware queue-override bits
		 * (bytes[14] & 0x04, bytes[15] & 0x10): every offloaded flow
		 * strictly follows its assigned queue without packet reordering.
		 */
		bytes[14] &= ~0x04U;
		bytes[15] &= ~0x10U;
		ret = zx279133_smmu0_write(eth, sdt1_addr, data, 4,
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			goto err_rollback;
		sdt1_changed = true;
	}

	if (enabled) {
		ret = zx279133_qos_resume(eth);
		if (ret)
			goto err_rollback;
		zx279133_flow_offload_sqm_sync(eth, true);
	}
	zx279133_wifi_sync_global_locked(eth);
	return 0;

err_rollback:
	if (enabled) {
		zx279133_qos_stop(eth);
		if (sdt1_changed)
			(void)zx279133_smmu0_write(eth, sdt1_addr, sdt1_orig, 4,
						   ZX279133_SMMU0_CMD_WRITE);
		if (ssch_changed) {
			mutex_lock(&eth->np_ind_lock);
			writel(ssch_orig, eth->base + ZX279133_SSCH_CFG);
			mutex_unlock(&eth->np_ind_lock);
		}
		if (hooks_armed)
			(void)zx279133_ppu_sqm_hooks_set(eth, false);
	}
	return ret;
}

/*
 * zfp-tun @ PC 11800..11855 (56 slots in Zone E2B, dynamically hooked from
 * PC 6635 when a running IFF_TUN | IFF_NO_PI device is bound via npu_tun):
 * Zero-DDR-lookup dual-stack dynamic bit-tree Fake-IP hardware pre-filter.
 * Preserves SPR[10] in scratch SPR[2], stamps meta[0x1860] BIT(30) on match,
 * and stays 100% disarmed (PC 6635 = 0x01080cf60d06a860ULL) when inactive.
 */
#define ZX279133_PPU_PC607_BLK_PC	604U
#define ZX279133_PPU_PC607_BLK_IDX	3U
#define ZX279133_PPU_PC607_ORIG		0x0290128c00144127ULL
#define ZX279133_PPU_PC607_HOOK		ZX279133_PPU_JMP_INSN(ZX279133_PPU_L2BR_D13_PC, 607U)

#define ZX279133_D13_PON_PORT_PC	(ZX279133_PPU_L2BR_D13_PC + 3U)
#define ZX279133_D13_PON_TAG_PC		(ZX279133_PPU_L2BR_D13_PC + 5U)
#define ZX279133_D13_PON_HIT0_PC	(ZX279133_PPU_L2BR_D13_PC + 11U)
#define ZX279133_D13_PROTO_CHK_PC	(ZX279133_PPU_L2BR_D13_PC + 28U)
#define ZX279133_D13_EG_UNTAG_PC	(ZX279133_PPU_L2BR_D13_PC + 101U)
#define ZX279133_D13_EG_UNTAG_OUT_PC	(ZX279133_PPU_L2BR_D13_PC + 116U)
#define ZX279133_D13_OEM_607_PC		(ZX279133_PPU_L2BR_D13_PC + 126U)

#define ZX279133_D13_EXT_UT_HIT0_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 9U)
#define ZX279133_D13_EXT_TG_NXT0_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 36U)
#define ZX279133_D13_EXT_TG_HIT0_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 58U)
#define ZX279133_D13_EXT_EG_LAN0_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 82U)
#define ZX279133_D13_EXT_EG_TAG_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 114U)
#define ZX279133_D13_EXT_EG_TAG_OUT_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 126U)
#define ZX279133_D13_EXT_EG_PUSH_OUT_PC	(ZX279133_PPU_L2BR_D13_EXT_PC + 137U)

/* zfp-l2b Base: PC 5356..5483 (128 words in Zone G, contiguous with Ext) */
static const u64 zx279133_l2br_d13_tmpl[ZX279133_PPU_L2BR_D13_WORDS] = {
	/*  5356 */ 0x01080a768ab52840ULL, 0x0290aa9600054401ULL, 0x01080ab60a77b220ULL, 0x0290aa7000054405ULL,
	/*  5360 */ 0x0000000000000000ULL, 0x0290aa9400054442ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5364 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x01080a7b8ab50520ULL, 0x0102000002008523ULL,
	/*  5368 */ 0x01080a7c8a7f0520ULL, 0x0102000004008523ULL, 0x01080a7d8a7f0520ULL, 0x0102000008008523ULL,
	/*  5372 */ 0x01080a7e8a7f0520ULL, 0x0102000010008523ULL, 0x0010c0000000001fULL, 0x0000000000000000ULL,
	/*  5376 */ 0x0550001800000521ULL, 0x07502000080c0525ULL, 0x0018000120800004ULL, 0x01080a82031bcbe0ULL,
	/*  5380 */ 0x029031258006e405ULL, 0x0500812280008523ULL, 0x0201a030000100e7ULL, 0x0100880002000520ULL,
	/*  5384 */ 0x0010c0000000001fULL, 0x0701c00028180523ULL, 0x0550001800000521ULL, 0x0290a83c221c208fULL,
	/*  5388 */ 0x0290a83c0203000fULL, 0x0290303c21b6e7afULL, 0x0290303b0006e4c3ULL, 0x0701c00028280520ULL,
	/*  5392 */ 0x0000000000000000ULL, 0x029030380006e007ULL, 0x02903038000ee347ULL, 0x0290a83800042627ULL,
	/*  5396 */ 0x0701c00028700521ULL, 0x0000000000000000ULL, 0x029030384046e22eULL, 0x01080a8c0a908520ULL,
	/*  5400 */ 0x0290303a0016e4a7ULL, 0x0701c000282e0520ULL, 0x0000000000000000ULL, 0x029030380006e047ULL,
	/*  5404 */ 0x0290a83800042627ULL, 0x0701c00028480521ULL, 0x0000000000000000ULL, 0x029030380016e06fULL,
	/*  5408 */ 0x029030380016e08fULL, 0x0750200008000525ULL, 0x0018000120800004ULL, 0x01080a92031bcbe0ULL,
	/*  5412 */ 0x0290a8400005e023ULL, 0x0290a8400006c043ULL, 0x0290a8400007a083ULL, 0x029030400006e503ULL,
	/*  5416 */ 0x02903010c006e000ULL, 0x029031234006e000ULL, 0x0290ab2580022405ULL, 0x0100c0000200052fULL,
	/*  5420 */ 0x010400000000052fULL, 0x0104200000000528ULL, 0x01080a978aa18520ULL, 0x029030100006e000ULL,
	/*  5424 */ 0x029031228006e000ULL, 0x0290ab2580022405ULL, 0x0100c0000200052fULL, 0x010400000000052fULL,
	/*  5428 */ 0x0104200000000528ULL, 0x01080a9b0aa18520ULL, 0x029030104006e000ULL, 0x02903122c006e000ULL,
	/*  5432 */ 0x0290ab2580022405ULL, 0x0100c0000200052fULL, 0x010400000000052fULL, 0x0104200000000528ULL,
	/*  5436 */ 0x01080a9e8aa18520ULL, 0x029030108006e000ULL, 0x029031230006e000ULL, 0x0290ab2580022405ULL,
	/*  5440 */ 0x0100c0000200052fULL, 0x010400000000052fULL, 0x0104200000000528ULL, 0x01080aa2031bb220ULL,
	/*  5444 */ 0x0290aa1100042020ULL, 0x021520a4000100e7ULL, 0x020500a0000101efULL, 0x0105d00000000524ULL,
	/*  5448 */ 0x050180a400000527ULL, 0x0501a0a400000527ULL, 0x0103c00000000525ULL, 0x040800002808000dULL,
	/*  5452 */ 0x04080000281400cdULL, 0x0300000408000189ULL, 0x04000018000001c9ULL, 0x0102840000000520ULL,
	/*  5456 */ 0x01080aa880b58520ULL, 0x0690307024b6e0a5ULL, 0x0104200000000528ULL, 0x0000000000000000ULL,
	/*  5460 */ 0x0290aa110003a000ULL, 0x029030a18006e007ULL, 0x050180a400000527ULL, 0x0501a0a400000527ULL,
	/*  5464 */ 0x0503c12580000525ULL, 0x04080000280c014dULL, 0x040800002800008dULL, 0x021500a0000101efULL,
	/*  5468 */ 0x020520a4000100e7ULL, 0x0503c12580000525ULL, 0x0105d00000000524ULL, 0x0102840000000520ULL,
	/*  5472 */ 0x01080ab081ce0520ULL, 0x0105d00000000524ULL, 0x050180a400000527ULL, 0x0501a0a400000527ULL,
	/*  5476 */ 0x0103c00000000525ULL, 0x0300000408000189ULL, 0x04000018000001c9ULL, 0x0102840000000520ULL,
	/*  5480 */ 0x01080ab480b58520ULL, 0x0000000000000000ULL, 0x0290128c00144127ULL, 0x01080ab601300520ULL,
};

/* zfp-l2b Ext: PC 5484..5627 (144 words in Zone G, 0 gap after Base) */
static const u64 zx279133_l2br_d13_ext_tmpl[ZX279133_PPU_L2BR_D13_EXT_WORDS] = {
	/*  5484 */ 0x0290ac9400012042ULL, 0x0290aa9400054402ULL, 0x01080ab78ab50520ULL, 0x0000000000000000ULL,
	/*  5488 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5492 */ 0x01080aba8ab50520ULL, 0x029031228006e000ULL, 0x0102000002008523ULL, 0x0500812280008523ULL,
	/*  5496 */ 0x0501a0a400000527ULL, 0x01080abd0a840520ULL, 0x02903122c006e000ULL, 0x0102000004008523ULL,
	/*  5500 */ 0x0500812280008523ULL, 0x0501a0a400000527ULL, 0x01080abf8a840520ULL, 0x029031230006e000ULL,
	/*  5504 */ 0x0102000008008523ULL, 0x0500812280008523ULL, 0x0501a0a400000527ULL, 0x01080ac20a840520ULL,
	/*  5508 */ 0x029031234006e000ULL, 0x0102000010008523ULL, 0x0500812280008523ULL, 0x0501a0a400000527ULL,
	/*  5512 */ 0x01080ac48a840520ULL, 0x01080ac50ac80520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5516 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5520 */ 0x01080ac88acb8520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5524 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x01080acc0acf0520ULL,
	/*  5528 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5532 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x01080acf8ad28520ULL, 0x0000000000000000ULL,
	/*  5536 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5540 */ 0x0000000000000000ULL, 0x01080ad30ab50520ULL, 0x029031228006e000ULL, 0x0102000002008523ULL,
	/*  5544 */ 0x0500812280008523ULL, 0x0201a030000100e7ULL, 0x0100880002000520ULL, 0x01080ad60a840520ULL,
	/*  5548 */ 0x02903122c006e000ULL, 0x0102000004008523ULL, 0x0500812280008523ULL, 0x0201a030000100e7ULL,
	/*  5552 */ 0x0100880002000520ULL, 0x01080ad90a840520ULL, 0x029031230006e000ULL, 0x0102000008008523ULL,
	/*  5556 */ 0x0500812280008523ULL, 0x0201a030000100e7ULL, 0x0100880002000520ULL, 0x01080adc0a840520ULL,
	/*  5560 */ 0x029031234006e000ULL, 0x0102000010008523ULL, 0x0500812280008523ULL, 0x0201a030000100e7ULL,
	/*  5564 */ 0x0100880002000520ULL, 0x01080adf0a840520ULL, 0x0100c0000200052fULL, 0x01080ae00aa88520ULL,
	/*  5568 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5572 */ 0x0000000000000000ULL, 0x01080ae30aa88520ULL, 0x0100c0000200052fULL, 0x01080ae40aa88520ULL,
	/*  5576 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5580 */ 0x0000000000000000ULL, 0x01080ae70aa88520ULL, 0x0100c0000200052fULL, 0x01080ae80aa88520ULL,
	/*  5584 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5588 */ 0x0000000000000000ULL, 0x01080aeb0aa88520ULL, 0x0100c0000200052fULL, 0x01080aec0aa88520ULL,
	/*  5592 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5596 */ 0x0000000000000000ULL, 0x01080aef0aa88520ULL, 0x0690307024b6e0a5ULL, 0x0104200000000528ULL,
	/*  5600 */ 0x0000000000000000ULL, 0x0503c12580000525ULL, 0x0105d00000000524ULL, 0x0102840000000520ULL,
	/*  5604 */ 0x0290ae1100056000ULL, 0x050180a400000527ULL, 0x0501a0a400000527ULL, 0x0000000000000000ULL,
	/*  5608 */ 0x0300000408000189ULL, 0x04000018000001c9ULL, 0x01080af581ce0520ULL, 0x021520a4000100e7ULL,
	/*  5612 */ 0x020500a0000101efULL, 0x0000000000000000ULL, 0x050180a400000527ULL, 0x0501a0a400000527ULL,
	/*  5616 */ 0x0000000000000000ULL, 0x040800002808000dULL, 0x04080000281400cdULL, 0x0300000408000189ULL,
	/*  5620 */ 0x04000018000001c9ULL, 0x01080afb01ce0520ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5624 */ 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
};

static u64 zx279133_ppu_jmp_raw(u16 target_pc, u16 cur_pc)
{
	return ZX279133_PPU_JMP_INSN(target_pc, cur_pc);
}

static u64 zx279133_ppu_cbr_raw(u16 target_pc, u8 src, u8 lsb,
				u8 width, u16 imm16, bool neq)
{
	u64 t_hi, t_lo, i_hi, i_lo;

	if (WARN_ON_ONCE(target_pc >= ZX279133_PPU_CBR_TARGET_LIMIT))
		target_pc &= 0x1fffU;
	/* Mask to 7 bits [47:41]; BIT(48) is primary opcode bit 0! */
	t_hi = (target_pc >> 6) & 0x7fU;
	t_lo = target_pc & 0x3fU;
	i_hi = (imm16 >> 5) & 0x7ffU;
	i_lo = imm16 & 0x1fU;

	return 0x0290000000000000ULL | (t_hi << 41) |
	       ((u64)(src & 0x3fU) << 35) | ((u64)(lsb & 0x1fU) << 30) |
	       (i_hi << 19) | (t_lo << 13) | (neq ? BIT_ULL(10) : 0ULL) |
	       (i_lo << 5) | ((u64)((width - 1U) & 0x1fU));
}

static u64 zx279133_ppu_movi_u16(u8 dst, u8 dst_bit, u8 width, u16 imm16)
{
	u16 mask = (width >= 16U) ? 0xffffU : (u16)((1U << width) - 1U);

	return 0x0100000000000520ULL | ((u64)(dst & 0x1fU) << 46) |
	       ((u64)(dst_bit & 0x1fU) << 41) |
	       ((u64)(imm16 & mask) << 25) |
	       ((u64)((width - 1U) & 0x1fU));
}

#define ZX279133_PPU_PC590_ORIG		0x0110000004db31e0ULL
#define ZX279133_PPU_PC590_D19_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_COMP_D19_PC, 590U)
#define ZX279133_PPU_PC344_ORIG		0x0298967800055607ULL
#define ZX279133_PPU_PC344_D20_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_COMP_D20_STUB_A_PC, 344U)
#define ZX279133_PPU_PC921_ORIG		0x0298967800055607ULL
#define ZX279133_PPU_PC921_D20_HOOK	ZX279133_PPU_JMP_INSN(ZX279133_PPU_COMP_D20_STUB_B_PC, 921U)

/*
 * zfp-x2g5 + zfp-mesh Zone E2 blocks (0 golden slots):
 *  - ZFP_X2G5_IN_PC   (11124..11135, 12 words): UNI 57 ingress + 8-word FTTR gemport reserve
 *  - ZFP_X2G5_STUB_PC (11164..11179, 16 words): Stub A' (344) & Stub B' (921) routing
 *    r15 < 16 -> wired, 16..55/58+ -> Wi-Fi PC 4842, r15 == 56 -> ZFP_MESH_PC, r15 == 57 -> UNI 57
 *  - ZFP_MESH_PC      (11180..11195, 16 words): FTTR mini-OLT UNI 56 (0x0702) pre-reserved target
 */
static const u64 zx279133_ppu_comp_ext_prog[ZFP_X2G5_IN_WORDS] = {
	/* 11124..11127: Hook PC 590 */
	0x0110000004db31e0ULL, 0x011000000529b1a0ULL,
	ZX279133_PPU_BR_INSN(2189U, ZFP_X2G5_IN_PC + 3U, 0x2820U),
	ZX279133_PPU_JMP_INSN(591U, ZFP_X2G5_IN_PC + 3U),
	/* 11128..11135: 8-word IDLE reserve for FTTR 0x0702 gemport_id snapshot */
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
};

#define ZFP_X2G5_STUB_V3(stub_pc, ret_pc) \
	ZFP_CBR_CMP_INSN((ret_pc), 15U, 0U, 8U, 16U, 6U), \
	ZFP_CBR_CMP_INSN(4842U, 15U, 0U, 8U, ZX279133_ZX201_FTTR_UNI_PORT, 6U), \
	ZFP_CBR_CMP_INSN(4842U, 15U, 0U, 8U, ZX279133_ZX201_UNI_PORT + 1U, 5U), \
	0x0500807800008520ULL, /* copy SPR[2][0] <- SPR[15][0], clr=1 */ \
	0x0000000000000000ULL, /* 1-cycle RAW guard */ \
	ZX279133_PPU_BR_INSN((stub_pc) + 6U, ZFP_MESH_PC, 0x1000U), \
	ZX279133_PPU_CALL_INSN(ZFP_X2G5_CORE_PC), \
	ZX279133_PPU_JMP_INSN((ret_pc), (stub_pc) + 7U)

static const u64 zx279133_zfp_x2g5_stubs_prog[ZFP_X2G5_STUB_WORDS] = {
	ZFP_X2G5_STUB_V3(ZFP_X2G5_STUB_A_PC, 345U),
	ZFP_X2G5_STUB_V3(ZFP_X2G5_STUB_B_PC, 922U),
};

static const u64 zx279133_zfp_mesh_prog[ZFP_MESH_WORDS] = {
	/* Safe 0-CPU discard anchor (PC 4256) until FTTR downlink arms 0x0702 encap */
	ZX279133_PPU_JMP_INSN(4256U, ZFP_MESH_PC),
	0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
	ZX279133_PPU_IDLE_INSN, ZX279133_PPU_IDLE_INSN,
};

/*
 * Zone G @ PC 5324..5355 (32 golden slots):
 *  - 5324..5351: d20_uni57_tx (<60B zero-pad loop + 4B 0x0703 push + r15=5)
 *  - 5352..5355: Stub C (CBR target from zfp-l2b-wifi & JMP target from zfp-l2b -> PC 924)
 */
static const u64 zx279133_ppu_comp_d20_core_prog[ZX279133_PPU_COMP_D20_CORE_WORDS +
						 ZX279133_PPU_COMP_D20_STUB_C_WORDS] = {
	/*  5324 */ 0x0298a6a0000b978dULL, 0x0500c0300000053fULL, 0x050100a00000852dULL, 0x050180a400008527ULL,
	/*  5328 */ 0x0000000000000000ULL, 0x0601a030140001e8ULL, 0x0000000000000000ULL, 0x0300000000010008ULL,
	/*  5332 */ 0x02010020000041efULL, 0x0201a03400004108ULL, 0x0000000000000000ULL, 0x0298a620000a7b8fULL,
	/*  5336 */ 0x050180180000053fULL, 0x010500007800052fULL, 0x0000000000000000ULL, 0x0000000000000000ULL,
	/*  5340 */ 0x029884a4000fda87ULL, 0x021520a4000100e7ULL, 0x020500a0000101efULL, 0x0103c0000a000525ULL,
	/*  5344 */ 0x050180a400008527ULL, 0x0501a0a400000527ULL, 0x0000000000000000ULL, 0x040800002808000dULL,
	/*  5348 */ 0x04080000281400cdULL, 0x0300000038180189ULL, 0x03000000000001c9ULL, 0x0508000800000520ULL,
	/*  5352 */ 0x02901c78000b8727ULL, 0x011000000a660520ULL, 0x01080a7581ce0520ULL, 0x0000000000000000ULL,
};

static int zx279133_ppu_companion_prepare(struct zx279133_eth *eth,
					  const struct firmware *fw)
{
	u64 blk[4];
	unsigned int i;
	int ret;

	if (!eth->zx201_tagging || eth->is_zx279132 || fw->size != 103456)
		return 0;

	if (get_unaligned_be64(fw->data + 16 + 590 * 8) != ZX279133_PPU_PC590_ORIG ||
	    get_unaligned_be64(fw->data + 16 + 344 * 8) != ZX279133_PPU_PC344_ORIG ||
	    get_unaligned_be64(fw->data + 16 + 921 * 8) != ZX279133_PPU_PC921_ORIG ||
	    zx279133_ppu_check_idle_range(fw, ZFP_X2G5_IN_PC,
					  ARRAY_SIZE(zx279133_ppu_comp_ext_prog)) ||
	    zx279133_ppu_check_idle_range(fw, ZFP_X2G5_STUB_A_PC,
					  ZFP_X2G5_STUB_WORDS + ZFP_MESH_WORDS) ||
	    zx279133_ppu_check_idle_range(fw, ZFP_X2G5_CORE_PC,
					  ARRAY_SIZE(zx279133_ppu_comp_d20_core_prog)))
		return -ESTALE;

	for (i = 0; i < ARRAY_SIZE(zx279133_ppu_comp_d20_core_prog); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZFP_X2G5_CORE_PC + i,
			&zx279133_ppu_comp_d20_core_prog[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(zx279133_ppu_comp_ext_prog); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZFP_X2G5_IN_PC + i,
			&zx279133_ppu_comp_ext_prog[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(zx279133_zfp_mesh_prog); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZFP_MESH_PC + i,
			&zx279133_zfp_mesh_prog[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(zx279133_zfp_x2g5_stubs_prog); i += 4) {
		ret = zx279133_ppu_hash_write(
			eth, ZFP_X2G5_STUB_A_PC + i,
			&zx279133_zfp_x2g5_stubs_prog[i]);
		if (ret)
			return ret;
	}
	WRITE_ONCE(eth->zfp_mesh_loaded, true);

	for (i = 0; i < 4; i++)
		blk[i] = get_unaligned_be64(fw->data + 16 + (588 + i) * 8);
	blk[2] = ZX279133_PPU_PC590_D19_HOOK;
	ret = zx279133_ppu_hash_write(eth, 588, blk);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		blk[i] = get_unaligned_be64(fw->data + 16 + (344 + i) * 8);
	blk[0] = ZX279133_PPU_PC344_D20_HOOK;
	ret = zx279133_ppu_hash_write(eth, 344, blk);
	if (ret)
		return ret;

	for (i = 0; i < 4; i++)
		blk[i] = get_unaligned_be64(fw->data + 16 + (920 + i) * 8);
	blk[1] = ZX279133_PPU_PC921_D20_HOOK;
	ret = zx279133_ppu_hash_write(eth, 920, blk);
	if (ret)
		return ret;

	dev_info(eth->dev,
		 "PPU zfp-x2g5/zfp-mesh armed on mcode_intel (UNI%u + FTTR UNI%u)\n",
		 ZX279133_ZX201_UNI_PORT, ZX279133_ZX201_FTTR_UNI_PORT);
	return 0;
}

/*
 * zfp-l2b-epon split companion for untagged EPON <-> LAN L2 bridge (saving 12 golden
 * slots over monolithic < 8192 placement):
 *  - Ingress (d13u[0..11] @ Zone G PC 5628..5639, entered via CBR from PC 5361):
 *    QinQ -> oem_607 (5482); untagged -> SDT 9 SA lookup -> ut_hit_<k>.
 *  - Egress  (d13u[12..19] @ Zone E2 PC 11116..11123, entered via 16-bit JMP):
 *    PON->PON hairpins & tagged-LAN sources punt to PC 1591; untagged LAN->PON
 *    forwards untouched to TM USCH (PC 363).
 */
static void zx279133_ppu_l2br_build_d13u(u64 d13u[ZX279133_PPU_L2BR_D13U_WORDS],
					 u16 ut_hit_pc)
{
	const u16 in_b = ZX279133_PPU_L2BR_D13U_IN_PC;
	const u16 eg_b = ZX279133_PPU_L2BR_D13U_EG_PC;
	u64 *eg = &d13u[ZX279133_PPU_L2BR_D13U_IN_WORDS];

	memset(d13u, 0, sizeof(u64) * ZX279133_PPU_L2BR_D13U_WORDS);
	/* Zone G 5628..5636: untagged EPON ingress */
	d13u[0] = zx279133_ppu_cbr_raw(ZX279133_D13_OEM_607_PC,
				       0x12U, 16U, 3U, 0U, true);
	d13u[1] = 0x0010c0000000001fULL; /* MOVI SPR[3] <- 0 */
	d13u[2] = 0x0000000000000000ULL; /* NOP (RAW guard SPR[3]) */
	d13u[3] = 0x0550001800000521ULL; /* copy KEY[0..1] <- SPR[3][15:0] */
	d13u[4] = 0x07502000080c0525ULL; /* LD KEY[2..7] <- PKT[L2 + 6] (SA) */
	d13u[5] = 0x0018000120800004ULL; /* ZCAM SDT 9 SA lookup -> 0x24..0x27 */
	d13u[6] = ZX279133_PPU_BR_INSN(1591U, in_b + 7U, 0x4be0U);
	d13u[7] = zx279133_ppu_cbr_raw(1591U, 0x24U, 22U, 6U, 0U, true);
	d13u[8] = zx279133_ppu_jmp_raw(ut_hit_pc, in_b + 8U);

	/* Zone E2 11116..11123: untagged EPON egress (0 self-CBR, 0 pad) */
	eg[0] = ZX279133_PPU_BR_INSN(1591U, eg_b + 1U, 0x3220U);
	eg[1] = zx279133_ppu_cbr_raw(1591U, 2U, 4U, 1U, 1U, false);
	eg[2] = 0x0105d00000000524ULL; /* SPR[23][12:8] <- 0 (no meter) */
	eg[3] = 0x050180a400000527ULL; /* SPR[6][7:0] <- L2_off */
	eg[4] = 0x0501a0a400000527ULL; /* SPR[6][23:16] <- L2_off */
	eg[5] = 0x0103c00000000525ULL; /* SPR[15][5:0] <- 0 (PON, RAW guard SPR[6]) */
	eg[6] = 0x0102840000000520ULL; /* SPR[10][2] <- 0 (no policer) */
	eg[7] = zx279133_ppu_jmp_raw(363U, eg_b + 7U); /* -> PC 363 (TM USCH) */
}

static bool zx279133_ppu_l2br_build_prog(const struct zx279133_eth *eth,
					 u64 *prog,
					 u64 d21_prog[ZX279133_PPU_L2BR_D21_WORDS],
					 u64 d13u_prog[ZX279133_PPU_L2BR_D13U_WORDS])
{
	static const u8 br_da_cbr_off[ZX279133_MAX_L2_PON_BRIDGES] = {
		69U, 76U, 83U, 62U
	};
	static const u8 br_movi_off[ZX279133_MAX_L2_PON_BRIDGES] = {
		70U, 77U, 84U, 63U
	};
	static const u16 ut_hit_pcs[ZX279133_MAX_L2_PON_BRIDGES] = {
		ZX279133_D13_EXT_UT_HIT0_PC + 0U,
		ZX279133_D13_EXT_UT_HIT0_PC + 5U,
		ZX279133_D13_EXT_UT_HIT0_PC + 10U,
		ZX279133_D13_EXT_UT_HIT0_PC + 15U,
	};
	static const u8 tg_chk_offs[ZX279133_MAX_L2_PON_BRIDGES] = {
		29U, 36U, 43U, 50U
	};
	static const u16 tg_nxt_pcs[ZX279133_MAX_L2_PON_BRIDGES] = {
		ZX279133_D13_EXT_TG_NXT0_PC + 0U,
		ZX279133_D13_EXT_TG_NXT0_PC + 7U,
		ZX279133_D13_EXT_TG_NXT0_PC + 14U,
		ZX279133_D13_EXT_TG_NXT0_PC + 21U,
	};
	static const u16 tg_hit_pcs[ZX279133_MAX_L2_PON_BRIDGES] = {
		ZX279133_D13_EXT_TG_HIT0_PC + 0U,
		ZX279133_D13_EXT_TG_HIT0_PC + 6U,
		ZX279133_D13_EXT_TG_HIT0_PC + 12U,
		ZX279133_D13_EXT_TG_HIT0_PC + 18U,
	};
	static const u8 eg_lan_offs[ZX279133_MAX_L2_PON_BRIDGES] = {
		82U, 90U, 98U, 106U
	};
	static const u16 eg_lan_pcs[ZX279133_MAX_L2_PON_BRIDGES] = {
		ZX279133_D13_EXT_EG_LAN0_PC + 0U,
		ZX279133_D13_EXT_EG_LAN0_PC + 8U,
		ZX279133_D13_EXT_EG_LAN0_PC + 16U,
		ZX279133_D13_EXT_EG_LAN0_PC + 24U,
	};
	u64 *ext_prog = prog + ZX279133_PPU_L2BR_D13_WORDS;
	bool pon_ok = eth->has_pon_port &&
		      READ_ONCE(eth->active_global_wan_port) ==
			      zx279133_pon_hw_port(eth);
	unsigned int k, p, ut_idx = 0;

	memcpy(prog, zx279133_l2br_d13_tmpl, sizeof(zx279133_l2br_d13_tmpl));
	memcpy(ext_prog, zx279133_l2br_d13_ext_tmpl, sizeof(zx279133_l2br_d13_ext_tmpl));
	if (!pon_ok || !READ_ONCE(eth->l2br_pon_active_count)) {
		prog[3] = zx279133_ppu_jmp_raw(ZX279133_D13_OEM_607_PC,
					       ZX279133_D13_PON_PORT_PC);
		prog[4] = 0ULL;
	} else if (!eth->is_zx279132) {
		prog[3] = zx279133_ppu_cbr_raw(ZX279133_D13_PON_TAG_PC,
					       14U, 0U, 6U, 0U, false);
		prog[4] = zx279133_ppu_cbr_raw(ZX279133_D13_OEM_607_PC,
					       14U, 0U, 6U, 6U, true);
	}
	memset(d13u_prog, 0, sizeof(u64) * ZX279133_PPU_L2BR_D13U_WORDS);
	if (pon_ok && !eth->is_zx279132) {
		for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
			const struct zx279133_l2br_slot *s = &eth->l2br_slots[k];

			if (!s->active || !s->has_pon || !s->pon_untagged)
				continue;
			/* PC 5361: tag_cnt != 2 -> D-13u_in (PC 5628 < 8192) */
			prog[5] = zx279133_ppu_cbr_raw(
				ZX279133_PPU_L2BR_D13U_IN_PC,
				0x12U, 16U, 3U, 2U, true);
			zx279133_ppu_l2br_build_d13u(d13u_prog, ut_hit_pcs[k]);
			break;
		}
	}
	for (p = 1U; p <= 6U; p++) {
		for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
			const struct zx279133_l2br_slot *s = &eth->l2br_slots[k];

			if (!s->active || (s->has_pon && !pon_ok) ||
			    !(s->lan_untag_mask & BIT(p)))
				continue;
			if (ut_idx < 6U) {
				u16 lp = (eth->zx201_tagging &&
					  p == eth->primary_hw_port) ?
					 ZX279133_ZX201_UNI_PORT : (u16)p;

				ext_prog[2U + ut_idx] = zx279133_ppu_cbr_raw(
					ut_hit_pcs[k], 14U, 0U, 6U, lp, false);
				ut_idx++;
			}
			break;
		}
	}
	{
		bool want_d21 = false;

		memset(d21_prog, 0,
		       sizeof(u64) * ZX279133_PPU_L2BR_D21_WORDS);
		if (READ_ONCE(eth->wifi_woe_hw_active)) {
			for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
				const struct zx279133_l2br_slot *s =
					&eth->l2br_slots[k];

				if (s->active && s->has_wifi &&
				    (!s->has_pon || pon_ok)) {
					want_d21 = true;
					break;
				}
			}
		}
		if (want_d21) {
			/*
			 * D-21_ext @ Zone E2 PC 11100..11115 (0 golden slots):
			 * all internal CBR targets (< 8192) jump into Zone G / B.
			 */
			d21_prog[0] = zx279133_ppu_cbr_raw(
				ZX279133_D13_OEM_607_PC, 14U, 4U, 2U, 0U, false);
			d21_prog[1] = zx279133_ppu_cbr_raw(
				ZX279133_D13_OEM_607_PC, 14U, 4U, 2U, 3U, false);
			for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
				const struct zx279133_l2br_slot *s =
					&eth->l2br_slots[k];

				if (s->active && s->has_wifi &&
				    (!s->has_pon || pon_ok))
					d21_prog[2U + k] = zx279133_ppu_cbr_raw(
						ut_hit_pcs[k], 0x24U,
						(u8)(10U + k), 1U, 0U, true);
			}
			d21_prog[6] = zx279133_ppu_jmp_raw(
				ZX279133_D13_OEM_607_PC,
				ZX279133_PPU_L2BR_D21_PC + 6U);
			d21_prog[8] = zx279133_ppu_cbr_raw(924U, 15U, 4U, 2U,
							   0U, false);
			d21_prog[9] = zx279133_ppu_cbr_raw(
				eth->zx201_tagging ?
				ZX279133_PPU_COMP_D20_STUB_C_PC : 921U,
				15U, 4U, 2U, 3U, false);
			d21_prog[10] = zx279133_ppu_cbr_raw(1591U, 2U, 4U, 1U,
							    0U, true);
			d21_prog[11] = zx279133_ppu_jmp_raw(
				4842U, ZX279133_PPU_L2BR_D21_PC + 11U);

			ext_prog[2U + ut_idx] = zx279133_ppu_jmp_raw(
				ZX279133_PPU_L2BR_D21_PC,
				(u16)(ZX279133_PPU_L2BR_D13_EXT_PC + 2U + ut_idx));
			prog[ZX279133_D13_EG_UNTAG_OUT_PC - ZX279133_PPU_L2BR_D13_PC] =
				zx279133_ppu_jmp_raw(
					ZX279133_PPU_L2BR_D21_PC + 8U,
					ZX279133_D13_EG_UNTAG_OUT_PC);
		} else {
			ext_prog[2U + ut_idx] = zx279133_ppu_jmp_raw(
				ZX279133_D13_OEM_607_PC,
				(u16)(ZX279133_PPU_L2BR_D13_EXT_PC + 2U + ut_idx));
			if (eth->zx201_tagging)
				prog[ZX279133_D13_EG_UNTAG_OUT_PC -
				     ZX279133_PPU_L2BR_D13_PC] =
					zx279133_ppu_jmp_raw(
						ZX279133_PPU_COMP_D20_STUB_C_PC,
						ZX279133_D13_EG_UNTAG_OUT_PC);
		}
		if (eth->zx201_tagging) {
			ext_prog[ZX279133_D13_EXT_EG_TAG_OUT_PC -
				 ZX279133_PPU_L2BR_D13_EXT_PC] =
				zx279133_ppu_jmp_raw(
					ZX279133_PPU_COMP_D20_STUB_C_PC,
					ZX279133_D13_EXT_EG_TAG_OUT_PC);
			ext_prog[ZX279133_D13_EXT_EG_PUSH_OUT_PC -
				 ZX279133_PPU_L2BR_D13_EXT_PC] =
				zx279133_ppu_jmp_raw(
					ZX279133_PPU_COMP_D20_STUB_C_PC,
					ZX279133_D13_EXT_EG_PUSH_OUT_PC);
		}
	}

	for (k = 0; k < ZX279133_MAX_L2_PON_BRIDGES; k++) {
		const struct zx279133_l2br_slot *s = &eth->l2br_slots[k];
		u8 off = br_movi_off[k];

		if (!s->active || (s->has_pon && !pon_ok))
			continue;
		if (s->has_pon && s->pon_untagged) {
			if (d13u_prog[0]) {
				prog[off + 0U] = zx279133_ppu_movi_u16(
					16U, 0U, 16U, s->gem_id);
				prog[off + 1U] = zx279133_ppu_movi_u16(
					16U, 16U, 9U, s->usch_qid & 0x01ffU);
				prog[off + 2U] = zx279133_ppu_jmp_raw(
					ZX279133_PPU_L2BR_D13U_EG_PC,
					(u16)(ZX279133_PPU_L2BR_D13_PC + off + 2U));
			} else {
				prog[off + 0U] = zx279133_ppu_jmp_raw(
					1591U,
					(u16)(ZX279133_PPU_L2BR_D13_PC + off));
				prog[off + 1U] = 0ULL;
				prog[off + 2U] = 0ULL;
			}
		} else if (s->has_pon) {
			u16 wire_vid = (s->wire_vid ? s->wire_vid : s->vid) &
				       0x0fffU;

			prog[6U + k] = zx279133_ppu_cbr_raw(
				ZX279133_D13_PON_HIT0_PC + 2U * k,
				19U, 16U, 12U, wire_vid, false);
			prog[off + 0U] = zx279133_ppu_movi_u16(
				3U, 0U, 16U, s->pon_tci ? s->pon_tci : wire_vid);
			prog[off + 1U] = zx279133_ppu_movi_u16(
				16U, 0U, 16U, s->gem_id);
			prog[off + 2U] = zx279133_ppu_movi_u16(
				16U, 16U, 9U, s->usch_qid & 0x01ffU);
		} else {
			prog[off + 0U] = zx279133_ppu_jmp_raw(
				1591U,
				(u16)(ZX279133_PPU_L2BR_D13_PC + off));
			prog[off + 1U] = 0ULL;
			prog[off + 2U] = 0ULL;
		}
		if (s->lan_tag_mask & 0x7eU) {
			u8 tcoff = tg_chk_offs[k];
			u8 eloff = eg_lan_offs[k];
			u16 lan_vid = s->lan_vid & 0x0fffU;
			u16 lan_tci = s->lan_tci ? s->lan_tci : lan_vid;
			unsigned int idx = 1U;

			ext_prog[tcoff + 0U] = zx279133_ppu_cbr_raw(
				tg_nxt_pcs[k], 19U, 16U, 12U, lan_vid, true);
			for (p = 1U; p <= 6U; p++) {
				u16 lp = (eth->zx201_tagging &&
					  p == eth->primary_hw_port) ?
					 ZX279133_ZX201_UNI_PORT : (u16)p;

				if (!(s->lan_tag_mask & BIT(p)))
					continue;
				ext_prog[tcoff + idx] = zx279133_ppu_cbr_raw(
					tg_hit_pcs[k], 14U, 0U, 6U, lp, false);
				idx++;
			}
			if (idx <= 6U)
				ext_prog[tcoff + idx] = zx279133_ppu_jmp_raw(
					tg_nxt_pcs[k],
					(u16)(ZX279133_PPU_L2BR_D13_EXT_PC + tcoff + idx));

			prog[br_da_cbr_off[k]] = zx279133_ppu_cbr_raw(
				eg_lan_pcs[k], 0x24U, 22U, 6U, 0U, true);
			ext_prog[eloff + 0U] = zx279133_ppu_movi_u16(
				3U, 0U, 16U, lan_tci);
			idx = 1U;
			for (p = 1U; p <= 6U; p++) {
				u16 lp = (eth->zx201_tagging &&
					  p == eth->primary_hw_port) ?
					 ZX279133_ZX201_UNI_PORT : (u16)p;

				if (!(s->lan_tag_mask & BIT(p)))
					continue;
				ext_prog[eloff + idx] = zx279133_ppu_cbr_raw(
					ZX279133_D13_EXT_EG_TAG_PC,
					0x24U, 22U, 6U, lp, false);
				idx++;
			}
			if (idx <= 6U)
				ext_prog[eloff + idx] = zx279133_ppu_jmp_raw(
					ZX279133_D13_EG_UNTAG_PC,
					(u16)(ZX279133_PPU_L2BR_D13_EXT_PC + eloff + idx));
		}
	}
	return d21_prog[0] != 0ULL;
}

int zx279133_np_l2br_runtime_sync(struct zx279133_eth *eth)
{
	u64 blk[4];
	u64 d21_prog[ZX279133_PPU_L2BR_D21_WORDS] = {};
	u64 d13u_prog[ZX279133_PPU_L2BR_D13U_WORDS] = {};
	u64 *prog = NULL;
	const size_t total_words = ZX279133_PPU_L2BR_D13_WORDS +
				   ZX279133_PPU_L2BR_D13_EXT_WORDS;
	u32 gate;
	bool arm, arm_d21 = false, arm_d13u = false;
	unsigned int i;
	int ret = 0;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->ppu_mcode_prepared || !eth->multi_port_mode ||
	    !READ_ONCE(eth->vid_key_active)) {
		WRITE_ONCE(eth->ppu_l2br_ext_active, false);
		WRITE_ONCE(eth->ppu_l2br_d21_active, false);
		WRITE_ONCE(eth->ppu_l2br_d13u_active, false);
		memset(eth->ppu_l2br_d13_prog, 0,
		       sizeof(eth->ppu_l2br_d13_prog));
		memset(eth->ppu_l2br_d21_prog, 0,
		       sizeof(eth->ppu_l2br_d21_prog));
		memset(eth->ppu_l2br_d13u_prog, 0,
		       sizeof(eth->ppu_l2br_d13u_prog));
		return 0;
	}

	{
		bool pon_ok = eth->has_pon_port &&
			      READ_ONCE(eth->active_global_wan_port) ==
				      zx279133_pon_hw_port(eth);

		arm = false;
		for (i = 0; i < ZX279133_MAX_L2_PON_BRIDGES; i++) {
			if (eth->l2br_slots[i].active &&
			    (!eth->l2br_slots[i].has_pon || pon_ok)) {
				arm = true;
				break;
			}
		}
	}
	if (!arm && !READ_ONCE(eth->ppu_l2br_ext_active))
		return 0;

	if (arm) {
		prog = kcalloc(total_words, sizeof(*prog), GFP_KERNEL);
		if (!prog)
			return -ENOMEM;
		arm_d21 = zx279133_ppu_l2br_build_prog(eth, prog, d21_prog,
						       d13u_prog);
		arm_d13u = d13u_prog[0] != 0ULL;
		if (READ_ONCE(eth->ppu_l2br_ext_active) &&
		    READ_ONCE(eth->ppu_l2br_d21_active) == arm_d21 &&
		    READ_ONCE(eth->ppu_l2br_d13u_active) == arm_d13u &&
		    !memcmp(prog, eth->ppu_l2br_d13_prog,
			    sizeof(eth->ppu_l2br_d13_prog)) &&
		    (!arm_d21 || !memcmp(d21_prog, eth->ppu_l2br_d21_prog,
					 sizeof(eth->ppu_l2br_d21_prog))) &&
		    (!arm_d13u || !memcmp(d13u_prog, eth->ppu_l2br_d13u_prog,
					  sizeof(eth->ppu_l2br_d13u_prog)))) {
			memzero_explicit(prog, total_words * sizeof(*prog));
			kfree(prog);
			return 0;
		}
	}

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);

	if (arm && READ_ONCE(eth->ppu_l2br_ext_active) &&
	    READ_ONCE(eth->ppu_l2br_d21_active) == arm_d21 &&
	    READ_ONCE(eth->ppu_l2br_d13u_active) == arm_d13u &&
	    !memcmp(prog, eth->ppu_l2br_d13_prog,
		    sizeof(eth->ppu_l2br_d13_prog)) &&
	    (!arm_d21 || !memcmp(d21_prog, eth->ppu_l2br_d21_prog,
				 sizeof(eth->ppu_l2br_d21_prog))) &&
	    (!arm_d13u || !memcmp(d13u_prog, eth->ppu_l2br_d13u_prog,
				  sizeof(eth->ppu_l2br_d13u_prog))))
		goto out_gate;

	ret = zx279133_ppu_instruction_read(eth, ZX279133_PPU_PC607_BLK_PC,
					    blk);
	if (ret)
		goto out_gate;
	if (blk[ZX279133_PPU_PC607_BLK_IDX] != ZX279133_PPU_PC607_ORIG &&
	    blk[ZX279133_PPU_PC607_BLK_IDX] != ZX279133_PPU_PC607_HOOK) {
		ret = -ESTALE;
		goto out_gate;
	}

	if (blk[ZX279133_PPU_PC607_BLK_IDX] != ZX279133_PPU_PC607_ORIG) {
		blk[ZX279133_PPU_PC607_BLK_IDX] = ZX279133_PPU_PC607_ORIG;
		ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_PC607_BLK_PC,
					      blk);
		if (ret)
			goto out_gate;
		usleep_range(10, 20);
	}
	WRITE_ONCE(eth->ppu_l2br_ext_active, false);
	WRITE_ONCE(eth->ppu_l2br_d21_active, false);
	WRITE_ONCE(eth->ppu_l2br_d13u_active, false);
	memset(eth->ppu_l2br_d13_prog, 0, sizeof(eth->ppu_l2br_d13_prog));
	memset(eth->ppu_l2br_d21_prog, 0, sizeof(eth->ppu_l2br_d21_prog));
	memset(eth->ppu_l2br_d13u_prog, 0, sizeof(eth->ppu_l2br_d13u_prog));

	if (arm) {
		if (!arm_d13u) {
			ret = zx279133_ppu_scrub_idle_range(
				eth, ZFP_L2B_EPON_IN_PC, ZFP_L2B_EPON_IN_WORDS);
			if (ret)
				goto out_gate;
			ret = zx279133_ppu_scrub_idle_range(
				eth, ZFP_L2B_EPON_EG_PC, ZFP_L2B_EPON_EG_WORDS);
			if (ret)
				goto out_gate;
		}
		if (!arm_d21) {
			ret = zx279133_ppu_scrub_idle_range(
				eth, ZFP_L2B_WIFI_PC, ZFP_L2B_WIFI_WORDS);
			if (ret)
				goto out_gate;
		}
		if (arm_d13u) {
			const u64 *d13u_eg =
				&d13u_prog[ZX279133_PPU_L2BR_D13U_IN_WORDS];

			/* Write split zfp-l2b-epon (5628..5639 & 11116..11123) before zfp-l2b. */
			for (i = 0; i < ZX279133_PPU_L2BR_D13U_IN_WORDS; i += 4) {
				ret = zx279133_ppu_hash_write(
					eth, ZX279133_PPU_L2BR_D13U_IN_PC + i,
					&d13u_prog[i]);
				if (ret)
					goto out_gate;
			}
			for (i = 0; i < ZX279133_PPU_L2BR_D13U_EG_WORDS; i += 4) {
				ret = zx279133_ppu_hash_write(
					eth, ZX279133_PPU_L2BR_D13U_EG_PC + i,
					&d13u_eg[i]);
				if (ret)
					goto out_gate;
			}
		}
		if (arm_d21) {
			for (i = 0; i < ZX279133_PPU_L2BR_D21_WORDS; i += 4) {
				ret = zx279133_ppu_hash_write(
					eth, ZX279133_PPU_L2BR_D21_PC + i,
					&d21_prog[i]);
				if (ret)
					goto out_gate;
			}
		}
		/* Contiguous zfp-l2b Base + Ext @ PC 5356..5627 (Ext first, then Base). */
		for (i = ZX279133_PPU_L2BR_D13_WORDS; i < total_words; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_L2BR_D13_PC + i, &prog[i]);
			if (ret)
				goto out_gate;
		}
		for (i = 0; i < ZX279133_PPU_L2BR_D13_WORDS; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_L2BR_D13_PC + i, &prog[i]);
			if (ret)
				goto out_gate;
		}
		blk[ZX279133_PPU_PC607_BLK_IDX] = ZX279133_PPU_PC607_HOOK;
		ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_PC607_BLK_PC,
					      blk);
		if (ret)
			goto out_gate;
		memcpy(eth->ppu_l2br_d13_prog, prog,
		       sizeof(eth->ppu_l2br_d13_prog));
		if (arm_d21)
			memcpy(eth->ppu_l2br_d21_prog, d21_prog,
			       sizeof(eth->ppu_l2br_d21_prog));
		if (arm_d13u)
			memcpy(eth->ppu_l2br_d13u_prog, d13u_prog,
			       sizeof(eth->ppu_l2br_d13u_prog));
		WRITE_ONCE(eth->ppu_l2br_d21_active, arm_d21);
		WRITE_ONCE(eth->ppu_l2br_d13u_active, arm_d13u);
		WRITE_ONCE(eth->ppu_l2br_ext_active, true);
	} else {
		(void)zx279133_ppu_scrub_idle_range(
			eth, ZFP_L2B_PC, ZFP_L2B_WORDS + ZFP_L2B_EXT_WORDS);
		(void)zx279133_ppu_scrub_idle_range(
			eth, ZFP_L2B_EPON_IN_PC, ZFP_L2B_EPON_IN_WORDS);
		(void)zx279133_ppu_scrub_idle_range(
			eth, ZFP_L2B_EPON_EG_PC, ZFP_L2B_EPON_EG_WORDS);
		(void)zx279133_ppu_scrub_idle_range(
			eth, ZFP_L2B_WIFI_PC, ZFP_L2B_WIFI_WORDS);
	}

out_gate:
	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	if (prog) {
		memzero_explicit(prog, total_words * sizeof(*prog));
		kfree(prog);
	}
	return ret;
}

static u64 zx279133_ppu_branch_bit(u16 match_pc, u16 miss_pc,
				   u8 bit, bool want_one)
{
	u16 yes_pc = want_one ? match_pc : miss_pc;
	u16 no_pc = want_one ? miss_pc : match_pc;
	u16 cond = 0x2800U | ((u16)(bit & 0xfU) << 5);

	return ZX279133_PPU_BR_INSN(yes_pc, no_pc, cond);
}

static const u64 zx279133_tun_d04_tmpl[14] = {
	0x050080500000053fULL, /* 0: 11800 SPR[2] <- SPR[10] */
	0x0108170d1717a860ULL, /* 1: 11801 is_ipv6 ? 11823 : 11802 */
	0x0704000028200523ULL, /* 2: 11802 LD_PKT SPR[16] <- L3+16 */
	0x050280840000852fULL, /* 3: 11804/11825 SPR[10][15:0] <- SPR[16][31:16] */
	0x0704000018600523ULL, /* 4: 11821/11849 LD_META SPR[16] <- meta[0x1860] */
	0x0108171797238520ULL, /* 5: 11822 branch -> 11847 (RAW delay slot) */
	0x0704000028300523ULL, /* 6: 11823 LD_PKT SPR[16] <- L3+24 */
	0x0502808380008521ULL, /* 7: 11843 SPR[10][1:0] <- SPR[16][15:14] */
	0x01043a0000000521ULL, /* 8: 11847 MOVI SPR[16][30:29] <- 0b00 (Miss clear) */
	0x0108172497260520ULL, /* 9: 11848 branch -> 11852 (common commit) */
	0x01043a0004000521ULL, /* 10: 11851 MOVI SPR[16][30:29] <- 0b10 (Hit) */
	0x050280100000053fULL, /* 11: 11852 SPR[10] <- SPR[2] */
	0x040000800000061bULL, /* 12: 11853 ST_META meta[0x1860] <- SPR[16] */
	ZX279133_PPU_PC8779_ORIG, /* 13: 11855 replay PC 8779 -> 8813/8780 */
};

static void zx279133_ppu_tun_build_prog(u64 prog[ZX279133_PPU_TUN_D04_WORDS],
					u32 v4_net, u8 v4_plen,
					u32 v6_net_hi32, u8 v6_plen)
{
	u64 tmpl[ARRAY_SIZE(zx279133_tun_d04_tmpl)];
	u8 hw_v4 = clamp_t(u8, v4_plen, 1U, 15U);
	u8 hw_v6 = clamp_t(u8, v6_plen, 1U, 18U);
	u8 hw_v6_hi = min_t(u8, hw_v6, 16U);
	unsigned int k;

	memcpy(tmpl, zx279133_tun_d04_tmpl, sizeof(tmpl));
	memset(prog, 0, sizeof(u64) * ZX279133_PPU_TUN_D04_WORDS);
	prog[0] = tmpl[0];
	prog[1] = tmpl[1];
	prog[2] = tmpl[2];
	prog[4] = tmpl[3];
	for (k = 0; k < hw_v4; k++) {
		u16 next_pc = (k + 1 == hw_v4) ? 11849U : (11806U + k + 1);
		bool want = (v4_net >> (31 - k)) & 1U;

		prog[6 + k] = zx279133_ppu_branch_bit(next_pc, 11821U,
						      15 - k, want);
	}
	prog[21] = tmpl[4];
	prog[22] = tmpl[5];
	prog[23] = tmpl[6];
	prog[25] = tmpl[3];
	for (k = 0; k < hw_v6_hi; k++) {
		u16 next_pc = (k + 1 == hw_v6) ? 11849U :
			      ((k == 15) ? 11843U : (11827U + k + 1));
		bool want = (v6_net_hi32 >> (31 - k)) & 1U;

		prog[27 + k] = zx279133_ppu_branch_bit(next_pc, 11821U,
						       15 - k, want);
	}
	if (hw_v6 > 16) {
		prog[43] = tmpl[7];
		prog[45] = zx279133_ppu_branch_bit(
			hw_v6 == 17 ? 11849U : 11846U, 11821U, 1,
			(v6_net_hi32 >> 15) & 1U);
		if (hw_v6 == 18)
			prog[46] = zx279133_ppu_branch_bit(
				11849U, 11821U, 0, (v6_net_hi32 >> 14) & 1U);
	}
	prog[47] = tmpl[8];
	prog[48] = tmpl[9];
	prog[49] = tmpl[4];
	prog[51] = tmpl[10];
	prog[52] = tmpl[11];
	prog[53] = tmpl[12];
	prog[55] = tmpl[13];
	memzero_explicit(tmpl, sizeof(tmpl));
}

static int zx279133_np_tun_sync_rss_locked(struct zx279133_eth *eth,
					   bool isolate)
{
	const struct zx279133_rx_hash_program *programs =
		READ_ONCE(eth->rx_hash_ipv6_active) ?
		zx279133_rx_hash_ipv6_programs : zx279133_rx_hash_programs;
	u8 target_map[2];
	unsigned int which, i, j;
	int ret;

	if (!eth->rx_hash_active || eth->xsk_pool)
		return 0;

	if (isolate) {
		if (num_online_cpus() <= 1 || eth->tun_rss_isolated)
			return 0;
		eth->saved_rx_rss_map[0] = eth->rx_rss_map[0];
		eth->saved_rx_rss_map[1] = eth->rx_rss_map[1];
		/* N-15: IDM queue masks are anti-symmetric in BIT(28)^BIT(27):
		 * BIT(27)=1 maps WAN (port 0, Q8..15) to Q12..15 (DIRECT_RX -> CPU0)
		 * and LAN (port 1, Q0..7) to Q4..7 (LOCAL_MASK -> CPU1).
		 */
		target_map[0] = 0xffU;
		target_map[1] = 0xffU;
	} else {
		if (!eth->tun_rss_isolated)
			return 0;
		target_map[0] = eth->saved_rx_rss_map[0];
		target_map[1] = eth->saved_rx_rss_map[1];
	}

	for (which = 0; which < ARRAY_SIZE(zx279133_rx_hash_programs); which++) {
		const struct zx279133_rx_hash_program *p = &programs[which];

		if (!p->map_count)
			continue;
		for (i = 0; i < p->count; i += 4) {
			u64 blk[4];
			bool dirty = false;

			for (j = 0; j < p->map_count; j++) {
				if (p->map[j].offset >= i &&
				    p->map[j].offset < i + 4) {
					dirty = true;
					break;
				}
			}
			if (!dirty)
				continue;
			ret = zx279133_ppu_instruction_read(eth, p->start + i,
							    blk);
			if (ret)
				return ret;
			for (j = 0; j < p->map_count; j++) {
				unsigned int off = p->map[j].offset;
				u8 map = target_map[p->map[j].port];

				if (off < i || off >= i + 4)
					continue;
				blk[off - i] &= ~BIT_ULL(27);
				blk[off - i] |=
					(u64)((map >> p->map[j].bucket) & 1U) << 27;
			}
			ret = zx279133_ppu_hash_write(eth, p->start + i, blk);
			if (ret)
				return ret;
		}
	}

	eth->rx_rss_map[0] = target_map[0];
	eth->rx_rss_map[1] = target_map[1];
	eth->tun_rss_isolated = isolate;
	return 0;
}

int zx279133_np_tun_runtime_sync(struct zx279133_eth *eth)
{
	u64 prog[ZX279133_PPU_TUN_D04_WORDS];
	u64 blk[4];
	u32 gate;
	bool arm;
	unsigned int i;
	int ret = 0;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->ppu_mcode_prepared ||
	    !READ_ONCE(eth->rx_hash_ipv6_active)) {
		WRITE_ONCE(eth->ppu_tun_ext_active, false);
		memset(eth->ppu_tun_d04_prog, 0, sizeof(eth->ppu_tun_d04_prog));
		if (eth->tun_rss_isolated) {
			eth->rx_rss_map[0] = eth->saved_rx_rss_map[0];
			eth->rx_rss_map[1] = eth->saved_rx_rss_map[1];
			eth->tun_rss_isolated = false;
		}
		return 0;
	}

	arm = rcu_access_pointer(eth->tun_ctx) != NULL;
	if (!arm && !READ_ONCE(eth->ppu_tun_ext_active) &&
	    !eth->tun_rss_isolated)
		return 0;

	if (arm) {
		zx279133_ppu_tun_build_prog(
			prog, be32_to_cpu(eth->tun_cfg.fakeip4_net_be),
			eth->tun_cfg.v4_plen,
			(u32)(be64_to_cpu(eth->tun_cfg.fakeip6_net_hi_be) >> 32),
			eth->tun_cfg.v6_plen);
		if (READ_ONCE(eth->ppu_tun_ext_active) &&
		    !memcmp(prog, eth->ppu_tun_d04_prog, sizeof(prog)) &&
		    (num_online_cpus() <= 1 || eth->tun_rss_isolated ||
		     !eth->rx_hash_active || eth->xsk_pool))
			return 0;
	}

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);

	if (arm && READ_ONCE(eth->ppu_tun_ext_active) &&
	    !memcmp(prog, eth->ppu_tun_d04_prog, sizeof(prog))) {
		ret = zx279133_np_tun_sync_rss_locked(eth, true);
		goto out_gate;
	}

	ret = zx279133_ppu_instruction_read(eth, ZX279133_PPU_RX_HASH2_TUN_BLK_PC,
					    blk);
	if (ret)
		goto out_gate;
	if (blk[3] != ZX279133_PPU_PC8779_ORIG &&
	    blk[3] != ZX279133_PPU_PC8779_HOOK) {
		ret = -ESTALE;
		goto out_gate;
	}

	/* Disarm PC 8779 and drain in-flight PPU microthreads before rewriting
	 * PC 11800..11855 (zfp-tun) so live packets never fetch half-written code.
	 */
	if (blk[3] != ZX279133_PPU_PC8779_ORIG) {
		blk[3] = ZX279133_PPU_PC8779_ORIG;
		ret = zx279133_ppu_hash_write(eth,
					      ZX279133_PPU_RX_HASH2_TUN_BLK_PC,
					      blk);
		if (ret)
			goto out_gate;
		usleep_range(10, 20);
	}
	{
		u64 blk8880[4];

		ret = zx279133_ppu_instruction_read(
			eth, ZX279133_PPU_RX_HASH2_KEEP_BLK_PC, blk8880);
		if (ret)
			goto out_gate;
		if (blk8880[3] == ZX279133_PPU_PC8883_KEEP_TUN) {
			blk8880[3] = ZX279133_PPU_PC8883_CLEAR_TUN;
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_RX_HASH2_KEEP_BLK_PC, blk8880);
			if (ret)
				goto out_gate;
		}
	}
	WRITE_ONCE(eth->ppu_tun_ext_active, false);
	memset(eth->ppu_tun_d04_prog, 0, sizeof(eth->ppu_tun_d04_prog));

	if (arm) {
		u64 blk8880[4];

		for (i = 0; i < ARRAY_SIZE(prog); i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_TUN_D04_PC + i, &prog[i]);
			if (ret)
				goto out_gate;
		}
		blk[3] = ZX279133_PPU_PC8779_HOOK;
		ret = zx279133_ppu_hash_write(eth,
					      ZX279133_PPU_RX_HASH2_TUN_BLK_PC,
					      blk);
		if (ret)
			goto out_gate;
		ret = zx279133_ppu_instruction_read(
			eth, ZX279133_PPU_RX_HASH2_KEEP_BLK_PC, blk8880);
		if (ret)
			goto out_gate;
		if (blk8880[3] == ZX279133_PPU_PC8883_CLEAR_TUN) {
			blk8880[3] = ZX279133_PPU_PC8883_KEEP_TUN;
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_RX_HASH2_KEEP_BLK_PC, blk8880);
			if (ret)
				goto out_gate;
		}
		memcpy(eth->ppu_tun_d04_prog, prog, sizeof(prog));
		WRITE_ONCE(eth->ppu_tun_ext_active, true);
		ret = zx279133_np_tun_sync_rss_locked(eth, true);
		if (ret)
			goto out_gate;
	} else {
		static const u64 idle_blk[4] = {
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
		};

		for (i = 0; i < ZX279133_PPU_TUN_D04_WORDS; i += 4) {
			ret = zx279133_ppu_hash_write(
				eth, ZX279133_PPU_TUN_D04_PC + i, idle_blk);
			if (ret)
				goto out_gate;
		}
		ret = zx279133_np_tun_sync_rss_locked(eth, false);
		if (ret)
			goto out_gate;
	}

out_gate:
	zx279133_pps_agclk_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

static int zx279132_ppu_translate_mcode(struct zx279133_eth *eth,
					u64 *img, u32 first)
{
	u32 pc, inplace = 0, tramps = 0, bank_remap = 0;
	int ret;

	for (pc = 0; pc < first; pc++) {
		u64 w = img[pc];

		if ((w >> 48) == 0x0018 && (w & 0xfffULL) == 0x533ULL) {
			u64 src = (w >> 35) & 0x1fULL;
			u64 mid = (w >> 16) & 0xffffULL;
			u64 sdt = (mid >> 5) & 0x7fULL;
			u64 b29 = (mid >> 4) & 1ULL;
			u64 off = mid & 7ULL;
			u64 key_load = 0x0540000000000523ULL | (src << 35);
			u64 se_dir = 0x0018000000000002ULL |
				     (sdt << 30) | (b29 << 29) | (off << 22);

			if (pc > 0 && img[pc - 1] == 0) {
				img[pc - 1] = key_load;
				img[pc] = se_dir;
				inplace++;
			} else {
				u32 tpc;
				u64 blk[4];

				if (tramps >= ZX279132_PPU_SE_TRAMP_MAX)
					return dev_err_probe(eth->dev, -ENOSPC,
							     "ZX279132 PPU SE trampoline pool exhausted at PC %u\n",
							     pc);
				tpc = ZX279132_PPU_SE_TRAMP_PC + 4 * tramps;
				blk[0] = key_load;
				blk[1] = se_dir;
				blk[2] = 0x0108000000000520ULL |
					 ((u64)(tpc + 3) << 31) |
					 ((u64)(pc + 1) << 15);
				blk[3] = 0;
				ret = zx279133_ppu_hash_write(eth, tpc, blk);
				if (ret)
					return ret;
				img[pc] = 0x0108000000000520ULL |
					  ((u64)(pc + 1) << 31) |
					  ((u64)tpc << 15);
				tramps++;
			}
		} else if ((w >> 48) == 0x0018 && (w & 0xfffULL) == 0x002ULL &&
			   (w & BIT_ULL(25))) {
			img[pc] = w & ~BIT_ULL(25);
			bank_remap++;
		} else if ((w >> 56) == 0x06 &&
			   ((w >> 24) & 0xffULL) >= 0x30 &&
			   ((w >> 24) & 0xffULL) <= 0x33) {
			img[pc] = w - (0x10ULL << 24);
			bank_remap++;
		} else if ((w >> 48) == 0x0400 &&
			   ((w >> 32) & 0xfffULL) >= 0x180 &&
			   ((w >> 32) & 0xfffULL) <= 0x19f) {
			img[pc] = w - (0x80ULL << 32);
			bank_remap++;
		} else if ((w >> 52) == 0x050 &&
			   ((w >> 35) & 0x3fULL) >= 0x30 &&
			   ((w >> 35) & 0x3fULL) <= 0x33) {
			img[pc] = w - (0x10ULL << 35);
			bank_remap++;
		} else if (((w >> 52) == 0x028 || (w >> 52) == 0x029) &&
			   ((w >> 35) & 0x3fULL) >= 0x30 &&
			   ((w >> 35) & 0x3fULL) <= 0x33) {
			img[pc] = w - (0x10ULL << 35);
			bank_remap++;
		}
	}

	dev_info(eth->dev,
		 "ZX279132 PPU microcode translated: %u in-place, %u trampoline, %u bank-remap\n",
		 inplace, tramps, bank_remap);
	return 0;
}

/*
 * ZX279132 PPU hardware does not auto-zero microthread SPRs on cold boot or
 * between packets. Because SPA PORT_FLOW/PKT_TYPE (14-bit), PPU DUP[21:6]
 * (16-bit), CALL (16-bit) and BR (16-bit) all address >= 8192 natively, place
 * the shared clr.hi r3..r31 subroutine (PC 8972..8987) and 19x 4-word entry
 * stubs (PC 8988..9063) in Zone E1 (0 golden slots on both 133 and 132), and
 * keep stubs for unloaded optional features IDLE.
 */
static int zx279132_ppu_prolog_prepare(struct zx279133_eth *eth,
				       const struct firmware *fw)
{
	static const u64 sub[ZX279132_PPU_PROLOG_SUB_WORDS] = {
		0x0010c0000001001fULL, /* 8972: clr.hi r3  (r2,  r3)  */
		0x001140000001001fULL, /* 8973: clr.hi r5  (r4,  r5)  */
		0x0011c0000001001fULL, /* 8974: clr.hi r7  (r6,  r7)  */
		0x001240000001001fULL, /* 8975: clr.hi r9  (r8,  r9)  */
		0x0012c0000001001fULL, /* 8976: clr.hi r11 (r10, r11) */
		0x001340000001001fULL, /* 8977: clr.hi r13 (r12, r13) */
		0x0013c0000001001fULL, /* 8978: clr.hi r15 (r14, r15) */
		0x001440000001001fULL, /* 8979: clr.hi r17 (r16, r17) */
		0x0014c0000001001fULL, /* 8980: clr.hi r19 (r18, r19) */
		0x001540000001001fULL, /* 8981: clr.hi r21 (r20, r21) */
		0x0015c0000001001fULL, /* 8982: clr.hi r23 (r22, r23) */
		0x001640000001001fULL, /* 8983: clr.hi r25 (r24, r25) */
		0x0016c0000001001fULL, /* 8984: clr.hi r27 (r26, r27) */
		0x001740000001001fULL, /* 8985: clr.hi r29 (r28, r29) */
		0x0017c0000001001fULL, /* 8986: clr.hi r31 (r30, r31) */
		0x0508000800000520ULL, /* 8987: jr r1                 */
	};
	u32 end_pc = ZX279132_PPU_PROLOG_STUB_PC +
		     4U * ARRAY_SIZE(zx279132_ppu_entry_pcs);
	u32 i, active_entries = 0;
	int ret;

	if (fw->size != 103456)
		return -EINVAL;
	if (zx279133_ppu_check_idle_range(fw, ZX279132_PPU_PROLOG_SUB_PC,
					  end_pc - ZX279132_PPU_PROLOG_SUB_PC)) {
		dev_err(eth->dev,
			"ZX279132 PPU prologue Zone E1 range not IDLE\n");
		return -EINVAL;
	}
	for (i = 0; i < ARRAY_SIZE(sub); i += 4) {
		ret = zx279133_ppu_hash_write(eth,
					      ZX279132_PPU_PROLOG_SUB_PC + i,
					      &sub[i]);
		if (ret)
			return ret;
	}
	for (i = 0; i < ARRAY_SIZE(zx279132_ppu_entry_pcs); i++) {
		u32 tpc = ZX279132_PPU_PROLOG_STUB_PC + 4U * i;
		u16 orig = zx279132_ppu_entry_pcs[i];
		u64 blk[4] = {
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
			ZX279133_PPU_IDLE_INSN,
		};

		if (zx279132_ppu_entry_loaded(eth, orig)) {
			blk[0] = ZX279133_PPU_CALL_INSN(ZX279132_PPU_PROLOG_SUB_PC);
			blk[1] = ZX279133_PPU_JMP_INSN(orig, tpc + 1U);
			blk[2] = 0ULL;
			blk[3] = 0ULL;
			active_entries++;
		}
		ret = zx279133_ppu_hash_write(eth, tpc, blk);
		if (ret)
			return ret;
	}
	eth->ppu_prolog_active = true;
	dev_info(eth->dev,
		 "ZX279132 PPU SPR zero-prologue installed in Zone E1 PC %u..%u (%u/%zu entries)\n",
		 ZX279132_PPU_PROLOG_SUB_PC, end_pc - 1, active_entries,
		 ARRAY_SIZE(zx279132_ppu_entry_pcs));
	return 0;
}

static int zx279133_ppu_usb_d22_prepare(struct zx279133_eth *eth,
					const struct firmware *fw)
{
	static const u64 program[ZX279133_PPU_USB_D22_WORDS] = {
		/* 11136..11147: SMAC0 shaped egress -> IDM RX Q11 (meta3 = 0x55538000) */
		0x0701400018280523ULL, 0x0707800018100523ULL,
		0x010401000000052fULL, 0x010420aaa600052fULL,
		0x010144001e000525ULL, 0x01078e033c000528ULL,
		0x0000000000000000ULL, 0x040000280000029bULL,
		0x040000f00000011bULL, 0x040000800000061bULL,
		0x0018000000000000ULL, 0x0000000000000000ULL,
		/* 11148..11163: USB WAN downstream ingress -> PC 561 (in_port=47, WAN attr) */
		0x0700c00018580523ULL, 0x0701000018500523ULL,
		0x010140000000052fULL, 0x010160291c00052fULL,
		0x0500f44c00000525ULL, 0x0101300002000520ULL,
		0x010400000000852fULL, 0x040000180000059bULL,
		0x040000200000051bULL, 0x0400002800000b9bULL,
		0x0408000018d8061fULL, 0x040000800000061bULL,
		ZX279133_PPU_JMP_INSN(561U, ZX279133_PPU_USB_D22C_PC + 12U),
		0x0000000000000000ULL, 0x0000000000000000ULL,
		0x0000000000000000ULL,
	};
	u64 block[4];
	unsigned int slot;
	int ret;

	if (!zx279133_usb_smac0_available(eth) || !eth->ppu_wifi_d15_loaded)
		return 0;
	if (get_unaligned_be64(fw->data + 16 + 1936 * 8) !=
	    ZX279133_PPU_PC1936_ORIG ||
	    zx279133_ppu_check_idle_range(fw, ZX279133_PPU_USB_D22_PC,
					  ARRAY_SIZE(program)))
		return -EINVAL;

	for (slot = 0; slot < ARRAY_SIZE(program); slot += 4) {
		ret = zx279133_ppu_hash_write(eth,
					      ZX279133_PPU_USB_D22_PC + slot,
					      &program[slot]);
		if (ret)
			return ret;
	}
	ret = zx279133_ppu_instruction_read(eth, 1936, block);
	if (ret)
		return ret;
	if (block[0] != ZX279133_PPU_PC1936_HOOK)
		return -ESTALE;
	/* Arm slot 5317 (meta4[31:28] == 6 -> 5321 -> 11148) in unified Disp 1936 */
	ret = zx279133_ppu_instruction_read(eth, ZX279133_PPU_DISP_1936_PC,
					    block);
	if (ret)
		return ret;
	block[1] = ZX279133_PPU_DISP1936_USB_CBR;
	ret = zx279133_ppu_hash_write(eth, ZX279133_PPU_DISP_1936_PC, block);
	if (ret)
		return ret;
	eth->ppu_usb_d22_loaded = true;
	return 0;
}

static int zx279133_ppu_mcode_prepare(struct zx279133_eth *eth)
{
	const struct firmware *fw;
	const u8 *p;
	const u8 *end;
	u32 lo[4], hi[4];
	u32 first, inst_num, tag, value, entry, pkt_type, tail_base, i;
	u32 agclk, fw_crc, version_major = 0, version_minor = 0;
	bool version_valid = false;
	bool esp_hash = false;
	bool hash;
	int ret;

	WRITE_ONCE(eth->ppu_firmware_crc32, 0);
	eth->ppu_prolog_active = false;
	eth->ppu_usb_d22_loaded = false;
	WRITE_ONCE(eth->vid_key_active, false);
	WRITE_ONCE(eth->ipv6_vid_key_active, false);
	eth->ppu_version_valid = false;
	WRITE_ONCE(eth->rx_hash_active, false);
	WRITE_ONCE(eth->rx_hash_ipv6_active, false);
	WRITE_ONCE(eth->rx_hash_esp_active, false);
	WRITE_ONCE(eth->zfp_tnl_4in6_active, false);
	WRITE_ONCE(eth->zfp_tnl_rss_active, false);
	WRITE_ONCE(eth->zfp_mesh_loaded, false);
	WRITE_ONCE(eth->ppu_tun_ext_active, false);
	memset(eth->ppu_tun_d04_prog, 0, sizeof(eth->ppu_tun_d04_prog));
	WRITE_ONCE(eth->ppu_l2br_ext_active, false);
	memset(eth->ppu_l2br_d13_prog, 0, sizeof(eth->ppu_l2br_d13_prog));
	WRITE_ONCE(eth->ppu_l2br_d13u_active, false);
	memset(eth->ppu_l2br_d13u_prog, 0, sizeof(eth->ppu_l2br_d13u_prog));
	ret = request_firmware(&fw, "zte/zx279133/mcode_intel.bin", eth->dev);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "failed to load PPU microcode\n");

	if (fw->size < 48 ||
	    get_unaligned_be32(fw->data) != ZX279133_MCODE_MAGIC ||
	    get_unaligned_be32(fw->data + 8) != ZX279133_MCODE_INST_NUM)
		goto err_fw;

	inst_num = get_unaligned_be32(fw->data + 8);
	first = get_unaligned_be32(fw->data + 12);
	if (!first || first > ZX279133_MCODE_INST_NUM - 80)
		goto err_fw;
	first = ALIGN(first, 4);
	if (first > ZX279133_MCODE_INST_NUM - 80 ||
	    first * 8 + 16 > fw->size || inst_num * 8 < 624 ||
	    inst_num * 8 + 16 > fw->size)
		goto err_fw;
	fw_crc = crc32_le(~0U, fw->data, fw->size) ^ ~0U;
	hash = rx_hash && fw->size == 103456 && fw_crc == 0xef1d7647;
	if (rx_hash && !hash)
		dev_warn(eth->dev, "uncalibrated PPU firmware; retaining native RX queues\n");

	if (vlan_offload &&
	    (fw_crc != 0xef1d7647 || fw->size != 103456 ||
	     get_unaligned_be64(fw->data + 16 + 139 * 8) !=
					0x0010c0000000001fULL ||
	     get_unaligned_be64(fw->data + 16 + 650 * 8) !=
					0x0010c0000000001fULL ||
	     get_unaligned_be64(fw->data + 16 + 582 * 8) !=
					0x0704c00018680523ULL)) {
		release_firmware(fw);
		return -ESTALE;
	}
	agclk = zx279133_pps_agclk_get(eth, ZX279133_PPU_CORE_AGCLK);
	tail_base = eth->is_zx279132 ?
		    ZX279132_PPU_OEM_TAIL_START : ZX279133_PPU_OEM_TAIL_START;
	/* Establish deterministic 100% IDLE baseline across Zone G / E1 / E2 */
	ret = zx279133_ppu_scrub_idle_range(eth, first, tail_base - first);
	if (ret)
		goto out_gate;

	if (eth->is_zx279132) {
		u64 *img = kvcalloc(first, sizeof(*img), GFP_KERNEL);

		if (!img) {
			ret = -ENOMEM;
			goto out_gate;
		}
		for (i = 0; i < first; i++)
			img[i] = get_unaligned_be64(fw->data + 16 + i * 8);
		if (vlan_offload) {
			img[139] = 0x0500c09c0000852bULL;
			img[650] = 0x0500c09c0000852bULL;
		}
		ret = zx279132_ppu_translate_mcode(eth, img, first);
		if (ret) {
			kvfree(img);
			goto out_gate;
		}
		for (i = 0; i < first; i += 4) {
			for (entry = 0; entry < 4; entry++) {
				hi[entry] = upper_32_bits(img[i + entry]);
				lo[entry] = lower_32_bits(img[i + entry]);
			}
			ret = zx279133_ppu_inst_block(eth, i, lo, hi);
			if (ret) {
				kvfree(img);
				goto out_gate;
			}
		}
		kvfree(img);
	} else {
		p = fw->data + 16;
		for (i = 0; i < first; i += 4) {
			for (entry = 0; entry < 4; entry++) {
				/* np_downlaod_mcode stores each file pair high, low. */
				hi[entry] = get_unaligned_be32(p + 8 * entry);
				lo[entry] = get_unaligned_be32(p + 8 * entry + 4);
			}
			/* Factory PC57 copies SPR19[27:16] into the low query VID bits.
			 * PC139 (LAN) and PC650 (WAN) have identical IPv4 constructors.
			 * WAN PC582 loads SPR19 from packet metadata word 13. Keep the
			 * following gap/packing instructions and both IPv6 paths intact.
			 */
			if (vlan_offload && i == 136) {
				hi[3] = 0x0500c09c;
				lo[3] = 0x0000852b;
			}
			if (vlan_offload && i == 648) {
				hi[2] = 0x0500c09c;
				lo[2] = 0x0000852b;
			}
			ret = zx279133_ppu_inst_block(eth, i, lo, hi);
			if (ret)
				goto out_gate;
			p += 32;
		}
	}

	writel((readl(eth->pps_base + ZX279133_PPU_IKEY_AFULL) &
		~ZX279133_PPU_IKEY_AFULL_MASK),
	       eth->pps_base + ZX279133_PPU_IKEY_AFULL);

	/*
	 * Load the 80-slot builtin tail table at the top of PPU instruction
	 * SRAM: PC 12208..12287 on ZX279133 (12K) vs PC 16304..16383 on
	 * ZX279132 (16K, per g7615-ct np.ko np_downlaod_mcode @ 0x95940).
	 */
	tail_base = eth->is_zx279132 ?
		    ZX279132_PPU_OEM_TAIL_START : ZX279133_PPU_OEM_TAIL_START;
	p = fw->data + 8 * inst_num - 624;
	for (i = 0; i < 80; i += 4) {
		for (entry = 0; entry < 4; entry++) {
			hi[entry] = get_unaligned_be32(p + 8 * entry);
			lo[entry] = get_unaligned_be32(p + 8 * entry + 4);
		}
		ret = zx279133_ppu_inst_block(eth, tail_base + i, lo, hi);
		if (ret)
			goto out_gate;
		p += 32;
	}

	if (hash) {
		ret = zx279133_ppu_rx_hash_prepare(eth, fw, &esp_hash);
		if (ret)
			goto out_gate;
	}
	if (vlan_offload) {
		ret = zx279133_ppu_v6_vid_prepare(eth, fw);
		if (ret)
			goto out_gate;
	}
	if (eth->multi_port_mode) {
		ret = zx279133_ppu_sg351_pppoe_prepare(eth, fw);
		if (ret)
			goto out_gate;
	}
	if (fw_crc == 0xef1d7647) {
		ret = zx279133_ppu_sqm_ext_prepare(eth, fw);
		if (ret)
			goto out_gate;
		ret = zx279133_ppu_wifi_d15_prepare(eth, fw);
		if (ret)
			goto out_gate;
		ret = zx279133_ppu_usb_d22_prepare(eth, fw);
		if (ret)
			goto out_gate;
		if (eth->zx201_tagging) {
			ret = zx279133_ppu_companion_prepare(eth, fw);
			if (ret)
				goto out_gate;
		}
		if (eth->is_zx279132) {
			ret = zx279132_ppu_prolog_prepare(eth, fw);
			if (ret)
				goto out_gate;
		}
	}
	p = fw->data + 8 * inst_num + 16;
	end = fw->data + fw->size;
	pkt_type = 0;
	while (p + 8 <= end) {
		tag = get_unaligned_be32(p);
		value = get_unaligned_be32(p + 4);
		switch (tag) {
		case ZX279133_MCODE_TAG_PKT_TYPE:
			if (pkt_type >= 512)
				goto err_layout;
			entry = (value & 0x3fff) |
				(value >> 16 & 0x3f) << 14 |
				(value >> 22 & 0x7) << 20 |
				(value & BIT(25) ? BIT(23) : 0);
			if (!(value & 0x2000000))
				entry = 0;
			ret = zx279133_spa_indirect_write(eth, 64, pkt_type,
							  entry);
			if (ret)
				goto out_gate;
			pkt_type++;
			break;
		case ZX279133_MCODE_TAG_DUP:
			entry = value & BIT(23);
			if (value & BIT(23))
				entry |= ((value & BIT(22)) ? BIT(22) : 0) |
					(value & 0xffff) << 6 |
					(value >> 16 & 0x3f);
			ret = zx279133_ppu_dup_entry(eth, value >> 24, entry);
			if (ret)
				goto out_gate;
			break;
		case ZX279133_MCODE_TAG_SKIP:
			p += 16;
			break;
		case ZX279133_MCODE_TAG_VERSION:
			if (p + 16 <= end) {
				version_major = value;
				version_minor = get_unaligned_be32(p + 8);
				version_valid = true;
				dev_info(eth->dev, "PPU microcode version %#x.%#x\n",
					 version_major, version_minor);
			}
			p += 8;
			break;
		case ZX279133_MCODE_TAG_PORT_FLOW:
			/*
			 * np_download_set_port_flow_table(): the tag updates
			 * SPA memory address 0 with four read-modify-write
			 * fields (attr 1 bits 14:1, attr 3 bits 20:15, attr 4
			 * bits 23:21, attr 0 bit 0). Apply them all in one
			 * read-modify-write cycle so they do not clobber each
			 * other.
			 */
			entry = value >> 26;
			if ((value & BIT(25)) && entry != 62) {
				u32 v;

				ret = zx279133_spa_indirect_read(eth, entry, 0,
								 &v);
				if (ret)
					goto out_gate;
				v &= ~(BIT(0) | GENMASK(14, 1) |
				       GENMASK(20, 15) | GENMASK(23, 21));
				v |= (value & 0x3fff) << 1;
				v |= (value >> 16 & 0x3f) << 15;
				v |= (value >> 22 & 0x7) << 21;
				v |= BIT(0);
				ret = zx279133_spa_indirect_write(eth, entry, 0, v);
				if (ret)
					goto out_gate;
			}
			break;
		default:
			break;
		}
		p += 8;
	}
	if (pkt_type != 512)
		goto err_layout;
	ret = 0;
	eth->ppu_mcode_prepared = true;
	eth->ppu_version_major = version_major;
	eth->ppu_version_minor = version_minor;
	WRITE_ONCE(eth->ppu_firmware_crc32, fw_crc);
	WRITE_ONCE(eth->vid_key_active, vlan_offload);
	WRITE_ONCE(eth->ipv6_vid_key_active, vlan_offload);
	eth->ppu_version_valid = version_valid;
	WRITE_ONCE(eth->rx_hash_active, hash);
	WRITE_ONCE(eth->rx_hash_ipv6_active, hash && rx_hash_ipv6);
	WRITE_ONCE(eth->rx_hash_esp_active, hash && esp_hash);
	if (hash) {
		eth->rx_hash_loads++;
		dev_info(eth->dev, "guarded %s%s RX hash installed, generation=%u\n",
			 rx_hash_ipv6 ? "IPv4/IPv6" : "IPv4",
			 esp_hash ? "+ESP" : "", eth->rx_hash_loads);
	}

out_gate:
	if (ret)
		eth->ppu_prolog_active = false;
	zx279133_pps_agclk_put(eth, agclk);
	release_firmware(fw);
	return ret;

err_layout:
	ret = -EINVAL;
	goto out_gate;

err_fw:
	release_firmware(fw);
	return dev_err_probe(eth->dev, -EINVAL,
			     "invalid PPU microcode file\n");
}

static void zx279133_ppu_mcode_restore(struct zx279133_eth *eth)
{
	if (READ_ONCE(eth->ppu_sqm_ext_active))
		(void)zx279133_ppu_sqm_hooks_set(eth, false);
	eth->ppu_prolog_active = false;
	eth->ppu_usb_d22_loaded = false;
	eth->ppu_mcode_prepared = false;
	eth->ppu_sqm_ext_loaded = false;
	eth->ppu_wifi_d15_loaded = false;
	eth->ppu_wifi_d16_loaded = false;
	eth->ppu_wifi_d17_loaded = false;
	eth->ppu_wifi_d18_loaded = false;
	WRITE_ONCE(eth->wifi_woe_ppu_armed, false);
	WRITE_ONCE(eth->ppu_sqm_ext_active, false);
	WRITE_ONCE(eth->ppu_tun_ext_active, false);
	memset(eth->ppu_tun_d04_prog, 0, sizeof(eth->ppu_tun_d04_prog));
	WRITE_ONCE(eth->ppu_l2br_ext_active, false);
	memset(eth->ppu_l2br_d13_prog, 0, sizeof(eth->ppu_l2br_d13_prog));
	WRITE_ONCE(eth->ppu_l2br_d13u_active, false);
	memset(eth->ppu_l2br_d13u_prog, 0, sizeof(eth->ppu_l2br_d13u_prog));
	WRITE_ONCE(eth->ppu_firmware_crc32, 0);
	WRITE_ONCE(eth->vid_key_active, false);
	WRITE_ONCE(eth->ipv6_vid_key_active, false);
	WRITE_ONCE(eth->rx_hash_active, false);
	WRITE_ONCE(eth->rx_hash_ipv6_active, false);
	WRITE_ONCE(eth->rx_hash_esp_active, false);
	WRITE_ONCE(eth->zfp_tnl_4in6_active, false);
	WRITE_ONCE(eth->zfp_tnl_rss_active, false);
	WRITE_ONCE(eth->zfp_mesh_loaded, false);
}

static const u32 zx279133_spa_tpid_values[] = {
	0x88a88100,
	0x92009100,
	0x07020701,
	0x81000703,
};

static void zx279133_spa_port_attr_init(struct zx279133_eth *eth)
{
	u32 value;
	int mem_id;

	/*
	 * np.ko spa_init() per-port attribute tables for CPU133:
	 * attr 42 writes 0x0A00000C (0xFA00000C & 0x0fffffff) to the low
	 * 28 bits of SPA address 10, attr 8 writes 6 on the CPU-side
	 * memories {10,12,14} and 7 elsewhere, attr 9 writes 0x111 (both
	 * at address 1), and the per-port default TPID selection
	 * (attrs 48-67) writes 0x8008 at address 13 (attrs 49 and 53 = 1,
	 * the rest 0) for all 64 memories plus memory 15; addresses 14
	 * and 15 stay 0. attr 4 writes 7 at address 0 for the PON-side
	 * memory ids 49-54.
	 */
	for (mem_id = 0; mem_id < 64; mem_id++) {
		if (!zx279133_spa_indirect_read(eth, mem_id, 10, &value)) {
			value = (value & ~GENMASK(27, 0)) | 0x0a00000c;
			zx279133_spa_indirect_write(eth, mem_id, 10, value);
		}

		if (!zx279133_spa_indirect_read(eth, mem_id, 1, &value)) {
			u32 attr8 = (mem_id == 10 || mem_id == 12 ||
				     mem_id == 14) ? 6 : 7;

			value = (value & ~GENMASK(11, 0)) |
				attr8 | 0x111 << 3;
			zx279133_spa_indirect_write(eth, mem_id, 1, value);
		}

		if (!zx279133_spa_indirect_read(eth, mem_id, 13, &value)) {
			value = (value & ~GENMASK(23, 0)) | 0x8008;
			if (eth->zx201_tagging &&
			    (mem_id == eth->primary_hw_port ||
			     mem_id == ZX279133_LAN_COMPANION_PORT))
				value |= 6U << 6;
			zx279133_spa_indirect_write(eth, mem_id, 13, value);
		}
	}
	if (!zx279133_spa_indirect_read(eth, 15, 13, &value)) {
		value = (value & ~GENMASK(23, 0)) | 0x8008;
		if (eth->zx201_tagging)
			value |= (6U << 6) | (5U << 9);
		zx279133_spa_indirect_write(eth, 15, 13, value);
	}

	for (mem_id = 49; mem_id < 55; mem_id++) {
		if (zx279133_spa_indirect_read(eth, mem_id, 0, &value))
			continue;
		value = (value & ~GENMASK(23, 21)) | 7 << 21;
		zx279133_spa_indirect_write(eth, mem_id, 0, value);
	}
}

static int zx279133_spa_tpid_sel_set(struct zx279133_eth *eth, u32 mem_id,
				     u32 sel, u32 tpid)
{
	u32 addr = 13 + sel / 8;
	u32 shift = 3 * (sel % 8);
	u32 value;

	if (zx279133_spa_indirect_read(eth, mem_id, addr, &value))
		return -EIO;
	value = (value & ~(7U << shift)) | (tpid << shift);
	return zx279133_spa_indirect_write(eth, mem_id, addr, value);
}

/*
 * Ensure the companion 2.5G port and shared CPU TX port (mem_id 15) have the
 * private ZX279201 TPID selectors installed so the PPU can locate the IP/L4
 * header behind the 0x0703 tag for hardware checksum offload.  Keep sel 0
 * (0x8100) and sel 1 (0x88a8) intact on shared mem_id 15 so 802.1Q/802.1ad
 * TX parsing on eth0/lan/pon is unaffected.
 */
int zx279133_spa_install_zx201_tpids(struct zx279133_eth *eth)
{
	u32 port = eth->primary_hw_port;
	int ret;

	ret = zx279133_spa_tpid_sel_set(eth, port, 0, 4); /* 0x0701 OMCI */
	if (ret)
		return ret;
	ret = zx279133_spa_tpid_sel_set(eth, port, 1, 5); /* 0x0702 ETH */
	if (ret)
		return ret;
	ret = zx279133_spa_tpid_sel_set(eth, port, 2, 6); /* 0x0703 2.5G */
	if (ret)
		return ret;
	ret = zx279133_spa_tpid_sel_set(eth, 15, 2, 6); /* 0x0703 2.5G */
	if (ret)
		return ret;
	return zx279133_spa_tpid_sel_set(eth, 15, 3, 5); /* 0x0702 ETH */
}

static void zx279133_spa_prepare(struct zx279133_eth *eth)
{
	unsigned int i;

	eth->spa_saved[0] = readl(eth->base + ZX279133_SPA_TPID_BASE);
	eth->spa_saved[1] = readl(eth->base + ZX279133_SPA_TPID_BASE + 0x4);
	eth->spa_saved[2] = readl(eth->base + ZX279133_SPA_TPID_BASE + 0x8);
	eth->spa_saved[3] = readl(eth->base + ZX279133_SPA_TPID_BASE + 0xc);
	eth->spa_saved[4] = readl(eth->base + ZX279133_SPA_TRAP_ETH_TYPE);
	eth->spa_saved[5] = readl(eth->base + ZX279133_SPA_TRAP_ETH_TYPE + 0x4);
	eth->spa_saved[6] = readl(eth->base + ZX279133_SPA_TRAP_ETH_TYPE + 0x8);

	for (i = 0; i < ZX279133_SPA_ONU_COUNT; i++) {
		eth->spa_saved[7 + 2 * i] =
			readl(eth->base + ZX279133_SPA_ONU_MAC_HI +
			      ZX279133_SPA_ONU_STRIDE * i);
		eth->spa_saved[8 + 2 * i] =
			readl(eth->base + ZX279133_SPA_ONU_MAC_LO +
			      ZX279133_SPA_ONU_STRIDE * i);
	}
	for (i = 0; i < ZX279133_SPA_TRAP_DMAC_COUNT; i++) {
		eth->spa_saved[39 + 2 * i] =
			readl(eth->base + ZX279133_SPA_TRAP_DMAC_HI +
			      ZX279133_SPA_TRAP_DMAC_STRIDE * i);
		eth->spa_saved[40 + 2 * i] =
			readl(eth->base + ZX279133_SPA_TRAP_DMAC_LO +
			      ZX279133_SPA_TRAP_DMAC_STRIDE * i);
	}

	for (i = 0; i < ARRAY_SIZE(zx279133_spa_tpid_values); i++)
		writel(zx279133_spa_tpid_values[i],
		       eth->base + ZX279133_SPA_TPID_BASE + 4 * i);
	writel(0, eth->base + ZX279133_SPA_TRAP_ETH_TYPE);
	writel(0, eth->base + ZX279133_SPA_TRAP_ETH_TYPE + 0x4);
	writel(0, eth->base + ZX279133_SPA_TRAP_ETH_TYPE + 0x8);
	for (i = 0; i < ZX279133_SPA_ONU_COUNT; i++) {
		writel(ZX279133_SPA_MAC_HI_VALUE,
		       eth->base + ZX279133_SPA_ONU_MAC_HI +
		       ZX279133_SPA_ONU_STRIDE * i);
		writel((eth->spa_saved[8 + 2 * i] & ~ZX279133_SPA_MAC_LO_MASK) |
		       ZX279133_SPA_MAC_LO_VALUE,
		       eth->base + ZX279133_SPA_ONU_MAC_LO +
		       ZX279133_SPA_ONU_STRIDE * i);
	}
	zx279133_program_spa_cpu_mac(eth, eth->ndev->dev_addr);
	zx279133_program_spa_uc_macs(eth);
	for (i = 0; i < ZX279133_SPA_TRAP_DMAC_COUNT; i++) {
		writel(ZX279133_SPA_MAC_HI_VALUE,
		       eth->base + ZX279133_SPA_TRAP_DMAC_HI +
		       ZX279133_SPA_TRAP_DMAC_STRIDE * i);
		writel((eth->spa_saved[40 + 2 * i] & ~ZX279133_SPA_MAC_LO_MASK) |
		       ZX279133_SPA_MAC_LO_VALUE,
		       eth->base + ZX279133_SPA_TRAP_DMAC_LO +
		       ZX279133_SPA_TRAP_DMAC_STRIDE * i);
	}
	/* spa_set_tcp_ctrl_mask(7): 0x8000 bits [19:12]. */
	writel((readl(eth->base + ZX279133_SPA_IPV6_CRC_MODE) &
		~(GENMASK(19, 12) | BIT(27))) | 7 << 12,
	       eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	zx279133_spa_port_attr_init(eth);
	eth->spa_prepared = true;
}

static void zx279133_spa_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->spa_prepared)
		return;

	for (i = 0; i < 4; i++)
		writel(eth->spa_saved[i],
		       eth->base + ZX279133_SPA_TPID_BASE + 4 * i);
	for (i = 0; i < 3; i++)
		writel(eth->spa_saved[4 + i],
		       eth->base + ZX279133_SPA_TRAP_ETH_TYPE + 4 * i);
	for (i = 0; i < ZX279133_SPA_ONU_COUNT; i++) {
		writel(eth->spa_saved[7 + 2 * i],
		       eth->base + ZX279133_SPA_ONU_MAC_HI +
		       ZX279133_SPA_ONU_STRIDE * i);
		writel(eth->spa_saved[8 + 2 * i],
		       eth->base + ZX279133_SPA_ONU_MAC_LO +
		       ZX279133_SPA_ONU_STRIDE * i);
	}
	for (i = 0; i < ZX279133_SPA_TRAP_DMAC_COUNT; i++) {
		writel(eth->spa_saved[39 + 2 * i],
		       eth->base + ZX279133_SPA_TRAP_DMAC_HI +
		       ZX279133_SPA_TRAP_DMAC_STRIDE * i);
		writel(eth->spa_saved[40 + 2 * i],
		       eth->base + ZX279133_SPA_TRAP_DMAC_LO +
		       ZX279133_SPA_TRAP_DMAC_STRIDE * i);
	}
	eth->spa_prepared = false;
}

static int zx279133_nppu_early_prepare(struct zx279133_eth *eth)
{
	u32 value;
	int ret;

	eth->nppu_early_saved[0] = readl(eth->base + ZX279133_ISU_CFG);
	eth->nppu_early_saved[1] = readl(eth->base + ZX279133_ISU_INIT_REQ);
	eth->nppu_early_saved[2] = readl(eth->base + ZX279133_ISU_DWRR_WEIGHT);
	if (!eth->is_zx279132)
		eth->nppu_early_saved[3] =
			readl(eth->base + ZX279133_ISU_RING_GAP);
	eth->nppu_early_saved[4] = readl(eth->base + ZX279133_ODMA_ISU_SP_EN);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_ISU_INIT_REQ,
					value,
					!(value & ZX279133_ISU_INIT_REQ_MASK),
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "ISU init request remained busy: %#x\n",
				     value);
	writel((value & ~ZX279133_ISU_INIT_REQ_MASK) |
	       ZX279133_ISU_INIT_REQ_VALUE,
	       eth->base + ZX279133_ISU_INIT_REQ);
	writel((eth->nppu_early_saved[0] & ~ZX279133_ISU_CFG_MASK) |
	       ZX279133_ISU_SPA_SP_EN,
	       eth->base + ZX279133_ISU_CFG);
	writel(ZX279133_ISU_DWRR_WEIGHT_VALUE,
	       eth->base + ZX279133_ISU_DWRR_WEIGHT);
	if (!eth->is_zx279132)
		writel((eth->nppu_early_saved[3] & ~ZX279133_ISU_RING_GAP_MASK) |
		       ZX279133_ISU_RING_GAP_VALUE,
		       eth->base + ZX279133_ISU_RING_GAP);
	writel(eth->nppu_early_saved[4] | ZX279133_ODMA_ISU_SP_EN_BIT,
	       eth->base + ZX279133_ODMA_ISU_SP_EN);
	eth->nppu_early_prepared = true;

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_ISU_INIT_REQ,
					value,
					!(value & ZX279133_ISU_INIT_REQ_MASK),
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "ISU init request timed out: %#x\n", value);

	return 0;
}

static void zx279133_nppu_early_restore(struct zx279133_eth *eth)
{
	if (!eth->nppu_early_prepared)
		return;

	writel(eth->nppu_early_saved[0], eth->base + ZX279133_ISU_CFG);
	writel(eth->nppu_early_saved[1] & ~ZX279133_ISU_INIT_REQ_MASK,
	       eth->base + ZX279133_ISU_INIT_REQ);
	writel(eth->nppu_early_saved[2], eth->base + ZX279133_ISU_DWRR_WEIGHT);
	if (!eth->is_zx279132)
		writel(eth->nppu_early_saved[3],
		       eth->base + ZX279133_ISU_RING_GAP);
	writel(eth->nppu_early_saved[4], eth->base + ZX279133_ODMA_ISU_SP_EN);
	eth->nppu_early_prepared = false;
}

static void zx279133_nppu_late_prepare(struct zx279133_eth *eth)
{
	eth->nppu_late_saved[0] = readl(eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	eth->nppu_late_saved[1] = readl(eth->base + ZX279133_GLB_OAM_EN);

	writel((eth->nppu_late_saved[0] &
		~(ZX279133_SPA_IPV6_CRC_BIT | ZX279133_SPA_TCP_CTRL_MASK)) |
	       ZX279133_SPA_TCP_CTRL_VALUE << 12,
	       eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	if (!eth->is_zx279132)
		writel((eth->nppu_late_saved[1] & ~ZX279133_GLB_OAM_MASK) |
		       (eth->multi_port_mode ? ZX279133_GLB_OAM_DIRECT_VALUE :
					       ZX279133_GLB_OAM_VALUE),
		       eth->base + ZX279133_GLB_OAM_EN);
	eth->nppu_late_prepared = true;
}

static void zx279133_nppu_late_restore(struct zx279133_eth *eth)
{
	if (!eth->nppu_late_prepared)
		return;

	writel(eth->nppu_late_saved[0], eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	if (!eth->is_zx279132)
		writel(eth->nppu_late_saved[1],
		       eth->base + ZX279133_GLB_OAM_EN);
	eth->nppu_late_prepared = false;
}

static void zx279133_sdet_prepare(struct zx279133_eth *eth)
{
	eth->sdet_saved[0] = readl(eth->base + ZX279133_SDET_FRAME_CFG);
	eth->sdet_saved[1] = readl(eth->base + ZX279133_SDET_DOWN_FRAME_CFG);

	writel((eth->sdet_saved[0] & GENMASK(31, 28)) |
	       ZX279133_SDET_UP_MAX_LEN << ZX279133_SDET_UP_MAX_SHIFT |
	       ZX279133_SDET_UP_MIN_LEN,
	       eth->base + ZX279133_SDET_FRAME_CFG);
	writel((eth->sdet_saved[1] & GENMASK(31, 30)) |
	       ZX279133_SDET_DOWN_MAX_LEN << ZX279133_SDET_DOWN_MAX_SHIFT |
	       ZX279133_SDET_DOWN_MIN_LEN,
	       eth->base + ZX279133_SDET_DOWN_FRAME_CFG);
	eth->sdet_prepared = true;
}

static void zx279133_sdet_restore(struct zx279133_eth *eth)
{
	if (!eth->sdet_prepared)
		return;

	writel(eth->sdet_saved[0], eth->base + ZX279133_SDET_FRAME_CFG);
	writel(eth->sdet_saved[1], eth->base + ZX279133_SDET_DOWN_FRAME_CFG);
	eth->sdet_prepared = false;
}

static void zx279133_sipc_final_prepare(struct zx279133_eth *eth)
{
	u32 val = readl(eth->base + ZX279133_SIPC_CFG);

	/*
	 * SIPC_CFG (0x4000) BIT(2) differs by silicon:
	 *  - ZX279133: sipc_set_sch_mode_sw(0) clears BIT(2) (final 0x3).
	 *  - ZX279132: spic_set_sp_en(1) sets BIT(2) (final 0x7, per
	 *    g7615-ct np.ko sipc_init @ 0x560).
	 */
	if (eth->is_zx279132)
		val |= ZX279133_SIPC_SCH_MODE_SW;
	else
		val &= ~ZX279133_SIPC_SCH_MODE_SW;
	writel(val, eth->base + ZX279133_SIPC_CFG);
	eth->sipc_final_prepared = true;
}

static void zx279133_sipc_final_restore(struct zx279133_eth *eth)
{
	if (!eth->sipc_final_prepared)
		return;

	writel(eth->sipc_saved[0], eth->base + ZX279133_SIPC_CFG);
	eth->sipc_final_prepared = false;
}

int zx279133_np_prepare(struct zx279133_eth *eth)
{
	int ret;

	dev_info(eth->dev, "NP init: SE PLCR setup begin\n");
	ret = zx279133_se_plcr_init(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: SE PLCR setup failed: %d\n", ret);
		return ret;
	}
	dev_info(eth->dev, "NP init: SE PLCR setup done\n");

	dev_info(eth->dev, "NP init: SE table descriptors begin\n");
	ret = zx279133_se_sdt_create(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: SE table descriptors failed: %d\n",
			ret);
		return ret;
	}
	ret = zx279133_seddr_prepare(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: SE-DDR setup failed: %d\n", ret);
		return ret;
	}
	dev_info(eth->dev, "NP init: SE table descriptors done\n");

	dev_info(eth->dev, "NP init: statistics tables begin\n");
	zx279133_se_stat_runtime_prepare(eth);
	dev_info(eth->dev, "NP init: statistics tables done\n");

	dev_info(eth->dev, "NP init: PPU microcode begin\n");
	ret = zx279133_ppu_mcode_prepare(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: PPU microcode failed: %d\n", ret);
		return ret;
	}
	dev_info(eth->dev, "NP init: PPU microcode done\n");

	dev_info(eth->dev, "NP init: PPU tables begin\n");
	ret = zx279133_np_ppu_init_tail(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: PPU tables failed: %d\n", ret);
		return ret;
	}
	dev_info(eth->dev, "NP init: PPU tables done\n");

	dev_info(eth->dev, "NP init: SPA attributes begin\n");
	zx279133_spa_prepare(eth);
	dev_info(eth->dev, "NP init: SPA attributes done\n");

	dev_info(eth->dev, "NP init: NPPU early setup begin\n");
	ret = zx279133_nppu_early_prepare(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: NPPU early setup failed: %d\n", ret);
		goto err_nppu_early_restore;
	}
	dev_info(eth->dev, "NP init: NPPU early setup done\n");

	dev_info(eth->dev, "NP init: SMCT setup begin\n");
	zx279133_smct_prepare(eth);
	dev_info(eth->dev, "NP init: SMCT setup done\n");

	dev_info(eth->dev, "NP init: NPPU late setup begin\n");
	zx279133_nppu_late_prepare(eth);
	dev_info(eth->dev, "NP init: NPPU late setup done\n");

	dev_info(eth->dev, "NP init: SDET setup begin\n");
	zx279133_sdet_prepare(eth);
	dev_info(eth->dev, "NP init: SDET setup done\n");

	dev_info(eth->dev, "NP init: SIPC scheduler setup begin\n");
	zx279133_sipc_final_prepare(eth);
	dev_info(eth->dev, "NP init: SIPC scheduler setup done\n");

	dev_info(eth->dev, "NP init: MF port PPU setup begin\n");
	ret = zx279133_mf_port_ppuinit(eth);
	if (ret) {
		dev_err(eth->dev, "NP init: MF port PPU setup failed: %d\n", ret);
		goto err_route_off;
	}
	dev_info(eth->dev, "NP init: MF port PPU setup done\n");

	if (eth->multi_port_mode) {
		dev_info(eth->dev, "NP init: direct ports bring-up begin\n");
		ret = zx279133_direct_ports_bringup(eth);
	} else {
		dev_info(eth->dev, "NP init: LAN port bring-up begin\n");
		ret = zx279133_lan_port_bringup(eth);
	}
	if (ret) {
		dev_err(eth->dev, "NP init: LAN port bring-up failed: %d\n", ret);
		goto err_route_off;
	}
	dev_info(eth->dev, "NP init: LAN port bring-up done\n");

	if (zx279133_qos_enabled())
		(void)zx279133_ppu_sqm_hooks_set(eth, true);
	(void)zx279133_np_l2br_runtime_sync(eth);
	(void)zx279133_np_tun_runtime_sync(eth);

	return 0;

err_route_off:
	zx279133_route_set(eth, false);
	zx279133_sipc_final_restore(eth);
	zx279133_sdet_restore(eth);
	zx279133_nppu_late_restore(eth);
	zx279133_smct_restore(eth);
err_nppu_early_restore:
	zx279133_nppu_early_restore(eth);
	zx279133_spa_restore(eth);
	zx279133_ppu_cluster_runtime_restore(eth);
	zx279133_ppu_mcode_restore(eth);
	zx279133_seddr_restore(eth);
	return ret;
}

void zx279133_np_restore(struct zx279133_eth *eth)
{
	WRITE_ONCE(eth->active_global_wan_port, ZX279133_WAN_PORT_NONE);
	eth->programmed_port_wan_mask = 0;
	eth->brought_up_port_mask = 0;
	zx279133_sipc_final_restore(eth);
	zx279133_sdet_restore(eth);
	zx279133_nppu_late_restore(eth);
	zx279133_smct_restore(eth);
	zx279133_nppu_early_restore(eth);
	zx279133_spa_restore(eth);
	zx279133_ppu_cluster_runtime_restore(eth);
	zx279133_ppu_mcode_restore(eth);
	zx279133_seddr_restore(eth);
}

/* Native control uses the same windows and serialization as the live driver.
 * These bridges are linked into npu only; no raw MMIO addresses are exported.
 */
int zx279133_native_plcr_io(struct zx279133_eth *eth, u32 addr, u32 *value,
			    bool write)
{
	int ret;

	if (!value || addr > 0x3fffff)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = write ? zx279133_se_plcr_write(eth, addr, *value) :
		      zx279133_se_plcr_read(eth, addr, value);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_eram_io(struct zx279133_eth *eth, u32 block, u32 *data,
			    bool write)
{
	if (!data || block > 0xffff)
		return -EINVAL;
	if (write)
		return zx279133_smmu0_write(eth, block << 7, data, 4,
					   ZX279133_SMMU0_CMD_WRITE);
	return zx279133_smmu0_read(eth, block << 7, data, 4,
				  ZX279133_SMMU0_CMD_READ);
}

int zx279133_native_sdt128_io(struct zx279133_eth *eth, u32 sdt, u32 index,
			      u32 *data, bool write)
{
	u32 base = zx279133_smmu0_eram_start(eth);
	unsigned int i;

	/* Match se_sdt_create's configured allocation, not an OEM BSS pointer. */
	for (i = 0; i < ARRAY_SIZE(zx279133_core_sdt_info); i++) {
		const u32 *entry = zx279133_core_sdt_info[i];
		u32 bits, depth, sdt_base;

		if (entry[0] == 0x34 && !eth->zx201_tagging)
			continue;
		if (entry[1] != 1 && entry[1] != 5)
			continue;
		bits = zx279133_se_sdt_bit_len[entry[2] & 7];
		depth = DIV_ROUND_UP(bits * entry[3], 128);
		sdt_base = zx279133_smmu0_eram_alloc(eth, &base, depth);
		if (entry[0] == sdt) {
			if (bits != 128 || index >= entry[3])
				return -EINVAL;
			return zx279133_native_eram_io(eth, sdt_base + index,
						       data, write);
		}
	}
	return -ENOENT;
}

int zx279133_native_spa_io(struct zx279133_eth *eth, u8 mem, u32 word,
			   u32 *data, bool write)
{
	if (!data || mem > 0x40 || word > 0x1ff)
		return -EINVAL;
	if (write)
		return zx279133_spa_indirect_write(eth, mem, word, *data);
	return zx279133_spa_indirect_read(eth, mem, word, data);
}
