// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/crc32.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/regmap.h>
#include <linux/seq_file.h>
#include <linux/unaligned.h>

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
		 * SG351 PON mode (np_133.ko:ponserdes_to_xmac1_en_set(0) @ 0x1c4):
		 *  - greg_sdet_share_clk_cfg (0x1900019c BIT(0)) = 0
		 *  - pon_glb + 0x80 (0x17000080 BIT(0)) = 1
		 *  - sdet_pon_select (0x19002438 BIT(2)) = 1
		 */
		value = readl(eth->base + ZX279133_ROUTE_CLK);
		writel(value & ~ZX279133_ROUTE_CLK_EN,
		       eth->base + ZX279133_ROUTE_CLK);
		regmap_write(eth->pon_route, 0, 1);
		value = readl(eth->base + ZX279133_ROUTE_CTRL);
		writel(value | BIT(2), eth->base + ZX279133_ROUTE_CTRL);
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
	u32 value;
	int ret;
	int i;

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

static int __zx279133_spa_indirect_write(struct zx279133_eth *eth, u32 mem_id,
					 u32 addr, u32 value)
{
	u32 gate, status;
	int ret;

	gate = readl(eth->base + ZX279133_SPA_AUTO_GATE);
	if (gate & ZX279133_SPA_AUTO_GATE_BIT)
		writel(gate & ~ZX279133_SPA_AUTO_GATE_BIT,
		       eth->base + ZX279133_SPA_AUTO_GATE);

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
	if (gate & ZX279133_SPA_AUTO_GATE_BIT)
		writel(gate, eth->base + ZX279133_SPA_AUTO_GATE);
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

	gate = readl(eth->base + ZX279133_SPA_AUTO_GATE);
	if (gate & ZX279133_SPA_AUTO_GATE_BIT)
		writel(gate & ~ZX279133_SPA_AUTO_GATE_BIT,
		       eth->base + ZX279133_SPA_AUTO_GATE);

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
	if (gate & ZX279133_SPA_AUTO_GATE_BIT)
		writel(gate, eth->base + ZX279133_SPA_AUTO_GATE);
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
	bool paused = (readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) &
		       ZX279133_AGCLK_VALUE_MASK) == 1;

	if (paused)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) & ~BIT(0),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);
	return paused;
}

static void zx279133_smmu0_clock_resume(struct zx279133_eth *eth, bool paused)
{
	if (paused)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(0),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);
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
	u32 agclk = readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) &
		    ZX279133_AGCLK_VALUE_MASK;
	u32 reg;
	int ret;
	int i;

	if (agclk == 1)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) &
		       ~BIT(0), eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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
	if (agclk == 1)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(0),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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

static void zx279133_spa_add_dev_macs(struct net_device *ndev,
				      u8 addrs[][ETH_ALEN], unsigned int *n,
				      unsigned int max_n, const u8 *primary)
{
	struct net_device *upper, *master;
	struct netdev_hw_addr *ha;
	struct list_head *iter;

	if (!ndev)
		return;
	if (!zx279133_spa_mac_seen(addrs, *n, primary, ndev->dev_addr)) {
		if (*n < max_n)
			ether_addr_copy(addrs[(*n)++], ndev->dev_addr);
		else
			netdev_warn_once(ndev, "SPA ONU MAC slots full\n");
	}
	rcu_read_lock();
	master = netdev_master_upper_dev_get_rcu(ndev);
	if (master &&
	    !zx279133_spa_mac_seen(addrs, *n, primary, master->dev_addr)) {
		if (*n < max_n)
			ether_addr_copy(addrs[(*n)++], master->dev_addr);
		else
			netdev_warn_once(master, "SPA ONU MAC slots full\n");
	}
	netdev_for_each_upper_dev_rcu(ndev, upper, iter) {
		if (!zx279133_spa_mac_seen(addrs, *n, primary, upper->dev_addr)) {
			if (*n < max_n)
				ether_addr_copy(addrs[(*n)++], upper->dev_addr);
			else
				netdev_warn_once(upper, "SPA ONU MAC slots full\n");
		}
		master = netdev_master_upper_dev_get_rcu(upper);
		if (master &&
		    !zx279133_spa_mac_seen(addrs, *n, primary, master->dev_addr)) {
			if (*n < max_n)
				ether_addr_copy(addrs[(*n)++], master->dev_addr);
			else
				netdev_warn_once(master, "SPA ONU MAC slots full\n");
		}
	}
	rcu_read_unlock();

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

		zx279133_program_spa_cpu_mac(eth, ndev->dev_addr);
		base_slot = 1;
		max_slots = ZX279133_SPA_ONU_MAC_SLOTS - base_slot;
		for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++)
			zx279133_spa_add_dev_macs(eth->phys_ports[i].ndev,
						  addrs, &n, max_slots,
						  ndev->dev_addr);
		zx279133_spa_add_dev_macs(ndev, addrs, &n, max_slots,
					  ndev->dev_addr);
		zx279133_spa_add_dev_macs(pon, addrs, &n, max_slots,
					  ndev->dev_addr);
		for (i = 0; i < max_slots; i++)
			zx279133_spa_onu_mac_write(eth, base_slot + i,
						   i < n ? addrs[i] : NULL);
		return;
	}

	base_slot = ZX279133_WANID_CPU_MAC_COUNT;
	max_slots = ZX279133_SPA_ONU_MAC_SLOTS - base_slot;
	netif_addr_lock_bh(ndev);
	netdev_for_each_uc_addr(ha, ndev) {
		if (n == max_slots) {
			netdev_warn(ndev,
				    "%u unicast addresses, only %u forwarded in hardware\n",
				    netdev_uc_count(ndev), max_slots);
			break;
		}
		ether_addr_copy(addrs[n++], ha->addr);
	}
	netif_addr_unlock_bh(ndev);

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
	ret = zx279133_smmu0_read(eth, (16386 + wanid) << 7, data, 4,
				  ZX279133_SMMU0_CMD_READ);
	if (ret)
		return ret;
	data[2] = get_unaligned_be32(addr + 2);
	data[3] = (data[3] & ~GENMASK(15, 0)) | get_unaligned_be16(addr);
	return zx279133_smmu0_write(eth, (16386 + wanid) << 7, data, 4,
				    ZX279133_SMMU0_CMD_WRITE);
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

#define ZX279133_WANID_BASE_BLOCK	16386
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
	return zx279133_smmu0_write(eth, (base_block + wanid) << 7, words,
				    ZX279133_SMMU0_WORDS,
				    ZX279133_SMMU0_CMD_WRITE);
}

static int zx279133_wanid_ext_read(struct zx279133_eth *eth, u32 base_block,
				   unsigned int wanid, u32 *words)
{
	return zx279133_smmu0_read(eth, (base_block + wanid) << 7, words,
				   ZX279133_SMMU0_WORDS,
				   ZX279133_SMMU0_CMD_READ);
}

/* Caller holds eth->wanid_lock to serialize even/odd half-block RMW. */
static int zx279133_wanid_hl_read(struct zx279133_eth *eth, unsigned int wanid,
				  u32 hl[2])
{
	u32 block = ZX279133_DSLITE_HL_BASE_BLOCK + (wanid >> 1);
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
	u32 block = ZX279133_DSLITE_HL_BASE_BLOCK + (wanid >> 1);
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

	ret = zx279133_smmu0_write(eth, (ZX279133_WANID_BASE_BLOCK + wanid) << 7,
				   data, ARRAY_SIZE(data),
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;
	ret = zx279133_smmu0_read(eth, (ZX279133_WANID_BASE_BLOCK + wanid) << 7,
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

static void zx279133_wanid_debugfs_remove(void *data)
{
	debugfs_remove(data);
}

int zx279133_wanid_debugfs_init(struct zx279133_eth *eth)
{
	struct dentry *dentry, *tm_dentry;
	int ret;

	dentry = debugfs_create_file("zx279133-wanid", 0400, NULL, eth,
				     &zx279133_wanid_fops);
	ret = devm_add_action_or_reset(eth->dev,
				       zx279133_wanid_debugfs_remove, dentry);
	if (ret)
		return ret;

	tm_dentry = debugfs_create_file("zx279133-tm", 0400, NULL, eth,
					&zx279133_tm_debug_fops);
	return devm_add_action_or_reset(eth->dev,
					zx279133_wanid_debugfs_remove,
					tm_dentry);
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
	return zx279133_smmu0_write(eth,
				    (ZX279133_FAST_IKEY_BASE_BLOCK + index) << 7,
				    data, ZX279133_SMMU0_WORDS,
				    ZX279133_SMMU0_CMD_WRITE);
}

int zx279133_fast_ikey_read(struct zx279133_eth *eth, u32 index, u32 *data)
{
	if (!data || index >= 4096)
		return -EINVAL;
	return zx279133_smmu0_read(eth,
				   (ZX279133_FAST_IKEY_BASE_BLOCK + index) << 7,
				   data, ZX279133_SMMU0_WORDS,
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

	if (age >= ZX279133_FAST_AGE_DEPTH)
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
	u16 vid;
	int ret;

	/* SDT0 is a 4096-entry, 128-bit VLAN action table. Apply the board-proven
	 * port policy to VID 0 and, on DSA-switched boards, to VIDs 59..62.
	 */
	ret = zx279133_smmu0_write(eth,
				  ZX279133_VLAN_ERAM_BASE_BLOCK << 7,
				  zx279133_vlan0_entry,
				  ARRAY_SIZE(zx279133_vlan0_entry),
				  ZX279133_SMMU0_CMD_WRITE);
	if (ret || eth->multi_port_mode)
		return ret;

	for (vid = ZX279133_LAN_TRANSPORT_VID_MIN;
	     vid <= ZX279133_LAN_TRANSPORT_VID_MAX; vid++) {
		ret = zx279133_smmu0_write(eth,
					  (ZX279133_VLAN_ERAM_BASE_BLOCK << 7) +
					  vid * 128,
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

	if (eth->multi_port_mode)
		data[1] = 0x01f30030U;

	/* ppu_cluster_set_ikey_rsp_fifo_afull_cfg(0): PPS 0x9043c [4:0]. */
	reg = readl(eth->pps_base + 0x9043c);
	writel(reg & ~0x1f, eth->pps_base + 0x9043c);

	/* SE ERAM sdt 1, entry 0, block 16384. */
	ret = zx279133_smmu0_write(eth, 16384 << 7, data, 4,
				   ZX279133_SMMU0_CMD_WRITE);
	if (ret)
		return ret;

	/*
	 * The vendor cspd runtime WANID image uses a 1996-byte L3 limit.
	 * Keep that vendor-compatible CPU-WAN limit; it is not a 9K datapath
	 * configuration. WANIDs 0 and 1 still carry the two CPU MACs.
	 */
	for (i = 0; i < ZX279133_WANID_COUNT; i++) {
		ret = zx279133_smmu0_read(eth, (16386 + i) << 7, data, 4,
					  ZX279133_SMMU0_CMD_READ);
		if (ret)
			return ret;
		data[0] = (data[0] & ~GENMASK(15, 0)) |
			  ZX279133_WANID_L3_MTU;
		ret = zx279133_smmu0_write(eth, (16386 + i) << 7, data, 4,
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
	u32 addr_ind = (mem_id + ZX279133_MF_ERAM_BASE_BLOCK) << 7;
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
	u32 addr_ind = (mem_id + ZX279133_MF_ERAM_BASE_BLOCK) << 7;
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
	u32 block = ZX279133_PRO_ERAM_BASE_BLOCK +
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
	 * mcode_intel.bin (v0x10001.0x1) includes a native bare-OMCI upstream
	 * handler at PC 1 -> PC 3934..3955, but its trailer leaves SPA mem 0x40
	 * indices {256, 257, 384, 385} zeroed (valid=0). Activate them with
	 * valid=BIT(23) | flow=0x3df | start_pc=1 (0x00f7c001) on SG351 so IDM
	 * TX Queue 0 frames carrying metadata[0]=0x00400001 enter PC 1 cleanly.
	 */
	if (eth->multi_port_mode) {
		for (i = 0; i < ARRAY_SIZE(omci_idx); i++) {
			int ret = zx279133_spa_indirect_write(eth, 0x40,
							      omci_idx[i],
							      0x00f7c001);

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
	u32 addr = (ZX279133_PORT_TYPE_ERAM_BASE_BLOCK + vport) << 7;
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
out_unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static int zx279133_direct_port_mode_write(struct zx279133_eth *eth,
					   u32 hw_port, bool wan)
{
	u32 table[ZX279133_PRO_BLOCKS_PER_PORT][ZX279133_SMMU0_WORDS];
	u32 attr19 = wan ? 0x148e0000U : 0x148c0000U;
	u32 mf_entry[ZX279133_SMMU0_WORDS] = {
		0, 0x0e014400, 0x000001f1, attr19,
	};
	u32 sdt6_entry[ZX279133_SMMU0_WORDS] = {
		0x00000040, 0, 0, wan ? 0U : ZX279133_PORT_TYPE_LAN,
	};
	int ret;

	memcpy(table, wan ? zx279133_wan_proto_table : zx279133_lan_proto_table,
	       sizeof(table));
	if (hw_port >= 1 && hw_port <= 5) {
		table[30 / 8][(30 % 8) / 2] |= BIT(1);
		table[33 / 8][(33 % 8) / 2] |= BIT(17);
	}
	ret = zx279133_proto_table_write(eth, hw_port, table);
	if (ret)
		return ret;

	ret = zx279133_spa_indirect_write(eth, hw_port, 19, attr19);
	if (ret)
		return ret;
	if (hw_port == 5) {
		ret = zx279133_proto_table_write(eth,
						 ZX279133_LAN_COMPANION_PORT,
						 table);
		if (ret)
			return ret;
		zx279133_spa_indirect_write(eth, 10, 0, 0x00c0800b);
		zx279133_spa_indirect_write(eth, 10, 1, 0x0000088e);
		zx279133_spa_indirect_write(eth, 10, 10, 0x01f4000c);
		zx279133_spa_indirect_write(eth, 10, 13, 0x00008008);
		zx279133_spa_indirect_write(eth, 10, 17, 0x0e014400);
		zx279133_spa_indirect_write(eth, 10, 18, 0x000001f1);
		zx279133_spa_indirect_write(eth, 10, 19, attr19);
		ret = zx279133_mf_eram_entry_write(eth,
						   ZX279133_LAN_COMPANION_PORT,
						   mf_entry);
		if (ret)
			return ret;
		ret = zx279133_smmu0_write(eth,
					   (ZX279133_PORT_TYPE_ERAM_BASE_BLOCK +
					    ZX279133_LAN_COMPANION_PORT) << 7,
					   sdt6_entry, ARRAY_SIZE(sdt6_entry),
					   ZX279133_SMMU0_CMD_WRITE);
		if (ret)
			return ret;
	} else if (hw_port == 0) {
		zx279133_spa_indirect_write(eth, 14, 19, attr19);
	}

	ret = zx279133_mf_eram_entry_write(eth, hw_port, mf_entry);
	if (ret)
		return ret;

	return zx279133_smmu0_write(eth,
				    (ZX279133_PORT_TYPE_ERAM_BASE_BLOCK +
				     hw_port) << 7,
				    sdt6_entry, ARRAY_SIZE(sdt6_entry),
				    ZX279133_SMMU0_CMD_WRITE);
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
	ret = zx279133_spa_indirect_write(eth, 10, 13, 0x00008008);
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
	ret = zx279133_spa_indirect_write(eth, 5, 13, 0x00650650);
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
	bool wan = (hw_port == 0 || hw_port == 6);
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
	ret = zx279133_spa_indirect_write(eth, hw_port, 13, 0x00008008);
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

	return zx279133_spa_pkt_type_runtime(eth);
}

int zx279133_sg351_ports_bringup(struct zx279133_eth *eth)
{
	int ret;

	/* Initialize Port 0 (PON ingress), Port 1..5 (GE/2.5G), and Port 6 (PON WAN) */
	ret = zx279133_direct_port_bringup(eth, 0);
	if (ret)
		return ret;
	if (READ_ONCE(eth->phys_ports[3].ndev)) {
		ret = zx279133_direct_port_bringup(eth, 1);
		if (ret)
			return ret;
	}
	ret = zx279133_direct_port_bringup(eth, 2);
	if (ret)
		return ret;
	ret = zx279133_direct_port_bringup(eth, 3);
	if (ret)
		return ret;
	ret = zx279133_direct_port_bringup(eth, 4);
	if (ret)
		return ret;
	ret = zx279133_direct_port_bringup(eth, 5);
	if (ret)
		return ret;
	ret = zx279133_direct_port_bringup(eth, 6);
	if (ret)
		return ret;

	writel(readl(eth->base + ZX279133_SPA_IPV6_CRC_MODE) &
	       ~(GENMASK(11, 6) | BIT(27)),
	       eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	writel((readl(eth->base + 0x10) &
		~(0x107U | BIT(3) | ZX279133_GLB_OAM_MASK)) |
	       ZX279133_GLB_OAM_SG351_VALUE,
	       eth->base + 0x10);
	return 0;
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
	u32 agclk = (readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) >> 1) & 1;
	u32 type = (cmd >> 9) & 7;
	u32 status, reg;
	int ret, i;

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) & ~BIT(1),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	ret = readl_poll_timeout_atomic(eth->pps_base + 0x40000, status,
					status & BIT(type), 1, 1000);
	if (!ret) {
		for (i = 0; i < words; i++)
			writel(data[i], eth->pps_base + 0x40040 + 4 * i);
		reg = readl(eth->pps_base + 0x40004);
		writel((cmd & 0xffff) | (reg & ~0xffff),
		       eth->pps_base + 0x40004);
	}

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(1),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	return ret;
}

static int zx279133_se_parser_sdt_write(struct zx279133_eth *eth,
					u32 sdt_no, const u32 *node)
{
	return zx279133_se_parser_write(eth, sdt_no | 0x8000, node, 2);
}

static int zx279133_se_stat_sdt_write(struct zx279133_eth *eth, u32 sdt_no,
				      const u32 *node)
{
	u32 agclk = (readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) >> 2) & 1;
	u32 reg;
	int ret = 0;

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) & ~BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	writel(node[0], eth->pps_base + 0x58808);
	writel(node[1], eth->pps_base + 0x5880c);
	writel((sdt_no & 0xff) | 0x300, eth->pps_base + 0x58804);
	ret = readl_poll_timeout_atomic(eth->pps_base + 0x58818, reg, reg != 0,
					1, 1000);

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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
	u32 agclk = (readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) >> 2) & 1;

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) & ~BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	writel(addr & 0xffffff, eth->pps_base + 0x58004);
	writel(value, eth->pps_base + 0x58008);
	writel(1, eth->pps_base + 0x58000);

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	return 0;
}

static int zx279133_se_plcr_read(struct zx279133_eth *eth, u32 addr,
				 u32 *value)
{
	u32 agclk = (readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) >> 2) & 1;

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) & ~BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	writel((addr & 0xffffff) | 0x80000000, eth->pps_base + 0x58004);
	writel(1, eth->pps_base + 0x58000);
	*value = readl(eth->pps_base + 0x5800c);

	if (agclk)
		writel(readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) | BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	return 0;
}

static int zx279133_se_plcr_init(struct zx279133_eth *eth)
{
	u32 status;
	int ret, i;

	/* 4096-flow policer table, mode 3, base block 40960 from the pool end. */
	ret = zx279133_se_plcr_write(eth, 0x280017, 40960);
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
	u32 eram_base = 12288;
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

		switch (type) {
		case 1:
		case 5:
			bit_len = zx279133_se_sdt_bit_len[a & 7];
			depth = (bit_len * b + 127) >> 7;
			base = eram_base;
			eram_base += depth;
			ret = zx279133_se_sdt_eram_write(eth, sdt_no, depth,
							 base, a);
			if (ret)
				return dev_err_probe(eth->dev, ret,
					"SE ERAM SDT %#x write failed\n",
					sdt_no);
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
		u32 idx;

		for (idx = 0; idx < ARRAY_SIZE(tabs); idx++) {
			u32 node[4] = { tabs[idx].w0, tabs[idx].w1,
					tabs[idx].w2, tabs[idx].w3 };

			ret = zx279133_smmu0_write(eth, tabs[idx].blk << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		for (idx = 0; idx < 16; idx++) {
			u32 node[4] = { 0x10000 << idx, 0, 0, 0 };

			ret = zx279133_smmu0_write(eth,
						   (23026 + 16 + idx) << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		for (idx = 0; idx < 16; idx++) {
			u32 node[4] = { 0, 1 << idx, 0, 0 };

			ret = zx279133_smmu0_write(eth,
						   (23026 + 32 + idx) << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
		for (idx = 0; idx < 4; idx++) {
			u32 node[4] = { 0, 0, 0, 0x82000000 };

			ret = zx279133_smmu0_write(eth,
						   (23026 + 59 + idx) << 7,
						   node, 4,
						   ZX279133_SMMU0_CMD_WRITE);
			if (ret)
				return ret;
		}
	}

	return 0;
}

static void zx279133_se_stat_runtime_prepare(struct zx279133_eth *eth)
{
	u32 agclk = readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG);
	u32 value;

	/* stat_init()'s isCpuType_133() path enables every stat RAM client. */
	if (agclk & BIT(2))
		writel(agclk & ~BIT(2),
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	value = readl(eth->pps_base + ZX279133_SE_STAT_RUNTIME_CFG);
	writel(value | ZX279133_SE_STAT_RUNTIME_MASK,
	       eth->pps_base + ZX279133_SE_STAT_RUNTIME_CFG);

	if (agclk & BIT(2))
		writel(agclk, eth->pps_base + ZX279133_PPU_AGCLK_CFG);

	value = readl(eth->pps_base + ZX279133_SE_PARSER_G988_CFG);
	writel(value | BIT(1), eth->pps_base + ZX279133_SE_PARSER_G988_CFG);
}

static int zx279133_ppu_dup_entry(struct zx279133_eth *eth, u32 index,
				  u32 value)
{
	u32 agclk;
	u32 status;
	int ret;

	agclk = readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG);
	if (agclk & ZX279133_PPU_REORDER_AGCLK)
		writel(agclk & ~ZX279133_PPU_REORDER_AGCLK,
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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
	if (agclk & ZX279133_PPU_REORDER_AGCLK)
		writel(agclk, eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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
	u32 value;
	unsigned int i;
	int ret;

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
	gate = readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG);
	writel(gate & ~ZX279133_PPU_CORE_AGCLK,
	       eth->pps_base + ZX279133_PPU_AGCLK_CFG);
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
	writel((readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG) &
		~ZX279133_PPU_CORE_AGCLK) | (gate & ZX279133_PPU_CORE_AGCLK),
	       eth->pps_base + ZX279133_PPU_AGCLK_CFG);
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

static int zx279133_ppu_rx_hash_prepare(struct zx279133_eth *eth,
					const struct firmware *fw)
{
	const struct zx279133_rx_hash_program *programs = rx_hash_ipv6 ?
		zx279133_rx_hash_ipv6_programs : zx279133_rx_hash_programs;
	unsigned int which, i;
	int ret;

	/* The fingerprinted firmware leaves these ranges outside its loaded code.
	 * Publish and verify all bodies before any hook, before route/RX start.
	 */
	for (which = 0; which < ARRAY_SIZE(zx279133_rx_hash_programs); which++) {
		const struct zx279133_rx_hash_program *p = &programs[which];
		u64 block[4];
		unsigned int j;

		for (i = 0; i < p->count; i += 4) {
			memcpy(block, p->inst + i, sizeof(block));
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
		block[p->hook & 3] = 0x0108000000000520ULL |
				    (u64)(p->hook + 1) << 31 | (u64)p->start << 15;
		ret = zx279133_ppu_hash_write(eth, p->hook & ~3, block);
		if (ret)
			return ret;
	}
	return 0;
}

static int zx279133_ppu_mcode_prepare(struct zx279133_eth *eth)
{
	const struct firmware *fw;
	const u8 *p;
	const u8 *end;
	u32 lo[4], hi[4];
	u32 first, inst_num, tag, value, entry, pkt_type, i;
	u32 agclk, fw_crc, version_major = 0, version_minor = 0;
	bool version_valid = false;
	bool hash;
	int ret;

	WRITE_ONCE(eth->ppu_firmware_crc32, 0);
	WRITE_ONCE(eth->vid_key_active, false);
	eth->ppu_version_valid = false;
	WRITE_ONCE(eth->rx_hash_active, false);
	WRITE_ONCE(eth->rx_hash_ipv6_active, false);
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
	agclk = readl(eth->pps_base + ZX279133_PPU_AGCLK_CFG);
	if (agclk & ZX279133_PPU_CORE_AGCLK)
		writel(agclk & ~ZX279133_PPU_CORE_AGCLK,
		       eth->pps_base + ZX279133_PPU_AGCLK_CFG);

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

	writel((readl(eth->pps_base + ZX279133_PPU_IKEY_AFULL) &
		~ZX279133_PPU_IKEY_AFULL_MASK),
	       eth->pps_base + ZX279133_PPU_IKEY_AFULL);

	p = fw->data + 8 * inst_num - 624;
	for (i = 0; i < 80; i += 4) {
		for (entry = 0; entry < 4; entry++) {
			hi[entry] = get_unaligned_be32(p + 8 * entry);
			lo[entry] = get_unaligned_be32(p + 8 * entry + 4);
		}
		ret = zx279133_ppu_inst_block(eth, 12208 + i, lo, hi);
		if (ret)
			goto out_gate;
		p += 32;
	}

	if (hash) {
		ret = zx279133_ppu_rx_hash_prepare(eth, fw);
		if (ret)
			goto out_gate;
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
	eth->ppu_version_valid = version_valid;
	WRITE_ONCE(eth->rx_hash_active, hash);
	WRITE_ONCE(eth->rx_hash_ipv6_active, hash && rx_hash_ipv6);
	if (hash) {
		eth->rx_hash_loads++;
		dev_info(eth->dev, "guarded %s RX hash installed, generation=%u\n",
			 rx_hash_ipv6 ? "IPv4/IPv6" : "IPv4", eth->rx_hash_loads);
	}

out_gate:
	writel(agclk, eth->pps_base + ZX279133_PPU_AGCLK_CFG);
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
	eth->ppu_mcode_prepared = false;
	WRITE_ONCE(eth->ppu_firmware_crc32, 0);
	WRITE_ONCE(eth->vid_key_active, false);
	WRITE_ONCE(eth->rx_hash_active, false);
	WRITE_ONCE(eth->rx_hash_ipv6_active, false);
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
			zx279133_spa_indirect_write(eth, mem_id, 13, value);
		}
	}
	if (!zx279133_spa_indirect_read(eth, 15, 13, &value)) {
		value = (value & ~GENMASK(23, 0)) | 0x8008;
		zx279133_spa_indirect_write(eth, 15, 13, value);
	}

	for (mem_id = 49; mem_id < 55; mem_id++) {
		if (zx279133_spa_indirect_read(eth, mem_id, 0, &value))
			continue;
		value = (value & ~GENMASK(23, 21)) | 7 << 21;
		zx279133_spa_indirect_write(eth, mem_id, 0, value);
	}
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
	eth->nppu_early_saved[3] = readl(eth->base + ZX279133_ISU_RING_GAP);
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
	writel(eth->nppu_early_saved[3], eth->base + ZX279133_ISU_RING_GAP);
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
	writel((eth->nppu_late_saved[1] & ~ZX279133_GLB_OAM_MASK) |
	       (eth->multi_port_mode ? ZX279133_GLB_OAM_SG351_VALUE :
				       ZX279133_GLB_OAM_VALUE),
	       eth->base + ZX279133_GLB_OAM_EN);
	eth->nppu_late_prepared = true;
}

static void zx279133_nppu_late_restore(struct zx279133_eth *eth)
{
	if (!eth->nppu_late_prepared)
		return;

	writel(eth->nppu_late_saved[0], eth->base + ZX279133_SPA_IPV6_CRC_MODE);
	writel(eth->nppu_late_saved[1], eth->base + ZX279133_GLB_OAM_EN);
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
	/* sipc_set_sch_mode_sw(0): clear the scheduler-mode-switch bit. */
	writel(readl(eth->base + ZX279133_SIPC_CFG) &
	       ~ZX279133_SIPC_SCH_MODE_SW,
	       eth->base + ZX279133_SIPC_CFG);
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
		dev_info(eth->dev, "NP init: SG351 ports bring-up begin\n");
		ret = zx279133_sg351_ports_bringup(eth);
	} else {
		dev_info(eth->dev, "NP init: LAN port bring-up begin\n");
		ret = zx279133_lan_port_bringup(eth);
	}
	if (ret) {
		dev_err(eth->dev, "NP init: LAN port bring-up failed: %d\n", ret);
		goto err_route_off;
	}
	dev_info(eth->dev, "NP init: LAN port bring-up done\n");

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
	return ret;
}

void zx279133_np_restore(struct zx279133_eth *eth)
{
	zx279133_sipc_final_restore(eth);
	zx279133_sdet_restore(eth);
	zx279133_nppu_late_restore(eth);
	zx279133_smct_restore(eth);
	zx279133_nppu_early_restore(eth);
	zx279133_spa_restore(eth);
	zx279133_ppu_cluster_runtime_restore(eth);
	zx279133_ppu_mcode_restore(eth);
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
	u32 base = 12288;
	unsigned int i;

	/* Match se_sdt_create's configured allocation, not an OEM BSS pointer. */
	for (i = 0; i < ARRAY_SIZE(zx279133_core_sdt_info); i++) {
		const u32 *entry = zx279133_core_sdt_info[i];
		u32 bits;

		if (entry[1] != 1 && entry[1] != 5)
			continue;
		bits = zx279133_se_sdt_bit_len[entry[2] & 7];
		if (entry[0] == sdt) {
			if (bits != 128 || index >= entry[3])
				return -EINVAL;
			return zx279133_native_eram_io(eth, base + index,
						       data, write);
		}
		base += DIV_ROUND_UP(bits * entry[3], 128);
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
