// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/math64.h>
#include <linux/device.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/mutex.h>

#include "zx279133.h"

static int zx279133_np_reset_prepare(struct zx279133_eth *eth)
{
	u32 value;
	int ret;

	value = readl(eth->base + ZX279133_SYS_SOFT_RESET);
	value &= ~ZX279133_SYS_SDET_RESET_N;
	writel(value, eth->base + ZX279133_SYS_SOFT_RESET);
	usleep_range(400, 450);

	value &= ~ZX279133_SYS_PON_RESET_N;
	writel(value, eth->base + ZX279133_SYS_SOFT_RESET);
	usleep_range(400, 450);
	value |= ZX279133_SYS_PON_RESET_N;
	writel(value, eth->base + ZX279133_SYS_SOFT_RESET);
	zx279133_gate_refs_reset(eth);

	eth->sipc_saved[0] = readl(eth->base + ZX279133_SIPC_CFG);
	eth->sipc_saved[1] = readl(eth->base + ZX279133_SIPC_RX_GAP);
	eth->np_reset_prepared = true;
	writel((eth->sipc_saved[0] & ~ZX279133_SIPC_RX_SPA_MASK) |
	       ZX279133_SIPC_RX_SPA_VALUE, eth->base + ZX279133_SIPC_CFG);
	writel(ZX279133_SIPC_RX_GAP_VALUE, eth->base + ZX279133_SIPC_RX_GAP);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_GLOBAL_INIT_DONE,
					value,
					(value & ZX279133_GLOBAL_INIT_DONE_MASK) ==
					ZX279133_GLOBAL_INIT_DONE_MASK,
					100, 40000);
	usleep_range(200, 250);
	value = readl(eth->base + ZX279133_SYS_SOFT_RESET);
	writel(value | ZX279133_SYS_SDET_RESET_N,
	       eth->base + ZX279133_SYS_SOFT_RESET);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "NPPT global initialization timed out: %#x\n",
				     value);

	return 0;
}

static void zx279133_np_reset_restore(struct zx279133_eth *eth)
{
	if (!eth->np_reset_prepared)
		return;

	writel(eth->sipc_saved[0], eth->base + ZX279133_SIPC_CFG);
	writel(eth->sipc_saved[1], eth->base + ZX279133_SIPC_RX_GAP);
	eth->np_reset_prepared = false;
}

static const u32 zx279133_greg_offsets[] = {
	ZX279133_GREG_BUFFER_SIZE,
	ZX279133_GREG_BUFFER_USABLE,
	ZX279133_GREG_RED_BUFFER_USABLE,
	0x0034,
	0x0038,
	0x003c,
	0x0040,
	0x004c,
	0x00d0,
	0x00d4,
};

static void zx279133_greg_prepare(struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_greg_offsets); i++)
		eth->greg_saved[i] = readl(eth->base + zx279133_greg_offsets[i]);

	writel(ZX279133_GREG_BUFFER_SIZE_VALUE,
	       eth->base + ZX279133_GREG_BUFFER_SIZE);
	writel(ZX279133_GREG_BUFFER_USABLE_VALUE,
	       eth->base + ZX279133_GREG_BUFFER_USABLE);
	writel(ZX279133_GREG_BUFFER_USABLE_VALUE,
	       eth->base + ZX279133_GREG_RED_BUFFER_USABLE);
	for (i = 3; i < 7; i++)
		writel(eth->greg_saved[i] | ZX279133_GREG_SMAC_RUNT_MASK,
		       eth->base + zx279133_greg_offsets[i]);
	writel(eth->greg_saved[7] | ZX279133_GREG_SMAC6_RUNT_MASK,
	       eth->base + zx279133_greg_offsets[7]);
	for (i = 8; i < ARRAY_SIZE(zx279133_greg_offsets); i++)
		writel(eth->greg_saved[i] | ZX279133_GREG_XMAC_RUNT_MASK,
		       eth->base + zx279133_greg_offsets[i]);
	eth->greg_prepared = true;
}

static void zx279133_greg_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->greg_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_greg_offsets); i++)
		writel(eth->greg_saved[i], eth->base + zx279133_greg_offsets[i]);
	eth->greg_prepared = false;
}

static const u32 zx279133_dma_offsets[] = {
	ZX279133_DMA_AXI_MODE,
	ZX279133_DMA_AXI_RID0,
	ZX279133_DMA_AXI_RID1,
	ZX279133_DMA_AXI_WID,
	ZX279133_DMA_RDSE_GAP,
};

static void zx279133_dma_prepare(struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_dma_offsets); i++)
		eth->dma_saved[i] = readl(eth->base + zx279133_dma_offsets[i]);

	writel(eth->dma_saved[0] & ~ZX279133_DMA_AXI_MODE_BIT,
	       eth->base + ZX279133_DMA_AXI_MODE);
	writel(0x000c0b0a, eth->base + ZX279133_DMA_AXI_RID0);
	writel(0x000f0e0d, eth->base + ZX279133_DMA_AXI_RID1);
	writel(0x000e0c0b, eth->base + ZX279133_DMA_AXI_WID);
	writel((eth->dma_saved[4] & ~ZX279133_DMA_RDSE_GAP_MASK) |
	       FIELD_PREP(ZX279133_DMA_RDSE_GAP_MASK, 8),
	       eth->base + ZX279133_DMA_RDSE_GAP);
	eth->dma_prepared = true;
}

static void zx279133_dma_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->dma_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_dma_offsets); i++)
		writel(eth->dma_saved[i], eth->base + zx279133_dma_offsets[i]);
	eth->dma_prepared = false;
}

static const u32 zx279133_bmu_offsets[] = {
	ZX279133_BMU_ENABLE,
	ZX279133_BMU_BPPI_THRESH,
	ZX279133_BMU_BPO_THRESH,
	ZX279133_BMU_BPPE_BASE,
	ZX279133_BMU_JUMBO_BPPE_BASE,
	ZX279133_BMU_DESC_BASE,
	ZX279133_BMU_NORMAL_BASE,
	ZX279133_BMU_JUMBO_BASE,
	ZX279133_BMU_BUFFER_SIZE,
	ZX279133_BMU_NORMAL_CFG,
	ZX279133_BMU_JUMBO_CFG,
	ZX279133_BMU_NORMAL_INDEX_MAX,
	ZX279133_BMU_JUMBO_INDEX_MAX,
	ZX279133_BMU_NORMAL_RLS_CFG,
	ZX279133_BMU_JUMBO_RLS_CFG,
	ZX279133_BMU_NORMAL_COUNT_REG,
	ZX279133_BMU_JUMBO_COUNT_REG,
	ZX279133_BMU_USABLE_SIZE,
};
static_assert(ARRAY_SIZE(zx279133_bmu_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->bmu_saved));

static void zx279133_bmu_prepare(struct zx279133_eth *eth)
{
	u32 normal_count = eth->bmu_normal_count ?: ZX279133_BMU_NORMAL_COUNT;
	phys_addr_t normal_base = eth->bmu_base + ZX279133_BMU_BPPE_SIZE;
	phys_addr_t jumbo_base = normal_base +
		(phys_addr_t)normal_count * ZX279133_BMU_NORMAL_SIZE;
	phys_addr_t desc_base = jumbo_base +
		ZX279133_BMU_JUMBO_COUNT * ZX279133_BMU_JUMBO_SIZE;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_bmu_offsets); i++)
		eth->bmu_saved[i] = readl(eth->base + zx279133_bmu_offsets[i]);

	writel(0, eth->base + ZX279133_BMU_ENABLE);
	for (i = 0; i < normal_count; i++)
		iowrite16be(i, eth->bmu_mem + 2 * i);
	for (i = 0; i < ZX279133_BMU_JUMBO_COUNT; i++)
		iowrite16be(i, eth->bmu_mem + ZX279133_BMU_JUMBO_BPPE_OFFSET +
			    2 * i);
	/* Publish both BPPE tables before enabling the BMU. */
	wmb();

	writel(0x0104c040, eth->base + ZX279133_BMU_BPPI_THRESH);
	writel(0x0104c040, eth->base + ZX279133_BMU_BPO_THRESH);
	writel(lower_32_bits(eth->bmu_base),
	       eth->base + ZX279133_BMU_BPPE_BASE);
	writel(lower_32_bits(eth->bmu_base + ZX279133_BMU_JUMBO_BPPE_OFFSET),
	       eth->base + ZX279133_BMU_JUMBO_BPPE_BASE);
	writel(lower_32_bits(desc_base), eth->base + ZX279133_BMU_DESC_BASE);
	writel(lower_32_bits(normal_base), eth->base + ZX279133_BMU_NORMAL_BASE);
	writel(lower_32_bits(jumbo_base), eth->base + ZX279133_BMU_JUMBO_BASE);
	writel(ZX279133_BMU_NORMAL_SIZE |
	       ZX279133_BMU_JUMBO_SIZE << 16,
	       eth->base + ZX279133_BMU_BUFFER_SIZE);
	writel(normal_count << 16,
	       eth->base + ZX279133_BMU_NORMAL_CFG);
	writel(ZX279133_BMU_JUMBO_COUNT << 16,
	       eth->base + ZX279133_BMU_JUMBO_CFG);
	writel((normal_count >> 5) - 1,
	       eth->base + ZX279133_BMU_NORMAL_INDEX_MAX);
	writel((ZX279133_BMU_JUMBO_COUNT >> 5) - 1,
	       eth->base + ZX279133_BMU_JUMBO_INDEX_MAX);
	writel(normal_count << 16,
	       eth->base + ZX279133_BMU_NORMAL_RLS_CFG);
	writel(ZX279133_BMU_JUMBO_COUNT << 16,
	       eth->base + ZX279133_BMU_JUMBO_RLS_CFG);
	writel(normal_count,
	       eth->base + ZX279133_BMU_NORMAL_COUNT_REG);
	writel(ZX279133_BMU_JUMBO_COUNT,
	       eth->base + ZX279133_BMU_JUMBO_COUNT_REG);
	writel(ZX279133_GREG_BUFFER_USABLE_VALUE,
	       eth->base + ZX279133_BMU_USABLE_SIZE);
	writel(1, eth->base + ZX279133_BMU_ENABLE);
	/*
	 * ZX279132 BMU_BPPI_THRESH (0x3c004) has 8-bit [7:0]/[15:8] fields
	 * (vs 9-bit on ZX279133); vendor tm_bmu_init keeps 0x0104c040 and
	 * never writes 0x01058080 (which collapses low==high==0x80 and sets
	 * reserved BIT(16)).
	 */
	if (!eth->is_zx279132)
		writel(0x01058080, eth->base + ZX279133_BMU_BPPI_THRESH);
	eth->bmu_prepared = true;
}

static void zx279133_bmu_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->bmu_prepared)
		return;

	writel(0, eth->base + ZX279133_BMU_ENABLE);
	for (i = 1; i < ARRAY_SIZE(zx279133_bmu_offsets); i++)
		writel(eth->bmu_saved[i], eth->base + zx279133_bmu_offsets[i]);
	writel(eth->bmu_saved[0], eth->base + ZX279133_BMU_ENABLE);
	eth->bmu_prepared = false;
}

static const u32 zx279133_qmg_offsets[] = {
	ZX279133_QMG_WOE_RED_WATERMARK,
	ZX279133_QMG_WATERMARK,
	ZX279133_QMG_DESC_OUT,
	ZX279133_QMG_WOE_OUT,
	ZX279133_QMG_DESC_IN,
	ZX279133_QMG_VR_GAP,
	ZX279133_QMG_RAM_REQ,
};

static int zx279133_qmg_prepare(struct zx279133_eth *eth)
{
	u32 ram_mask = eth->is_zx279132 ?
		       ZX279132_QMG_RAM_MASK : ZX279133_QMG_RAM_MASK;
	u32 woe_red_wm = eth->is_zx279132 ? 0x4e00 :
			 (eth->woe_ext_desc_32b ? 0x3e00 : 0x5e00);
	u32 wm_hi = eth->is_zx279132 ? 0x4800 :
		    (eth->woe_ext_desc_32b ? 0x4bb8 : 0x2bb8);
	u32 wm_lo = eth->is_zx279132 ? 0x4e00 :
		    (eth->woe_ext_desc_32b ? 0x4fa0 : 0x2fa0);
	u32 desc_out = eth->is_zx279132 ? 0x3000 :
		       (eth->woe_ext_desc_32b ? 0x3e00 : 0x4e00);
	u32 woe_out = eth->woe_ext_desc_32b ? 0 : 0x0fa0;
	u32 desc_in_hi = eth->woe_ext_desc_32b ? 0x5000 : 0x4000;
	u32 desc_in_lo = (eth->is_zx279132 || eth->woe_ext_desc_32b) ?
			 0x5000 : 0x3000;
	u32 value;
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(zx279133_qmg_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279133_qmg_offsets[i] == ZX279133_QMG_WOE_OUT) {
			eth->qmg_saved[i] = 0;
			continue;
		}
		eth->qmg_saved[i] = readl(eth->base + zx279133_qmg_offsets[i]);
	}
	eth->qmg_prepared = true;

	writel((eth->qmg_saved[0] & ~ZX279133_QMG_HIGH16_MASK) |
	       FIELD_PREP(ZX279133_QMG_HIGH16_MASK, woe_red_wm),
	       eth->base + ZX279133_QMG_WOE_RED_WATERMARK);
	writel(FIELD_PREP(ZX279133_QMG_HIGH16_MASK, wm_hi) |
	       FIELD_PREP(ZX279133_QMG_LOW16_MASK, wm_lo),
	       eth->base + ZX279133_QMG_WATERMARK);
	writel((eth->qmg_saved[2] &
		~(ZX279133_QMG_ENABLE_BIT | ZX279133_QMG_LOW16_MASK)) |
	       ZX279133_QMG_ENABLE_BIT |
	       FIELD_PREP(ZX279133_QMG_LOW16_MASK, desc_out),
	       eth->base + ZX279133_QMG_DESC_OUT);
	if (!eth->is_zx279132)
		writel((eth->qmg_saved[3] &
			~(ZX279133_QMG_ENABLE_BIT | ZX279133_QMG_LOW16_MASK)) |
		       ZX279133_QMG_ENABLE_BIT |
		       FIELD_PREP(ZX279133_QMG_LOW16_MASK, woe_out),
		       eth->base + ZX279133_QMG_WOE_OUT);
	writel(FIELD_PREP(ZX279133_QMG_HIGH16_MASK, desc_in_hi) |
	       FIELD_PREP(ZX279133_QMG_LOW16_MASK, desc_in_lo),
	       eth->base + ZX279133_QMG_DESC_IN);
	writel(FIELD_PREP(ZX279133_QMG_VR_TOTAL_MASK, 70) |
	       FIELD_PREP(ZX279133_QMG_VR_UP_MASK, 20) |
	       FIELD_PREP(ZX279133_QMG_VR_DOWN_MASK, 50),
	       eth->base + ZX279133_QMG_VR_GAP);
	writel((eth->qmg_saved[6] & ~ram_mask) | ram_mask,
	       eth->base + ZX279133_QMG_RAM_REQ);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_QMG_RAM_DONE,
					value,
					(value & ram_mask) == ram_mask,
					1, 1000);
	if (ret)
		dev_err(eth->dev, "QMG RAM initialization timed out: %#x\n",
			value);

	return ret;
}

static void zx279133_qmg_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->qmg_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_qmg_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279133_qmg_offsets[i] == ZX279133_QMG_WOE_OUT)
			continue;
		writel(eth->qmg_saved[i], eth->base + zx279133_qmg_offsets[i]);
	}
	eth->qmg_prepared = false;
}

static void zx279133_sopc_prepare(struct zx279133_eth *eth)
{
	eth->sopc_saved[0] = readl(eth->base + ZX279133_SOPC_CRC_PADDING);
	if (!eth->is_zx279132)
		eth->sopc_saved[1] = readl(eth->base + ZX279133_SOPC_FIFO_THRESHOLD);

	writel(eth->sopc_saved[0] & ~ZX279133_SOPC_CRC_PADDING_MASK,
	       eth->base + ZX279133_SOPC_CRC_PADDING);
	if (!eth->is_zx279132)
		writel((eth->sopc_saved[1] & ~ZX279133_SOPC_FIFO_THRESHOLD_MASK) |
		       (ZX279133_SOPC_FIFO_THRESHOLD_VALUE &
			ZX279133_SOPC_FIFO_THRESHOLD_MASK),
		       eth->base + ZX279133_SOPC_FIFO_THRESHOLD);
	eth->sopc_prepared = true;
}

static void zx279133_sopc_restore(struct zx279133_eth *eth)
{
	if (!eth->sopc_prepared)
		return;

	writel(eth->sopc_saved[0], eth->base + ZX279133_SOPC_CRC_PADDING);
	if (!eth->is_zx279132)
		writel(eth->sopc_saved[1], eth->base + ZX279133_SOPC_FIFO_THRESHOLD);
	eth->sopc_prepared = false;
}

static const u32 zx279133_red_offsets[] = {
	ZX279133_RED_CFG,
	ZX279133_RED_IN_SHARE_MAX,
	ZX279133_RED_CPU133_CFG,
	ZX279133_RED_IDM_IN_SHARE_MAX,
	ZX279133_RED_WOE_IN_SHARE_MAX,
	ZX279133_RED_UP_IN_SHARE_MAX,
	ZX279133_RED_DOWN_IN_SHARE_MAX,
	ZX279133_RED_UP_OUT_MAX,
	ZX279133_RED_DOWN_OUT_MAX,
	ZX279133_RED_ALL_OUT_SHARE_MAX,
	ZX279133_RED_WOE_OUT_SHARE_MAX,
	ZX279133_RED_DESC_WATERMARK,
	ZX279133_RED_IDM_DESC_WATERMARK,
};
static_assert(ARRAY_SIZE(zx279133_red_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->red_saved));

static const u32 zx279133_red_np1_offsets[] = {
	ZX279133_RED_NP1_Q0_TH,
	ZX279133_RED_NP1_Q1_TH + 0x00,
	ZX279133_RED_NP1_Q1_TH + 0x04,
	ZX279133_RED_NP1_Q1_TH + 0x08,
	ZX279133_RED_NP1_Q1_TH + 0x0c,
	ZX279133_RED_NP1_Q1_TH + 0x10,
	ZX279133_RED_NP1_DESC_WM + 0x00,
	ZX279133_RED_NP1_DESC_WM + 0x04,
	ZX279133_RED_NP1_DESC_WM + 0x08,
	ZX279133_RED_NP1_DESC_WM + 0x0c,
	ZX279133_RED_NP1_DESC_WM + 0x10,
	ZX279133_RED_NP1_DESC_WM + 0x14,
	ZX279133_RED_NP1_ISU_TH + 0x00,
	ZX279133_RED_NP1_ISU_TH + 0x04,
	ZX279133_RED_NP1_ISU_TH + 0x08,
	ZX279133_RED_NP1_ISU_TH + 0x0c,
	ZX279133_RED_NP1_ISU_TH + 0x10,
	ZX279133_RED_NP1_ISU_TH + 0x14,
};
static_assert(ARRAY_SIZE(zx279133_red_np1_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->red_np1_saved));

/* red_ind_write(): gate the auto-gate, wait idle, command, data words. */
static void zx279133_red_ind_write(struct zx279133_eth *eth, u32 ram_id,
				   u32 addr, const u32 *data, unsigned int count)
{
	u32 gate, val;
	unsigned int i;

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_nppt_gate_get(eth, ZX279133_RED_AUTO_GATE_BIT);

	readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
				  val & ZX279133_RED_IND_DONE_BIT, 1, 1000);

	writel(addr | FIELD_PREP(ZX279133_RED_IND_RAM_ID_MASK, ram_id),
	       eth->base + ZX279133_RED_IND_CMD);
	for (i = count; i > 0; i--)
		writel(data[i - 1],
		       eth->base + ZX279133_RED_IND_DATA + 4 * (i - 1));
	readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
				  val & ZX279133_RED_IND_DONE_BIT, 1, 1000);

	zx279133_nppt_gate_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
}

/*
 * F7005MV3 np.ko red_init (0xdb7b0) + red_np1_config(256, 256) (0x54134):
 * program all 6 NP1 loopback queues (0..5) with Q_TH = 272, DESC_WM = 0x100,
 * and LEFT_ISU_TH = (20 << 16) | 0x100 so IPv6 SDT 0x0d Pass 1 (QID 7 ->
 * RED 399) never deadlocks on cold-reset-zero descriptor watermarks.
 */
static void zx279133_red_np1_prepare(struct zx279133_eth *eth)
{
	unsigned int i, q;

	for (i = 0; i < ARRAY_SIZE(zx279133_red_np1_offsets); i++)
		eth->red_np1_saved[i] =
			readl(eth->base + zx279133_red_np1_offsets[i]);

	writel((eth->red_np1_saved[0] & ~ZX279133_RED_NP1_TH_MASK) |
	       ZX279133_RED_NP1_TH_VALUE,
	       eth->base + ZX279133_RED_NP1_Q0_TH);
	for (q = 1; q < ZX279133_RED_NP1_QUEUE_COUNT; q++)
		writel((eth->red_np1_saved[q] & ~ZX279133_RED_NP1_TH_MASK) |
		       ZX279133_RED_NP1_TH_VALUE,
		       eth->base + ZX279133_RED_NP1_Q1_TH + 4 * (q - 1));
	for (q = 0; q < ZX279133_RED_NP1_QUEUE_COUNT; q++)
		writel((eth->red_np1_saved[6 + q] &
			~ZX279133_RED_NP1_DESC_MASK) |
		       ZX279133_RED_NP1_DESC_VALUE,
		       eth->base + ZX279133_RED_NP1_DESC_WM + 4 * q);
	for (q = 0; q < ZX279133_RED_NP1_QUEUE_COUNT; q++)
		writel((eth->red_np1_saved[12 + q] &
			~(ZX279133_RED_NP1_LEFT_MASK |
			  ZX279133_RED_NP1_TH_MASK)) |
		       FIELD_PREP(ZX279133_RED_NP1_LEFT_MASK,
				  ZX279133_RED_NP1_LEFT_VALUE) |
		       ZX279133_RED_NP1_ISU_VALUE,
		       eth->base + ZX279133_RED_NP1_ISU_TH + 4 * q);
}

static void zx279133_red_np1_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_red_np1_offsets); i++)
		writel(eth->red_np1_saved[i],
		       eth->base + zx279133_red_np1_offsets[i]);
}

/* tm_red_buffer_initial(): 401-queue RED buffer configuration. */
static void zx279133_red_buffer_prepare(struct zx279133_eth *eth)
{
	static const u32 buffer_cfg[4] = {
		0xff803fff, 0x0100ff80, 0x00100200, 0x00000020,
	};
	u32 in_guard;
	u32 in_max;
	u32 out_max;
	u32 word;
	unsigned int q;

	for (q = 0; q < ZX279133_RED_QUEUE_COUNT - 1; q++) {
		in_guard = 0x20;
		in_max = 0x0834;
		out_max = 0x0c00;
		if (q >= 320 && q < 360) {
			in_guard = 0x40;
			in_max = 0x0200;
			out_max = 0x0e00;
		} else if (q >= 360 && q < 376) {
			in_guard = 0x80;
			in_max = 0x0400;
			out_max = 0x0e00;
		} else if (!eth->is_zx279132 && q >= 391 && q <= 396) {
			/*
			 * OEM f7005mv3/np.ko tm_red_buffer_initial @ 0xdb4b8:
			 * outside_qbuf_133 (.rodata+0x107c0) = (0x20, 0x0e00),
			 * inside_qbuf_133  (.rodata+0xf928)  = (0x0,  0x0).
			 * ZX279133 WOE TX queues Q391..396 MUST use zero
			 * internal SRAM (RAM 2 = 0) so bursts stay 100% in the
			 * external DDR BMU pool without exhausting shared SRAM.
			 */
			in_guard = 0;
			in_max = 0;
			out_max = 0x0e00;
		}

		word = 0x20 | (out_max << 12);
		zx279133_red_ind_write(eth, 0, q, &word, 1);
		word = in_guard | (in_max << 14);
		zx279133_red_ind_write(eth, 2, q, &word, 1);
		zx279133_red_ind_write(eth, 4, q, buffer_cfg, 4);
	}

	q = ZX279133_RED_QUEUE_COUNT - 1;
	word = 0x0080 << 12;
	zx279133_red_ind_write(eth, 0, q, &word, 1);
	word = 0x20 | (0x0400 << 14);
	zx279133_red_ind_write(eth, 2, q, &word, 1);
	zx279133_red_ind_write(eth, 4, q, buffer_cfg, 4);
}

static bool zx279132_red_skip_reg(u32 off)
{
	return off == ZX279133_RED_CPU133_CFG ||
	       off == ZX279133_RED_IDM_IN_SHARE_MAX ||
	       off == ZX279133_RED_WOE_IN_SHARE_MAX ||
	       off == ZX279133_RED_WOE_OUT_SHARE_MAX;
}

static void zx279133_red_prepare(struct zx279133_eth *eth)
{
	u32 normal_count = eth->bmu_normal_count ?: ZX279133_BMU_NORMAL_COUNT;
	u32 in_share_max = (normal_count < ZX279133_BMU_ONU_NORMAL_COUNT) ?
			   0x1000 : 0x1400;
	u32 up_in_share_max = (normal_count < ZX279133_BMU_ONU_NORMAL_COUNT) ?
			      0x0e00 : 0x1200;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_red_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279132_red_skip_reg(zx279133_red_offsets[i])) {
			eth->red_saved[i] = 0;
			continue;
		}
		eth->red_saved[i] = readl(eth->base + zx279133_red_offsets[i]);
	}

	if (eth->is_zx279132) {
		/*
		 * G7615 np.ko red_init (0xa2a60): RED_CFG=0x16 (cfg_enable=2 |
		 * share_mode | open_out_en), ALL_SHARE_MAX (0x20050)=0x5800,
		 * CW_IN_SHARE_MAX (0x20068)=0x500 (CPU/IDM + WOE admission),
		 * and 0x20088 = (0x20 << 16) | 0x400 (np1/cw desc watermarks).
		 * Skip CPU133-only 0x2024c/0x20260..74/0x20344..7c.
		 */
		eth->red_132_saved[0] =
			readl(eth->base + ZX279132_RED_ALL_SHARE_MAX);
		eth->red_132_saved[1] =
			readl(eth->base + ZX279132_RED_CW_IN_SHARE_MAX);

		writel((eth->red_saved[0] & ~ZX279132_RED_CFG_MASK) |
		       ZX279132_RED_CFG_VALUE,
		       eth->base + ZX279133_RED_CFG);
		writel((eth->red_132_saved[0] & ~ZX279133_RED_LOW16_MASK) |
		       0x5800U, eth->base + ZX279132_RED_ALL_SHARE_MAX);
		writel((eth->red_saved[1] & ~ZX279133_RED_SHARE14_MASK) |
		       in_share_max, eth->base + ZX279133_RED_IN_SHARE_MAX);
		writel((eth->red_132_saved[1] & ~ZX279133_RED_SHARE14_MASK) |
		       0x500U, eth->base + ZX279132_RED_CW_IN_SHARE_MAX);
		writel((eth->red_saved[5] & ~ZX279133_RED_SHARE14_MASK) |
		       up_in_share_max, eth->base + ZX279133_RED_UP_IN_SHARE_MAX);
		writel((eth->red_saved[6] & ~ZX279133_RED_SHARE14_MASK) | 0x400,
		       eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
		writel((eth->red_saved[7] & ~ZX279133_RED_LOW16_MASK) | 0x1000,
		       eth->base + ZX279133_RED_UP_OUT_MAX);
		writel((eth->red_saved[8] & ~ZX279133_RED_LOW16_MASK) | 0x3000,
		       eth->base + ZX279133_RED_DOWN_OUT_MAX);
		writel((eth->red_saved[9] & ~ZX279133_RED_LOW16_MASK) | 0x4000,
		       eth->base + ZX279133_RED_ALL_OUT_SHARE_MAX);
		writel(0x60002000, eth->base + ZX279133_RED_DESC_WATERMARK);
		writel(0x00200400, eth->base + ZX279133_RED_IDM_DESC_WATERMARK);
		zx279133_red_buffer_prepare(eth);
		eth->red_prepared = true;
		return;
	}

	writel((eth->red_saved[0] & ~ZX279133_RED_CFG_MASK) | 0x7e,
	       eth->base + ZX279133_RED_CFG);
	writel((eth->red_saved[1] & ~ZX279133_RED_SHARE14_MASK) | in_share_max,
	       eth->base + ZX279133_RED_IN_SHARE_MAX);
	writel(0x000a0001, eth->base + ZX279133_RED_CPU133_CFG);
	writel((eth->red_saved[3] & ~ZX279133_RED_SHARE15_MASK) | 0x500,
	       eth->base + ZX279133_RED_IDM_IN_SHARE_MAX);
	writel((eth->red_saved[4] & ~ZX279133_RED_SHARE15_MASK) | 0x500,
	       eth->base + ZX279133_RED_WOE_IN_SHARE_MAX);
	writel((eth->red_saved[5] & ~ZX279133_RED_SHARE14_MASK) |
	       up_in_share_max, eth->base + ZX279133_RED_UP_IN_SHARE_MAX);
	writel((eth->red_saved[6] & ~ZX279133_RED_SHARE14_MASK) | 0x400,
	       eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
	writel((eth->red_saved[7] & ~ZX279133_RED_LOW16_MASK) | 0x1000,
	       eth->base + ZX279133_RED_UP_OUT_MAX);
	writel((eth->red_saved[8] & ~ZX279133_RED_LOW16_MASK) | 0x3000,
	       eth->base + ZX279133_RED_DOWN_OUT_MAX);
	writel((eth->red_saved[9] & ~ZX279133_RED_LOW16_MASK) | 0x4000,
	       eth->base + ZX279133_RED_ALL_OUT_SHARE_MAX);
	writel((eth->red_saved[10] & ~ZX279133_RED_SHARE15_MASK) | 0x3000,
	       eth->base + ZX279133_RED_WOE_OUT_SHARE_MAX);
	writel(0x60002000, eth->base + ZX279133_RED_DESC_WATERMARK);
	writel((eth->red_saved[12] & ~ZX279133_RED_LOW16_MASK) | 0x500,
	       eth->base + ZX279133_RED_IDM_DESC_WATERMARK);
	zx279133_red_np1_prepare(eth);
	zx279133_red_buffer_prepare(eth);
	eth->red_prepared = true;
}

static void zx279133_red_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->red_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_red_offsets); i++) {
		if (eth->is_zx279132 &&
		    zx279132_red_skip_reg(zx279133_red_offsets[i]))
			continue;
		writel(eth->red_saved[i], eth->base + zx279133_red_offsets[i]);
	}
	if (eth->is_zx279132) {
		writel(eth->red_132_saved[0],
		       eth->base + ZX279132_RED_ALL_SHARE_MAX);
		writel(eth->red_132_saved[1],
		       eth->base + ZX279132_RED_CW_IN_SHARE_MAX);
	} else {
		zx279133_red_np1_restore(eth);
	}
	eth->wifi_red_relaxed = false;
	eth->red_prepared = false;
}

static void zx279133_tm_red_set_queue_limits(struct zx279133_eth *eth, u32 q,
					     u32 in_guard, u32 in_max,
					     u32 out_max)
{
	u32 word;

	word = 0x20U | (out_max << 12);
	zx279133_red_ind_write(eth, 0, q, &word, 1);
	word = in_guard | (in_max << 14);
	zx279133_red_ind_write(eth, 2, q, &word, 1);
}

/*
 * Dual-layer TM RED relaxation for hardware WOE burst absorption (eliminates
 * ~6.58% downlink tail drop on 5G 160 MHz bursts):
 *  - ZX279132: relax DN_IN_SHARE_MAX (0x20064), CW_IN_SHARE_MAX (0x20068),
 *    and CW_DESC_WM (0x20088[15:0]) to 0x1000, plus Q377=0x0c00 & Q378=0x1000.
 *  - ZX279133: NEVER touch 0x20068 (absent on 133); relax DN_IN_SHARE_MAX
 *    (0x20064), WOE_IN_SHARE_MAX (0x20348), and IDM_DESC_WM (0x20088=0xffff1000),
 *    and align all 6 WOE TX queues Q391..396 to OEM tm_red_buffer_initial
 *    (outside_qbuf_133 .rodata+0x107c0: out_max=0x0e00=3584, Q393=0x1000;
 *    inside_qbuf_133 .rodata+0xf928: in_guard=0, in_max=0 in RAM 2).
 * Restores exact saved OEM registers and queue thresholds on disable.
 */
int zx279133_tm_woe_red_relax_locked(struct zx279133_eth *eth, bool enable)
{
	u32 q_woe0 = eth->is_zx279132 ? ZTE_TM_RED_Q_WOE0 : ZX133_TM_RED_Q_WOE0;
	u32 q_woe1 = eth->is_zx279132 ? ZTE_TM_RED_Q_WOE1 : ZX133_TM_RED_Q_WOE1;
	u32 r, val;

	lockdep_assert_held(&eth->datapath_lock);
	if (!eth->red_prepared)
		return -ENODEV;

	if (enable) {
		if (eth->wifi_red_relaxed)
			return 0;

		if (eth->is_zx279132) {
			eth->wifi_red_saved[0] =
				readl(eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
			eth->wifi_red_saved[1] =
				readl(eth->base + ZX279132_RED_CW_IN_SHARE_MAX);
			eth->wifi_red_saved[2] =
				readl(eth->base + ZX279133_RED_IDM_DESC_WATERMARK);

			val = (eth->wifi_red_saved[0] & ~ZX279133_RED_SHARE14_MASK) |
			      0x1000U;
			writel(val, eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
			val = (eth->wifi_red_saved[1] & ~ZX279133_RED_SHARE14_MASK) |
			      0x1000U;
			writel(val, eth->base + ZX279132_RED_CW_IN_SHARE_MAX);
			val = (eth->wifi_red_saved[2] & ~ZX279133_RED_LOW16_MASK) |
			      0x1000U;
			writel(val, eth->base + ZX279133_RED_IDM_DESC_WATERMARK);

			zx279133_tm_red_set_queue_limits(eth, q_woe0,
							 0x40U, 0x0c00U, 0x0c00U);
			zx279133_tm_red_set_queue_limits(eth, q_woe1,
							 0x40U, 0x1000U, 0x1000U);
		} else {
			eth->wifi_red_saved[0] =
				readl(eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
			eth->wifi_red_saved[1] =
				readl(eth->base + ZX279133_RED_WOE_IN_SHARE_MAX);
			eth->wifi_red_saved[2] =
				readl(eth->base + ZX279133_RED_IDM_DESC_WATERMARK);

			val = (eth->wifi_red_saved[0] & ~ZX279133_RED_SHARE14_MASK) |
			      0x1000U;
			writel(val, eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
			val = (eth->wifi_red_saved[1] & ~ZX279133_RED_SHARE15_MASK) |
			      0x1000U;
			writel(val, eth->base + ZX279133_RED_WOE_IN_SHARE_MAX);
			/* OEM f7005mv3 woeOtherSetting sets [31:16]=0xffff on 133 */
			val = 0xffff1000U;
			writel(val, eth->base + ZX279133_RED_IDM_DESC_WATERMARK);

			for (r = 0; r < 6U; r++)
				zx279133_tm_red_set_queue_limits(
					eth, ZX133_TM_RED_Q_WOE0 + r,
					0U, 0U, 0x0e00U);
			zx279133_tm_red_set_queue_limits(eth, q_woe1,
							 0U, 0U, 0x1000U);
		}

		eth->wifi_red_relaxed = true;
		return 0;
	}

	if (!eth->wifi_red_relaxed)
		return 0;

	if (eth->is_zx279132) {
		writel(eth->wifi_red_saved[0],
		       eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
		writel(eth->wifi_red_saved[1],
		       eth->base + ZX279132_RED_CW_IN_SHARE_MAX);
		writel(eth->wifi_red_saved[2],
		       eth->base + ZX279133_RED_IDM_DESC_WATERMARK);
		zx279133_tm_red_set_queue_limits(eth, q_woe0,
						 0x20U, 0x0834U, 0x0c00U);
		zx279133_tm_red_set_queue_limits(eth, q_woe1,
						 0x20U, 0x0834U, 0x0c00U);
	} else {
		writel(eth->wifi_red_saved[0],
		       eth->base + ZX279133_RED_DOWN_IN_SHARE_MAX);
		writel(eth->wifi_red_saved[1],
		       eth->base + ZX279133_RED_WOE_IN_SHARE_MAX);
		writel(eth->wifi_red_saved[2],
		       eth->base + ZX279133_RED_IDM_DESC_WATERMARK);
		for (r = 0; r < 6U; r++)
			zx279133_tm_red_set_queue_limits(
				eth, ZX133_TM_RED_Q_WOE0 + r,
				0U, 0U, 0x0e00U);
	}

	eth->wifi_red_relaxed = false;
	return 0;
}

void zx279133_tm_woe_red_stats(struct zx279133_eth *eth, u32 woe_id,
			       u32 *enq, u32 *prob, u32 *pass, u32 *tail)
{
	if (!eth || !eth->red_prepared || woe_id > 1U) {
		*enq = 0;
		*prob = 0;
		*pass = 0;
		*tail = 0;
		return;
	}

	if (woe_id == 0U) {
		*enq = readl(eth->base + ZX132_TM_RED_WOE0_ENQ);
		*prob = readl(eth->base + ZX132_TM_RED_WOE0_PROB);
		*pass = readl(eth->base + ZX132_TM_RED_WOE0_PASS);
		*tail = readl(eth->base + ZX132_TM_RED_WOE0_TAIL);
	} else if (eth->is_zx279132) {
		*enq = readl(eth->base + ZX132_TM_RED_WOE1_ENQ);
		*prob = readl(eth->base + ZX132_TM_RED_WOE1_PROB);
		*pass = readl(eth->base + ZX132_TM_RED_WOE1_PASS);
		*tail = readl(eth->base + ZX132_TM_RED_WOE1_TAIL);
	} else {
		/* ZX279133 Band 1 uses WOE ring 2 (Q393): 0x20380/90/a0/b0 */
		*enq = readl(eth->base + ZX133_TM_RED_WOE1_ENQ);
		*prob = readl(eth->base + ZX133_TM_RED_WOE1_PROB);
		*pass = readl(eth->base + ZX133_TM_RED_WOE1_PASS);
		*tail = readl(eth->base + ZX133_TM_RED_WOE1_TAIL);
	}
}

static const u32 zx279133_ssch_offsets[] = {
	ZX279133_SSCH_CFG,
	ZX279133_SSCH_SPEND_BYTE,
	ZX279133_SSCH_FILL_TIME,
	ZX279133_SSCH_AGING_TIME,
	ZX279133_SSCH_MODE0,
	ZX279133_SSCH_MODE1,
	ZX279133_SSCH_QUEUE_ENABLE0,
	ZX279133_SSCH_QUEUE_ENABLE1,
};

/*
 * OEM np.ko:ssch_ind_write (0x5ae14): command precedes data (poll 0x2c018
 * BIT(0) -> write 0x2c014 -> poll 0x2c018 BIT(0) -> write 0x2c01c), serialized
 * under np_ind_lock with 0x00b8 BIT(6) scheduler auto-gate cleared.
 */
static int zx279133_ssch_ind_write_locked(struct zx279133_eth *eth, u8 ram,
					  u8 index, u32 val)
{
	u32 cmd, status;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_SSCH_IND_DONE,
					status,
					status & ZX279133_SSCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		return ret;

	cmd = (readl(eth->base + ZX279133_SSCH_IND_CMD) &
	       ~ZX279133_SSCH_IND_CMD_MASK) |
	      ((u32)(ram & 0xfU) << 22) | (index & 0x7fU);
	writel(cmd, eth->base + ZX279133_SSCH_IND_CMD);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_SSCH_IND_DONE,
					status,
					status & ZX279133_SSCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		return ret;

	writel(val, eth->base + ZX279133_SSCH_IND_DATA);
	return 0;
}

static_assert(ARRAY_SIZE(zx279133_ssch_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->ssch_saved));

u32 zx279133_ssch_companion_fill(struct zx279133_eth *eth)
{
	u64 clock = 0;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(eth->clocks); i++)
		if (eth->clocks[i].id && !strcmp(eth->clocks[i].id, "woe1-wclk"))
			clock = clk_get_rate(eth->clocks[i].clk);
	if (!clock)
		return 0x1fffffffU;
	clock = div64_u64(clock * 768ULL, 1000ULL);
	if (!clock)
		return 0x1fffffffU;
	/* Pace 10GBASE-R XMAC0 companion uplink to 2.2 Gb/s for 2.5G RJ45 PHY */
	return (u32)min_t(u64, DIV_ROUND_UP_ULL(2200000ULL * 32000ULL * 1025ULL, clock),
			  0x1fffffffULL);
}

static int zx279133_ssch_prepare(struct zx279133_eth *eth)
{
	u32 comp_fill = eth->zx201_tagging ?
			zx279133_ssch_companion_fill(eth) : 0x1fffffffU;
	unsigned int i;
	u32 gate;
	int ret = 0;

	for (i = 0; i < ARRAY_SIZE(zx279133_ssch_offsets); i++)
		eth->ssch_saved[i] = readl(eth->base + zx279133_ssch_offsets[i]);
	eth->ssch_prepared = true;

	/*
	 * SoC-level cold-start initialization across all boards (SR1010,
	 * SR1010 Max, and PON ONUs) without relying on U-Boot residuals:
	 *  - Quiesce global shaper BIT(0)=0 and clear all per-port/per-queue
	 *    shapers (0x2c000 BIT(11:2)=0, 0x2c060=0, 0x2c064=0) while loading
	 *    indirect RAMs, with SP mode cleared (MODE0=0, MODE1=0 = pure DWRR).
	 *  - Program MTU-safe uniform 0x1000 (4096 B >= 1536 B) DWRR quantum
	 *    across all physical UNI/WAN queues Q0..Q63 (ports 0..7), while
	 *    preserving OEM 0x100 on Port 8 (Q64..71 = RED 384..391 CPU RX).
	 */
	writel((eth->ssch_saved[0] & ~ZX279133_SSCH_FLAT_CFG_MASK) | 0x3002U,
	       eth->base + ZX279133_SSCH_CFG);
	writel(0, eth->base + ZX279133_SSCH_MODE0);
	writel(0, eth->base + ZX279133_SSCH_MODE1);
	writel(0, eth->base + ZX279133_SSCH_QUEUE_ENABLE0);
	writel(0, eth->base + ZX279133_SSCH_QUEUE_ENABLE1);

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_nppt_gate_get(eth, ZX279133_SCH_AUTO_GATE_BIT);

	for (i = 0; i < ZX279133_SSCH_QUEUE_COUNT; i++) {
		u32 ssch_q_weight = (i < 64U) ? 0x1000U : 0x100U;

		ret = zx279133_ssch_ind_write_locked(eth, 0, i, ssch_q_weight);
		if (ret)
			goto out_gate;
		ret = zx279133_ssch_ind_write_locked(eth, 3, i, 0x1fffffffU);
		if (ret)
			goto out_gate;
		ret = zx279133_ssch_ind_write_locked(eth, 4, i, 0x1fffffU);
		if (ret)
			goto out_gate;
	}
	for (i = 0; i < ZX279133_SSCH_PORT_COUNT; i++) {
		bool pace_comp = eth->zx201_tagging && i == 4U &&
				 comp_fill < 0x1fffffffU;

		ret = zx279133_ssch_ind_write_locked(eth, 1, i,
						     pace_comp ? comp_fill : 0x1fffffffU);
		if (ret)
			goto out_gate;
		ret = zx279133_ssch_ind_write_locked(eth, 2, i,
						     pace_comp ? 2560U : 0x1fffffU);
		if (ret)
			goto out_gate;
	}

out_gate:
	zx279133_nppt_gate_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "SSCH indirect RAM init timed out\n");

	writel((eth->ssch_saved[1] & ~ZX279133_SSCH_SPEND_BYTE_MASK) | 0x814U,
	       eth->base + ZX279133_SSCH_SPEND_BYTE);
	writel((eth->ssch_saved[2] & ~ZX279133_SSCH_FILL_TIME_MASK) | 0x400U,
	       eth->base + ZX279133_SSCH_FILL_TIME);
	writel(250000000, eth->base + ZX279133_SSCH_AGING_TIME);
	writel((eth->ssch_saved[0] & ~ZX279133_SSCH_FLAT_CFG_MASK) |
	       (eth->zx201_tagging ? 0x3043U :
		(zx279133_qos_enabled() ? 0x3003U : 0x3002U)),
	       eth->base + ZX279133_SSCH_CFG);
	return 0;
}

static void zx279133_ssch_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->ssch_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_ssch_offsets); i++)
		writel(eth->ssch_saved[i], eth->base + zx279133_ssch_offsets[i]);
	eth->ssch_prepared = false;
}

static const u32 zx279133_wsch_offsets[] = {
	ZX279133_WSCH_CFG,
	ZX279133_WSCH_SPEND_BYTE,
	ZX279133_WSCH_FILL_TIME,
	ZX279133_WSCH_NP1_FILL(0),
	ZX279133_WSCH_NP1_FILL(1),
	ZX279133_WSCH_NP1_FILL(2),
	ZX279133_WSCH_NP1_FILL(3),
	ZX279133_WSCH_NP1_FILL(4),
	ZX279133_WSCH_NP1_FILL(5),
	ZX279133_WSCH_NP1_MAX(0),
	ZX279133_WSCH_NP1_MAX(1),
	ZX279133_WSCH_NP1_MAX(2),
	ZX279133_WSCH_NP1_MAX(3),
	ZX279133_WSCH_NP1_MAX(4),
	ZX279133_WSCH_NP1_MAX(5),
};
static_assert(ARRAY_SIZE(zx279133_wsch_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->wsch_saved));

/*
 * F7005MV3 np.ko wschRegTable (.data+0xaf50) + tm_wsch_initial (0xdaf34):
 * clear per-queue shaper gates [13:2], set woe/np1 spend_byte = 24 (0x1818),
 * fill_time = 0x400, and open all 6 NP1 loopback queue token buckets to max.
 */
static void zx279133_wsch_prepare(struct zx279133_eth *eth)
{
	unsigned int i, q;

	/* WSCH (0x2c400..0x2c4a4) is a ZX279133-only scheduler block. */
	if (eth->is_zx279132)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_wsch_offsets); i++)
		eth->wsch_saved[i] = readl(eth->base + zx279133_wsch_offsets[i]);

	for (q = 0; q < ZX279133_RED_NP1_QUEUE_COUNT; q++) {
		writel((eth->wsch_saved[3 + q] & ~ZX279133_WSCH_NP1_FILL_MASK) |
		       ZX279133_WSCH_NP1_FILL_MASK,
		       eth->base + ZX279133_WSCH_NP1_FILL(q));
		writel((eth->wsch_saved[9 + q] & ~ZX279133_WSCH_NP1_MAX_MASK) |
		       ZX279133_WSCH_NP1_MAX_MASK,
		       eth->base + ZX279133_WSCH_NP1_MAX(q));
	}
	writel((eth->wsch_saved[1] & ~ZX279133_WSCH_SPEND_BYTE_MASK) |
	       ZX279133_WSCH_SPEND_BYTE_VALUE,
	       eth->base + ZX279133_WSCH_SPEND_BYTE);
	writel((eth->wsch_saved[2] & ~ZX279133_WSCH_FILL_TIME_MASK) | 0x400,
	       eth->base + ZX279133_WSCH_FILL_TIME);
	writel((eth->wsch_saved[0] & ~ZX279133_WSCH_QUEUE_SHARP_MASK) |
	       ZX279133_WSCH_SHARP_ENABLE,
	       eth->base + ZX279133_WSCH_CFG);
	eth->wsch_prepared = true;
}

static void zx279133_wsch_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->wsch_prepared)
		return;

	for (i = 1; i < ARRAY_SIZE(zx279133_wsch_offsets); i++)
		writel(eth->wsch_saved[i], eth->base + zx279133_wsch_offsets[i]);
	writel(eth->wsch_saved[0], eth->base + ZX279133_WSCH_CFG);
	eth->wsch_prepared = false;
}

static void zx279133_woe_sch_prepare(struct zx279133_eth *eth)
{
	eth->woe_sch_saved[0] = readl(eth->base + ZX279133_WOE_SCH_CFG);
	eth->woe_sch_saved[1] = readl(eth->base + ZX279133_WOE_SCH_FILL_TIME);

	writel(eth->woe_sch_saved[0] | ZX279133_WOE_SCH_SHARP_ENABLE,
	       eth->base + ZX279133_WOE_SCH_CFG);
	writel((eth->woe_sch_saved[1] & ~ZX279133_WOE_SCH_FILL_TIME_MASK) |
	       0x400, eth->base + ZX279133_WOE_SCH_FILL_TIME);
	eth->woe_sch_prepared = true;
}

static void zx279133_woe_sch_restore(struct zx279133_eth *eth)
{
	if (!eth->woe_sch_prepared)
		return;

	writel(eth->woe_sch_saved[0], eth->base + ZX279133_WOE_SCH_CFG);
	writel(eth->woe_sch_saved[1], eth->base + ZX279133_WOE_SCH_FILL_TIME);
	eth->woe_sch_prepared = false;
}

static const u32 zx279133_usch_offsets[] = {
	ZX279133_USCH_CFG,
	ZX279133_USCH_AGING_TIME,
	ZX279133_USCH_SPEND_BYTE,
	ZX279133_USCH_FILL_TIME,
	ZX279133_USCH_PON_SHARP_FILL,
	ZX279133_USCH_PON_SHARP_MAX,
	ZX279133_USCH_SW_AGE_CFG,
};

/*
 * OEM np.ko:usch_ind_write (0x5ec6c) + usch_set_indirect_rw_cmd (0x5e920):
 * command precedes data (poll 0x28018 BIT(0) -> write 0x28014 -> poll 0x28018
 * BIT(0) -> write 0x2801c), serialized under np_ind_lock with 0x00b8 BIT(6)
 * scheduler auto-gate cleared across the transaction.
 */
static int zx279133_usch_ind_write_locked(struct zx279133_eth *eth, u8 ram,
					  u16 index, u32 val)
{
	u32 cmd, status;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_USCH_IND_DONE,
					status,
					status & ZX279133_USCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		return ret;

	cmd = (readl(eth->base + ZX279133_USCH_IND_CMD) &
	       ~ZX279133_USCH_IND_CMD_MASK) |
	      ((u32)(ram & 0xfU) << 22) | (index & 0x1ffU);
	writel(cmd, eth->base + ZX279133_USCH_IND_CMD);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_USCH_IND_DONE,
					status,
					status & ZX279133_USCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		return ret;

	writel(val, eth->base + ZX279133_USCH_IND_DATA);
	return 0;
}

static_assert(ARRAY_SIZE(zx279133_usch_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->usch_saved));

static int zx279133_usch_prepare(struct zx279133_eth *eth)
{
	unsigned int i, tcont, q;
	u32 gate;
	int ret = 0;

	for (i = 0; i < ARRAY_SIZE(zx279133_usch_offsets); i++)
		eth->usch_saved[i] = readl(eth->base + zx279133_usch_offsets[i]);
	for (tcont = 0; tcont < ZX279133_USCH_TCONT_COUNT; tcont++)
		eth->usch_mount_saved[tcont] =
			readl(eth->base + ZX279133_USCH_QUESCH_MOUNT(tcont));
	eth->usch_prepared = true;

	/*
	 * SoC-level cold-start initialization across all boards (SR1010,
	 * SR1010 Max, and PON ONUs) without relying on U-Boot residuals:
	 *  1. Quiesce USCH_CFG (0x28000) and clear USCH_SW_AGE_CFG (0x28008).
	 *  2. Mount all 8 queues Q0..Q7 onto stage-2 secsch 0 (0x000000ff) at
	 *     0x28340 + 4*tcont for all 40 T-CONTs per OEM switch.ko:sw_qos_init
	 *     (0xb0e0..0xb1a4) + np.ko:usch_set_quesch_mount_tcont_que (0x5f4a8).
	 *  3. Initialize all 10 writable USCH indirect RAMs (RAM 0..3, 5..10)
	 *     and enable DWRR + secsch DWRR + non-drop aging (USCH_CFG = 0x4e,
	 *     all four pon/quesch/tcont/pq shaper bits [7,5,4,0] = 0).
	 */
	writel(eth->usch_saved[0] &
	       ~(ZX279133_USCH_PON_SHARP_EN | ZX279133_USCH_CFG_MASK),
	       eth->base + ZX279133_USCH_CFG);
	writel(eth->usch_saved[6] & ~ZX279133_USCH_SW_AGE_MASK,
	       eth->base + ZX279133_USCH_SW_AGE_CFG);
	for (tcont = 0; tcont < ZX279133_USCH_TCONT_COUNT; tcont++)
		writel(0x000000ffU,
		       eth->base + ZX279133_USCH_QUESCH_MOUNT(tcont));

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_nppt_gate_get(eth, ZX279133_SCH_AUTO_GATE_BIT);

	for (tcont = 0; tcont < ZX279133_USCH_TCONT_COUNT; tcont++) {
		ret = zx279133_usch_ind_write_locked(eth, 0, tcont, 0x00U);
		if (ret)
			goto out_gate;
		ret = zx279133_usch_ind_write_locked(eth, 5, tcont, 0x1fffffU);
		if (ret)
			goto out_gate;
		ret = zx279133_usch_ind_write_locked(eth, 6, tcont, 0x3fffffU);
		if (ret)
			goto out_gate;
		ret = zx279133_usch_ind_write_locked(eth, 7, tcont, 0x00U);
		if (ret)
			goto out_gate;

		for (q = 0; q < 8; q++) {
			u16 qidx = tcont * 8 + q;
			u32 usch_q_weight = (tcont >= 1U) ? 0x1000U : 0x100U;

			ret = zx279133_usch_ind_write_locked(eth, 1, qidx,
							     usch_q_weight);
			if (ret)
				goto out_gate;
			if (tcont < ZX279133_USCH_PQ_SHARP_TCONTS) {
				ret = zx279133_usch_ind_write_locked(
					eth, 2, qidx, 0x1fffffU);
				if (ret)
					goto out_gate;
				ret = zx279133_usch_ind_write_locked(
					eth, 3, qidx, 0x3fffffU);
				if (ret)
					goto out_gate;
			}
		}
	}

	for (i = 0; i < ZX279133_USCH_SECSCH_COUNT; i++) {
		ret = zx279133_usch_ind_write_locked(eth, 8, i, 0x100U);
		if (ret)
			goto out_gate;
		if (i < ZX279133_USCH_QUESCH_SHARP_COUNT) {
			ret = zx279133_usch_ind_write_locked(eth, 9, i,
							     0x1fffffU);
			if (ret)
				goto out_gate;
			ret = zx279133_usch_ind_write_locked(eth, 10, i,
							     0x3fffffU);
			if (ret)
				goto out_gate;
		}
	}

out_gate:
	zx279133_nppt_gate_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "USCH indirect RAM init timed out\n");

	writel((eth->usch_saved[2] & ~ZX279133_USCH_SPEND_BYTE_MASK) | 20U,
	       eth->base + ZX279133_USCH_SPEND_BYTE);
	writel((eth->usch_saved[3] & ~ZX279133_USCH_FILL_TIME_MASK) | 0x400U,
	       eth->base + ZX279133_USCH_FILL_TIME);
	writel((eth->usch_saved[4] & ~ZX279133_USCH_SHARP_FILL_MASK) |
	       0x1fffffU, eth->base + ZX279133_USCH_PON_SHARP_FILL);
	writel((eth->usch_saved[5] & ~ZX279133_USCH_SHARP_MAX_MASK) |
	       0x3fffffU, eth->base + ZX279133_USCH_PON_SHARP_MAX);
	writel(250000000, eth->base + ZX279133_USCH_AGING_TIME);
	writel((eth->usch_saved[0] &
		~(ZX279133_USCH_PON_SHARP_EN | ZX279133_USCH_CFG_MASK)) |
	       ZX279133_USCH_FLAT_CFG_MASK, eth->base + ZX279133_USCH_CFG);
	return 0;
}

static void zx279133_usch_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->usch_prepared)
		return;

	for (i = 0; i < ZX279133_USCH_TCONT_COUNT; i++)
		writel(eth->usch_mount_saved[i],
		       eth->base + ZX279133_USCH_QUESCH_MOUNT(i));
	for (i = 0; i < ARRAY_SIZE(zx279133_usch_offsets); i++)
		writel(eth->usch_saved[i], eth->base + zx279133_usch_offsets[i]);
	eth->usch_prepared = false;
}

static const u32 zx279133_uopc_offsets[] = {
	ZX279133_UOPC_BURST_NUM,
	ZX279133_UOPC_FIFO_DEPTH,
	ZX279133_UOPC_FIFO_ENABLE0,
	ZX279133_UOPC_FIFO_ENABLE1,
	ZX279133_UOPC_FIFO_SELECT0,
	ZX279133_UOPC_FIFO_SELECT1,
	ZX279133_UOPC_FIFO_BASE0,
	ZX279133_UOPC_FIFO_BASE1,
	ZX279133_UOPC_FIFO_BASE2,
	ZX279133_UOPC_FIFO_BASE3,
	ZX279133_UOPC_FIFO_BASE4,
	ZX279133_UOPC_INFO_AFULL_GAP,
	ZX279133_UOPC_PRE_AFULL_GAP0,
	ZX279133_UOPC_PRE_AFULL_GAP1,
	ZX279133_UOPC_GAP_MODE,
};

static int zx279133_uopc_set_tcont_mode(struct zx279133_eth *eth)
{
	u32 value;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_UOPC_TCONT_CMD,
					value,
					!(value & ZX279133_UOPC_TCONT_CMD_BIT),
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "UOPC tcont command remained busy: %#x\n",
				     value);

	/* OEM np.ko:uopc_set_tcont_mode(0) clears mode bits without pulsing BIT(3) */
	writel(value & ~ZX279133_UOPC_TCONT_MODE_MASK,
	       eth->base + ZX279133_UOPC_TCONT_CMD);
	return 0;
}

static int zx279133_uopc_command(struct zx279133_eth *eth)
{
	u32 value;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_UOPC_TCONT_CMD,
					value,
					!(value & ZX279133_UOPC_TCONT_CMD_BIT),
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "UOPC tcont command remained busy: %#x\n",
				     value);

	writel(value | ZX279133_UOPC_TCONT_CMD_BIT,
	       eth->base + ZX279133_UOPC_TCONT_CMD);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_UOPC_TCONT_CMD,
					value,
					!(value & ZX279133_UOPC_TCONT_CMD_BIT),
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "UOPC tcont command timed out: %#x\n",
				     value);

	return 0;
}

/*
 * Apply exact F7005MV3 np.ko:tm_uopc_initial (0xdb06c..0xdb4b4) 160-cell SRAM
 * allocation:
 *  - EPON / 10G-EPON WAN (modes 0/1/4): 8 FIFOs x 20 cells = 160,
 *    FIFO_SELECT0 = 0x0000a954.
 *  - GPON / XG-PON / XGS-PON WAN (modes 6/7/8) or Ethernet UNI WAN:
 *    17 FIFOs (8 + 8*10 + 8*9 = 160), FIFO_SELECT0 = 0xaaa95554.
 *  - PRE_AFULL_GAP0/1 (0x30254/258): OEM checks g_pon_work_mode & 0x500
 *    (10G US: 10G-EPON Sym mode 4 & XGS-PON mode 8) -> 0x00100010; all other
 *    modes (including 10G-EPON Asym mode 1 & 1G-EPON mode 0) -> 0x00110011.
 *  - UOPC_GAP_MODE (0x30064) is programmed BEFORE the single INIT_TCONT_REQ
 *    pulse, followed by UOPC_INFO_AFULL_GAP (0x30250) = 10.
 */
int zx279133_uopc_apply_wan_mode(struct zx279133_eth *eth, bool pon_wan)
{
	u8 pon_mode = READ_ONCE(eth->pon_mode);
	bool is_epon = pon_wan && eth->has_pon_port &&
		       (pon_mode == 0 || pon_mode == 1 || pon_mode == 4);
	bool is_10g_us = pon_wan && eth->has_pon_port &&
			 (pon_mode == 4 || pon_mode == 8);
	u32 pre_gap = is_10g_us ? 0x00100010U : 0x00110011U;
	int ret;

	if (!eth->uopc_prepared)
		return 0;

	if (eth->usch_prepared) {
		u32 live_sharp;

		(void)zx279133_native_usch_sync_tcont0(eth, is_epon);
		mutex_lock(&eth->np_ind_lock);
		live_sharp = readl(eth->base + ZX279133_USCH_CFG) &
			     (ZX279133_USCH_TCONT_SHARP_EN |
			      ZX279133_USCH_PQ_SHARP_EN);
		if (!zx279133_qos_enabled()) {
			if (!READ_ONCE(eth->epon_1g_cap_applied))
				live_sharp &= ~ZX279133_USCH_TCONT_SHARP_EN;
			if (!READ_ONCE(eth->epon_usch_quiesced))
				live_sharp &= ~ZX279133_USCH_PQ_SHARP_EN;
		}
		if (is_epon && READ_ONCE(eth->epon_usch_quiesced))
			live_sharp |= ZX279133_USCH_PQ_SHARP_EN;
		writel((eth->usch_saved[0] &
			~(ZX279133_USCH_PON_SHARP_EN | ZX279133_USCH_CFG_MASK)) |
		       ZX279133_USCH_FLAT_CFG_MASK | live_sharp,
		       eth->base + ZX279133_USCH_CFG);
		mutex_unlock(&eth->np_ind_lock);
	}

	ret = zx279133_uopc_set_tcont_mode(eth);
	if (ret)
		return ret;

	writel(pon_wan ? (eth->uopc_saved[14] | BIT(0)) :
			 (eth->uopc_saved[14] & ~BIT(0)),
	       eth->base + ZX279133_UOPC_GAP_MODE);

	writel(0x06060606U, eth->base + ZX279133_UOPC_BURST_NUM);
	writel(eth->uopc_saved[3] & ~ZX279133_UOPC_LOW8_MASK,
	       eth->base + ZX279133_UOPC_FIFO_ENABLE1);

	if (is_epon) {
		writel(0x08141414U, eth->base + ZX279133_UOPC_FIFO_DEPTH);
		writel(0x000000ffU, eth->base + ZX279133_UOPC_FIFO_ENABLE0);
		writel((eth->uopc_saved[4] & 0xffff0000U) | 0x0000a954U,
		       eth->base + ZX279133_UOPC_FIFO_SELECT0);
		writel(eth->uopc_saved[5] & ~ZX279133_UOPC_LOW2_MASK,
		       eth->base + ZX279133_UOPC_FIFO_SELECT1);
		writel(0x3c281400U, eth->base + ZX279133_UOPC_FIFO_BASE0);
		writel(0x8c786450U, eth->base + ZX279133_UOPC_FIFO_BASE1);
		writel(0x00000000U, eth->base + ZX279133_UOPC_FIFO_BASE2);
		writel(0x00000000U, eth->base + ZX279133_UOPC_FIFO_BASE3);
		writel(eth->uopc_saved[10] & ~ZX279133_UOPC_LOW8_MASK,
		       eth->base + ZX279133_UOPC_FIFO_BASE4);
	} else {
		writel(0x08090a08U, eth->base + ZX279133_UOPC_FIFO_DEPTH);
		writel(0x0001ffffU, eth->base + ZX279133_UOPC_FIFO_ENABLE0);
		writel(0xaaa95554U, eth->base + ZX279133_UOPC_FIFO_SELECT0);
		writel((eth->uopc_saved[5] & ~ZX279133_UOPC_LOW2_MASK) | 2U,
		       eth->base + ZX279133_UOPC_FIFO_SELECT1);
		writel(0x1c120800U, eth->base + ZX279133_UOPC_FIFO_BASE0);
		writel(0x443a3026U, eth->base + ZX279133_UOPC_FIFO_BASE1);
		writel(0x6a61584eU, eth->base + ZX279133_UOPC_FIFO_BASE2);
		writel(0x8e857c73U, eth->base + ZX279133_UOPC_FIFO_BASE3);
		writel((eth->uopc_saved[10] & ~ZX279133_UOPC_LOW8_MASK) | 0x97U,
		       eth->base + ZX279133_UOPC_FIFO_BASE4);
	}

	writel((eth->uopc_saved[12] & ~ZX279133_UOPC_PRE_GAP_MASK) |
	       pre_gap, eth->base + ZX279133_UOPC_PRE_AFULL_GAP0);
	writel((eth->uopc_saved[13] & ~ZX279133_UOPC_PRE_GAP_MASK) |
	       pre_gap, eth->base + ZX279133_UOPC_PRE_AFULL_GAP1);

	ret = zx279133_uopc_command(eth);
	if (ret)
		return ret;

	writel((eth->uopc_saved[11] & ~ZX279133_UOPC_INFO_GAP_MASK) | 10U,
	       eth->base + ZX279133_UOPC_INFO_AFULL_GAP);
	return 0;
}
EXPORT_SYMBOL_GPL(zx279133_uopc_apply_wan_mode);

static_assert(ARRAY_SIZE(zx279133_uopc_offsets) ==
	      ARRAY_SIZE(((struct zx279133_eth *)0)->uopc_saved));

static int zx279133_uopc_prepare(struct zx279133_eth *eth)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(zx279133_uopc_offsets); i++)
		eth->uopc_saved[i] = readl(eth->base + zx279133_uopc_offsets[i]);
	eth->uopc_prepared = true;

	return zx279133_uopc_apply_wan_mode(
		eth, eth->multi_port_mode &&
		     zx279133_is_pon_hw_port(eth,
					     zx279133_multi_active_wan_port(eth)));
}

static void zx279133_uopc_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->uopc_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(zx279133_uopc_offsets); i++)
		writel(eth->uopc_saved[i], eth->base + zx279133_uopc_offsets[i]);
	eth->uopc_prepared = false;
}

static int zx279133_se_frontend_prepare(struct zx279133_eth *eth)
{
	u32 value;
	int ret;

	ret = readl_poll_timeout_atomic(eth->pps_base +
					ZX279133_SE_PARSER_RAM_DONE,
					value,
					(value & ZX279133_SE_PARSER_RAM_MASK) ==
					ZX279133_SE_PARSER_RAM_MASK,
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "SE parser RAM initialization timed out: %#x\n",
				     value);

	ret = readl_poll_timeout_atomic(eth->pps_base +
					ZX279133_SE_SMMU0_RAM_DONE,
					value,
					value & ZX279133_SE_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return dev_err_probe(eth->dev, ret,
				     "SE SMMU0 RAM initialization timed out: %#x\n",
				     value);

	eth->se_parser_debug_saved = readl(eth->pps_base +
					 ZX279133_SE_PARSER_DEBUG_CFG);
	eth->se_frontend_prepared = true;
	writel((eth->se_parser_debug_saved & ~ZX279133_SE_PARSER_DEBUG_MASK) | 1,
	       eth->pps_base + ZX279133_SE_PARSER_DEBUG_CFG);

	return 0;
}

static void zx279133_se_frontend_restore(struct zx279133_eth *eth)
{
	if (!eth->se_frontend_prepared)
		return;

	writel(eth->se_parser_debug_saved,
	       eth->pps_base + ZX279133_SE_PARSER_DEBUG_CFG);
	eth->se_frontend_prepared = false;
}

/*
 * SDT14's 512-bit table IDs are in bulk 0.  Configure one 16 MiB, depth-18
 * external hash table; later bulks remain available for independent hashes.
 */
static int zx279133_se_hash_prepare(struct zx279133_eth *eth)
{
	u32 base = (u32)(eth->se_hash_base >> 12);
	u32 crc, bulk;
	unsigned int i;

	if (eth->se_hash_size < ZX279133_SE_HASH_REQUIRED_SIZE)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(eth->se_hash_smmu1_saved); i++)
		eth->se_hash_smmu1_saved[i] = readl(eth->pps_base +
						    ZX279133_SE_SMMU1_HASH_BASE +
						    i * sizeof(u32));
	eth->se_hash_alg_crc_saved = readl(eth->pps_base +
						 ZX279133_SE_ALG_HASH_CRC);
	eth->se_hash_alg_bulk_saved = readl(eth->pps_base +
						  ZX279133_SE_ALG_HASH_BULK);
	eth->se_hash_alg_depth_saved[0] = readl(eth->pps_base +
						       ZX279133_SE_ALG_HASH_DEPTH0);
	eth->se_hash_alg_depth_saved[1] = readl(eth->pps_base +
						       ZX279133_SE_ALG_HASH_DEPTH1);

	memset_io(eth->se_hash_mem, 0, ZX279133_SE_HASH_REQUIRED_SIZE);
	/* Publish the empty hash window before enabling hardware lookups. */
	wmb();

	for (i = 0; i < ARRAY_SIZE(eth->se_hash_smmu1_saved); i++)
		writel(i ? 0 : base,
		       eth->pps_base + ZX279133_SE_SMMU1_HASH_BASE +
		       i * sizeof(u32));

	/* CRC32 0x04c11db7, 512-bit buckets, 2^18 entries in bulk 0. */
	crc = eth->se_hash_alg_crc_saved & ~GENMASK(15, 0);
	/* The register descriptor shifts the eight logical bulk bits by one. */
	bulk = (eth->se_hash_alg_bulk_saved & ~GENMASK(8, 1)) | BIT(1);
	writel(crc, eth->pps_base + ZX279133_SE_ALG_HASH_CRC);
	writel(bulk, eth->pps_base + ZX279133_SE_ALG_HASH_BULK);
	writel(18, eth->pps_base + ZX279133_SE_ALG_HASH_DEPTH0);
	writel(0, eth->pps_base + ZX279133_SE_ALG_HASH_DEPTH1);
	eth->se_hash_prepared = true;

	return 0;
}

static void zx279133_se_hash_restore(struct zx279133_eth *eth)
{
	unsigned int i;

	if (!eth->se_hash_prepared)
		return;

	for (i = 0; i < ARRAY_SIZE(eth->se_hash_smmu1_saved); i++)
		writel(eth->se_hash_smmu1_saved[i], eth->pps_base +
		       ZX279133_SE_SMMU1_HASH_BASE + i * sizeof(u32));
	writel(eth->se_hash_alg_crc_saved, eth->pps_base +
	       ZX279133_SE_ALG_HASH_CRC);
	writel(eth->se_hash_alg_bulk_saved, eth->pps_base +
	       ZX279133_SE_ALG_HASH_BULK);
	writel(eth->se_hash_alg_depth_saved[0], eth->pps_base +
	       ZX279133_SE_ALG_HASH_DEPTH0);
	writel(eth->se_hash_alg_depth_saved[1], eth->pps_base +
	       ZX279133_SE_ALG_HASH_DEPTH1);
	memset(eth->se_hash_id_map, 0, sizeof(eth->se_hash_id_map));
	eth->se_multi_idx_map = 0;
	eth->se_age_done = false;
	eth->se_hash_prepared = false;
}

int zx279133_tm_prepare(struct zx279133_eth *eth)
{
	int ret;

	ret = zx279133_np_reset_prepare(eth);
	if (ret)
		goto err_np_reset_restore;
	zx279133_greg_prepare(eth);
	zx279133_dma_prepare(eth);
	zx279133_bmu_prepare(eth);
	ret = zx279133_qmg_prepare(eth);
	if (ret)
		goto err_qmg_restore;
	zx279133_sopc_prepare(eth);
	zx279133_red_prepare(eth);
	ret = zx279133_ssch_prepare(eth);
	if (ret)
		goto err_ssch_restore;
	zx279133_wsch_prepare(eth);
	zx279133_woe_sch_prepare(eth);
	ret = zx279133_usch_prepare(eth);
	if (ret)
		goto err_usch_restore;
	ret = zx279133_uopc_prepare(eth);
	if (ret)
		goto err_uopc_restore;
	ret = zx279133_se_frontend_prepare(eth);
	if (ret)
		goto err_se_frontend_restore;
	ret = zx279133_se_hash_prepare(eth);
	if (ret)
		goto err_se_hash_restore;

	return 0;

err_se_hash_restore:
	zx279133_se_frontend_restore(eth);
err_se_frontend_restore:
	zx279133_uopc_restore(eth);
err_uopc_restore:
err_usch_restore:
	zx279133_usch_restore(eth);
	zx279133_woe_sch_restore(eth);
	zx279133_wsch_restore(eth);
err_ssch_restore:
	zx279133_ssch_restore(eth);
	zx279133_red_restore(eth);
	zx279133_sopc_restore(eth);
err_qmg_restore:
	zx279133_qmg_restore(eth);
	zx279133_bmu_restore(eth);
	zx279133_dma_restore(eth);
	zx279133_greg_restore(eth);
err_np_reset_restore:
	zx279133_np_reset_restore(eth);
	return ret;
}

void zx279133_tm_restore(struct zx279133_eth *eth)
{
	zx279133_se_hash_restore(eth);
	zx279133_se_frontend_restore(eth);
	zx279133_uopc_restore(eth);
	zx279133_usch_restore(eth);
	zx279133_woe_sch_restore(eth);
	zx279133_wsch_restore(eth);
	zx279133_ssch_restore(eth);
	zx279133_red_restore(eth);
	zx279133_sopc_restore(eth);
	zx279133_qmg_restore(eth);
	zx279133_bmu_restore(eth);
	zx279133_dma_restore(eth);
	zx279133_greg_restore(eth);
	zx279133_np_reset_restore(eth);
}
