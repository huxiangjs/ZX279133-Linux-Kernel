// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279132 / ZX279133 Hardware Wi-Fi Offload Engine (WOE) Backend
 *
 * Supports both silicon generations from a single unified driver:
 *  - ZX279132 (G7615): Dual independent WOE engines at +0x00000 (WOE0, Band 0)
 *    and +0x40000 (WOE1, Band 1), per-engine TX/RX IRQs, LE TX_BUF/TX_TOK rings.
 *  - ZX279133 (F7615UV3b / G7615AV5 / G7615V2 / SK-D849N): Unified multi-ring
 *    WOE at +0x4000 (Band 0 -> ring 0, Band 1 -> ring 2), shared TX/RX IRQs,
 *    IDM BE32 TX_BUF_RING + WOE BE16 TX_TOK_RING + 8B non-PAO TKPLA_RING.
 *
 * 32 MiB woe_ddr (0x93000000..0x95000000) partition:
 *  - [0x0000000 .. 0x0900000) (9 MiB):  WOE0 / Band 0 rings (1M) + TX buf pool (8M)
 *  - [0x0900000 .. 0x1200000) (9 MiB):  WOE1 / Band 1 rings (1M) + TX buf pool (8M)
 *  - [0x1200000 .. 0x1240000) (256K):   Shared 133 TKPLA ring (4096 x 8B)
 *  - [0x1240000 .. 0x2000000) (13.75M): HW BA Reorder DDR (up to 32 x 364 KiB)
 */

#include <linux/bitmap.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_reserved_mem.h>
#include <linux/platform_device.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/zte_woe.h>

#include "zx279133-wifi.h"

/* Unified 32 MiB woe_ddr layout */
#define ZTE_WOE_PER_PORT_DDR_SIZE	0x00900000U /* 9 MiB per band */
#define ZTE_WOE_TKPLA_DDR_OFFSET	0x01200000U /* 256 KiB shared TKPLA */
#define ZTE_WOE_REORDER_DDR_OFFSET	0x01240000U /* 13.75 MiB HW BA Reorder */
#define ZTE_WOE_DYN_DMA_SIZE		SZ_4M

/* Per-band slice offsets inside [0 .. 9 MiB) */
#define ZTE_WOE_TX_BUFRING_OFFSET	0x00000000U /* 4096 x 4B  = 16 KiB */
#define ZTE_WOE_TX_TOKRING_OFFSET	0x00008000U /* 4096 x 2B  =  8 KiB */
#define ZTE_WOE_TX_DMADRING_OFFSET	0x00010000U /* 2048 x 16B = 32 KiB */
#define ZTE_WOE_TX_EXT_DMAD_OFFSET	0x00018000U /* 2048 x 16B = 32 KiB */
#define ZTE_WOE_CPU_DMADRING_OFFSET	0x00020000U /* 1024 x 16B = 16 KiB */
#define ZTE_WOE_RX_FALLBACK_OFFSET	0x00028000U /* 2048 x 16B = 32 KiB */
#define ZTE_WOE_CPU_TXDRING_OFFSET	0x00040000U /* 1024 x 128B = 128 KiB */
#define ZTE_WOE_TX_TXDRING_OFFSET	0x00080000U /* 2048 x 128B = 256 KiB */
#define ZTE_WOE_TX_BUF_POOL_OFFSET	0x00100000U /* 4096 x 2048B = 8 MiB */

#define ZTE_WOE_TX_BUF_SIZE		2048U
#define ZTE_WOE_CPU_RING_DEPTH		1024U
#define ZTE_WOE_CPU_TXD_STRIDE		128U
#define ZTE_WOE_TKPLA_DEPTH		4096U
#define ZTE_WOE_BAND0_TOKEN_START	1024U
#define ZTE_WOE_BAND0_TOKEN_COUNT	2048U /* 1024..3071 (inside Band0 0..4095) */
#define ZTE_WOE_BAND1_TOKEN_START	4096U
#define ZTE_WOE_BAND1_TOKEN_COUNT	4096U /* 4096..8191 (Issue #49 + MT7916 Band1) */
#define ZTE_WOE_MAX_TOKENS_PER_PORT	4096U
#define ZTE_WOE_DEFERRED_FREE_MAX		ZTE_WOE_MAX_TOKENS_PER_PORT
#define ZTE_WOE_RX_SLAB_REJECT_MAX		16U
#define ZTE_WOE_RX_SLAB_SLOT_SHIFT		11U
#define ZTE_WOE_RX_SLAB_CHUNK_SHIFT		18U
#define ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK_SHIFT	7U
#define ZTE_WOE_RX_SLAB_LUT_MAX			8192U
#define ZTE_WOE_RX_SLAB_LUT_NONE		0xffU
#define ZTE_WOE_RX_SLAB_RECYCLE_BATCH_MAX	64U

static_assert(ZTE_WOE_RX_SLAB_SLOT_SIZE == (1U << ZTE_WOE_RX_SLAB_SLOT_SHIFT));
static_assert(ZTE_WOE_RX_SLAB_CHUNK_SIZE == (1U << ZTE_WOE_RX_SLAB_CHUNK_SHIFT));
static_assert(ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK ==
	      (1U << ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK_SHIFT));
static_assert(ZTE_WOE_RX_SLAB_MAX_CHUNKS < ZTE_WOE_RX_SLAB_LUT_NONE);
static_assert(ZTE_WOE_RX_SLAB_MAX_SLOTS < ZTE_WOE_SPSC_RING_SIZE);

#define ZTE_WOE_IRQ_STORM_LIMIT		512U
#define ZTE_WOE_IRQ_HEAL_MS		50U

struct zte_woe_tkpla_entry_8b {
	__le16 token_id;
	u8 buf_cnt;
	u8 rsv;
	__le32 buf_pa;
} __packed;

struct zte_woe_soc_data {
	bool is_zx279132;
	u32 num_ports;
};

struct zte_woe_dev;

/* Direct-mapped coherent RX slab + O(1) lockless-consumer SPSC slot pool */
struct zte_woe_rx_slab {
	u32 chunk_pa[ZTE_WOE_RX_SLAB_MAX_CHUNKS];
	void *chunk_va[ZTE_WOE_RX_SLAB_MAX_CHUNKS];
	u32 *slot_pa;
	u8 *slot_in_pool;
	u8 *chunk_lut;
	u32 lut_base;
	u32 lut_len;
	u32 num_chunks;
	u32 num_slots;
	u32 pa_min;
	u32 pa_max;
	struct zte_woe_spsc_pa_ring free_ring;
	spinlock_t prod_lock;
	bool active;
	atomic64_t pop_cnt;
	atomic64_t recycle_cnt;
	atomic64_t dup_recycle_cnt;
	atomic64_t unknown_pa_cnt;
	atomic64_t empty_cnt;
	atomic_t		need_wakeup;
};

struct zte_woe_port_ctx {
	struct zte_woe_dev *parent;
	u32 woe_id;
	void __iomem *regs;
	phys_addr_t reg_phys;
	phys_addr_t ddr_phys;
	void *ddr_virt;
	size_t ddr_size;
	bool dyn_alloc;
	int tx_irq;
	int rx_irq;
	bool irqs_requested;
	bool initialized;
	bool enabled;
	bool hw_tx_doorbell;
	u32 chip_id;
	u32 bus_type;

	/* Ring geometry & token ranges */
	u32 tx_ring_depth;
	u32 buf_ring_depth;
	u32 tok_ring_depth;
	u32 rx_ring_depth;
	u32 token_start;
	u32 token_count;
	phys_addr_t rx_ring_bound_pa;

	/* Ring pointers (protected by tx_lock) */
	u32 buf_ring_wr;
	u32 tok_ring_wr;
	u32 cpu_txd_wr;
	u32 cpu_txd_rd;
	u32 cpu_dmad_wr;
	u32 cpu_dmad_ready_wr;
	u32 cpu_dmad_rd;
	u32 tx_dmad_rd;
	u32 woe_txd_rd;
	u32 last_notified_wr;
	u32 last_txd_rd;

	/* 132 FIFO rotating token->PA map / 133 TKPLA token->PA dict */
	u32 *token_pa_map;
	u8 *token_pa_valid;
	u32 token_map_buf_idx;

	/* 133 TKPLA race deferral queue (never return token before PA freed) */
	u16 *deferred_free_tok;
	u16 deferred_free_cnt;

	/* Serializes TX token free, hw_didx sync, CPU-DMAD lockstep & SER */
	spinlock_t tx_lock;

	/* Optional registered Wi-Fi driver callbacks */
	const struct zte_woe_wifi_ops *wifi_ops;
	void *wifi_priv;

	/* Softirq RX buffer recycle (avoids HardIRQ page_pool/page_frag free) */
	struct tasklet_struct rx_recycle_tasklet;

	/* Shared direct-mapped coherent RX slab + SPSC pool (Phase B) */
	struct zte_woe_rx_slab rx_slab;

	/* IRQ telemetry and storm self-heal circuit-breaker */
	atomic64_t tx_irq_count;
	atomic64_t rx_irq_count;
	atomic64_t tx_free_batches;
	atomic64_t tx_o1_advances;
	atomic64_t cpu_dmad_busy;
	atomic64_t irq_storm_heals;
	atomic64_t tx_tkpla_deferred;
	u32 consec_empty_tx_irqs;
	u32 consec_empty_rx_irqs;
	bool tx_irq_throttled;
	bool rx_irq_throttled;
	bool tx_irq_disabled;
	bool rx_irq_disabled;
	struct delayed_work irq_heal_work;
};

struct zte_woe_dev {
	struct device *dev;
	const struct zte_woe_soc_data *soc;
	void __iomem *base;
	phys_addr_t reg_phys;
	size_t reg_size;
	phys_addr_t ddr_phys;
	size_t ddr_size;
	void *ddr_virt;
	bool has_reserved_ddr;

	/* ZX279133 shared IRQ, shared RMW reg lock & global TKPLA state */
	int shared_tx_irq;
	int shared_rx_irq;
	u32 shared_irq_users;
	bool fmt_133_programmed;
	bool tkpla_initialized;
	spinlock_t tkpla_lock;
	spinlock_t hw_reg_lock;
	struct tasklet_struct tkpla_tasklet;
	u32 tkpla_rdp;
	u32 consec_empty_133_tx_irqs;
	u32 consec_empty_133_rx_irqs;
	u32 last_133_rx_stray;
	bool tx_133_irq_throttled;
	bool rx_133_irq_throttled;
	bool tx_133_irq_disabled;
	bool rx_133_irq_disabled;
	struct delayed_work irq_133_heal_work;

	struct mutex lock;
	atomic_t rx_slab_active_cnt;
	struct zte_woe_port_ctx ports[ZTE_WOE_MAX_PORTS];
#ifdef CONFIG_DEBUG_FS
	struct dentry *debugfs;
	struct dentry		*debugfs_alias;
#endif
};

static struct zte_woe_dev *g_zte_woe;
static DEFINE_MUTEX(g_zte_woe_singleton_lock);

static inline u32 zte_woe_readl(struct zte_woe_port_ctx *p, u32 off)
{
	return readl(p->regs + off);
}

static inline void zte_woe_writel(struct zte_woe_port_ctx *p, u32 off, u32 val)
{
	writel(val, p->regs + off);
}

static inline bool zte_woe_is_132(const struct zte_woe_dev *w)
{
	return w && w->soc && w->soc->is_zx279132;
}

static inline u32 zte_woe_ctrl_reg(const struct zte_woe_dev *w)
{
	return zte_woe_is_132(w) ? ZX132_WOE_CTRL : ZX133_WOE_CTRL;
}

static inline bool zte_woe_port_valid(const struct zte_woe_dev *w, u32 woe_id)
{
	return w && woe_id < w->soc->num_ports && woe_id < ZTE_WOE_MAX_PORTS;
}

/*
 * ZX279133 unified multi-ring WOE maps Band 0 (woe_id=0) -> ring 0 and
 * Band 1 (woe_id=1) -> ring 2 per OEM woe_global_cfg.dat & pcie_woe_map.
 */
static inline u32 zte_woe_133_band(u32 woe_id)
{
	return woe_id & 1U;
}

static inline u32 zte_woe_133_ring(u32 woe_id)
{
	return (woe_id == 1U) ? 2U : (woe_id & 1U);
}

static inline void __iomem *zte_woe_idm_base(void)
{
	void __iomem *nppt = zx279133_wifi_get_nppt_base();

	return nppt ? (nppt + 0x280000U) : NULL;
}

static inline u32 zte_woe_ring_empty(u32 wr, u32 rd, u32 depth)
{
	u32 used = (wr >= rd) ? (wr - rd) : (wr + depth - rd);

	return (depth > 1U && used < depth - 1U) ? (depth - 1U - used) : 0U;
}

bool zte_woe_get_reorder_ddr(phys_addr_t *pa, size_t *sz)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!w || !w->has_reserved_ddr ||
	    w->ddr_size <= ZTE_WOE_REORDER_DDR_OFFSET)
		return false;
	if (pa)
		*pa = w->ddr_phys + ZTE_WOE_REORDER_DDR_OFFSET;
	if (sz)
		*sz = w->ddr_size - ZTE_WOE_REORDER_DDR_OFFSET;
	return true;
}

/*
 * Program OEM-verified MT7916 76B TXD / 16B DMAD / 80B RXD hardware format
 * registers for ZX279132 (g7615-ct/kmodule/np.ko).
 */
static void zte_woe_132_program_mt7916_fmt(struct zte_woe_port_ctx *p)
{
	static const u32 np_sec_132[10] = {
		0x80000000U, 0x00000000U, 0x00000000U, 0x80000000U,
		0x00000000U, 0xc0000000U, 0x00000000U, 0xa6000000U,
		0x00000000U, 0xa4000000U,
	};
	unsigned int i;

	zte_woe_writel(p, ZX132_WOE_TX_INVALID_SIGN, 0x0000ffffU);
	zte_woe_writel(p, ZX132_WOE_TX_DMAD_RD_PTR_MODE, 0x00000000U);
	zte_woe_writel(p, ZX132_WOE_NP_SECTIONS_LEN, 0x00000014U);
	zte_woe_writel(p, ZX132_WOE_TXD_LEN, 0x0000004cU);
	zte_woe_writel(p, ZX132_WOE_DMAD_CFG, 0x00000050U);
	zte_woe_writel(p, ZX132_WOE_TX_EXTDMAD_RD_TIMEOUT, 100000U);
	zte_woe_writel(p, ZX132_WOE_TX_PAYLOAD_SIZE, ZTE_WOE_TX_BUF_SIZE);

	for (i = 0; i < 19U; i++) {
		u32 val = 0U;

		if (i == 1U)
			val = 0x80000000U;
		else if (i == 8U)
			val = 0x00010000U;
		else if (i == 9U)
			val = 0x01000001U;
		else if (i == 16U)
			val = 0x00000001U;
		zte_woe_writel(p, ZX132_WOE_DEFAULT_TXD(i), val);
	}
	for (i = 0; i < 4U; i++)
		zte_woe_writel(p, ZX132_WOE_DEFAULT_DMAD(i),
			       (i == 1U) ? 0x004c4048U : 0U);
	zte_woe_writel(p, ZX132_WOE_TX_TXD_SWAP, 0U);
	for (i = 0; i < ARRAY_SIZE(np_sec_132); i++)
		zte_woe_writel(p, ZX132_WOE_NP_SECTION(i), np_sec_132[i]);

	zte_woe_writel(p, ZX132_WOE_PAYLOAD_LEN_LOC, 0x0006ffffU);
	zte_woe_writel(p, ZX132_WOE_PAYLOAD_ADDR_LOC_TXD, 0x0000a801U);
	zte_woe_writel(p, ZX132_WOE_TOKEN_LOC_TXD, 0x00004401U);
	zte_woe_writel(p, ZX132_WOE_SDP0_LOC_DMAD, 0x00000801U);
	zte_woe_writel(p, ZX132_WOE_SDP1_LOC_DMAD, 0x00002801U);
	zte_woe_writel(p, ZX132_WOE_TX_TRIGGER_THD, 0x00000010U);
	zte_woe_writel(p, ZX132_WOE_TX_TRIGGER_TIMEOUT, 0x00002710U);
	zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_INT_THD, 0x00000001U);
	/* Default CPU-DMAD recovery IRQ (BIT(1)); BIT(0)=0 for HW doorbell */
	zte_woe_writel(p, ZX132_WOE_TX_INT_CFG,
		       p->hw_tx_doorbell ? ZX132_WOE_TX_INT_CPU_DMAD :
		       (ZX132_WOE_TX_INT_DMAD | ZX132_WOE_TX_INT_CPU_DMAD));

	zte_woe_writel(p, ZX132_WOE_RX_SWAP, ZTE_WOE_RX_SWAP_DEFAULT);
	zte_woe_writel(p, ZX132_WOE_RX_DESC_LS_LOC, 0x80001e01U);
	zte_woe_writel(p, ZX132_WOE_RX_DESC_SDP0_LOC, 0x80000000U);
	zte_woe_writel(p, ZX132_WOE_RX_MODE, 0x000020a1U);
	zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, BIT(1));
}

static void zte_woe_133_program_mt7916_fmt(struct zte_woe_dev *w)
{
	static const u32 np_sec_133[5] = {
		0x00000000U, 0x80000000U, 0xc0000000U,
		0xa6000000U, 0xa4000000U,
	};
	void __iomem *nppt = zx279133_wifi_get_nppt_base();
	u32 ext_delta, hi_thd, lo_thd, v;
	unsigned int i;

	if (w->fmt_133_programmed)
		return;

	/* SW updates TX/RX RD pointers (non-incremental); clear stale boot state */
	writel(0x00000000U, w->base + ZX133_WOE_TX_RD_PTR_EN);
	/* BIT(0)=tx_dmad_en, BIT(1)=tx_token_en, BIT(2)=0(EXT), BIT(3)=tkpla_report */
	writel(0x0000000bU, w->base + ZX133_WOE_TX_MODE_EN);
	writel(0x00000010U, w->base + ZX133_WOE_TX_DESC_LEN);
	writel(0x0000004cU, w->base + ZX133_WOE_TXD_LEN);
	writel(0x00000010U, w->base + ZX133_WOE_DMAD_LEN);
	writel(0x00000001U, w->base + ZX133_WOE_TX_CPUDMAD_PRI_EN);
	writel(100U, w->base + ZX133_WOE_TX_STOP_IN_THD_MIN);
	writel(200U, w->base + ZX133_WOE_TX_AGAIN_IN_THD_MIN);

	for (i = 0; i < 19U; i++) {
		u32 val = 0U;

		if (i == 1U)
			val = 0x80000000U;
		else if (i == 8U)
			val = 0x00010080U; /* 133 sets BIT(7) vs 132 0x00010000 */
		else if (i == 9U)
			val = 0x01000001U;
		else if (i == 16U)
			val = 0x00000001U;
		writel(val, w->base + ZX133_WOE_DEFAULT_TXD(i));
	}
	for (i = 0; i < 4U; i++)
		writel((i == 1U) ? 0x004c4048U : 0U,
		       w->base + ZX133_WOE_DEFAULT_DMAD(i));
	for (i = 0; i < ARRAY_SIZE(np_sec_133); i++)
		writel(np_sec_133[i], w->base + ZX133_WOE_NP_SECTION(i));

	writel(0x0000a801U, w->base + ZX133_WOE_PAYLOAD_ADDR_LOC_TXD);
	writel(0x00004401U, w->base + ZX133_WOE_TOKEN_LOC_TXD);
	writel(0x00000000U, w->base + ZX133_WOE_TXD_LOC_RSVD0);
	writel(0x00000000U, w->base + ZX133_WOE_TXD_LOC_RSVD1);
	writel(0x00000801U, w->base + ZX133_WOE_SDP0_LOC_DMAD);
	writel(0x00002801U, w->base + ZX133_WOE_SDP1_LOC_DMAD);
	writel(0x00000000U, w->base + ZX133_WOE_RING_STEP_CFG);

	/*
	 * OEM f7005mv3/np.ko woeExtModeQueueInit + woeOtherSetting:
	 * Map TX rings 0..5 to TM queues 391..396 (0x187..0x18c), configure
	 * per-ring high/low thresholds and token DDR aept gap, and enable
	 * NPPT global EXT mode with MT7916 descriptor format (desc_mode=0).
	 */
	writel(0x06271187U, w->base + ZX133_WOE_EXT_QUE_MAP0);
	writel(0x0633198aU, w->base + ZX133_WOE_EXT_QUE_MAP1);
	ext_delta = readl(w->base + ZX133_WOE_EXT_QUE_THD_CFG) & 0xfU;
	hi_thd = 0x145U - ext_delta;
	lo_thd = 0xe1U - ext_delta;
	for (i = 0; i < ZX133_WOE_MAX_TX_RINGS; i++) {
		writel(hi_thd, w->base + ZX133_WOE_TX_RING_HIGH_THD(i));
		writel(lo_thd, w->base + ZX133_WOE_TX_RING_LOW_THD(i));
	}
	for (i = 0; i < 3U; i++) {
		writel(lo_thd, w->base + ZX133_WOE_TX_TOK_DDR_AEPT_GAP(i));
		writel(0xf0U, w->base + ZX133_WOE_TX_TOK_AEPT_THD(i));
	}
	v = readl(w->base + ZX133_WOE_TXQM_4A0C);
	writel(v & 0xffffffe2U, w->base + ZX133_WOE_TXQM_4A0C);

	if (nppt) {
		v = readl(nppt + ZX133_NPPT_GLB_EXTEND_MODE);
		writel(v | BIT(0), nppt + ZX133_NPPT_GLB_EXTEND_MODE);
		v = readl(nppt + ZX133_NPPT_GLB_WOE_DESC_MODE);
		writel(v & ~GENMASK(2, 0), nppt + ZX133_NPPT_GLB_WOE_DESC_MODE);
		v = readl(nppt + ZX133_WSCH_SPEND_BYTE);
		writel(v & ~GENMASK(15, 8), nppt + ZX133_WSCH_SPEND_BYTE);
	}

	writel(0x000040a1U, w->base + ZX133_WOE_RX_MODE_CFG);
	writel(0x00005010U, w->base + ZX133_WOE_RX_INTERCEPT_CFG);
	/*
	 * OEM np.ko:woeRxSetupMT7915 (0x1c0dc): keep BIT(1) rxd_swap_en |
	 * BIT(0) dmad_swap_en enabled so RXQM byte-swaps MT7916 LE 16B RXDMAD
	 * and 80B RXD into BE32 PPU SRAM 0x1902..0x1971 (preventing zfp-woe-mtk-rx
	 * PC 7304 trap62 reason=0x17 on PKT_TYPE_NORMAL).
	 */
	writel(ZTE_WOE_RX_SWAP_DEFAULT, w->base + ZX133_WOE_RX_BITMAP_EN);
	writel(0x00000000U, w->base + ZX133_WOE_RX_SDP0_OFFSET);
	writel(0x00000000U, w->base + ZX133_WOE_RX_RD_UPD_EN);
	writel(0x80001e01U, w->base + ZX133_WOE_RX_LS_LOC);
	writel(0x80000000U, w->base + ZX133_WOE_RX_SDP0_LOC);

	/*
	 * Mask all TX/RX IRQs (especially reset-default BIT(0)
	 * rx_desc_throw_int_en in 0x504c) and clear pending status before
	 * enabling any ring.
	 */
	writel(0U, w->base + ZX133_WOE_TX_INT_EN);
	writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
	(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
	writel(0U, w->base + ZX133_WOE_RX_INT_EN);
	writel(ZX133_WOE_RX_CLR_ALL_VAL, w->base + ZX133_WOE_RX_THROW_INT_CLR);
	(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);

	/* Shared 8B non-PAO TKPLA ring (token -> TX buffer PA mapping) */
	if (w->has_reserved_ddr && w->ddr_virt &&
	    w->ddr_size > ZTE_WOE_TKPLA_DDR_OFFSET + ZTE_WOE_TKPLA_DEPTH * 8U) {
		phys_addr_t tkpla_pa = w->ddr_phys + ZTE_WOE_TKPLA_DDR_OFFSET;

		memset((u8 *)w->ddr_virt + ZTE_WOE_TKPLA_DDR_OFFSET, 0,
		       ZTE_WOE_TKPLA_DEPTH * sizeof(struct zte_woe_tkpla_entry_8b));
		w->tkpla_rdp = 0;
		writel(lower_32_bits(tkpla_pa), w->base + ZX133_WOE_TKPLA_SADDR);
		writel(0U, w->base + ZX133_WOE_TKPLA_RDP);
		writel(ZTE_WOE_TKPLA_DEPTH, w->base + ZX133_WOE_TKPLA_DEPTH);
		writel(256U, w->base + ZX133_WOE_TKPLA_INT_THD);
		writel(0x00030d40U, w->base + ZX133_WOE_TKPLA_INT_TO);
		writel(0U, w->base + ZX133_WOE_TKPLA_WRP_UPD);
		v = readl(w->base + ZX133_WOE_TIMEOUT_EN);
		writel(v | BIT(22), w->base + ZX133_WOE_TIMEOUT_EN);
		w->tkpla_initialized = true;
	}

	w->fmt_133_programmed = true;
}

/* Drain 133 global TKPLA ring (8B non-PAO) into per-port token->PA dictionary */
static u32 zte_woe_133_drain_tkpla(struct zte_woe_dev *w)
{
	struct zte_woe_tkpla_entry_8b *ring;
	unsigned long flags;
	u32 wrp, rdp, drained = 0, budget = ZTE_WOE_TKPLA_DEPTH;

	if (!w || zte_woe_is_132(w) || !w->tkpla_initialized || !w->ddr_virt)
		return 0;

	spin_lock_irqsave(&w->tkpla_lock, flags);
	wrp = readl(w->base + ZX133_WOE_TKPLA_WRP) % ZTE_WOE_TKPLA_DEPTH;
	rdp = w->tkpla_rdp;
	if (rdp == wrp) {
		spin_unlock_irqrestore(&w->tkpla_lock, flags);
		return 0;
	}

	dma_rmb();
	ring = (struct zte_woe_tkpla_entry_8b *)((u8 *)w->ddr_virt +
						 ZTE_WOE_TKPLA_DDR_OFFSET);
	while (rdp != wrp && budget--) {
		u16 tok = le16_to_cpu(READ_ONCE(ring[rdp].token_id));
		u8 cnt = READ_ONCE(ring[rdp].buf_cnt) & 0x1fU;
		u32 pa = le32_to_cpu(READ_ONCE(ring[rdp].buf_pa));
		unsigned int i;

		if (cnt && pa) {
			for (i = 0; i < w->soc->num_ports; i++) {
				struct zte_woe_port_ctx *p = &w->ports[i];

				if (!p->initialized || !p->token_pa_map)
					continue;
				if (tok >= p->token_start &&
				    tok < p->token_start + p->token_count) {
					u32 idx = tok - p->token_start;

					WRITE_ONCE(p->token_pa_map[idx], pa);
					smp_wmb();
					WRITE_ONCE(p->token_pa_valid[idx], 1U);
					break;
				}
			}
		}
		drained++;
		if (++rdp >= ZTE_WOE_TKPLA_DEPTH)
			rdp = 0;
	}
	w->tkpla_rdp = rdp;
	writel(rdp, w->base + ZX133_WOE_TKPLA_WRP_UPD);
	writel(rdp, w->base + ZX133_WOE_TKPLA_RDP);
	spin_unlock_irqrestore(&w->tkpla_lock, flags);
	return drained;
}

static void zte_woe_133_tkpla_tasklet_fn(struct tasklet_struct *t)
{
	struct zte_woe_dev *w = from_tasklet(w, t, tkpla_tasklet);
	unsigned long hflags;
	unsigned int pass, i;

	if (!w || zte_woe_is_132(w) || !w->tkpla_initialized)
		return;

	for (pass = 0; pass < 2U; pass++) {
		u32 wrp;

		(void)zte_woe_133_drain_tkpla(w);

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(~((u32)BIT(12)), w->base + ZX133_WOE_TX_INT_STATUS);
		(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
		wrp = readl(w->base + ZX133_WOE_TKPLA_WRP) %
		      ZTE_WOE_TKPLA_DEPTH;
		if (pass == 0U && wrp != READ_ONCE(w->tkpla_rdp)) {
			spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
			continue;
		}
		if (zte_woe_any_enabled() && !w->tx_133_irq_throttled)
			writel(readl(w->base + ZX133_WOE_TX_INT_EN) | BIT(12),
			       w->base + ZX133_WOE_TX_INT_EN);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		break;
	}

	/*
	 * Flush any tokens deferred while awaiting TKPLA PA mapping (matching
	 * OEM np.ko tkplaIntrProcessingTaskletCallback -> refill).
	 */
	for (i = 0; i < w->soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];

		if (READ_ONCE(p->initialized) && READ_ONCE(p->deferred_free_cnt))
			(void)zte_woe_tx_free_batch(i, NULL, 0U, 1U);
	}
}

/* Pre-populate TX_BUF_RING & TX_TOK_RING (132 LE / 133 BE32+BE16) */
static void zte_woe_seed_tx_rings_locked(struct zte_woe_port_ctx *p)
{
	struct zte_woe_dev *w = p->parent;
	u32 pool_pa = lower_32_bits(p->ddr_phys + ZTE_WOE_TX_BUF_POOL_OFFSET);
	u32 i;

	if (zte_woe_is_132(w)) {
		__le32 *buf_ring = (__le32 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_BUFRING_OFFSET);
		__le16 *tok_ring = (__le16 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_TOKRING_OFFSET);

		for (i = 0; i < p->buf_ring_depth; i++)
			buf_ring[i] = cpu_to_le32(pool_pa + i * ZTE_WOE_TX_BUF_SIZE);
		p->buf_ring_wr = p->buf_ring_depth - 1U;
		p->token_map_buf_idx = 0;

		for (i = 0; i < p->tok_ring_depth; i++) {
			u32 bidx = p->token_map_buf_idx;

			tok_ring[i] = cpu_to_le16((u16)(p->token_start + i));
			p->token_pa_map[i] = le32_to_cpu(buf_ring[bidx]);
			p->token_pa_valid[i] = 1U;
			if (++bidx >= p->buf_ring_depth)
				bidx = 0;
			p->token_map_buf_idx = bidx;
		}
		p->tok_ring_wr = p->tok_ring_depth - 1U;
		dma_wmb();

		zte_woe_writel(p, ZX132_WOE_TX_BUF_RING_BASE,
			       lower_32_bits(p->ddr_phys + ZTE_WOE_TX_BUFRING_OFFSET));
		zte_woe_writel(p, ZX132_WOE_TX_BUF_RING_WR, p->buf_ring_wr);
		zte_woe_writel(p, ZX132_WOE_TX_BUF_RING_DEPTH, p->buf_ring_depth);

		zte_woe_writel(p, ZX132_WOE_TX_TOK_RING_BASE,
			       lower_32_bits(p->ddr_phys + ZTE_WOE_TX_TOKRING_OFFSET));
		zte_woe_writel(p, ZX132_WOE_TX_TOK_RING_WR, p->tok_ring_wr);
		zte_woe_writel(p, ZX132_WOE_TX_TOK_RING_DEPTH, p->tok_ring_depth);
	} else {
		u32 band = zte_woe_133_band(p->woe_id);
		void __iomem *idm = zte_woe_idm_base();
		__be32 *buf_ring = (__be32 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_BUFRING_OFFSET);
		__be16 *tok_ring = (__be16 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_TOKRING_OFFSET);
		u32 depth_field;

		for (i = 0; i < p->buf_ring_depth; i++)
			buf_ring[i] = cpu_to_be32(pool_pa + i * ZTE_WOE_TX_BUF_SIZE);
		p->buf_ring_wr = p->buf_ring_depth - 1U;

		for (i = 0; i < p->tok_ring_depth; i++) {
			tok_ring[i] = cpu_to_be16((u16)(p->token_start + i));
			p->token_pa_map[i] = 0;
			p->token_pa_valid[i] = 0;
		}
		p->tok_ring_wr = p->tok_ring_depth - 1U;
		p->deferred_free_cnt = 0;
		dma_wmb();

		if (idm) {
			u32 bp_depth_val = readl(idm + ZX133_IDM_WOE_BP_DEPTH(band));

			depth_field = (p->buf_ring_depth >= 4096U ?
				       ((p->buf_ring_depth >> 12) - 1U) : 0U) << 21;
			writel((bp_depth_val & ~GENMASK(31, 21)) | depth_field,
			       idm + ZX133_IDM_WOE_BP_DEPTH(band));
			writel(lower_32_bits(p->ddr_phys + ZTE_WOE_TX_BUFRING_OFFSET),
			       idm + ZX133_IDM_WOE_BP_BASE(band));
			writel(ZTE_WOE_TX_BUF_SIZE,
			       idm + ZX133_IDM_WOE_BP_MAX_LEN(band));
			writel(ZTE_WOE_TX_BUF_SIZE,
			       idm + ZX133_IDM_WOE_BP_FILL_MAX_LEN);
			writel(p->buf_ring_wr,
			       idm + ZX133_IDM_WOE_BP_WR_PTR(band));
		}

		writel(lower_32_bits(p->ddr_phys + ZTE_WOE_TX_TOKRING_OFFSET),
		       w->base + ZX133_WOE_TX_TOK_RING_BASE(band));
		writel(p->tok_ring_wr,
		       w->base + ZX133_WOE_TX_TOK_RING_WR(band));
		writel(p->tok_ring_depth,
		       w->base + ZX133_WOE_TX_TOK_RING_DEPTH(band));
	}
}

static void zte_woe_rx_recycle_tasklet_fn(struct tasklet_struct *t)
{
	struct zte_woe_port_ctx *p = from_tasklet(p, t, rx_recycle_tasklet);

	if (READ_ONCE(p->initialized))
		zte_woe_rx_slab_poll_recycle(p->woe_id);
}

static void zte_woe_irq_heal_work_fn(struct work_struct *work)
{
	struct zte_woe_port_ctx *p =
		container_of(work, struct zte_woe_port_ctx, irq_heal_work.work);
	struct zte_woe_dev *w = p->parent;
	const struct zte_woe_wifi_ops *ops = NULL;
	void *priv = NULL;
	unsigned long flags;
	u32 cur_wr = 0, rd;
	bool notify_wr = false;
	bool notify_rx = false;
	bool reenable_tx = false;
	bool reenable_rx = false;

	if (!w || !zte_woe_is_132(w))
		return;

	spin_lock_irqsave(&p->tx_lock, flags);
	if (p->tx_irq_throttled) {
		p->tx_irq_throttled = false;
		p->consec_empty_tx_irqs = 0;
		reenable_tx = p->tx_irq_disabled;
		p->tx_irq_disabled = false;
		zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
		(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
		if (READ_ONCE(p->enabled)) {
			zte_woe_writel(p, ZX132_WOE_TX_INT_CFG,
				       p->hw_tx_doorbell ?
				       ZX132_WOE_TX_INT_CPU_DMAD :
				       (ZX132_WOE_TX_INT_DMAD |
					ZX132_WOE_TX_INT_CPU_DMAD));
			if (!p->hw_tx_doorbell) {
				cur_wr = zte_woe_readl(p, ZX132_WOE_TX_DMAD_WR);
				if (cur_wr != p->last_notified_wr &&
				    p->wifi_ops && p->wifi_ops->notify_tx_dmad_wr) {
					p->last_notified_wr = cur_wr;
					ops = p->wifi_ops;
					priv = p->wifi_priv;
					notify_wr = true;
				}
			}
		}
	}
	if (p->rx_irq_throttled) {
		p->rx_irq_throttled = false;
		p->consec_empty_rx_irqs = 0;
		reenable_rx = p->rx_irq_disabled;
		p->rx_irq_disabled = false;
		rd = zte_woe_readl(p, ZX132_WOE_RX_DESC_Q_RD);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, rd);
		zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
		(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
		if (READ_ONCE(p->enabled)) {
			zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, BIT(1));
			if (p->wifi_ops && p->wifi_ops->notify_rx_ready) {
				ops = p->wifi_ops;
				priv = p->wifi_priv;
				notify_rx = true;
			}
		}
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);

	if (reenable_tx && p->tx_irq > 0)
		enable_irq(p->tx_irq);
	if (reenable_rx && p->rx_irq > 0)
		enable_irq(p->rx_irq);
	if (notify_wr && ops && ops->notify_tx_dmad_wr)
		ops->notify_tx_dmad_wr(priv, p->woe_id, cur_wr);
	if (notify_rx && ops && ops->notify_rx_ready) {
		tasklet_hi_schedule(&p->rx_recycle_tasklet);
		ops->notify_rx_ready(priv, p->woe_id);
	}
}

static void zte_woe_133_irq_heal_work_fn(struct work_struct *work)
{
	struct zte_woe_dev *w =
		container_of(work, struct zte_woe_dev, irq_133_heal_work.work);
	unsigned long flags;
	u32 tx_int_en = 0, rx_int_en = 0;
	bool reenable_tx = false, reenable_rx = false, healed_rx = false;
	unsigned int i;

	if (!w || zte_woe_is_132(w))
		return;

	/*
	 * Preserve strict lock hierarchy (p->tx_lock -> w->hw_reg_lock):
	 * resync RX_CPU_RD_SOFT(ring) to live RX_DESC_Q_RD(ring) before
	 * clearing 0x5050 and re-unmasking 0x504c / GIC SPI 173.
	 */
	if (READ_ONCE(w->rx_133_irq_throttled)) {
		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			u32 ring = zte_woe_133_ring(i);
			unsigned long pflags;

			if (!READ_ONCE(p->enabled))
				continue;
			spin_lock_irqsave(&p->tx_lock, pflags);
			writel(readl(w->base + ZX133_WOE_RX_DESC_Q_RD(ring)),
			       w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
			spin_unlock_irqrestore(&p->tx_lock, pflags);
		}
	}

	spin_lock_irqsave(&w->hw_reg_lock, flags);
	if (w->tx_133_irq_throttled) {
		w->tx_133_irq_throttled = false;
		w->consec_empty_133_tx_irqs = 0;
		reenable_tx = w->tx_133_irq_disabled;
		w->tx_133_irq_disabled = false;
		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			u32 band = zte_woe_133_band(i);
			u32 ring = zte_woe_133_ring(i);

			if (!READ_ONCE(p->enabled))
				continue;
			tx_int_en |= BIT(12) | BIT(6U + band) |
				     (p->hw_tx_doorbell ? 0U : BIT(ring));
		}
		writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
		(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
		writel(tx_int_en, w->base + ZX133_WOE_TX_INT_EN);
	}
	if (w->rx_133_irq_throttled) {
		healed_rx = true;
		w->rx_133_irq_throttled = false;
		w->consec_empty_133_rx_irqs = 0;
		reenable_rx = w->rx_133_irq_disabled;
		w->rx_133_irq_disabled = false;
		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			u32 ring = zte_woe_133_ring(i);

			if (!READ_ONCE(p->enabled))
				continue;
			rx_int_en |= ZX133_WOE_RX_INT_DESC_Q(ring);
		}
		writel(ZX133_WOE_RX_CLR_ALL_VAL,
		       w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
		writel(rx_int_en, w->base + ZX133_WOE_RX_INT_EN);
	}
	spin_unlock_irqrestore(&w->hw_reg_lock, flags);

	if (reenable_tx && w->shared_tx_irq > 0)
		enable_irq(w->shared_tx_irq);
	if (reenable_rx && w->shared_rx_irq > 0)
		enable_irq(w->shared_rx_irq);

	if (healed_rx) {
		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			const struct zte_woe_wifi_ops *ops;
			void *priv;
			unsigned long pflags;

			if (!READ_ONCE(p->enabled))
				continue;
			tasklet_hi_schedule(&p->rx_recycle_tasklet);
			spin_lock_irqsave(&p->tx_lock, pflags);
			ops = p->wifi_ops;
			priv = p->wifi_priv;
			spin_unlock_irqrestore(&p->tx_lock, pflags);
			if (ops && ops->notify_rx_ready)
				ops->notify_rx_ready(priv, i);
		}
	}
}

/*
 * P0 Guardrail #1 (ZX279132): TX_INT_STATUS (0x3c4) is NOT W1C — writing 0
 * clears every bit. Always execute Read-Clear-Then-Sync, and NEVER invoke
 * external Wi-Fi callbacks while holding p->tx_lock (avoids self-deadlock
 * when notify_cpu_dmad_done submits the next CPU-DMAD).
 */
static irqreturn_t zx132_woe_tx_irq(int irq, void *dev_id)
{
	struct zte_woe_port_ctx *p = dev_id;
	const struct zte_woe_wifi_ops *ops;
	void *priv;
	unsigned long flags;
	u32 status, cur_wr = 0, cpu_rd;
	bool progressed = false;
	bool do_tx_wr = false;
	bool do_cpu_done = false;

	spin_lock_irqsave(&p->tx_lock, flags);
	if (unlikely(p->tx_irq_throttled)) {
		zte_woe_writel(p, ZX132_WOE_TX_INT_CFG, 0);
		zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
		(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
		if (!p->tx_irq_disabled) {
			disable_irq_nosync(irq);
			p->tx_irq_disabled = true;
		}
		spin_unlock_irqrestore(&p->tx_lock, flags);
		return IRQ_NONE;
	}

	atomic64_inc(&p->tx_irq_count);
	status = zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
	zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
	(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);

	ops = p->wifi_ops;
	priv = p->wifi_priv;

	if (!p->hw_tx_doorbell) {
		cur_wr = zte_woe_readl(p, ZX132_WOE_TX_DMAD_WR);
		if (cur_wr != p->last_notified_wr) {
			p->last_notified_wr = cur_wr;
			progressed = true;
			if (ops && ops->notify_tx_dmad_wr)
				do_tx_wr = true;
		}
	}

	cpu_rd = zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_RD);
	if ((status & ZX132_WOE_TX_INT_CPU_DMAD) || cpu_rd != p->cpu_dmad_rd) {
		p->cpu_dmad_rd = cpu_rd;
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_RD_UPD, cpu_rd);
		if (cpu_rd == zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_WR) &&
		    cpu_rd != p->cpu_dmad_ready_wr) {
			dma_wmb();
			zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_WR,
				       p->cpu_dmad_ready_wr);
		}
		progressed = true;
		if (ops && ops->notify_cpu_dmad_done)
			do_cpu_done = true;
	}

	if (progressed) {
		p->consec_empty_tx_irqs = 0;
	} else if (++p->consec_empty_tx_irqs >= ZTE_WOE_IRQ_STORM_LIMIT &&
		   !p->tx_irq_throttled) {
		p->tx_irq_throttled = true;
		zte_woe_writel(p, ZX132_WOE_TX_INT_CFG, 0);
		zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
		(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
		if (!p->tx_irq_disabled) {
			disable_irq_nosync(irq);
			p->tx_irq_disabled = true;
		}
		atomic64_inc(&p->irq_storm_heals);
		queue_delayed_work(system_unbound_wq, &p->irq_heal_work,
				   msecs_to_jiffies(ZTE_WOE_IRQ_HEAL_MS));
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);

	if (do_tx_wr)
		ops->notify_tx_dmad_wr(priv, p->woe_id, cur_wr);
	if (do_cpu_done)
		ops->notify_cpu_dmad_done(priv, p->woe_id);

	return IRQ_HANDLED;
}

static irqreturn_t zx132_woe_rx_irq(int irq, void *dev_id)
{
	struct zte_woe_port_ctx *p = dev_id;
	const struct zte_woe_wifi_ops *ops;
	void *priv;
	unsigned long flags;
	bool do_rx_ready = false;
	u32 rd;

	spin_lock_irqsave(&p->tx_lock, flags);
	if (unlikely(p->rx_irq_throttled)) {
		zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, 0);
		zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
		(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
		if (!p->rx_irq_disabled) {
			disable_irq_nosync(irq);
			p->rx_irq_disabled = true;
		}
		spin_unlock_irqrestore(&p->tx_lock, flags);
		return IRQ_NONE;
	}

	atomic64_inc(&p->rx_irq_count);
	/* Advance CPU_RD_PTR (0x980) BEFORE clearing RX IRQ (0x944) */
	rd = zte_woe_readl(p, ZX132_WOE_RX_DESC_Q_RD);
	zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, rd);
	zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
	(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
	ops = p->wifi_ops;
	priv = p->wifi_priv;
	if (ops && ops->notify_rx_ready) {
		p->consec_empty_rx_irqs = 0;
		do_rx_ready = true;
	} else if (++p->consec_empty_rx_irqs >= ZTE_WOE_IRQ_STORM_LIMIT &&
		   !p->rx_irq_throttled) {
		p->rx_irq_throttled = true;
		zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, 0);
		zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
		(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
		if (!p->rx_irq_disabled) {
			disable_irq_nosync(irq);
			p->rx_irq_disabled = true;
		}
		atomic64_inc(&p->irq_storm_heals);
		queue_delayed_work(system_unbound_wq, &p->irq_heal_work,
				   msecs_to_jiffies(ZTE_WOE_IRQ_HEAL_MS));
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);

	/* Defer IDM RX release polling to softirq (never free page_pool in HardIRQ) */
	tasklet_hi_schedule(&p->rx_recycle_tasklet);
	if (do_rx_ready)
		ops->notify_rx_ready(priv, p->woe_id);

	return IRQ_HANDLED;
}

/*
 * ZX279133 shared TX IRQ (SPI 172): serves BOTH Band 0 (ring 0) & Band 1
 * (ring 2) plus global TKPLA ring (BIT(12)).
 *  - 0x4748 is active-low per-bit clear (~mask; 0 clears all 32 bits).
 *  - Matching OEM np.ko:processTKPLARingReadPointerIntr @ 0x18928, mask
 *    BIT(12) in 0x4740, clear ~BIT(12) on 0x4748, and defer TKPLA draining
 *    to tkpla_tasklet so high-rate downlink never floods CPU0 HardIRQs.
 */
static irqreturn_t zx133_woe_tx_irq(int irq, void *dev_id)
{
	struct zte_woe_dev *w = dev_id;
	u32 status, handled_bits = 0;
	bool any_progressed = false;
	unsigned int i;

	if (unlikely(READ_ONCE(w->tx_133_irq_throttled))) {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(0U, w->base + ZX133_WOE_TX_INT_EN);
		writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
		(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
		if (!w->tx_133_irq_disabled) {
			disable_irq_nosync(irq);
			w->tx_133_irq_disabled = true;
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		return IRQ_NONE;
	}

	status = readl(w->base + ZX133_WOE_TX_INT_STATUS);

	if (w->tkpla_initialized && (status & BIT(12))) {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(readl(w->base + ZX133_WOE_TX_INT_EN) & ~((u32)BIT(12)),
		       w->base + ZX133_WOE_TX_INT_EN);
		writel(~((u32)BIT(12)), w->base + ZX133_WOE_TX_INT_STATUS);
		(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		tasklet_hi_schedule(&w->tkpla_tasklet);
		handled_bits |= BIT(12);
		any_progressed = true;
	}

	for (i = 0; i < w->soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];
		u32 band = zte_woe_133_band(i);
		u32 ring = zte_woe_133_ring(i);
		u32 pbits = BIT(6U + band) | BIT(ring);
		const struct zte_woe_wifi_ops *ops;
		void *priv;
		unsigned long flags, hflags;
		u32 rd, cur_wr = 0;
		bool do_cpu_done = false;
		bool do_tx_wr = false;

		if (!READ_ONCE(p->initialized))
			continue;

		if (status & pbits) {
			spin_lock_irqsave(&w->hw_reg_lock, hflags);
			writel(~(status & pbits),
			       w->base + ZX133_WOE_TX_INT_STATUS);
			(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
			spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
			handled_bits |= (status & pbits);
		}

		spin_lock_irqsave(&p->tx_lock, flags);
		ops = p->wifi_ops;
		priv = p->wifi_priv;

		rd = readl(w->base + ZX133_WOE_TX_CPU_DMAD_RD(band));
		if ((status & BIT(6U + band)) || rd != p->cpu_dmad_rd) {
			atomic64_inc(&p->tx_irq_count);
			p->cpu_dmad_rd = rd;
			writel(rd, w->base + ZX133_WOE_TX_CPU_DMAD_RD_UPD(band));
			any_progressed = true;
			if (ops && ops->notify_cpu_dmad_done)
				do_cpu_done = true;
		}
		if (!p->hw_tx_doorbell) {
			cur_wr = readl(w->base +
				       ZX133_WOE_TX_DMAD_RING_WR(ring));
			if (cur_wr != p->last_notified_wr) {
				atomic64_inc(&p->tx_irq_count);
				p->last_notified_wr = cur_wr;
				any_progressed = true;
				if (ops && ops->notify_tx_dmad_wr)
					do_tx_wr = true;
			}
		}
		spin_unlock_irqrestore(&p->tx_lock, flags);

		if (do_tx_wr)
			ops->notify_tx_dmad_wr(priv, i, cur_wr);
		if (do_cpu_done)
			ops->notify_cpu_dmad_done(priv, i);
	}

	if (unlikely(status & ~handled_bits)) {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(~(status & ~handled_bits),
		       w->base + ZX133_WOE_TX_INT_STATUS);
		(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}

	if (any_progressed) {
		w->consec_empty_133_tx_irqs = 0;
	} else {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		if (++w->consec_empty_133_tx_irqs >= ZTE_WOE_IRQ_STORM_LIMIT &&
		    !w->tx_133_irq_throttled) {
			w->tx_133_irq_throttled = true;
			writel(0U, w->base + ZX133_WOE_TX_INT_EN);
			writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
			(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
			if (!w->tx_133_irq_disabled) {
				disable_irq_nosync(irq);
				w->tx_133_irq_disabled = true;
			}
			atomic64_inc(&w->ports[0].irq_storm_heals);
			queue_delayed_work(system_unbound_wq,
					   &w->irq_133_heal_work,
					   msecs_to_jiffies(ZTE_WOE_IRQ_HEAL_MS));
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}

	return IRQ_HANDLED;
}

/*
 * ZX279133 shared RX IRQ (SPI 173 / GIC hwirq 205 Level):
 *  - Read FULL 32-bit 0x5054 without GENMASK(12,0) truncation.
 *  - 0x504c only gates new event latches; latched bits in 0x5054 keep driving
 *    level-high SPI 173 until cleared via active-low 0x5050 (0U clears all).
 *  - On storm, mask 0x504c=0, clear 0x5050=0, disable_irq_nosync(irq), and
 *    schedule recovery on system_unbound_wq so the interrupted CPU never
 *    livelocks or starves its own heal worker.
 */
static irqreturn_t zx133_woe_rx_irq(int irq, void *dev_id)
{
	struct zte_woe_dev *w = dev_id;
	u32 raw_sta;
	u32 handled_mask = 0;
	bool any_progressed = false;
	unsigned int i;

	if (unlikely(READ_ONCE(w->rx_133_irq_throttled))) {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(0U, w->base + ZX133_WOE_RX_INT_EN);
		writel(ZX133_WOE_RX_CLR_ALL_VAL,
		       w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
		if (!w->rx_133_irq_disabled) {
			disable_irq_nosync(irq);
			w->rx_133_irq_disabled = true;
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		return IRQ_NONE;
	}

	raw_sta = readl(w->base + ZX133_WOE_RX_THROW_INT_STA);

	for (i = 0; i < w->soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];
		u32 ring = zte_woe_133_ring(i);
		u32 rbit = ZX133_WOE_RX_INT_DESC_Q(ring);
		const struct zte_woe_wifi_ops *ops;
		void *priv;
		unsigned long flags;
		bool do_rx_ready = false;
		u32 rd;

		if (!(raw_sta & rbit))
			continue;

		handled_mask |= rbit;
		atomic64_inc(&p->rx_irq_count);

		spin_lock_irqsave(&p->tx_lock, flags);
		/* Advance CPU RD pointer BEFORE clearing RX interrupt */
		rd = readl(w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
		writel(rd, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
		writel(~rbit, w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
		ops = p->wifi_ops;
		priv = p->wifi_priv;
		if (ops && ops->notify_rx_ready) {
			do_rx_ready = true;
			any_progressed = true;
		}
		spin_unlock_irqrestore(&p->tx_lock, flags);

		/* Defer IDM RX release polling to softirq */
		tasklet_hi_schedule(&p->rx_recycle_tasklet);
		if (do_rx_ready)
			ops->notify_rx_ready(priv, i);
	}

	/*
	 * Clear any unexpected status bits across all 32 bits (BIT(0)
	 * rx_desc_throw, unmasked PCIe bits, or upper status latches),
	 * resyncing RX_CPU_RD_SOFT first so stale RD_SOFT never re-latches.
	 */
	if (unlikely(raw_sta & ~handled_mask)) {
		u32 stray = raw_sta & ~handled_mask;
		unsigned long hflags;

		WRITE_ONCE(w->last_133_rx_stray, stray);
		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			u32 ring = zte_woe_133_ring(i);
			unsigned long flags;

			if (!READ_ONCE(p->enabled))
				continue;
			spin_lock_irqsave(&p->tx_lock, flags);
			writel(readl(w->base + ZX133_WOE_RX_DESC_Q_RD(ring)),
			       w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
			spin_unlock_irqrestore(&p->tx_lock, flags);
		}

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(readl(w->base + ZX133_WOE_RX_INT_EN) &
		       ~(ZX133_WOE_RX_INT_THROW | GENMASK(31, 7)),
		       w->base + ZX133_WOE_RX_INT_EN);
		writel(~stray, w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);

		for (i = 0; i < w->soc->num_ports; i++) {
			struct zte_woe_port_ctx *p = &w->ports[i];
			const struct zte_woe_wifi_ops *ops;
			void *priv;
			unsigned long flags;

			if (!READ_ONCE(p->enabled))
				continue;
			tasklet_hi_schedule(&p->rx_recycle_tasklet);
			spin_lock_irqsave(&p->tx_lock, flags);
			ops = p->wifi_ops;
			priv = p->wifi_priv;
			spin_unlock_irqrestore(&p->tx_lock, flags);
			if (ops && ops->notify_rx_ready)
				ops->notify_rx_ready(priv, i);
		}
	}

	if (any_progressed) {
		w->consec_empty_133_rx_irqs = 0;
	} else {
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		if (++w->consec_empty_133_rx_irqs >= ZTE_WOE_IRQ_STORM_LIMIT &&
		    !w->rx_133_irq_throttled) {
			w->rx_133_irq_throttled = true;
			writel(0U, w->base + ZX133_WOE_RX_INT_EN);
			writel(ZX133_WOE_RX_CLR_ALL_VAL,
			       w->base + ZX133_WOE_RX_THROW_INT_CLR);
			(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
			if (!w->rx_133_irq_disabled) {
				disable_irq_nosync(irq);
				w->rx_133_irq_disabled = true;
			}
			atomic64_inc(&w->ports[0].irq_storm_heals);
			queue_delayed_work(system_unbound_wq,
					   &w->irq_133_heal_work,
					   msecs_to_jiffies(ZTE_WOE_IRQ_HEAL_MS));
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}

	return IRQ_HANDLED;
}

bool zte_woe_available(void)
{
	return READ_ONCE(g_zte_woe) != NULL;
}
EXPORT_SYMBOL_GPL(zte_woe_available);

bool zte_woe_any_enabled(void)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	unsigned int i;

	if (!w)
		return false;
	for (i = 0; i < w->soc->num_ports; i++) {
		if (READ_ONCE(w->ports[i].enabled))
			return true;
	}
	return false;
}
EXPORT_SYMBOL_GPL(zte_woe_any_enabled);

int zte_woe_get_ring_info(u32 woe_id, struct zte_woe_ring_info *info)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;

	if (!info)
		return -EINVAL;
	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	p = &w->ports[woe_id];
	memset(info, 0, sizeof(*info));
	info->ddr_phys_base = p->ddr_phys;
	info->ddr_size = p->ddr_size;
	info->port_phys_base = p->reg_phys;
	info->port_size = zte_woe_is_132(w) ? ZTE_WOE_PORT_REG_STRIDE :
			  w->reg_size;
	if (p->ddr_phys) {
		info->tx_dmad_ring_pa = p->ddr_phys + ZTE_WOE_TX_DMADRING_OFFSET;
		info->tx_dmad_ring_va = p->ddr_virt ?
			((u8 *)p->ddr_virt + ZTE_WOE_TX_DMADRING_OFFSET) : NULL;
		info->rx_dmad_ring_pa = p->rx_ring_bound_pa ?
			p->rx_ring_bound_pa :
			(p->ddr_phys + ZTE_WOE_RX_FALLBACK_OFFSET);
		info->rx_dmad_ring_va = p->ddr_virt ?
			((u8 *)p->ddr_virt + ZTE_WOE_RX_FALLBACK_OFFSET) : NULL;
		info->tx_txd_ring_pa = p->ddr_phys + ZTE_WOE_TX_TXDRING_OFFSET;
		info->cpu_txd_ring_pa = p->ddr_phys + ZTE_WOE_CPU_TXDRING_OFFSET;
		info->cpu_dmad_ring_pa = p->ddr_phys + ZTE_WOE_CPU_DMADRING_OFFSET;
	}
	info->tx_irq = p->tx_irq;
	info->rx_irq = p->rx_irq;
	info->enabled = READ_ONCE(p->enabled);
	info->is_zx279132 = zte_woe_is_132(w);
	info->dynamic_dma = !w->has_reserved_ddr;
	info->hw_tx_doorbell = READ_ONCE(p->hw_tx_doorbell);
	info->tx_ring_depth = p->tx_ring_depth;
	info->rx_ring_depth = p->rx_ring_depth;
	info->cpu_ring_depth = ZTE_WOE_CPU_RING_DEPTH;
	info->token_start = p->token_start;
	info->token_count = p->token_count;
	info->tx_buf_size = ZTE_WOE_TX_BUF_SIZE;
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_get_ring_info);

int zte_woe_register_wifi_ops(u32 woe_id, const struct zte_woe_wifi_ops *ops,
			      void *priv)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	int ret = 0;

	if (!ops)
		return -EINVAL;
	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];

	spin_lock_irqsave(&p->tx_lock, flags);
	p->wifi_ops = ops;
	p->wifi_priv = priv;
	p->consec_empty_tx_irqs = 0;
	p->consec_empty_rx_irqs = 0;
	p->tx_irq_throttled = false;
	p->rx_irq_throttled = false;
	p->tx_irq_disabled = false;
	p->rx_irq_disabled = false;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	if (zte_woe_is_132(w)) {
		if (!p->irqs_requested) {
			if (p->tx_irq > 0) {
				ret = request_irq(p->tx_irq, zx132_woe_tx_irq, 0,
						  woe_id ? "zx-woe1-tx" : "zx-woe0-tx",
						  p);
				if (ret) {
					mutex_unlock(&w->lock);
					return ret;
				}
			}
			if (p->rx_irq > 0) {
				ret = request_irq(p->rx_irq, zx132_woe_rx_irq, 0,
						  woe_id ? "zx-woe1-rx" : "zx-woe0-rx",
						  p);
				if (ret) {
					if (p->tx_irq > 0)
						free_irq(p->tx_irq, p);
					mutex_unlock(&w->lock);
					return ret;
				}
			}
			p->irqs_requested = true;
		}
	} else if (!p->irqs_requested) {
		if (w->shared_irq_users == 0) {
			unsigned long hflags;

			spin_lock_irqsave(&w->hw_reg_lock, hflags);
			w->consec_empty_133_tx_irqs = 0;
			w->consec_empty_133_rx_irqs = 0;
			w->tx_133_irq_throttled = false;
			w->rx_133_irq_throttled = false;
			w->tx_133_irq_disabled = false;
			w->rx_133_irq_disabled = false;
			if (!zte_woe_any_enabled()) {
				writel(0U, w->base + ZX133_WOE_TX_INT_EN);
				writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
				(void)readl(w->base + ZX133_WOE_TX_INT_STATUS);
				writel(0U, w->base + ZX133_WOE_RX_INT_EN);
				writel(ZX133_WOE_RX_CLR_ALL_VAL,
				       w->base + ZX133_WOE_RX_THROW_INT_CLR);
				(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
			}
			spin_unlock_irqrestore(&w->hw_reg_lock, hflags);

			if (w->shared_tx_irq > 0) {
				ret = request_irq(w->shared_tx_irq,
						  zx133_woe_tx_irq, 0,
						  "zx-woe-tx", w);
				if (ret) {
					mutex_unlock(&w->lock);
					return ret;
				}
			}
			if (w->shared_rx_irq > 0) {
				ret = request_irq(w->shared_rx_irq,
						  zx133_woe_rx_irq, 0,
						  "zx-woe-rx", w);
				if (ret) {
					if (w->shared_tx_irq > 0)
						free_irq(w->shared_tx_irq, w);
					mutex_unlock(&w->lock);
					return ret;
				}
			}
		}
		w->shared_irq_users++;
		p->irqs_requested = true;
	}
	mutex_unlock(&w->lock);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_register_wifi_ops);

void zte_woe_unregister_wifi_ops(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;

	if (!zte_woe_port_valid(w, woe_id))
		return;

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];

	/* Clear callbacks BEFORE IRQ sync/free so unlocked ISR calls never UAF */
	spin_lock_irqsave(&p->tx_lock, flags);
	p->wifi_ops = NULL;
	p->wifi_priv = NULL;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	cancel_delayed_work_sync(&p->irq_heal_work);

	if (p->irqs_requested) {
		if (zte_woe_is_132(w)) {
			bool en_tx, en_rx;

			spin_lock_irqsave(&p->tx_lock, flags);
			zte_woe_writel(p, ZX132_WOE_TX_INT_CFG, 0);
			zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
			zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, 0);
			zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
			en_tx = p->tx_irq_disabled;
			en_rx = p->rx_irq_disabled;
			p->tx_irq_disabled = false;
			p->rx_irq_disabled = false;
			p->tx_irq_throttled = false;
			p->rx_irq_throttled = false;
			spin_unlock_irqrestore(&p->tx_lock, flags);

			if (en_tx && p->tx_irq > 0)
				enable_irq(p->tx_irq);
			if (en_rx && p->rx_irq > 0)
				enable_irq(p->rx_irq);
			if (p->tx_irq > 0)
				free_irq(p->tx_irq, p);
			if (p->rx_irq > 0)
				free_irq(p->rx_irq, p);
		} else if (w->shared_irq_users && --w->shared_irq_users == 0) {
			bool en_tx, en_rx;

			cancel_delayed_work_sync(&w->irq_133_heal_work);
			spin_lock_irqsave(&w->hw_reg_lock, flags);
			writel(0U, w->base + ZX133_WOE_TX_INT_EN);
			writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
			writel(0U, w->base + ZX133_WOE_RX_INT_EN);
			writel(ZX133_WOE_RX_CLR_ALL_VAL,
			       w->base + ZX133_WOE_RX_THROW_INT_CLR);
			(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
			en_tx = w->tx_133_irq_disabled;
			en_rx = w->rx_133_irq_disabled;
			w->tx_133_irq_disabled = false;
			w->rx_133_irq_disabled = false;
			w->tx_133_irq_throttled = false;
			w->rx_133_irq_throttled = false;
			spin_unlock_irqrestore(&w->hw_reg_lock, flags);

			if (en_tx && w->shared_tx_irq > 0)
				enable_irq(w->shared_tx_irq);
			if (en_rx && w->shared_rx_irq > 0)
				enable_irq(w->shared_rx_irq);
			if (w->shared_tx_irq > 0)
				free_irq(w->shared_tx_irq, w);
			if (w->shared_rx_irq > 0)
				free_irq(w->shared_rx_irq, w);
			tasklet_kill(&w->tkpla_tasklet);
		} else {
			if (w->shared_tx_irq > 0)
				synchronize_irq(w->shared_tx_irq);
			if (w->shared_rx_irq > 0)
				synchronize_irq(w->shared_rx_irq);
		}
		p->irqs_requested = false;
	}

	tasklet_kill(&p->rx_recycle_tasklet);
	mutex_unlock(&w->lock);
}
EXPORT_SYMBOL_GPL(zte_woe_unregister_wifi_ops);

/*
 * Advance TXD_RING_RD and TX_DMAD_RING_RD up to MT7916 WFDMA hw_didx,
 * tracking CPU-TXD vs WOE-TXD completions accurately.
 */
static void zte_woe_advance_tx_done_locked(struct zte_woe_port_ctx *p,
					   u32 hw_didx)
{
	struct zte_woe_dev *w = p->parent;
	u32 depth = p->tx_ring_depth;
	u32 rd, delta, cpu_base, cpu_end;
	const __le32 *dmad_ring;

	if (!depth || !p->ddr_virt)
		return;

	hw_didx %= depth;
	rd = p->tx_dmad_rd;
	if (hw_didx == rd)
		return;

	delta = (hw_didx >= rd) ? (hw_didx - rd) : (hw_didx + depth - rd);

	/*
	 * True O(1) fast path: when no CPU-TXD entries are in flight
	 * (cpu_txd_rd == cpu_txd_wr), every completed DMAD belongs to the HW
	 * WOE TXD ring — skip uncached MEMREMAP_WC DMAD ring reads completely.
	 */
	if (p->cpu_txd_rd == p->cpu_txd_wr) {
		p->woe_txd_rd = (p->woe_txd_rd + delta) % depth;
		p->tx_dmad_rd = hw_didx;
		atomic64_inc(&p->tx_o1_advances);
	} else {
		dma_rmb();
		dmad_ring = (const __le32 *)((u8 *)p->ddr_virt +
					     ZTE_WOE_TX_DMADRING_OFFSET);
		cpu_base = lower_32_bits(p->ddr_phys +
					 ZTE_WOE_CPU_TXDRING_OFFSET);
		cpu_end = cpu_base +
			  ZTE_WOE_CPU_RING_DEPTH * ZTE_WOE_CPU_TXD_STRIDE;

		while (rd != hw_didx) {
			u32 sdp0 = le32_to_cpu(READ_ONCE(dmad_ring[rd * 4U]));

			if (sdp0 >= cpu_base && sdp0 < cpu_end) {
				if (++p->cpu_txd_rd >= ZTE_WOE_CPU_RING_DEPTH)
					p->cpu_txd_rd = 0;
			} else {
				if (++p->woe_txd_rd >= depth)
					p->woe_txd_rd = 0;
			}
			if (++rd >= depth)
				rd = 0;
		}
		p->tx_dmad_rd = rd;
	}
	p->last_txd_rd = p->woe_txd_rd;

	if (zte_woe_is_132(w)) {
		u32 cpu_rd;

		zte_woe_writel(p, ZX132_WOE_TX_TXD_RING_RD, p->woe_txd_rd);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_RD, p->tx_dmad_rd);
		cpu_rd = zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_RD);
		if (cpu_rd == zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_WR) &&
		    cpu_rd != p->cpu_dmad_ready_wr) {
			dma_wmb();
			zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_WR,
				       p->cpu_dmad_ready_wr);
		}
	} else {
		u32 ring = zte_woe_133_ring(p->woe_id);

		writel(p->woe_txd_rd,
		       w->base + ZX133_WOE_TX_TXD_RING_RD(ring));
		writel(p->tx_dmad_rd,
		       w->base + ZX133_WOE_TX_DMAD_RING_RD(ring));
	}
}

int zte_woe_handle_tx_done(u32 woe_id, u32 hw_didx)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return -EINVAL;

	spin_lock_irqsave(&p->tx_lock, flags);
	zte_woe_advance_tx_done_locked(p, hw_didx);
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_handle_tx_done);

int zte_woe_sync_tx_done(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 hw_didx;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return -EINVAL;

	spin_lock_irqsave(&p->tx_lock, flags);
	if (p->wifi_ops && p->wifi_ops->read_hw_didx) {
		hw_didx = p->wifi_ops->read_hw_didx(p->wifi_priv, woe_id);
		zte_woe_advance_tx_done_locked(p, hw_didx);
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_sync_tx_done);

static void zte_woe_133_recycle_one_tok_locked(struct zte_woe_dev *w,
					       struct zte_woe_port_ctx *p,
					       __be32 *buf_ring,
					       __be16 *tok_ring,
					       u16 tok, bool *bp_dirty,
					       unsigned int *freed,
					       bool *redrained)
{
	u32 idx, bwr, twr;

	if (tok < p->token_start || tok >= p->token_start + p->token_count)
		return;
	idx = tok - p->token_start;

	if (!READ_ONCE(p->token_pa_valid[idx]) && !*redrained) {
		zte_woe_133_drain_tkpla(w);
		*redrained = true;
	}

	if (!READ_ONCE(p->token_pa_valid[idx])) {
		/*
		 * Never return token to TX_TOK_RING before TKPLA delivers its
		 * 2 KiB buffer PA, otherwise that buffer is permanently leaked.
		 */
		if (p->deferred_free_cnt < ZTE_WOE_DEFERRED_FREE_MAX) {
			p->deferred_free_tok[p->deferred_free_cnt++] = tok;
			atomic64_inc(&p->tx_tkpla_deferred);
			return;
		}
		pr_warn_ratelimited("zx-woe%u: TKPLA deferred queue full, dropping PA for tok %u\n",
				    p->woe_id, tok);
	} else {
		smp_rmb();
		bwr = p->buf_ring_wr + 1U;
		if (bwr >= p->buf_ring_depth)
			bwr = 0;
		buf_ring[bwr] = cpu_to_be32(READ_ONCE(p->token_pa_map[idx]));
		p->buf_ring_wr = bwr;
		WRITE_ONCE(p->token_pa_valid[idx], 0U);
		*bp_dirty = true;
	}

	twr = p->tok_ring_wr + 1U;
	if (twr >= p->tok_ring_depth)
		twr = 0;
	tok_ring[twr] = cpu_to_be16(tok);
	p->tok_ring_wr = twr;
	(*freed)++;
}

/*
 * P0 Guardrail #2: Batch token & TX buffer PA recycle (up to 128 tokens under
 * one spinlock) + optional hw_didx sync inside tx_lock.
 *  - ZX279132: refills LE TX_BUF_RING (0x304) via rotating token_pa_map AND
 *              LE u16 TX_TOK_RING (0x318).
 *  - ZX279133: drains TKPLA_RING first, refills BE32 IDM TX_BUF_RING (0x464)
 *              AND BE16 TX_TOK_RING (0x4384); defers tokens whose TKPLA PA
 *              has not landed yet to guarantee zero 2 KiB TX buffer leaks.
 */
int zte_woe_tx_free_batch(u32 woe_id, const u16 *tokens, unsigned int count,
			  u32 cpu_tx_in_flight)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	unsigned int i, freed = 0;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (count && !tokens)
		return -EINVAL;

	p = &w->ports[woe_id];
	if (!p->initialized || !p->ddr_virt || !p->token_pa_map)
		return -EINVAL;

	if (!zte_woe_is_132(w) && (count || READ_ONCE(p->deferred_free_cnt)))
		zte_woe_133_drain_tkpla(w);

	spin_lock_irqsave(&p->tx_lock, flags);

	if (count && zte_woe_is_132(w)) {
		__le32 *buf_ring = (__le32 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_BUFRING_OFFSET);
		__le16 *tok_ring = (__le16 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_TOKRING_OFFSET);

		for (i = 0; i < count; i++) {
			u16 tok = tokens[i];
			u32 idx, bwr, twr, bidx;

			if (tok < p->token_start ||
			    tok >= p->token_start + p->token_count)
				continue;
			idx = tok - p->token_start;

			bwr = p->buf_ring_wr + 1U;
			if (bwr >= p->buf_ring_depth)
				bwr = 0;
			buf_ring[bwr] = cpu_to_le32(p->token_pa_map[idx]);
			p->buf_ring_wr = bwr;

			bidx = p->token_map_buf_idx;
			p->token_pa_map[idx] = le32_to_cpu(buf_ring[bidx]);
			if (++bidx >= p->buf_ring_depth)
				bidx = 0;
			p->token_map_buf_idx = bidx;

			twr = p->tok_ring_wr + 1U;
			if (twr >= p->tok_ring_depth)
				twr = 0;
			tok_ring[twr] = cpu_to_le16(tok);
			p->tok_ring_wr = twr;
			freed++;
		}
		if (freed) {
			dma_wmb();
			zte_woe_writel(p, ZX132_WOE_TX_BUF_RING_WR,
				       p->buf_ring_wr);
			zte_woe_writel(p, ZX132_WOE_TX_TOK_RING_WR,
				       p->tok_ring_wr);
			atomic64_inc(&p->tx_free_batches);
		}
	} else if (count || p->deferred_free_cnt) {
		u32 band = zte_woe_133_band(woe_id);
		void __iomem *idm = zte_woe_idm_base();
		__be32 *buf_ring = (__be32 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_BUFRING_OFFSET);
		__be16 *tok_ring = (__be16 *)((u8 *)p->ddr_virt +
					      ZTE_WOE_TX_TOKRING_OFFSET);
		bool bp_dirty = false;
		bool redrained = false;

		if (p->deferred_free_cnt) {
			u16 prev_cnt = p->deferred_free_cnt;

			p->deferred_free_cnt = 0;
			for (i = 0; i < prev_cnt; i++) {
				u16 dtok = p->deferred_free_tok[i];

				zte_woe_133_recycle_one_tok_locked(
					w, p, buf_ring, tok_ring, dtok,
					&bp_dirty, &freed, &redrained);
			}
		}
		for (i = 0; i < count; i++)
			zte_woe_133_recycle_one_tok_locked(
				w, p, buf_ring, tok_ring, tokens[i],
				&bp_dirty, &freed, &redrained);

		if (freed) {
			dma_wmb();
			if (bp_dirty && idm)
				writel(p->buf_ring_wr,
				       idm + ZX133_IDM_WOE_BP_WR_PTR(band));
			(void)readl(w->base + 0x43b8U);
			writel(p->tok_ring_wr,
			       w->base + ZX133_WOE_TX_TOK_RING_WR(band));
			atomic64_inc(&p->tx_free_batches);
		}
	}

	if (cpu_tx_in_flight == 0 && p->wifi_ops && p->wifi_ops->read_hw_didx) {
		u32 hw_didx = p->wifi_ops->read_hw_didx(p->wifi_priv, woe_id);

		zte_woe_advance_tx_done_locked(p, hw_didx);
	}

	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_tx_free_batch);

/*
 * SoC-true CPU-DMAD submission contract (disassembled against OEM np.ko):
 *  - ZX279133 (f7005mv3/np.ko @ 0x17df8): native queue ring, writes
 *    ZX133_WOE_TX_CPU_DMAD_WR(band) unconditionally without RD == WR gating.
 *  - ZX279132 (g7615-ct/np.ko @ 0x16c14): lockstep RD == WR gating, with
 *    cpu_dmad_ready_wr tracked so TX completion / IRQ advances to the latest
 *    burst-submitted index without losing intermediate frames.
 */
int zte_woe_submit_cpu_dmad(u32 woe_id, u32 wr_idx)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 hw_rd, hw_wr, next_wr;
	int ret = 0;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	p = &w->ports[woe_id];
	if (!p->initialized)
		return -EINVAL;

	next_wr = wr_idx % ZTE_WOE_CPU_RING_DEPTH;
	spin_lock_irqsave(&p->tx_lock, flags);
	p->cpu_dmad_ready_wr = next_wr;
	if (zte_woe_is_132(w)) {
		hw_rd = zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_RD);
		hw_wr = zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_WR);
		if (hw_rd != hw_wr) {
			atomic64_inc(&p->cpu_dmad_busy);
			ret = -EBUSY;
		} else {
			dma_wmb();
			zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_WR,
				       p->cpu_dmad_ready_wr);
		}
	} else {
		u32 band = zte_woe_133_band(woe_id);

		dma_wmb();
		writel(p->cpu_dmad_ready_wr,
		       w->base + ZX133_WOE_TX_CPU_DMAD_WR(band));
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(zte_woe_submit_cpu_dmad);

phys_addr_t get_woe_reserved_base(void)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	return w ? w->ddr_phys : 0;
}
EXPORT_SYMBOL_GPL(get_woe_reserved_base);

size_t get_woe_reserved_size(void)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	return w ? w->ddr_size : 0;
}
EXPORT_SYMBOL_GPL(get_woe_reserved_size);

static int zte_woe_ensure_port_dma_locked(struct zte_woe_dev *w,
					  struct zte_woe_port_ctx *p)
{
	dma_addr_t dma_handle;

	if (p->ddr_virt)
		return 0;

	if (w->has_reserved_ddr) {
		if (!w->ddr_virt) {
			w->ddr_virt = devm_memremap(w->dev, w->ddr_phys,
						    w->ddr_size, MEMREMAP_WC);
			if (IS_ERR(w->ddr_virt)) {
				w->ddr_virt = NULL;
				return -ENOMEM;
			}
			memset(w->ddr_virt, 0, w->ddr_size);
			w->ports[0].ddr_virt = w->ddr_virt;
			if (w->soc->num_ports > 1 &&
			    w->ddr_size >= 2U * ZTE_WOE_PER_PORT_DDR_SIZE)
				w->ports[1].ddr_virt =
					(u8 *)w->ddr_virt +
					ZTE_WOE_PER_PORT_DDR_SIZE;
		}
		return (p->ddr_virt && p->ddr_size >= ZTE_WOE_PER_PORT_DDR_SIZE) ?
		       0 : -ENOMEM;
	}

	p->ddr_virt = dma_alloc_coherent(w->dev, ZTE_WOE_DYN_DMA_SIZE,
					 &dma_handle, GFP_KERNEL);
	if (!p->ddr_virt)
		return -ENOMEM;

	if (upper_32_bits(dma_handle + ZTE_WOE_DYN_DMA_SIZE - 1) ||
	    (zte_woe_is_132(w) &&
	     dma_handle + ZTE_WOE_DYN_DMA_SIZE > ZTE_WOE_ZX132_DMA_MAX_PA)) {
		dev_err(w->dev,
			"WOE%u dynamic coherent DMA %pad exceeds safe low-RAM bound, rejecting\n",
			p->woe_id, &dma_handle);
		dma_free_coherent(w->dev, ZTE_WOE_DYN_DMA_SIZE, p->ddr_virt,
				  dma_handle);
		p->ddr_virt = NULL;
		return -ENOMEM;
	}
	p->ddr_phys = dma_handle;
	p->ddr_size = ZTE_WOE_DYN_DMA_SIZE;
	p->dyn_alloc = true;
	return 0;
}

void *woe_init_all(u32 woe_id, u32 chip_id, u32 bus_type)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	u32 base_pa, tx_depth, tok_depth, buf_depth, rx_depth;

	if (!zte_woe_port_valid(w, woe_id))
		return NULL;

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];
	if (p->initialized) {
		mutex_unlock(&w->lock);
		return p;
	}

	if (zte_woe_ensure_port_dma_locked(w, p)) {
		mutex_unlock(&w->lock);
		return NULL;
	}

	p->chip_id = chip_id;
	p->bus_type = bus_type;
	tx_depth = ZTE_WOE_WFDMA_MAX_SAFE_DEPTH;
	rx_depth = ZTE_WOE_WFDMA_MAX_SAFE_DEPTH; /* 2048: MT7916 WFDMA safe max 2^n */
	p->token_start = (woe_id == 0U) ? ZTE_WOE_BAND0_TOKEN_START :
					  ZTE_WOE_BAND1_TOKEN_START;
	tok_depth = (woe_id == 0U) ? ZTE_WOE_BAND0_TOKEN_COUNT :
				     ZTE_WOE_BAND1_TOKEN_COUNT;
	if (zte_woe_is_132(w)) {
		buf_depth = (woe_id == 0U) ? 2048U : 4096U;
	} else {
		/* ZX279133 IDM BP depth MUST be >= 4096 and requires shared TKPLA */
		if (!w->has_reserved_ddr) {
			dev_err(w->dev,
				"WOE%u on ZX279133 requires reserved woe_ddr (for 4096-entry BP + TKPLA)\n",
				woe_id);
			mutex_unlock(&w->lock);
			return NULL;
		}
		buf_depth = 4096U;
	}
	if (p->ddr_size < ZTE_WOE_TX_BUF_POOL_OFFSET +
			  (size_t)buf_depth * ZTE_WOE_TX_BUF_SIZE) {
		size_t avail = p->ddr_size > ZTE_WOE_TX_BUF_POOL_OFFSET ?
			       (p->ddr_size - ZTE_WOE_TX_BUF_POOL_OFFSET) /
			       ZTE_WOE_TX_BUF_SIZE : 0;
		buf_depth = min_t(u32, buf_depth, (u32)avail);
		if (buf_depth < (zte_woe_is_132(w) ? 512U : 4096U)) {
			mutex_unlock(&w->lock);
			return NULL;
		}
		if (tok_depth > buf_depth)
			tok_depth = buf_depth;
	}

	if (!p->token_pa_map) {
		p->token_pa_map = devm_kcalloc(w->dev, ZTE_WOE_MAX_TOKENS_PER_PORT,
					       sizeof(u32), GFP_KERNEL);
		p->token_pa_valid = devm_kcalloc(w->dev, ZTE_WOE_MAX_TOKENS_PER_PORT,
						 sizeof(u8), GFP_KERNEL);
		p->deferred_free_tok = devm_kcalloc(w->dev, ZTE_WOE_DEFERRED_FREE_MAX,
						    sizeof(u16), GFP_KERNEL);
		if (!p->token_pa_map || !p->token_pa_valid ||
		    !p->deferred_free_tok) {
			mutex_unlock(&w->lock);
			return NULL;
		}
	}

	p->tx_ring_depth = tx_depth;
	p->buf_ring_depth = buf_depth;
	p->tok_ring_depth = tok_depth;
	p->token_count = tok_depth;
	p->rx_ring_depth = rx_depth;
	p->cpu_txd_wr = 0;
	p->cpu_txd_rd = 0;
	p->cpu_dmad_wr = 0;
	p->cpu_dmad_ready_wr = 0;
	p->cpu_dmad_rd = 0;
	p->tx_dmad_rd = 0;
	p->woe_txd_rd = 0;
	p->last_notified_wr = 0;
	p->last_txd_rd = 0;

	base_pa = lower_32_bits(p->ddr_phys);
	if (zte_woe_is_132(w)) {
		zte_woe_132_program_mt7916_fmt(p);
		zte_woe_seed_tx_rings_locked(p);

		zte_woe_writel(p, ZX132_WOE_TX_TXD_RING_BASE,
			       base_pa + ZTE_WOE_TX_TXDRING_OFFSET);
		zte_woe_writel(p, ZX132_WOE_TX_TXD_RING_RD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_TXD_RING_DEPTH, tx_depth);

		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_BASE,
			       base_pa + ZTE_WOE_CPU_DMADRING_OFFSET);
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_RD_UPD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_DEPTH,
			       ZTE_WOE_CPU_RING_DEPTH);

		zte_woe_writel(p, ZX132_WOE_TX_DMAD_BASE,
			       base_pa + ZTE_WOE_TX_DMADRING_OFFSET);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_RD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_CPU_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_DEPTH, tx_depth);

		zte_woe_writel(p, ZX132_WOE_TX_EXT_DMAD_BASE,
			       base_pa + ZTE_WOE_TX_EXT_DMAD_OFFSET);
		zte_woe_writel(p, ZX132_WOE_TX_EXT_DMAD_DEPTH, tx_depth);

		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_BASE,
			       p->rx_ring_bound_pa ?
			       lower_32_bits(p->rx_ring_bound_pa) :
			       (base_pa + ZTE_WOE_RX_FALLBACK_OFFSET));
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, 0U);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_DEPTH, rx_depth);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_THD, 0x00000080U);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_TIMER, 0x00030d40U);

		zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
		(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
		zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR,
			       ZX132_WOE_RX_INT_CLEAR_VAL);
		(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
	} else {
		u32 band = zte_woe_133_band(woe_id);
		u32 ring = zte_woe_133_ring(woe_id);
		void __iomem *nppt = zx279133_wifi_get_nppt_base();
		u32 v;

		zte_woe_133_program_mt7916_fmt(w);
		zte_woe_seed_tx_rings_locked(p);

		writel(base_pa + ZTE_WOE_TX_TXDRING_OFFSET,
		       w->base + ZX133_WOE_TX_TXD_RING_BASE(ring));
		writel(0U, w->base + ZX133_WOE_TX_TXD_RING_RD(ring));
		writel(tx_depth, w->base + ZX133_WOE_TX_TXD_RING_DEPTH(ring));

		writel(base_pa + ZTE_WOE_CPU_DMADRING_OFFSET,
		       w->base + ZX133_WOE_TX_CPU_DMAD_BASE(band));
		writel(0U, w->base + ZX133_WOE_TX_CPU_DMAD_WR(band));
		writel(0U, w->base + ZX133_WOE_TX_CPU_DMAD_RD_UPD(band));
		writel(ZTE_WOE_CPU_RING_DEPTH,
		       w->base + ZX133_WOE_TX_CPU_DMAD_DEPTH(band));
		writel(1U, w->base + ZX133_WOE_TX_CPU_DMAD_INT_THD(band));
		writel(0x00002710U, w->base + ZX133_WOE_TX_CPU_DMAD_INT_TO(band));

		writel(base_pa + ZTE_WOE_TX_DMADRING_OFFSET,
		       w->base + ZX133_WOE_TX_DMAD_RING_BASE(ring));
		writel(0U, w->base + ZX133_WOE_TX_DMAD_RING_RD(ring));
		writel(0U, w->base + ZX133_WOE_TX_DMAD_RING_CPU_WR(ring));
		writel(tx_depth, w->base + ZX133_WOE_TX_DMAD_RING_DEPTH(ring));

		/*
		 * Route CPU DMAD band -> TX DMAD ring & TX ring -> band.
		 * OEM sg351/f7005mv3 bit order: shift = 6 - 3*band (b0=[8:6], b1=[5:3], b2=[2:0]).
		 */
		{
			u32 cpu_shift = 6U - 3U * band;

			v = readl(w->base + ZX133_WOE_CPU_DMAD_MAP);
			v = (v & ~(0x7U << cpu_shift)) | ((ring & 0x7U) << cpu_shift);
			writel(v, w->base + ZX133_WOE_CPU_DMAD_MAP);
		}

		/* Program HW TX doorbell trigger threshold/timeout & enable TX/RX timeouts */
		writel(16U, w->base + ZX133_WOE_TX_TRIG_THD(ring));
		writel(0x32U, w->base + ZX133_WOE_TX_TRIG_TO(ring));
		v = readl(w->base + ZX133_WOE_TIMEOUT_EN);
		writel(v | BIT(1U + ring) | BIT(7U + band) | BIT(10U + ring),
		       w->base + ZX133_WOE_TIMEOUT_EN);

		v = readl(w->base + ZX133_WOE_TX_RING_BAND_SEL);
		v = (v & ~(0x3U << (2U * ring))) | ((band & 0x3U) << (2U * ring));
		writel(v, w->base + ZX133_WOE_TX_RING_BAND_SEL);

		if (nppt) {
			v = readl(nppt + ZX133_NPPT_WOE_TX_RING_MAP);
			v = (v & ~(0x3U << (4U * ring))) |
			    ((band & 0x3U) << (4U * ring));
			writel(v, nppt + ZX133_NPPT_WOE_TX_RING_MAP);

			v = readl(nppt + ZX133_SPA_WOE_RING2BAND_SEL);
			v = (v & ~(0x3U << (2U * ring))) |
			    ((band & 0x3U) << (2U * ring));
			writel(v, nppt + ZX133_SPA_WOE_RING2BAND_SEL);
		}

		{
			unsigned long hflags;
			u32 ptr_en;

			spin_lock_irqsave(&w->hw_reg_lock, hflags);
			ptr_en = readl(w->base + ZX133_WOE_PTR_SET_EN);
			writel(ptr_en | BIT(ring), w->base + ZX133_WOE_PTR_SET_EN);
			writel(p->rx_ring_bound_pa ?
			       lower_32_bits(p->rx_ring_bound_pa) :
			       (base_pa + ZTE_WOE_RX_FALLBACK_OFFSET),
			       w->base + ZX133_WOE_RX_DESC_Q_BASE(ring));
			writel(0U, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
			writel(0U, w->base + ZX133_WOE_RX_RD_UPD_WOE(ring));
			writel(0U, w->base + ZX133_WOE_RX_DESC_Q_WR(ring));
			writel(0U, w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
			writel(0U, w->base + ZX133_WOE_RX_CUR_PTR(ring));
			(void)readl(w->base + ZX133_WOE_RX_CUR_PTR(ring));
			writel(ptr_en & ~BIT(ring), w->base + ZX133_WOE_PTR_SET_EN);
			spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		}
		writel(rx_depth, w->base + ZX133_WOE_RX_DESC_Q_DEPTH(ring));
		writel((band == 0U) ? 0x100U : 128U,
		       w->base + ZX133_WOE_RX_DESC_Q_THD(ring));
		writel(0x00030d40U,
		       w->base + ZX133_WOE_RX_DESC_Q_TIMER(ring));

		writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
		writel(~BIT(1U + ring), w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
	}

	p->initialized = true;
	dev_info(w->dev,
		 "WOE%u (%s) initialized: mmio %pa, ddr %pa (%zu MiB, %s, tx=%u buf=%u tok=%u..%u rx=%u, chip=%#x)\n",
		 woe_id, zte_woe_is_132(w) ? "zx279132" : "zx279133",
		 &p->reg_phys, &p->ddr_phys, p->ddr_size >> 20,
		 p->dyn_alloc ? "dynamic-coherent" : "reserved",
		 tx_depth, buf_depth, p->token_start,
		 p->token_start + tok_depth - 1U, rx_depth, chip_id);
	mutex_unlock(&w->lock);
	return p;
}
EXPORT_SYMBOL_GPL(woe_init_all);

int woe_enable(u32 woe_id, u32 enable)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	u32 val;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];
	if (!p->initialized) {
		mutex_unlock(&w->lock);
		return -EINVAL;
	}

	if (zte_woe_is_132(w)) {
		val = zte_woe_readl(p, ZX132_WOE_CTRL);
		if (enable)
			val |= ZTE_WOE_CTRL_ENABLE | ZTE_WOE_CTRL_TX_EN |
			       ZTE_WOE_CTRL_RX_EN;
		else
			val &= ~(ZTE_WOE_CTRL_ENABLE | ZTE_WOE_CTRL_TX_EN |
				 ZTE_WOE_CTRL_RX_EN);
		zte_woe_writel(p, ZX132_WOE_CTRL, val);
		WRITE_ONCE(p->enabled, !!enable);
	} else {
		u32 band = zte_woe_133_band(woe_id);
		u32 ring = zte_woe_133_ring(woe_id);
		u32 tx_en_bits = BIT(ring) | BIT(6U + ring) | BIT(12U + band);
		u32 tx_int_bits = BIT(12) | BIT(6U + band) |
				  (p->hw_tx_doorbell ? 0U : BIT(ring));
		unsigned long hflags;
		u32 v;
		bool any_still_on = false;
		unsigned int i;

		WRITE_ONCE(p->enabled, !!enable);
		for (i = 0; i < w->soc->num_ports; i++) {
			if (READ_ONCE(w->ports[i].enabled))
				any_still_on = true;
		}

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		v = readl(w->base + ZX133_WOE_TX_RING_EN);
		if (enable)
			v |= tx_en_bits;
		else
			v &= ~tx_en_bits;
		writel(v, w->base + ZX133_WOE_TX_RING_EN);

		v = readl(w->base + ZX133_WOE_RX_RING_EN);
		if (enable)
			v |= BIT(ring);
		else
			v &= ~BIT(ring);
		writel(v, w->base + ZX133_WOE_RX_RING_EN);

		if (!w->tx_133_irq_throttled) {
			v = readl(w->base + ZX133_WOE_TX_INT_EN);
			if (enable) {
				v |= tx_int_bits;
			} else {
				v &= ~(BIT(ring) | BIT(6U + band));
				if (!any_still_on)
					v &= ~BIT(12);
			}
			writel(v, w->base + ZX133_WOE_TX_INT_EN);
		}

		if (!w->rx_133_irq_throttled) {
			/*
			 * Never leave BIT(0) (rx_desc_throw_int_en) or
			 * BIT(12:7) (rx_pcie_int_en) enabled in 0x504c.
			 */
			v = readl(w->base + ZX133_WOE_RX_INT_EN) &
			    ~(ZX133_WOE_RX_INT_THROW | GENMASK(12, 7));
			if (enable) {
				writel(~ZX133_WOE_RX_INT_DESC_Q(ring),
				       w->base + ZX133_WOE_RX_THROW_INT_CLR);
				(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
				v |= ZX133_WOE_RX_INT_DESC_Q(ring);
			} else {
				v &= ~ZX133_WOE_RX_INT_DESC_Q(ring);
			}
			writel(v, w->base + ZX133_WOE_RX_INT_EN);
		}

		val = readl(w->base + ZX133_WOE_CTRL);
		if (any_still_on)
			val |= ZTE_WOE_CTRL_ENABLE | ZTE_WOE_CTRL_TX_EN |
			       ZTE_WOE_CTRL_RX_EN;
		else
			val &= ~(ZTE_WOE_CTRL_ENABLE | ZTE_WOE_CTRL_TX_EN |
				 ZTE_WOE_CTRL_RX_EN);
		writel(val, w->base + ZX133_WOE_CTRL);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	mutex_unlock(&w->lock);

	zx279133_wifi_notify_woe_mode(zte_woe_any_enabled());
	return 0;
}
EXPORT_SYMBOL_GPL(woe_enable);

int woe_soft_reset_enable(u32 woe_id, u32 enable)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	void __iomem *nppt = zx279133_wifi_get_nppt_base();

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (!nppt)
		return 0;

	if (zte_woe_is_132(w)) {
		u32 bit = woe_id ? BIT(26) : BIT(24);
		u32 v = readl(nppt + 0x0004U);

		if (enable)
			v &= ~bit;
		else
			v |= bit;
		writel(v, nppt + 0x0004U);
	} else {
		u32 bit = woe_id ? BIT(26) : BIT(24);
		u32 v = readl(nppt + 0x2c0004U);

		if (enable)
			v &= ~bit;
		else
			v |= bit;
		writel(v, nppt + 0x2c0004U);
	}
	return 0;
}
EXPORT_SYMBOL_GPL(woe_soft_reset_enable);

int woe_set_ser_mode(u32 woe_id, u32 mode)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	if (zte_woe_is_132(w)) {
		u32 val = zte_woe_readl(p, ZX132_WOE_SER_CTRL);

		if (mode)
			val |= ZX132_WOE_SER_MODE_EN;
		else
			val &= ~ZX132_WOE_SER_MODE_EN;
		zte_woe_writel(p, ZX132_WOE_SER_CTRL, val);
	} else {
		u32 band = zte_woe_133_band(woe_id);
		u32 ring = zte_woe_133_ring(woe_id);
		void __iomem *nppt = zx279133_wifi_get_nppt_base();
		u32 tx_bits = BIT(ring) | BIT(6U + band) | BIT(9U + band);
		unsigned long hflags;
		u32 v;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		if (nppt) {
			v = readl(nppt + ZX133_NPPT_WOE_TX_BAND_DROP);
			if (mode)
				v |= BIT(band);
			else
				v &= ~BIT(band);
			writel(v, nppt + ZX133_NPPT_WOE_TX_BAND_DROP);
		}
		v = readl(w->base + ZX133_WOE_TX_SER_MODE);
		if (mode)
			v |= tx_bits;
		else
			v &= ~tx_bits;
		writel(v, w->base + ZX133_WOE_TX_SER_MODE);

		/*
		 * np.ko:woe_rx_ring_ser_part1: hold the 0x4ffc read-empty gate
		 * (BIT(12+ring)) closed across SER entry and cursor reset so
		 * RXQM stops prefetching descriptors before draining counters;
		 * release the gate only when exiting SER (mode == 0).
		 */
		if (mode) {
			v = readl(w->base + ZX133_WOE_RX_SER_CTRL);
			writel(v | ZX133_WOE_RX_SER_GATE(ring),
			       w->base + ZX133_WOE_RX_SER_CTRL);
			(void)readl(w->base + ZX133_WOE_RX_SER_CTRL);
		}
		v = readl(w->base + ZX133_WOE_RX_RING_SER_EN);
		if (mode)
			v |= BIT(ring);
		else
			v &= ~BIT(ring);
		writel(v, w->base + ZX133_WOE_RX_RING_SER_EN);
		(void)readl(w->base + ZX133_WOE_RX_RING_SER_EN);
		if (!mode) {
			v = readl(w->base + ZX133_WOE_RX_SER_CTRL);
			writel(v & ~(ZX133_WOE_RX_SER_GATE(ring) |
				     ZX133_WOE_RX_SER_PTR_CLR(ring)),
			       w->base + ZX133_WOE_RX_SER_CTRL);
			(void)readl(w->base + ZX133_WOE_RX_SER_CTRL);
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	return 0;
}
EXPORT_SYMBOL_GPL(woe_set_ser_mode);

u32 woe_get_ser_tx_ready(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	if (zte_woe_is_132(w))
		return !!(zte_woe_readl(&w->ports[woe_id], ZX132_WOE_SER_CTRL) &
			  ZX132_WOE_SER_TX_IDLE);
	return !!(readl(w->base + ZX133_WOE_TX_PTR_CLR_RDY) &
		  BIT(zte_woe_133_ring(woe_id)));
}
EXPORT_SYMBOL_GPL(woe_get_ser_tx_ready);

u32 woe_get_ser_rx_ready(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	u32 ring, enter, sop, eop, prod_cmd, prod_data, cons_cmd, cons_data;

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	if (zte_woe_is_132(w))
		return !!(zte_woe_readl(&w->ports[woe_id], ZX132_WOE_SER_CTRL) &
			  ZX132_WOE_SER_RX_IDLE);

	ring = zte_woe_133_ring(woe_id);
	enter = readl(w->base + ZX133_WOE_RX_CNT_ENTER(ring)) & 0xffffU;
	sop = readl(w->base + ZX133_WOE_RX_CNT_SOP(ring)) & 0xffffU;
	eop = readl(w->base + ZX133_WOE_RX_CNT_EOP(ring)) & 0xffffU;
	prod_cmd = readl(w->base + ZX133_WOE_RX_CNT_PROD_CMD(ring)) & 0xffffU;
	prod_data = readl(w->base + ZX133_WOE_RX_CNT_PROD_DATA(ring)) & 0xffffU;
	cons_cmd = readl(w->base + ZX133_WOE_RX_CNT_CONS_CMD(ring)) & 0xffffU;
	cons_data = readl(w->base + ZX133_WOE_RX_CNT_CONS_DATA(ring)) & 0xffffU;

	return (enter == sop && enter == eop &&
		prod_cmd == prod_data && cons_cmd == cons_data) ? 1U : 0U;
}
EXPORT_SYMBOL_GPL(woe_get_ser_rx_ready);

int woe_ser_reset_tx(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 v = 0;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return -EINVAL;

	/* Drain 133 global TKPLA ring before locking tx_lock (lock order) */
	if (!zte_woe_is_132(w) && w->tkpla_initialized) {
		unsigned long tflags;
		bool other_active = false;
		u32 j;

		(void)zte_woe_133_drain_tkpla(w);
		for (j = 0; j < ZTE_WOE_MAX_PORTS; j++) {
			if (j != woe_id && READ_ONCE(w->ports[j].enabled)) {
				other_active = true;
				break;
			}
		}
		if (!other_active) {
			spin_lock_irqsave(&w->tkpla_lock, tflags);
			w->tkpla_rdp = readl(w->base + ZX133_WOE_TKPLA_WRP) %
				       ZTE_WOE_TKPLA_DEPTH;
			writel(w->tkpla_rdp, w->base + ZX133_WOE_TKPLA_RDP);
			spin_unlock_irqrestore(&w->tkpla_lock, tflags);
		}
	}

	spin_lock_irqsave(&p->tx_lock, flags);
	if (zte_woe_is_132(w)) {
		zte_woe_writel(p, ZX132_WOE_TX_RESET_PTRS, 0xffU);
		(void)readl_poll_timeout_atomic(p->regs + ZX132_WOE_TX_RESET_PTRS,
						v, v == 0, 5, 4000);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_RD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_DMAD_CPU_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_CPU_DMAD_RD_UPD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_TXD_RING_RD, 0U);
		zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0U);
		(void)zte_woe_readl(p, ZX132_WOE_TX_INT_STATUS);
		zte_woe_seed_tx_rings_locked(p);
	} else {
		u32 band = zte_woe_133_band(woe_id);
		u32 ring = zte_woe_133_ring(woe_id);
		void __iomem *idm = zte_woe_idm_base();
		u32 clr_bits = BIT(6U + ring) | BIT(12U + band) |
			       BIT(17U + band);
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(readl(w->base + ZX133_WOE_PTR_SET_EN) | BIT(6U + ring),
		       w->base + ZX133_WOE_PTR_SET_EN);
		writel(clr_bits, w->base + ZX133_WOE_TX_PTR_CLR_RDY);
		udelay(10);
		writel(0U, w->base + ZX133_WOE_TX_PTR_CLR_RDY);
		writel(0U, w->base + ZX133_WOE_TX_DMAD_RING_RD(ring));
		writel(0U, w->base + ZX133_WOE_TX_DMAD_RING_CPU_WR(ring));
		writel(0U, w->base + ZX133_WOE_TX_CPU_DMAD_WR(band));
		writel(0U, w->base + ZX133_WOE_TX_CPU_DMAD_RD_UPD(band));
		writel(0U, w->base + ZX133_WOE_TX_TXD_RING_RD(ring));
		if (idm) {
			writel(readl(idm + ZX133_IDM_WOE_BP_SER) | BIT(band),
			       idm + ZX133_IDM_WOE_BP_SER);
			writel(1U, idm + ZX133_IDM_WOE_BP_RPTR_RST(band));
			udelay(5);
			writel(0U, idm + ZX133_IDM_WOE_BP_RPTR_RST(band));
		}
		zte_woe_seed_tx_rings_locked(p);
		if (idm)
			writel(readl(idm + ZX133_IDM_WOE_BP_SER) & ~BIT(band),
			       idm + ZX133_IDM_WOE_BP_SER);
		writel(readl(w->base + ZX133_WOE_PTR_SET_EN) & ~BIT(6U + ring),
		       w->base + ZX133_WOE_PTR_SET_EN);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	p->deferred_free_cnt = 0;
	p->cpu_txd_wr = 0;
	p->cpu_txd_rd = 0;
	p->cpu_dmad_wr = 0;
	p->cpu_dmad_ready_wr = 0;
	p->cpu_dmad_rd = 0;
	p->tx_dmad_rd = 0;
	p->woe_txd_rd = 0;
	p->last_notified_wr = 0;
	p->last_txd_rd = 0;
	p->consec_empty_tx_irqs = 0;
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(woe_ser_reset_tx);

int woe_ser_reset_rx(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	unsigned int drain;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];

	/* Drain any in-flight IDM FREE_RING2/3/4 descriptors before ring reset */
	tasklet_disable(&p->rx_recycle_tasklet);
	for (drain = 0; drain < 4U; drain++) {
		zte_wifi_poll_rx_recycle(woe_id);
		if (woe_id == 0U)
			zte_wifi_poll_rx_recycle(2U);
	}

	spin_lock_irqsave(&p->tx_lock, flags);
	if (zte_woe_is_132(w)) {
		u32 ser = zte_woe_readl(p, ZX132_WOE_SER_CTRL);

		zte_woe_writel(p, ZX132_WOE_SER_CTRL,
			       ser | ZX132_WOE_SER_RXD_RPTR_CLR);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, 0U);
		zte_woe_writel(p, ZX132_WOE_SER_CTRL,
			       ser & ~ZX132_WOE_SER_RXD_RPTR_CLR);
		zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR,
			       ZX132_WOE_RX_INT_CLEAR_VAL);
		(void)zte_woe_readl(p, ZX132_WOE_RX_INT_CLEAR);
	} else {
		u32 ring = zte_woe_133_ring(woe_id);
		unsigned long hflags;
		u32 v;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		/* Keep 0x4ffc BIT(12+ring) read-empty gate held until SER exit */
		v = readl(w->base + ZX133_WOE_RX_SER_CTRL) |
		    ZX133_WOE_RX_SER_GATE(ring);
		writel(v | ZX133_WOE_RX_SER_PTR_CLR(ring),
		       w->base + ZX133_WOE_RX_SER_CTRL);
		(void)readl(w->base + ZX133_WOE_RX_SER_CTRL);
		udelay(5);
		writel(v & ~ZX133_WOE_RX_SER_PTR_CLR(ring),
		       w->base + ZX133_WOE_RX_SER_CTRL);
		(void)readl(w->base + ZX133_WOE_RX_SER_CTRL);

		writel(readl(w->base + ZX133_WOE_PTR_SET_EN) | BIT(ring),
		       w->base + ZX133_WOE_PTR_SET_EN);
		writel(0U, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
		writel(0U, w->base + ZX133_WOE_RX_RD_UPD_WOE(ring));
		writel(0U, w->base + ZX133_WOE_RX_DESC_Q_WR(ring));
		writel(0U, w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
		writel(0U, w->base + ZX133_WOE_RX_CUR_PTR(ring));
		(void)readl(w->base + ZX133_WOE_RX_CUR_PTR(ring));
		writel(readl(w->base + ZX133_WOE_PTR_SET_EN) & ~BIT(ring),
		       w->base + ZX133_WOE_PTR_SET_EN);
		writel(~BIT(1U + ring), w->base + ZX133_WOE_RX_THROW_INT_CLR);
		(void)readl(w->base + ZX133_WOE_RX_THROW_INT_STA);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	p->consec_empty_rx_irqs = 0;
	spin_unlock_irqrestore(&p->tx_lock, flags);
	tasklet_enable(&p->rx_recycle_tasklet);
	return 0;
}
EXPORT_SYMBOL_GPL(woe_ser_reset_rx);

int zte_woe_set_tx_wr_ptr_addr(u32 woe_id, u32 pci_cidx_pa)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	p = &w->ports[woe_id];
	spin_lock_irqsave(&p->tx_lock, flags);
	p->hw_tx_doorbell = !!pci_cidx_pa;
	if (zte_woe_is_132(w)) {
		zte_woe_writel(p, ZX132_WOE_TX_TRIGGERQ_WR_ADDR, pci_cidx_pa);
		zte_woe_writel(p, ZX132_WOE_TX_INT_CFG,
			       p->hw_tx_doorbell ? ZX132_WOE_TX_INT_CPU_DMAD :
			       (ZX132_WOE_TX_INT_DMAD |
				ZX132_WOE_TX_INT_CPU_DMAD));
	} else {
		u32 ring = zte_woe_133_ring(woe_id);
		unsigned long hflags;
		u32 en;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(pci_cidx_pa, w->base + ZX133_WOE_TX_WR_REGADDR(ring));
		if (!w->tx_133_irq_throttled) {
			en = readl(w->base + ZX133_WOE_TX_INT_EN);
			if (p->hw_tx_doorbell || !READ_ONCE(p->enabled))
				en &= ~BIT(ring);
			else
				en |= BIT(ring);
			writel(en, w->base + ZX133_WOE_TX_INT_EN);
		}
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_set_tx_wr_ptr_addr);

int woeSetTxWrPtrAddr(u32 woe_id, u32 pci_cidx_pa)
{
	return zte_woe_set_tx_wr_ptr_addr(woe_id, pci_cidx_pa);
}
EXPORT_SYMBOL_GPL(woeSetTxWrPtrAddr);

int woe_set_phyaddr_of_wifi_rx_ring_wr(u32 woe_id, u32 phyaddr)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (zte_woe_is_132(w)) {
		zte_woe_writel(&w->ports[woe_id], ZX132_WOE_RX_PCIE_WR_ADDR,
			       phyaddr);
	} else {
		u32 ring = zte_woe_133_ring(woe_id);
		unsigned long hflags;

		spin_lock_irqsave(&w->hw_reg_lock, hflags);
		writel(phyaddr, w->base + ZX133_WOE_RX_WR_REGADDR(ring));
		writel(readl(w->base + ZX133_WOE_RX_INT_EN) &
		       ~(ZX133_WOE_RX_INT_THROW | ZX133_WOE_RX_INT_PCIE(ring)),
		       w->base + ZX133_WOE_RX_INT_EN);
		spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
	}
	return 0;
}
EXPORT_SYMBOL_GPL(woe_set_phyaddr_of_wifi_rx_ring_wr);

int woe_set_phyaddr_of_wifi_tx_ring_rd(u32 woe_id, u32 phyaddr)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (zte_woe_is_132(w)) {
		zte_woe_writel(&w->ports[woe_id], ZX132_WOE_TX_DMAD_RD_PTR_ADDR,
			       phyaddr);
	} else {
		u32 ring = zte_woe_133_ring(woe_id);

		writel(phyaddr, w->base + ZX133_WOE_TX_RD_REGADDR(ring));
	}
	return 0;
}
EXPORT_SYMBOL_GPL(woe_set_phyaddr_of_wifi_tx_ring_rd);

u32 woe_get_phyaddr_of_woe_rx_dmadring_wr(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	if (zte_woe_is_132(w))
		return lower_32_bits(w->ports[woe_id].reg_phys +
				     ZX132_WOE_RX_DESC_Q_WR);
	return lower_32_bits(w->reg_phys +
			     ZX133_WOE_RX_DESC_Q_WR(zte_woe_133_ring(woe_id)));
}
EXPORT_SYMBOL_GPL(woe_get_phyaddr_of_woe_rx_dmadring_wr);

u32 woe_get_phyaddr_of_woe_tx_dmadring_rd(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	if (zte_woe_is_132(w))
		return lower_32_bits(w->ports[woe_id].reg_phys +
				     ZX132_WOE_TX_DMAD_RD);
	return lower_32_bits(w->reg_phys +
			     ZX133_WOE_TX_DMAD_RING_RD(zte_woe_133_ring(woe_id)));
}
EXPORT_SYMBOL_GPL(woe_get_phyaddr_of_woe_tx_dmadring_rd);

int zte_woe_bind_rx_ring(u32 woe_id, dma_addr_t rx_ring_pa, u32 depth,
			 u32 buf_sz)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;

	(void)buf_sz;
	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (!rx_ring_pa || upper_32_bits(rx_ring_pa) ||
	    !depth || depth > ZTE_WOE_WFDMA_MAX_SAFE_DEPTH)
		return -EINVAL;

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];
	p->rx_ring_bound_pa = rx_ring_pa;
	p->rx_ring_depth = depth;

	if (zte_woe_is_132(w)) {
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_BASE,
			       lower_32_bits(rx_ring_pa));
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_DEPTH, depth);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_WR, 0U);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, 0U);
	} else {
		u32 band = zte_woe_133_band(woe_id);
		u32 ring = zte_woe_133_ring(woe_id);
		void __iomem *nppt = zx279133_wifi_get_nppt_base();

		{
			unsigned long hflags;
			u32 ptr_en;

			spin_lock_irqsave(&w->hw_reg_lock, hflags);
			ptr_en = readl(w->base + ZX133_WOE_PTR_SET_EN);
			writel(ptr_en | BIT(ring), w->base + ZX133_WOE_PTR_SET_EN);
			writel(lower_32_bits(rx_ring_pa),
			       w->base + ZX133_WOE_RX_DESC_Q_BASE(ring));
			writel(depth, w->base + ZX133_WOE_RX_DESC_Q_DEPTH(ring));
			writel(0U, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
			writel(0U, w->base + ZX133_WOE_RX_RD_UPD_WOE(ring));
			writel(0U, w->base + ZX133_WOE_RX_DESC_Q_WR(ring));
			writel(0U, w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
			writel(0U, w->base + ZX133_WOE_RX_CUR_PTR(ring));
			(void)readl(w->base + ZX133_WOE_RX_CUR_PTR(ring));
			writel(ptr_en & ~BIT(ring), w->base + ZX133_WOE_PTR_SET_EN);
			spin_unlock_irqrestore(&w->hw_reg_lock, hflags);
		}
		if (nppt) {
			u32 v = readl(nppt + ZX133_SPA_WOE_RING2BAND_SEL);

			v = (v & ~(0x3U << (2U * ring))) |
			    ((band & 0x3U) << (2U * ring));
			writel(v, nppt + ZX133_SPA_WOE_RING2BAND_SEL);
		}
	}
	mutex_unlock(&w->lock);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_bind_rx_ring);

u32 zte_woe_get_rx_rd_idx(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	if (zte_woe_is_132(w))
		return zte_woe_readl(&w->ports[woe_id], ZX132_WOE_RX_DESC_Q_RD);
	return readl(w->base + ZX133_WOE_RX_DESC_Q_RD(zte_woe_133_ring(woe_id)));
}
EXPORT_SYMBOL_GPL(zte_woe_get_rx_rd_idx);

int woe_rx_dmad_ring_init(u32 woe_id, u32 ring_idx, u32 depth, u32 buf_sz)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;

	(void)buf_sz;
	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return -EINVAL;
	if (!depth || depth > ZTE_WOE_WFDMA_MAX_SAFE_DEPTH)
		return 0;

	p->rx_ring_depth = depth;
	if (zte_woe_is_132(w)) {
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_DEPTH, depth);
	} else {
		u32 ring = (ring_idx < ZX133_WOE_MAX_RX_RINGS) ?
			   ring_idx : zte_woe_133_ring(woe_id);
		writel(depth, w->base + ZX133_WOE_RX_DESC_Q_DEPTH(ring));
	}
	return 0;
}
EXPORT_SYMBOL_GPL(woe_rx_dmad_ring_init);

/*
 * Always sync RX_CPU_RD_SOFT / CPU_RD_PTR from LIVE hardware RX_DESC_Q_RD
 * under p->tx_lock (matching OEM np.ko:woe_rx_int @ 0x1b804..0x1b960). Never
 * write a caller's stale unlocked index backwards behind RX_DESC_Q_RD.
 */
int woe_update_rx_rd_index(u32 woe_id, u32 ring_idx, u32 rd_idx)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 hw_rd;

	(void)rd_idx;
	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	spin_lock_irqsave(&p->tx_lock, flags);
	if (zte_woe_is_132(w)) {
		hw_rd = zte_woe_readl(p, ZX132_WOE_RX_DESC_Q_RD);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, hw_rd);
	} else {
		u32 ring = (ring_idx < ZX133_WOE_MAX_RX_RINGS) ?
			   ring_idx : zte_woe_133_ring(woe_id);
		hw_rd = readl(w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
		writel(hw_rd, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(woe_update_rx_rd_index);

int woe_set_rx_wr_index(u32 woe_id, u32 ring_idx, u32 wr_idx)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 hw_rd;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	p = &w->ports[woe_id];
	spin_lock_irqsave(&p->tx_lock, flags);
	if (zte_woe_is_132(w)) {
		hw_rd = zte_woe_readl(p, ZX132_WOE_RX_DESC_Q_RD);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_CPU_RD_PTR, hw_rd);
		zte_woe_writel(p, ZX132_WOE_RX_DESC_Q_WR, wr_idx);
	} else {
		u32 ring = (ring_idx < ZX133_WOE_MAX_RX_RINGS) ?
			   ring_idx : zte_woe_133_ring(woe_id);
		hw_rd = readl(w->base + ZX133_WOE_RX_DESC_Q_RD(ring));
		writel(hw_rd, w->base + ZX133_WOE_RX_CPU_RD_SOFT(ring));
		writel(wr_idx, w->base + ZX133_WOE_RX_DESC_Q_WR(ring));
	}
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(woe_set_rx_wr_index);

u32 woe_get_num_of_ept_cpu_txd(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 empty;

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return 0;

	spin_lock_irqsave(&p->tx_lock, flags);
	empty = zte_woe_ring_empty(p->cpu_txd_wr, p->cpu_txd_rd,
				   ZTE_WOE_CPU_RING_DEPTH);
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return empty;
}
EXPORT_SYMBOL_GPL(woe_get_num_of_ept_cpu_txd);

void *zte_woe_alloc_cpu_txd(u32 woe_id, u32 *idx, dma_addr_t *pa)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 cur, next;

	if (!zte_woe_port_valid(w, woe_id))
		return NULL;
	p = &w->ports[woe_id];
	if (!p->initialized || !p->ddr_virt)
		return NULL;

	spin_lock_irqsave(&p->tx_lock, flags);
	cur = p->cpu_txd_wr;
	next = (cur + 1U) % ZTE_WOE_CPU_RING_DEPTH;
	if (next == p->cpu_txd_rd) {
		spin_unlock_irqrestore(&p->tx_lock, flags);
		return NULL;
	}
	p->cpu_txd_wr = next;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	if (idx)
		*idx = cur;
	if (pa)
		*pa = p->ddr_phys + ZTE_WOE_CPU_TXDRING_OFFSET +
		      (dma_addr_t)cur * ZTE_WOE_CPU_TXD_STRIDE;
	return (u8 *)p->ddr_virt + ZTE_WOE_CPU_TXDRING_OFFSET +
	       cur * ZTE_WOE_CPU_TXD_STRIDE;
}
EXPORT_SYMBOL_GPL(zte_woe_alloc_cpu_txd);

void zte_woe_rollback_cpu_txd(u32 woe_id, u32 idx)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 expect_wr;

	if (!zte_woe_port_valid(w, woe_id) || idx >= ZTE_WOE_CPU_RING_DEPTH)
		return;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return;

	expect_wr = (idx + 1U) % ZTE_WOE_CPU_RING_DEPTH;
	spin_lock_irqsave(&p->tx_lock, flags);
	if (p->cpu_txd_wr == expect_wr && p->cpu_txd_wr != p->cpu_txd_rd)
		p->cpu_txd_wr = idx;
	spin_unlock_irqrestore(&p->tx_lock, flags);
}
EXPORT_SYMBOL_GPL(zte_woe_rollback_cpu_txd);

void *woe_get_cpu_txd(u32 woe_id, u32 *idx)
{
	return zte_woe_alloc_cpu_txd(woe_id, idx, NULL);
}
EXPORT_SYMBOL_GPL(woe_get_cpu_txd);

u32 woe_get_num_of_ept_cpu_dmad(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 rd, empty;

	if (!zte_woe_port_valid(w, woe_id))
		return 0;
	p = &w->ports[woe_id];
	if (!p->initialized)
		return 0;

	spin_lock_irqsave(&p->tx_lock, flags);
	rd = zte_woe_is_132(w) ?
	     zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_RD) :
	     readl(w->base + ZX133_WOE_TX_CPU_DMAD_RD(zte_woe_133_band(woe_id)));
	p->cpu_dmad_rd = rd % ZTE_WOE_CPU_RING_DEPTH;
	empty = zte_woe_ring_empty(p->cpu_dmad_wr, p->cpu_dmad_rd,
				   ZTE_WOE_CPU_RING_DEPTH);
	spin_unlock_irqrestore(&p->tx_lock, flags);
	return empty;
}
EXPORT_SYMBOL_GPL(woe_get_num_of_ept_cpu_dmad);

void *zte_woe_alloc_cpu_dmad(u32 woe_id, u32 *idx, dma_addr_t *pa)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	unsigned long flags;
	u32 cur, next, rd;

	if (!zte_woe_port_valid(w, woe_id))
		return NULL;
	p = &w->ports[woe_id];
	if (!p->initialized || !p->ddr_virt)
		return NULL;

	spin_lock_irqsave(&p->tx_lock, flags);
	rd = zte_woe_is_132(w) ?
	     zte_woe_readl(p, ZX132_WOE_TX_CPU_DMAD_RD) :
	     readl(w->base + ZX133_WOE_TX_CPU_DMAD_RD(zte_woe_133_band(woe_id)));
	p->cpu_dmad_rd = rd % ZTE_WOE_CPU_RING_DEPTH;
	cur = p->cpu_dmad_wr;
	next = (cur + 1U) % ZTE_WOE_CPU_RING_DEPTH;
	if (next == p->cpu_dmad_rd) {
		spin_unlock_irqrestore(&p->tx_lock, flags);
		return NULL;
	}
	p->cpu_dmad_wr = next;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	if (idx)
		*idx = next; /* Ready to pass straight to zte_woe_submit_cpu_dmad() */
	if (pa)
		*pa = p->ddr_phys + ZTE_WOE_CPU_DMADRING_OFFSET +
		      (dma_addr_t)cur * 16U;
	return (u8 *)p->ddr_virt + ZTE_WOE_CPU_DMADRING_OFFSET + cur * 16U;
}
EXPORT_SYMBOL_GPL(zte_woe_alloc_cpu_dmad);

void *woe_get_cpu_dmad(u32 woe_id, u32 *idx)
{
	return zte_woe_alloc_cpu_dmad(woe_id, idx, NULL);
}
EXPORT_SYMBOL_GPL(woe_get_cpu_dmad);

int woe_set_cpu_dmad_ring_wrindex(u32 woe_id, u32 wr_idx)
{
	return zte_woe_submit_cpu_dmad(woe_id, wr_idx);
}
EXPORT_SYMBOL_GPL(woe_set_cpu_dmad_ring_wrindex);

int woe_handle_tx_free_by_token(u32 woe_id, u32 token)
{
	u16 tok = (u16)token;

	return zte_woe_tx_free_batch(woe_id, &tok, 1U, 1U);
}
EXPORT_SYMBOL_GPL(woe_handle_tx_free_by_token);

int woe_handle_tx_free_by_buffer_addr(u32 woe_id, u32 buf_pa)
{
	(void)woe_id;
	(void)buf_pa;
	return 0;
}
EXPORT_SYMBOL_GPL(woe_handle_tx_free_by_buffer_addr);

int woe_handle_tx_free_set_woe_reg(u32 woe_id, u32 val)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;
	if (zte_woe_is_132(w))
		zte_woe_writel(&w->ports[woe_id], ZX132_WOE_TX_TOK_RING_WR,
			       val);
	else
		writel(val, w->base + ZX133_WOE_TX_TOK_RING_WR(
					      zte_woe_133_band(woe_id)));
	return 0;
}
EXPORT_SYMBOL_GPL(woe_handle_tx_free_set_woe_reg);

int woe_handle_wifidmad_tx_done(u32 woe_id)
{
	return zte_woe_tx_free_batch(woe_id, NULL, 0U, 0U);
}
EXPORT_SYMBOL_GPL(woe_handle_wifidmad_tx_done);

/*
 * =========================================================================
 * Shared Direct-Mapped Coherent RX Slab + Lockless-Consumer SPSC PA Pool
 * =========================================================================
 * Eliminates per-packet page_frag/page_pool allocation, PA hash tables, and
 * dma_sync_single_for_device() on Wi-Fi uplink for both mt_wifi and mt7915e.
 */
static inline bool
zte_woe_rx_slab_locate_raw(const struct zte_woe_rx_slab *slab, u32 pa,
			   u32 *slot_idx_out, u32 *slot_pa_out, void **va_out)
{
	u32 c, off, s, idx;

	if (unlikely(pa < slab->pa_min || pa >= slab->pa_max))
		return false;

	if (likely(slab->chunk_lut)) {
		u32 lut_idx = (pa >> ZTE_WOE_RX_SLAB_CHUNK_SHIFT) -
			      slab->lut_base;

		if (unlikely(lut_idx >= slab->lut_len))
			return false;
		c = slab->chunk_lut[lut_idx];
		if (unlikely(c >= slab->num_chunks))
			return false;
		off = pa - slab->chunk_pa[c];
		s = off >> ZTE_WOE_RX_SLAB_SLOT_SHIFT;
		idx = (c << ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK_SHIFT) + s;
		if (slot_idx_out)
			*slot_idx_out = idx;
		if (slot_pa_out)
			*slot_pa_out = slab->slot_pa[idx];
		if (va_out)
			*va_out = (u8 *)slab->chunk_va[c] + off;
		return true;
	}

	for (c = 0; c < slab->num_chunks; c++) {
		off = pa - slab->chunk_pa[c];

		if (off < ZTE_WOE_RX_SLAB_CHUNK_SIZE) {
			s = off >> ZTE_WOE_RX_SLAB_SLOT_SHIFT;
			idx = (c << ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK_SHIFT) + s;

			if (slot_idx_out)
				*slot_idx_out = idx;
			if (slot_pa_out)
				*slot_pa_out = slab->slot_pa[idx];
			if (va_out)
				*va_out = (u8 *)slab->chunk_va[c] + off;
			return true;
		}
	}
	return false;
}

static bool zte_woe_rx_slab_locate(const struct zte_woe_rx_slab *slab, u32 pa,
				   u32 *slot_idx_out, u32 *slot_pa_out,
				   void **va_out)
{
	if (unlikely(!smp_load_acquire(&slab->active)))
		return false;
	return zte_woe_rx_slab_locate_raw(slab, pa, slot_idx_out, slot_pa_out,
					  va_out);
}

static void zte_woe_rx_slab_seed_locked(struct zte_woe_rx_slab *slab)
{
	u32 c, s;

	slab->free_ring.prod = 0;
	slab->free_ring.cons = 0;
	for (c = 0; c < slab->num_chunks; c++) {
		for (s = 0; s < ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK; s++) {
			u32 idx = (c << ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK_SHIFT) +
				  s;
			u32 pa = slab->chunk_pa[c] +
				 (s << ZTE_WOE_RX_SLAB_SLOT_SHIFT);

			slab->slot_pa[idx] = pa;
			WRITE_ONCE(slab->slot_in_pool[idx], 1U);
			slab->free_ring.entries[idx] = idx;
		}
	}
	smp_store_release(&slab->free_ring.prod,
			  slab->num_slots & slab->free_ring.mask);
}

static void zte_woe_rx_slab_exit_locked(struct zte_woe_dev *w,
					struct zte_woe_port_ctx *p)
{
	struct zte_woe_rx_slab *slab = &p->rx_slab;
	unsigned long flags;
	u32 c;

	if (!slab->active && !slab->num_chunks && !slab->free_ring.entries &&
	    !slab->slot_pa && !slab->slot_in_pool && !slab->chunk_lut)
		return;

	spin_lock_irqsave(&slab->prod_lock, flags);
	if (slab->active) {
		smp_store_release(&slab->active, false);
		atomic_dec(&w->rx_slab_active_cnt);
	}
	spin_unlock_irqrestore(&slab->prod_lock, flags);

	/* Ensure all softirq/NAPI IDM recycle readers observe active == false */
	synchronize_rcu();

	for (c = 0; c < slab->num_chunks; c++) {
		if (slab->chunk_va[c]) {
			dma_free_coherent(w->dev, ZTE_WOE_RX_SLAB_CHUNK_SIZE,
					  slab->chunk_va[c], slab->chunk_pa[c]);
			slab->chunk_va[c] = NULL;
			slab->chunk_pa[c] = 0;
		}
	}
	kfree(slab->chunk_lut);
	slab->chunk_lut = NULL;
	slab->lut_base = 0;
	slab->lut_len = 0;
	kfree(slab->slot_in_pool);
	slab->slot_in_pool = NULL;
	kfree(slab->slot_pa);
	slab->slot_pa = NULL;
	kfree(slab->free_ring.entries);
	slab->free_ring.entries = NULL;
	slab->free_ring.mask = 0;
	slab->free_ring.prod = 0;
	slab->free_ring.cons = 0;
	slab->num_chunks = 0;
	slab->num_slots = 0;
	slab->pa_min = 0;
	slab->pa_max = 0;
}

int zte_woe_rx_slab_init(u32 woe_id, u32 num_slots)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_port_ctx *p;
	struct zte_woe_rx_slab *slab;
	void *rej_va[ZTE_WOE_RX_SLAB_REJECT_MAX];
	dma_addr_t rej_pa[ZTE_WOE_RX_SLAB_REJECT_MAX];
	u32 rej_cnt = 0;
	u32 want_chunks, c, min_pa = U32_MAX, max_pa = 0;
	bool all_chunk_aligned = true;
	u64 dma_limit;
	int ret = 0;

	if (!zte_woe_port_valid(w, woe_id))
		return -ENODEV;

	if (!num_slots)
		num_slots = (woe_id == 0U) ? 3072U : 8192U;
	want_chunks = clamp_t(u32,
			      DIV_ROUND_UP(num_slots,
					   ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK),
			      8U, ZTE_WOE_RX_SLAB_MAX_CHUNKS);

	mutex_lock(&w->lock);
	p = &w->ports[woe_id];
	slab = &p->rx_slab;

	if (slab->active) {
		if (slab->num_chunks >= want_chunks) {
			unsigned long flags;

			spin_lock_irqsave(&slab->prod_lock, flags);
			zte_woe_rx_slab_seed_locked(slab);
			spin_unlock_irqrestore(&slab->prod_lock, flags);
			mutex_unlock(&w->lock);
			zx279133_wifi_sync_rls_irq();
			return 0;
		}
		zte_woe_rx_slab_exit_locked(w, p);
	}

	slab->free_ring.entries = kcalloc(ZTE_WOE_SPSC_RING_SIZE, sizeof(u32),
					  GFP_KERNEL);
	if (!slab->free_ring.entries) {
		mutex_unlock(&w->lock);
		return -ENOMEM;
	}
	slab->free_ring.mask = ZTE_WOE_SPSC_RING_SIZE - 1U;

	dma_limit = zte_woe_is_132(w) ? ZTE_WOE_ZX132_DMA_MAX_PA :
					(1ULL << 32);

	c = 0;
	while (c < want_chunks) {
		dma_addr_t dma = 0;
		void *va;

		va = dma_alloc_coherent(w->dev, ZTE_WOE_RX_SLAB_CHUNK_SIZE,
					&dma, GFP_KERNEL | GFP_DMA32);
		if (!va) {
			ret = -ENOMEM;
			break;
		}
		if ((u64)dma + ZTE_WOE_RX_SLAB_CHUNK_SIZE > dma_limit ||
		    (dma & (ZTE_WOE_RX_SLAB_SLOT_SIZE - 1U))) {
			if (rej_cnt < ZTE_WOE_RX_SLAB_REJECT_MAX) {
				rej_va[rej_cnt] = va;
				rej_pa[rej_cnt] = dma;
				rej_cnt++;
				continue;
			}
			dma_free_coherent(w->dev, ZTE_WOE_RX_SLAB_CHUNK_SIZE,
					  va, dma);
			if (c < 32U)
				dev_err(w->dev,
					"WOE%u RX slab chunk %pa exceeds DMA limit %#llx\n",
					woe_id, &dma, dma_limit);
			ret = -ERANGE;
			break;
		}
		slab->chunk_va[c] = va;
		slab->chunk_pa[c] = lower_32_bits(dma);
		if (slab->chunk_pa[c] & (ZTE_WOE_RX_SLAB_CHUNK_SIZE - 1U))
			all_chunk_aligned = false;
		if (slab->chunk_pa[c] < min_pa)
			min_pa = slab->chunk_pa[c];
		if (slab->chunk_pa[c] + ZTE_WOE_RX_SLAB_CHUNK_SIZE > max_pa)
			max_pa = slab->chunk_pa[c] + ZTE_WOE_RX_SLAB_CHUNK_SIZE;
		c++;
	}

	while (rej_cnt--)
		dma_free_coherent(w->dev, ZTE_WOE_RX_SLAB_CHUNK_SIZE,
				  rej_va[rej_cnt], rej_pa[rej_cnt]);

	slab->num_chunks = c;
	if (ret && c >= 32U) {
		dev_warn(w->dev,
			 "WOE%u RX slab proceeding with %u/%u chunks (%u slots)\n",
			 woe_id, c, want_chunks,
			 c * ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK);
		ret = 0;
	}
	if (ret) {
		zte_woe_rx_slab_exit_locked(w, p);
		mutex_unlock(&w->lock);
		return ret;
	}

	slab->num_slots = c * ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK;
	slab->slot_pa = kcalloc(slab->num_slots, sizeof(u32), GFP_KERNEL);
	slab->slot_in_pool = kcalloc(slab->num_slots, sizeof(u8), GFP_KERNEL);
	if (!slab->slot_pa || !slab->slot_in_pool) {
		zte_woe_rx_slab_exit_locked(w, p);
		mutex_unlock(&w->lock);
		return -ENOMEM;
	}

	if (all_chunk_aligned && max_pa > min_pa) {
		u32 lut_base = min_pa >> ZTE_WOE_RX_SLAB_CHUNK_SHIFT;
		u32 lut_len = ((max_pa - 1U) >> ZTE_WOE_RX_SLAB_CHUNK_SHIFT) -
			      lut_base + 1U;

		if (lut_len <= ZTE_WOE_RX_SLAB_LUT_MAX) {
			slab->chunk_lut = kmalloc(lut_len, GFP_KERNEL);
			if (slab->chunk_lut) {
				u32 i;

				memset(slab->chunk_lut,
				       ZTE_WOE_RX_SLAB_LUT_NONE, lut_len);
				for (i = 0; i < c; i++)
					slab->chunk_lut[
						(slab->chunk_pa[i] >>
						 ZTE_WOE_RX_SLAB_CHUNK_SHIFT) -
						lut_base] = (u8)i;
				slab->lut_base = lut_base;
				slab->lut_len = lut_len;
			}
		}
	}

	slab->pa_min = min_pa;
	slab->pa_max = max_pa;
	atomic64_set(&slab->pop_cnt, 0);
	atomic64_set(&slab->recycle_cnt, 0);
	atomic64_set(&slab->dup_recycle_cnt, 0);
	atomic64_set(&slab->unknown_pa_cnt, 0);
	atomic64_set(&slab->empty_cnt, 0);
	atomic_set(&slab->need_wakeup, 0);

	zte_woe_rx_slab_seed_locked(slab);
	smp_store_release(&slab->active, true);
	atomic_inc(&w->rx_slab_active_cnt);
	mutex_unlock(&w->lock);
	zx279133_wifi_sync_rls_irq();

	dev_info(w->dev,
		 "WOE%u coherent RX slab ready: %u x 256KiB (%u slots, PA %#x..%#x, lut=%u)\n",
		 woe_id, slab->num_chunks, slab->num_slots,
		 slab->pa_min, slab->pa_max, slab->lut_len);
	return 0;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_init);

void zte_woe_rx_slab_exit(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (!zte_woe_port_valid(w, woe_id))
		return;
	mutex_lock(&w->lock);
	zte_woe_rx_slab_exit_locked(w, &w->ports[woe_id]);
	mutex_unlock(&w->lock);
	zx279133_wifi_sync_rls_irq();
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_exit);

void zte_woe_rx_slab_reset(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_rx_slab *slab;
	unsigned long flags;

	if (!zte_woe_port_valid(w, woe_id))
		return;
	slab = &w->ports[woe_id].rx_slab;
	spin_lock_irqsave(&slab->prod_lock, flags);
	if (slab->active)
		zte_woe_rx_slab_seed_locked(slab);
	spin_unlock_irqrestore(&slab->prod_lock, flags);
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_reset);

u32 zte_woe_rx_slab_pop_batch(u32 woe_id, u32 *pa_out, u32 max_count)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_rx_slab *slab;
	struct zte_woe_spsc_pa_ring *r;
	u32 cons, prod, avail, n, i;

	if (unlikely(!zte_woe_port_valid(w, woe_id) || !pa_out || !max_count))
		return 0;

	rcu_read_lock();
	slab = &w->ports[woe_id].rx_slab;
	if (unlikely(!smp_load_acquire(&slab->active))) {
		rcu_read_unlock();
		return 0;
	}

	r = &slab->free_ring;
	cons = r->cons;
	prod = smp_load_acquire(&r->prod);
	avail = (prod - cons) & r->mask;
	if (unlikely(!avail)) {
		atomic_set(&slab->need_wakeup, 1);
		smp_mb();
		prod = smp_load_acquire(&r->prod);
		avail = (prod - cons) & r->mask;
		if (likely(!avail)) {
			atomic64_inc(&slab->empty_cnt);
			rcu_read_unlock();
			return 0;
		}
		atomic_set(&slab->need_wakeup, 0);
	}

	n = min(avail, max_count);
	for (i = 0; i < n; i++) {
		u32 slot_idx = r->entries[cons];

		cons = (cons + 1U) & r->mask;
		WRITE_ONCE(slab->slot_in_pool[slot_idx], 0U);
		pa_out[i] = slab->slot_pa[slot_idx];
	}
	smp_store_release(&r->cons, cons);
	atomic64_add(n, &slab->pop_cnt);
	rcu_read_unlock();
	return n;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_pop_batch);

bool zte_woe_rx_slab_pop_pa(u32 woe_id, u32 *pa_out)
{
	return zte_woe_rx_slab_pop_batch(woe_id, pa_out, 1U) == 1U;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_pop_pa);

static void zte_woe_rx_slab_maybe_wake(struct zte_woe_port_ctx *p)
{
	const struct zte_woe_wifi_ops *ops;
	unsigned long flags;
	void *priv;

	smp_mb();
	if (likely(!atomic_xchg(&p->rx_slab.need_wakeup, 0)))
		return;
	spin_lock_irqsave(&p->tx_lock, flags);
	ops = p->wifi_ops;
	priv = p->wifi_priv;
	spin_unlock_irqrestore(&p->tx_lock, flags);
	if (ops && ops->notify_rx_ready)
		ops->notify_rx_ready(priv, p->woe_id);
}

static u32 zte_woe_rx_slab_recycle_port_batch(struct zte_woe_port_ctx *p,
					      const u32 *pas, u32 count,
					      u32 *miss_pas)
{
	struct zte_woe_rx_slab *slab = &p->rx_slab;
	struct zte_woe_spsc_pa_ring *r = &slab->free_ring;
	unsigned long flags;
	u32 i, prod, cons, recycled = 0, dups = 0, misses = 0;

	if (unlikely(!smp_load_acquire(&slab->active))) {
		for (i = 0; i < count; i++) {
			if (pas[i])
				miss_pas[misses++] = pas[i];
		}
		return misses;
	}

	spin_lock_irqsave(&slab->prod_lock, flags);
	if (unlikely(!slab->active)) {
		spin_unlock_irqrestore(&slab->prod_lock, flags);
		for (i = 0; i < count; i++) {
			if (pas[i])
				miss_pas[misses++] = pas[i];
		}
		return misses;
	}

	prod = r->prod;
	cons = smp_load_acquire(&r->cons);
	for (i = 0; i < count; i++) {
		u32 pa = pas[i];
		u32 slot_idx, next;

		if (unlikely(!pa))
			continue;
		if (unlikely(!zte_woe_rx_slab_locate_raw(slab, pa, &slot_idx,
							 NULL, NULL))) {
			miss_pas[misses++] = pa;
			continue;
		}
		if (unlikely(READ_ONCE(slab->slot_in_pool[slot_idx]))) {
			dups++;
			continue;
		}
		next = (prod + 1U) & r->mask;
		if (unlikely(next == cons)) {
			cons = smp_load_acquire(&r->cons);
			if (unlikely(next == cons))
				continue;
		}
		WRITE_ONCE(slab->slot_in_pool[slot_idx], 1U);
		r->entries[prod] = slot_idx;
		prod = next;
		recycled++;
	}

	if (likely(recycled)) {
		smp_store_release(&r->prod, prod);
		atomic64_add(recycled, &slab->recycle_cnt);
	}
	if (unlikely(dups))
		atomic64_add(dups, &slab->dup_recycle_cnt);
	spin_unlock_irqrestore(&slab->prod_lock, flags);
	if (likely(recycled))
		zte_woe_rx_slab_maybe_wake(p);

	return misses;
}

static bool zte_woe_rx_slab_recycle_port(struct zte_woe_port_ctx *p, u32 pa)
{
	u32 miss;

	return zte_woe_rx_slab_recycle_port_batch(p, &pa, 1U, &miss) == 0U;
}

bool zte_woe_rx_slab_recycle_pa(u32 woe_id, u32 pa)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	if (unlikely(!zte_woe_port_valid(w, woe_id) || !pa))
		return false;
	if (likely(zte_woe_rx_slab_recycle_port(&w->ports[woe_id], pa)))
		return true;
	atomic64_inc(&w->ports[woe_id].rx_slab.unknown_pa_cnt);
	return false;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_recycle_pa);

void zte_woe_rx_slab_recycle_batch(u32 hint_woe_id, const u32 *pas, u32 count)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	u32 rem[ZTE_WOE_RX_SLAB_RECYCLE_BATCH_MAX];
	u32 start, off = 0;

	if (unlikely(!w || !pas || !count))
		return;

	/* Map ZX279133 FREE_RING4 (ring 2) hint -> WOE1 (port 1) first */
	start = (hint_woe_id < w->soc->num_ports) ? hint_woe_id :
		(w->soc->num_ports - 1U);

	while (off < count) {
		u32 chunk = min_t(u32, count - off,
				  ZTE_WOE_RX_SLAB_RECYCLE_BATCH_MAX);
		u32 misses, i;

		misses = zte_woe_rx_slab_recycle_port_batch(&w->ports[start],
							    pas + off, chunk,
							    rem);
		for (i = 0; misses && i < w->soc->num_ports; i++) {
			if (i == start)
				continue;
			misses = zte_woe_rx_slab_recycle_port_batch(
				&w->ports[i], rem, misses, rem);
		}
		if (unlikely(misses))
			atomic64_add(misses,
				     &w->ports[start].rx_slab.unknown_pa_cnt);
		off += chunk;
	}
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_recycle_batch);

bool zte_woe_rx_slab_recycle_any(u32 hint_woe_id, u32 pa)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	u32 i, start;

	if (unlikely(!w || !pa))
		return false;
	/* Map ZX279133 FREE_RING4 (ring 2) hint -> WOE1 (port 1) first */
	start = (hint_woe_id < w->soc->num_ports) ? hint_woe_id :
		(w->soc->num_ports - 1U);
	if (likely(zte_woe_rx_slab_recycle_port(&w->ports[start], pa)))
		return true;
	for (i = 0; i < w->soc->num_ports; i++) {
		if (i == start)
			continue;
		if (zte_woe_rx_slab_recycle_port(&w->ports[i], pa))
			return true;
	}
	atomic64_inc(&w->ports[start].rx_slab.unknown_pa_cnt);
	return false;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_recycle_any);

void *zte_woe_rx_slab_pa_to_va(u32 woe_id, u32 pa, u32 *slot_pa_out)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	void *va = NULL;
	u32 i;

	if (unlikely(!w || !pa))
		return NULL;

	rcu_read_lock();
	if (woe_id < w->soc->num_ports &&
	    zte_woe_rx_slab_locate(&w->ports[woe_id].rx_slab, pa, NULL,
				   slot_pa_out, &va)) {
		rcu_read_unlock();
		return va;
	}
	for (i = 0; i < w->soc->num_ports; i++) {
		if (i == woe_id)
			continue;
		if (zte_woe_rx_slab_locate(&w->ports[i].rx_slab, pa, NULL,
					   slot_pa_out, &va)) {
			rcu_read_unlock();
			return va;
		}
	}
	rcu_read_unlock();
	return NULL;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_pa_to_va);

void zte_woe_rx_slab_poll_recycle(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	u32 r, max_r;

	if (unlikely(!zte_woe_port_valid(w, woe_id)))
		return;
	/*
	 * BMU/TM/Reorder releases <2 KiB external WOE RX buffers for both
	 * Band 0 and Band 1 into FREE_RING2 (ring 0); always drain all active
	 * IDM release rings (0..1 on ZX279132, 0..2 on ZX279133).
	 */
	max_r = zte_woe_is_132(w) ? 2U : 3U;
	for (r = 0; r < max_r; r++)
		zte_wifi_poll_rx_recycle(r);
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_poll_recycle);

u32 zte_woe_rx_slab_avail(u32 woe_id)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);
	struct zte_woe_rx_slab *slab;
	u32 prod, cons;

	if (unlikely(!zte_woe_port_valid(w, woe_id)))
		return 0;
	slab = &w->ports[woe_id].rx_slab;
	if (unlikely(!smp_load_acquire(&slab->active)))
		return 0;
	prod = smp_load_acquire(&slab->free_ring.prod);
	cons = smp_load_acquire(&slab->free_ring.cons);
	return (prod - cons) & slab->free_ring.mask;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_avail);

bool zte_woe_rx_slab_any_active(void)
{
	struct zte_woe_dev *w = READ_ONCE(g_zte_woe);

	return w && atomic_read(&w->rx_slab_active_cnt) > 0;
}
EXPORT_SYMBOL_GPL(zte_woe_rx_slab_any_active);

#ifdef CONFIG_DEBUG_FS
static int zx279133_woe_debugfs_show(struct seq_file *s, void *unused)
{
	struct zte_woe_dev *w = s->private;
	unsigned int i;

	if (zte_woe_is_132(w)) {
		seq_printf(s, "soc=zx279132-dual mmio=%pa size=%#llx ddr_mode=%s woe_ddr=%pa size=%lluMiB tkpla=0(rdp=0)\n",
			   &w->reg_phys, (unsigned long long)w->reg_size,
			   w->has_reserved_ddr ? "reserved" : "dynamic-coherent",
			   &w->ddr_phys, (unsigned long long)(w->ddr_size >> 20));
	} else {
		seq_printf(s, "soc=zx279133-unified mmio=%pa size=%#llx ddr_mode=%s woe_ddr=%pa size=%lluMiB tkpla=%u(rdp=%u) rx_en=%#x rx_sta=%#x stray=%#x\n",
			   &w->reg_phys, (unsigned long long)w->reg_size,
			   w->has_reserved_ddr ? "reserved" : "dynamic-coherent",
			   &w->ddr_phys, (unsigned long long)(w->ddr_size >> 20),
			   w->tkpla_initialized ? 1U : 0U, w->tkpla_rdp,
			   readl(w->base + ZX133_WOE_RX_INT_EN),
			   readl(w->base + ZX133_WOE_RX_THROW_INT_STA),
			   READ_ONCE(w->last_133_rx_stray));
	}
	for (i = 0; i < w->soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];
		u32 ctrl = zte_woe_readl(p, zte_woe_ctrl_reg(w));

		seq_printf(s,
			   "woe%u: reg=%pa init=%u en=%u db=%s ddr=%pa (%zuMiB) tok=%u..%u tx_irq=%d rx_irq=%d ctrl=%#010x tx_irqs=%lld rx_irqs=%lld batches=%lld o1=%lld def=%lld cpu_busy=%lld heals=%lld\n",
			   i, &p->reg_phys, p->initialized ? 1U : 0U,
			   p->enabled ? 1U : 0U,
			   p->hw_tx_doorbell ? "hw" : "cpu",
			   &p->ddr_phys, p->ddr_size >> 20,
			   p->token_start,
			   p->token_count ? (p->token_start + p->token_count - 1U) : 0U,
			   p->tx_irq, p->rx_irq, ctrl,
			   (long long)atomic64_read(&p->tx_irq_count),
			   (long long)atomic64_read(&p->rx_irq_count),
			   (long long)atomic64_read(&p->tx_free_batches),
			   (long long)atomic64_read(&p->tx_o1_advances),
			   (long long)atomic64_read(&p->tx_tkpla_deferred),
			   (long long)atomic64_read(&p->cpu_dmad_busy),
			   (long long)atomic64_read(&p->irq_storm_heals));
		if (smp_load_acquire(&p->rx_slab.active)) {
			seq_printf(s,
				   "  rx_slab: chunks=%u slots=%u avail=%u pa=%#x..%#x pop=%lld rec=%lld dup=%lld unk=%lld empty=%lld\n",
				   p->rx_slab.num_chunks, p->rx_slab.num_slots,
				   zte_woe_rx_slab_avail(i),
				   p->rx_slab.pa_min, p->rx_slab.pa_max,
				   (long long)atomic64_read(&p->rx_slab.pop_cnt),
				   (long long)atomic64_read(&p->rx_slab.recycle_cnt),
				   (long long)atomic64_read(&p->rx_slab.dup_recycle_cnt),
				   (long long)atomic64_read(&p->rx_slab.unknown_pa_cnt),
				   (long long)atomic64_read(&p->rx_slab.empty_cnt));
		}
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx279133_woe_debugfs);
#endif

static int zx279133_woe_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	const struct zte_woe_soc_data *soc;
	struct device_node *mem_np;
	struct reserved_mem *rmem;
	struct zte_woe_dev *w;
	struct resource *res;
	unsigned int i;

	soc = of_device_get_match_data(dev);
	if (!soc)
		return -EINVAL;

	{
		struct device_node *nppt_np =
			of_find_compatible_node(NULL, NULL, "zte,zx279133-nppt");
		bool ext_desc_32b = nppt_np &&
			of_property_read_bool(nppt_np, "zte,woe-ext-desc-32b");

		of_node_put(nppt_np);
		if (ext_desc_32b)
			return -ENODEV;
	}

	w = devm_kzalloc(dev, sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;

	w->dev = dev;
	w->soc = soc;
	mutex_init(&w->lock);
	spin_lock_init(&w->tkpla_lock);
	spin_lock_init(&w->hw_reg_lock);
	tasklet_setup(&w->tkpla_tasklet, zte_woe_133_tkpla_tasklet_fn);
	INIT_DELAYED_WORK(&w->irq_133_heal_work, zte_woe_133_irq_heal_work_fn);

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res)
		return -ENODEV;

	/*
	 * WOE is a sub-window of the nppt register block: 0x19200000..0x1927ffff
	 * sits inside 0x19000000 + 16 MiB, which the NPU driver claims as a whole
	 * with devm_platform_ioremap_resource().  Reserving it here with
	 * devm_ioremap_resource() makes whichever driver probes second fail
	 * with -EBUSY, so map it without claiming the range; the NPU keeps
	 * ownership of the enclosing window (and must never reset it
	 * wholesale, or it would wipe these registers).
	 */
	w->base = devm_ioremap(dev, res->start, resource_size(res));
	if (!w->base)
		return -ENOMEM;
	w->reg_phys = res->start;
	w->reg_size = resource_size(res);

	{
		int ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));

		if (ret)
			return dev_err_probe(dev, ret,
					     "failed to set 32-bit DMA mask\n");
	}
	atomic_set(&w->rx_slab_active_cnt, 0);

	mem_np = of_parse_phandle(dev->of_node, "memory-region", 0);
	if (mem_np) {
		rmem = of_reserved_mem_lookup(mem_np);
		of_node_put(mem_np);
		if (!rmem)
			return -EPROBE_DEFER;
		w->ddr_phys = rmem->base;
		w->ddr_size = rmem->size;
		w->has_reserved_ddr = true;
	} else {
		w->has_reserved_ddr = false;
	}

	if (!soc->is_zx279132) {
		w->shared_tx_irq = platform_get_irq_optional(pdev, 0);
		w->shared_rx_irq = platform_get_irq_optional(pdev, 1);
	}

	for (i = 0; i < soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];

		p->parent = w;
		p->woe_id = i;
		spin_lock_init(&p->tx_lock);
		spin_lock_init(&p->rx_slab.prod_lock);
		INIT_DELAYED_WORK(&p->irq_heal_work, zte_woe_irq_heal_work_fn);
		tasklet_setup(&p->rx_recycle_tasklet,
			      zte_woe_rx_recycle_tasklet_fn);

		if (soc->is_zx279132) {
			p->reg_phys = w->reg_phys + i * ZTE_WOE_PORT_REG_STRIDE;
			p->regs = w->base + i * ZTE_WOE_PORT_REG_STRIDE;
			p->tx_irq = platform_get_irq_optional(pdev, i * 2);
			p->rx_irq = platform_get_irq_optional(pdev, i * 2 + 1);
		} else {
			p->reg_phys = w->reg_phys;
			p->regs = w->base;
			p->tx_irq = w->shared_tx_irq;
			p->rx_irq = w->shared_rx_irq;
		}

		if (w->has_reserved_ddr) {
			resource_size_t off =
				(resource_size_t)i * ZTE_WOE_PER_PORT_DDR_SIZE;

			p->ddr_phys = w->ddr_phys + min(off, w->ddr_size);
			p->ddr_size = (w->ddr_size > off) ?
				min_t(size_t, ZTE_WOE_PER_PORT_DDR_SIZE,
				      w->ddr_size - off) : 0;
		}
	}

	platform_set_drvdata(pdev, w);
	mutex_lock(&g_zte_woe_singleton_lock);
	WRITE_ONCE(g_zte_woe, w);
	mutex_unlock(&g_zte_woe_singleton_lock);

#ifdef CONFIG_DEBUG_FS
	w->debugfs = debugfs_create_file("zx279133_woe", 0400, NULL, w,
					 &zx279133_woe_debugfs_fops);
	w->debugfs_alias = debugfs_create_file("zte_woe", 0400, NULL, w,
					       &zx279133_woe_debugfs_fops);
#endif
	dev_info(dev,
		 "ZTE WOE (%s) ready: mmio %pa..%pa, %s %pa (%llu MiB, %u ports, quiescent)\n",
		 soc->is_zx279132 ? "zx279132 dual-engine" : "zx279133 unified",
		 &res->start, &res->end,
		 w->has_reserved_ddr ? "woe_ddr" : "dynamic-coherent",
		 &w->ddr_phys, (unsigned long long)(w->ddr_size >> 20),
		 soc->num_ports);
	return 0;
}

static void zx279133_woe_remove(struct platform_device *pdev)
{
	struct zte_woe_dev *w = platform_get_drvdata(pdev);
	unsigned int i;

#ifdef CONFIG_DEBUG_FS
	debugfs_remove(w->debugfs_alias);
	debugfs_remove(w->debugfs);
#endif
	cancel_delayed_work_sync(&w->irq_133_heal_work);
	if (!zte_woe_is_132(w) && w->shared_irq_users) {
		unsigned long flags;
		bool en_tx, en_rx;

		spin_lock_irqsave(&w->hw_reg_lock, flags);
		writel(0U, w->base + ZX133_WOE_TX_INT_EN);
		writel(0U, w->base + ZX133_WOE_TX_INT_STATUS);
		writel(0U, w->base + ZX133_WOE_RX_INT_EN);
		writel(ZX133_WOE_RX_CLR_ALL_VAL,
		       w->base + ZX133_WOE_RX_THROW_INT_CLR);
		en_tx = w->tx_133_irq_disabled;
		en_rx = w->rx_133_irq_disabled;
		w->tx_133_irq_disabled = false;
		w->rx_133_irq_disabled = false;
		spin_unlock_irqrestore(&w->hw_reg_lock, flags);

		if (en_tx && w->shared_tx_irq > 0)
			enable_irq(w->shared_tx_irq);
		if (en_rx && w->shared_rx_irq > 0)
			enable_irq(w->shared_rx_irq);
		if (w->shared_tx_irq > 0)
			free_irq(w->shared_tx_irq, w);
		if (w->shared_rx_irq > 0)
			free_irq(w->shared_rx_irq, w);
		w->shared_irq_users = 0;
	}
	if (!zte_woe_is_132(w))
		tasklet_kill(&w->tkpla_tasklet);
	for (i = 0; i < w->soc->num_ports; i++) {
		struct zte_woe_port_ctx *p = &w->ports[i];

		cancel_delayed_work_sync(&p->irq_heal_work);
		if (p->irqs_requested && zte_woe_is_132(w)) {
			unsigned long flags;
			bool en_tx, en_rx;

			spin_lock_irqsave(&p->tx_lock, flags);
			zte_woe_writel(p, ZX132_WOE_TX_INT_CFG, 0);
			zte_woe_writel(p, ZX132_WOE_TX_INT_STATUS, 0);
			zte_woe_writel(p, ZX132_WOE_RX_INT_CFG, 0);
			zte_woe_writel(p, ZX132_WOE_RX_INT_CLEAR, 0U);
			en_tx = p->tx_irq_disabled;
			en_rx = p->rx_irq_disabled;
			p->tx_irq_disabled = false;
			p->rx_irq_disabled = false;
			spin_unlock_irqrestore(&p->tx_lock, flags);

			if (en_tx && p->tx_irq > 0)
				enable_irq(p->tx_irq);
			if (en_rx && p->rx_irq > 0)
				enable_irq(p->rx_irq);
			if (p->tx_irq > 0)
				free_irq(p->tx_irq, p);
			if (p->rx_irq > 0)
				free_irq(p->rx_irq, p);
		}
		p->irqs_requested = false;
		tasklet_kill(&p->rx_recycle_tasklet);
		if (p->initialized)
			zte_woe_writel(p, zte_woe_ctrl_reg(w), 0);
		WRITE_ONCE(p->enabled, false);
		zte_woe_rx_slab_exit_locked(w, p);
		if (p->dyn_alloc && p->ddr_virt) {
			dma_free_coherent(w->dev, p->ddr_size, p->ddr_virt,
					  p->ddr_phys);
			p->ddr_virt = NULL;
			p->dyn_alloc = false;
		}
	}
	mutex_lock(&g_zte_woe_singleton_lock);
	if (READ_ONCE(g_zte_woe) == w)
		WRITE_ONCE(g_zte_woe, NULL);
	mutex_unlock(&g_zte_woe_singleton_lock);
	zx279133_wifi_notify_woe_mode(false);
}

static const struct zte_woe_soc_data zx132_woe_soc_data = {
	.is_zx279132 = true,
	.num_ports = 2U,
};

static const struct zte_woe_soc_data zx133_woe_soc_data = {
	.is_zx279132 = false,
	.num_ports = 2U,
};

static const struct of_device_id zx279133_woe_of_match[] = {
	{ .compatible = "zte,zx279132-woe", .data = &zx132_woe_soc_data },
	{ .compatible = "zte,zx279132-woe-ddr", .data = &zx132_woe_soc_data },
	{ .compatible = "zte,zx279133-woe", .data = &zx133_woe_soc_data },
	{ .compatible = "zte,zx279133-woe-ddr", .data = &zx133_woe_soc_data },
	{ }
};

struct platform_driver zx279133_woe_driver = {
	.probe = zx279133_woe_probe,
	.remove = zx279133_woe_remove,
	.driver = {
		.name = "zx279133-woe",
		.of_match_table = zx279133_woe_of_match,
	},
};
