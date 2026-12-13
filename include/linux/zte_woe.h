/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ZTE_WOE_H
#define _LINUX_ZTE_WOE_H

#include <asm/barrier.h>
#include <linux/bitops.h>
#include <linux/netdevice.h>
#include <linux/processor.h>
#include <linux/types.h>

/*
 * ZTE ZX279132 / ZX279133 Hardware Wi-Fi Offload Engine (WOE)
 *
 * Physical MMIO window (unified across both SoCs): 0x19200000 size 0x80000.
 *  - ZX279132 (G7615): Dual independent WOE engines:
 *      WOE0 = 0x19200000 (GIC SPI 230/231, NPU port 49, TM RED Q377)
 *      WOE1 = 0x19240000 (GIC SPI 232/233, NPU port 50, TM RED Q378)
 *  - ZX279133 (F7615UV3b/G7615AV5/SK-D849N): Unified multi-ring WOE engine
 *      at base + 0x4000 (0x19204000..0x19205b2c, GIC SPI 172/173, 6 TX / 6 RX)
 *
 * Register maps verified against OEM g7615-ct/np.ko, sg351/woe.ko,
 * sr1010/np.ko, and G7615 V1 real-hardware validation (Issue #49).
 */

#define ZTE_WOE_MAX_PORTS		2U
#define ZTE_WOE_PORT_REG_STRIDE		0x40000U
#define ZTE_WOE_MMIO_PHYS_BASE		0x19200000ULL
#define ZTE_WOE_MMIO_WINDOW_SIZE	0x80000U

/* Safe DMA upper bound on ZX279132 (avoids reserved/TrustZone carveouts) */
#define ZTE_WOE_ZX132_DMA_MAX_PA	0x9ba00000ULL

/* Tuning boundaries (MT7916 WFDMA MAX_CNT is 12-bit -> max 4095) */
#define ZTE_WOE_WFDMA_MAX_SAFE_DEPTH	2048U
#define ZTE_WOE_RING_DEPTH_2K		2048U
#define ZTE_WOE_RING_DEPTH_4K		4096U
#define ZTE_WOE_TX_FREE_BATCH		128U
#define ZTE_WOE_SPSC_RING_SIZE		16384U
#define ZTE_WOE_REORDER_MAX_BAIDS	32U
#define ZTE_WOE_REORDER_DEFAULT_BAIDS	24U

/* =========================================================================
 * ZX279132 Dual-Engine WOE Registers (WOE0=+0x00000, WOE1=+0x40000)
 * ========================================================================= */
#define ZX132_WOE_CTRL			0x0000U
#define   ZTE_WOE_CTRL_TX_EN		BIT(0)
#define   ZTE_WOE_CTRL_RX_EN		BIT(1)
#define   ZTE_WOE_CTRL_ENABLE		BIT(2)
#define ZX132_WOE_TX_INVALID_SIGN	0x0508U
#define ZX132_WOE_TX_TRIGGERQ_WR_ADDR	0x0044U
#define ZX132_WOE_TX_DMAD_RD_PTR_ADDR	0x0050U
#define ZX132_WOE_TX_DMAD_RD_PTR_MODE	0x0054U
#define ZX132_WOE_NP_SECTIONS_LEN	0x0080U
#define ZX132_WOE_TXD_LEN		0x0084U
#define ZX132_WOE_DMAD_CFG		0x0088U
#define ZX132_WOE_TX_CPU_DMAD_PRI	0x008cU
#define ZX132_WOE_TX_EXTDMAD_RD_TIMEOUT	0x009cU
#define ZX132_WOE_DEFAULT_TXD(n)	(0x00c0U + 4U * (n))
#define ZX132_WOE_DEFAULT_DMAD(n)	(0x0140U + 4U * (n))
#define ZX132_WOE_TX_TXD_SWAP		0x0160U
#define ZX132_WOE_NP_SECTION(n)		(0x0180U + 4U * (n))
#define ZX132_WOE_PAYLOAD_LEN_LOC	0x0240U
#define ZX132_WOE_PAYLOAD_ADDR_LOC_TXD	0x0280U
#define ZX132_WOE_TOKEN_LOC_TXD		0x0284U
#define ZX132_WOE_SDP0_LOC_DMAD		0x02c0U
#define ZX132_WOE_SDP1_LOC_DMAD		0x02c4U

/* ZX279132 TX Rings */
#define ZX132_WOE_TX_BUF_RING_BASE	0x0300U
#define ZX132_WOE_TX_BUF_RING_WR	0x0304U
#define ZX132_WOE_TX_BUF_RING_RD	0x0308U
#define ZX132_WOE_TX_BUF_RING_DEPTH	0x030cU
#define ZX132_WOE_TX_TOK_RING_BASE	0x0314U
#define ZX132_WOE_TX_TOK_RING_WR	0x0318U
#define ZX132_WOE_TX_TOK_RING_RD	0x031cU
#define ZX132_WOE_TX_TOK_RING_DEPTH	0x0320U
#define ZX132_WOE_TX_TXD_RING_BASE	0x0328U
#define ZX132_WOE_TX_TXD_RING_WR	0x032cU
#define ZX132_WOE_TX_TXD_RING_RD	0x0330U
#define ZX132_WOE_TX_TXD_RING_DEPTH	0x0334U

/* ZX279132 CPU-DMAD Ring (strict hardware lockstep: submit only when RD==WR) */
#define ZX132_WOE_TX_CPU_DMAD_RD_UPD	0x0338U
#define ZX132_WOE_TX_CPU_DMAD_BASE	0x033cU
#define ZX132_WOE_TX_CPU_DMAD_WR	0x0340U
#define ZX132_WOE_TX_CPU_DMAD_RD	0x0344U
#define ZX132_WOE_TX_CPU_DMAD_DEPTH	0x0348U
#define ZX132_WOE_TX_CPU_DMAD_INT_THD	0x034cU

/* ZX279132 Wi-Fi DMAD Ring & TX IRQ */
#define ZX132_WOE_TX_DMAD_BASE		0x0350U
#define ZX132_WOE_TX_DMAD_WR		0x0354U
#define ZX132_WOE_TX_DMAD_RD		0x0358U
#define ZX132_WOE_TX_DMAD_DEPTH		0x035cU
#define ZX132_WOE_TX_DMAD_CPU_WR	0x0360U
#define ZX132_WOE_TX_EXT_DMAD_BASE	0x0368U
#define ZX132_WOE_TX_EXT_DMAD_WR	0x036cU
#define ZX132_WOE_TX_EXT_DMAD_RD	0x0370U
#define ZX132_WOE_TX_EXT_DMAD_DEPTH	0x0374U
#define ZX132_WOE_TX_TRIGGER_THD	0x0380U
#define ZX132_WOE_TX_TRIGGER_TIMEOUT	0x03b4U
#define ZX132_WOE_TX_INT_CFG		0x03c0U
#define ZX132_WOE_TX_INT_STATUS		0x03c4U /* NON-W1C: write 0 clears all bits */
#define   ZX132_WOE_TX_INT_DMAD		BIT(0)
#define   ZX132_WOE_TX_INT_CPU_DMAD	BIT(1)
#define ZX132_WOE_TX_PAYLOAD_SIZE	0x0400U
#define ZX132_WOE_TX_RESET_PTRS		0x04c0U

/* ZX279132 RX Ring & RX IRQ */
#define ZX132_WOE_RX_PCIE_WR_ADDR	0x0800U
#define ZX132_WOE_RX_DESC_Q_BASE	0x0804U
#define ZX132_WOE_RX_DESC_Q_WR		0x0808U
#define ZX132_WOE_RX_DESC_Q_RD		0x080cU
#define ZX132_WOE_RX_DESC_Q_DEPTH	0x0810U
#define ZX132_WOE_RX_DESC_Q_THD		0x0814U
#define ZX132_WOE_RX_DESC_Q_TIMER	0x0818U
#define ZX132_WOE_RX_SWAP		0x0848U
#define   ZTE_WOE_RX_DMAD_SWAP_EN	BIT(0)
#define   ZTE_WOE_RX_RXD_SWAP_EN	BIT(1)
#define   ZTE_WOE_RX_SWAP_DEFAULT	(ZTE_WOE_RX_RXD_SWAP_EN | ZTE_WOE_RX_DMAD_SWAP_EN)
#define ZX132_WOE_RX_DESC_LS_LOC	0x0880U
#define ZX132_WOE_RX_DESC_SDP0_LOC	0x0884U
#define ZX132_WOE_RX_MODE		0x08c0U
#define ZX132_WOE_SER_CTRL		0x0900U
#define   ZX132_WOE_SER_MODE_EN		BIT(0)
#define   ZX132_WOE_SER_RX_IDLE		BIT(1)
#define   ZX132_WOE_SER_TX_IDLE		BIT(2)
#define   ZX132_WOE_SER_RXD_RPTR_CLR	BIT(3)
#define   ZX132_WOE_SER_RXD_READ_EMPTY	BIT(4)
#define ZX132_WOE_RX_INT_CFG		0x0940U
#define ZX132_WOE_RX_INT_CLEAR		0x0944U /* write 0xfffffffd + readl barrier */
#define   ZX132_WOE_RX_INT_CLEAR_VAL	0xfffffffdU
#define ZX132_WOE_RX_DESC_Q_CPU_RD_PTR	0x0980U

/* =========================================================================
 * ZX279133 Unified Multi-Ring WOE Registers (offset from 0x19200000)
 * ========================================================================= */
#define ZX133_WOE_REG_BASE_OFF		0x4000U
#define ZX133_WOE_MAX_TX_RINGS		6U
#define ZX133_WOE_MAX_RX_RINGS		6U
#define ZX133_WOE_CTRL			0x4000U
#define ZX133_WOE_TX_WR_REGADDR(r)	(0x4040U + 0x04U * (r))
#define ZX133_WOE_TX_RD_REGADDR(r)	(0x4058U + 0x04U * (r))
#define ZX133_WOE_TX_RD_PTR_EN		0x4070U /* [5:0]=ring en, BIT(6)=incr */
#define ZX133_WOE_TX_MODE_EN		0x4074U /* BIT(0)=dmad, BIT(1)=tok, BIT(2)=qmode, BIT(3)=rpt, BIT(16)=pao */
#define ZX133_WOE_TX_DESC_LEN		0x40c0U /* NP-section length (16) */
#define ZX133_WOE_TXD_LEN		0x40c4U /* MT7916 TXD len (76 = 0x4c) */
#define ZX133_WOE_DMAD_LEN		0x40c8U /* WFDMA DMAD len (16 = 0x10) */
#define ZX133_WOE_TX_CPUDMAD_PRI_EN	0x40ccU /* CPU DMAD priority enable */
#define ZX133_WOE_TX_STOP_IN_THD_MIN	0x40d0U /* TX pause in-threshold min */
#define ZX133_WOE_TX_AGAIN_IN_THD_MIN	0x40d4U /* TX resume in-threshold min */
#define ZX133_WOE_DEFAULT_TXD(n)	(0x4100U + 4U * (n))
#define ZX133_WOE_DEFAULT_DMAD(n)	(0x4180U + 4U * (n))
#define ZX133_WOE_NP_SECTION(n)		(0x41c0U + 4U * (n))
#define ZX133_WOE_PAYLOAD_ADDR_LOC_TXD	0x42c0U
#define ZX133_WOE_TOKEN_LOC_TXD		0x42c4U
#define ZX133_WOE_TXD_LOC_RSVD0		0x42c8U
#define ZX133_WOE_TXD_LOC_RSVD1		0x42ccU
#define ZX133_WOE_SDP0_LOC_DMAD		0x4300U
#define ZX133_WOE_SDP1_LOC_DMAD		0x4304U
#define ZX133_WOE_TX_TOK_RING_BASE(b)	(0x4380U + 0x18U * (b))
#define ZX133_WOE_TX_TOK_RING_WR(b)	(0x4384U + 0x18U * (b))
#define ZX133_WOE_TX_TOK_RING_RD(b)	(0x4388U + 0x18U * (b))
#define ZX133_WOE_TX_TOK_RING_DEPTH(b)	(0x438cU + 0x18U * (b))
#define ZX133_WOE_TX_TXD_RING_BASE(r)	(0x43c8U + 0x18U * (r))
#define ZX133_WOE_TX_TXD_RING_WR(r)	(0x43ccU + 0x18U * (r))
#define ZX133_WOE_TX_TXD_RING_RD(r)	(0x43d0U + 0x18U * (r))
#define ZX133_WOE_TX_TXD_RING_DEPTH(r)	(0x43d4U + 0x18U * (r))
#define ZX133_WOE_TX_CPU_DMAD_RD_UPD(b)	(0x4458U + 0x1cU * (b))
#define ZX133_WOE_TX_CPU_DMAD_BASE(b)	(0x445cU + 0x1cU * (b))
#define ZX133_WOE_TX_CPU_DMAD_WR(b)	(0x4460U + 0x1cU * (b))
#define ZX133_WOE_TX_CPU_DMAD_RD(b)	(0x4464U + 0x1cU * (b))
#define ZX133_WOE_TX_CPU_DMAD_DEPTH(b)	(0x4468U + 0x1cU * (b))
#define ZX133_WOE_TX_DMAD_RING_BASE(r)	(0x44acU + 0x1cU * (r))
#define ZX133_WOE_TX_DMAD_RING_WR(r)	(0x44b0U + 0x1cU * (r))
#define ZX133_WOE_TX_DMAD_RING_RD(r)	(0x44b4U + 0x1cU * (r))
#define ZX133_WOE_TX_DMAD_RING_DEPTH(r)	(0x44b8U + 0x1cU * (r))
#define ZX133_WOE_TX_DMAD_RING_CPU_WR(r) (0x44bcU + 0x1cU * (r))
#define ZX133_WOE_TX_CPU_DMAD_INT_THD(b) (0x45c0U + 0x04U * (b))
#define ZX133_WOE_TX_CPU_DMAD_INT_TO(b)	(0x4600U + 0x04U * (b))
#define ZX133_WOE_TX_TRIG_THD(r)	(0x4644U + 0x04U * (r))
#define ZX133_WOE_TX_TRIG_TO(r)		(0x4680U + 0x04U * (r))
#define ZX133_WOE_TX_TOK_AEPT_THD(b)	(0x46c0U + 0x04U * (b))
#define ZX133_WOE_TX_INT_EN		0x4740U
#define ZX133_WOE_TX_INT_STATUS		0x4748U /* write-0-to-clear */
#define ZX133_WOE_TX_SER_MODE		0x474cU
#define ZX133_WOE_TX_PTR_CLR_RDY	0x4750U
#define ZX133_WOE_TX_RING_EN		0x4754U /* [5:0]=dmad, [11:6]=txd, [14:12]=cpu_dmad */
#define ZX133_WOE_EXT_QUE_MAP0		0x48dcU /* R0..R2 -> TM Q391..393 (9b/ring) */
#define ZX133_WOE_EXT_QUE_MAP1		0x48e0U /* R3..R5 -> TM Q394..396 (9b/ring) */
#define ZX133_WOE_EXT_QUE_THD_CFG	0x48e4U /* [3:0] EXT queue base delta */
#define ZX133_WOE_TXQM_4A0C		0x4a0cU /* TXQM internal arbiter cfg */
#define ZX133_WOE_CPU_DMAD_MAP		0x4a14U /* 3b/band @ shift (6-3*b) -> txdmad ring */
#define ZX133_WOE_TX_RING_HIGH_THD(r)	(0x4a1cU + 0x04U * (r))
#define ZX133_WOE_TX_RING_LOW_THD(r)	(0x4a34U + 0x04U * (r))
#define ZX133_WOE_TKPLA_SADDR		0x4c00U
#define ZX133_WOE_TKPLA_WRP		0x4c04U
#define ZX133_WOE_TKPLA_RDP		0x4c08U
#define ZX133_WOE_TKPLA_DEPTH		0x4c0cU
#define ZX133_WOE_TKPLA_INT_THD		0x4c10U
#define ZX133_WOE_TKPLA_INT_TO		0x4c14U
#define ZX133_WOE_TKPLA_WRP_UPD		0x4c18U
#define ZX133_WOE_TX_RING_BAND_SEL	0x4c20U /* 2b/ring -> band */
#define ZX133_WOE_TX_TOK_DDR_AEPT_GAP(b) (0x4c40U + 0x04U * (b))
#define ZX133_WOE_TIMEOUT_EN		0x4d80U /* [6:1]tx_trig [9:7]cpu [15:10]rx [22]tkpla */
#define ZX133_WOE_RING_STEP_CFG		0x4d8cU
#define ZX133_WOE_PTR_SET_EN		0x4d98U
#define ZX133_WOE_RX_SER_CTRL		0x4ffcU
#define   ZX133_WOE_RX_SER_PTR_CLR(r)	BIT(6U + (r))
#define   ZX133_WOE_RX_SER_GATE(r)	BIT(12U + (r))
#define ZX133_WOE_RX_RING_EN		0x5000U
#define ZX133_WOE_RX_RING_SER_EN	0x5004U
#define ZX133_WOE_RX_MODE_CFG		0x5008U
#define ZX133_WOE_RX_INTERCEPT_CFG	0x500cU
#define ZX133_WOE_RX_BITMAP_EN		0x5010U /* BIT(1)=rxd_swap_en, BIT(0)=dmad_swap_en */
#define ZX133_WOE_RX_SDP0_OFFSET	0x502cU
#define ZX133_WOE_RX_RD_UPD_EN		0x5030U
#define ZX133_WOE_RX_LS_LOC		0x5044U
#define ZX133_WOE_RX_SDP0_LOC		0x5048U
#define ZX133_WOE_RX_INT_EN		0x504cU /* BIT(0)=throw, [6:1]=desc_q, [12:7]=pcie */
#define   ZX133_WOE_RX_INT_THROW	((u32)BIT(0))
#define   ZX133_WOE_RX_INT_DESC_Q(r)	((u32)BIT(1U + (r)))
#define   ZX133_WOE_RX_INT_PCIE(r)	((u32)BIT(7U + (r)))
#define   ZX133_WOE_RX_INT_ALL_MASK	((u32)GENMASK(12, 0))
#define ZX133_WOE_RX_THROW_INT_CLR	0x5050U /* active-low clear (~mask; 0 clears all 32b) */
#define   ZX133_WOE_RX_THROW_CLR_VAL	0xfffffffeU
#define   ZX133_WOE_RX_CLR_ALL_VAL	0x00000000U
#define ZX133_WOE_RX_THROW_INT_STA	0x5054U
#define ZX133_WOE_RX_WR_REGADDR(r)	(0x5154U + 0x04U * (r))
#define ZX133_WOE_RX_RD_REGADDR(r)	(0x516cU + 0x04U * (r))
#define ZX133_WOE_RX_DESC_Q_DEPTH(r)	(0x5194U + 0x04U * (r))
#define ZX133_WOE_RX_CUR_PTR(r)		(0x51c0U + 0x04U * (r))
#define ZX133_WOE_RX_DESC_Q_WR(r)	(0x51e8U + 0x08U * (r))
#define ZX133_WOE_RX_DESC_Q_RD(r)	(0x51ecU + 0x08U * (r))
#define ZX133_WOE_RX_DESC_Q_BASE(r)	(0x52a8U + 0x04U * (r))
#define ZX133_WOE_RX_DESC_Q_THD(r)	(0x5300U + 0x04U * (r))
#define ZX133_WOE_RX_DESC_Q_TIMER(r)	(0x5328U + 0x04U * (r))
#define ZX133_WOE_RX_CPU_RD_SOFT(r)	(0x5354U + 0x04U * (r))
#define ZX133_WOE_RX_RD_UPD_WOE(r)	(0x5380U + 0x04U * (r))
/* Hardware-verified ZX279133 RXQM / PCIe SER drain counters (16-bit wrap) */
#define ZX133_WOE_RX_CNT_ENTER(r)	(0x5914U + 0x08U * (r))
#define ZX133_WOE_RX_CNT_SOP(r)		(0x59c0U + 0x04U * (r))
#define ZX133_WOE_RX_CNT_EOP(r)		(0x59d8U + 0x04U * (r))
#define ZX133_WOE_RX_CNT_PROD_CMD(r)	(0x5adcU + 0x04U * (r))
#define ZX133_WOE_RX_CNT_PROD_DATA(r)	(0x5af4U + 0x04U * (r))
#define ZX133_WOE_RX_CNT_CONS_CMD(r)	(0x5b14U + 0x04U * (r))
#define ZX133_WOE_RX_CNT_CONS_DATA(r)	(0x5b2cU + 0x04U * (r))

/* ZX279133 NPPT / IDM companion offsets (relative to NPPT base 0x19000000) */
#define ZX133_NPPT_REORDER_AUTO_GATE	0x0000b8U /* BIT(3): clear around Reorder cfg */
#define ZX133_NPPT_GLB_EXTEND_MODE	0x00018cU /* BIT(0): WOE EXT queue mode enable */
#define ZX133_NPPT_GLB_WOE_DESC_MODE	0x000190U /* [2:0]: 0=MT7915/16, 1=QCN9000/9224 */
#define ZX133_NPPT_WOE_TX_RING_MAP	0x000194U /* 2b per TX ring at shift 4*r */
#define ZX133_NPPT_WOE_TX_BAND_DROP	0x000198U /* BIT(b): drop band TX during SER */
#define ZX133_SPA_WOE_RING2BAND_SEL	0x008decU /* 2b per RX ring at shift 2*r */
#define ZX133_WSCH_SPEND_BYTE		0x02c440U /* [15:8]: woe_spend_byte (0 for EXT) */
#define ZX133_IDM_WOE_BP_DEPTH(b)	(0x0440U + 0x04U * (b)) /* [31:21]=(depth>>12)-1 */
#define ZX133_IDM_WOE_BP_BASE(b)	(0x044cU + 0x04U * (b))
#define ZX133_IDM_WOE_BP_MAX_LEN(b)	(0x0458U + 0x04U * (b))
#define ZX133_IDM_WOE_BP_WR_PTR(b)	(0x0464U + 0x04U * (b))
#define ZX133_IDM_WOE_BP_RD_PTR(b)	(0x0470U + 0x04U * (b))
#define ZX133_IDM_WOE_BP_SER		0x047cU
#define ZX133_IDM_WOE_BP_FILL_MAX_LEN	0x04c4U
#define ZX133_IDM_WOE_BP_RPTR_RST(b)	(0x04ccU + 0x04U * (b))
#define ZX_IDM_REORDER_RLS_ACK01	0x007cU /* [15:0]=ring0, [31:16]=ring1 */
#define ZX_IDM_REORDER_RLS_CNT0		0x008cU
#define ZX_IDM_REORDER_RLS_CNT1		0x00f8U
#define ZX_IDM_REORDER_RLS_ACK2		0x0418U
#define ZX_IDM_REORDER_RLS_CNT2		0x041cU
#define ZX_IDM_REORDER_RLS_RING_DEPTH	65536U
#define ZX_IDM_REORDER_RLS_POLL_CAP	4095U

/* =========================================================================
 * TM RED (NPPT + 0x20000) & Hardware 802.11 BA Reorder (NPPT + 0x18000)
 * ========================================================================= */
#define ZTE_TM_RED_Q_WOE0		377U
#define ZTE_TM_RED_Q_WOE1		378U
#define ZX133_TM_RED_Q_WOE0		391U
#define ZX133_TM_RED_Q_WOE1		393U
#define ZX132_TM_RED_WOE0_ENQ		0x201c4U
#define ZX132_TM_RED_WOE1_ENQ		0x201c8U
#define ZX132_TM_RED_WOE0_PROB		0x201d0U
#define ZX132_TM_RED_WOE1_PROB		0x201d4U
#define ZX132_TM_RED_WOE0_PASS		0x201dcU
#define ZX132_TM_RED_WOE1_PASS		0x201e0U
#define ZX132_TM_RED_WOE0_TAIL		0x201e8U
#define ZX132_TM_RED_WOE1_TAIL		0x201ecU
#define ZX133_TM_RED_WOE1_ENQ		0x20380U
#define ZX133_TM_RED_WOE1_PROB		0x20390U
#define ZX133_TM_RED_WOE1_PASS		0x203a0U
#define ZX133_TM_RED_WOE1_TAIL		0x203b0U

#define ZTE_REORDER_EN			0x18004U
#define   ZTE_REORDER_ECO_MASK		0x003eU /* [5:1] eco_en(0..4); MUST preserve via RMW */
#define ZTE_REORDER_RAM_INIT		0x18008U
#define   ZTE_REORDER_RAM_INIT_ALL	0x00ffU /* MUST be 0xff (8-bit); 0x1f misses 3 SRAM banks */
#define ZTE_REORDER_RAM_INIT_DONE	0x1800cU
#define ZTE_REORDER_IND_CMD		0x18010U
#define ZTE_REORDER_IND_STA		0x18014U
#define ZTE_REORDER_IND_DATA0		0x18018U
#define ZTE_REORDER_IND_DATA1		0x1801cU
#define ZTE_REORDER_BA_CMD		0x18038U
#define   ZTE_REORDER_CMD_SETUP		0U
#define   ZTE_REORDER_CMD_BAR_SSN	1U
#define   ZTE_REORDER_CMD_DELETE	2U
#define   ZTE_REORDER_CMD_FLUSH		3U
#define ZTE_REORDER_STA_31_0		0x1803cU
#define ZTE_REORDER_STA_63_32		0x18040U
#define ZTE_REORDER_LPKT_MISS		0x18044U
#define ZTE_REORDER_FLUSH_ONE		0x18048U
#define ZTE_REORDER_FLUSH_ALL		0x1804cU
#define ZTE_REORDER_FPKT_MISS		0x18050U
#define ZTE_REORDER_AMSDU_MISS_EN0	0x18054U
#define ZTE_REORDER_AMSDU_MISS_EN1	0x18058U
#define ZTE_REORDER_TU_TIME		0x1805cU
#define ZTE_REORDER_AGING_31_0		0x1806cU
#define ZTE_REORDER_AGING_63_32		0x18070U
#define ZTE_REORDER_BA_STRIDE_132	0x5a800U /* 362 KiB per BAID */
#define ZTE_REORDER_BA_STRIDE_133	0x5b000U /* 364 KiB per BAID */

/* Legacy compatibility aliases mapped to verified ZX279132 offsets */
#define ZTE_WOE_REG_CTRL		ZX132_WOE_CTRL
#define ZTE_WOE_REG_TX_BUFRING_SADDR	ZX132_WOE_TX_BUF_RING_BASE
#define ZTE_WOE_REG_TX_BUFRING_DEPTH	ZX132_WOE_TX_BUF_RING_DEPTH
#define ZTE_WOE_REG_TX_TOKRING_SADDR	ZX132_WOE_TX_TOK_RING_BASE
#define ZTE_WOE_REG_TX_TOKRING_WR	ZX132_WOE_TX_TOK_RING_WR
#define ZTE_WOE_REG_TX_TOKRING_RD	ZX132_WOE_TX_TOK_RING_RD
#define ZTE_WOE_REG_TX_TOKRING_DEPTH	ZX132_WOE_TX_TOK_RING_DEPTH
#define ZTE_WOE_REG_TX_TXDRING_SADDR	ZX132_WOE_TX_TXD_RING_BASE
#define ZTE_WOE_REG_TX_TXDRING_DEPTH	ZX132_WOE_TX_TXD_RING_DEPTH
#define ZTE_WOE_REG_TX_DMADRING_SADDR	ZX132_WOE_TX_DMAD_BASE
#define ZTE_WOE_REG_TX_DMADRING_WR	ZX132_WOE_TX_DMAD_WR
#define ZTE_WOE_REG_TX_DMADRING_RD	ZX132_WOE_TX_DMAD_RD
#define ZTE_WOE_REG_TX_DMADRING_DEPTH	ZX132_WOE_TX_DMAD_DEPTH
#define ZTE_WOE_REG_CPU_DMADRING_SADDR	ZX132_WOE_TX_CPU_DMAD_BASE
#define ZTE_WOE_REG_CPU_DMADRING_WR	ZX132_WOE_TX_CPU_DMAD_WR
#define ZTE_WOE_REG_CPU_DMADRING_RD	ZX132_WOE_TX_CPU_DMAD_RD
#define ZTE_WOE_REG_RX_DMADRING_SADDR	ZX132_WOE_RX_DESC_Q_BASE
#define ZTE_WOE_REG_RX_DMADRING_WR	ZX132_WOE_RX_DESC_Q_WR
#define ZTE_WOE_REG_RX_DMADRING_RD	ZX132_WOE_RX_DESC_Q_RD
#define ZTE_WOE_REG_RX_DMADRING_DEPTH	ZX132_WOE_RX_DESC_Q_DEPTH

/*
 * Direct-mapped coherent RX slab + lockless SPSC physical-address recycle ring
 * (eliminates per-packet page_frag/page_pool & dma_sync on Wi-Fi uplink).
 */
#define ZTE_WOE_RX_SLAB_SLOT_SIZE	2048U
#define ZTE_WOE_RX_SLAB_CHUNK_SIZE	(256U * 1024U)
#define ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK	(ZTE_WOE_RX_SLAB_CHUNK_SIZE / ZTE_WOE_RX_SLAB_SLOT_SIZE)
#define ZTE_WOE_RX_SLAB_MAX_CHUNKS	64U
#define ZTE_WOE_RX_SLAB_MAX_SLOTS	(ZTE_WOE_RX_SLAB_MAX_CHUNKS * ZTE_WOE_RX_SLAB_SLOTS_PER_CHUNK)

struct zte_woe_spsc_pa_ring {
	u32 *entries;
	u32 mask;
	u32 prod;
	u32 cons;
};

static inline bool zte_woe_spsc_pa_push(struct zte_woe_spsc_pa_ring *r, u32 pa)
{
	u32 prod = r->prod;
	u32 next = (prod + 1U) & r->mask;

	if (unlikely(next == smp_load_acquire(&r->cons)))
		return false;
	r->entries[prod] = pa;
	smp_store_release(&r->prod, next);
	return true;
}

static inline bool zte_woe_spsc_pa_pop(struct zte_woe_spsc_pa_ring *r, u32 *pa)
{
	u32 cons = r->cons;

	if (unlikely(cons == smp_load_acquire(&r->prod)))
		return false;
	*pa = r->entries[cons];
	smp_store_release(&r->cons, (cons + 1U) & r->mask);
	return true;
}

/*
 * PCIe Posted-Write vs MMIO-Read skew absorber for MT7916 WFDMA DDONE bit:
 * 4 x cpu_relax() eliminates >95% spurious HI_SOFTIRQ reschedules.
 */
static inline bool zte_woe_ddone_wait(const __le32 *dw1_ptr)
{
	unsigned int spin;

	for (spin = 0; spin < 4U; spin++) {
		if (le32_to_cpu(READ_ONCE(*dw1_ptr)) & BIT(31))
			return true;
		cpu_relax();
	}
	return !!(le32_to_cpu(READ_ONCE(*dw1_ptr)) & BIT(31));
}

struct zte_woe_ring_info {
	phys_addr_t ddr_phys_base;
	size_t ddr_size;
	phys_addr_t port_phys_base;
	size_t port_size;
	phys_addr_t tx_dmad_ring_pa;
	void *tx_dmad_ring_va;
	phys_addr_t rx_dmad_ring_pa;
	void *rx_dmad_ring_va;
	phys_addr_t tx_txd_ring_pa;
	phys_addr_t cpu_txd_ring_pa;
	phys_addr_t cpu_dmad_ring_pa;
	int tx_irq;
	int rx_irq;
	bool enabled;
	bool is_zx279132;
	bool dynamic_dma;
	bool hw_tx_doorbell;
	u32 tx_ring_depth;
	u32 rx_ring_depth;
	u32 cpu_ring_depth;
	u32 token_start;
	u32 token_count;
	u32 tx_buf_size;
};

struct zte_wifi_rx_trap_info {
	u8 trap_type;		/* 0x62 = Origin Desc, 0x63 = Reorder Desc */
	u8 trap_reason;
	u8 source_port;		/* 49 (WOE0/Band0) .. 54 */
	u8 reorder_flag;	/* 1 if IDM desc word1 BIT(29) is set */
	u8 low_power_flag;	/* 1 if Queue 15 13B low-power RX_DMAD */
};

typedef void (*zte_wifi_rx_trap_cb_t)(void *priv,
				      const struct zte_wifi_rx_trap_info *info,
				      struct sk_buff *skb);
typedef void (*zte_wifi_rx_recycle_cb_t)(void *priv, u32 woe_id, u32 buf_pa);

/*
 * Generic Wi-Fi driver callbacks (for mtkfeeds mt_wifi or mainline mt7915e WED):
 *  - read_hw_didx: invoked STRICTLY inside spin_lock_irqsave(&port->tx_lock)
 *    with dma_rmb() to prevent tasklet/HardIRQ wrap-around on TXD_RING_RD.
 *  - notify_tx_dmad_wr: invoked from Read-Clear-Then-Sync TX ISR whenever
 *    TX_DMAD_WR advances past last_notified_wr (zero tail-packet stalls).
 *  - notify_cpu_dmad_done: invoked when BIT(1) signals CPU-DMAD lockstep idle.
 *  - notify_rx_ready: invoked from RX ISR after 0xfffffffd clear + readl barrier.
 */
struct zte_woe_wifi_ops {
	u32 (*read_hw_didx)(void *priv, u32 woe_id);
	void (*notify_tx_dmad_wr)(void *priv, u32 woe_id, u32 wr_idx);
	void (*notify_cpu_dmad_done)(void *priv, u32 woe_id);
	void (*notify_rx_ready)(void *priv, u32 woe_id);
};

bool zte_woe_available(void);
bool zte_woe_any_enabled(void);
int zte_woe_get_ring_info(u32 woe_id, struct zte_woe_ring_info *info);
int zte_woe_register_wifi_ops(u32 woe_id, const struct zte_woe_wifi_ops *ops,
			      void *priv);
void zte_woe_unregister_wifi_ops(u32 woe_id);
int zte_woe_tx_free_batch(u32 woe_id, const u16 *tokens, unsigned int count,
			  u32 cpu_tx_in_flight);
int zte_woe_handle_tx_done(u32 woe_id, u32 hw_didx);
int zte_woe_sync_tx_done(u32 woe_id);
int zte_woe_submit_cpu_dmad(u32 woe_id, u32 wr_idx);
void *zte_woe_alloc_cpu_txd(u32 woe_id, u32 *idx, dma_addr_t *pa);
void zte_woe_rollback_cpu_txd(u32 woe_id, u32 idx);
void *zte_woe_alloc_cpu_dmad(u32 woe_id, u32 *idx, dma_addr_t *pa);
int zte_woe_set_tx_wr_ptr_addr(u32 woe_id, u32 pci_cidx_pa);
int zte_woe_bind_rx_ring(u32 woe_id, dma_addr_t rx_ring_pa, u32 depth,
			 u32 buf_sz);
u32 zte_woe_get_rx_rd_idx(u32 woe_id);
int zte_woe_tm_red_relax(bool enable);
int zte_woe_reorder_init(bool enable, u32 max_active_baids);

/* Direct-mapped coherent RX slab + lockless SPSC recycle pool */
int zte_woe_rx_slab_init(u32 woe_id, u32 num_slots);
void zte_woe_rx_slab_exit(u32 woe_id);
void zte_woe_rx_slab_reset(u32 woe_id);
bool zte_woe_rx_slab_pop_pa(u32 woe_id, u32 *pa_out);
u32 zte_woe_rx_slab_pop_batch(u32 woe_id, u32 *pa_out, u32 max_count);
bool zte_woe_rx_slab_recycle_pa(u32 woe_id, u32 pa);
bool zte_woe_rx_slab_recycle_any(u32 hint_woe_id, u32 pa);
void zte_woe_rx_slab_recycle_batch(u32 hint_woe_id, const u32 *pas, u32 count);
void *zte_woe_rx_slab_pa_to_va(u32 woe_id, u32 pa, u32 *slot_pa_out);
void zte_woe_rx_slab_poll_recycle(u32 woe_id);
u32 zte_woe_rx_slab_avail(u32 woe_id);
bool zte_woe_rx_slab_any_active(void);

/* Explicit WLAN vport, WLTBL, BA Reorder & IDM trap/recycle hooks */
int zte_wifi_vport_register(struct net_device *dev, u8 bss_idx, u8 band_idx);
void zte_wifi_vport_unregister(struct net_device *dev);
int zte_wifi_get_vport(struct net_device *dev);
int zte_wifi_vport_set_isolate(struct net_device *dev, bool isolate);
int zte_wifi_vport_set_hairpin_cpu(struct net_device *dev, bool cpu_punt);
int zte_wifi_vport_set_mc2uc(struct net_device *dev, bool enable);
int zte_wltbl_bssid_update(u8 vport, const u8 *bssid, u8 band_idx, bool valid);
int zte_wltbl_sta_update(u16 wcid, u8 vport, const u8 *mac, bool valid);
int zte_wltbl_sta_set_dl_plcr(u16 wcid, u8 vport, u8 plcr_bucket, bool enable);
int zte_wltbl_baid_update(u8 baid, u16 wcid, u8 vport, u8 tid, bool valid);
int zte_woe_ba_alloc_and_setup(u16 wcid, u8 vport, u8 tid, u16 win_size,
			       u16 ssn, u8 max_amsdu);
void zte_woe_ba_delete(u16 wcid, u8 vport, u8 tid);
void zte_woe_ba_bar_ssn_update(u16 wcid, u8 vport, u8 tid, u16 ssn);
int zte_wifi_register_rx_trap_cb(zte_wifi_rx_trap_cb_t cb, void *priv);
void zte_wifi_unregister_rx_trap_cb(void);
int zte_wifi_register_rx_recycle_cb(u32 woe_id, zte_wifi_rx_recycle_cb_t cb,
				    void *priv);
void zte_wifi_unregister_rx_recycle_cb(u32 woe_id);
void zte_wifi_poll_rx_recycle(u32 woe_id);
bool zte_wifi_sta_is_hw_active(const u8 *mac, unsigned long max_age_jiffies);

/* OEM ZTE/MTK mt_wifi WOE symbol compatibility exports */
int woeSetTxWrPtrAddr(u32 woe_id, u32 pci_cidx_pa);
phys_addr_t get_woe_reserved_base(void);
size_t get_woe_reserved_size(void);
void *woe_init_all(u32 woe_id, u32 chip_id, u32 bus_type);
int woe_enable(u32 woe_id, u32 enable);
int woe_soft_reset_enable(u32 woe_id, u32 enable);
int woe_set_ser_mode(u32 woe_id, u32 mode);
u32 woe_get_ser_tx_ready(u32 woe_id);
u32 woe_get_ser_rx_ready(u32 woe_id);
int woe_ser_reset_tx(u32 woe_id);
int woe_ser_reset_rx(u32 woe_id);
int woe_set_phyaddr_of_wifi_rx_ring_wr(u32 woe_id, u32 phyaddr);
int woe_set_phyaddr_of_wifi_tx_ring_rd(u32 woe_id, u32 phyaddr);
u32 woe_get_phyaddr_of_woe_rx_dmadring_wr(u32 woe_id);
u32 woe_get_phyaddr_of_woe_tx_dmadring_rd(u32 woe_id);
int woe_rx_dmad_ring_init(u32 woe_id, u32 ring_idx, u32 depth, u32 buf_sz);
int woe_update_rx_rd_index(u32 woe_id, u32 ring_idx, u32 rd_idx);
int woe_set_rx_wr_index(u32 woe_id, u32 ring_idx, u32 wr_idx);
u32 woe_get_num_of_ept_cpu_txd(u32 woe_id);
void *woe_get_cpu_txd(u32 woe_id, u32 *idx);
u32 woe_get_num_of_ept_cpu_dmad(u32 woe_id);
void *woe_get_cpu_dmad(u32 woe_id, u32 *idx);
int woe_set_cpu_dmad_ring_wrindex(u32 woe_id, u32 wr_idx);
int woe_handle_tx_free_by_token(u32 woe_id, u32 token);
int woe_handle_tx_free_by_buffer_addr(u32 woe_id, u32 buf_pa);
int woe_handle_tx_free_set_woe_reg(u32 woe_id, u32 val);
int woe_handle_wifidmad_tx_done(u32 woe_id);

#endif /* _LINUX_ZTE_WOE_H */
