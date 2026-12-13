/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __ZX279133_H__
#define __ZX279133_H__

#include <linux/zte_nppt_offload.h>
#include <linux/clk.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/mdio.h>
#include <linux/netdevice.h>
#include <linux/notifier.h>
#include <linux/phylink.h>
#include <linux/ptp_clock_kernel.h>
#include <linux/seqlock.h>
#include <linux/workqueue.h>
#include <uapi/linux/if_tun.h>

#include <net/xdp.h>

#include "zx279133-stats.h"
#include "zx279133-lan.h"
#include "zx279133-wifi.h"
#include "zx279133-usb.h"
#include "zx279133-qos.h"
#include "zx279133-seddr.h"

/*
 * Unified 4-Zone PPU Instruction SRAM Layout v2.0 (mcode_intel.bin, 0xef1d7647):
 *   - Zone B  (PC     0..5271,  5,272 slots): OEM immutable base
 *   - Zone G  (PC  5272..8191,  2,920 slots): < 8192 CBR-targetable golden core,
 *     basic-block-minimal MT7916/QCN9224 WOE < 8192 overlay (5640..5715: 76 slots
 *     on mt76, 8 slots on ath12k, 0 slots on non-WOE), and 2,476-slot contiguous
 *     Golden Reserve (PC 5716..8191)
 *   - Zone E1 (PC  8192..10799, 2,608 slots): Common >= 8192 extension pool
 *     (rx_hash @ 8192..8907, SG351 @ 8908..8955, ZX279132 SE @ 8956..8971,
 *      ZX279132 cold-boot SPR zero-prologue @ 8972..9063 [0 golden slots])
 *   - Zone E2 (PC 10800..12207, 1,408 slots): Accel >= 8192 extension pool
 *     (D-07/D-14v2/D-15/D-17/WOE-punt @ 10800..10895, mutually-exclusive
 *      mt76/ath12k WOE >= 8192 overlay @ 10896..11099, D-21/D-13u-eg/D-19/D-20/
 *      D-22 @ 11100..11163; D-04/D-12 @ 11800..11867) before OEM tail
 */
#define ZX279133_PPU_ZONE_G_START		5272U
#define ZX279133_PPU_CBR_TARGET_LIMIT		8192U
#define ZX279133_PPU_ZONE_E1_START		8192U
#define ZX279133_PPU_ZONE_E1_END		10800U
#define ZX279133_PPU_SQM_PROG_START		10800U
#define ZX279133_PPU_SQM_PROG_END		11800U
#define ZX279133_PPU_TUN_PROG_START		11800U
#define ZX279133_PPU_TUN_PROG_END		12208U

/* Zone G (< 8192): CBR-targetable core & basic-block-minimal WOE overlay */
#define ZX279133_PPU_ESP_D10_PC			5272U
#define ZX279133_PPU_ESP_D10_WORDS		32U
#define ZX279133_PPU_SG351_PPPOE_PROTO_PC	5304U
#define ZX279133_PPU_SG351_PPPOE_PROTO_WORDS	4U
#define ZX279133_PPU_SG351_PPPOE_MAIN_PC	5308U
#define ZX279133_PPU_SG351_PPPOE_MAIN_WORDS	8U
#define ZX279133_PPU_DISP_1936_PC		5316U
#define ZX279133_PPU_DISP_1936_WORDS		8U
#define ZX279133_PPU_COMP_D20_CORE_PC		5324U
#define ZX279133_PPU_COMP_D20_CORE_WORDS	28U
#define ZX279133_PPU_COMP_D20_STUB_C_PC		5352U
#define ZX279133_PPU_COMP_D20_STUB_C_WORDS	4U
#define ZX279133_PPU_L2BR_D13_PC		5356U
#define ZX279133_PPU_L2BR_D13_WORDS		128U
#define ZX279133_PPU_L2BR_D13_EXT_PC		5484U
#define ZX279133_PPU_L2BR_D13_EXT_WORDS		144U
#define ZX279133_PPU_L2BR_D13U_IN_PC		5628U
#define ZX279133_PPU_L2BR_D13U_IN_WORDS		12U
#define ZX279133_PPU_WOE_LOW_OVERLAY_PC		5640U
#define ZX279133_PPU_WOE_LOW_OVERLAY_WORDS	76U
#define ZX279133_PPU_WIFI_D16A_LOW_PC		5640U
#define ZX279133_PPU_WIFI_D16A_LOW_WORDS	24U
#define ZX279132_PPU_WIFI_D16A_LOW_WORDS	20U
#define ZX279133_PPU_WIFI_D16B_LOW_PC		5664U
#define ZX279133_PPU_WIFI_D16B_UC_LOW_WORDS	40U
#define ZX279133_PPU_WIFI_D16B_CBR_LOW_PC	5704U
#define ZX279133_PPU_WIFI_D16B_CBR_LOW_WORDS	12U
#define ZX279133_PPU_WIFI_D16B_LOW_WORDS	52U
#define ZX279133_PPU_WIFI_D18B_LOW_PC		5640U
#define ZX279133_PPU_WIFI_D18B_LOW_WORDS	8U
#define ZX279133_PPU_GOLDEN_RESERVE_PC		5716U

/* Zone E1 (8192..10799): Common >= 8192 zero-self-CBR extension modules */
#define ZX279133_PPU_RX_HASH0_PC		8192U
#define ZX279133_PPU_RX_HASH0_WORDS		268U
#define ZX279133_PPU_RX_HASH1_PC		8460U
#define ZX279133_PPU_RX_HASH1_WORDS		276U
#define ZX279133_PPU_RX_HASH2_PC		8736U
#define ZX279133_PPU_RX_HASH2_WORDS		172U
#define ZX279133_PPU_SG351_V4_PREP_PC		8908U
#define ZX279133_PPU_SG351_V6_PREP_PC		8912U
#define ZX279133_PPU_SG351_UP_EGRESS_PC		8916U
#define ZX279133_PPU_SG351_POP_PROTO_PC		8920U
#define ZX279133_PPU_SG351_PPPOE_RET_PC		8924U
#define ZX279133_PPU_SG351_V6_PPPOE_PC		8928U
#define ZX279133_PPU_SG351_XMAC0_CTRL_PC	8936U
#define ZX279133_PPU_SG351_OMCI_RX_PC		8944U
#define ZX279133_PPU_SG351_EXT_END_PC		8956U

/* Zone E2 (10800..12207): Accel >= 8192 extension & dual WOE high overlay */
#define ZX279133_PPU_SQM_D07_PC			10800U
#define ZX279133_PPU_SQM_D07_WORDS		8U
#define ZX279133_PPU_SG351_D14_V2_PC		10808U
#define ZX279133_PPU_SG351_D14_V2_WORDS		16U
#define ZX279133_PPU_WIFI_D15A_PC		10824U
#define ZX279133_PPU_WIFI_D15A_WORDS		16U
#define ZX279133_PPU_WIFI_D15B_PC		10840U
#define ZX279133_PPU_WIFI_D15B_WORDS		8U
#define ZX279133_PPU_WIFI_D17_PC		10848U
#define ZX279133_PPU_WIFI_D17_WORDS		28U
#define ZX279133_PPU_WIFI_D16B_PUNT_PC		10876U
#define ZX279133_PPU_WIFI_D16B_PUNT_WORDS	20U
#define ZX279133_PPU_WOE_HIGH_OVERLAY_PC	10896U
#define ZX279133_PPU_WOE_HIGH_OVERLAY_WORDS	204U
#define ZX279133_PPU_WIFI_D16A_EXT_PC		10896U
#define ZX279133_PPU_WIFI_D16A_EXT_WORDS	28U
#define ZX279133_PPU_WIFI_D16A_MC_EXT_PC	10910U
#define ZX279132_PPU_WIFI_D16A_EXT_WORDS	16U
#define ZX279132_PPU_WIFI_D16A_MC_EXT_PC	10908U
#define ZX279133_PPU_WIFI_D16B_EXT_PC		10924U
#define ZX279132_PPU_WIFI_D16B_EXT_PC		10912U
#define ZX279133_PPU_WIFI_D16B_EXT_WORDS	176U
#define ZX279133_PPU_WIFI_D18A_PC		10896U
#define ZX279133_PPU_WIFI_D18A_WORDS		40U
#define ZX279133_PPU_WIFI_D18B_EXT_PC		10936U
#define ZX279133_PPU_WIFI_D18B_EXT_WORDS	92U
#define ZX279133_PPU_L2BR_D21_PC		11100U
#define ZX279133_PPU_L2BR_D21_WORDS		16U
#define ZX279133_PPU_L2BR_D13U_EG_PC		11116U
#define ZX279133_PPU_L2BR_D13U_EG_WORDS		8U
#define ZX279133_PPU_L2BR_D13U_WORDS		(ZX279133_PPU_L2BR_D13U_IN_WORDS + \
						 ZX279133_PPU_L2BR_D13U_EG_WORDS)
#define ZX279133_PPU_COMP_D19_PC		11124U
#define ZX279133_PPU_COMP_D20_STUB_A_PC		11128U
#define ZX279133_PPU_COMP_D20_STUB_B_PC		11132U
#define ZX279133_PPU_COMP_EXT_WORDS		12U
#define ZX279133_MAX_L2_PON_BRIDGES		4U
#define ZX279133_PPU_TUN_D04_PC			11800U
#define ZX279133_PPU_TUN_D04_WORDS		56U
#define ZX279133_PPU_TUN_D12_PC			11856U
#define ZX279133_PPU_TUN_D12_WORDS		12U
#define ZX279133_PPU_META3_HASH_VALID	BIT(31)
#define ZX279133_PPU_META3_TUN_HINT	BIT(30)
#define ZX279133_PPU_META3_L3_UNFRAG	BIT(29)
#define ZX279133_PPU_META3_SQM_HINT	BIT(28)
#define ZX279133_PPU_META3_SQM_MASK	0x1fffU
#define ZX279133_TUN_BATCH_MAX		64U
#define ZX279133_MAX_TUN_DEVS		8U
#define ZX279133_TUN_MAX_BYPASS_PORTS	16U
#define ZX279133_TUN_MAX_BYPASS_IPS	16U
#define ZX279133_TUN_MAX_LOCAL_IPS	16U
#define ZX279133_TUN_PROTO_TCP		BIT(0)
#define ZX279133_TUN_PROTO_UDP		BIT(1)
#define ZX279133_TUN_PROTO_BOTH		(ZX279133_TUN_PROTO_TCP | ZX279133_TUN_PROTO_UDP)

#define ZX279133_NUM_CLOCKS	6
#define ZX279133_NUM_IRQS	5

/* Validated WAN/LAN hardware constants. */
#define ZX279133_IDM_CPU_TX_FIRST	1
#define zx279133_tx_port		6
#define ZX279133_LAN_TX_PORT		5
#define ZX279133_LAN_RX_QUEUE_COUNT	8
#define ZX279133_LAN_TRANSPORT_VID_MIN	59
#define ZX279133_LAN_TRANSPORT_VID_MAX	62
#define ZX279133_LAN_INGRESS_VID	1
#define ZX279133_LAN_VID		62
#define ZX279133_LAN_MAX_MTU		(ZX279133_MAX_MTU + VLAN_HLEN)
#define ZX279133_TX_RECLAIM_DELAY_MS	10
#define ZX279133_MAX_PHYS_PORTS		4
#define ZX279133_ZX201_TAG_LEN		4
#define ZX279133_ZX201_TAG_TPID		0x0703U
#define ZX279133_ZX201_OMCI_TPID	0x0701U
#define ZX279133_ZX201_UNI_PORT		57U
#define ZX279133_ZX201_RJ45_RX_PORT	58U
#define ZX279133_DATAPATH_USER_WAN	BIT(0)
#define ZX279133_DATAPATH_USER_LAN	BIT(1)
#define ZX279133_DATAPATH_USER_PORT(p)	BIT(2 + (p))
#define ZX279133_DATAPATH_USER_PON	BIT(6)

/* Verified against SG351 np_133.ko: smac_reset(0xd29c) & cf8c(0xcf8c) */
#define ZX279133_SMAC_BASE(i)		(0x40000 * ((i) + 1))
#define ZX279133_SMAC_RESET_BIT(i)	BIT(i)
#define ZX279133_SMAC_SOPC_READY(i)	(0x34294 + 4 * (i))
#define ZX279133_SMAC_SOPC_SEND_ENABLE(i) (0x342b0 + 4 * (i))
#define ZX279133_SMAC_SOPC_DUPLEX_BIT(i) BIT(i)
#define ZX279133_GEPHY_REFCLK_REG	0x200018
#define ZX279133_GEPHY_REFCLK_25M	BIT(12)

#define zx279133_tx_selector		0x0f
extern u32 zx279133_tx_pon_control;
extern u16 zx279133_omcc_gem_id;
extern u32 (*zx279133_pon_tx_ctrl_hook)(const struct sk_buff *skb);
struct zte_pon_l2br_port_info {
	u16 uni_vid;
	u16 wire_vid;
	u16 gem_id;
	u16 usch_qid;
	u8 tcont_idx;
	u8 pon_pcp;
	u8 vlan_act;
	bool mcast_only;
	bool pon_untagged;
};

extern int (*zx279133_pon_flow_gem_hook)(u16 vlan_id, u8 pcp, u16 *gem_id,
					 u8 *tcont_idx);
extern int (*zx279133_pon_l2br_info_hook)(u16 subif_vid, u8 subif_pcp,
					  bool has_pcp_map,
					  struct zte_pon_l2br_port_info *out);
extern void (*zx279133_pon_rx_fixup_hook)(struct sk_buff *skb);
extern void (*zx279133_pon_rx_omci_hook)(const u8 *data, unsigned int len,
					 u32 word1);
#define zx279133_tx_word4_bit23		0
#define zx279133_tx_hw_csum		1
#define zx279133_idm_cfg_bit24		0

#define ZX279133_BMU_REQUIRED_SIZE	0x00ecc000
/*
 * BMU 0x3c048 (now_bppe_bp_wr [28:16] / rd [12:0]) has a 13-bit write pointer
 * (0..8191); 0x2000 << 16 (BIT(29)) overflows and wraps bppe_wr to 0.
 * Use 8,160 = 255 * 32 (0x1fe0 <= 8,191, idx_max = 254), keeping SMCT's
 * F7005MV3 0x2000 reference count so sel_cfg1 = 0x1fdf (8,159 < 8,160).
 */
#define ZX279133_BMU_ONU_REQUIRED_SIZE	0x012db800
#define ZX279133_SE_HASH_REQUIRED_SIZE	0x01000000
#define ZX279133_BMU_BPPE_SIZE		0x00020000
#define ZX279133_BMU_NORMAL_COUNT	0x00001800
#define ZX279133_BMU_ONU_NORMAL_COUNT	0x00001fe0
#define ZX279133_BMU_SMCT_REF_COUNT	0x00002000
#define ZX279133_BMU_NORMAL_SIZE		0x00000840
#define ZX279133_BMU_JUMBO_COUNT		0x00000020
#define ZX279133_BMU_JUMBO_SIZE		0x00002600
#define ZX279133_BMU_DESC_SIZE		0x00200000
#define ZX279133_BMU_JUMBO_BPPE_OFFSET	0x00010000

#define ZX279133_ROUTE_CLK	0x019c
#define ZX279133_ROUTE_CTRL	0x2438
#define ZX279133_ROUTE_CLK_EN	BIT(0)
#define ZX279133_ROUTE_XMAC1	BIT(2)

#define ZX279133_IDM_CCI_VALUE	0x00200020

#define ZX279133_NP_READY		0x0080
#define ZX279133_NP_READY_MASK		0x01fd

#define ZX279133_GREG_BUFFER_SIZE	0x0068
#define ZX279133_GREG_BUFFER_USABLE	0x006c
#define ZX279133_GREG_RED_BUFFER_USABLE	0x20078
#define ZX279133_GREG_BUFFER_SIZE_VALUE	0x27800940
#define ZX279133_GREG_BUFFER_USABLE_VALUE 0x00000781
#define ZX279133_GREG_SMAC_RUNT_MASK	BIT(18)
#define ZX279133_GREG_SMAC6_RUNT_MASK	BIT(16)
#define ZX279133_GREG_XMAC_RUNT_MASK	0x00000410

#define ZX279133_GLOBAL_INIT_DONE	0x0080
#define ZX279133_GLOBAL_INIT_DONE_MASK	0x000001fd
#define ZX279133_SIPC_CFG		0x4000
#define ZX279133_SIPC_RX_SPA_MASK	GENMASK(2, 0)
#define ZX279133_SIPC_RX_SPA_VALUE	0x3
/* np.ko sipc_set_sch_mode_sw(0): scheduler handoff mode must be zero. */
#define ZX279133_SIPC_SCH_MODE_SW	BIT(2)
#define ZX279133_SIPC_RX_GAP		0x4010
#define ZX279133_SIPC_RX_GAP_VALUE	0x1042
#define ZX279133_SYS_SOFT_RESET		0x2c0004
#define ZX279133_SYS_SDET_RESET_N	BIT(4)
#define ZX279133_SYS_PON_RESET_N		BIT(31)

#define ZX279133_DMA_AXI_MODE		0x38000
#define ZX279133_DMA_AXI_RID0		0x38080
#define ZX279133_DMA_AXI_RID1		0x38084
#define ZX279133_DMA_AXI_WID		0x38088
#define ZX279133_DMA_RDSE_GAP		0x38398
#define ZX279133_DMA_AXI_MODE_BIT	BIT(21)
#define ZX279133_DMA_RDSE_GAP_MASK	GENMASK(14, 10)

#define ZX279133_BMU_ENABLE		0x3c000
#define ZX279133_BMU_BPPI_THRESH		0x3c004
#define ZX279133_BMU_BPO_THRESH		0x3c008
#define ZX279133_BMU_BPPE_BASE		0x00054
#define ZX279133_BMU_JUMBO_BPPE_BASE	0x00058
#define ZX279133_BMU_DESC_BASE		0x0005c
#define ZX279133_BMU_NORMAL_BASE		0x00060
#define ZX279133_BMU_JUMBO_BASE		0x00064
#define ZX279133_BMU_BUFFER_SIZE		0x00068
#define ZX279133_BMU_NORMAL_CFG		0x3c048
#define ZX279133_BMU_JUMBO_CFG		0x3c04c
#define ZX279133_BMU_NORMAL_INDEX_MAX	0x3c058
#define ZX279133_BMU_JUMBO_INDEX_MAX	0x3c05c
#define ZX279133_BMU_NORMAL_RLS_CFG	0x3c060
#define ZX279133_BMU_JUMBO_RLS_CFG	0x3c064
#define ZX279133_BMU_NORMAL_COUNT_REG	0x20030
#define ZX279133_BMU_JUMBO_COUNT_REG	0x20034
#define ZX279133_BMU_USABLE_SIZE		0x20078
#define ZX279133_BMU_BPPI_PTR		0x3c040
#define ZX279133_BMU_BPPE_CNT		0x3c080
#define ZX279133_BMU_BPPI_CNT		0x3c088
#define ZX279133_BMU_FIFO_STATUS	0x3c164

#define ZX279133_QMG_RAM_REQ		0x24000
#define ZX279133_QMG_RAM_DONE		0x24004
#define ZX279133_QMG_WATERMARK		0x24014
#define ZX279133_QMG_DESC_OUT		0x24018
#define ZX279133_QMG_WOE_OUT		0x24020
#define ZX279133_QMG_DESC_IN		0x24060
#define ZX279133_QMG_VR_GAP		0x24068
#define ZX279133_QMG_WOE_RED_WATERMARK	0x20088
#define ZX279133_QMG_RAM_MASK		GENMASK(4, 0)
#define ZX279132_QMG_RAM_MASK		GENMASK(3, 0)

/*
 * SE SMMU0 internal SRAM partition layout:
 *  - ZX279133 (5-bank QMG = 0x1f): QMG owns [4096, 12288), ERAM starts at
 *    12288..45055, stat_base = 36864, PLCR mode-3 base = 40960 (0xa000).
 *  - ZX279132 (4-bank QMG = 0x0f): QMG owns [12288, 20480), ERAM starts at
 *    4096..12287 and continues at 20480..36863, stat_base = 36864,
 *    PLCR mode-3 base = 45056 (0xb000).
 */
#define ZX279133_SMMU0_ERAM_START_BLOCK	12288U
#define ZX279132_SMMU0_ERAM_START_BLOCK	4096U
#define ZX279132_SMMU0_QMG_SKIP_START	12288U
#define ZX279132_SMMU0_QMG_SKIP_END	20480U
#define ZX279132_SMMU0_PRE_QMG_SHIFT	8192U
#define ZX279132_SMMU0_POST_QMG_SHIFT	3310U
#define ZX279133_WAN_PORT_NONE		0xffU
#define ZX279133_QMG_LOW16_MASK		GENMASK(15, 0)
#define ZX279133_QMG_HIGH16_MASK		GENMASK(31, 16)
#define ZX279133_QMG_ENABLE_BIT		BIT(31)
#define ZX279133_QMG_VR_TOTAL_MASK	GENMASK(26, 18)
#define ZX279133_QMG_VR_UP_MASK		GENMASK(17, 9)
#define ZX279133_QMG_VR_DOWN_MASK	GENMASK(8, 0)

#define ZX279133_SOPC_CRC_PADDING	0x343c4
#define ZX279133_SOPC_FIFO_THRESHOLD	0x343d0
#define ZX279133_SOPC_CRC_PADDING_MASK	GENMASK(13, 0)
#define ZX279133_SOPC_FIFO_THRESHOLD_MASK 0x00001f1f
#define ZX279133_SOPC_FIFO_THRESHOLD_VALUE 2056

#define ZX279133_RED_CFG			0x20004
#define ZX279133_RED_IN_SHARE_MAX	0x20040
#define ZX279132_RED_ALL_SHARE_MAX	0x20050
#define ZX279133_RED_UP_IN_SHARE_MAX	0x20060
#define ZX279133_RED_DOWN_IN_SHARE_MAX	0x20064
#define ZX279132_RED_CW_IN_SHARE_MAX	0x20068
#define ZX279133_RED_ALL_OUT_SHARE_MAX	0x2006c
#define ZX279133_RED_DOWN_OUT_MAX	0x20070
#define ZX279133_RED_UP_OUT_MAX		0x20074
#define ZX279133_RED_DESC_WATERMARK	0x20084
#define ZX279133_RED_IDM_DESC_WATERMARK	0x20088
#define ZX279133_RED_CPU133_CFG		0x2024c
#define ZX279133_RED_IDM_IN_SHARE_MAX	0x20344
#define ZX279133_RED_WOE_IN_SHARE_MAX	0x20348
#define ZX279133_RED_WOE_OUT_SHARE_MAX	0x2034c
#define ZX279133_RED_CFG_MASK		GENMASK(7, 0)
#define ZX279132_RED_CFG_MASK		GENMASK(4, 0)
#define ZX279132_RED_CFG_VALUE		0x16U
#define ZX279133_RED_SHARE14_MASK	GENMASK(13, 0)
#define ZX279133_RED_SHARE15_MASK	GENMASK(14, 0)
#define ZX279133_RED_LOW16_MASK		GENMASK(15, 0)

/*
 * F7005MV3 np.ko RedRegTable (.data+0x9ab8), red_init (0xdb7b0) &
 * red_np1_config(256, 0x100) (0x54134) for all 6 NP1 loopback queues (0..5):
 *  - Q0_TH at 0x20010, Q1..5_TH at 0x20354..0x20364 ([13:0] = 272)
 *  - DESC_WM[0..5] at 0x20368..0x2037c ([15:0] = 0x100)
 *  - LEFT_ISU_TH[0..5] at 0x20260..0x20274 ([29:16] left_th = 20, [13:0] = 0x100)
 */
#define ZX279133_RED_NP1_QUEUE_COUNT	6
#define ZX279133_RED_NP1_Q0_TH		0x20010
#define ZX279133_RED_NP1_Q1_TH		0x20354
#define ZX279133_RED_NP1_DESC_WM	0x20368
#define ZX279133_RED_NP1_ISU_TH		0x20260
#define ZX279133_RED_NP1_LEFT_MASK	GENMASK(29, 16)
#define ZX279133_RED_NP1_TH_MASK	GENMASK(13, 0)
#define ZX279133_RED_NP1_DESC_MASK	GENMASK(15, 0)
#define ZX279133_RED_NP1_LEFT_VALUE	20
#define ZX279133_RED_NP1_TH_VALUE	272
#define ZX279133_RED_NP1_DESC_VALUE	0x100
#define ZX279133_RED_NP1_ISU_VALUE	0x100

/*
 * RED indirect access port (red_ind_write): command at 0x20014
 * (addr | ram_id << 22 | rw << 27), done at 0x20018 bit 0, four data
 * words at 0x2001c-0x20028, and the shared auto-gate at 0xb8 bit 10.
 */
#define ZX279133_RED_IND_CMD		0x20014
#define ZX279133_RED_IND_DONE		0x20018
#define ZX279133_RED_IND_DATA		0x2001c
#define ZX279133_RED_IND_DONE_BIT	BIT(0)
#define ZX279133_RED_IND_RAM_ID_MASK	GENMASK(24, 22)
#define ZX279133_RED_AUTO_GATE_REG	0x00b8
#define ZX279133_RED_AUTO_GATE_BIT	BIT(10)
#define ZX279133_RED_QUEUE_COUNT	401

#define ZX279133_SSCH_CFG		0x2c000
#define ZX279133_SSCH_AGING_TIME		0x2c004
#define ZX279133_SSCH_IND_CMD		0x2c014
#define ZX279133_SSCH_IND_DONE		0x2c018
#define ZX279133_SSCH_IND_DATA		0x2c01c
#define ZX279133_SSCH_SPEND_BYTE		0x2c024
#define ZX279133_SSCH_FILL_TIME		0x2c028
#define ZX279133_SSCH_MODE0		0x2c02c
#define ZX279133_SSCH_MODE1		0x2c030
#define ZX279133_SSCH_QUEUE_ENABLE0	0x2c060
#define ZX279133_SSCH_QUEUE_ENABLE1	0x2c064
#define ZX279133_SSCH_CFG_MASK		(BIT(13) | BIT(12) | BIT(1) | BIT(0))
#define ZX279133_SSCH_FLAT_CFG_MASK	GENMASK(13, 0)
#define ZX279133_SSCH_IND_CMD_MASK	0xffc0007fU
#define ZX279133_SSCH_IND_DONE_BIT	BIT(0)
/* Ports 0..7 are UNI/loopback channels; Port 8 (Q64..71 = RED 384..391) is CPU RX. */
#define ZX279133_SSCH_PORT_COUNT		9
#define ZX279133_SSCH_QUEUE_COUNT	72
#define ZX279133_SSCH_SPEND_BYTE_MASK	(GENMASK(15, 8) | GENMASK(5, 0))
#define ZX279133_SSCH_FILL_TIME_MASK	GENMASK(17, 0)

#define ZX279133_WSCH_CFG		0x2c400
#define ZX279133_WSCH_SPEND_BYTE	0x2c440
#define ZX279133_WSCH_FILL_TIME		0x2c444
#define ZX279133_WSCH_NP1_FILL(q)	(0x2c460 + 4 * (q))
#define ZX279133_WSCH_NP1_MAX(q)	(0x2c490 + 4 * (q))
#define ZX279133_WSCH_QUEUE_SHARP_MASK	GENMASK(13, 2)
#define ZX279133_WSCH_SHARP_ENABLE	BIT(1)
#define ZX279133_WSCH_SPEND_BYTE_MASK	GENMASK(15, 0)
#define ZX279133_WSCH_SPEND_BYTE_VALUE	0x1818
#define ZX279133_WSCH_FILL_TIME_MASK	GENMASK(17, 0)
#define ZX279133_WSCH_NP1_FILL_MASK	GENMASK(20, 0)
#define ZX279133_WSCH_NP1_MAX_MASK	GENMASK(21, 0)

#define ZX279133_WOE_SCH_CFG		0x2c800
#define ZX279133_WOE_SCH_FILL_TIME	0x2c828
#define ZX279133_WOE_SCH_SHARP_ENABLE	BIT(0)
#define ZX279133_WOE_SCH_FILL_TIME_MASK	GENMASK(17, 0)

#define ZX279133_USCH_CFG		0x28000
#define ZX279133_USCH_AGING_TIME		0x28004
#define ZX279133_USCH_SW_AGE_CFG	0x28008
#define ZX279133_USCH_IND_CMD		0x28014
#define ZX279133_USCH_IND_DONE		0x28018
#define ZX279133_USCH_IND_DATA		0x2801c
#define ZX279133_USCH_SPEND_BYTE	0x28024
#define ZX279133_USCH_FILL_TIME		0x28028
#define ZX279133_USCH_PON_SHARP_FILL	0x28034
#define ZX279133_USCH_PON_SHARP_MAX	0x28038
#define ZX279133_USCH_QUESCH_MOUNT(t)	(0x28340 + 4 * (t))
#define ZX279133_USCH_PQ_SHARP_EN	BIT(0)
#define ZX279133_USCH_DWRR_EN		BIT(1)
#define ZX279133_USCH_QUEUE_AGE_EN	BIT(2)
#define ZX279133_USCH_QUEUE_AGE_MODE	BIT(3)
#define ZX279133_USCH_TCONT_SHARP_EN	BIT(4)
#define ZX279133_USCH_QUESCH_SHARP_EN	BIT(5)
#define ZX279133_USCH_SECSCH_DWRR_EN	BIT(6)
#define ZX279133_USCH_PON_SHARP_EN	BIT(7)
#define ZX279133_USCH_CFG_MASK		GENMASK(6, 0)
#define ZX279133_USCH_FLAT_CFG_MASK	(ZX279133_USCH_SECSCH_DWRR_EN | \
					 ZX279133_USCH_QUEUE_AGE_MODE | \
					 ZX279133_USCH_QUEUE_AGE_EN | \
					 ZX279133_USCH_DWRR_EN)
#define ZX279133_USCH_SW_AGE_MASK	GENMASK(9, 0)
#define ZX279133_USCH_IND_CMD_MASK	0xffc001ffU
#define ZX279133_USCH_IND_DONE_BIT	BIT(0)
#define ZX279133_USCH_SPEND_BYTE_MASK	GENMASK(5, 0)
#define ZX279133_USCH_FILL_TIME_MASK	GENMASK(17, 0)
#define ZX279133_USCH_SHARP_FILL_MASK	GENMASK(20, 0)
#define ZX279133_USCH_SHARP_MAX_MASK	GENMASK(21, 0)
#define ZX279133_USCH_TCONT_COUNT	40
#define ZX279133_USCH_PQ_SHARP_TCONTS	16
#define ZX279133_USCH_SECSCH_COUNT	160
#define ZX279133_USCH_QUESCH_SHARP_COUNT 36
#define ZX279133_SCH_AUTO_GATE_REG	0x00b8
#define ZX279133_SCH_AUTO_GATE_BIT	BIT(6)

#define ZX279133_UOPC_TCONT_CMD		0x30000
#define ZX279133_UOPC_BURST_NUM		0x3004c
#define ZX279133_UOPC_GAP_MODE		0x30064
#define ZX279133_UOPC_FIFO_DEPTH		0x30200
#define ZX279133_UOPC_FIFO_ENABLE0	0x30204
#define ZX279133_UOPC_FIFO_ENABLE1	0x30208
#define ZX279133_UOPC_FIFO_SELECT0	0x3020c
#define ZX279133_UOPC_FIFO_SELECT1	0x30210
#define ZX279133_UOPC_FIFO_BASE0		0x30218
#define ZX279133_UOPC_FIFO_BASE1		0x3021c
#define ZX279133_UOPC_FIFO_BASE2		0x30220
#define ZX279133_UOPC_FIFO_BASE3		0x30224
#define ZX279133_UOPC_FIFO_BASE4		0x30228
#define ZX279133_UOPC_INFO_AFULL_GAP	0x30240
#define ZX279133_UOPC_PRE_AFULL_GAP0	0x30254
#define ZX279133_UOPC_PRE_AFULL_GAP1	0x30258
#define ZX279133_UOPC_TCONT_CMD_BIT	BIT(3)
#define ZX279133_UOPC_TCONT_MODE_MASK	GENMASK(5, 3)
#define ZX279133_UOPC_HIGH8_MASK		GENMASK(31, 24)
#define ZX279133_UOPC_LOW8_MASK		GENMASK(7, 0)
#define ZX279133_UOPC_LOW2_MASK		GENMASK(1, 0)
#define ZX279133_UOPC_INFO_GAP_MASK	GENMASK(4, 0)
#define ZX279133_UOPC_PRE_GAP_MASK	0x0fff0fff
#define ZX279133_UOPC_LOW12_MASK		GENMASK(11, 0)

#define ZX279133_SDET_FRAME_CFG		0x2040
#define ZX279133_SDET_DOWN_FRAME_CFG	0x2044
#define ZX279133_SDET_UP_MAX_LEN	2048
#define ZX279133_SDET_UP_MIN_LEN	12
#define ZX279133_SDET_DOWN_MAX_LEN	2048
#define ZX279133_SDET_DOWN_MIN_LEN	12
#define ZX279133_SDET_UP_MAX_SHIFT	14
#define ZX279133_SDET_DOWN_MAX_SHIFT	16

#define ZX279133_SMCT_SEL_CFG0		0xc000
#define ZX279133_SMCT_SEL_CFG1		0xc004
#define ZX279133_SMCT_CTRL		0xc008
#define ZX279133_SMCT_MC_TH		0xc038
#define ZX279133_SMCT_NP1_TH		0xc05c
#define ZX279133_SMCT_IDM_SSCH_TH	0xc060
#define ZX279133_SMCT_COS_TH0		0xc028
#define ZX279133_SMCT_INPORT_TH0	0xc03c
#define ZX279133_SMCT_SEL_CFG0_VALUE	0x1f00
#define ZX279133_SMCT_SEL_CFG1_VALUE	0x1fff
#define ZX279133_SMCT_CTRL_VALUE	0x9
#define ZX279133_SMCT_COS_TH_VALUE	0x1b00
#define ZX279133_SMCT_COS7_TH_VALUE	0x1d00
#define ZX279133_SMCT_COS_LAST_VALUE	0x1fff
#define ZX279133_SMCT_INPORT_TH_VALUE	0x1c00
#define ZX279133_SMCT_NP1_TH_VALUE	0x1a00
#define ZX279133_SMCT_MC_TH_VALUE	0x1c00
#define ZX279133_SMCT_MC_TH_MASK	GENMASK(13, 0)
#define ZX279133_SMCT_PAIR_PRESERVE_MASK	(GENMASK(31, 30) | GENMASK(15, 14))
#define ZX279133_SMCT_PAIR_HI_SHIFT	16

#define ZX279133_ISU_CFG		0x10000
#define ZX279133_ISU_INIT_REQ		0x10004
#define ZX279133_ISU_DWRR_WEIGHT	0x10040
#define ZX279133_ISU_RING_GAP		0x1010c
#define ZX279133_ODMA_ISU_SP_EN	0x14000
#define ZX279133_ISU_CFG_MASK		GENMASK(1, 0)
#define ZX279133_ISU_SPA_SP_EN		BIT(1)
#define ZX279133_ISU_INIT_REQ_MASK	GENMASK(2, 0)
#define ZX279133_ISU_INIT_REQ_VALUE	0x7
/* Factory PON/ETH/protocol/new-input weights; zero starves the WOE NP1 path. */
#define ZX279133_ISU_DWRR_WEIGHT_VALUE	0x01010202
#define ZX279133_ISU_RING_GAP_MASK	GENMASK(11, 0)
#define ZX279133_ISU_RING_GAP_VALUE	3
#define ZX279133_ODMA_ISU_SP_EN_BIT	BIT(0)
#define ZX279133_SPA_IPV6_CRC_MODE	0x8000
#define ZX279133_SPA_IPV6_CRC_BIT	BIT(31)
#define ZX279133_SPA_TCP_CTRL_MASK	GENMASK(19, 12)
#define ZX279133_SPA_TCP_CTRL_VALUE	0x7
#define ZX279133_SPA_TPID_BASE		0x8284
#define ZX279133_SPA_ONU_MAC_HI		0x8300
#define ZX279133_SPA_ONU_MAC_LO		0x8304
#define ZX279133_SPA_TRAP_ETH_TYPE	0x82e4
#define ZX279133_SPA_TRAP_DMAC_HI	0x8398
#define ZX279133_SPA_TRAP_DMAC_LO	0x839c
#define ZX279133_SPA_ONU_STRIDE		0x8
#define ZX279133_SPA_TRAP_DMAC_STRIDE	0x8
#define ZX279133_SPA_MAC_HI_VALUE	0xffffffff
#define ZX279133_SPA_MAC_LO_VALUE	0x7fff
#define ZX279133_SPA_MAC_LO_MASK	GENMASK(15, 0)
#define ZX279133_SPA_ONU_COUNT		16
/*
 * Registers 0..7 hold the MAC addresses the WAN accepts; 8..15 are the
 * factory's per-WAN local MACs (sw_mac_add_cpu_macaddress()), a different
 * table.
 */
#define ZX279133_SPA_ONU_MAC_SLOTS	8
#define ZX279133_SPA_TRAP_DMAC_COUNT	4
#define ZX279133_WANID_COUNT		32
#define ZX279133_WANID_CPU_MAC_COUNT	2
#define ZX279133_WANID_L3_MTU		1996
/* WANID bit 4 selects the downstream (WAN-to-LAN) half of the table. */
#define ZX279133_WANID_DOWNSTREAM	BIT(4)
#define ZX279133_GLB_OAM_EN		0x10
#define ZX279133_GLB_OAM_MASK		GENMASK(19, 14)
#define ZX279133_GLB_OAM_VALUE		0xf0000
#define ZX279133_GLB_OAM_SG351_VALUE	0xf8000

#define ZX279133_SE_PARSER_RAM_DONE	0x40008
#define ZX279133_SE_PARSER_DEBUG_CFG	0x400c0
#define ZX279133_SE_PARSER_G988_CFG	0x400cc
#define ZX279133_SE_SMMU0_RAM_DONE	0x48084
#define ZX279133_SE_STAT_RUNTIME_CFG	0x58520
#define ZX279133_SE_SMMU1_HASH_BASE	0x44000
#define ZX279133_SE_ALG_HASH_CRC	0x500c8
#define ZX279133_SE_ALG_HASH_BULK	0x50208
#define ZX279133_SE_ALG_HASH_DEPTH0	0x50280
#define ZX279133_SE_ALG_HASH_DEPTH1	0x50284
#define ZX279133_SE_PARSER_RAM_MASK	GENMASK(4, 0)
#define ZX279133_SE_PARSER_DEBUG_MASK	GENMASK(1, 0)
#define ZX279133_SE_SMMU0_RAM_MASK	BIT(0)
#define ZX279133_SE_STAT_RUNTIME_MASK	GENMASK(7, 0)

#define ZX279133_PPU_AGCLK_CFG		0x1c
#define ZX279133_PPU_CORE_AGCLK		GENMASK(11, 3)
#define ZX279133_PPU_REORDER_AGCLK	BIT(12)
#define ZX279133_PPU_CLUSTER_PC		0x90d00
#define ZX279133_PPU_CLUSTER_RDY	0x90d04
#define ZX279133_PPU_CLUSTER_INST_LO	0x90d0c
#define ZX279133_PPU_CLUSTER_INST_HI	0x90d10
#define ZX279133_PPU_CLUSTER_ME_TABLE	0x90350
#define ZX279133_PPU_CLUSTER_ME_WORDS	16
#define ZX279133_PPU_CLUSTER_PKT_TYPE_DETAIL	0x9045c
#define ZX279133_PPU_CLUSTER_PC_MASK	GENMASK(12, 0)
#define ZX279133_PPU_CLUSTER_HI_MASK	GENMASK(26, 0)
#define ZX279133_PPU_IKEY_AFULL		0x9043c
#define ZX279133_PPU_IKEY_AFULL_MASK	GENMASK(4, 0)
#define ZX279133_PPU_BLOCK_RDY		0x800d0
#define ZX279133_PPU_BLOCK_INDEX	0x800d4
#define ZX279133_PPU_BLOCK_DATA	0x800d8
#define ZX279133_PPU_BLOCK_INDEX_MASK	GENMASK(6, 0)
#define ZX279133_PPU_BLOCK_DATA_MASK	GENMASK(23, 0)
#define ZX279133_SPA_IND_CMD		0x8054
#define ZX279133_SPA_IND_STATUS	0x8058
#define ZX279133_SPA_IND_DATA		0x805c
#define ZX279133_SMMU0_CMD		0x48004
#define ZX279133_SMMU0_ADDR		0x48008
#define ZX279133_SMMU0_WDATA		0x4800c
#define ZX279133_SMMU0_RAM_DONE	0x4801c
#define ZX279133_SMMU0_RDATA		0x48024
#define ZX279133_SMMU0_CMD_WRITE	0x8c000000
#define ZX279133_SMMU0_CMD_READ	0x0c000000
#define ZX279133_SMMU0_CMD_MASK	GENMASK(31, 11)
#define ZX279133_SMMU0_ADDR_MASK	GENMASK(27, 0)
#define ZX279133_SMMU0_RAM_MASK	GENMASK(1, 0)
#define ZX279133_SMMU0_WORDS		4
#define ZX279133_AGCLK_VALUE_MASK	GENMASK(12, 0)
#define ZX279133_SPA_AUTO_GATE		0xb8
#define ZX279133_SPA_AUTO_GATE_BIT	BIT(12)
#define ZX279133_SPA_IND_CMD_MASK	GENMASK(27, 0)
#define ZX279133_SPA_IND_READ		BIT(27)
#define ZX279133_MCODE_MAGIC		0xffffaaaa
#define ZX279133_MCODE_INST_NUM	12288
#define ZX279132_PPU_OEM_TAIL_START	16304U
#define ZX279132_PPU_SE_TRAMP_PC	8956U
#define ZX279132_PPU_SE_TRAMP_MAX	4U
#define ZX279132_PPU_PROLOG_SUB_PC	8972U
#define ZX279132_PPU_PROLOG_SUB_WORDS	16U
#define ZX279132_PPU_PROLOG_STUB_PC	8988U
#define ZX279132_PPU_PROLOG_ENTRIES	19U
#define ZX279133_MCODE_TAG_PKT_TYPE	0xbdbdbdbd
#define ZX279133_MCODE_TAG_DUP		0xcccccccc
#define ZX279133_MCODE_TAG_SKIP		0xdddddddd
#define ZX279133_MCODE_TAG_VERSION	0xaaaaaaaa
#define ZX279133_MCODE_TAG_PORT_FLOW	0xbbbbbbbb

#define ZX279133_IDM_BASE		0x280000
#define ZX279133_IDM_TX_BASE		0x0004
#define ZX279133_IDM_TX_DOORBELL_COUNT_SHIFT	17
#define ZX279133_IDM_TX_QUEUES		4
#define ZX279133_IDM_TX_DEPTH		1024

/*
 * IDM exposes independent RX and CPU-TX descriptor base registers. Both
 * descriptor regions and the active normal RX free ring use DMA-coherent
 * allocations owned by the DMA API. Unused hardware free rings retain the
 * vendor reserved-memory layout.
 */
#define ZX279133_IDM_INT_MASK		0x0040
#define ZX279133_IDM_INT_CPU		0x0044
#define ZX279133_IDM_RX_RELEASE		0x0088
#define ZX279133_IDM_BP_REFILL		0x0100
/* Route half of each interface's queues to each RX interrupt source. */
/* Worker 0 retains native WAN queue 8; worker 1 retains native LAN queue 0. */
#define ZX279133_IDM_LOCAL_MASK		(GENMASK(11, 8) | GENMASK(7, 4))
#define ZX279133_IDM_DIRECT_RX_MASK	(GENMASK(15, 0) & \
					 ~ZX279133_IDM_LOCAL_MASK)
#define ZX279133_IDM_NAPI_MASK		(ZX279133_IDM_DIRECT_RX_MASK | \
					 ZX279133_IDM_LOCAL_MASK)
#define ZX279133_IDM_WIFI_MASK		GENMASK(23, 16)
#define ZX279133_IDM_WIFI_RX_QUEUE_BASE	16
#define ZX279133_IDM_WIFI_RX_QUEUES	8
#define ZX279133_IDM_RX_WIFI_PAIR_BASE	0x00e4
#define ZX279132_IDM_RLS_MASK		GENMASK(25, 24)
#define ZX279133_IDM_RLS_MASK		GENMASK(26, 24)
#define ZX279133_IDM_RX_QUEUE		0
#define ZX279133_IDM_RX_QUEUES		24
#define ZX279133_IDM_CPU_RX_QUEUES	16
#define ZX279133_IDM_RX_RING_SIZE	2048
#define ZX279133_IDM_BP_RING_SIZE	4096
#define ZX279133_IDM_RX_BUFFER_COUNT	2048
#define ZX279133_IDM_RX_PAGE_MAP_BITS	12
#define ZX279133_IDM_RX_PAGE_MAP_SIZE	BIT(ZX279133_IDM_RX_PAGE_MAP_BITS)
#define ZX279133_IDM_RX_BUFFER_STRIDE	0x940
#define ZX279133_IDM_RX_BUFFER_SIZE	(ZX279133_IDM_RX_BUFFER_COUNT * \
					 ZX279133_IDM_RX_BUFFER_STRIDE)
#define ZX279133_IDM_RX_PAYLOAD_OFFSET	XDP_PACKET_HEADROOM
#define ZX279133_MAX_MTU		ZX279133_LAN_USER_MAX_MTU
#define ZX279133_IDM_RX_FRAME_LIMIT	(ZX279133_MAX_MTU + ETH_HLEN + \
					 VLAN_HLEN)
#define ZX279133_RX_PAGE_ORDER		0
#define ZX279133_RX_PAGE_SIZE		(PAGE_SIZE << ZX279133_RX_PAGE_ORDER)
#define ZX279133_RX_REFILL_RECOVERY_BATCH	64
#define ZX279133_RX_REFILL_RETRY_MS	100

/*
 * Vendor idm_init() free-ring layout after the legacy 0x1a0000-byte
 * descriptor region: 0x4000-byte RX normal and jumbo rings, followed by
 * 0x40000-byte TX normal, TX jumbo, and CPU133 extra retrieval rings.
 */
#define ZX279133_IDM_FREE_RING_SIZE	0x4000
#define ZX279133_IDM_TX_FREE_RING_SIZE	0x40000
#define ZX279133_IDM_FREE_RING0	0x1a0000
#define ZX279133_IDM_FREE_RING1	(ZX279133_IDM_FREE_RING0 + 0x4000)
#define ZX279133_IDM_FREE_RING2	(ZX279133_IDM_FREE_RING1 + 0x4000)
#define ZX279133_IDM_FREE_RING3	(ZX279133_IDM_FREE_RING2 + 0x40000)
#define ZX279133_IDM_FREE_RING4	(ZX279133_IDM_FREE_RING3 + 0x40000)
#define ZX279133_IDM_REQUIRED_SIZE	(ZX279133_IDM_FREE_RING4 + \
					 ZX279133_IDM_TX_FREE_RING_SIZE)
#define ZX279133_IDM_TX_CONTROL		0x00400000

/*
 * Vendor kernel globals (kernel-2b5.elf rodata/BSS):
 * uIDM_RX_QUEUE_DESC_DEPTH = 2048, uIDM_RX_CFG_DEPTH = 1,
 * uNPPT_IDM_DESC_MODE = 0, uIDM_TX_CFG_DEPTH = 0 (no writer found).
 */
#define ZX279133_IDM_RX_QUEUE_DESC_DEPTH 2048
#define ZX279133_IDM_RX_CFG_DEPTH	1
#define ZX279133_IDM_DESC_MODE		0
#define ZX279133_IDM_TX_CFG_DEPTH	0

/*
 * Per-queue doorbells and completion counters, recovered from
 * idm_cpu_nb_tx_update() and idm_get_tx_done(): queue 0 uses 0x080/0x084,
 * queue n > 0 uses 4 * (n + 39) / 4 * (n + 42).
 */
static inline u32 zx279133_idm_tx_doorbell_reg(unsigned int queue)
{
	return queue == 0 ? 0x0080 : 4 * (queue + 39);
}

static inline u32 zx279133_idm_tx_done_reg(unsigned int queue)
{
	return queue == 0 ? 0x0084 : 4 * (queue + 42);
}

#define ZX279133_OMCI_TX_SLOTS		64
#define ZX279133_OMCI_TX_BUF_SIZE	2048

/* XMAC0 carries the LAN; the RTL8372N driver owns it. */
#define ZX279133_XMAC0_BASE	0x140000
#define ZX279133_XMAC1_BASE	0x180000
#define ZX279133_XMAC_MMC_BASE	0x50000
#define ZX279133_XMAC_TX_CTRL	0x0000
#define ZX279133_XMAC_RX_CTRL	0x0010
#define ZX279133_XMAC_RX_IPC	BIT(9)
#define ZX279133_XMAC_FRAME_CFG	0x0020
#define ZX279133_XMAC_MODE_CFG	0x0280
#define ZX279133_XMAC_DUPLEX	0x0500
#define ZX279133_XMAC_MISC_CFG	0x3400
#define ZX279133_XMAC_ENABLE	BIT(0)
#define ZX279133_XMAC_HALF_DUPLEX BIT(24)
#define ZX279133_XMAC_SPEED_MASK	GENMASK(31, 29)
#define ZX279133_XMAC_FLOW_CTRL	0x01c0
#define ZX279133_XMAC_TFE		BIT(1)
#define ZX279133_XMAC_PT_MASK		GENMASK(31, 16)
#define ZX279133_XMAC_PAUSE_TIME	0xffff
#define ZX279133_XMAC_RX_FLOW		0x0240
#define ZX279133_XMAC_RX_FLOW_EN	BIT(0)
#define ZX279133_XMAC_RESET_MASK	BIT(11)
#define ZX279133_XMAC1_EEE_CTRL		(ZX279133_XMAC1_BASE + 0x0340)
#define ZX279133_XMAC1_EEE_TIMER	(ZX279133_XMAC1_BASE + 0x0350)
#define ZX279133_XMAC_EEE_ENABLE_MASK	0x000b0000
#define ZX279133_XMAC_EEE_TIMER_MASK	GENMASK(31, 16)
#define ZX279133_XMAC_EEE_TIMER_ENABLE	BIT(5)
/*
 * DW XGMAC MMC counters, low 32 bits.  np.ko addresses them as word indices
 * from XMAC0 at 0x50000 (MMC 0x814 TX octets, 0x81c TX frames, 0x900 RX
 * frames, 0x908 RX octets), so the byte offset is four times the index.
 * Octets count the frame from DA through FCS.
 */
#define ZX279133_XMAC_STAT_TX_OCTETS	0x2050
#define ZX279133_XMAC_STAT_TX_FRAMES	0x2070
#define ZX279133_XMAC_STAT_TX_GOOD	0x2230
#define ZX279133_XMAC_STAT_RX_FRAMES	0x2400
#define ZX279133_XMAC_STAT_RX_OCTETS	0x2420

/* DW GMAC MMC 32-bit counters at SMAC0..3 (0x40000 * (i + 1) + 0x07xx). */
#define ZX279133_SMAC_STAT_TX_OCTETS	0x0714
#define ZX279133_SMAC_STAT_TX_FRAMES	0x0718
#define ZX279133_SMAC_STAT_RX_FRAMES	0x0780
#define ZX279133_SMAC_STAT_RX_OCTETS	0x0784
/* PTP/TOD registers are word-addressed as 0x704c..0x706a by np.ko. */
#define ZX279133_PTP_AGC_CFG		0x2c0000
#define ZX279133_PTP_AGC_WORK_CLOCKS	GENMASK(1, 0)
#define ZX279133_PTP_TOD_NS		0x1c130
#define ZX279133_PTP_TOD_SEC		0x1c134
#define ZX279133_PTP_CTRL		0x1c138
#define ZX279133_PTP_COMPARE		0x1c13c
#define ZX279133_PTP_UPDATE		0x1c148
#define ZX279133_PTP_UPDATE_SEC		0x1c14c
#define ZX279133_PTP_UPDATE_NS		0x1c150
#define ZX279133_PTP_UPDATE_ENABLE	BIT(4)
#define ZX279133_PTP_COMPARE_TIME	GENMASK(31, 2)
#define ZX279133_PTP_COMPARE_MODE	GENMASK(1, 0)
#define ZX279133_PTP_UPDATE_SIGN	BIT(2)
#define ZX279133_PTP_UPDATE_PULSE	BIT(1)
#define ZX279133_PTP_UPDATE_STATUS	BIT(0)
#define ZX279133_PTP_NOMINAL_COMPARE	(NSEC_PER_SEC - 8)
#define ZX279133_NPPT_XMAC_ERR		0x00fc
#define ZX279133_SMCT_DONE		0xc0f0
#define ZX279133_SSCH_PORT_CNT(mac)	(0x2c040 + 4 * (mac))
#define ZX279133_SOPC_RR(mac)		(0x340a8 + 4 * (mac))
#define ZX279133_SOPC_TO_SMAC(mac)	(0x340f4 + 4 * (mac))
#define ZX279133_SOPC_REQ_SMAC(mac)	(0x34120 + 4 * (mac))
#define ZX279133_SSCH5			ZX279133_SSCH_PORT_CNT(5)
#define ZX279133_SOPC_RR5		ZX279133_SOPC_RR(5)
#define ZX279133_SOPC_TO_SMAC5		ZX279133_SOPC_TO_SMAC(5)
#define ZX279133_SOPC_REQ_SMAC5		ZX279133_SOPC_REQ_SMAC(5)
#define ZX279133_XMAC1_SOPC_READY	0x342a8
#define ZX279133_XMAC1_SOPC_SEND_ENABLE	0x342c4
#define ZX279133_XMAC1_SOPC_DUPLEX_MASK	BIT(5)
#define ZX279133_XMAC1_SGMII_SPEED	3

#define ZX279133_XPCS_BYPASS_REG	0x8005
#define ZX279133_XPCS_BYPASS_EN	BIT(4)

struct zx279133_idm_desc {
	__le32 address;
	__le32 length_flags;
	__le32 metadata[6];
};

struct zx279133_tx_slot {
	struct sk_buff *skb;
	struct xdp_frame *xdpf;
	struct xdp_buff *xsk_rx;
	struct net_device *ndev;
	dma_addr_t dma;
	u32 len;
	bool dma_mapped;
	bool xsk_tx;
};

struct zx279133_tx_ring {
	struct zx279133_tx_slot *slots;
	u16 done;
	u16 producer;
	u16 consumer;
	u16 pending;
	u16 notify_pending;
	u64 submitted;
	u64 completed;
};

struct zx279133_rx_page_entry {
	union {
		struct page *page;
		struct xdp_buff *xdp;
	};
	u32 key;
	bool xsk;
};

static_assert(sizeof(struct zx279133_idm_desc) == 32);
static_assert(ZX279133_BMU_BPPE_SIZE +
	      ZX279133_BMU_NORMAL_COUNT * ZX279133_BMU_NORMAL_SIZE +
	      ZX279133_BMU_JUMBO_COUNT * ZX279133_BMU_JUMBO_SIZE +
	      ZX279133_BMU_DESC_SIZE == ZX279133_BMU_REQUIRED_SIZE);
static_assert(ZX279133_BMU_BPPE_SIZE +
	      ZX279133_BMU_ONU_NORMAL_COUNT * ZX279133_BMU_NORMAL_SIZE +
	      ZX279133_BMU_JUMBO_COUNT * ZX279133_BMU_JUMBO_SIZE +
	      ZX279133_BMU_DESC_SIZE == ZX279133_BMU_ONU_REQUIRED_SIZE);
static_assert(ZX279133_BMU_ONU_NORMAL_COUNT * sizeof(u16) <=
	      ZX279133_BMU_JUMBO_BPPE_OFFSET);
static_assert(ZX279133_BMU_ONU_NORMAL_COUNT <= 0x1fff &&
	      (ZX279133_BMU_ONU_NORMAL_COUNT % 32) == 0);

struct zx279133_eth;
struct zte_nppt;

struct zx279133_rx_stats {
	struct u64_stats_sync syncp;
	u64_stats_t rx_napi_polls;
	u64_stats_t rx_napi_work;
	u64_stats_t rx_queue_descs[ZX279133_IDM_RX_QUEUES];
	u64_stats_t rx_napi_budget_exhaustions;
	u64_stats_t rx_desc_not_ready;
	u64_stats_t rx_invalid_dma;
	u64_stats_t rx_page_lookup_misses;
	u64_stats_t rx_jumbo_drops;
	u64_stats_t rx_descriptor_flag_drops;
	u64_stats_t rx_page_alloc_failures;
	u64_stats_t rx_copy_fallbacks;
	u64_stats_t rx_skb_alloc_failures;
	u64_stats_t rx_hw_csum_packets;
	u64_stats_t rx_hw_hash_packets;
	u64_stats_t rx_refill_post_failures;
	u64_stats_t rx_refill_shortfalls;
	u64_stats_t rx_refill_published;
	u64_stats_t rx_release_published;
	u64_stats_t rx_refill_recovery_attempts;
	u64_stats_t rx_refill_recovery_pages;
	u64_stats_t rx_refill_recovery_failures;
	u64_stats_t xdp_pass;
	u64_stats_t xdp_drop;
	u64_stats_t xdp_tx;
	u64_stats_t xdp_redirect;
	u64_stats_t xdp_aborted;
	u64_stats_t cpu_polls[2];
	u64_stats_t overlaps;
	u64_stats_t foreign_pages;
	u64_stats_t rx_tun_xmit_packets;
	u64_stats_t rx_tun_xmit_bytes;
	u64_stats_t rx_tun_csum_valid;
	u64_stats_t rx_tun_ring_drops;
	u64_stats_t rx_tun_fallbacks;
	u64_stats_t rx_tun_route_hits;
	u64_stats_t rx_tun_bypass_hits;
};

struct zx279133_tun_port_range {
	u16 start;
	u16 end;
	u8 proto_mask;
};

struct zx279133_tun_ip4_cidr {
	__be32 net_be;
	__be32 mask_be;
	u8 plen;
};

struct zx279133_tun_ctx {
	u32 ctx_id;
	struct net_device *tun_dev, *lan_br_dev;
	struct net_device *devs[ZX279133_MAX_TUN_DEVS];
	u8 dev_count;
	s8 fakeip_idx;
	bool route_fib;
	u8 dsa_vport_mask;
	u64 lan_port_mask;
	__be32 lan_net_be;
	__be32 lan_mask_be;
	__be32 fakeip4_net_be;
	__be32 fakeip4_mask_be;
	__be64 fakeip6_net_hi_be;
	__be64 fakeip6_mask_hi_be;
	u8 lan_gw_mac[ETH_ALEN];
	u8 v4_plen, v6_plen;
	u16 lan_vid;
	bool has_lan_gw_mac;
	u8 bypass_port_cnt;
	u8 bypass_ip_cnt;
	u8 local_v4_cnt;
	struct zx279133_tun_port_range bypass_ports[ZX279133_TUN_MAX_BYPASS_PORTS];
	struct zx279133_tun_ip4_cidr bypass_ips[ZX279133_TUN_MAX_BYPASS_IPS];
	__be32 local_v4[ZX279133_TUN_MAX_LOCAL_IPS];
	struct rcu_head rcu;
} ____cacheline_aligned;

struct zx279133_tun_cfg {
	char tun_name[IFNAMSIZ];
	char lan_name[IFNAMSIZ];
	__be32 fakeip4_net_be;
	__be32 fakeip4_mask_be;
	__be64 fakeip6_net_hi_be;
	__be64 fakeip6_mask_hi_be;
	u8 v4_plen;
	u8 v6_plen;
	bool enabled;
	bool auto_discover;
	bool route_fib;
	u8 bypass_port_cnt;
	u8 bypass_ip_cnt;
	struct zx279133_tun_port_range bypass_ports[ZX279133_TUN_MAX_BYPASS_PORTS];
	struct zx279133_tun_ip4_cidr bypass_ips[ZX279133_TUN_MAX_BYPASS_IPS];
};

/*
 * What a flow needs from the WANID entry its fast response selects: the
 * source MAC of every frame the flow sends, the source-NAT address (0 when
 * the flow does not source-NAT), and the PPPoE rewrite with its session ID.
 */
/*
 * One WANID entry lent to flows that share a profile. The entry's own image
 * is saved on first use and written back when the last flow returns it.
 */
struct zx279133_wanid_slot {
	struct zx279133_wanid_profile profile;
	u32 saved[ZX279133_SMMU0_WORDS];
	u32 saved_snat6[ZX279133_SMMU0_WORDS];
	u32 saved_dnat6[ZX279133_SMMU0_WORDS];
	u32 saved_hl[2];
	unsigned int users;
	unsigned int snat_users;
	unsigned int snat6_users;
	unsigned int dnat6_users;
	unsigned int tun4in6_users;
	bool snat6_saved;
	bool dnat6_saved;
	bool hl_saved;
};

#define ZX279133_L2BR_MAX_HW_PORT	7
#define ZX279133_MAX_L2BR_DIAGS		8

enum zx279133_l2br_reject_reason {
	ZX279133_L2BR_REJ_NONE = 0,
	ZX279133_L2BR_REJ_PON_UNREADY,
	ZX279133_L2BR_REJ_PON_PORT_INVALID,
	ZX279133_L2BR_REJ_PON_OMCI_UNMAPPED,
	ZX279133_L2BR_REJ_MULTI_PON_PORTS,
	ZX279133_L2BR_REJ_NO_LAN_PORTS,
	ZX279133_L2BR_REJ_LAN_VLAN_INVALID,
	ZX279133_L2BR_REJ_SLOT_CONFLICT,
	ZX279133_L2BR_REJ_SLOTS_FULL,
	ZX279133_L2BR_REJ_HW_VLAN_APPLY,
};

struct zx279133_l2br_diag {
	int br_ifindex;
	u16 br_vid;
	u16 detail_vid;
	u8 reason;
	bool vlan_filtered;
};

struct zx279133_l2br_slot {
	int br_ifindex;
	int pon_ifindex;
	int mcast_pon_ifindex;
	int lan_subif_idx[ZX279133_L2BR_MAX_HW_PORT];
	u32 lan_port_mask;
	u32 lan_untag_mask;
	u32 lan_tag_mask;
	u16 br_vid;
	u16 vid;
	u16 uni_vid;
	u16 wire_vid;
	u16 mcast_vid;
	u16 lan_vid;
	u16 pon_tci;
	u16 lan_tci;
	u16 gem_id;
	u16 usch_qid;
	u8 tcont_idx;
	u8 pon_pcp;
	u8 lan_pcp;
	u8 vlan_act;
	u8 wifi_port_count;
	bool vlan_filtered;
	bool has_pon;
	bool pon_untagged;
	bool has_wifi;
	bool terminates_l3;
	bool active;
};

#define ZX279133_L2BR_OBS_CACHE_SZ		64U

struct zx279133_l2br_obs_ent {
	u64 key;
	unsigned long stamp;
};

struct zx279133_phys_port {
	struct net_device *ndev;
	struct zx279133_netdev_stats stats;
	u8 hw_port;
	u8 mac_index;
	int speed;
	int duplex;
	bool link_up;
	bool opened;
};

enum {
	ZX279133_XMAC_RX_FRAMES,
	ZX279133_XMAC_RX_OCTETS,
	ZX279133_XMAC_TX_FRAMES,
	ZX279133_XMAC_TX_OCTETS,
	ZX279133_XMAC_STATS,
};

struct zx279133_eth {
	struct device *dev;
	struct net_device *ndev;
	struct net_device *lan_ndev;
	/*
	 * LAN ports switched to WAN-type in the PPU, one bit per transport VID
	 * from ZX279133_LAN_TRANSPORT_VID_MIN; written under datapath_lock.
	 */
	unsigned long lan_wan_vports;
	/*
	 * Direct SG351 hardware ports marked WAN via sysfs, indexed by HW port;
	 * written under datapath_lock.
	 */
	unsigned long multi_wan_ports;
	u8 active_global_wan_port;
	u8 programmed_port_wan_mask;
	u8 brought_up_port_mask;
	u8 pon_mode;
	u8 l2br_active_count;
	u8 l2br_pon_active_count;
	u8 l2br_diag_count;
	bool ppu_l2br_ext_active;
	bool ppu_l2br_d21_active;
	bool ppu_l2br_d13u_active;
	seqcount_t l2br_seq;
	u64 ppu_l2br_d13_prog[ZX279133_PPU_L2BR_D13_WORDS +
			      ZX279133_PPU_L2BR_D13_EXT_WORDS];
	u64 ppu_l2br_d21_prog[ZX279133_PPU_L2BR_D21_WORDS];
	u64 ppu_l2br_d13u_prog[ZX279133_PPU_L2BR_D13U_WORDS];
	struct zx279133_l2br_slot l2br_slots[ZX279133_MAX_L2_PON_BRIDGES];
	struct zx279133_l2br_diag l2br_diags[ZX279133_MAX_L2BR_DIAGS];
	struct zx279133_l2br_obs_ent l2br_obs_cache[ZX279133_L2BR_OBS_CACHE_SZ];
	bool pon_o5_active;
	bool primary_link_up;
	bool ipv6_vid_key_active;
	struct zte_nppt *flow_offload;
	struct zx279133_lan_service lan_service;
	bool is_zx279132;
	bool has_pon_port;
	bool multi_port_mode;
	bool has_hw_woe;
	bool woe_ext_desc_32b;
	bool zx201_tagging;
	bool companion_miniolt;
	struct net_device __rcu *miniolt_ndev;
	struct net_device __rcu *companion_lan_ndev;
	u8 primary_xmac_index;
	u8 primary_hw_port;
	struct zx279133_phys_port phys_ports[ZX279133_MAX_PHYS_PORTS];
	struct zx279133_usb_state usb;
	struct net_device *pon_ndev;
	struct zx279133_netdev_stats pon_stats;
	struct zx279133_netdev_stats stats;
	/*
	 * WAN XMAC counters folded into 64-bit totals.  The MMC is read only
	 * while xmac_stats_live is set: between hardware prepare/unprepare and
	 * outside an XMAC reset.  The lock protects all four fields.
	 */
	spinlock_t xmac_stats_lock;
	struct delayed_work xmac_stats_work;
	u64 xmac_stats[ZX279133_XMAC_STATS];
	u32 xmac_stats_last[ZX279133_XMAC_STATS];
	u64 mac_stats[ZX279133_QOS_SSCH_PORTS][ZX279133_XMAC_STATS];
	u32 mac_stats_last[ZX279133_QOS_SSCH_PORTS][ZX279133_XMAC_STATS];
	bool xmac_stats_live;
	void __iomem *base;
	void __iomem *pps_base;
	struct regmap *pon_route;
	struct regmap *idm_cci;
	phys_addr_t bmu_base;
	phys_addr_t bmu_size;
	u32 bmu_normal_count;
	void __iomem *bmu_mem;
	phys_addr_t se_hash_base;
	phys_addr_t se_hash_size;
	void __iomem *se_hash_mem;
	phys_addr_t idm_base;
	phys_addr_t idm_size;
	void __iomem *idm_mem;
	phys_addr_t se_ddr_base;
	phys_addr_t se_ddr_size;
	void __iomem *se_ddr_mem;
	u32 se_ddr_smmu1_saved;
	u64 seddr_active_sdt_mask;
	u32 seddr_telemetry_seq;
	u32 seddr_plcr_active;
	atomic64_t rx_sqm_port_hints;
	struct delayed_work seddr_telemetry_work;
	struct {
		u32 slice_offset;
		bool row_32b;
		bool valid;
	} seddr_sdt_entries[128];
	DECLARE_BITMAP(seddr_flow_qos_bitmap, 4096);
	bool se_ddr_prepared;
	bool se_ddr_stopping;
	bool ppu_sqm_ext_loaded;
	bool ppu_sqm_ext_active;
	struct page_pool *rx_page_pool;
	struct page_pool *lan_rx_page_pool;
	struct xdp_rxq_info xdp_rxq[ZX279133_CPU_RX_QUEUES];
	struct xdp_rxq_info xsk_rxq;
	struct xsk_buff_pool *xsk_pool;
	struct bpf_prog __rcu *xdp_prog;
	struct zx279133_rx_page_entry *rx_page_map;
	u16 rx_page_map_count;
	u32 idm_cci_saved[2];
	u32 sipc_saved[2];
	u32 idm_cfg_saved[41];
	u32 greg_saved[10];
	u32 dma_saved[5];
	u32 bmu_saved[18];
	u32 qmg_saved[7];
	u32 sopc_saved[2];
	u32 red_saved[13];
	u32 red_132_saved[2];
	u32 red_np1_saved[18];
	u32 ssch_saved[8];
	u32 wsch_saved[15];
	u32 woe_sch_saved[2];
	u32 usch_saved[7];
	u32 usch_mount_saved[ZX279133_USCH_TCONT_COUNT];
	u32 uopc_saved[15];
	u32 se_parser_debug_saved;
	u32 se_hash_smmu1_saved[8];
	u32 se_hash_alg_crc_saved;
	u32 se_hash_alg_bulk_saved;
	u32 se_hash_alg_depth_saved[2];
	u32 se_hash_id_map[4];
	u32 se_multi_idx_map;
	u32 smct_saved[18];
	u32 sdet_saved[2];
	u32 nppu_early_saved[5];
	u32 nppu_late_saved[2];
	u32 ppu_cluster_me_saved[ZX279133_PPU_CLUSTER_ME_WORDS];
	u32 ppu_cluster_pkt_type_saved;
	u32 spa_saved[47];
	struct clk_bulk_data clocks[ZX279133_NUM_CLOCKS];
	struct zx279133_qos qos;
	struct phy *serdes;
	struct dw_xpcs *xpcs;
	struct mdio_device *xpcs_mdiodev;
	struct phylink_config phylink_config;
	struct phylink *phylink;
	phy_interface_t host_interface;
	phy_interface_t serdes_interface;
	struct zx279133_idm_desc *rx_descs;
	struct zx279133_idm_desc *tx_descs;
	__be32 *rx_normal_bp;
	dma_addr_t rx_descs_dma;
	dma_addr_t rx_normal_bp_dma;
	dma_addr_t tx_descs_dma;
	u16 rx_cons[ZX279133_IDM_RX_QUEUES];
	u16 rx_bp_prod;
	u8 rx_poll_cursor[2];
	u16 rx_refill_pending;
	/* Serializes the shared DMA map, supply ring and refill credits. */
	spinlock_t rx_buffer_lock;
	atomic_t rx_poll_active;
	struct zx279133_tx_ring tx[ZX279133_CPU_TX_QUEUES];
	u8 *omci_tx_buf;
	dma_addr_t omci_tx_dma;
	u16 omci_tx_prod;
	u16 omci_tx_done;
	u16 omci_tx_sub;
	u64 omci_tx_packets;
	u64 omci_tx_drops;
	u32 idm_tx_base_saved;
	u64 tx_doorbell_writes;
	u64 tx_doorbell_descs;
	u64 tx_reclaim_polls;
	u64 tx_reclaim_work_runs;
	u64 tx_reclaim_work_packets;
	u64 tx_timeouts;
	u64 tx_timeout_recoveries;
	u64 tx_timeout_stalls;
	u64 tx_hw_csum_packets;
	u64 tx_sw_csum_packets;
	atomic64_t rx_irq_count;
	atomic64_t idm_local_irq_count;
	struct zx279133_rx_stats rx_stats[2];
	atomic64_t rx_refill_retry_work_runs;
	u16 rx_refill_deficit;
	u16 rx_refill_deficit_high_water;
	u16 rx_page_map_high_water;
	/* Serializes TX ring ownership against NAPI completion. */
	spinlock_t tx_lock;
	/* Serializes RX and local interrupt enable state. */
	spinlock_t irq_lock;
	/* Serializes shared XMAC reset and SOPC state with the LAN child. */
	struct mutex xmac_lock;
	/* Serializes ownership of the shared NPPT/IDM datapath. */
	struct mutex datapath_lock;
	/* Serializes multi-register NP indirect table accesses. */
	struct mutex np_ind_lock;
	/* Atomic leaf lock + per-bit nesting refcounts for NPPT+0xb8 & PPS+0x1c */
	spinlock_t gate_lock;
	u16 nppt_gate_ref[32];
	u16 pps_agclk_ref[32];
	/* Serializes read-modify-write of shared WANID table entries. */
	struct mutex wanid_lock;
	struct zx279133_wanid_slot wanid[ZX279133_WANID_COUNT];
	struct napi_struct napi;
	struct napi_struct lan_napi;
	struct napi_struct rls_napi;
	struct delayed_work tx_reclaim_work;
	struct delayed_work rx_refill_work;
	/* Copies the WAN unicast list (macvlans) into the SPA ONU MAC slots. */
	struct work_struct rx_mode_work;
	struct work_struct wan_port_work;
	struct ptp_clock_info ptp_info;
	struct ptp_clock *ptp_clock;
	u32 ptp_agc_saved;
	/* Serializes the split PPS/TOD seconds and nanoseconds registers. */
	spinlock_t ptp_lock;
	/* Serializes the PPS/TOD update command and its synchronized pulse. */
	struct mutex ptp_cmd_lock;
	unsigned long datapath_users;
	bool hardware_prepared;
	bool rx_hash_active;
	bool rx_hash_ipv6_active;
	bool rx_hash_esp_active;
	bool ppu_tun_ext_active;
	u64 ppu_tun_d04_prog[ZX279133_PPU_TUN_D04_WORDS];
	atomic64_t rx_esp_hash_packets;
	struct zx279133_tun_cfg tun_cfg;
	struct zx279133_tun_ctx __rcu *tun_ctx;
	u32 tun_ctx_seq;
	struct notifier_block tun_netdev_nb;
	struct notifier_block tun_inetaddr_nb;
	struct work_struct tun_refresh_work;
	struct xdp_frame *tun_xdp_batch[2][ZX279133_TUN_BATCH_MAX];
	struct net_device *tun_xdp_dev[2];
	u16 tun_xdp_cnt[2];
	struct {
		u64 key;
		unsigned long stamp;
	} tun_sta_cache[2][16];
	u32 rx_hash_loads;
	u8 rx_rss_map[2]; /* WAN, LAN: each bit selects one Linux RX queue. */
	u8 saved_rx_rss_map[2];
	bool tun_rss_isolated;
	bool lan_datapath_ready;
	bool lan_dsa_active;
	bool usch_epon_layout;
	bool epon_usch_quiesced;
	bool epon_1g_cap_applied;
	bool serdes_powered;
	bool serdes_rearm_needed;
	bool np_reset_prepared;
	bool greg_prepared;
	bool dma_prepared;
	bool bmu_prepared;
	bool qmg_prepared;
	bool sopc_prepared;
	bool red_prepared;
	bool ssch_prepared;
	bool wsch_prepared;
	bool woe_sch_prepared;
	bool usch_prepared;
	bool uopc_prepared;
	bool se_frontend_prepared;
	bool se_hash_prepared;
	bool se_age_done;
	bool ppu_mcode_prepared;
	bool ppu_prolog_active;
	bool ppu_usb_d22_loaded;
	u32 ppu_firmware_crc32;
	bool vid_key_active;
	bool ppu_version_valid;
	u32 ppu_version_major;
	u32 ppu_version_minor;
	bool spa_prepared;
	bool nppu_early_prepared;
	bool smct_prepared;
	bool nppu_late_prepared;
	bool ppu_cluster_runtime_prepared;
	bool sdet_prepared;
	bool sipc_final_prepared;
	bool tx_prepared;
	bool rx_prepared;
	bool rx_running;
	bool rx_irq_enabled;
	bool idm_local_irq_enabled;
	bool idm_wifi_irq_enabled;
	bool idm_rls_irq_enabled;
	u32 idm_int_mask;
	bool napi_enabled;
	bool xpcs_runtime_held;
	bool tx_stopping;
	bool ptp_agc_prepared;
	bool ppu_wifi_d15_loaded;
	bool ppu_wifi_d16_loaded;
	bool ppu_wifi_d17_loaded;
	bool ppu_wifi_d18_loaded;
	u8 woe_staid_v2_table_id;
	u8 woe_staid_mac_table_id;
	bool wifi_woe_hw_active;
	bool wifi_woe_ppu_armed;
	bool wifi_red_relaxed;
	u32 wifi_red_saved[3];
	bool wifi_reorder_enabled;
	u32 wifi_reorder_max_baids;
	spinlock_t wifi_sta_lock;
	spinlock_t wifi_reorder_lock;
	DECLARE_BITMAP(wifi_sta_slot_used, ZX279133_WIFI_MAX_STA_SLOTS);
	struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
	struct zx279133_wifi_ba_entry wifi_bas[ZTE_WOE_REORDER_MAX_BAIDS];
	zte_wifi_rx_trap_cb_t __rcu wifi_rx_trap_cb;
	void *wifi_rx_trap_priv;
	spinlock_t wifi_rx_rls_lock[ZX279133_WIFI_MAX_RLS_RINGS];
	zte_wifi_rx_recycle_cb_t wifi_rx_rls_cb[ZX279133_WIFI_MAX_RLS_RINGS];
	void *wifi_rx_rls_priv[ZX279133_WIFI_MAX_RLS_RINGS];
	u32 wifi_rx_rls_idx[ZX279133_WIFI_MAX_RLS_RINGS];
	atomic_t wifi_rx_rls_active;
	atomic64_t wifi_rls_recycled_packets;
	atomic64_t wifi_roam_stale_del_ignored;
	u32 wifi_trap62_last_info;
	atomic64_t idm_wifi_irq_count;
	atomic64_t wifi_q16_23_rx_packets;
	atomic64_t wifi_short_rx_packets;
	atomic64_t wifi_lowpower_rx_packets;
	atomic64_t wifi_trap62_rx_packets;
	atomic64_t wifi_trap62_p49_packets;
	atomic64_t wifi_trap62_p51_packets;
	atomic64_t wifi_trap62_r14_packets;
	atomic64_t wifi_bar_sync_updates;
	atomic64_t wifi_bar_stale_ignored;
	atomic64_t wifi_trap63_rx_packets;
	atomic64_t wifi_trap64_tx_packets;
	const struct zte_woe_ops *woe_ops;
	struct zte_nppt_woe __rcu *woe_rx_client;
	struct zx279133_wifi_slot wifi_slots[ZX279133_WIFI_VPORT_COUNT];
	struct notifier_block wifi_netdev_nb;
	struct notifier_block wifi_switchdev_nb;
	struct work_struct wifi_sync_work;
	struct delayed_work wifi_sta_work;
#ifdef CONFIG_DEBUG_FS
	struct dentry *wifi_debugfs;
#endif
	int irqs[ZX279133_NUM_IRQS];
};

static inline u32 zx279133_idm_rls_mask(const struct zx279133_eth *eth)
{
	return eth->is_zx279132 ? ZX279132_IDM_RLS_MASK : ZX279133_IDM_RLS_MASK;
}

static inline u32 zx279133_smmu0_eram_start(const struct zx279133_eth *eth)
{
	return eth->is_zx279132 ?
	       ZX279132_SMMU0_ERAM_START_BLOCK :
	       ZX279133_SMMU0_ERAM_START_BLOCK;
}

static inline u32 zx279133_smmu0_eram_alloc(const struct zx279133_eth *eth,
					    u32 *cursor, u32 depth)
{
	u32 base = *cursor;

	if (eth->is_zx279132 &&
	    base < ZX279132_SMMU0_QMG_SKIP_END &&
	    base + depth > ZX279132_SMMU0_QMG_SKIP_START)
		base = ZX279132_SMMU0_QMG_SKIP_END;

	*cursor = base + depth;
	return base;
}

static inline u32 zx279133_eram_pre_qmg_block(const struct zx279133_eth *eth,
					      u32 blk133)
{
	return eth->is_zx279132 ?
	       (blk133 - ZX279132_SMMU0_PRE_QMG_SHIFT) : blk133;
}

static inline u32 zx279133_eram_post_qmg_block(const struct zx279133_eth *eth,
					       u32 blk133)
{
	return eth->is_zx279132 ?
	       (blk133 + ZX279132_SMMU0_POST_QMG_SHIFT) : blk133;
}

static inline u8 zx279133_pon_hw_port(const struct zx279133_eth *eth)
{
	return eth->primary_hw_port == 6 ? 0U : 6U;
}

static inline bool zx279133_is_pon_hw_port(const struct zx279133_eth *eth,
					   u8 hw_port)
{
	return eth->has_pon_port && hw_port == zx279133_pon_hw_port(eth);
}

/* Must be called under rcu_read_lock(). */
static inline void
zx279133_format_l2br_lan_ports_rcu(const struct zx279133_eth *eth,
				   const struct zx279133_l2br_slot *sl,
				   char *out, size_t out_sz)
{
	bool primary_first;
	size_t off = 0;
	unsigned int step;

	if (!out || !out_sz)
		return;
	out[0] = '\0';
	if (!eth || !sl || !sl->lan_port_mask) {
		strscpy(out, "-", out_sz);
		return;
	}

	primary_first = eth->ndev && !strcmp(eth->ndev->name, "lan1");
	for (step = 0; step <= ARRAY_SIZE(eth->phys_ports); step++) {
		struct net_device *pndev;
		u8 hwp;

		if (primary_first) {
			pndev = (step == 0) ? eth->ndev :
				READ_ONCE(eth->phys_ports[step - 1].ndev);
			hwp = (step == 0) ? eth->primary_hw_port :
			      eth->phys_ports[step - 1].hw_port;
		} else {
			pndev = (step < ARRAY_SIZE(eth->phys_ports)) ?
				READ_ONCE(eth->phys_ports[step].ndev) :
				eth->ndev;
			hwp = (step < ARRAY_SIZE(eth->phys_ports)) ?
			      eth->phys_ports[step].hw_port :
			      eth->primary_hw_port;
		}
		if (!pndev || hwp < 1 || hwp >= ZX279133_L2BR_MAX_HW_PORT ||
		    !(sl->lan_port_mask & BIT(hwp)))
			continue;
		if (sl->lan_tag_mask & BIT(hwp)) {
			if (sl->lan_subif_idx[hwp] > 0) {
				struct net_device *sub =
					dev_get_by_index_rcu(
						&init_net,
						sl->lan_subif_idx[hwp]);

				if (sub)
					off += scnprintf(out + off,
							 out_sz - off,
							 "%s%s",
							 off ? "," : "",
							 sub->name);
				else
					off += scnprintf(out + off,
							 out_sz - off,
							 "%s%s.%u",
							 off ? "," : "",
							 pndev->name,
							 sl->lan_vid);
			} else if (sl->vlan_filtered) {
				off += scnprintf(
					out + off, out_sz - off, "%s%s:%s(%u)",
					off ? "," : "", pndev->name,
					(sl->lan_untag_mask & BIT(hwp)) ?
						"t*" : "t",
					sl->lan_vid);
			} else {
				off += scnprintf(out + off, out_sz - off,
						 "%s%s.%u", off ? "," : "",
						 pndev->name, sl->lan_vid);
			}
		} else {
			off += scnprintf(out + off, out_sz - off, "%s%s",
					 off ? "," : "", pndev->name);
		}
	}
	if (!off)
		strscpy(out, "-", out_sz);
}

static inline struct zx279133_netdev_stats *
zx279133_netdev_stats(struct zx279133_eth *eth, struct net_device *ndev)
{
	int i;

	if (ndev == eth->ndev)
		return &eth->stats;
	if (ndev == eth->pon_ndev)
		return &eth->pon_stats;

	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
		if (READ_ONCE(eth->phys_ports[i].ndev) == ndev && ndev)
			return &eth->phys_ports[i].stats;
	}

	if (ndev && ndev == eth->lan_ndev)
		return &((struct zx279133_lan_netdev_priv *)netdev_priv(ndev))->stats;

	return &eth->stats;
}

static inline void
zx279133_stats_rx_error(struct zx279133_eth *eth, struct net_device *ndev)
{
	atomic64_inc(&zx279133_netdev_stats(eth, ndev)->rx_errors);
}

static inline void
zx279133_stats_tx_error(struct zx279133_eth *eth, struct net_device *ndev)
{
	atomic64_inc(&zx279133_netdev_stats(eth, ndev)->tx_errors);
}

static inline void
zx279133_stats_rx_dropped(struct zx279133_eth *eth, struct net_device *ndev)
{
	atomic64_inc(&zx279133_netdev_stats(eth, ndev)->rx_dropped);
}

static inline void
zx279133_stats_tx_dropped(struct zx279133_eth *eth, struct net_device *ndev)
{
	atomic64_inc(&zx279133_netdev_stats(eth, ndev)->tx_dropped);
}

static inline void
zx279133_stats_rx_length_error(struct zx279133_eth *eth, struct net_device *ndev)
{
	atomic64_inc(&zx279133_netdev_stats(eth, ndev)->rx_length_errors);
}

int zx279133_tm_prepare(struct zx279133_eth *eth);
void zx279133_tm_restore(struct zx279133_eth *eth);
int zx279133_uopc_apply_wan_mode(struct zx279133_eth *eth, bool pon_wan);
int zx279133_np_prepare(struct zx279133_eth *eth);
void zx279133_np_restore(struct zx279133_eth *eth);
void zx279133_gate_refs_reset(struct zx279133_eth *eth);
u32 zx279133_nppt_gate_get(struct zx279133_eth *eth, u32 mask);
void zx279133_nppt_gate_put(struct zx279133_eth *eth, u32 acquired);
u32 zx279133_pps_agclk_get(struct zx279133_eth *eth, u32 mask);
void zx279133_pps_agclk_put(struct zx279133_eth *eth, u32 acquired);
int zx279133_se_parser_sdt_write(struct zx279133_eth *eth,
				 u32 sdt_no, const u32 *node);
bool zx279133_np_esp_rss_enabled(void);
int zx279133_np_l2br_runtime_sync(struct zx279133_eth *eth);
void zx279133_nppt_wan_port_sync(struct zx279133_eth *eth);
void zx279133_nppt_l2br_fdb_stats(struct zx279133_eth *eth,
				  u16 *cache_used, u16 *hw_programmed,
				  u16 slot_learned[ZX279133_MAX_L2_PON_BRIDGES],
				  u16 slot_hw[ZX279133_MAX_L2_PON_BRIDGES]);
bool zx279133_dev_has_routable_ip_rcu(struct net_device *dev);
bool zx279133_dev_has_pppoe_upper_rcu(struct net_device *target);
bool zx279133_dev_terminates_l3_rcu(struct net_device *dev);
void zx279133_nppt_l2br_observe_skb(struct zx279133_eth *eth,
				    struct net_device *dev,
				    const struct sk_buff *skb);
int zx279133_np_tun_runtime_sync(struct zx279133_eth *eth);
int zx279133_tun_apply_cmd(struct zx279133_eth *eth, const char *buf,
			   size_t count);
int zx279133_tun_apply_cmd_rtnl(struct zx279133_eth *eth, const char *buf,
				size_t count);
void zx279133_tun_schedule_refresh(struct zx279133_eth *eth);
int zx279133_ppu_sqm_hooks_set(struct zx279133_eth *eth, bool arm);
int zx279133_np_sqm_runtime_sync(struct zx279133_eth *eth, bool enabled);
int zx279133_sqm_global_sync(bool enabled);
void zx279133_flow_offload_sqm_sync(struct zx279133_eth *eth, bool enabled);
void zx279133_flow_offload_resync(struct zx279133_eth *eth);
void zx279133_route_set(struct zx279133_eth *eth, bool enabled);
int zx279133_vlan_runtime_prepare(struct zx279133_eth *eth);
int zx279133_direct_port_bringup(struct zx279133_eth *eth, u32 hw_port);
int zx279133_sg351_ports_bringup(struct zx279133_eth *eth);
int zx279133_spa_pkt_type_runtime(struct zx279133_eth *eth);
int zx279133_spa_install_zx201_tpids(struct zx279133_eth *eth);
void zx279133_smac_init(struct zx279133_eth *eth, unsigned int smac_idx);
void zx279133_smac_link_up(struct zx279133_eth *eth, unsigned int smac_idx,
			   int speed, int duplex);
void zx279133_smac_link_down(struct zx279133_eth *eth, unsigned int smac_idx);
int zx279133_pon_prepare(struct zx279133_eth *eth, bool datapath);
void zx279133_pon_detach(struct zx279133_eth *eth, struct net_device *ndev);
int zx279133_wan_port_bringup(struct zx279133_eth *eth);
void zx279133_program_spa_uc_macs(struct zx279133_eth *eth);
int zx279133_lan_vport_wan_set(struct zx279133_eth *eth, u16 vport, bool wan);
bool zx279133_multi_hw_port_present(const struct zx279133_eth *eth, u8 hw_port);
u8 zx279133_multi_active_wan_port(const struct zx279133_eth *eth);
int zx279133_multi_sync_port_modes(struct zx279133_eth *eth, u8 active_wan);
int zx279133_np_set_global_wan_port(struct zx279133_eth *eth, u8 hw_port);
void zx279133_np_set_pon_mode(struct zx279133_eth *eth, u8 pon_mode);
int zx279133_native_usch_sync_tcont0(struct zx279133_eth *eth, bool is_epon);
int zx279133_multi_port_wan_set(struct zx279133_eth *eth, u8 hw_port, bool wan);
int zx279133_multi_port_wan_sync_mask(struct zx279133_eth *eth,
				      unsigned long new_mask);
void zx279133_wan_port_schedule_sync(struct zx279133_eth *eth);
void zx279133_rx_mode_work(struct work_struct *work);
void zx279133_program_spa_cpu_mac(struct zx279133_eth *eth,
				  const unsigned char *addr);
int zx279133_program_wanid_cpu_mac(struct zx279133_eth *eth,
				   const unsigned char *addr);
int zx279133_wanid_get(struct zx279133_eth *eth, bool downstream,
		       const struct zx279133_wanid_profile *profile, u8 *wanid);
void zx279133_wanid_put(struct zx279133_eth *eth, u8 wanid, u8 nat_users);
#ifdef CONFIG_DEBUG_FS
int zx279133_wanid_debugfs_init(struct zx279133_eth *eth);
#else
static inline int zx279133_wanid_debugfs_init(struct zx279133_eth *eth)
{
	return 0;
}
#endif
int zx279133_fast_ikey_write(struct zx279133_eth *eth, u32 index,
			     const u32 *data);
int zx279133_fast_ikey_read(struct zx279133_eth *eth, u32 index,
			    u32 *data);
int zx279133_fast_stats_read(struct zx279133_eth *eth, u16 flow_id,
			     u64 *packets, u64 *bytes);
int zx279133_fast_age_read_clear(struct zx279133_eth *eth, u32 age,
				 bool *used);
int zx279133_flow_offload_init(struct zx279133_eth *eth);
void zx279133_flow_offload_flush(struct zx279133_eth *eth);
int zx279133_flow_offload_reset(struct zx279133_eth *eth);
bool zx279133_flow_offload_active(struct zx279133_eth *eth);
bool zx279133_flow_offload_rx_active(const struct zx279133_eth *eth);
int zx279133_flow_offload_setup_tc(struct zx279133_eth *eth,
				   struct net_device *ndev,
				   enum tc_setup_type type, void *type_data);

void zx279133_idm_set_masked(struct zx279133_eth *eth, u32 mask, bool masked);
unsigned int zx279133_idm_tx_reclaim_locked(struct zx279133_eth *eth);
int zx279133_xdp_enqueue(struct zx279133_eth *eth, struct xdp_frame *xdpf);
int zx279133_xsk_rx_enqueue(struct zx279133_eth *eth, struct xdp_buff *xdp);
void zx279133_xdp_flush(struct zx279133_eth *eth);
void zx279133_xsk_tx(struct zx279133_eth *eth);
void zx279133_idm_rx_refill_work(struct work_struct *work);
int zx279133_idm_rx_poll(struct napi_struct *napi, int budget);
int zx279133_idm_lan_rx_poll(struct napi_struct *napi, int budget);
int zx279133_idm_rls_poll(struct napi_struct *napi, int budget);
irqreturn_t zx279133_idm_rx_irq(int irq, void *data);
irqreturn_t zx279133_idm_local_irq(int irq, void *data);
irqreturn_t zx279133_idm_wifi_irq(int irq, void *data);
irqreturn_t zx279133_idm_rls_irq(int irq, void *data);
bool zx279133_idm_rls_wanted(const struct zx279133_eth *eth);
void zx279133_idm_sync_rls_irq(struct zx279133_eth *eth);
int zx279133_idm_rx_prepare(struct zx279133_eth *eth);
void zx279133_idm_rx_release(struct zx279133_eth *eth);
void zx279133_idm_tx_flush_locked(struct zx279133_eth *eth);
void zx279133_idm_tx_reclaim_work(struct work_struct *work);
bool zx279133_idm_tx_drain(struct zx279133_eth *eth);
int zx279133_idm_tx_prepare(struct zx279133_eth *eth);
void zx279133_idm_tx_deactivate(struct zx279133_eth *eth);
void zx279133_idm_tx_release(struct zx279133_eth *eth, bool hardware_alive);
int zx279133_idm_omci_xmit_ppu(struct zx279133_eth *eth, const void *data,
			       size_t len, u16 omcc_gem_id, bool add_ppu_hdr);
int zx279133_idm_epon_oam_xmit(struct zx279133_eth *eth, const void *data,
			       size_t len, u16 llid);
void zx279133_idm_tx_flush_queue_locked(struct zx279133_eth *eth,
					unsigned int queue);
unsigned int zx279133_idm_tx_reclaim_queue_locked(struct zx279133_eth *eth,
						  unsigned int queue);

static inline unsigned int zx279133_idm_tx_pending(struct zx279133_eth *eth)
{
	unsigned int pending = 0;
	int i;

	for (i = 0; i < ZX279133_CPU_TX_QUEUES; i++)
		pending += eth->tx[i].pending;
	return pending;
}

void zx279133_xmac_set_enabled(struct zx279133_eth *eth, bool enabled);
int zx279133_xpcs_set_bypass(struct zx279133_eth *eth, bool enabled);
extern const struct phylink_mac_ops zx279133_phylink_ops;

int zx279133_ptp_init(struct zx279133_eth *eth);
void zx279133_ptp_start(struct zx279133_eth *eth);
void zx279133_ptp_stop(struct zx279133_eth *eth);
int zx279133_get_ts_info(struct net_device *ndev,
			 struct kernel_ethtool_ts_info *info);

void zx279133_xmac_stats_start(struct zx279133_eth *eth);
bool zx279133_xmac_stats_stop(struct zx279133_eth *eth);
void zx279133_smac_stats_pre_reset(struct zx279133_eth *eth,
				   unsigned int smac_idx);
void zx279133_smac_stats_post_reset(struct zx279133_eth *eth,
				    unsigned int smac_idx);
void zx279133_xmac_stats_work(struct work_struct *work);

u32 zx279133_ssch_companion_fill(struct zx279133_eth *eth);
int zx279133_hardware_prepare(struct zx279133_eth *eth);
int zx279133_vlan_config_sync(struct zx279133_eth *eth,
			      const unsigned long *vids);
int zx279133_vlan_config_replay(struct zx279133_eth *eth);
int zx279133_wan_vlan_update(struct zx279133_eth *eth, __be16 proto,
			    u16 vid, bool add);
void zx279133_hardware_unprepare(struct zx279133_eth *eth);
void zx279133_shutdown(struct zx279133_eth *eth);
void zx279133_miniolt_update_carrier(struct zx279133_eth *eth);
int zx279133_miniolt_register(struct zx279133_eth *eth);
int zx279133_companion_lan_register(struct zx279133_eth *eth);
extern const struct ethtool_ops zx279133_ethtool_ops;
extern const struct net_device_ops zx279133_netdev_ops;
extern const struct zx279133_lan_service_ops zx279133_lan_service_ops;

#endif /* __ZX279133_H__ */
