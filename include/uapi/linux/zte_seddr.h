/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_ZTE_SEDDR_H
#define _UAPI_LINUX_ZTE_SEDDR_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define ZTE_SEDDR_REQUIRED_SIZE		0x02000000U	/* 32 MiB */
#define ZTE_SEDDR_SUPER_MAGIC		0x5a534452U	/* "ZSDR" */
#define ZTE_SEDDR_SUPER_VERSION		1U
#define ZTE_SEDDR_TELEMETRY_MAGIC	0x5a53514dU	/* "ZSQM" */
#define ZTE_SEDDR_TELEMETRY_VERSION	1U

/* 32 MiB (8,192 x 4 KiB pages) canonical non-overlapping slice map */
#define ZTE_SEDDR_SLICE0_OFFSET		0x00000000U	/* 1 MiB: Telemetry + Superblock + LAN host policy */
#define ZTE_SEDDR_SLICE0_SIZE		0x00100000U
#define ZTE_SEDDR_SUPER_OFFSET		0x00000100U

#define ZTE_SEDDR_SLICE1_OFFSET		0x00100000U	/* 3 MiB: Reserved Proxy FakeIPv4/v6 (SDT 0x07/0x17/0x30) */
#define ZTE_SEDDR_SLICE1_SIZE		0x00300000U

#define ZTE_SEDDR_SLICE2_OFFSET		0x00400000U	/* 13 MiB: Reserved IPv4 Dir-16 + Leaf-8 (SDT 0x34/0x35) */
#define ZTE_SEDDR_SLICE2_SIZE		0x00d00000U

#define ZTE_SEDDR_SLICE3_OFFSET		0x01100000U	/* 3 MiB: Reserved IPv6 /32 + /48 (SDT 0x47/0x48) */
#define ZTE_SEDDR_SLICE3_SIZE		0x00300000U

#define ZTE_SEDDR_SLICE4_OFFSET		0x01400000U	/* 3 MiB: NPU-SQM SDT 0x36 (2 MiB) + SDT 0x39 (1 MiB) */
#define ZTE_SEDDR_SLICE4_SIZE		0x00300000U
#define ZTE_SEDDR_SDT36_OFFSET		0x01400000U	/* 65,536 x 32B: Flow QoS & 12-bit PLCR-4K mirror */
#define ZTE_SEDDR_SDT36_SIZE		0x00200000U
#define ZTE_SEDDR_SDT39_OFFSET		0x01600000U	/* 65,536 x 16B: L4 dport HW pre-classifier (D-08) */
#define ZTE_SEDDR_SDT39_SIZE		0x00100000U

#define ZTE_SEDDR_SLICE5_OFFSET		0x01700000U	/* 2 MiB: Tunnel encap templates (SDT 0x3a) */
#define ZTE_SEDDR_SLICE5_SIZE		0x00200000U

#define ZTE_SEDDR_SLICE6_OFFSET		0x01900000U	/* 7 MiB: Future dynamic / SMMU1 Bulk-1 pool */
#define ZTE_SEDDR_SLICE6_SIZE		0x00700000U

#define ZTE_SEDDR_SLICES		7U

#define ZTE_SEDDR_SDT_FLOW_QOS		0x36U
#define ZTE_SEDDR_SDT_PORT_HINT		0x39U

/* Slice 0 +0x0000: Seqlock telemetry page mapped read-only by sqm-npu-autorate */
struct zte_seddr_sqm_telemetry {
	__u32 magic;
	__u32 version;
	__u32 seq;
	__u32 flags;
	__u64 mono_ns;
	__u64 ul_tx_bytes;
	__u64 dl_tx_bytes;
	__u32 usch_red_qlen_max;
	__u32 ssch_red_qlen_max;
	__u32 usch_red_qlen_sum;
	__u32 ssch_red_qlen_sum;
	__u32 plcr_active_buckets;
	__u32 plcr_max_buckets;
	__u64 rx_sqm_port_hints;
	__u16 usch_q_blocks[8];
	__u16 ssch_q_blocks[8];
};

struct zte_seddr_slice_desc {
	__u32 offset;
	__u32 size;
	__u32 owner_tag;
	__u32 flags;
};

struct zte_seddr_superblock {
	__u32 magic;
	__u32 version;
	__u32 phys_base;
	__u32 total_bytes;
	struct zte_seddr_slice_desc slices[ZTE_SEDDR_SLICES];
};

#define ZTE_SEDDR_INFO_FLAG_PREPARED		(1U << 0)
#define ZTE_SEDDR_INFO_FLAG_SDT_FLOW_QOS	(1U << 1)
#define ZTE_SEDDR_INFO_FLAG_SDT_PORT_HINT	(1U << 2)
#define ZTE_SEDDR_INFO_FLAG_SDT_MASK_HI		(1U << 3)

struct zte_seddr_info {
	__u32 phys_base;
	__u32 total_bytes;
	__u32 active_sdt_mask;	/* low 32 SDTs (0..31); use GET_INFO_V2 for full 64-bit mask */
	__u32 flags;
};

struct zte_seddr_info_v2 {
	__u32 phys_base;
	__u32 total_bytes;
	__u32 flags;
	__u32 reserved;
	__u64 active_sdt_mask;	/* full 64-bit SDT mask (0..63, incl. 0x36 & 0x39) */
};

struct zte_seddr_row_req {
	__u32 byte_offset;
	__u16 row_bytes;	/* 16 or 32 */
	__u8 valid;
	__u8 reserved;
	__u8 data[32];
};

#define ZTE_SEDDR_IOC_MAGIC		'Z'
#define ZTE_SEDDR_IOC_GET_INFO		_IOR(ZTE_SEDDR_IOC_MAGIC, 0x01, struct zte_seddr_info)
#define ZTE_SEDDR_IOC_WRITE_ROW		_IOW(ZTE_SEDDR_IOC_MAGIC, 0x02, struct zte_seddr_row_req)
#define ZTE_SEDDR_IOC_GET_INFO_V2	_IOR(ZTE_SEDDR_IOC_MAGIC, 0x03, struct zte_seddr_info_v2)

#endif /* _UAPI_LINUX_ZTE_SEDDR_H */
