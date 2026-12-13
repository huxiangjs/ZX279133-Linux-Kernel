/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_SEDDR_H
#define _ZX279133_SEDDR_H

#include <linux/types.h>
#include <uapi/linux/zte_seddr.h>

struct zx279133_eth;

#define ZX279133_SE_SMMU1_DIR_DEPTH	0x44020

int zx279133_seddr_init_once(struct zx279133_eth *eth);
int zx279133_seddr_prepare(struct zx279133_eth *eth);
void zx279133_seddr_restore(struct zx279133_eth *eth);

int zx279133_seddr_write_row16(struct zx279133_eth *eth, u32 offset,
			       const u8 row[16], bool valid);
int zx279133_seddr_write_row32(struct zx279133_eth *eth, u32 offset,
			       const u8 row[32], bool valid);

int zx279133_seddr_sdt_bind(struct zx279133_eth *eth, u8 sdt_no,
			    u32 slice_offset, bool row_32b);
int zx279133_seddr_replay_sdts(struct zx279133_eth *eth);

void zx279133_seddr_port_hint_set(struct zx279133_eth *eth, u16 dport, u8 hint);
void zx279133_seddr_flow_qos_sync(struct zx279133_eth *eth, u16 slot,
				  u8 queue, u16 plcr_id, bool valid);
void zx279133_seddr_flow_qos_reset(struct zx279133_eth *eth);

#endif /* _ZX279133_SEDDR_H */
