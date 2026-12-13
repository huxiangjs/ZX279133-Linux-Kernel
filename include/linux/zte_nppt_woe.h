/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ZTE_NPPT_WOE_H
#define _LINUX_ZTE_NPPT_WOE_H

#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/types.h>

#define ZTE_NPPT_WOE_API_VERSION	27
#define ZTE_NPPT_WOE_RX_BATCH		32
#define ZTE_NPPT_WOE_RX_BYTES		2048
#define ZTE_NPPT_WOE_RX_PER_CHUNK	32
#define ZTE_NPPT_WOE_TID_GROUPS		150
#define ZTE_NPPT_WOE_ENTRIES		8192
#define ZTE_NPPT_WOE_TX_BATCH		64
#define ZTE_NPPT_WOE_DESCRIPTOR_BYTES	32
#define ZTE_NPPT_WOE_PAYLOAD_BYTES	1600

struct zte_nppt_woe;
struct net_device;
struct sk_buff;
struct napi_struct;

/* Admission snapshot taken when an IDM slow-path copy reaches NAPI. */
struct zte_nppt_woe_rx_info {
	u64 sta_generation;
	u64 ap_generation;
	u64 key_epoch;
	u16 sta_group;
	u16 ap_group;
	u16 peer_id;
	u8 vdev_id;
};

/*
 * Called under RCU in IDM NAPI without provider locks. Returning true
 * transfers ownership of the Ethernet skb to the wireless client.
 */
typedef bool (*zte_nppt_woe_rx_fn)(void *private, struct sk_buff *skb,
				   struct napi_struct *napi,
				   const struct zte_nppt_woe_rx_info *info);

struct zte_nppt_woe_rx_chunk {
	void *cpu;
	dma_addr_t dma;
};

struct zte_nppt_woe_peer {
	u64 generation;
	u16 peer_id;
	u8 vdev_id;
	u8 mac[6];
	bool bssid;
	u8 bank_id;
	u8 pdev_id;
	u8 pmac_id;
};

struct zte_nppt_woe_resources {
	void *tx_descriptors;
	dma_addr_t tx_dma;
	__be32 *free_addresses;
	dma_addr_t free_dma;
	const dma_addr_t *payload_dma;
	u32 entries;
	u32 descriptor_bytes;
	u32 payload_bytes;
	u32 free_write_index;
};

struct zte_nppt_woe_rx_ring {
	void *allocation;
	dma_addr_t allocation_dma;
	u32 allocation_bytes;
	u32 offset;
	u32 entries;
	phys_addr_t doorbell;
	bool stock;
};

struct zte_nppt_woe_rx_completion {
	__le32 reo[ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(__le32)];
	u64 generation;
	bool native;
};

struct zte_nppt_woe_rx_completions {
	struct zte_nppt_woe_rx_completion slots[ZTE_NPPT_WOE_RX_BATCH];
	u32 count;
	u32 held;
};

struct zte_nppt_woe_ops {
	u32 version;
	int (*claim)(struct device *wifi, struct zte_nppt_woe **lease,
		     struct zte_nppt_woe_resources *resources);
	void (*release)(struct zte_nppt_woe *lease);
	int (*rx_pool_alloc)(struct zte_nppt_woe *lease,
			     struct zte_nppt_woe_rx_chunk *chunks, u32 count);
	int (*tx_prepare)(struct zte_nppt_woe *lease, phys_addr_t doorbell,
			  dma_addr_t *tail_writeback);
	int (*tx_start)(struct zte_nppt_woe *lease);
	void (*tx_stop)(struct zte_nppt_woe *lease, bool can_wait);
	void (*tx_unprepare)(struct zte_nppt_woe *lease);
	int (*tx_reclaim)(struct zte_nppt_woe *lease, dma_addr_t address);
	int (*tx_reclaim_batch)(struct zte_nppt_woe *lease,
				const dma_addr_t *address, unsigned int count);
	void (*tx_reclaim_fault)(struct zte_nppt_woe *lease);
	int (*rx_prepare)(struct zte_nppt_woe *lease,
			  const struct zte_nppt_woe_rx_ring *ring);
	void (*rx_unprepare)(struct zte_nppt_woe *lease);
	int (*rx_set_receiver)(struct zte_nppt_woe *lease,
			       zte_nppt_woe_rx_fn receive, void *private);
	int (*rx_start)(struct zte_nppt_woe *lease, u32 index, bool probe);
	int (*rx_stop)(struct zte_nppt_woe *lease);
	void (*rx_publish)(struct zte_nppt_woe *lease, u32 hp);
	int (*rx_stock_reap)(struct zte_nppt_woe *lease,
			     struct zte_nppt_woe_rx_completions *result);
	void (*rx_key_revoke)(struct zte_nppt_woe *lease, u64 epoch);
	int (*tid_set)(struct zte_nppt_woe *lease, u16 group,
		       const struct zte_nppt_woe_peer *peer,
		       struct net_device *ap_dev);
	void (*ap_revoke)(struct zte_nppt_woe *lease, u16 group,
			  u64 generation);
	int (*tid_clear)(struct zte_nppt_woe *lease, u16 group);
	int (*ser_prepare)(struct zte_nppt_woe *lease,
			   int (*collect)(void *private, u32 dma),
			   void *private);
};

const struct zte_nppt_woe_ops *zte_nppt_woe_get_ops(void);
int zte_nppt_woe_setup_ft(struct net_device *dev, void *data);

#endif /* _LINUX_ZTE_NPPT_WOE_H */
