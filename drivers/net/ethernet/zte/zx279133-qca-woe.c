// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 QCN9224 Stock Direct WOE backend (REO8 + TCL3/WBM4).
 * Runs on unified mcode_intel.bin via zfp-woe-qca-tx (PC 10896..10935) & zfp-woe-qca-rx
 * (Zone G PC 5640..5647 + Zone E2 PC 10936..11027 dual overlay), sharing zfp-wmm and zfp-l2b-wifi SDT 9 L2 bridge infrastructure.
 */

#include <linux/bitfield.h>
#include <linux/bitmap.h>
#include <linux/dma-map-ops.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/iopoll.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/rculist.h>
#include <linux/scatterlist.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <linux/zte_nppt_offload.h>
#include <linux/zte_nppt_woe.h>
#include <net/switchdev.h>

#include "zx279133.h"
#include "zx279133-host.h"
#include "zx279133-wifi.h"
#include "zx279133-woe-ser.h"

/* Forty 1600-byte frames fit per 64 KiB coherent allocation. */
#define WOE_BUFFERS_PER_CHUNK		40U
#define WOE_PAYLOAD_CHUNKS		DIV_ROUND_UP(ZTE_NPPT_WOE_ENTRIES, WOE_BUFFERS_PER_CHUNK)
#define WOE_RAW_FIFO_DEPTH		1024U
#define WOE_RLS0_RING_ENTRIES		(ZX279133_IDM_TX_FREE_RING_SIZE / sizeof(u32))

#define WOE_GLB_DESC_MODE		0x000190U
#define WOE_CONTROL			0x204000U
#define WOE_ENABLE_TX			BIT(0)
#define WOE_ENABLE_RX			BIT(1)
#define WOE_ENABLE_GLOBAL		BIT(2)
#define WOE_TCL_HEAD			0x2044b0U
#define WOE_TCL_TAIL			0x2044b4U
#define WOE_RX_RING_STEP		GENMASK(31, 23)
#define WOE_RX_PCIE_TP_UPDATE		0x205030U
#define WOE_RX_PCIE_TP_RING0		BIT(0)
#define WOE_QMG_ENQUEUE			0x24088U
#define WOE_QMG_SCHEDULE		0x24094U
#define WOE_FREE_WRITE			0x280464U
#define WOE_FREE_READ			0x280470U
#define WOE_FREE_FIFO			0x2804d8U
#define WOE_FREE_FIFO_COUNT		GENMASK(8, 0)

#define PCI_VENDOR_ID_QCOM_QCN		0x17cbU
#define PCI_DEVICE_ID_QCOM_QCN9224	0x1109U

static_assert(ZTE_NPPT_WOE_PAYLOAD_BYTES % 64 == 0);

static int woe_tx_desc_mode = 1;
module_param(woe_tx_desc_mode, int, 0644);
MODULE_PARM_DESC(woe_tx_desc_mode,
		 "NPPT WOE TX descriptor mode at tx-start (default 1 = 32B)");

static int woe_rx_tp_count = 1;
module_param(woe_rx_tp_count, int, 0644);
MODULE_PARM_DESC(woe_rx_tp_count,
		 "Stock RX: entries per PCIe TP writeback at 0x205280 (default 1)");

static int woe_rx_tp_timeout = -1;
module_param(woe_rx_tp_timeout, int, 0644);
MODULE_PARM_DESC(woe_rx_tp_timeout,
		 "Stock RX: PCIe TP writeback timeout at 0x2052d4 (-1 keeps hardware default)");

static int woe_rx_tp_ctl = -1;
module_param(woe_rx_tp_ctl, int, 0644);
MODULE_PARM_DESC(woe_rx_tp_ctl,
		 "Stock RX: optional value for 0x20504c bits 12:7 (-1 keeps default)");

static const struct {
	u32 reg;
	u32 mask;
	u32 value;
} woe_rx_format[] = {
	{ 0x205040, BIT(31), 0 },
	{ WOE_RX_PCIE_TP_UPDATE, WOE_RX_PCIE_TP_RING0, 0 },
	{ 0x008dec, GENMASK(1, 0), 0 },
	{ 0x205048, BIT(31) | GENMASK(12, 0), BIT(31) },
	{ 0x205008, GENMASK(18, 0), ZTE_NPPT_WOE_DESCRIPTOR_BYTES << 1 },
	{ 0x20500c, GENMASK(15, 8), ZTE_NPPT_WOE_DESCRIPTOR_BYTES << 8 },
};

static const u8 woe_tx_np_sections[] = {
	0x48, 0, 0, 0, 0x44, 0x47, 0, 0x4d, 0x4c, 0x4b, 0x4a,
};

static const u32 woe_tx_default[ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32)] = {
	[1] = FIELD_PREP_CONST(GENMASK(11, 8), 9),
};

static const struct {
	u32 reg;
	u32 mask;
	u32 value;
} woe_tx_format[] = {
	{ 0x00018c, BIT(0), BIT(0) },
	{ WOE_GLB_DESC_MODE, GENMASK(2, 0), 1 },
	{ 0x2048dc, GENMASK(8, 0), 0x187 },
	{ 0x204070, BIT(6), 0 },
	{ 0x204074, GENMASK(2, 0), 0 },
	{ 0x2040c0, GENMASK(6, 0), ZTE_NPPT_WOE_DESCRIPTOR_BYTES },
	{ 0x2040c4, GENMASK(7, 0), ZTE_NPPT_WOE_DESCRIPTOR_BYTES },
	{ 0x2041a0, U32_MAX, 0 },
	{ 0x2041a4, BIT(0), BIT(0) },
	{ 0x2042c0, U32_MAX, 0x801 },
	{ 0x2042c4, U32_MAX, 0 },
	{ 0x2042c8, U32_MAX, 0 },
	{ 0x2042cc, U32_MAX, 0 },
	{ 0x204644, U32_MAX, 1 },
	{ 0x204740, BIT(0), 0 },
	{ 0x204754, BIT(0), BIT(0) },
	{ 0x204d8c, GENMASK(22, 14), FIELD_PREP_CONST(GENMASK(22, 14), 3) },
};

static const u32 woe_tx_registers[] = {
	0x204040, 0x2044ac, 0x2044b0, 0x2044b4, 0x2044b8,
	0x280440, 0x28044c, WOE_FREE_WRITE,
};

static const u32 woe_rx_registers[] = {
	0x2052a8, 0x205194, 0x2051e8, 0x2051ec, 0x20516c,
	0x2051c0, 0x205354, 0x205380,
};

struct zx279133_woe_zcam_row {
	u32 installed[8];
	u8 block;
	u8 cell;
	u8 addr;
	u8 words;
};

struct zx279133_woe_sta {
	struct hlist_node mac_node;
	struct zte_nppt_woe_peer peer;
	u64 ap_generation;
	u16 group;
	u8 logical_ssid;
	u8 ppuinit_dirty;
	bool ap_ready;
	bool is_wan;
	bool isolate;
	bool hairpin_cpu;
	bool mac_hashed;
	struct zx279133_woe_ap_row ssid;
	struct zx279133_woe_ap_row bssid;
	struct zx279133_woe_zcam_row mac;
	struct zx279133_woe_zcam_row v2;
};

struct zx279133_woe_dma {
	void *cpu;
	dma_addr_t dma;
	size_t bytes;
	struct sg_table sgt;
	bool mapped;
};

struct zx279133_woe_ap {
	struct net_device __rcu *dev;
	u64 generation;
	u64 tx_generation;
	u8 tx_vdev;
};

struct woe_payload_range {
	dma_addr_t base;
	u16 first;
	u16 count;
};

struct zx279133_woe_provider {
	struct list_head node;
	struct kref ref;
	struct device *dev;
	struct zx279133_eth *eth;
	struct zte_nppt *np;
	spinlock_t ap_lock;
	struct zte_nppt_woe *owner;
	DECLARE_HASHTABLE(sta_by_mac, 6);
	struct zx279133_woe_ap_row global;
	struct zx279133_woe_tid tids[ZTE_NPPT_WOE_TID_GROUPS];
	struct zx279133_woe_sta stations[ZTE_NPPT_WOE_TID_GROUPS];
};

struct zte_nppt_woe {
	struct zx279133_woe_provider *provider;
	struct device *wifi;
	u64 id;
	u64 key_epoch;

	/* Shared TX payload & descriptor rings */
	struct zx279133_woe_dma tx;
	struct zx279133_woe_dma free;
	struct zx279133_woe_dma payload[WOE_PAYLOAD_CHUNKS];
	struct woe_payload_range payload_index[WOE_PAYLOAD_CHUNKS];
	dma_addr_t payload_dma[ZTE_NPPT_WOE_ENTRIES];
	u16 free_slots[ZTE_NPPT_WOE_ENTRIES];
	bool payload_in_free[ZTE_NPPT_WOE_ENTRIES];

	/* Shared RX buffer chunks */
	struct zx279133_woe_dma *rx_chunks;
	u32 rx_chunk_count;

	/* TX state */
	spinlock_t reclaim_lock;
	struct work_struct tx_fault_work;
	dma_addr_t doorbell_dma;
	dma_addr_t tail_dma;
	u32 tx_saved[ARRAY_SIZE(woe_tx_registers)];
	u32 tx_format_saved[ARRAY_SIZE(woe_tx_format)];
	u32 tx_format_target[ARRAY_SIZE(woe_tx_format)];
	u32 tx_default_saved[ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32)];
	u32 tx_np_saved[ARRAY_SIZE(woe_tx_np_sections)];
	u32 free_write;
	u32 free_read;
	u16 tx_enqueue_base;
	u16 tx_schedule_base;
	u64 tx_reclaimed;
	u64 tx_duplicate;
	u64 tx_invalid;
	u64 tx_full;
	bool tx_prepared;
	bool tx_format_active;
	bool tx_enabled;
	bool tx_started;
	bool tx_stopping;
	bool tx_pool_fault;

	/* Stock Direct RX state */
	dma_addr_t rx_base_dma;
	dma_addr_t rx_tp_dma;
	u32 rx_entries;
	u32 rx_saved[ARRAY_SIZE(woe_rx_registers)];
	u32 rx_format_saved[ARRAY_SIZE(woe_rx_format)];
	u32 rx_step_saved;
	u32 ser_rx_irq;
	int applied_tp_count;
	int applied_tp_timeout;
	int applied_tp_ctl;
	u32 rx_stock_hp;
	u64 rx_stock_publishes;
	u64 rx_stock_published;
	u64 rx_stock_returned;
	u64 rx_stock_raw;
	u64 rx_stock_raw_dropped;
	u16 rx_stock_raw_head;
	u16 rx_stock_raw_tail;
	__le32 rx_stock_raws[WOE_RAW_FIFO_DEPTH][ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(__le32)];
	atomic64_t rx_copy_packets;
	atomic64_t rx_copy_dropped;
	zte_nppt_woe_rx_fn rx_receive;
	void *rx_private;
	bool rx_prepared;
	bool rx_stock;
	bool rx_started;
	bool rx_stop_fault;

	/* Peer & AP admission tables (1-based group index, 0 = none) */
	struct zx279133_woe_ap aps[ZTE_NPPT_WOE_TID_GROUPS];
	u8 rx_port_groups[64];
	u8 rx_peer_groups[16384];

	/* SER recovery context */
	struct woe_ser_state ser;
	int (*ser_collect)(void *private, u32 dma);
	void *ser_private;
};

static DEFINE_MUTEX(zx279133_qca_woe_lock);
static LIST_HEAD(zx279133_qca_woe_providers);
static u64 zx279133_qca_woe_lease_seq;

static u64 zx279133_woe_mac_key(u8 port, const u8 *mac)
{
	return ether_addr_to_u64(mac) ^ ((u64)port << 48);
}

static bool zx279133_woe_qcn_device(const struct device *dev)
{
	const struct pci_dev *pdev;

	if (!dev || !dev_is_pci(dev))
		return false;
	pdev = to_pci_dev(dev);
	return pdev->vendor == PCI_VENDOR_ID_QCOM_QCN &&
	       pdev->device == PCI_DEVICE_ID_QCOM_QCN9224;
}

static struct zx279133_woe_provider *
zx279133_qca_provider_find_rcu(const struct zx279133_eth *eth)
{
	struct zx279133_woe_provider *provider;

	list_for_each_entry_rcu(provider, &zx279133_qca_woe_providers, node) {
		if (provider->eth == eth)
			return provider;
	}
	return NULL;
}

static void zx279133_qca_sync_active_locked(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	bool prev = READ_ONCE(eth->wifi_woe_hw_active);
	bool active = lease->rx_started && lease->tx_started &&
		      !lease->rx_stop_fault && !READ_ONCE(lease->tx_pool_fault);

	lockdep_assert_held(&eth->datapath_lock);
	WRITE_ONCE(eth->wifi_woe_hw_active, active);
	if (eth->hardware_prepared)
		(void)zx279133_np_l2br_runtime_sync(eth);
	if (eth->flow_offload) {
		if (prev != active)
			zx279133_nppt_queue_topology_sync(eth->flow_offload);
		else
			zx279133_nppt_queue_l2_fdb_sync(eth->flow_offload);
	}
}

static void zx279133_woe_rx_mask(void __iomem *base, u32 reg,
				 u32 mask, u32 value)
{
	writel((readl(base + reg) & ~mask) | value, base + reg);
}

static void zx279133_woe_provider_free(struct kref *ref)
{
	struct zx279133_woe_provider *provider =
		container_of(ref, struct zx279133_woe_provider, ref);

	put_device(provider->dev);
	kvfree(provider);
}

static void zx279133_woe_dma_free(struct zte_nppt_woe *lease,
				  struct zx279133_woe_dma *region)
{
	if (region->mapped)
		dma_unmap_sgtable(lease->wifi, &region->sgt,
				  DMA_BIDIRECTIONAL, 0);
	if (region->sgt.sgl)
		sg_free_table(&region->sgt);
	if (region->cpu)
		dma_free_coherent(lease->provider->dev, region->bytes,
				  region->cpu, region->dma);
	memset(region, 0, sizeof(*region));
}

static int zx279133_woe_dma_alloc(struct zte_nppt_woe *lease,
				  struct zx279133_woe_dma *region,
				  size_t bytes)
{
	struct device *dev = lease->provider->dev;
	int ret;

	region->bytes = PAGE_ALIGN(bytes);
	region->cpu = dma_alloc_coherent(dev, region->bytes, &region->dma,
					 GFP_KERNEL);
	if (!region->cpu)
		return -ENOMEM;
	if (region->dma > U32_MAX - (region->bytes - 1)) {
		ret = -ERANGE;
		goto err_free;
	}

	ret = dma_get_sgtable(dev, &region->sgt, region->cpu, region->dma,
			      region->bytes);
	if (ret)
		goto err_free;
	ret = dma_map_sgtable(lease->wifi, &region->sgt, DMA_BIDIRECTIONAL, 0);
	if (ret)
		goto err_free;
	region->mapped = true;
	if (region->sgt.nents != 1 ||
	    sg_dma_address(region->sgt.sgl) != region->dma ||
	    sg_dma_len(region->sgt.sgl) < region->bytes) {
		ret = -ERANGE;
		goto err_free;
	}
	return 0;

err_free:
	zx279133_woe_dma_free(lease, region);
	return ret;
}

static void zx279133_woe_pool_free(struct zte_nppt_woe *lease)
{
	unsigned int i;

	for (i = 0; i < lease->rx_chunk_count; i++)
		zx279133_woe_dma_free(lease, &lease->rx_chunks[i]);
	kvfree(lease->rx_chunks);
	lease->rx_chunks = NULL;
	lease->rx_chunk_count = 0;

	for (i = 0; i < WOE_PAYLOAD_CHUNKS; i++)
		zx279133_woe_dma_free(lease, &lease->payload[i]);
	zx279133_woe_dma_free(lease, &lease->free);
	zx279133_woe_dma_free(lease, &lease->tx);
}

static int zx279133_woe_rx_pool_alloc(struct zte_nppt_woe *lease,
				      struct zte_nppt_woe_rx_chunk *chunks,
				      u32 count)
{
	struct zx279133_woe_dma *regions;
	unsigned int i;
	int ret;

	if (!lease || !chunks || !count || count > 512 || lease->rx_chunks)
		return -EINVAL;
	regions = kvcalloc(count, sizeof(*regions), GFP_KERNEL);
	if (!regions)
		return -ENOMEM;

	for (i = 0; i < count; i++) {
		ret = zx279133_woe_dma_alloc(
			lease, &regions[i],
			ZTE_NPPT_WOE_RX_PER_CHUNK * ZTE_NPPT_WOE_RX_BYTES);
		if (ret)
			goto unwind;
		if (sg_dma_is_swiotlb(regions[i].sgt.sgl) ||
		    dma_need_sync(lease->wifi, regions[i].dma)) {
			ret = -EOPNOTSUPP;
			i++;
			goto unwind;
		}
	}
	for (i = 0; i < count; i++) {
		chunks[i].cpu = regions[i].cpu;
		chunks[i].dma = regions[i].dma;
	}
	lease->rx_chunks = regions;
	lease->rx_chunk_count = count;
	return 0;

unwind:
	while (i)
		zx279133_woe_dma_free(lease, &regions[--i]);
	kvfree(regions);
	return ret;
}

static int woe_payload_range_compare(const void *left, const void *right)
{
	const struct woe_payload_range *a = left;
	const struct woe_payload_range *b = right;

	return (a->base > b->base) - (a->base < b->base);
}

static int zx279133_woe_pool_alloc(struct zte_nppt_woe *lease)
{
	unsigned int chunk, i, index = 0;
	__be32 *addresses;
	int ret;

	ret = zx279133_woe_dma_alloc(
		lease, &lease->tx,
		ZTE_NPPT_WOE_ENTRIES * ZTE_NPPT_WOE_DESCRIPTOR_BYTES);
	if (ret)
		return ret;
	ret = zx279133_woe_dma_alloc(
		lease, &lease->free,
		ZTE_NPPT_WOE_ENTRIES * sizeof(*addresses));
	if (ret)
		return ret;

	addresses = lease->free.cpu;
	for (chunk = 0; chunk < WOE_PAYLOAD_CHUNKS; chunk++) {
		unsigned int count = min_t(unsigned int, WOE_BUFFERS_PER_CHUNK,
					   ZTE_NPPT_WOE_ENTRIES - index);

		ret = zx279133_woe_dma_alloc(
			lease, &lease->payload[chunk],
			count * ZTE_NPPT_WOE_PAYLOAD_BYTES);
		if (ret)
			return ret;
		lease->payload_index[chunk] = (struct woe_payload_range) {
			.base = lease->payload[chunk].dma,
			.first = index,
			.count = count,
		};
		for (i = 0; i < count; i++, index++) {
			dma_addr_t dma = lease->payload[chunk].dma +
					 i * ZTE_NPPT_WOE_PAYLOAD_BYTES;

			lease->payload_dma[index] = dma;
			addresses[index] = cpu_to_be32(lower_32_bits(dma));
		}
	}
	sort(lease->payload_index, WOE_PAYLOAD_CHUNKS,
	     sizeof(lease->payload_index[0]), woe_payload_range_compare, NULL);
	dma_wmb();
	return 0;
}

static void zx279133_woe_tx_fault_work(struct work_struct *work);

static int zx279133_woe_claim(struct device *wifi,
			      struct zte_nppt_woe **out,
			      struct zte_nppt_woe_resources *resources)
{
	struct zx279133_woe_provider *provider, *selected = NULL;
	struct zte_nppt_woe *lease;
	int ret = -EPROBE_DEFER;

	if (!wifi || !out || !resources)
		return -EINVAL;
	*out = NULL;
	memset(resources, 0, sizeof(*resources));
	if (!zx279133_woe_qcn_device(wifi))
		return -ENODEV;
	if (!dev_is_dma_coherent(wifi))
		return -EOPNOTSUPP;

	mutex_lock(&zx279133_qca_woe_lock);
	list_for_each_entry(provider, &zx279133_qca_woe_providers, node) {
		selected = provider;
		break;
	}
	if (!selected)
		goto unlock;
	if (selected->owner) {
		ret = -EBUSY;
		goto unlock;
	}
	if (zx279133_qca_woe_lease_seq == U64_MAX) {
		ret = -EOVERFLOW;
		goto unlock;
	}

	lease = kvzalloc(sizeof(*lease), GFP_KERNEL);
	if (!lease) {
		ret = -ENOMEM;
		goto unlock;
	}
	spin_lock_init(&lease->reclaim_lock);
	INIT_WORK(&lease->tx_fault_work, zx279133_woe_tx_fault_work);
	lease->provider = selected;
	lease->wifi = get_device(wifi);
	lease->applied_tp_count = -1;
	lease->applied_tp_timeout = -1;
	lease->applied_tp_ctl = -1;

	ret = zx279133_woe_pool_alloc(lease);
	if (ret)
		goto free;
	if (!device_link_add(wifi, selected->dev, DL_FLAG_AUTOREMOVE_CONSUMER)) {
		ret = -EINVAL;
		goto free;
	}
	kref_get(&selected->ref);
	spin_lock_bh(&selected->ap_lock);
	lease->id = ++zx279133_qca_woe_lease_seq;
	selected->owner = lease;
	spin_unlock_bh(&selected->ap_lock);

	*resources = (struct zte_nppt_woe_resources) {
		.tx_descriptors = lease->tx.cpu,
		.tx_dma = lease->tx.dma,
		.free_addresses = lease->free.cpu,
		.free_dma = lease->free.dma,
		.payload_dma = lease->payload_dma,
		.entries = ZTE_NPPT_WOE_ENTRIES,
		.descriptor_bytes = ZTE_NPPT_WOE_DESCRIPTOR_BYTES,
		.payload_bytes = ZTE_NPPT_WOE_PAYLOAD_BYTES,
		.free_write_index = ZTE_NPPT_WOE_ENTRIES - 1,
	};
	*out = lease;
	mutex_unlock(&zx279133_qca_woe_lock);
	return 0;

free:
	zx279133_woe_pool_free(lease);
	put_device(lease->wifi);
	kvfree(lease);
unlock:
	mutex_unlock(&zx279133_qca_woe_lock);
	return ret;
}

static void zx279133_woe_tx_format_restore(struct zte_nppt_woe *lease)
{
	void __iomem *base = lease->provider->eth->base;
	unsigned int i;
	u32 val;

	for (i = 0; i < ARRAY_SIZE(woe_tx_format); i++) {
		val = readl(base + woe_tx_format[i].reg);
		val &= ~woe_tx_format[i].mask;
		writel(val | lease->tx_format_saved[i],
		       base + woe_tx_format[i].reg);
	}
	for (i = 0; i < ARRAY_SIZE(lease->tx_default_saved); i++)
		writel(lease->tx_default_saved[i], base + 0x204100 + 4 * i);
	for (i = 0; i < ARRAY_SIZE(woe_tx_np_sections); i++) {
		val = readl(base + 0x2041c0 + 4 * i);
		writel((val & GENMASK(24, 0)) | lease->tx_np_saved[i],
		       base + 0x2041c0 + 4 * i);
	}
	readl(base + 0x2041c0);
}

static int zx279133_woe_tx_format_prepare(struct zte_nppt_woe *lease)
{
	void __iomem *base = lease->provider->eth->base;
	int desc_mode = READ_ONCE(woe_tx_desc_mode);
	unsigned int i;
	u32 val, mask;

	for (i = 0; i < ARRAY_SIZE(woe_tx_format); i++) {
		mask = woe_tx_format[i].mask;
		val = readl(base + woe_tx_format[i].reg);
		lease->tx_format_saved[i] = val & mask;
		lease->tx_format_target[i] = woe_tx_format[i].value;
		if (woe_tx_format[i].reg == WOE_GLB_DESC_MODE)
			lease->tx_format_target[i] =
				desc_mode < 0 ? (val & mask) : (desc_mode & mask);
		writel((val & ~mask) | lease->tx_format_target[i],
		       base + woe_tx_format[i].reg);
	}
	for (i = 0; i < ARRAY_SIZE(lease->tx_default_saved); i++) {
		lease->tx_default_saved[i] = readl(base + 0x204100 + 4 * i);
		writel(woe_tx_default[i], base + 0x204100 + 4 * i);
	}
	for (i = 0; i < ARRAY_SIZE(woe_tx_np_sections); i++) {
		val = readl(base + 0x2041c0 + 4 * i);
		lease->tx_np_saved[i] = val & GENMASK(31, 25);
		writel((val & GENMASK(24, 0)) | ((u32)woe_tx_np_sections[i] << 25),
		       base + 0x2041c0 + 4 * i);
	}
	for (i = 0; i < ARRAY_SIZE(woe_tx_format); i++) {
		if ((readl(base + woe_tx_format[i].reg) & woe_tx_format[i].mask) !=
		    lease->tx_format_target[i])
			goto restore;
	}
	for (i = 0; i < ARRAY_SIZE(lease->tx_default_saved); i++) {
		if (readl(base + 0x204100 + 4 * i) != woe_tx_default[i])
			goto restore;
	}
	for (i = 0; i < ARRAY_SIZE(woe_tx_np_sections); i++) {
		if (readl(base + 0x2041c0 + 4 * i) >> 25 != woe_tx_np_sections[i])
			goto restore;
	}
	return 0;

restore:
	zx279133_woe_tx_format_restore(lease);
	return -EIO;
}

static int zx279133_woe_tx_prepare(struct zte_nppt_woe *lease,
				   phys_addr_t doorbell,
				   dma_addr_t *tail_writeback)
{
	struct zx279133_eth *eth = lease->provider->eth;
	struct pci_dev *pdev = to_pci_dev(lease->wifi);
	struct resource *res = platform_get_resource(to_platform_device(eth->dev),
						     IORESOURCE_MEM, 0);
	unsigned int i;
	int ret = 0;

	if (!tail_writeback || !res || !IS_ALIGNED(doorbell, sizeof(u32)) ||
	    doorbell < pci_resource_start(pdev, 0) ||
	    doorbell > pci_resource_end(pdev, 0) - sizeof(u32) + 1)
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	if (lease->tx_prepared) {
		ret = -EBUSY;
		goto unlock;
	}
	if (!eth->hardware_prepared || !eth->ppu_wifi_d18_loaded) {
		ret = -ENETDOWN;
		goto unlock;
	}
	if ((readl(eth->base + WOE_CONTROL) & GENMASK(2, 0)) ||
	    readl(eth->base + WOE_FREE_READ) ||
	    (readl(eth->base + WOE_FREE_FIFO) & WOE_FREE_FIFO_COUNT)) {
		ret = -EBUSY;
		goto unlock;
	}

	lease->doorbell_dma = dma_map_resource(eth->dev, doorbell, sizeof(u32),
					       DMA_FROM_DEVICE, 0);
	if (dma_mapping_error(eth->dev, lease->doorbell_dma)) {
		ret = -EIO;
		goto unlock;
	}
	lease->tail_dma = dma_map_resource(lease->wifi, res->start + WOE_TCL_TAIL,
					   sizeof(u32), DMA_FROM_DEVICE, 0);
	if (dma_mapping_error(lease->wifi, lease->tail_dma)) {
		ret = -EIO;
		goto unmap_doorbell;
	}
	if (upper_32_bits(lease->doorbell_dma) || upper_32_bits(lease->tail_dma)) {
		ret = -ERANGE;
		goto unmap_tail;
	}

	for (i = 0; i < ARRAY_SIZE(woe_tx_registers); i++)
		lease->tx_saved[i] = readl(eth->base + woe_tx_registers[i]);

	writel(lower_32_bits(lease->doorbell_dma), eth->base + 0x204040);
	writel(lower_32_bits(lease->tx.dma), eth->base + 0x2044ac);
	writel(0, eth->base + WOE_TCL_HEAD);
	writel(0, eth->base + WOE_TCL_TAIL);
	writel(ZTE_NPPT_WOE_ENTRIES, eth->base + 0x2044b8);
	writel((lease->tx_saved[5] & ~GENMASK(31, 21)) |
	       ((ZTE_NPPT_WOE_ENTRIES / 4096 - 1) << 21),
	       eth->base + 0x280440);
	writel(lower_32_bits(lease->free.dma), eth->base + 0x28044c);
	dma_wmb();
	writel(ZTE_NPPT_WOE_ENTRIES - 1, eth->base + WOE_FREE_WRITE);
	readl(eth->base + 0x2044b8);

	lease->free_write = ZTE_NPPT_WOE_ENTRIES - 1;
	lease->free_read = 0;
	for (i = 0; i < ZTE_NPPT_WOE_ENTRIES; i++) {
		lease->free_slots[i] = i;
		lease->payload_in_free[i] = true;
	}
	lease->tx_enqueue_base = readl(eth->base + WOE_QMG_ENQUEUE) >> 16;
	lease->tx_schedule_base = readl(eth->base + WOE_QMG_SCHEDULE);
	WRITE_ONCE(lease->tx_prepared, true);
	*tail_writeback = lease->tail_dma;
	goto unlock;

unmap_tail:
	dma_unmap_resource(lease->wifi, lease->tail_dma, sizeof(u32),
			   DMA_FROM_DEVICE, 0);
unmap_doorbell:
	dma_unmap_resource(eth->dev, lease->doorbell_dma, sizeof(u32),
			   DMA_FROM_DEVICE, 0);
unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_woe_tx_reclaim_fault(struct zte_nppt_woe *lease)
{
	unsigned long flags;

	spin_lock_irqsave(&lease->reclaim_lock, flags);
	lease->tx_invalid++;
	WRITE_ONCE(lease->tx_pool_fault, true);
	if (READ_ONCE(lease->tx_started))
		schedule_work(&lease->tx_fault_work);
	spin_unlock_irqrestore(&lease->reclaim_lock, flags);
}

static bool zx279133_woe_tx_drained(struct zte_nppt_woe *lease)
{
	void __iomem *base = lease->provider->eth->base;
	u16 completed = READ_ONCE(lease->tx_reclaimed);
	u16 enqueued = (readl(base + WOE_QMG_ENQUEUE) >> 16) -
		       lease->tx_enqueue_base;
	u16 scheduled = readl(base + WOE_QMG_SCHEDULE) -
			lease->tx_schedule_base;
	u32 head = readl(base + WOE_TCL_HEAD);
	u32 expected = (completed % ZTE_NPPT_WOE_ENTRIES) *
		       (ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32));

	return enqueued == scheduled && scheduled == completed &&
	       head == expected && head == readl(base + WOE_TCL_TAIL);
}

static int zx279133_woe_tx_stop_locked(struct zte_nppt_woe *lease, bool can_wait)
{
	struct zx279133_eth *eth = lease->provider->eth;
	u32 control;
	bool drained;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!lease->tx_prepared || lease->ser.stage == WOE_SER_QUIESCED)
		return 0;

	lease->tx_stopping = true;
	WRITE_ONCE(lease->tx_started, false);
	zx279133_qca_sync_active_locked(lease);
	ret = zx279133_flow_offload_reset(eth);

	control = readl(eth->base + WOE_CONTROL);
	if (control & WOE_ENABLE_TX) {
		if (!ret && can_wait) {
			ret = read_poll_timeout(
				zx279133_woe_tx_drained, drained,
				drained || READ_ONCE(lease->tx_pool_fault),
				1000, 250000, false, lease);
			if (!ret && drained)
				usleep_range(1000, 2000);
		} else if (!ret) {
			ret = -EIO;
		}
		control &= ~WOE_ENABLE_TX;
		if (!(control & WOE_ENABLE_RX))
			control &= ~WOE_ENABLE_GLOBAL;
		writel(control, eth->base + WOE_CONTROL);
		if (!ret && (READ_ONCE(lease->tx_pool_fault) ||
			     (readl(eth->base + WOE_CONTROL) & WOE_ENABLE_TX) ||
			     !zx279133_woe_tx_drained(lease)))
			ret = -EIO;
	}
	if (!lease->rx_started)
		(void)zx279133_np_qca_woe_mode_sync_locked(eth, false);
	if (ret) {
		zx279133_woe_tx_reclaim_fault(lease);
		dev_err(eth->dev, "QCA WOE TX stop failed: %d\n", ret);
	} else if (READ_ONCE(lease->tx_pool_fault)) {
		ret = -EIO;
	}
	return ret;
}

static void zx279133_woe_tx_stop(struct zte_nppt_woe *lease, bool can_wait)
{
	struct zx279133_eth *eth = lease->provider->eth;

	mutex_lock(&eth->datapath_lock);
	lease->tx_enabled = false;
	(void)zx279133_woe_tx_stop_locked(lease, can_wait);
	mutex_unlock(&eth->datapath_lock);
}

static void zx279133_woe_tx_fault_work(struct work_struct *work)
{
	struct zte_nppt_woe *lease =
		container_of(work, struct zte_nppt_woe, tx_fault_work);

	zx279133_woe_tx_stop(lease, true);
}

static int zx279133_woe_tx_start_locked(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	u32 control = readl(eth->base + WOE_CONTROL);
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!lease->tx_prepared || !lease->rx_prepared ||
	    !eth->hardware_prepared || !eth->ppu_wifi_d18_loaded ||
	    READ_ONCE(lease->tx_pool_fault) || lease->rx_stop_fault)
		return -EBUSY;
	if (lease->tx_started)
		return 0;
	if (control && (control != (WOE_ENABLE_RX | WOE_ENABLE_GLOBAL) ||
			!lease->rx_started))
		return -EBUSY;
	if (!zx279133_woe_tx_drained(lease))
		return -EBUSY;

	if (!lease->tx_format_active) {
		ret = zx279133_woe_tx_format_prepare(lease);
		if (ret)
			return ret;
		lease->tx_format_active = true;
	}
	ret = zx279133_np_qca_woe_mode_sync_locked(eth, true);
	if (ret)
		return ret;

	lease->tx_stopping = false;
	WRITE_ONCE(lease->tx_started, true);
	writel(control | WOE_ENABLE_TX | WOE_ENABLE_GLOBAL,
	       eth->base + WOE_CONTROL);
	if (readl(eth->base + WOE_CONTROL) !=
	    (control | WOE_ENABLE_TX | WOE_ENABLE_GLOBAL)) {
		zx279133_woe_tx_reclaim_fault(lease);
		return -EIO;
	}
	lease->tx_enabled = true;
	zx279133_qca_sync_active_locked(lease);
	return 0;
}

static int zx279133_woe_tx_start(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	int ret;

	mutex_lock(&eth->datapath_lock);
	ret = zx279133_woe_tx_start_locked(lease);
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static struct woe_ser_io zx279133_woe_ser_io(struct zte_nppt_woe *lease);

static void zx279133_woe_tx_ring_rearm_locked(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	__be32 *addresses = lease->free.cpu;
	unsigned long flags;
	unsigned int i;

	lockdep_assert_held(&eth->datapath_lock);
	spin_lock_irqsave(&lease->reclaim_lock, flags);
	for (i = 0; i < ZTE_NPPT_WOE_ENTRIES; i++) {
		addresses[i] =
			cpu_to_be32(lower_32_bits(lease->payload_dma[i]));
		lease->free_slots[i] = i;
		lease->payload_in_free[i] = true;
	}
	dma_wmb();
	writel(0, eth->base + WOE_TCL_HEAD);
	writel(0, eth->base + WOE_TCL_TAIL);
	writel(ZTE_NPPT_WOE_ENTRIES - 1, eth->base + WOE_FREE_WRITE);
	readl(eth->base + 0x2044b8);
	lease->free_write = ZTE_NPPT_WOE_ENTRIES - 1;
	lease->free_read = 0;
	WRITE_ONCE(lease->tx_reclaimed, 0);
	lease->tx_enqueue_base = readl(eth->base + WOE_QMG_ENQUEUE) >> 16;
	lease->tx_schedule_base = readl(eth->base + WOE_QMG_SCHEDULE);
	lease->tx_stopping = false;
	WRITE_ONCE(lease->tx_pool_fault, false);
	spin_unlock_irqrestore(&lease->reclaim_lock, flags);
}

static void zx279133_woe_tx_unprepare(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	u32 free_read, fifo_count;
	unsigned int i;

	if (!READ_ONCE(lease->tx_prepared))
		return;
	cancel_work_sync(&lease->tx_fault_work);
	mutex_lock(&eth->datapath_lock);
	if (!lease->tx_prepared || lease->ser.stage == WOE_SER_QUARANTINED)
		goto unlock;
	if (readl(eth->base + WOE_CONTROL) & WOE_ENABLE_TX) {
		zx279133_woe_tx_reclaim_fault(lease);
		goto unlock;
	}
	free_read = readl(eth->base + WOE_FREE_READ);
	fifo_count = readl(eth->base + WOE_FREE_FIFO) & WOE_FREE_FIFO_COUNT;
	if ((free_read || fifo_count || READ_ONCE(lease->tx_pool_fault)) &&
	    !(readl(eth->base + WOE_CONTROL) & GENMASK(2, 0))) {
		struct woe_ser_io io = zx279133_woe_ser_io(lease);

		if (!woe_ser_tx_free_quiesce(&io)) {
			free_read = readl(eth->base + WOE_FREE_READ);
			fifo_count = readl(eth->base + WOE_FREE_FIFO) &
				     WOE_FREE_FIFO_COUNT;
		}
	}
	if (free_read || fifo_count) {
		zx279133_woe_tx_reclaim_fault(lease);
		dev_err(eth->dev,
			"QCA WOE TX free pool still owned: read=%#x fifo=%u\n",
			free_read, fifo_count);
		goto unlock;
	}

	WRITE_ONCE(lease->tx_pool_fault, false);
	lease->tx_stopping = false;
	if (!lease->rx_prepared && lease->provider->global.dirty) {
		int gret = zx279133_qca_woe_global_update(
			eth, &lease->provider->global, false);

		if (gret)
			dev_err(eth->dev,
				"QCA WOE global restoration failed: %d\n",
				gret);
	}
	WRITE_ONCE(lease->tx_prepared, false);
	for (i = 0; i < ARRAY_SIZE(woe_tx_registers); i++)
		writel(lease->tx_saved[i], eth->base + woe_tx_registers[i]);
	if (lease->tx_format_active)
		zx279133_woe_tx_format_restore(lease);
	lease->tx_format_active = false;
	readl(eth->base + 0x2044b8);
	dma_unmap_resource(lease->wifi, lease->tail_dma, sizeof(u32),
			   DMA_FROM_DEVICE, 0);
	dma_unmap_resource(eth->dev, lease->doorbell_dma, sizeof(u32),
			   DMA_FROM_DEVICE, 0);
unlock:
	mutex_unlock(&eth->datapath_lock);
}

static u16 woe_payload_index(const struct zte_nppt_woe *lease,
			     dma_addr_t address)
{
	unsigned int low = 0, high = WOE_PAYLOAD_CHUNKS;

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;
		const struct woe_payload_range *r = &lease->payload_index[mid];
		dma_addr_t offset = address - r->base;

		if (address < r->base) {
			high = mid;
		} else if (offset >= r->count * ZTE_NPPT_WOE_PAYLOAD_BYTES) {
			low = mid + 1;
		} else {
			if (offset % ZTE_NPPT_WOE_PAYLOAD_BYTES)
				return ZTE_NPPT_WOE_ENTRIES;
			return r->first + offset / ZTE_NPPT_WOE_PAYLOAD_BYTES;
		}
	}
	return ZTE_NPPT_WOE_ENTRIES;
}

static int zx279133_woe_tx_reclaim_batch(struct zte_nppt_woe *lease,
					 const dma_addr_t *address,
					 unsigned int count)
{
	struct zx279133_eth *eth = lease->provider->eth;
	__be32 *addresses = lease->free.cpu;
	u16 indices[ZTE_NPPT_WOE_TX_BATCH];
	unsigned long flags;
	u32 next, read_index;
	unsigned int i;
	int ret = 0;

	if (!count || count > ARRAY_SIZE(indices))
		return -EINVAL;
	for (i = 0; i < count; i++)
		indices[i] = woe_payload_index(lease, address[i]);

	spin_lock_irqsave(&lease->reclaim_lock, flags);
	if (!lease->tx_prepared) {
		ret = -ENETDOWN;
		goto unlock;
	}
	if (lease->tx_pool_fault) {
		ret = -EIO;
		goto unlock;
	}
	read_index = readl(eth->base + WOE_FREE_READ);
	if (read_index >= ZTE_NPPT_WOE_ENTRIES) {
		lease->tx_invalid++;
		ret = -EIO;
		goto fault;
	}
	while (lease->free_read != read_index) {
		lease->payload_in_free[lease->free_slots[lease->free_read]] = false;
		lease->free_read = (lease->free_read + 1) % ZTE_NPPT_WOE_ENTRIES;
	}
	if (count > (read_index + ZTE_NPPT_WOE_ENTRIES - lease->free_write - 1) %
		    ZTE_NPPT_WOE_ENTRIES) {
		lease->tx_full++;
		ret = -ENOSPC;
		goto fault;
	}
	for (i = 0; i < count; i++) {
		if (indices[i] >= ZTE_NPPT_WOE_ENTRIES) {
			lease->tx_invalid++;
			ret = -EINVAL;
			goto rollback;
		}
		if (lease->payload_in_free[indices[i]]) {
			lease->tx_duplicate++;
			ret = -EALREADY;
			goto rollback;
		}
		lease->payload_in_free[indices[i]] = true;
	}
	next = lease->free_write;
	for (i = 0; i < count; i++) {
		next = (next + 1) % ZTE_NPPT_WOE_ENTRIES;
		addresses[next] = cpu_to_be32(lower_32_bits(address[i]));
		lease->free_slots[next] = indices[i];
	}
	dma_wmb();
	writel(next, eth->base + WOE_FREE_WRITE);
	lease->free_write = next;
	WRITE_ONCE(lease->tx_reclaimed, lease->tx_reclaimed + count);
	goto unlock;

rollback:
	while (i)
		lease->payload_in_free[indices[--i]] = false;
fault:
	WRITE_ONCE(lease->tx_pool_fault, true);
	if (READ_ONCE(lease->tx_started))
		schedule_work(&lease->tx_fault_work);
unlock:
	spin_unlock_irqrestore(&lease->reclaim_lock, flags);
	return ret;
}

static int zx279133_woe_tx_reclaim(struct zte_nppt_woe *lease,
				   dma_addr_t address)
{
	return zx279133_woe_tx_reclaim_batch(lease, &address, 1);
}

static void woe_rx_tp_tune(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	int v;

	v = READ_ONCE(woe_rx_tp_count);
	if (v >= 0 && v != lease->applied_tp_count) {
		writel((u32)v & 0xffffU, eth->base + 0x205280);
		lease->applied_tp_count = v;
	}
	v = READ_ONCE(woe_rx_tp_timeout);
	if (v >= 0 && v != lease->applied_tp_timeout) {
		writel((u32)v, eth->base + 0x2052d4);
		lease->applied_tp_timeout = v;
	}
	v = READ_ONCE(woe_rx_tp_ctl);
	if (v >= 0 && v != lease->applied_tp_ctl) {
		writel((readl(eth->base + 0x20504c) & ~GENMASK(12, 7)) |
		       (((u32)v & 0x3fU) << 7),
		       eth->base + 0x20504c);
		lease->applied_tp_ctl = v;
	}
}

static void zx279133_woe_rx_format_restore(struct zte_nppt_woe *lease,
					   unsigned int count)
{
	void __iomem *base = lease->provider->eth->base;

	while (count) {
		unsigned int i = --count;
		u32 value = readl(base + woe_rx_format[i].reg);

		writel((value & ~woe_rx_format[i].mask) |
		       lease->rx_format_saved[i],
		       base + woe_rx_format[i].reg);
	}
	readl(base + woe_rx_format[0].reg);
}

static int zx279133_woe_rx_prepare(struct zte_nppt_woe *lease,
				   const struct zte_nppt_woe_rx_ring *ring)
{
	struct zx279133_eth *eth = lease->provider->eth;
	struct pci_dev *pdev = to_pci_dev(lease->wifi);
	unsigned int i;
	int ret;

	if (!ring || !ring->stock || !ring->allocation ||
	    !is_power_of_2(ring->entries) ||
	    ring->entries <= ZTE_NPPT_WOE_RX_BATCH ||
	    ring->entries > ZTE_NPPT_WOE_ENTRIES ||
	    ring->offset > ring->allocation_bytes ||
	    !IS_ALIGNED(ring->allocation_dma + ring->offset,
			ZTE_NPPT_WOE_DESCRIPTOR_BYTES) ||
	    ring->entries * ZTE_NPPT_WOE_DESCRIPTOR_BYTES >
		    ring->allocation_bytes - ring->offset ||
	    !IS_ALIGNED(ring->doorbell, sizeof(u32)) ||
	    ring->doorbell < pci_resource_start(pdev, 0) ||
	    ring->doorbell > pci_resource_end(pdev, 0) - sizeof(u32) + 1)
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	if (lease->rx_stop_fault || lease->rx_prepared || !lease->tx_prepared ||
	    !eth->hardware_prepared || !eth->ppu_wifi_d18_loaded ||
	    (readl(eth->base + WOE_CONTROL) & GENMASK(2, 0)) ||
	    (readl(eth->base + 0x205000) & BIT(0))) {
		ret = -EBUSY;
		goto unlock;
	}

	if (lease->provider->global.dirty) {
		ret = zx279133_qca_woe_global_update(eth, &lease->provider->global,
						     false);
		if (ret)
			goto unlock;
	}
	for (i = 0; i < ARRAY_SIZE(woe_rx_format); i++) {
		void __iomem *reg = eth->base + woe_rx_format[i].reg;
		u32 mask = woe_rx_format[i].mask;
		u32 value = readl(reg);

		lease->rx_format_saved[i] = value & mask;
		writel((value & ~mask) | woe_rx_format[i].value, reg);
		if ((readl(reg) & mask) != woe_rx_format[i].value) {
			zx279133_woe_rx_format_restore(lease, i + 1);
			ret = -EIO;
			goto unlock;
		}
	}

	ret = zx279133_qca_woe_global_update(eth, &lease->provider->global, true);
	if (ret) {
		if (lease->provider->global.dirty &&
		    zx279133_qca_woe_global_update(eth, &lease->provider->global,
						   false))
			ret = -EUCLEAN;
		zx279133_woe_rx_format_restore(lease, ARRAY_SIZE(woe_rx_format));
		goto unlock;
	}

	for (i = 0; i < ARRAY_SIZE(woe_rx_registers); i++)
		lease->rx_saved[i] = readl(eth->base + woe_rx_registers[i]);

	lease->rx_base_dma = ring->allocation_dma + ring->offset;
	lease->rx_tp_dma = dma_map_resource(eth->dev, ring->doorbell, sizeof(u32),
					    DMA_FROM_DEVICE, 0);
	if (dma_mapping_error(eth->dev, lease->rx_tp_dma) ||
	    upper_32_bits(lease->rx_tp_dma) ||
	    upper_32_bits(lease->rx_base_dma)) {
		if (!dma_mapping_error(eth->dev, lease->rx_tp_dma))
			dma_unmap_resource(eth->dev, lease->rx_tp_dma,
					   sizeof(u32), DMA_FROM_DEVICE, 0);
		(void)zx279133_qca_woe_global_update(
			eth, &lease->provider->global, false);
		zx279133_woe_rx_format_restore(lease, ARRAY_SIZE(woe_rx_format));
		ret = -ERANGE;
		goto unlock;
	}

	writel(lower_32_bits(lease->rx_tp_dma), eth->base + 0x20516c);
	zx279133_woe_rx_mask(eth->base, WOE_RX_PCIE_TP_UPDATE,
			     WOE_RX_PCIE_TP_RING0, WOE_RX_PCIE_TP_RING0);
	writel(lower_32_bits(lease->rx_base_dma), eth->base + 0x2052a8);
	writel(ring->entries, eth->base + 0x205194);
	writel(0, eth->base + 0x2051e8);
	writel(0, eth->base + 0x2051ec);
	readl(eth->base + 0x205194);

	lease->applied_tp_count = -1;
	lease->applied_tp_timeout = -1;
	lease->applied_tp_ctl = -1;
	woe_rx_tp_tune(lease);

	lease->rx_stock = true;
	lease->rx_entries = ring->entries;
	lease->rx_stock_hp = 0;
	lease->rx_stock_published = 0;
	lease->rx_stock_returned = 0;
	lease->rx_stock_raw_head = 0;
	lease->rx_stock_raw_tail = 0;
	lease->rx_prepared = true;
	ret = 0;
unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static bool zx279133_woe_rx_idle(void __iomem *base)
{
	u32 entered = readl(base + 0x205914) & 0xffffU;

	return entered == (readl(base + 0x2059c0) & 0xffffU) &&
	       entered == (readl(base + 0x2059d8) & 0xffffU) &&
	       (readl(base + 0x205adc) & 0xffffU) ==
		       (readl(base + 0x205af4) & 0xffffU) &&
	       (readl(base + 0x205b14) & 0xffffU) ==
		       (readl(base + 0x205b2c) & 0xffffU);
}

static int zx279133_woe_rx_quiesce(struct zte_nppt_woe *lease)
{
	void __iomem *base = lease->provider->eth->base;
	bool idle;
	int ret;

	lockdep_assert_held(&lease->provider->eth->datapath_lock);
	zx279133_woe_rx_mask(base, 0x204ffc, BIT(12), BIT(12));
	zx279133_woe_rx_mask(base, 0x205004, BIT(0), BIT(0));
	if (!(readl(base + 0x204ffc) & BIT(12)) ||
	    !(readl(base + 0x205004) & BIT(0)))
		goto fault;

	ret = read_poll_timeout(zx279133_woe_rx_idle, idle, idle,
				100, 1000000, false, base);
	if (ret)
		goto fault;

	zx279133_woe_rx_mask(base, 0x205000, BIT(0), 0);
	if (readl(base + 0x205000) & BIT(0))
		goto fault;

	zx279133_woe_rx_mask(base, 0x204ffc, BIT(6), BIT(6));
	writel(0, base + 0x205354);
	writel(0, base + 0x205380);
	writel(0, base + 0x2051e8);
	writel(0, base + 0x2051c0);
	readl(base + 0x2051c0);
	return 0;

fault:
	lease->rx_stop_fault = true;
	return -EUCLEAN;
}

static u32 zx279133_woe_ser_read(void *private, u32 reg)
{
	struct zte_nppt_woe *lease = private;

	return readl(lease->provider->eth->base + reg);
}

static void zx279133_woe_ser_write(void *private, u32 reg, u32 value)
{
	struct zte_nppt_woe *lease = private;

	writel(value, lease->provider->eth->base + reg);
}

static void zx279133_woe_ser_pause(void *private)
{
	(void)private;
	usleep_range(50, 100);
}

static bool woe_rx_pool_contains(struct zte_nppt_woe *lease, u32 dma)
{
	unsigned int i;

	for (i = 0; i < lease->rx_chunk_count; i++) {
		dma_addr_t base = lease->rx_chunks[i].dma;
		size_t bytes = ZTE_NPPT_WOE_RX_PER_CHUNK * ZTE_NPPT_WOE_RX_BYTES;

		if (dma >= base && dma < base + bytes &&
		    ((dma - base) % ZTE_NPPT_WOE_RX_BYTES) == 0)
			return true;
	}
	return false;
}

static int zx279133_woe_ser_collect(void *private, u32 dma)
{
	struct zte_nppt_woe *lease = private;

	if (!lease->ser_collect || !woe_rx_pool_contains(lease, dma))
		return -EINVAL;
	return lease->ser_collect(lease->ser_private, dma);
}

static struct woe_ser_io zx279133_woe_ser_io(struct zte_nppt_woe *lease)
{
	return (struct woe_ser_io) {
		.private = lease,
		.read = zx279133_woe_ser_read,
		.write = zx279133_woe_ser_write,
		.pause = zx279133_woe_ser_pause,
		.recycle = zx279133_woe_ser_collect,
	};
}

static int zx279133_woe_rx_start(struct zte_nppt_woe *lease, u32 index,
				 bool probe)
{
	struct zx279133_eth *eth = lease->provider->eth;
	void __iomem *base = eth->base;
	struct woe_ser_io ser_io = zx279133_woe_ser_io(lease);
	const u32 dwords = ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32);
	u32 control, enable, step, entered;
	int ret = -EBUSY;

	if (index || probe)
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	control = readl(base + WOE_CONTROL);
	enable = control | WOE_ENABLE_RX | WOE_ENABLE_GLOBAL;
	if (!lease->rx_prepared || !lease->rx_stock || lease->rx_started ||
	    lease->rx_stop_fault || !eth->hardware_prepared ||
	    !eth->ppu_wifi_d18_loaded || !is_power_of_2(lease->rx_entries) ||
	    control != (lease->tx_started ? (WOE_ENABLE_TX | WOE_ENABLE_GLOBAL) : 0) ||
	    (control && (lease->tx_stopping || READ_ONCE(lease->tx_pool_fault))) ||
	    readl(base + 0x2052a8) != lower_32_bits(lease->rx_base_dma) ||
	    readl(base + 0x205194) != lease->rx_entries ||
	    !(readl(base + WOE_RX_PCIE_TP_UPDATE) & WOE_RX_PCIE_TP_RING0) ||
	    readl(base + 0x205000) || readl(base + 0x205004) ||
	    readl(base + 0x28008c))
		goto unlock;

	ret = zx279133_np_qca_woe_mode_sync_locked(eth, true);
	if (ret)
		goto unlock;

	ret = zx279133_woe_rx_quiesce(lease);
	if (ret)
		goto start_fault;

	entered = readl(base + 0x205914);
	lease->rx_step_saved = readl(base + 0x204d8c);
	step = (lease->rx_step_saved & ~WOE_RX_RING_STEP) |
	       FIELD_PREP(WOE_RX_RING_STEP, ilog2(dwords));
	writel(step, base + 0x204d8c);

	lease->applied_tp_count = -1;
	lease->applied_tp_timeout = -1;
	lease->applied_tp_ctl = -1;
	woe_rx_tp_tune(lease);

	writel(control | WOE_ENABLE_RX, base + WOE_CONTROL);
	writel(enable, base + WOE_CONTROL);
	if (readl(base + WOE_CONTROL) != enable || readl(base + 0x205000) ||
	    !(readl(base + 0x204ffc) & BIT(12))) {
		ret = -EIO;
		goto start_fault;
	}

	ret = woe_ser_restart(&ser_io);
	if (ret)
		goto start_fault;
	if (readl(base + 0x205914) != entered) {
		ret = -EUCLEAN;
		goto start_fault;
	}

	lease->ser.stage = WOE_SER_NEW;
	lease->rx_stock_hp = 0;
	WRITE_ONCE(lease->rx_started, true);
	zx279133_qca_sync_active_locked(lease);
	ret = 0;
	goto unlock;

start_fault:
	lease->rx_stop_fault = true;
	zx279133_woe_rx_mask(base, 0x204ffc, BIT(12), BIT(12));
	zx279133_woe_rx_mask(base, 0x205004, BIT(0), BIT(0));
	zx279133_woe_rx_mask(base, 0x205000, BIT(0), 0);
	writel(control, base + WOE_CONTROL);
	if (!lease->tx_started)
		(void)zx279133_np_qca_woe_mode_sync_locked(eth, false);
unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static int zx279133_woe_rx_stop_locked(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	void __iomem *base = eth->base;
	u32 control, stopped = 0;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (!lease->rx_started)
		return lease->rx_stop_fault ? -EUCLEAN : 0;

	WRITE_ONCE(lease->rx_started, false);
	zx279133_qca_sync_active_locked(lease);
	ret = zx279133_flow_offload_reset(eth);
	if (zx279133_woe_rx_quiesce(lease))
		return -EUCLEAN;

	control = readl(base + WOE_CONTROL);
	if (control & WOE_ENABLE_TX)
		stopped = control & (WOE_ENABLE_TX | WOE_ENABLE_GLOBAL);
	writel(stopped, base + WOE_CONTROL);
	writel(lease->rx_step_saved, base + 0x204d8c);
	if (ret || (readl(base + 0x205000) & BIT(0)) ||
	    readl(base + WOE_CONTROL) != stopped) {
		lease->rx_stop_fault = true;
		return -EUCLEAN;
	}
	if (!lease->tx_started)
		(void)zx279133_np_qca_woe_mode_sync_locked(eth, false);
	return 0;
}

static int zx279133_woe_rx_stop(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	int ret;

	mutex_lock(&eth->datapath_lock);
	ret = zx279133_woe_rx_stop_locked(lease);
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void woe_rx_publish(struct zte_nppt_woe *lease, u32 hp)
{
	struct zx279133_eth *eth = lease->provider->eth;
	u32 last = READ_ONCE(lease->rx_stock_hp);
	u32 dwords = lease->rx_entries *
		     (ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32));

	if (READ_ONCE(lease->rx_stock))
		woe_rx_tp_tune(lease);
	if (!READ_ONCE(lease->rx_stock) || !READ_ONCE(lease->rx_started) ||
	    READ_ONCE(lease->rx_stop_fault) || hp == last || hp >= dwords ||
	    !IS_ALIGNED(hp, ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32)))
		return;

	WRITE_ONCE(lease->rx_stock_hp, hp);
	lease->rx_stock_published +=
		((hp - last) & (dwords - 1)) /
		(ZTE_NPPT_WOE_DESCRIPTOR_BYTES / sizeof(u32));
	lease->rx_stock_publishes++;
	writel(hp, eth->base + 0x2051e8);
}

static int woe_rx_stock_reap(struct zte_nppt_woe *lease,
			     struct zte_nppt_woe_rx_completions *out)
{
	struct zx279133_eth *eth = lease->provider->eth;
	void __iomem *ring = eth->idm_mem + ZX279133_IDM_FREE_RING2;
	unsigned int i, take, pending;
	u32 cursor;
	int ret = 0;

	if (!out)
		return -EINVAL;
	out->count = 0;
	out->held = 0;

	mutex_lock(&eth->datapath_lock);
	if (!lease->rx_stock || !lease->rx_started) {
		ret = -ENODEV;
		goto unlock;
	}

	spin_lock_bh(&lease->provider->ap_lock);
	pending = readl(eth->base + 0x28008c);
	cursor = eth->wifi_rx_rls_idx[0];
	take = min_t(unsigned int, pending, ARRAY_SIZE(out->slots));
	for (i = 0; i < take; i++) {
		struct zte_nppt_woe_rx_completion *slot =
			&out->slots[out->count++];
		u32 idx = (cursor + i) % WOE_RLS0_RING_ENTRIES;

		memset(slot, 0, sizeof(*slot));
		slot->reo[0] = cpu_to_le32(ioread32be(ring + idx * sizeof(u32)));
	}
	if (take) {
		writel(take, eth->base + 0x28007c);
		eth->wifi_rx_rls_idx[0] =
			(cursor + take) % WOE_RLS0_RING_ENTRIES;
		atomic64_add(take, &eth->wifi_rls_recycled_packets);
		lease->rx_stock_returned += take;
	}
	while (lease->rx_stock_raw_tail != lease->rx_stock_raw_head &&
	       out->count < ARRAY_SIZE(out->slots)) {
		struct zte_nppt_woe_rx_completion *slot =
			&out->slots[out->count++];

		memcpy(slot->reo,
		       lease->rx_stock_raws[lease->rx_stock_raw_tail],
		       sizeof(slot->reo));
		slot->generation = 0;
		slot->native = true;
		lease->rx_stock_raw_tail =
			(lease->rx_stock_raw_tail + 1) % WOE_RAW_FIFO_DEPTH;
		lease->rx_stock_returned++;
	}
	out->held = lease->rx_stock_published > lease->rx_stock_returned ?
		    min_t(u64,
			  lease->rx_stock_published - lease->rx_stock_returned,
			  U32_MAX) :
		    0U;
	if ((readl(eth->base + 0x2800d8) >> 16) &&
	    READ_ONCE(eth->rx_running) && READ_ONCE(eth->napi_enabled))
		napi_schedule(&eth->napi);
	spin_unlock_bh(&lease->provider->ap_lock);
unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_woe_rx_key_revoke(struct zte_nppt_woe *lease, u64 epoch)
{
	spin_lock_bh(&lease->provider->ap_lock);
	lease->key_epoch = epoch;
	spin_unlock_bh(&lease->provider->ap_lock);
}

bool zx279133_qca_woe_rx_raw_trap(struct zx279133_eth *eth, const __le32 *reo)
{
	struct zte_nppt_woe *lease;
	bool matched = false;

	rcu_read_lock();
	lease = rcu_dereference(eth->woe_rx_client);
	if (lease && lease->rx_stock) {
		u16 next;

		spin_lock_bh(&lease->provider->ap_lock);
		next = (lease->rx_stock_raw_head + 1) % WOE_RAW_FIFO_DEPTH;
		if (next != lease->rx_stock_raw_tail) {
			memcpy(lease->rx_stock_raws[lease->rx_stock_raw_head],
			       reo, ZTE_NPPT_WOE_DESCRIPTOR_BYTES);
			lease->rx_stock_raw_head = next;
			lease->rx_stock_raw++;
			matched = true;
		} else {
			lease->rx_stock_raw_dropped++;
		}
		spin_unlock_bh(&lease->provider->ap_lock);
	}
	rcu_read_unlock();
	return matched;
}

bool zx279133_qca_woe_rx_copy(struct zx279133_eth *eth, struct napi_struct *napi,
			      const struct zx279133_idm_desc *desc,
			      struct sk_buff *skb)
{
	struct zte_nppt_woe_rx_info info;
	const struct zx279133_woe_sta *sta = NULL, *ap, *cand;
	struct zte_nppt_woe *lease;
	u32 flags = le32_to_cpu(READ_ONCE(desc->length_flags));
	u8 port = FIELD_GET(GENMASK(21, 16), flags);
	u8 ap_group;
	u64 mkey;
	bool accepted = false;

	if (skb_headlen(skb) < ETH_HLEN)
		return false;

	rcu_read_lock();
	lease = rcu_dereference(eth->woe_rx_client);
	if (!lease || !lease->rx_receive)
		goto out;

	spin_lock_bh(&lease->provider->ap_lock);
	ap_group = port < ARRAY_SIZE(lease->rx_port_groups) ?
		   lease->rx_port_groups[port] : 0;
	if (!ap_group)
		goto unlock;
	ap = &lease->provider->stations[ap_group - 1];
	if (!ap->ap_ready ||
	    ap->peer.generation != lease->aps[ap_group - 1].tx_generation)
		goto unlock;

	mkey = zx279133_woe_mac_key(port, skb->data + ETH_ALEN);
	hash_for_each_possible(lease->provider->sta_by_mac, cand,
			       mac_node, mkey) {
		if (!cand->peer.bssid && cand->logical_ssid == port &&
		    ether_addr_equal(cand->peer.mac, skb->data + ETH_ALEN)) {
			sta = cand;
			break;
		}
	}
	if (!sta || sta->peer.vdev_id != ap->peer.vdev_id ||
	    sta->ap_generation != ap->peer.generation ||
	    sta->peer.generation != lease->aps[sta->group].tx_generation)
		goto unlock;

	info = (struct zte_nppt_woe_rx_info) {
		.sta_generation = sta->peer.generation,
		.ap_generation = ap->peer.generation,
		.key_epoch = lease->key_epoch,
		.sta_group = sta->group,
		.ap_group = ap_group - 1,
		.peer_id = sta->peer.peer_id,
		.vdev_id = sta->peer.vdev_id,
	};
	spin_unlock_bh(&lease->provider->ap_lock);

	if (unlikely(READ_ONCE(eth->l2br_active_count) > 0)) {
		struct net_device *ap_dev =
			rcu_dereference(lease->aps[ap_group - 1].dev);

		if (ap_dev)
			zx279133_nppt_l2br_observe_skb(eth, ap_dev, skb);
	}
	skb->zte_wifi_punted = 1;
	zx279133_wifi_note_punt(eth, port);
	accepted = lease->rx_receive(lease->rx_private, skb, napi, &info);
	goto count;

unlock:
	spin_unlock_bh(&lease->provider->ap_lock);
count:
	if (accepted)
		atomic64_inc(&lease->rx_copy_packets);
	else
		atomic64_inc(&lease->rx_copy_dropped);
out:
	rcu_read_unlock();
	return accepted;
}

static int zx279133_woe_row_write(struct zte_nppt *np,
				  struct zx279133_woe_zcam_row *row,
				  const u32 *value)
{
	u32 actual[8];
	int ret;

	ret = zte_nppt_zcam_write(np, row->block, row->cell, row->addr,
				  value, row->words);
	if (ret)
		return ret;
	ret = zte_nppt_zcam_read(np, row->block, row->cell, row->addr,
				 actual, row->words);
	if (ret)
		return ret;
	return memcmp(actual, value, row->words * sizeof(*value)) ? -EIO : 0;
}

static int zx279133_woe_row_add(struct zte_nppt *np,
				struct zx279133_woe_zcam_row *row,
				const u8 *key, u8 keylen, u8 table_id,
				const u8 *response, u8 rsplen, u8 words)
{
	u8 hash_key[16] = {};
	u8 *header = (u8 *)(row->installed + words) - 1;
	u32 actual[16];
	int ret;

	memcpy(hash_key, key, keylen);
	ret = zte_nppt_zcam_alloc(np, hash_key, table_id,
				  &row->block, &row->cell, &row->addr);
	if (ret)
		return ret;
	ret = zte_nppt_zcam_read(np, row->block, row->cell, row->addr,
				 actual, ARRAY_SIZE(actual));
	if (ret || memchr_inv(actual, 0, sizeof(actual))) {
		zte_nppt_zcam_release(np, row->block, row->cell, row->addr);
		return ret ?: -EEXIST;
	}
	memset(row->installed, 0, sizeof(row->installed));
	memcpy(header - keylen - rsplen, response, rsplen);
	memcpy(header - keylen, key, keylen);
	*header = BIT(7) | ((words / 4) << 5) | (table_id & 0x1fU);
	row->words = words;
	return zx279133_woe_row_write(np, row, row->installed);
}

static int zx279133_woe_row_clear(struct zte_nppt *np,
				  struct zx279133_woe_zcam_row *row)
{
	static const u32 empty[8] = {};
	u32 actual[8];
	int ret;

	if (!row->words)
		return 0;
	ret = zte_nppt_zcam_read(np, row->block, row->cell, row->addr,
				 actual, row->words);
	if (ret)
		return ret;
	if (memchr_inv(actual, 0, row->words * sizeof(u32))) {
		if (memcmp(actual, row->installed, row->words * sizeof(u32)))
			return -ESTALE;
		ret = zx279133_woe_row_write(np, row, empty);
		if (ret)
			return ret;
	}
	zte_nppt_zcam_release(np, row->block, row->cell, row->addr);
	row->words = 0;
	return 0;
}

static u32 zx279133_woe_ap_bssid_r36(const struct zte_nppt_woe_peer *peer,
				     bool isolate, bool hairpin_cpu)
{
	u32 flags = 0;

	if (isolate)
		flags |= ZX279133_WIFI_VPORT_F_ISOLATE;
	if (hairpin_cpu)
		flags |= ZX279133_WIFI_VPORT_F_HAIRPIN_CPU;
	return BIT(31) | BIT(27) | BIT(25) | flags |
	       FIELD_PREP(GENMASK(21, 20), peer->pdev_id) |
	       FIELD_PREP(GENMASK(19, 18), peer->pmac_id) |
	       peer->vdev_id;
}

static int zx279133_woe_sta_add(struct zx279133_woe_provider *provider,
				u16 group, const struct zte_nppt_woe_peer *peer)
{
	struct zx279133_eth *eth = provider->eth;
	struct zx279133_woe_sta *sta = &provider->stations[group];
	u8 mac_key[ETH_ALEN], mac_rsp[16] = {}, v2_key[4], v2_rsp[8] = {};
	u8 logical_ssid = 0;
	u32 r44, r45;
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(provider->stations); i++) {
		struct zx279133_woe_sta *owner = &provider->stations[i];

		if (owner->ap_ready && owner->peer.vdev_id == peer->vdev_id) {
			logical_ssid = owner->logical_ssid;
			sta->ap_generation = owner->peer.generation;
		}
		if (!owner->mac.words && !owner->v2.words)
			continue;
		if (ether_addr_equal(owner->peer.mac, peer->mac) ||
		    (owner->peer.vdev_id == peer->vdev_id &&
		     owner->peer.peer_id == peer->peer_id))
			return -EBUSY;
	}
	if (!logical_ssid)
		return -EAGAIN;

	sta->group = group;
	sta->logical_ssid = logical_ssid;
	sta->peer = *peer;

	/* SDT 0x6b (4-word ZCAM): zfp-woe-qca REO8 -> {group * 8, logical_ssid} */
	put_unaligned_le32(((u32)peer->vdev_id << 14) | peer->peer_id, v2_key);
	put_unaligned_le16(group * 8, v2_rsp + 4);
	v2_rsp[6] = logical_ssid;
	v2_rsp[7] = BIT(6);
	ret = zx279133_woe_row_add(eth->flow_offload, &sta->v2,
				   v2_key, sizeof(v2_key),
				   eth->woe_staid_v2_table_id,
				   v2_rsp, sizeof(v2_rsp), 4);
	if (ret)
		return ret;

	/*
	 * SDT 0x6e (8-word ZCAM): mcode_intel.bin PC 4748/4881 + zfp-woe-qca TX:
	 *  - r44 (mac_rsp[12..15] LE): wcid/peer_id[18:8] | vport[7:2]
	 *  - r45 (mac_rsp[8..11]  LE): tid_addr[31:16] | peer_id[15:0]
	 */
	for (i = 0; i < ETH_ALEN; i++)
		mac_key[i] = peer->mac[ETH_ALEN - 1 - i];
	r44 = (((u32)(peer->peer_id & 0x7ffU)) << 8) |
	      (((u32)(logical_ssid & 0x3fU)) << 2);
	r45 = (((u32)(group * 8)) << 16) | (u32)peer->peer_id;
	put_unaligned_le32(r45, mac_rsp + 8);
	put_unaligned_le32(r44, mac_rsp + 12);
	return zx279133_woe_row_add(eth->flow_offload, &sta->mac,
				    mac_key, sizeof(mac_key),
				    eth->woe_staid_mac_table_id,
				    mac_rsp, sizeof(mac_rsp), 8);
}

static int zx279133_woe_ap_add(struct zx279133_woe_provider *provider,
			       u16 group, const struct zte_nppt_woe_peer *peer,
			       struct net_device *ap_dev)
{
	struct zx279133_eth *eth = provider->eth;
	struct zx279133_woe_sta *sta = &provider->stations[group];
	u32 *row = sta->bssid.installed;
	u32 slots;
	bool isolate = false, hairpin = false, is_wan = false;
	unsigned int i;
	int ret;

	if (sta->ssid.dirty || sta->bssid.dirty || peer->bank_id > 63 ||
	    peer->pdev_id > 3 || peer->pmac_id > 1)
		return -EINVAL;

	slots = peer->pmac_id ? GENMASK(15, 11) : GENMASK(4, 0);
	for (i = 0; i < ARRAY_SIZE(provider->stations); i++) {
		struct zx279133_woe_sta *owner = &provider->stations[i];

		if (!owner->logical_ssid)
			continue;
		if (owner->peer.bssid && owner->peer.vdev_id == peer->vdev_id)
			return -EBUSY;
		slots &= ~BIT(owner->logical_ssid - 16);
	}
	if (!slots)
		return -ENOSPC;

	if (ap_dev) {
		is_wan = zx279133_wifi_compute_is_wan(ap_dev);
		if (netif_is_bridge_port(ap_dev)) {
			isolate = br_port_flag_is_set(ap_dev, BR_ISOLATED);
			hairpin = br_port_flag_is_set(ap_dev, BR_HAIRPIN_MODE);
		}
	}

	sta->group = group;
	sta->logical_ssid = 16 + __ffs(slots);
	sta->peer = *peer;
	sta->is_wan = is_wan;
	sta->isolate = isolate;
	sta->hairpin_cpu = hairpin;

	row[0] = get_unaligned_be32(peer->mac + 2);
	row[1] = get_unaligned_be16(peer->mac) | ((u32)(group * 8) << 16);
	row[2] = FIELD_PREP(GENMASK(20, 15), peer->bank_id) |
		 FIELD_PREP(GENMASK(11, 6), 49) |
		 FIELD_PREP(GENMASK(5, 1), ZX279133_WIFI_IDM_PUNT_Q);
	row[3] = zx279133_woe_ap_bssid_r36(peer, isolate, hairpin);

	sta->ssid.installed[0] = BIT(31) | ((u32)(peer->pmac_id & 1U) << 24) |
				 sta->logical_ssid;

	ret = zx279133_qca_woe_ap_row_update(eth, sta->logical_ssid - 16,
					     &sta->bssid, true, true);
	if (ret)
		return ret;
	ret = zx279133_qca_woe_ap_row_update(eth, sta->logical_ssid - 16,
					     &sta->ssid, false, true);
	if (!ret)
		ret = zx279133_qca_woe_ap_ppuinit(eth, sta->logical_ssid,
						  is_wan, &sta->ppuinit_dirty,
						  true);
	sta->ap_ready = !ret;
	return ret;
}

static void zx279133_woe_ap_revoke(struct zte_nppt_woe *lease, u16 group,
				   u64 generation)
{
	struct zx279133_woe_provider *provider = lease->provider;
	struct zx279133_woe_ap *ap;

	if (group >= ARRAY_SIZE(lease->aps))
		return;
	ap = &lease->aps[group];
	spin_lock_bh(&provider->ap_lock);
	if (generation >= ap->generation) {
		ap->generation = generation;
		RCU_INIT_POINTER(ap->dev, NULL);
	}
	if (generation >= ap->tx_generation) {
		struct zx279133_woe_sta *sta = &provider->stations[group];

		ap->tx_generation = 0;
		if (sta->peer.bssid) {
			if (sta->logical_ssid < ARRAY_SIZE(lease->rx_port_groups) &&
			    lease->rx_port_groups[sta->logical_ssid] == group + 1)
				lease->rx_port_groups[sta->logical_ssid] = 0;
		} else {
			if (sta->peer.peer_id < ARRAY_SIZE(lease->rx_peer_groups) &&
			    lease->rx_peer_groups[sta->peer.peer_id] == group + 1)
				lease->rx_peer_groups[sta->peer.peer_id] = 0;
			if (sta->mac_hashed) {
				hash_del(&sta->mac_node);
				sta->mac_hashed = false;
			}
		}
	}
	spin_unlock_bh(&provider->ap_lock);
}

static int zx279133_woe_group_restore(struct zx279133_woe_provider *provider,
				      u16 group)
{
	struct zx279133_eth *eth = provider->eth;
	struct zte_nppt_woe *lease = provider->owner;
	struct zx279133_woe_sta *sta = &provider->stations[group];
	int ret;

	if (!lease)
		return -ENODEV;
	if (lease->tx_started) {
		ret = zx279133_woe_tx_stop_locked(lease, true);
		if (ret)
			return ret;
	}

	spin_lock_bh(&provider->ap_lock);
	lease->aps[group].tx_generation = 0;
	RCU_INIT_POINTER(lease->aps[group].dev, NULL);
	if (sta->peer.bssid) {
		if (sta->logical_ssid < ARRAY_SIZE(lease->rx_port_groups) &&
		    lease->rx_port_groups[sta->logical_ssid] == group + 1)
			lease->rx_port_groups[sta->logical_ssid] = 0;
	} else {
		if (sta->peer.peer_id < ARRAY_SIZE(lease->rx_peer_groups) &&
		    lease->rx_peer_groups[sta->peer.peer_id] == group + 1)
			lease->rx_peer_groups[sta->peer.peer_id] = 0;
		if (sta->mac_hashed) {
			hash_del(&sta->mac_node);
			sta->mac_hashed = false;
		}
	}
	sta->ap_ready = false;
	spin_unlock_bh(&provider->ap_lock);

	if (!provider->tids[group].dirty && !sta->ssid.dirty &&
	    !sta->bssid.dirty && !sta->ppuinit_dirty &&
	    !sta->mac.words && !sta->v2.words) {
		sta->logical_ssid = 0;
		return 0;
	}
	if (!eth->hardware_prepared || !eth->ppu_wifi_d18_loaded ||
	    !eth->flow_offload)
		return -EAGAIN;

	ret = zx279133_flow_offload_reset(eth);
	if (ret)
		return ret;

	if (sta->ppuinit_dirty) {
		ret = zx279133_qca_woe_ap_ppuinit(eth, sta->logical_ssid,
						  sta->is_wan,
						  &sta->ppuinit_dirty, false);
		if (ret)
			return ret;
	}
	if (sta->ssid.dirty) {
		ret = zx279133_qca_woe_ap_row_update(eth, sta->logical_ssid - 16,
						     &sta->ssid, false, false);
		if (ret)
			return ret;
	}
	if (sta->bssid.dirty) {
		ret = zx279133_qca_woe_ap_row_update(eth, sta->logical_ssid - 16,
						     &sta->bssid, true, false);
		if (ret)
			return ret;
	}
	ret = zx279133_woe_row_clear(eth->flow_offload, &sta->mac);
	if (ret)
		return ret;
	ret = zx279133_woe_row_clear(eth->flow_offload, &sta->v2);
	if (ret)
		return ret;
	ret = zx279133_qca_woe_tid_update(eth, group, &provider->tids[group],
					  false, false);
	if (!ret)
		sta->logical_ssid = 0;
	return ret;
}

static int zx279133_woe_tid_set(struct zte_nppt_woe *lease, u16 group,
				const struct zte_nppt_woe_peer *peer,
				struct net_device *ap_dev)
{
	struct zx279133_woe_provider *provider = lease->provider;
	struct zx279133_eth *eth = provider->eth;
	int ret = -EAGAIN;

	if (group >= ARRAY_SIZE(provider->tids) || !peer ||
	    !peer->generation || !is_valid_ether_addr(peer->mac) ||
	    peer->vdev_id > 15 || peer->peer_id > GENMASK(13, 0))
		return -EINVAL;

	mutex_lock(&eth->datapath_lock);
	if (lease->rx_prepared && lease->tx_prepared &&
	    eth->hardware_prepared && eth->ppu_wifi_d18_loaded &&
	    eth->flow_offload) {
		ret = zx279133_qca_woe_tid_update(eth, group,
						  &provider->tids[group],
						  true, peer->bssid);
		if (!ret) {
			if (peer->bssid)
				ret = zx279133_woe_ap_add(provider, group,
							  peer, ap_dev);
			else
				ret = zx279133_woe_sta_add(provider, group,
							   peer);
			if (ret && zx279133_woe_group_restore(provider, group))
				ret = -EUCLEAN;
		}
		if (!ret) {
			struct zx279133_woe_ap *ap = &lease->aps[group];
			struct zx279133_woe_sta *sta =
				&provider->stations[group];

			spin_lock_bh(&provider->ap_lock);
			if (peer->generation > ap->generation) {
				ap->tx_generation = peer->generation;
				ap->tx_vdev = peer->vdev_id;
				if (peer->bssid) {
					lease->rx_port_groups[sta->logical_ssid] =
						group + 1;
					if (ap_dev) {
						ap->generation = peer->generation;
						rcu_assign_pointer(ap->dev, ap_dev);
					}
				} else {
					u64 mkey = zx279133_woe_mac_key(
						sta->logical_ssid,
						sta->peer.mac);

					lease->rx_peer_groups[peer->peer_id] =
						group + 1;
					if (!sta->mac_hashed) {
						hash_add(provider->sta_by_mac,
							 &sta->mac_node, mkey);
						sta->mac_hashed = true;
					}
				}
			}
			spin_unlock_bh(&provider->ap_lock);
		}
		if (!ret && lease->tx_enabled && !lease->tx_started)
			ret = zx279133_woe_tx_start_locked(lease);
		if (!ret)
			zx279133_qca_sync_active_locked(lease);
	}
	mutex_unlock(&eth->datapath_lock);
	if (!ret) {
		if (peer->bssid) {
			if (eth->flow_offload)
				zx279133_nppt_queue_topology_sync(
					eth->flow_offload);
		} else {
			zx279133_flow_offload_resync(eth);
		}
	}
	return ret;
}

static int zx279133_woe_tid_clear(struct zte_nppt_woe *lease, u16 group)
{
	struct zx279133_woe_provider *provider = lease->provider;
	struct zx279133_eth *eth = provider->eth;
	bool was_ap;
	int ret;

	if (group >= ARRAY_SIZE(provider->tids))
		return -EINVAL;
	mutex_lock(&eth->datapath_lock);
	was_ap = provider->stations[group].peer.bssid &&
		 provider->stations[group].ap_ready;
	ret = zx279133_woe_group_restore(provider, group);
	if (!ret && lease->tx_enabled && !lease->tx_started)
		ret = zx279133_woe_tx_start_locked(lease);
	zx279133_qca_sync_active_locked(lease);
	mutex_unlock(&eth->datapath_lock);
	if (!ret && was_ap && eth->flow_offload)
		zx279133_nppt_queue_topology_sync(eth->flow_offload);
	return ret;
}

static int zx279133_woe_rx_set_receiver(struct zte_nppt_woe *lease,
					zte_nppt_woe_rx_fn receive,
					void *private)
{
	struct zx279133_eth *eth = lease->provider->eth;
	int ret = 0;

	mutex_lock(&eth->datapath_lock);
	if (receive && (!lease->rx_prepared || !private || lease->rx_stop_fault)) {
		ret = -EINVAL;
		goto unlock;
	}
	if (lease->rx_receive == receive && lease->rx_private == private)
		goto unlock;
	if (lease->rx_started)
		ret = zx279133_woe_rx_stop_locked(lease);
	else
		ret = zx279133_flow_offload_reset(eth);
	RCU_INIT_POINTER(eth->woe_rx_client, NULL);
	synchronize_rcu();
	if (ret) {
		receive = NULL;
		private = NULL;
	}
	lease->rx_receive = receive;
	lease->rx_private = private;
	if (receive)
		rcu_assign_pointer(eth->woe_rx_client, lease);
unlock:
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static void zx279133_woe_rx_unprepare(struct zte_nppt_woe *lease)
{
	struct zx279133_eth *eth = lease->provider->eth;
	unsigned int i;

	mutex_lock(&eth->datapath_lock);
	if (!lease->rx_prepared)
		goto unlock;
	if (zx279133_woe_rx_stop_locked(lease))
		goto unlock;
	if (lease->ser.stage == WOE_SER_QUIESCED) {
		zx279133_woe_rx_mask(eth->base, 0x205004, BIT(0), 0);
		zx279133_woe_rx_mask(eth->base, 0x204ffc, BIT(12), 0);
		writel(lease->ser_rx_irq, eth->base + 0x20504c);
		writel(lease->rx_step_saved, eth->base + 0x204d8c);
	}
	for (i = 0; i < ARRAY_SIZE(lease->provider->tids); i++) {
		int ret = zx279133_woe_group_restore(lease->provider, i);

		if (ret)
			dev_err(eth->dev,
				"QCA WOE TID group %u restoration failed: %d\n",
				i, ret);
	}
	if ((readl(eth->base + WOE_CONTROL) & WOE_ENABLE_RX) ||
	    readl(eth->base + 0x205000)) {
		lease->rx_stop_fault = true;
		goto unlock;
	}
	for (i = 0; i < ARRAY_SIZE(woe_rx_registers); i++)
		writel(lease->rx_saved[i], eth->base + woe_rx_registers[i]);
	if (readl(eth->base + 0x2052a8) != lease->rx_saved[0]) {
		lease->rx_stop_fault = true;
		goto unlock;
	}
	zx279133_woe_rx_format_restore(lease, ARRAY_SIZE(woe_rx_format));
	if (lease->provider->global.dirty &&
	    !(lease->tx_stopping && READ_ONCE(lease->tx_pool_fault))) {
		int ret = zx279133_qca_woe_global_update(
			eth, &lease->provider->global, false);

		if (ret)
			dev_err(eth->dev,
				"QCA WOE global restoration failed: %d\n", ret);
	}
	lease->rx_prepared = false;
	if (lease->rx_stock) {
		dma_unmap_resource(eth->dev, lease->rx_tp_dma, sizeof(u32),
				   DMA_FROM_DEVICE, 0);
		lease->rx_stock = false;
	}
unlock:
	mutex_unlock(&eth->datapath_lock);
}

static void zx279133_woe_release(struct zte_nppt_woe *lease)
{
	struct zx279133_woe_provider *provider;

	if (!lease)
		return;
	provider = lease->provider;
	zx279133_woe_rx_set_receiver(lease, NULL, NULL);
	cancel_work_sync(&lease->tx_fault_work);
	zx279133_woe_rx_unprepare(lease);
	zx279133_woe_tx_unprepare(lease);

	mutex_lock(&zx279133_qca_woe_lock);
	if (lease->rx_stop_fault || READ_ONCE(lease->tx_pool_fault)) {
		__module_get(THIS_MODULE);
		mutex_unlock(&zx279133_qca_woe_lock);
		dev_err(provider->dev,
			"QCA WOE retaining quarantined DMA mappings until reset\n");
		return;
	}
	zx279133_woe_pool_free(lease);
	spin_lock_bh(&provider->ap_lock);
	provider->owner = NULL;
	spin_unlock_bh(&provider->ap_lock);
	mutex_unlock(&zx279133_qca_woe_lock);

	put_device(lease->wifi);
	kref_put(&provider->ref, zx279133_woe_provider_free);
	kvfree(lease);
}

static int zx279133_woe_ser_prepare(struct zte_nppt_woe *lease,
				    int (*collect)(void *private, u32 dma),
				    void *private)
{
	struct zx279133_eth *eth = lease->provider->eth;
	struct woe_ser_io io = zx279133_woe_ser_io(lease);
	void __iomem *ring = eth->idm_mem + ZX279133_IDM_FREE_RING2;
	u32 pending, tail;
	unsigned int budget = WOE_RLS0_RING_ENTRIES;
	int ret;

	cancel_work_sync(&lease->tx_fault_work);
	mutex_lock(&eth->datapath_lock);
	if (lease->ser.stage == WOE_SER_QUIESCED) {
		ret = 0;
		goto unlock;
	}
	if (!collect || !lease->rx_prepared || !lease->rx_stock ||
	    lease->rx_stop_fault || lease->ser.stage == WOE_SER_QUARANTINED) {
		ret = -EUCLEAN;
		goto fault;
	}

	lease->tx_stopping = true;
	lease->tx_enabled = false;
	WRITE_ONCE(lease->tx_started, false);
	WRITE_ONCE(lease->rx_started, false);
	zx279133_qca_sync_active_locked(lease);
	ret = zx279133_flow_offload_reset(eth);
	if (ret)
		goto fault;

	RCU_INIT_POINTER(eth->woe_rx_client, NULL);
	synchronize_rcu();
	lease->ser_collect = collect;
	lease->ser_private = private;
	lease->ser_rx_irq = readl(eth->base + 0x20504c);
	ret = woe_ser_prepare(&io, &lease->ser);
	if (ret)
		goto fault;

	napi_synchronize(&eth->napi);
	napi_synchronize(&eth->lan_napi);
	napi_synchronize(&eth->rls_napi);
	while ((pending = readl(eth->base + 0x28008c))) {
		u32 index, cursor = eth->wifi_rx_rls_idx[0];

		if (pending > budget || pending >= WOE_RLS0_RING_ENTRIES) {
			ret = -EOVERFLOW;
			goto fault;
		}
		budget -= pending;
		for (index = 0; index < pending; index++) {
			u32 idx = (cursor + index) % WOE_RLS0_RING_ENTRIES;

			ret = zx279133_woe_ser_collect(
				lease, ioread32be(ring + idx * sizeof(u32)));
			if (ret)
				goto fault;
			lease->ser.reclaimed++;
		}
		writel(pending, eth->base + 0x28007c);
		ret = readl_poll_timeout(eth->base + 0x28008c, tail, !tail,
					 100, 1000000);
		if (ret)
			goto fault;
		eth->wifi_rx_rls_idx[0] =
			(cursor + pending) % WOE_RLS0_RING_ENTRIES;
		atomic64_add(pending, &eth->wifi_rls_recycled_packets);
	}

	spin_lock_bh(&lease->provider->ap_lock);
	while (lease->rx_stock_raw_tail != lease->rx_stock_raw_head) {
		__le32 *reo = lease->rx_stock_raws[lease->rx_stock_raw_tail];

		ret = zx279133_woe_ser_collect(lease, le32_to_cpu(reo[0]));
		if (ret)
			break;
		lease->ser.reclaimed++;
		lease->rx_stock_raw_tail =
			(lease->rx_stock_raw_tail + 1) % WOE_RAW_FIFO_DEPTH;
	}
	spin_unlock_bh(&lease->provider->ap_lock);
	if (ret)
		goto fault;

	if (lease->tx_prepared)
		zx279133_woe_tx_ring_rearm_locked(lease);
	lease->rx_stock_returned += lease->ser.reclaimed;
	(void)zx279133_np_qca_woe_mode_sync_locked(eth, false);
	dev_info(eth->dev,
		 "QCA WOE SER part1 quiesced: reclaimed=%u free_read=%#x fifo=%#x\n",
		 lease->ser.reclaimed, readl(eth->base + WOE_FREE_READ),
		 readl(eth->base + WOE_FREE_FIFO));
	goto unlock;

fault:
	if (lease->ser.stage != WOE_SER_QUARANTINED)
		lease->ser.failed = lease->ser.stage;
	lease->ser.stage = WOE_SER_QUARANTINED;
	lease->rx_stop_fault = true;
	WRITE_ONCE(lease->tx_pool_fault, true);
	dev_err(eth->dev,
		"QCA WOE SER quarantined: stage=%u error=%d reclaimed=%u\n",
		lease->ser.failed, ret, lease->ser.reclaimed);
unlock:
	lease->ser_collect = NULL;
	lease->ser_private = NULL;
	mutex_unlock(&eth->datapath_lock);
	return ret;
}

static const struct zte_nppt_woe_ops zx279133_qca_nppt_woe_ops = {
	.version = ZTE_NPPT_WOE_API_VERSION,
	.claim = zx279133_woe_claim,
	.release = zx279133_woe_release,
	.rx_pool_alloc = zx279133_woe_rx_pool_alloc,
	.tx_prepare = zx279133_woe_tx_prepare,
	.tx_start = zx279133_woe_tx_start,
	.tx_stop = zx279133_woe_tx_stop,
	.tx_unprepare = zx279133_woe_tx_unprepare,
	.tx_reclaim = zx279133_woe_tx_reclaim,
	.tx_reclaim_batch = zx279133_woe_tx_reclaim_batch,
	.tx_reclaim_fault = zx279133_woe_tx_reclaim_fault,
	.rx_prepare = zx279133_woe_rx_prepare,
	.rx_unprepare = zx279133_woe_rx_unprepare,
	.rx_set_receiver = zx279133_woe_rx_set_receiver,
	.rx_start = zx279133_woe_rx_start,
	.rx_stop = zx279133_woe_rx_stop,
	.rx_publish = woe_rx_publish,
	.rx_stock_reap = woe_rx_stock_reap,
	.rx_key_revoke = zx279133_woe_rx_key_revoke,
	.tid_set = zx279133_woe_tid_set,
	.ap_revoke = zx279133_woe_ap_revoke,
	.tid_clear = zx279133_woe_tid_clear,
	.ser_prepare = zx279133_woe_ser_prepare,
};

const struct zte_nppt_woe_ops *zte_nppt_woe_get_ops(void)
{
	return &zx279133_qca_nppt_woe_ops;
}
EXPORT_SYMBOL_GPL(zte_nppt_woe_get_ops);

/*
 * Unified zte_woe_ops backend callbacks bridging QCN9224 into Slot B's
 * fnoffload.ko, zx279133-host.c (zfp-l2b-wifi SDT 9 L2 bridge + SMAC Host),
 * zfp-wmm (per-VAP isolate/hairpin & SQM->WMM DSCP).
 */
static bool zx279133_qca_backend_available(struct zx279133_eth *eth)
{
	return eth && eth->woe_ext_desc_32b;
}

static bool zx279133_qca_backend_any_enabled(struct zx279133_eth *eth)
{
	return eth && READ_ONCE(eth->wifi_woe_hw_active);
}

static void zx279133_qca_backend_sync_global_locked(struct zx279133_eth *eth)
{
	struct zx279133_woe_provider *provider;

	if (!eth || !eth->hardware_prepared)
		return;
	lockdep_assert_held(&eth->datapath_lock);
	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (provider && kref_get_unless_zero(&provider->ref)) {
		rcu_read_unlock();
		if (provider->global.dirty)
			(void)zx279133_qca_woe_global_sync_wmm(
				eth, &provider->global);
		kref_put(&provider->ref, zx279133_woe_provider_free);
		return;
	}
	rcu_read_unlock();
}

static void zx279133_qca_backend_hw_reprogram_locked(struct zx279133_eth *eth)
{
	zx279133_qca_backend_sync_global_locked(eth);
}

static void zx279133_qca_backend_quiesce_locked(struct zx279133_eth *eth)
{
	struct zx279133_woe_provider *provider;
	struct zte_nppt_woe *lease;

	if (!eth)
		return;
	lockdep_assert_held(&eth->datapath_lock);
	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider || !kref_get_unless_zero(&provider->ref)) {
		rcu_read_unlock();
		return;
	}
	rcu_read_unlock();

	lease = provider->owner;
	if (lease) {
		if (lease->tx_started)
			(void)zx279133_woe_tx_stop_locked(lease, true);
		if (lease->rx_started)
			(void)zx279133_woe_rx_stop_locked(lease);
	}
	WRITE_ONCE(eth->wifi_woe_hw_active, false);
	(void)zx279133_np_qca_woe_mode_sync_locked(eth, false);
	(void)zx279133_np_l2br_runtime_sync(eth);
	kref_put(&provider->ref, zx279133_woe_provider_free);
}

static bool zx279133_qca_backend_dev_owned(const struct zx279133_eth *eth,
					   const struct net_device *dev)
{
	const struct net_device *cur = dev;
	unsigned int depth;

	if (!eth || !eth->woe_ext_desc_32b || !dev)
		return false;
	for (depth = 0; cur && is_vlan_dev(cur) && depth < 4; depth++)
		cur = vlan_dev_real_dev(cur);
	return cur && cur->type == ARPHRD_ETHER &&
	       zx279133_woe_qcn_device(cur->dev.parent);
}

static int zx279133_qca_backend_dev_vport(const struct zx279133_eth *eth,
					  const struct net_device *dev,
					  u8 *vport, bool *is_wan)
{
	const struct net_device *cur = dev;
	struct zx279133_woe_provider *provider;
	struct zte_nppt_woe *lease;
	unsigned int i, depth;
	int ret = -ENODEV;

	if (!eth || !dev || !READ_ONCE(eth->wifi_woe_hw_active))
		return -ENODEV;
	for (depth = 0; cur && is_vlan_dev(cur) && depth < 4; depth++)
		cur = vlan_dev_real_dev(cur);
	if (!cur)
		return -ENODEV;

	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider)
		goto out;
	spin_lock_bh(&provider->ap_lock);
	lease = provider->owner;
	if (!lease || !lease->rx_started || !lease->tx_started ||
	    lease->rx_stop_fault || READ_ONCE(lease->tx_pool_fault))
		goto unlock;
	for (i = 0; i < ARRAY_SIZE(lease->aps); i++) {
		const struct zx279133_woe_sta *ap = &provider->stations[i];

		if (rcu_access_pointer(lease->aps[i].dev) != cur)
			continue;
		if (!ap->ap_ready ||
		    ap->peer.generation != lease->aps[i].generation ||
		    ap->peer.generation != lease->aps[i].tx_generation)
			break;
		if (vport)
			*vport = ap->logical_ssid;
		if (is_wan)
			*is_wan = READ_ONCE(ap->is_wan);
		ret = 0;
		break;
	}
unlock:
	spin_unlock_bh(&provider->ap_lock);
out:
	rcu_read_unlock();
	return ret;
}

static struct net_device *
zx279133_qca_backend_vport_ndev_rcu(const struct zx279133_eth *eth, u8 vport)
{
	struct zx279133_woe_provider *provider;
	struct zte_nppt_woe *lease;
	u8 ap_group;

	if (!eth || vport < ZX279133_WIFI_VPORT_BASE ||
	    vport > ZX279133_WIFI_VPORT_MAX)
		return NULL;
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider)
		return NULL;
	lease = READ_ONCE(provider->owner);
	if (!lease)
		return NULL;
	ap_group = READ_ONCE(lease->rx_port_groups[vport]);
	if (!ap_group || ap_group > ARRAY_SIZE(lease->aps))
		return NULL;
	return rcu_dereference_bh(lease->aps[ap_group - 1].dev);
}

static bool zx279133_qca_backend_sta_present(const struct zx279133_eth *eth,
					     const struct net_device *dev,
					     const u8 *mac)
{
	struct zx279133_woe_provider *provider;
	const struct zx279133_woe_sta *cand;
	u8 vport = 0;
	u64 mkey;
	bool found = false;

	if (!eth || !dev || !mac || !READ_ONCE(eth->wifi_woe_hw_active))
		return false;
	if (zx279133_qca_backend_dev_vport(eth, dev, &vport, NULL))
		return false;

	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider)
		goto out;
	spin_lock_bh(&provider->ap_lock);
	mkey = zx279133_woe_mac_key(vport, mac);
	hash_for_each_possible(provider->sta_by_mac, cand, mac_node, mkey) {
		if (!cand->peer.bssid && cand->logical_ssid == vport &&
		    cand->mac.words && cand->v2.words &&
		    ether_addr_equal(cand->peer.mac, mac)) {
			found = true;
			break;
		}
	}
	spin_unlock_bh(&provider->ap_lock);
out:
	rcu_read_unlock();
	return found;
}

static unsigned int
zx279133_qca_backend_sta_snapshot(const struct zx279133_eth *eth,
				  struct zx279133_wifi_sta_snap *out,
				  unsigned int max_entries)
{
	struct zx279133_woe_provider *provider;
	const struct zx279133_woe_sta *sta;
	unsigned int bkt, cnt = 0;

	if (!eth || !out || !max_entries ||
	    !READ_ONCE(eth->wifi_woe_hw_active))
		return 0;

	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider)
		goto out;
	spin_lock_bh(&provider->ap_lock);
	hash_for_each(provider->sta_by_mac, bkt, sta, mac_node) {
		if (cnt >= max_entries)
			break;
		if (sta->peer.bssid || !sta->mac.words || !sta->v2.words ||
		    sta->logical_ssid < ZX279133_WIFI_VPORT_BASE ||
		    sta->logical_ssid > ZX279133_WIFI_VPORT_MAX)
			continue;
		ether_addr_copy(out[cnt].mac, sta->peer.mac);
		out[cnt].vport = sta->logical_ssid;
		cnt++;
	}
	spin_unlock_bh(&provider->ap_lock);
out:
	rcu_read_unlock();
	return cnt;
}

static void zx279133_qca_refresh_ap_policy(struct zx279133_eth *eth,
					   struct net_device *dev)
{
	struct zx279133_woe_provider *provider;
	struct zte_nppt_woe *lease;
	unsigned int i;
	bool need_reset = false;

	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider || !kref_get_unless_zero(&provider->ref)) {
		rcu_read_unlock();
		return;
	}
	rcu_read_unlock();

	mutex_lock(&eth->datapath_lock);
	spin_lock_bh(&provider->ap_lock);
	lease = provider->owner;
	if (!lease || !eth->hardware_prepared) {
		spin_unlock_bh(&provider->ap_lock);
		goto out_unlock;
	}
	for (i = 0; i < ARRAY_SIZE(lease->aps); i++) {
		struct zx279133_woe_sta *ap = &provider->stations[i];
		bool now_wan, now_iso = false, now_hp = false;
		u32 new_r36;

		if (rcu_access_pointer(lease->aps[i].dev) != dev ||
		    !ap->ap_ready)
			continue;
		now_wan = zx279133_wifi_compute_is_wan(dev);
		if (netif_is_bridge_port(dev)) {
			now_iso = br_port_flag_is_set(dev, BR_ISOLATED);
			now_hp = br_port_flag_is_set(dev, BR_HAIRPIN_MODE);
		}
		if (now_wan == ap->is_wan && now_iso == ap->isolate &&
		    now_hp == ap->hairpin_cpu)
			break;
		ap->is_wan = now_wan;
		ap->isolate = now_iso;
		ap->hairpin_cpu = now_hp;
		new_r36 = zx279133_woe_ap_bssid_r36(&ap->peer, now_iso, now_hp);
		ap->bssid.installed[3] = new_r36;
		spin_unlock_bh(&provider->ap_lock);

		(void)zx279133_np_wifi_port_setup(eth, ap->logical_ssid,
						  now_wan);
		(void)zx279133_qca_woe_bssid_sync_flags(
			eth, ap->logical_ssid - 16, &ap->bssid);
		need_reset = true;
		goto out_unlock;
	}
	spin_unlock_bh(&provider->ap_lock);

out_unlock:
	mutex_unlock(&eth->datapath_lock);
	if (need_reset && eth->flow_offload)
		(void)zx279133_nppt_topology_reset(eth->flow_offload);
	kref_put(&provider->ref, zx279133_woe_provider_free);
}

static void zx279133_qca_backend_netdev_event(struct zx279133_eth *eth,
					      unsigned long event,
					      struct net_device *dev)
{
	if (!zx279133_qca_backend_dev_owned(eth, dev))
		return;
	switch (event) {
	case NETDEV_UP:
	case NETDEV_DOWN:
	case NETDEV_CHANGEUPPER:
		zx279133_qca_refresh_ap_policy(eth, dev);
		break;
	default:
		break;
	}
}

static void zx279133_qca_backend_switchdev_event(struct zx279133_eth *eth,
						 unsigned long event,
						 void *ptr)
{
	struct switchdev_notifier_port_attr_info *attr = ptr;
	struct net_device *dev;

	if (event != SWITCHDEV_PORT_ATTR_SET || !attr || !attr->attr ||
	    attr->attr->id != SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS)
		return;
	dev = switchdev_notifier_info_to_dev(&attr->info);
	if (!dev || !zx279133_qca_backend_dev_owned(eth, dev))
		return;
	zx279133_qca_refresh_ap_policy(eth, dev);
}

#ifdef CONFIG_DEBUG_FS
static void zx279133_qca_backend_debugfs_show(struct seq_file *s,
					      struct zx279133_eth *eth)
{
	struct zx279133_woe_provider *provider;
	struct zte_nppt_woe *lease;
	unsigned int i, aps = 0, stas = 0;

	rcu_read_lock();
	provider = zx279133_qca_provider_find_rcu(eth);
	if (!provider) {
		rcu_read_unlock();
		seq_puts(s, "mode=qca-woe-uninitialized\n");
		return;
	}
	spin_lock_bh(&provider->ap_lock);
	lease = provider->owner;
	for (i = 0; i < ARRAY_SIZE(provider->stations); i++) {
		if (provider->stations[i].ap_ready)
			aps++;
		else if (provider->stations[i].mac.words &&
			 provider->stations[i].v2.words)
			stas++;
	}
	seq_printf(s,
		   "soc=zx279133 mode=%s d17=%u d18=%u d21=%u wmm_qos=%u aps=%u stas=%u tp_count=%d\n",
		   READ_ONCE(eth->wifi_woe_hw_active) ?
		   "qca-woe-stock-direct" : "qca-woe-idle",
		   eth->ppu_wifi_d17_loaded ? 1U : 0U,
		   eth->ppu_wifi_d18_loaded ? 1U : 0U,
		   READ_ONCE(eth->ppu_l2br_d21_active) ? 1U : 0U,
		   zx279133_wifi_wmm_qos_enabled() ? 1U : 0U,
		   aps, stas, READ_ONCE(woe_rx_tp_count));
	if (lease) {
		seq_printf(s,
			   "  lease=%llu tx_prep=%u tx_on=%u tx_reclaimed=%llu tx_fault=%u rx_prep=%u rx_on=%u rx_hp=%u pub=%llu ret=%llu raw=%llu raw_drop=%llu copy=%lld copy_drop=%lld ser=%u\n",
			   lease->id, lease->tx_prepared ? 1U : 0U,
			   READ_ONCE(lease->tx_started) ? 1U : 0U,
			   lease->tx_reclaimed,
			   READ_ONCE(lease->tx_pool_fault) ? 1U : 0U,
			   lease->rx_prepared ? 1U : 0U,
			   READ_ONCE(lease->rx_started) ? 1U : 0U,
			   READ_ONCE(lease->rx_stock_hp),
			   lease->rx_stock_published,
			   lease->rx_stock_returned,
			   lease->rx_stock_raw,
			   lease->rx_stock_raw_dropped,
			   (long long)atomic64_read(&lease->rx_copy_packets),
			   (long long)atomic64_read(&lease->rx_copy_dropped),
			   lease->ser.stage);
	}
	spin_unlock_bh(&provider->ap_lock);
	rcu_read_unlock();
}
#endif

static const struct zte_woe_ops zx279133_qca_woe_backend_ops = {
	.name = "qca-woe",
	.available = zx279133_qca_backend_available,
	.any_enabled = zx279133_qca_backend_any_enabled,
	.sync_global_locked = zx279133_qca_backend_sync_global_locked,
	.hw_reprogram_locked = zx279133_qca_backend_hw_reprogram_locked,
	.quiesce_locked = zx279133_qca_backend_quiesce_locked,
	.dev_owned = zx279133_qca_backend_dev_owned,
	.dev_vport = zx279133_qca_backend_dev_vport,
	.vport_ndev_rcu = zx279133_qca_backend_vport_ndev_rcu,
	.sta_present = zx279133_qca_backend_sta_present,
	.sta_snapshot = zx279133_qca_backend_sta_snapshot,
	.netdev_event = zx279133_qca_backend_netdev_event,
	.switchdev_event = zx279133_qca_backend_switchdev_event,
#ifdef CONFIG_DEBUG_FS
	.debugfs_show = zx279133_qca_backend_debugfs_show,
#endif
};

static void zx279133_qca_woe_unregister(void *data)
{
	struct zx279133_woe_provider *provider = data;

	mutex_lock(&zx279133_qca_woe_lock);
	list_del_rcu(&provider->node);
	mutex_unlock(&zx279133_qca_woe_lock);
	synchronize_rcu();
	kref_put(&provider->ref, zx279133_woe_provider_free);
}

int zx279133_qca_woe_init(struct zx279133_eth *eth)
{
	struct zx279133_woe_provider *provider;

	if (!eth || eth->is_zx279132 || !eth->woe_ext_desc_32b)
		return 0;

	provider = kvzalloc(sizeof(*provider), GFP_KERNEL);
	if (!provider)
		return -ENOMEM;

	provider->dev = get_device(eth->dev);
	provider->eth = eth;
	provider->np = eth->flow_offload;
	kref_init(&provider->ref);
	spin_lock_init(&provider->ap_lock);
	hash_init(provider->sta_by_mac);
	WRITE_ONCE(eth->woe_ops, &zx279133_qca_woe_backend_ops);

	mutex_lock(&zx279133_qca_woe_lock);
	list_add_tail_rcu(&provider->node, &zx279133_qca_woe_providers);
	mutex_unlock(&zx279133_qca_woe_lock);

	return devm_add_action_or_reset(eth->dev, zx279133_qca_woe_unregister,
					provider);
}
