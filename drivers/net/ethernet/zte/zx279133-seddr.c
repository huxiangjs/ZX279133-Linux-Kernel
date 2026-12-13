// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 / ZX279132 32 MiB SE-DDR (SMMU1 linear directory + SDT Type 2)
 * manager, atomic reverse-byte row writer, /dev/zx279133-seddr write-combine
 * mmap bridge, and Slice-0 directional hardware RED queue telemetry sampler.
 */

#include <linux/capability.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "zx279133.h"
#include "zx279133-native.h"
#include "zx279133-seddr.h"

static_assert(sizeof(struct zte_seddr_sqm_telemetry) == 104);
static_assert(sizeof(struct zte_seddr_info) == 16);
static_assert(sizeof(struct zte_seddr_info_v2) == 24);
static_assert(ZTE_SEDDR_SUPER_OFFSET >= sizeof(struct zte_seddr_sqm_telemetry));
static_assert(ZTE_SEDDR_SLICE6_OFFSET + ZTE_SEDDR_SLICE6_SIZE ==
	      ZTE_SEDDR_REQUIRED_SIZE);

static struct zx279133_eth *zx279133_seddr_singleton_eth;
static DEFINE_MUTEX(zx279133_seddr_dev_lock);

/*
 * OEM np.ko:se_ddr_data_write (0x55860): SE hardware fetches external DDR rows
 * in reverse byte order and treats physical byte 0 BIT(7) as the row-valid lock.
 * Always clear dst[0] first, flush body[1..len-1], then publish dst[0] | BIT(7).
 */
static int zx279133_seddr_write_raw(struct zx279133_eth *eth, u32 offset,
				    const u8 *src, unsigned int len, bool valid)
{
	u8 rev[32];
	u8 __iomem *dst;
	unsigned int i;

	if (!eth || !eth->se_ddr_mem)
		return -ENODEV;
	if ((len != 16 && len != 32) || !IS_ALIGNED(offset, len) ||
	    offset > eth->se_ddr_size - len)
		return -EINVAL;

	dst = eth->se_ddr_mem + offset;
	writeb(0, dst);
	wmb();

	if (!valid)
		return 0;

	for (i = 0; i < len; i++)
		rev[i] = src[len - 1 - i];
	rev[0] &= ~BIT(7);

	memcpy_toio(dst + 1, rev + 1, len - 1);
	wmb();
	writeb(rev[0] | BIT(7), dst);
	wmb();
	return 0;
}

int zx279133_seddr_write_row16(struct zx279133_eth *eth, u32 offset,
			       const u8 row[16], bool valid)
{
	return zx279133_seddr_write_raw(eth, offset, row, 16, valid);
}

int zx279133_seddr_write_row32(struct zx279133_eth *eth, u32 offset,
			       const u8 row[32], bool valid)
{
	return zx279133_seddr_write_raw(eth, offset, row, 32, valid);
}

/*
 * OEM np.ko:se_sdt_creat_ddr_sdt (0x587c8) + se_sdt_write (0x58080):
 *   node[0] = 0
 *   node[1][31:28] = 0x2 (SDT Type 2 = external SMMU1 linear DDR)
 *   node[1][27:8]  = (phys_addr >> 12) (20-bit 4 KiB physical PFN, < 4 GiB)
 *   node[1][5]     = row_32b (0 = 128-bit / 16B row, 1 = 256-bit / 32B row)
 */
int zx279133_seddr_sdt_bind(struct zx279133_eth *eth, u8 sdt_no,
			    u32 slice_offset, bool row_32b)
{
	phys_addr_t phys;
	u32 node[2];
	int ret;

	if (!eth || !eth->se_ddr_mem)
		return -ENODEV;
	if (sdt_no >= ARRAY_SIZE(eth->seddr_sdt_entries) ||
	    !IS_ALIGNED(slice_offset, SZ_4K) || slice_offset >= eth->se_ddr_size)
		return -EINVAL;

	phys = eth->se_ddr_base + slice_offset;
	if (upper_32_bits(phys))
		return -ERANGE;

	node[0] = 0;
	node[1] = 0x20000000U |
		  (((u32)(phys >> 12) & 0xfffffU) << 8) |
		  ((row_32b ? 1U : 0U) << 5);

	eth->seddr_sdt_entries[sdt_no].slice_offset = slice_offset;
	eth->seddr_sdt_entries[sdt_no].row_32b = row_32b;
	eth->seddr_sdt_entries[sdt_no].valid = true;

	if (!eth->se_frontend_prepared)
		return 0;

	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_se_parser_sdt_write(eth, sdt_no, node);
	mutex_unlock(&eth->np_ind_lock);
	if (!ret && sdt_no < 64)
		eth->seddr_active_sdt_mask |= BIT_ULL(sdt_no);
	return ret;
}

int zx279133_seddr_replay_sdts(struct zx279133_eth *eth)
{
	unsigned int sdt;
	int ret;

	if (!eth || !eth->se_ddr_mem)
		return 0;

	for (sdt = 0; sdt < ARRAY_SIZE(eth->seddr_sdt_entries); sdt++) {
		phys_addr_t phys;
		u32 node[2];

		if (!eth->seddr_sdt_entries[sdt].valid)
			continue;
		phys = eth->se_ddr_base + eth->seddr_sdt_entries[sdt].slice_offset;
		node[0] = 0;
		node[1] = 0x20000000U |
			  (((u32)(phys >> 12) & 0xfffffU) << 8) |
			  ((eth->seddr_sdt_entries[sdt].row_32b ? 1U : 0U) << 5);
		mutex_lock(&eth->np_ind_lock);
		ret = zx279133_se_parser_sdt_write(eth, sdt, node);
		mutex_unlock(&eth->np_ind_lock);
		if (ret)
			return ret;
		if (sdt < 64)
			eth->seddr_active_sdt_mask |= BIT_ULL(sdt);
	}
	return 0;
}

/*
 * Hardware built-in port-hint table (SDT 0x39) is retired; keep no-op symbol
 * compatibility so zero hardcoded classification rules are programmed into SE.
 */
void zx279133_seddr_port_hint_set(struct zx279133_eth *eth, u16 dport, u8 hint)
{
	(void)eth;
	(void)dport;
	(void)hint;
}

void zx279133_seddr_flow_qos_sync(struct zx279133_eth *eth, u16 slot,
				  u8 queue, u16 plcr_id, bool valid)
{
	u8 row[32] = {};
	u32 off = ZTE_SEDDR_SDT36_OFFSET + (u32)(slot & 0xfffU) * 32U;

	if (!eth || !eth->se_ddr_mem || slot >= 4096U)
		return;
	row[0] = plcr_id & 0xffU;
	row[1] = (plcr_id >> 8) & 0x0fU;
	row[2] = queue & 0x07U;
	row[31] = valid ? BIT(7) : 0;
	(void)zx279133_seddr_write_row32(eth, off, row, valid);
	if (valid)
		__set_bit(slot, eth->seddr_flow_qos_bitmap);
	else
		__clear_bit(slot, eth->seddr_flow_qos_bitmap);
}

void zx279133_seddr_flow_qos_reset(struct zx279133_eth *eth)
{
	unsigned int slot;

	if (!eth || !eth->se_ddr_mem)
		return;
	for_each_set_bit(slot, eth->seddr_flow_qos_bitmap, 4096) {
		u32 off = ZTE_SEDDR_SDT36_OFFSET + slot * 32U;

		writeb(0, eth->se_ddr_mem + off);
	}
	wmb();
	bitmap_zero(eth->seddr_flow_qos_bitmap, 4096);
}

static u64 zx279133_seddr_dev_tx_bytes(struct net_device *dev)
{
	struct rtnl_link_stats64 storage;

	if (!dev)
		return 0;
	return dev_get_stats(dev, &storage)->tx_bytes;
}

static void zx279133_seddr_telemetry_work(struct work_struct *work)
{
	struct zx279133_eth *eth = container_of(to_delayed_work(work),
						struct zx279133_eth,
						seddr_telemetry_work);
	struct zte_seddr_sqm_telemetry snap = {};
	struct zte_seddr_sqm_telemetry __iomem *out;
	u64 ul_bytes = 0, dl_bytes = 0, sample_ns;
	bool hw_ready, sample_red, red_aborted = false;
	bool has_pon, usb_ul_active;
	u8 pon_mode, primary_xmac, active_ssch_mask = 0;
	unsigned int p, q;
	u32 seq;

	if (READ_ONCE(eth->se_ddr_stopping) || !READ_ONCE(eth->se_ddr_mem))
		return;

	/*
	 * Snapshot netdev stats and prepare flags briefly under
	 * eth->datapath_lock, then release it before the 168-queue indirect
	 * RED poll so 1 Hz telemetry never blocks time-critical datapath_lock
	 * holders such as zx279133_pon_work_fn() (XG-PON PLOAM/OMCI).
	 *
	 * Teardown safety without datapath_lock during RED sampling:
	 *  - zx279133_seddr_restore() clears se_ddr_prepared and calls
	 *    cancel_delayed_work_sync() before zx279133_tm_restore() and
	 *    clk_bulk_disable_unprepare().
	 *  - zx279133_seddr_cleanup_action() sets se_ddr_stopping and calls
	 *    cancel_delayed_work_sync() before devm unmaps se_ddr_mem/base.
	 *  - Each indirect RED read serializes on leaf lock eth->np_ind_lock.
	 *
	 * Use trylock to avoid ABBA deadlock with zx279133_seddr_restore()
	 * calling cancel_delayed_work_sync() under eth->datapath_lock.
	 */
	if (!mutex_trylock(&eth->datapath_lock)) {
		if (!READ_ONCE(eth->se_ddr_stopping))
			queue_delayed_work(system_dfl_wq,
					   &eth->seddr_telemetry_work, HZ / 4);
		return;
	}
	if (READ_ONCE(eth->se_ddr_stopping) || !eth->se_ddr_mem) {
		mutex_unlock(&eth->datapath_lock);
		return;
	}

	{
		struct net_device *pon = READ_ONCE(eth->pon_ndev);

		if (eth->has_pon_port && pon)
			ul_bytes += zx279133_seddr_dev_tx_bytes(pon);
	}
	if (READ_ONCE(eth->usb.smac0_active)) {
		struct net_device *usb_dev;

		rcu_read_lock();
		usb_dev = rcu_dereference(eth->usb.usb_ndev);
		if (usb_dev)
			ul_bytes += zx279133_seddr_dev_tx_bytes(usb_dev);
		rcu_read_unlock();
	}
	if (eth->ndev) {
		if (!eth->multi_port_mode ||
		    test_bit(eth->primary_hw_port, &eth->multi_wan_ports)) {
			ul_bytes += zx279133_seddr_dev_tx_bytes(eth->ndev);
		} else {
			dl_bytes += zx279133_seddr_dev_tx_bytes(eth->ndev);
			if ((4U + eth->primary_xmac_index) <= 5U &&
			    (eth->zx201_tagging ?
			     netif_running(eth->ndev) :
			     (netif_running(eth->ndev) &&
			      READ_ONCE(eth->primary_link_up))))
				active_ssch_mask |=
					BIT(4U + eth->primary_xmac_index);
		}
	}

	if (eth->lan_ndev) {
		dl_bytes += zx279133_seddr_dev_tx_bytes(eth->lan_ndev);
		if (netif_running(eth->lan_ndev))
			active_ssch_mask |= BIT(4);
	}
	for (p = 0; p < ARRAY_SIZE(eth->phys_ports); p++) {
		struct net_device *ndev = READ_ONCE(eth->phys_ports[p].ndev);

		if (!ndev)
			continue;
		if (test_bit(eth->phys_ports[p].hw_port, &eth->multi_wan_ports)) {
			ul_bytes += zx279133_seddr_dev_tx_bytes(ndev);
		} else {
			dl_bytes += zx279133_seddr_dev_tx_bytes(ndev);
			if (eth->phys_ports[p].mac_index <= 5U &&
			    eth->phys_ports[p].opened &&
			    eth->phys_ports[p].link_up)
				active_ssch_mask |=
					BIT(eth->phys_ports[p].mac_index);
		}
	}
	sample_ns = ktime_get_ns();

	out = eth->se_ddr_mem;
	hw_ready = eth->hardware_prepared;
	has_pon = eth->has_pon_port;
	usb_ul_active = READ_ONCE(eth->usb.smac0_active) &&
			zx279133_qos_port_shaped(eth, 0);
	primary_xmac = eth->primary_xmac_index;
	pon_mode = READ_ONCE(eth->pon_mode);
	sample_red = hw_ready && eth->red_prepared &&
		     READ_ONCE(eth->se_ddr_prepared) && zx279133_qos_enabled();
	mutex_unlock(&eth->datapath_lock);

	if (sample_red) {
		u8 wan_ssch = 0xffU;

		if (has_pon) {
			/* EPON uses LLID 0 (RED 0..7); GPON/XG-PON skips T-CONT 0 OMCI (1..15) */
			unsigned int first_t =
				(pon_mode == 0U || pon_mode == 1U || pon_mode == 4U) ? 0U : 1U;
			unsigned int t;

			for (t = first_t; t <= 15; t++) {
				if (READ_ONCE(eth->se_ddr_stopping) ||
				    !READ_ONCE(eth->se_ddr_prepared)) {
					red_aborted = true;
					break;
				}
				for (q = 0; q < 8; q++) {
					u32 cur = 0;

					if (zx279133_native_red_output_qlen_get(
						    eth, t * 8U + q, &cur))
						continue;
					snap.usch_red_qlen_sum += cur;
					if (cur > snap.usch_red_qlen_max)
						snap.usch_red_qlen_max = cur;
					if (cur > snap.usch_q_blocks[q])
						snap.usch_q_blocks[q] =
							min_t(u32, cur, U16_MAX);
				}
				cond_resched();
			}
		} else {
			wan_ssch = 4 + primary_xmac;

			for (q = 0; q < 8; q++) {
				u32 cur = 0;

				if (READ_ONCE(eth->se_ddr_stopping) ||
				    !READ_ONCE(eth->se_ddr_prepared)) {
					red_aborted = true;
					break;
				}
				if (zx279133_native_red_output_qlen_get(
					    eth, 320U + wan_ssch * 8U + q, &cur))
					continue;
				snap.usch_red_qlen_sum += cur;
				if (cur > snap.usch_red_qlen_max)
					snap.usch_red_qlen_max = cur;
				snap.usch_q_blocks[q] = min_t(u32, cur, U16_MAX);
			}
		}

		if (!red_aborted && usb_ul_active) {
			for (q = 0; q < 8; q++) {
				u32 cur = 0;

				if (READ_ONCE(eth->se_ddr_stopping) ||
				    !READ_ONCE(eth->se_ddr_prepared)) {
					red_aborted = true;
					break;
				}
				if (zx279133_native_red_output_qlen_get(
					    eth, 320U + q, &cur))
					continue;
				snap.usch_red_qlen_sum += cur;
				if (cur > snap.usch_red_qlen_max)
					snap.usch_red_qlen_max = cur;
				if (cur > snap.usch_q_blocks[q])
					snap.usch_q_blocks[q] =
						min_t(u32, cur, U16_MAX);
			}
		}

		/* Active LAN SSCH ports (0..5); strictly skip Port 8 (RED 384..391) */
		for (p = 0; !red_aborted && p <= 5; p++) {
			if (p == wan_ssch || (usb_ul_active && p == 0))
				continue;
			if (!(active_ssch_mask & BIT(p)))
				continue;
			if (READ_ONCE(eth->se_ddr_stopping) ||
			    !READ_ONCE(eth->se_ddr_prepared)) {
				red_aborted = true;
				break;
			}
			for (q = 0; q < 8; q++) {
				u32 cur = 0;

				if (zx279133_native_red_output_qlen_get(
					    eth, 320U + p * 8U + q, &cur))
					continue;
				snap.ssch_red_qlen_sum += cur;
				if (cur > snap.ssch_red_qlen_max)
					snap.ssch_red_qlen_max = cur;
				if (cur > snap.ssch_q_blocks[q])
					snap.ssch_q_blocks[q] =
						min_t(u32, cur, U16_MAX);
			}
			cond_resched();
		}
	}

	if (READ_ONCE(eth->se_ddr_stopping) || red_aborted)
		return;

	snap.magic = ZTE_SEDDR_TELEMETRY_MAGIC;
	snap.version = ZTE_SEDDR_TELEMETRY_VERSION;
	snap.flags = hw_ready ? 1U : 0U;
	snap.mono_ns = sample_ns;
	snap.ul_tx_bytes = ul_bytes;
	snap.dl_tx_bytes = dl_bytes;
	snap.plcr_active_buckets = READ_ONCE(eth->seddr_plcr_active);
	snap.plcr_max_buckets = READ_ONCE(eth->ppu_sqm_ext_active) ? 2028U : 32U;
	snap.rx_sqm_port_hints = atomic64_read(&eth->rx_sqm_port_hints);

	seq = eth->seddr_telemetry_seq + 1;
	writel(seq, &out->seq);
	wmb();
	memcpy_toio((u8 __iomem *)out + offsetof(struct zte_seddr_sqm_telemetry, flags),
		    (const u8 *)&snap + offsetof(struct zte_seddr_sqm_telemetry, flags),
		    sizeof(snap) - offsetof(struct zte_seddr_sqm_telemetry, flags));
	writel(snap.magic, &out->magic);
	writel(snap.version, &out->version);
	wmb();
	seq++;
	eth->seddr_telemetry_seq = seq;
	writel(seq, &out->seq);
	wmb();

	if (!READ_ONCE(eth->se_ddr_stopping))
		queue_delayed_work(system_dfl_wq, &eth->seddr_telemetry_work,
				   HZ);
}

int zx279133_seddr_prepare(struct zx279133_eth *eth)
{
	u32 agclk;
	int ret;

	if (!eth || !eth->se_ddr_mem)
		return 0;

	/* OEM np.ko:se_smmu1_dir_tbl_depth (0x79574): 28-bit RMW under AGCLK ~0x7 */
	agclk = zx279133_pps_agclk_get(eth, 0x7U);

	eth->se_ddr_smmu1_saved = readl(eth->pps_base + ZX279133_SE_SMMU1_DIR_DEPTH);
	writel((eth->se_ddr_smmu1_saved & ~GENMASK(27, 0)) |
	       ((u32)(eth->se_ddr_size >> 4) & GENMASK(27, 0)),
	       eth->pps_base + ZX279133_SE_SMMU1_DIR_DEPTH);
	WRITE_ONCE(eth->se_ddr_prepared, true);

	zx279133_pps_agclk_put(eth, agclk);

	ret = zx279133_seddr_replay_sdts(eth);
	if (ret)
		return ret;

	mod_delayed_work(system_dfl_wq, &eth->seddr_telemetry_work, HZ / 4);
	return 0;
}

void zx279133_seddr_restore(struct zx279133_eth *eth)
{
	u32 agclk;

	if (!eth || !READ_ONCE(eth->se_ddr_prepared))
		return;

	WRITE_ONCE(eth->se_ddr_prepared, false);
	cancel_delayed_work_sync(&eth->seddr_telemetry_work);

	agclk = zx279133_pps_agclk_get(eth, 0x7U);
	writel(eth->se_ddr_smmu1_saved,
	       eth->pps_base + ZX279133_SE_SMMU1_DIR_DEPTH);
	zx279133_pps_agclk_put(eth, agclk);
}

static int zx279133_seddr_open(struct inode *inode, struct file *file)
{
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	mutex_lock(&zx279133_seddr_dev_lock);
	if (!zx279133_seddr_singleton_eth ||
	    !zx279133_seddr_singleton_eth->se_ddr_mem) {
		mutex_unlock(&zx279133_seddr_dev_lock);
		return -ENODEV;
	}
	file->private_data = zx279133_seddr_singleton_eth;
	mutex_unlock(&zx279133_seddr_dev_lock);
	return 0;
}

static u32 zx279133_seddr_info_flags(const struct zx279133_eth *eth)
{
	u64 mask = READ_ONCE(eth->seddr_active_sdt_mask);
	u32 flags = READ_ONCE(eth->se_ddr_prepared) ? ZTE_SEDDR_INFO_FLAG_PREPARED : 0U;

	if (mask & BIT_ULL(ZTE_SEDDR_SDT_FLOW_QOS))
		flags |= ZTE_SEDDR_INFO_FLAG_SDT_FLOW_QOS;
	if (mask & BIT_ULL(ZTE_SEDDR_SDT_PORT_HINT))
		flags |= ZTE_SEDDR_INFO_FLAG_SDT_PORT_HINT;
	if (upper_32_bits(mask))
		flags |= ZTE_SEDDR_INFO_FLAG_SDT_MASK_HI;
	return flags;
}

static int zx279133_seddr_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct zx279133_eth *eth = file->private_data;
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long off;
	int ret;

	if (!size)
		return -EINVAL;
	if ((vma->vm_flags & VM_WRITE) && !(file->f_mode & FMODE_WRITE))
		return -EACCES;

	mutex_lock(&zx279133_seddr_dev_lock);
	if (!eth || eth != zx279133_seddr_singleton_eth || !eth->se_ddr_mem) {
		mutex_unlock(&zx279133_seddr_dev_lock);
		return -ENODEV;
	}
	if (vma->vm_pgoff > (eth->se_ddr_size >> PAGE_SHIFT)) {
		mutex_unlock(&zx279133_seddr_dev_lock);
		return -EINVAL;
	}
	off = vma->vm_pgoff << PAGE_SHIFT;
	if (size > eth->se_ddr_size - off) {
		mutex_unlock(&zx279133_seddr_dev_lock);
		return -EINVAL;
	}

	vma->vm_page_prot = pgprot_writecombine(vma->vm_page_prot);
	ret = remap_pfn_range(vma, vma->vm_start,
			      (eth->se_ddr_base + off) >> PAGE_SHIFT,
			      size, vma->vm_page_prot);
	mutex_unlock(&zx279133_seddr_dev_lock);
	return ret;
}

static long zx279133_seddr_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	struct zx279133_eth *eth = file->private_data;

	switch (cmd) {
	case ZTE_SEDDR_IOC_GET_INFO: {
		struct zte_seddr_info info;

		mutex_lock(&zx279133_seddr_dev_lock);
		if (!eth || eth != zx279133_seddr_singleton_eth ||
		    !eth->se_ddr_mem) {
			mutex_unlock(&zx279133_seddr_dev_lock);
			return -ENODEV;
		}
		info.phys_base = (u32)eth->se_ddr_base;
		info.total_bytes = (u32)eth->se_ddr_size;
		info.active_sdt_mask = (u32)READ_ONCE(eth->seddr_active_sdt_mask);
		info.flags = zx279133_seddr_info_flags(eth);
		mutex_unlock(&zx279133_seddr_dev_lock);

		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	case ZTE_SEDDR_IOC_GET_INFO_V2: {
		struct zte_seddr_info_v2 info;

		mutex_lock(&zx279133_seddr_dev_lock);
		if (!eth || eth != zx279133_seddr_singleton_eth ||
		    !eth->se_ddr_mem) {
			mutex_unlock(&zx279133_seddr_dev_lock);
			return -ENODEV;
		}
		info.phys_base = (u32)eth->se_ddr_base;
		info.total_bytes = (u32)eth->se_ddr_size;
		info.flags = zx279133_seddr_info_flags(eth);
		info.reserved = 0;
		info.active_sdt_mask = READ_ONCE(eth->seddr_active_sdt_mask);
		mutex_unlock(&zx279133_seddr_dev_lock);

		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	case ZTE_SEDDR_IOC_WRITE_ROW: {
		struct zte_seddr_row_req req;
		int ret;

		if (!(file->f_mode & FMODE_WRITE))
			return -EACCES;
		if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.byte_offset < PAGE_SIZE)
			return -EPERM;

		mutex_lock(&zx279133_seddr_dev_lock);
		if (!eth || eth != zx279133_seddr_singleton_eth ||
		    !eth->se_ddr_mem) {
			mutex_unlock(&zx279133_seddr_dev_lock);
			return -ENODEV;
		}
		ret = zx279133_seddr_write_raw(eth, req.byte_offset, req.data,
					       req.row_bytes, !!req.valid);
		mutex_unlock(&zx279133_seddr_dev_lock);
		return ret;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations zx279133_seddr_fops = {
	.owner		= THIS_MODULE,
	.open		= zx279133_seddr_open,
	.mmap		= zx279133_seddr_mmap,
	.unlocked_ioctl	= zx279133_seddr_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

static struct miscdevice zx279133_seddr_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "zx279133-seddr",
	.fops	= &zx279133_seddr_fops,
	.mode	= 0600,
};

static void zx279133_seddr_cleanup_action(void *data)
{
	struct zx279133_eth *eth = data;

	WRITE_ONCE(eth->se_ddr_stopping, true);
	cancel_delayed_work_sync(&eth->seddr_telemetry_work);
	mutex_lock(&zx279133_seddr_dev_lock);
	if (zx279133_seddr_singleton_eth == eth) {
		zx279133_seddr_singleton_eth = NULL;
		misc_deregister(&zx279133_seddr_miscdev);
	}
	mutex_unlock(&zx279133_seddr_dev_lock);
}

int zx279133_seddr_init_once(struct zx279133_eth *eth)
{
	static const struct zte_seddr_slice_desc default_slices[ZTE_SEDDR_SLICES] = {
		{ ZTE_SEDDR_SLICE0_OFFSET, ZTE_SEDDR_SLICE0_SIZE, 0x54454c4dU, 1 },
		{ ZTE_SEDDR_SLICE1_OFFSET, ZTE_SEDDR_SLICE1_SIZE, 0x46414b45U, 0 },
		{ ZTE_SEDDR_SLICE2_OFFSET, ZTE_SEDDR_SLICE2_SIZE, 0x49505634U, 0 },
		{ ZTE_SEDDR_SLICE3_OFFSET, ZTE_SEDDR_SLICE3_SIZE, 0x49505636U, 0 },
		{ ZTE_SEDDR_SLICE4_OFFSET, ZTE_SEDDR_SLICE4_SIZE, 0x4e53514dU, 1 },
		{ ZTE_SEDDR_SLICE5_OFFSET, ZTE_SEDDR_SLICE5_SIZE, 0x54554e4cU, 0 },
		{ ZTE_SEDDR_SLICE6_OFFSET, ZTE_SEDDR_SLICE6_SIZE, 0x52535644U, 0 },
	};
	struct zte_seddr_superblock sb = {};
	struct zte_seddr_sqm_telemetry telem = {};
	int ret;

	if (!eth || !eth->se_ddr_mem)
		return 0;

	sb.magic = ZTE_SEDDR_SUPER_MAGIC;
	sb.version = ZTE_SEDDR_SUPER_VERSION;
	sb.phys_base = (u32)eth->se_ddr_base;
	sb.total_bytes = (u32)eth->se_ddr_size;

	telem.magic = ZTE_SEDDR_TELEMETRY_MAGIC;
	telem.version = ZTE_SEDDR_TELEMETRY_VERSION;
	telem.seq = 2U;
	telem.mono_ns = ktime_get_ns();
	telem.plcr_max_buckets = READ_ONCE(eth->ppu_sqm_ext_active) ? 2028U : 32U;

	INIT_DELAYED_WORK(&eth->seddr_telemetry_work,
			  zx279133_seddr_telemetry_work);

	memset_io(eth->se_ddr_mem, 0, eth->se_ddr_size);
	memcpy(sb.slices, default_slices, sizeof(default_slices));
	memcpy_toio(eth->se_ddr_mem + ZTE_SEDDR_SUPER_OFFSET, &sb, sizeof(sb));
	memcpy_toio(eth->se_ddr_mem, &telem, sizeof(telem));
	wmb();

	zx279133_seddr_sdt_bind(eth, ZTE_SEDDR_SDT_FLOW_QOS,
				ZTE_SEDDR_SDT36_OFFSET, true);

	mutex_lock(&zx279133_seddr_dev_lock);
	if (!zx279133_seddr_singleton_eth) {
		ret = misc_register(&zx279133_seddr_miscdev);
		if (ret) {
			mutex_unlock(&zx279133_seddr_dev_lock);
			return dev_err_probe(eth->dev, ret,
					     "failed to register /dev/zx279133-seddr\n");
		}
		zx279133_seddr_singleton_eth = eth;
	}
	mutex_unlock(&zx279133_seddr_dev_lock);

	ret = devm_add_action_or_reset(eth->dev, zx279133_seddr_cleanup_action, eth);
	if (ret)
		return ret;

	queue_delayed_work(system_dfl_wq, &eth->seddr_telemetry_work, HZ);
	return 0;
}
