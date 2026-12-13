// SPDX-License-Identifier: GPL-2.0-only
/*
 * Read-only view of the root filesystem stored in the SR1010 or SG351 firmware
 * slot that the vendor bootloader selected.
 *
 * The vendor flasher and U-Boot place the rootfs payload in good erase blocks
 * only, skipping bad ones. Expose those blocks as a contiguous MTD device named
 * "rootfs" so that a block filesystem such as squashfs can be mounted from it.
 */
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/major.h>
#include <linux/math.h>
#include <linux/mtd/mtd.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/root_dev.h>
#include <linux/slab.h>
#include <linux/soc/zte/zx279133-bootinfo.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#define ZX279133_MAX_MTD	64
#define SG351_HEADER_SIZE	0x1e0

struct zx279133_rootfs {
	struct mtd_info mtd;
	struct mtd_info *slot;
	unsigned int nr_blocks;
	u64 *block_ofs;		/* good-block offsets inside the slot partition */
};

static struct zx279133_bootinfo bootinfo;
static struct zx279133_rootfs *rootfs;
static DEFINE_MUTEX(rootfs_lock);
static bool rootfs_ready;	/* set once the fixed partitions are registered */
static bool sg351_mode;

static int zx279133_rootfs_read(struct mtd_info *mtd, loff_t from, size_t len,
				size_t *retlen, u_char *buf)
{
	struct zx279133_rootfs *rfs = mtd->priv;
	u32 erasesize = mtd->erasesize;
	int ret = 0;

	while (len) {
		unsigned int blk = div_u64(from, erasesize);
		u32 ofs = from - (u64)blk * erasesize;
		size_t chunk = min_t(size_t, len, erasesize - ofs);
		size_t done = 0;
		int err;

		err = mtd_read(rfs->slot, rfs->block_ofs[blk] + ofs, chunk,
			       &done, buf);
		*retlen += done;
		if (err == -EUCLEAN)
			err = 0;
		if (err)
			ret = err;
		if (err && !mtd_is_eccerr(err))
			return err;
		if (done != chunk)
			return -EIO;

		from += chunk;
		buf += chunk;
		len -= chunk;
	}

	return ret;
}

static int zx279133_rootfs_block_isbad(struct mtd_info *mtd, loff_t ofs)
{
	return 0;
}

static bool zx279133_is_selected_slot(struct mtd_info *mtd)
{
	u64 start = mtd_get_master_ofs(mtd, 0);

	return mtd_is_partition(mtd) && start == bootinfo.slot_offset &&
	       bootinfo.header_offset <= start + mtd->size;
}

static bool zx279133_sg351_probe_slot_mtd(struct mtd_info *mtd, u32 slot_idx)
{
	u8 *hdr;
	u32 rootfs_rel, rootfs_sz;
	u64 slot_ofs = mtd_get_master_ofs(mtd, 0);
	loff_t read_ofs = 0;
	size_t retlen = 0;
	bool ok = false;
	int err;

	if (!mtd->erasesize)
		return false;

	/* Skip any leading bad block in the kernel slot partition */
	while (read_ofs < mtd->size && mtd_block_isbad(mtd, read_ofs) > 0)
		read_ofs += mtd->erasesize;
	if (read_ofs + SG351_HEADER_SIZE > mtd->size)
		return false;

	hdr = kzalloc(SG351_HEADER_SIZE, GFP_KERNEL);
	if (!hdr)
		return false;

	err = mtd_read(mtd, read_ofs, SG351_HEADER_SIZE, &retlen, hdr);
	if ((err && err != -EUCLEAN && !mtd_is_eccerr(err)) ||
	    retlen != SG351_HEADER_SIZE)
		goto out;

	if (get_unaligned_le32(hdr + 0x00) != 0x99999999 ||
	    get_unaligned_le32(hdr + 0x04) != 0x44444444 ||
	    get_unaligned_le32(hdr + 0x08) != 0x55555555 ||
	    get_unaligned_le32(hdr + 0x0c) != 0xaaaaaaaa)
		goto out;

	rootfs_rel = get_unaligned_le32(hdr + 0x64);
	rootfs_sz = get_unaligned_le32(hdr + 0x6c);
	if (!rootfs_rel || !rootfs_sz || (rootfs_rel % mtd->erasesize) ||
	    (u64)rootfs_rel + rootfs_sz > mtd->size)
		goto out;

	bootinfo.slot = slot_idx;
	bootinfo.slot_offset = (u32)slot_ofs;
	bootinfo.kernel_offset = (u32)slot_ofs + SG351_HEADER_SIZE;
	bootinfo.rootfs_offset = (u32)slot_ofs + rootfs_rel;
	bootinfo.rootfs_size = rootfs_sz;
	bootinfo.header_offset = (u32)(slot_ofs + mtd->size);

	pr_info("zx279133-rootfs: SG351 slot %u (%s) rootfs at %#x+%#x\n",
		slot_idx, mtd->name, bootinfo.rootfs_offset,
		bootinfo.rootfs_size);
	ok = true;
out:
	kfree(hdr);
	return ok;
}

static struct mtd_info *zx279133_sg351_find_slot(void)
{
	const char *bootargs = NULL;
	u32 pref_slot = 1; /* Default to kernel1 */
	const char *slot_names[2] = { "kernel0", "kernel1" };
	u32 order[2];
	int pass, i;

	if (of_chosen)
		bootargs = of_get_property(of_chosen, "bootargs", NULL);

	if (bootargs) {
		if (strstr(bootargs, " 0x200000 0x0"))
			pref_slot = 0;
		else if (strstr(bootargs, " 0x2200000 0x1"))
			pref_slot = 1;
	}

	order[0] = pref_slot;
	order[1] = pref_slot ^ 1;

	for (pass = 0; pass < 2; pass++) {
		u32 s = order[pass];

		for (i = 0; i < ZX279133_MAX_MTD; i++) {
			struct mtd_info *mtd = get_mtd_device(NULL, i);

			if (IS_ERR(mtd))
				continue;
			if (mtd_is_partition(mtd) && mtd->name &&
			    !strcmp(mtd->name, slot_names[s]) &&
			    zx279133_sg351_probe_slot_mtd(mtd, s))
				return mtd;
			put_mtd_device(mtd);
		}
	}
	return NULL;
}

static struct zx279133_rootfs *zx279133_rootfs_create(struct mtd_info *slot)
{
	u32 erasesize = slot->erasesize;
	u64 ofs = bootinfo.rootfs_offset - bootinfo.slot_offset;
	u64 end = bootinfo.header_offset - bootinfo.slot_offset;
	struct zx279133_rootfs *rfs;
	unsigned int i;

	if (!erasesize || ofs % erasesize)
		return ERR_PTR(-EINVAL);

	rfs = kzalloc(sizeof(*rfs), GFP_KERNEL);
	if (!rfs)
		return ERR_PTR(-ENOMEM);

	rfs->nr_blocks = DIV_ROUND_UP(bootinfo.rootfs_size, erasesize);
	rfs->block_ofs = kcalloc(rfs->nr_blocks, sizeof(*rfs->block_ofs),
				 GFP_KERNEL);
	if (!rfs->block_ofs) {
		kfree(rfs);
		return ERR_PTR(-ENOMEM);
	}

	for (i = 0; i < rfs->nr_blocks; ofs += erasesize) {
		int bad;

		if (ofs + erasesize > end)
			goto err_range;

		bad = mtd_block_isbad(slot, ofs);
		if (bad < 0)
			goto err_range;
		if (bad) {
			pr_info("zx279133-rootfs: skipping bad block at %#llx\n",
				mtd_get_master_ofs(slot, ofs));
			continue;
		}
		rfs->block_ofs[i++] = ofs;
	}

	rfs->slot = slot;
	rfs->mtd.name = "rootfs";
	rfs->mtd.type = MTD_ROM;
	/* Read-only and nothing to erase: without this MTD refuses the device. */
	rfs->mtd.flags = MTD_NO_ERASE;
	rfs->mtd.size = (u64)rfs->nr_blocks * erasesize;
	rfs->mtd.erasesize = erasesize;
	rfs->mtd.writesize = slot->writesize;
	rfs->mtd.writebufsize = slot->writesize;
	rfs->mtd.priv = rfs;
	rfs->mtd._read = zx279133_rootfs_read;
	rfs->mtd._block_isbad = zx279133_rootfs_block_isbad;
	return rfs;

err_range:
	pr_err("zx279133-rootfs: rootfs does not fit before the header at %#x\n",
	       bootinfo.header_offset);
	kfree(rfs->block_ofs);
	kfree(rfs);
	return ERR_PTR(-ENOSPC);
}

/* Find the selected slot and register the rootfs device. Not called from MTD. */
static void zx279133_rootfs_setup(void)
{
	struct zx279133_rootfs *rfs;
	struct mtd_info *slot = NULL;
	int i, ret;

	mutex_lock(&rootfs_lock);
	if (rootfs)
		goto out;

	if (sg351_mode) {
		slot = zx279133_sg351_find_slot();
	} else {
		for (i = 0; i < ZX279133_MAX_MTD && !slot; i++) {
			struct mtd_info *mtd = get_mtd_device(NULL, i);

			if (IS_ERR(mtd))
				continue;
			if (zx279133_is_selected_slot(mtd))
				slot = mtd;
			else
				put_mtd_device(mtd);
		}
	}
	if (!slot)
		goto out;

	rfs = zx279133_rootfs_create(slot);
	if (IS_ERR(rfs)) {
		put_mtd_device(slot);
		goto out;
	}

	ret = mtd_device_register(&rfs->mtd, NULL, 0);
	if (ret) {
		pr_err("zx279133-rootfs: registration failed: %d\n", ret);
		put_mtd_device(slot);
		kfree(rfs->block_ofs);
		kfree(rfs);
		goto out;
	}

	rootfs = rfs;
	ROOT_DEV = MKDEV(MTD_BLOCK_MAJOR, rfs->mtd.index);
	pr_info("zx279133-rootfs: mtd%d: slot %u rootfs at %#x, %u blocks (ROOT_DEV=%u:%u)\n",
		rfs->mtd.index, bootinfo.slot, bootinfo.rootfs_offset,
		rfs->nr_blocks, MAJOR(ROOT_DEV), MINOR(ROOT_DEV));
out:
	mutex_unlock(&rootfs_lock);
}

static void zx279133_rootfs_work(struct work_struct *work)
{
	zx279133_rootfs_setup();
}

static DECLARE_WORK(zx279133_rootfs_work_item, zx279133_rootfs_work);

/*
 * Runs with mtd_table_mutex held. Only a slot that shows up after the fixed
 * partitions were registered (a late NAND probe) needs this path.
 */
static void zx279133_rootfs_notify_add(struct mtd_info *mtd)
{
	if (!READ_ONCE(rootfs_ready) || READ_ONCE(rootfs))
		return;
	if (sg351_mode) {
		if (mtd_is_partition(mtd) && mtd->name &&
		    (!strcmp(mtd->name, "kernel1") || !strcmp(mtd->name, "kernel0")))
			schedule_work(&zx279133_rootfs_work_item);
	} else if (zx279133_is_selected_slot(mtd)) {
		schedule_work(&zx279133_rootfs_work_item);
	}
}

static void zx279133_rootfs_notify_remove(struct mtd_info *mtd)
{
}

static struct mtd_notifier zx279133_rootfs_notifier = {
	.add = zx279133_rootfs_notify_add,
	.remove = zx279133_rootfs_notify_remove,
};

static int __init zx279133_rootfs_init(void)
{
	/* Never probe flash rootfs or override ROOT_DEV on RAM / initramfs boot */
	if (of_chosen && of_get_property(of_chosen, "linux,initrd-start", NULL))
		return 0;

	/*
	 * SR1010 passes a custom U-Boot slot record via zx279133_get_bootinfo().
	 * All other ZX279133 boards using ZTE dual-image MTD partitions
	 * (kernel1 / kernel0 with 0x99999999 header, such as SG351 and
	 * homologous ONUs/routers) probe kernel1/kernel0 automatically.
	 */
	if (of_machine_is_compatible("zte,zx279133") &&
	    zx279133_get_bootinfo(&bootinfo)) {
		sg351_mode = true;
		register_mtd_user(&zx279133_rootfs_notifier);
		return 0;
	}

	if (zx279133_get_bootinfo(&bootinfo) || !bootinfo.rootfs_size)
		return 0;

	register_mtd_user(&zx279133_rootfs_notifier);
	return 0;
}
device_initcall(zx279133_rootfs_init);

/* By now the NAND driver has registered its fixed partitions. */
static int __init zx279133_rootfs_late(void)
{
	if (!sg351_mode && !bootinfo.rootfs_size)
		return 0;

	WRITE_ONCE(rootfs_ready, true);
	zx279133_rootfs_setup();
	return 0;
}
late_initcall(zx279133_rootfs_late);
