// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 Enceka <enceka@yeah.net> */
#include <linux/bitfield.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/limits.h>
#include <linux/mdio.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/phy.h>
#include <linux/regmap.h>
#include <linux/spi/spi.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>

#define ZX201_ID_REG 0x4c
#define ZX201_ID 0x201d

#define ZX201_INNERPORT_MAC		0x090000
#define ZX201_RJ45_MAC		0x0a0000
#define ZX201_CPU_PCS_CTRL	0x10c0000
#define ZX201_RJ45_PCS_CTRL	0x18c0000
#define ZX201_CPU_MII_CTRL	0x17c0000
#define ZX201_RJ45_MII_CTRL	0x1fc0000
#define ZX201_RJ45_PMA_CTRL	0x1840000
#define ZX201_PCS_CTRL2		0x1c
#define ZX201_PCS_TYPE_2500X	0x0e
#define ZX201_MII_AN_CTRL	0x20004
#define ZX201_MII_AN_INIT_MASK	(BIT(8) | BIT(3))

#define ZX201_MAC_TX_CTRL	0x000
#define ZX201_MAC_RX_CTRL	0x004
#define ZX201_MAC_FRAME_CFG	0x008
#define ZX201_MAC_FLOW_CTRL	0x070
#define ZX201_MAC_MODE_CFG	0x0a0
#define ZX201_MAC_DUPLEX	0x140
#define ZX201_MAC_MISC_CFG	0xd00
#define ZX201_MAC_ENABLE	BIT(0)
#define ZX201_MAC_TFE		BIT(1)
#define ZX201_MAC_TX_JABBER	BIT(16)
#define ZX201_MAC_SPEED_MASK	GENMASK(31, 29)
#define ZX201_MAC_HALF_DUPLEX	BIT(24)
#define ZX201_MAC_TX_FRAMES_LO	0x81c
#define ZX201_MAC_RX_FRAMES_LO	0x900
#define ZX201_MAC_RX_CRC_ERRORS	0x928

#define ZX201_UNI_BASE		0x070000
#define ZX201_UNI_CTRL		0x070054
#define ZX201_UNI_PLL_STATUS	0x0700d0
#define ZX201_UNI_RX_STATUS	0x0700e4
#define ZX201_UNI_PLL_LOCK	BIT(0)
#define ZX201_UNI_CDR_LOCK	BIT(1)
#define ZX201_PON_CTRL		0x060054
#define ZX201_PON_ENABLE	BIT(0)
#define ZX201_PON_PLL_STATUS	0x0600d0
#define ZX201_PON_PLL_LOCK	BIT(0)
#define ZX201_PON_RX_STATUS	0x0600e4
#define ZX201_PON_RX_LOS	BIT(0)
#define ZX201_PON_CDR_LOCK	BIT(1)
#define ZX201_GPON_URX_PLOAM_ERR	0x030233
#define ZX201_GPON_URX_PLOAM_OK	0x030234
#define ZX201_GPON_URX_INIT	0x030236
#define ZX201_GPON_URX_BURSTS	0x0302a0
#define ZX201_GPON_URX_PLOAM	0x0302a2
#define ZX201_RJ45_UNI_BASE	0x080000
#define ZX201_RJ45_UNI_CTRL	0x080054
#define ZX201_RJ45_PLL_STATUS	0x0800cc
#define ZX201_RJ45_PLL_LOCK	GENMASK(2, 0)

#define RTL8221B_LINK_STATUS	0xa402
#define RTL8221B_LINK_UP		BIT(2)
#define RTL8221B_PHY_STATUS	0xa434
#define RTL8221B_FULL_DUPLEX	BIT(3)
#define RTL8221B_SPEED_MASK	(GENMASK(10, 9) | GENMASK(5, 4))

static int miniolt_serdes = -1;
module_param(miniolt_serdes, int, 0444);
MODULE_PARM_DESC(miniolt_serdes,
		 "Initialize companion mini-OLT GPON SerDes (-1=DT, 0=off, 1=on)");

static int miniolt_compat = -1;
module_param(miniolt_compat, int, 0444);
MODULE_PARM_DESC(miniolt_compat,
		 "Expose companion mini-OLT SPI ioctl ABI (-1=DT, 0=off, 1=on)");

#define ZX201_IOC_READ	0x35
#define ZX201_IOC_WRITE	0x36

struct zx201_miniolt_request {
	u8 bus;
	u8 mode;
	u8 address[4];
	u8 data[4];
	u8 reserved[2];
	__le32 result;
};

static_assert(sizeof(struct zx201_miniolt_request) == 16);

/* The factory ABI has one fixed device node. Serialize ioctls with unbind. */
static DEFINE_MUTEX(zx201_miniolt_lock);
static struct regmap *zx201_miniolt_map;
static struct {
	u64 reads;
	u64 writes;
	u64 errors;
	unsigned int last_reg;
	int last_errno;
} zx201_miniolt_stats;

static ssize_t miniolt_spi_stats_show(struct device *dev,
				      struct device_attribute *attr, char *buf)
{
	ssize_t len;

	mutex_lock(&zx201_miniolt_lock);
	len = sysfs_emit(buf, "reads=%llu writes=%llu errors=%llu last_reg=0x%07x last_errno=%d\n",
			 zx201_miniolt_stats.reads, zx201_miniolt_stats.writes,
			 zx201_miniolt_stats.errors, zx201_miniolt_stats.last_reg,
			 zx201_miniolt_stats.last_errno);
	mutex_unlock(&zx201_miniolt_lock);
	return len;
}
static DEVICE_ATTR_RO(miniolt_spi_stats);

static struct attribute *zx201_miniolt_spi_attrs[] = {
	&dev_attr_miniolt_spi_stats.attr,
	NULL,
};

static const struct attribute_group zx201_miniolt_spi_group = {
	.attrs = zx201_miniolt_spi_attrs,
};

static bool zx201_miniolt_reg_allowed(unsigned int reg, bool write)
{
	/* GPON control, GEM/DBA tables and management registers. */
	if ((reg >= 0x030000 && reg <= 0x030fff) ||
	    (reg >= 0x040000 && reg <= 0x041fff) ||
	    (reg >= 0x050000 && reg <= 0x050fff) || reg == 0x0b0035)
		return true;

	return !write && (reg == ZX201_ID_REG || reg == ZX201_INNERPORT_MAC ||
			  reg == ZX201_INNERPORT_MAC + 1 || reg == ZX201_INNERPORT_MAC + 9);
}

static long zx201_miniolt_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	struct zx201_miniolt_request request;
	void __user *buf = (void __user *)arg;
	unsigned int reg, value;
	bool write;
	int ret;

	if (cmd != ZX201_IOC_READ && cmd != ZX201_IOC_WRITE)
		return -ENOTTY;
	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;
	if (copy_from_user(&request, buf, sizeof(request)))
		return -EFAULT;

	write = cmd == ZX201_IOC_WRITE;
	reg = get_unaligned_be32(request.address) >> 7;

	mutex_lock(&zx201_miniolt_lock);
	if (write)
		zx201_miniolt_stats.writes++;
	else
		zx201_miniolt_stats.reads++;
	if (request.bus || request.mode ||
	    (request.address[3] & 0x7f) != (write ? BIT(6) : 0))
		ret = -EINVAL;
	else if (!zx201_miniolt_reg_allowed(reg, write))
		ret = -EACCES;
	else if (!zx201_miniolt_map)
		ret = -ENODEV;
	else if (write)
		ret = regmap_write(zx201_miniolt_map, reg, get_unaligned_be32(request.data));
	else {
		ret = regmap_read(zx201_miniolt_map, reg, &value);
		if (!ret) {
			request.result = cpu_to_le32(value);
			if (copy_to_user(buf, &request, sizeof(request)))
				ret = -EFAULT;
		}
	}
	if (ret)
		zx201_miniolt_stats.errors++;
	zx201_miniolt_stats.last_reg = reg;
	zx201_miniolt_stats.last_errno = ret;
	mutex_unlock(&zx201_miniolt_lock);
	return ret;
}

static const struct file_operations zx201_miniolt_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = zx201_miniolt_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice zx201_miniolt_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "peripheral",
	.fops = &zx201_miniolt_fops,
	.mode = 0600,
};

static void zx201_miniolt_unregister(void *unused)
{
	mutex_lock(&zx201_miniolt_lock);
	misc_deregister(&zx201_miniolt_dev);
	zx201_miniolt_map = NULL;
	mutex_unlock(&zx201_miniolt_lock);
}

static int zx201_miniolt_register(struct device *dev, struct regmap *map)
{
	int ret;

	mutex_lock(&zx201_miniolt_lock);
	if (zx201_miniolt_map) {
		mutex_unlock(&zx201_miniolt_lock);
		return -EBUSY;
	}
	ret = misc_register(&zx201_miniolt_dev);
	if (!ret) {
		zx201_miniolt_map = map;
		memset(&zx201_miniolt_stats, 0, sizeof(zx201_miniolt_stats));
	}
	mutex_unlock(&zx201_miniolt_lock);
	if (ret)
		return ret;

	ret = devm_add_action_or_reset(dev, zx201_miniolt_unregister, NULL);
	if (ret)
		return ret;
	return devm_device_add_group(dev, &zx201_miniolt_spi_group);
}

/* Factory mode_gpon_syn_cfg_201() for chip 0x201d, in write order. */
static const struct reg_sequence zx201_pon_gpon_profile[] = {
	{ ZX201_PON_CTRL, 0x00200100 },
	{ 0x060000, 0xe0000004 }, { 0x060004, 0x50a840a1 },
	{ 0x060008, 0x013e860f }, { 0x06000c, 0x06c0c253 },
	{ 0x060010, 0x40000048 }, { 0x060014, 0x1f006103 },
	{ 0x060018, 0x007f8000 }, { 0x06001c, 0x00230420 },
	{ 0x060020, 0x80000100 }, { 0x060024, 0x00030000 },
	{ 0x060028, 0x0c633830 }, { 0x06002c, 0x00000007 },
	{ 0x060030, 0x00000020 }, { 0x060034, 0x9199e000 },
	{ 0x060038, 0x21500804 }, { 0x06003c, 0x00044c63 },
	{ 0x060040, 0x05abd118 }, { 0x060044, 0x00000200 },
	{ 0x060048, 0x0f1ceb2a }, { 0x06004c, 0x60002200 },
	{ 0x060050, 0x34100003 }, { 0x060058, 0x00000080 },
	{ 0x06005c, 0x00000000 }, { 0x060060, 0x200554a8 },
	{ 0x060064, 0x63f48091 }, { 0x060068, 0x01000000 },
	{ 0x06006c, 0x10cb3b00 }, { 0x060070, 0xa9004000 },
	{ 0x060074, 0x10670002 }, { 0x060078, 0x000000da },
	{ 0x06007c, 0xf20000c8 }, { 0x060080, 0x103f103f },
	{ 0x060084, 0x01000200 }, { 0x060088, 0x00020001 },
	{ 0x06008c, 0x10000000 }, { 0x060090, 0x0000201c },
	{ 0x060094, 0x80000100 }, { 0x060098, 0x000000ff },
	{ 0x06009c, 0x55555500 }, { 0x0600a0, 0x55555555 },
	{ 0x0600a4, 0x00555555 }, { 0x0600a8, 0x32000818 },
	{ 0x0600ac, 0x40002000 }, { 0x0600b0, 0x0000000c },
	{ 0x0600b4, 0x01000000 }, { 0x0600b8, 0x00000080 },
	{ 0x0600bc, 0x40010000 }, { 0x0600c0, 0x0091e040 },
	{ 0x060114, 0x080dc000 }, { 0x060118, 0xe0000420 },
	{ 0x06011c, 0x047bc000 }, { 0x060120, 0x000002a2 },
	{ 0x060124, 0x80080409 }, { 0x060128, 0x20141004 },
	{ 0x06012c, 0x240f0217 }, { 0x060130, 0x00000128 },
};

/* The CPU-facing 10GBASE-R UNI profile occupies consecutive APB words. */
static const u32 zx201_uni_10g_profile[] = {
	0xe0000004, 0x50a840a3, 0x013e8687, 0x0210c073,
	0x00000048, 0x00000000, 0x0b016000, 0x00238020,
	0x80000400, 0x00020000, 0x0c633830, 0x00000e46,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x00000000, 0x4f042b2a, 0x60002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x67748091, 0x01000000, 0x40003b00,
	0xa9004000, 0x10670002, 0x000000da, 0xf20000c8,
	0x10371037, 0x01000200, 0x00020001, 0x10000000,
	0x00084008, 0x802dc000, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

/* The RJ45 SerDes uses the 2500BASE-X profile in a separate UNI window. */
static const u32 zx201_uni_2500x_profile[] = {
	0x00000004, 0x000040a0, 0x00008009, 0x1f500000,
	0x00000004, 0x00194000, 0x00000000, 0x00000220,
	0x80000000, 0x00000000, 0x00000010, 0x00000421,
	0x00000000, 0x00000000, 0x00000000, 0x00000000,
	0x04a85100, 0x00000000, 0x04040b2a, 0x80002200,
	0x00000604, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x3de49092, 0x01000000, 0xc0003700,
	0xa9004000, 0x10108000, 0x000000da, 0xf20000c8,
	0x10371037, 0x01000200, 0x00020001, 0x10000000,
	0x00002000, 0x00000000, 0x000000ff, 0x33333300,
	0x33333333, 0x00333333, 0x20000818, 0x0000201c,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static int zx201_prepare_pcs(struct regmap *map, unsigned int pcs_ctrl,
			     unsigned int mii_ctrl)
{
	unsigned int val;
	int ret;

	ret = regmap_read_poll_timeout(map, pcs_ctrl, val,
				       !(val & MDIO_CTRL1_RESET), 1000, 400000);
	if (ret)
		return ret;
	ret = regmap_read_poll_timeout(map, mii_ctrl, val,
				       !(val & MDIO_CTRL1_RESET), 1000, 400000);
	if (ret)
		return ret;
	return regmap_clear_bits(map, mii_ctrl + ZX201_MII_AN_CTRL,
				 ZX201_MII_AN_INIT_MASK);
}

static int zx201_pcs_restart(struct regmap *map, unsigned int ctrl)
{
	unsigned int control;
	int ret;

	ret = regmap_read(map, ctrl, &control);
	if (ret)
		return ret;
	ret = regmap_write(map, ctrl, control | MDIO_CTRL1_LPOWER);
	if (ret)
		return ret;
	usleep_range(1000, 1200);
	return regmap_write(map, ctrl, control & ~MDIO_CTRL1_LPOWER);
}

static int zx201_mac_configure(struct regmap *map, unsigned int base,
			       unsigned int speed)
{
	const struct reg_sequence regs[] = {
		{ base + ZX201_MAC_TX_CTRL, ZX201_MAC_TX_JABBER |
			FIELD_PREP(ZX201_MAC_SPEED_MASK, speed) },
		{ base + ZX201_MAC_RX_CTRL, 0x3e8000c6 },
		{ base + ZX201_MAC_FRAME_CFG,
			base == ZX201_RJ45_MAC ? 1 : 0x80000001 },
		{ base + ZX201_MAC_MODE_CFG, 2 },
	};
	int ret;

	ret = regmap_multi_reg_write(map, regs, ARRAY_SIZE(regs));
	if (ret)
		return ret;
	ret = regmap_clear_bits(map, base + ZX201_MAC_DUPLEX, ZX201_MAC_HALF_DUPLEX);
	if (ret)
		return ret;
	ret = regmap_set_bits(map, base + ZX201_MAC_MISC_CFG, BIT(9));
	if (ret)
		return ret;
	if (base == ZX201_RJ45_MAC) {
		ret = regmap_set_bits(map, base + ZX201_MAC_FLOW_CTRL,
				      ZX201_MAC_TFE);
		if (ret)
			return ret;
	}
	ret = regmap_set_bits(map, base + ZX201_MAC_RX_CTRL, ZX201_MAC_ENABLE);
	if (ret)
		return ret;
	return regmap_set_bits(map, base + ZX201_MAC_TX_CTRL, ZX201_MAC_ENABLE);
}

static void zx201_disable_ports(void *context)
{
	struct regmap *map = context;

	regmap_clear_bits(map, ZX201_RJ45_MAC + ZX201_MAC_TX_CTRL, ZX201_MAC_ENABLE);
	regmap_clear_bits(map, ZX201_RJ45_MAC + ZX201_MAC_RX_CTRL, ZX201_MAC_ENABLE);
	regmap_clear_bits(map, ZX201_INNERPORT_MAC + ZX201_MAC_TX_CTRL, ZX201_MAC_ENABLE);
	regmap_clear_bits(map, ZX201_INNERPORT_MAC + ZX201_MAC_RX_CTRL, ZX201_MAC_ENABLE);
}

static int zx201_configure_cpu_port(struct regmap *map)
{
	unsigned int i, val;
	int ret;

	ret = zx201_prepare_pcs(map, ZX201_CPU_PCS_CTRL, ZX201_CPU_MII_CTRL);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(zx201_uni_10g_profile); i++) {
		ret = regmap_write(map, ZX201_UNI_BASE + 4 * i, zx201_uni_10g_profile[i]);
		if (ret)
			return ret;
	}
	ret = regmap_set_bits(map, ZX201_UNI_CTRL, BIT(0));
	if (ret)
		return ret;
	ret = regmap_read_poll_timeout(map, ZX201_UNI_PLL_STATUS, val,
				       val & ZX201_UNI_PLL_LOCK, 10000, 1000000);
	if (ret)
		return ret;

	/* Signal and CDR can arrive after the SoC's NPPT driver opens XMAC0. */
	ret = regmap_write(map, ZX201_CPU_PCS_CTRL + ZX201_PCS_CTRL2,
			   MDIO_PCS_CTRL2_10GBR);
	if (ret)
		return ret;
	ret = zx201_pcs_restart(map, ZX201_CPU_PCS_CTRL);
	if (ret)
		return ret;
	return zx201_mac_configure(map, ZX201_INNERPORT_MAC, 0);
}

static phy_interface_t zx201_get_rj45_phy_mode(struct device *dev)
{
	phy_interface_t iface = PHY_INTERFACE_MODE_2500BASEX;

	if (!of_get_phy_mode(dev->of_node, &iface) &&
	    (iface == PHY_INTERFACE_MODE_2500BASEX ||
	     iface == PHY_INTERFACE_MODE_SGMII ||
	     iface == PHY_INTERFACE_MODE_1000BASEX))
		return iface;

	return PHY_INTERFACE_MODE_2500BASEX;
}

static int zx201_configure_rj45_phy(struct device *dev, phy_interface_t iface)
{
	struct device_node *node;
	struct phy_device *phydev;
	int ret;

	node = of_parse_phandle(dev->of_node, "phy-handle", 0);
	if (!node)
		return -ENODEV;
	phydev = of_phy_find_device(node);
	of_node_put(node);
	if (!phydev)
		return -EPROBE_DEFER;
	if (!phydev->drv) {
		ret = -EPROBE_DEFER;
		goto out;
	}
	if (phydev->attached_dev) {
		ret = 0; /* netdev owns PHY init once attached */
		goto out;
	}
	phydev->interface = iface;
	ret = phy_init_hw(phydev);
	if (ret)
		goto out;
	ret = phy_suspend(phydev);
	if (ret)
		goto out;
	usleep_range(20000, 25000);
	ret = phy_resume(phydev);
out:
	put_device(&phydev->mdio.dev);
	return ret;
}

static int zx201_configure_rj45_port(struct regmap *map)
{
	unsigned int i, val;
	int ret;

	ret = zx201_prepare_pcs(map, ZX201_RJ45_PCS_CTRL, ZX201_RJ45_MII_CTRL);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(zx201_uni_2500x_profile); i++) {
		ret = regmap_write(map, ZX201_RJ45_UNI_BASE + 4 * i,
				   zx201_uni_2500x_profile[i]);
		if (ret)
			return ret;
	}
	ret = regmap_set_bits(map, ZX201_RJ45_UNI_CTRL, BIT(0));
	if (ret)
		return ret;
	/* External 2.5G PHY (RTL8221B/YT8821/GPY211/EN8811H) starts PCS sync here. */
	ret = regmap_read_poll_timeout(map, ZX201_RJ45_PLL_STATUS, val,
				       (val & ZX201_RJ45_PLL_LOCK) == ZX201_RJ45_PLL_LOCK,
				       200, 250000);
	if (ret)
		return ret;
	usleep_range(200, 250);

	ret = regmap_write(map, ZX201_RJ45_PCS_CTRL + ZX201_PCS_CTRL2,
			   ZX201_PCS_TYPE_2500X);
	if (ret)
		return ret;
	ret = regmap_clear_bits(map, ZX201_RJ45_PMA_CTRL, BMCR_SPEED100);
	if (ret)
		return ret;
	ret = zx201_pcs_restart(map, ZX201_RJ45_PMA_CTRL);
	if (ret)
		return ret;
	return zx201_mac_configure(map, ZX201_RJ45_MAC, 6);
}

static void zx201_disable_pon(void *context)
{
	struct regmap *map = context;

	regmap_clear_bits(map, ZX201_PON_CTRL, ZX201_PON_ENABLE);
}

static int zx201_configure_pon(struct device *dev, struct regmap *map)
{
	unsigned int status;
	int ret;

	ret = regmap_multi_reg_write(map, zx201_pon_gpon_profile,
				     ARRAY_SIZE(zx201_pon_gpon_profile));
	if (ret)
		return ret;
	ret = devm_add_action_or_reset(dev, zx201_disable_pon, map);
	if (ret)
		return ret;
	ret = regmap_set_bits(map, ZX201_PON_CTRL, ZX201_PON_ENABLE);
	if (!ret)
		ret = regmap_read_poll_timeout(map, ZX201_PON_PLL_STATUS, status,
					       status & ZX201_PON_PLL_LOCK,
					       2000, 2000000);
	if (ret)
		devm_release_action(dev, zx201_disable_pon, map);

	return ret;
}

static ssize_t miniolt_serdes_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	struct regmap *map = dev_get_drvdata(dev);
	unsigned int ctrl, pll, rx;
	int ret;

	ret = regmap_read(map, ZX201_PON_CTRL, &ctrl);
	if (ret)
		return ret;
	ret = regmap_read(map, ZX201_PON_PLL_STATUS, &pll);
	if (ret)
		return ret;
	ret = regmap_read(map, ZX201_PON_RX_STATUS, &rx);
	if (ret)
		return ret;

	return sysfs_emit(buf, "enabled=%u pll_locked=%u rx_los=%u cdr_locked=%u\n",
			  !!(ctrl & ZX201_PON_ENABLE), !!(pll & ZX201_PON_PLL_LOCK),
			  !!(rx & ZX201_PON_RX_LOS), !!(rx & ZX201_PON_CDR_LOCK));
}
static DEVICE_ATTR_RO(miniolt_serdes);

/* fpp_reg_info_get() describes these GPON URX registers in byte units. */
static ssize_t miniolt_gpon_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct regmap *map = dev_get_drvdata(dev);
	unsigned int init;
	int ret;

	ret = regmap_read(map, ZX201_GPON_URX_INIT, &init);
	if (ret)
		return ret;

	return sysfs_emit(buf, "urxr_init_done=%u udbr_init_done=%u\n",
			  !!(init & BIT(0)), !!(init & BIT(1)));
}
static DEVICE_ATTR_RO(miniolt_gpon);

static ssize_t miniolt_gpon_counters_show(struct device *dev,
					 struct device_attribute *attr, char *buf)
{
	struct regmap *map = dev_get_drvdata(dev);
	unsigned int err, ok, bursts, ploam;
	int ret;

	ret = regmap_read(map, ZX201_GPON_URX_PLOAM_ERR, &err);
	if (!ret)
		ret = regmap_read(map, ZX201_GPON_URX_PLOAM_OK, &ok);
	if (!ret)
		ret = regmap_read(map, ZX201_GPON_URX_BURSTS, &bursts);
	if (!ret)
		ret = regmap_read(map, ZX201_GPON_URX_PLOAM, &ploam);
	if (ret)
		return ret;

	return sysfs_emit(buf,
			  "ploam_crc_ok=%u ploam_crc_err=%u ploam_fifo_drop=%u burst_sop=%u burst_eop=%u upstream_ploam=%u\n",
			  ok & 0xffff, err & 0xffff, err >> 16,
			  bursts >> 16, bursts & 0xffff, ploam & 0xffff);
}
static DEVICE_ATTR_ADMIN_RO(miniolt_gpon_counters);

static bool zx201_phy_is_realtek_2g5(const struct phy_device *phydev)
{
	u32 id = phydev->phy_id;

	if (!id && phydev->is_c45)
		id = phydev->c45_ids.device_ids[MDIO_MMD_PMAPMD];
	return (id & 0xfffffff0U) == 0x001cc840U ||
	       (id & 0xfffffff0U) == 0x001cc830U;
}

static int zx201_c45_generic_status_locked(struct phy_device *phydev,
					   unsigned int *speed,
					   bool *full_duplex)
{
	int stat, ctrl;

	stat = __phy_read_mmd(phydev, MDIO_MMD_PMAPMD, MDIO_STAT1);
	if (stat >= 0 && !(stat & MDIO_STAT1_LSTATUS))
		stat = __phy_read_mmd(phydev, MDIO_MMD_PMAPMD, MDIO_STAT1);
	if (stat < 0)
		return stat;
	if (!(stat & MDIO_STAT1_LSTATUS))
		return 0;

	*full_duplex = true;
	ctrl = __phy_read_mmd(phydev, MDIO_MMD_PMAPMD, MDIO_CTRL1);
	if (ctrl < 0) {
		*speed = SPEED_2500;
		return 1;
	}
	if ((ctrl & MDIO_CTRL1_SPEEDSELEXT) == MDIO_CTRL1_SPEEDSELEXT) {
		switch (ctrl & MDIO_CTRL1_SPEEDSEL) {
		case MDIO_CTRL1_SPEED2_5G:
			*speed = SPEED_2500;
			break;
		case MDIO_CTRL1_SPEED5G:
			*speed = SPEED_5000;
			break;
		case MDIO_CTRL1_SPEED10G:
			*speed = SPEED_10000;
			break;
		default:
			*speed = SPEED_2500;
			break;
		}
	} else if (ctrl & MDIO_PMA_CTRL1_SPEED1000) {
		*speed = SPEED_1000;
	} else if (ctrl & BMCR_SPEED100) {
		*speed = SPEED_100;
	} else {
		*speed = SPEED_10;
	}
	return 1;
}

static int zx201_c22_generic_status_locked(struct phy_device *phydev,
					   unsigned int *speed,
					   bool *full_duplex)
{
	int bmsr, bmcr;

	bmsr = __phy_read(phydev, MII_BMSR);
	if (bmsr >= 0 && !(bmsr & BMSR_LSTATUS))
		bmsr = __phy_read(phydev, MII_BMSR);
	if (bmsr < 0)
		return bmsr;
	if (!(bmsr & BMSR_LSTATUS))
		return 0;

	bmcr = __phy_read(phydev, MII_BMCR);
	if (bmcr < 0)
		return bmcr;
	*full_duplex = !!(bmcr & BMCR_FULLDPLX);
	if (bmcr & BMCR_SPEED1000)
		*speed = SPEED_1000;
	else if (bmcr & BMCR_SPEED100)
		*speed = SPEED_100;
	else
		*speed = SPEED_10;
	return 1;
}

/*
 * Vendor-neutral 2.5G/GE PHY link inspection:
 * 1) Once lan1 netdev attaches via phylink/phylib, read the resolved state
 *    under phydev->lock with zero competing MDIO page/MMD transactions
 *    (supports RTL8221B/8226, YT8821, GPY211/215, EN8811H, 88Q2112, etc.).
 * 2) Prior to netdev attachment, dispatch locked C45/C22 status probes.
 */
static int zx201_rj45_phy_status(struct device *dev, unsigned int *speed,
				bool *full_duplex)
{
	struct device_node *np;
	struct phy_device *phydev;
	bool link;
	int ret;

	np = of_parse_phandle(dev->of_node, "phy-handle", 0);
	if (!np)
		return -ENODEV;
	phydev = of_phy_find_device(np);
	of_node_put(np);
	if (!phydev)
		return -ENODEV;

	mutex_lock(&phydev->lock);
	if (phydev->attached_dev) {
		if (!phydev->link) {
			ret = 0;
		} else {
			*speed = phydev->speed > 0 ? (unsigned int)phydev->speed : 0U;
			*full_duplex = (phydev->duplex == DUPLEX_FULL);
			ret = 1;
		}
		goto out_unlock;
	}

	if (zx201_phy_is_realtek_2g5(phydev)) {
		ret = __phy_read_mmd(phydev, MDIO_MMD_VEND2, RTL8221B_LINK_STATUS);
		if (ret >= 0 && !(ret & RTL8221B_LINK_UP))
			ret = __phy_read_mmd(phydev, MDIO_MMD_VEND2,
					     RTL8221B_LINK_STATUS);
		link = ret >= 0 && (ret & RTL8221B_LINK_UP);
		if (link)
			ret = __phy_read_mmd(phydev, MDIO_MMD_VEND2,
					     RTL8221B_PHY_STATUS);
		if (ret < 0)
			goto out_unlock;
		if (!link) {
			ret = 0;
			goto out_unlock;
		}
		*full_duplex = !!(ret & RTL8221B_FULL_DUPLEX);
		switch (ret & RTL8221B_SPEED_MASK) {
		case 0x0000:
			*speed = SPEED_10;
			break;
		case 0x0010:
			*speed = SPEED_100;
			break;
		case 0x0020:
			*speed = SPEED_1000;
			break;
		case 0x0210:
			*speed = SPEED_2500;
			break;
		default:
			*speed = SPEED_2500;
			break;
		}
		ret = 1;
	} else if (phydev->is_c45) {
		ret = zx201_c45_generic_status_locked(phydev, speed, full_duplex);
	} else {
		ret = zx201_c22_generic_status_locked(phydev, speed, full_duplex);
	}

out_unlock:
	mutex_unlock(&phydev->lock);
	put_device(&phydev->mdio.dev);
	return ret;
}

static ssize_t ethernet_links_show(struct device *dev,
				   struct device_attribute *attr, char *buf)
{
	struct regmap *map = dev_get_drvdata(dev);
	unsigned int cpu_pll, cpu_rx, rj45_pll, speed = 0;
	bool full_duplex = false;
	ssize_t len;
	int ret;

	ret = regmap_read(map, ZX201_UNI_PLL_STATUS, &cpu_pll);
	if (!ret)
		ret = regmap_read(map, ZX201_UNI_RX_STATUS, &cpu_rx);
	if (!ret)
		ret = regmap_read(map, ZX201_RJ45_PLL_STATUS, &rj45_pll);
	if (ret)
		return ret;

	len = sysfs_emit(buf, "cpu_10g_pll_locked=%u cpu_10g_cdr_locked=%u rj45_2500basex_pll_locked=%u\n",
			 !!(cpu_pll & ZX201_UNI_PLL_LOCK), !!(cpu_rx & ZX201_UNI_CDR_LOCK),
			 (rj45_pll & ZX201_RJ45_PLL_LOCK) == ZX201_RJ45_PLL_LOCK);
	ret = regmap_read(map, 0x0b0021, &cpu_pll);
	if (ret)
		return ret;
	len += sysfs_emit_at(buf, len,
		"innerport_status=%#x innerport_xmac0_link=%u rj45_xmac3_link=%u\n",
		cpu_pll, !!(cpu_pll & BIT(0)), !!(cpu_pll & BIT(1)));

	ret = zx201_rj45_phy_status(dev, &speed, &full_duplex);
	if (ret < 0)
		return len + sysfs_emit_at(buf, len, "rj45_phy_error=%d\n", ret);
	return len + sysfs_emit_at(buf, len, "rj45_link=%u rj45_speed_mbps=%u rj45_duplex=%s\n",
				   !!ret, speed, ret ? (full_duplex ? "full" : "half") : "unknown");
}
static DEVICE_ATTR_RO(ethernet_links);

static ssize_t ethernet_counters_show(struct device *dev,
				      struct device_attribute *attr, char *buf)
{
	static const struct {
		const char *name;
		unsigned int base;
	} ports[] = {
		{ "innerport_xmac0", ZX201_INNERPORT_MAC },
		{ "rj45_xmac3", ZX201_RJ45_MAC },
	};
	struct regmap *map = dev_get_drvdata(dev);
	unsigned int i, rx, tx, crc;
	ssize_t len = 0;
	int ret;

	for (i = 0; i < ARRAY_SIZE(ports); i++) {
		ret = regmap_read(map, ports[i].base + ZX201_MAC_RX_FRAMES_LO, &rx);
		if (!ret)
			ret = regmap_read(map, ports[i].base + ZX201_MAC_TX_FRAMES_LO, &tx);
		if (!ret)
			ret = regmap_read(map, ports[i].base + ZX201_MAC_RX_CRC_ERRORS, &crc);
		if (ret)
			return ret;
		len += sysfs_emit_at(buf, len, "%s rx_frames_lo=%u tx_frames_lo=%u rx_crc_errors=%u\n",
				     ports[i].name, rx, tx, crc);
	}
	return len;
}
static DEVICE_ATTR_RO(ethernet_counters);

static struct attribute *zx201_status_attrs[] = {
	&dev_attr_ethernet_links.attr,
	&dev_attr_ethernet_counters.attr,
	&dev_attr_miniolt_serdes.attr,
	&dev_attr_miniolt_gpon.attr,
	&dev_attr_miniolt_gpon_counters.attr,
	NULL,
};

static const struct attribute_group zx201_status_group = {
	.attrs = zx201_status_attrs,
};

struct zx201_bus {
	struct spi_device *spi;
	u32 frame_gap_us;
	bool split_write;
};

/* The address and read data phases require separate chip-select cycles. */
static int zx201_reg_read(void *context, unsigned int reg, unsigned int *value)
{
	struct zx201_bus *bus = context;
	struct spi_device *spi = bus->spi;
	u8 address[] = { reg >> 17, reg >> 9, reg >> 1, (reg & 1) << 7 };
	u8 data[4];
	struct spi_transfer transfer = { .tx_buf = address, .len = sizeof(address) };
	struct spi_message message;
	int ret;

	ret = spi_bus_lock(spi->controller);
	if (ret)
		return ret;
	spi_message_init_with_transfers(&message, &transfer, 1);
	ret = spi_sync_locked(spi, &message);
	if (!ret) {
		if (bus->frame_gap_us)
			udelay(bus->frame_gap_us);
		transfer.tx_buf = NULL;
		transfer.rx_buf = data;
		spi_message_init_with_transfers(&message, &transfer, 1);
		ret = spi_sync_locked(spi, &message);
	}
	if (!ret && bus->frame_gap_us)
		udelay(bus->frame_gap_us);
	spi_bus_unlock(spi->controller);
	if (!ret)
		*value = get_unaligned_be32(data);
	return ret;
}

static int zx201_reg_write(void *context, unsigned int reg, unsigned int value)
{
	struct zx201_bus *bus = context;
	struct spi_device *spi = bus->spi;

	if (bus->split_write) {
		u8 address[] = { reg >> 17, reg >> 9, reg >> 1, ((reg & 1) << 7) | 0x40 };
		u8 data[4];
		struct spi_transfer transfer = { .tx_buf = address, .len = sizeof(address) };
		struct spi_message message;
		int ret;

		put_unaligned_be32(value, data);
		ret = spi_bus_lock(spi->controller);
		if (ret)
			return ret;
		spi_message_init_with_transfers(&message, &transfer, 1);
		ret = spi_sync_locked(spi, &message);
		if (!ret) {
			if (bus->frame_gap_us)
				udelay(bus->frame_gap_us);
			transfer.tx_buf = data;
			spi_message_init_with_transfers(&message, &transfer, 1);
			ret = spi_sync_locked(spi, &message);
		}
		if (!ret && bus->frame_gap_us)
			udelay(bus->frame_gap_us);
		spi_bus_unlock(spi->controller);
		return ret;
	}

	{
		u8 data[8] = { reg >> 17, reg >> 9, reg >> 1, ((reg & 1) << 7) | 0x40 };

		put_unaligned_be32(value, data + 4);
		return spi_write(spi, data, sizeof(data));
	}
}

static const unsigned int zx201_probe_regs[] = {
	0x00000000U, 0x00000038U, 0x000a0000U, 0x000700e4U,
};

/*
 * Some ZX279201 companion revisions return a stable non-0x201d value from
 * ZX201_ID_REG. Validate the read path with repeated read-only probes before
 * allowing any register writes so an unresponsive bus still fails cleanly.
 */
static bool zx201_verify_read_path(struct regmap *regmap, unsigned int first_id)
{
	unsigned int i, id1 = 0, id2 = 0;

	if (regmap_read(regmap, ZX201_ID_REG, &id1) ||
	    regmap_read(regmap, ZX201_ID_REG, &id2))
		return false;
	if (first_id == id1 && id1 == id2 &&
	    ((first_id >> 16) == ZX201_ID || (first_id & 0xffffU) == ZX201_ID))
		return true;

	for (i = 0; i < ARRAY_SIZE(zx201_probe_regs); i++) {
		unsigned int v1 = 0, v2 = 0;

		if (regmap_read(regmap, zx201_probe_regs[i], &v1) ||
		    regmap_read(regmap, zx201_probe_regs[i], &v2))
			continue;
		if (v1 != 0 && v1 != U32_MAX && v1 == v2)
			return true;
	}

	return false;
}

static const struct regmap_config zx201_regmap_config = {
	.reg_bits = 25,
	.val_bits = 32,
	.max_register = 0x1ffffff,
	.reg_read = zx201_reg_read,
	.reg_write = zx201_reg_write,
	.cache_type = REGCACHE_NONE,
};

static int zx201_probe(struct spi_device *spi)
{
	struct zx201_bus *bus;
	struct regmap *regmap;
	unsigned int id;
	bool dt_miniolt, en_serdes, en_compat;
	int ret;

	bus = devm_kzalloc(&spi->dev, sizeof(*bus), GFP_KERNEL);
	if (!bus)
		return -ENOMEM;
	bus->spi = spi;
	bus->split_write = of_property_read_bool(spi->dev.of_node, "zte,split-write");
	of_property_read_u32(spi->dev.of_node, "zte,frame-gap-us", &bus->frame_gap_us);
	if (bus->frame_gap_us > 1000)
		bus->frame_gap_us = 1000;

	regmap = devm_regmap_init(&spi->dev, NULL, bus, &zx201_regmap_config);
	if (IS_ERR(regmap))
		return dev_err_probe(&spi->dev, PTR_ERR(regmap), "regmap setup failed\n");
	ret = regmap_read(regmap, ZX201_ID_REG, &id);
	if (ret)
		return dev_err_probe(&spi->dev, ret, "chip ID read failed\n");
	if ((id >> 16) != ZX201_ID) {
		if (!zx201_verify_read_path(regmap, id))
			return dev_err_probe(&spi->dev, -ENODEV,
					     "unexpected chip ID %08x\n", id);
		dev_info(&spi->dev,
			 "ZX279201 management interface, chip ID %08x (unrecognised ID, read-path verified)\n",
			 id);
	} else {
		dev_info(&spi->dev, "ZX279201 management interface, chip ID %08x\n", id);
	}

	ret = zx201_configure_rj45_phy(&spi->dev, zx201_get_rj45_phy_mode(&spi->dev));
	if (ret)
		return dev_err_probe(&spi->dev, ret, "RJ45 2.5G/GE PHY setup failed\n");
	ret = devm_add_action_or_reset(&spi->dev, zx201_disable_ports, regmap);
	if (ret)
		return ret;
	zx201_disable_ports(regmap);
	ret = zx201_configure_cpu_port(regmap);
	if (ret)
		return dev_err_probe(&spi->dev, ret, "XMAC0 innerport 10GBASE-R setup failed\n");
	ret = zx201_configure_rj45_port(regmap);
	if (ret)
		return dev_err_probe(&spi->dev, ret, "XMAC3 2500BASE-X setup failed\n");
	if (!regmap_read(regmap, ZX201_UNI_RX_STATUS, &id))
		dev_info(&spi->dev, "XMAC0 innerport 10GBASE-R and XMAC3 2500BASE-X configured, CPU CDR %s\n",
			 id & ZX201_UNI_CDR_LOCK ? "locked" : "unlocked");

	dt_miniolt = of_property_read_bool(spi->dev.of_node, "zte,miniolt-enable");
	en_serdes = miniolt_serdes >= 0 ? !!miniolt_serdes : dt_miniolt;
	en_compat = miniolt_compat >= 0 ? !!miniolt_compat : dt_miniolt;

	if (en_serdes) {
		ret = zx201_configure_pon(&spi->dev, regmap);
		if (ret)
			dev_warn(&spi->dev, "mini-OLT GPON SerDes setup failed: %d\n", ret);
		else
			dev_info(&spi->dev, "mini-OLT GPON SerDes PLL locked\n");
	}
	spi_set_drvdata(spi, regmap);
	ret = devm_device_add_group(&spi->dev, &zx201_status_group);
	if (ret)
		dev_warn(&spi->dev, "failed to expose companion status: %d\n", ret);
	if (en_compat) {
		ret = zx201_miniolt_register(&spi->dev, regmap);
		if (ret)
			dev_warn(&spi->dev, "failed to expose mini-OLT SPI ioctl ABI: %d\n", ret);
	}

	return 0;
}

static const struct of_device_id zx201_of_match[] = {
	{ .compatible = "zte,zx279201" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx201_of_match);
static const struct spi_device_id zx201_spi_ids[] = {
	{ "zx279201" },
	{ }
};
MODULE_DEVICE_TABLE(spi, zx201_spi_ids);
static struct spi_driver zx201_driver = {
	.driver = {
		.name = "zx279201",
		.of_match_table = zx201_of_match,
	},
	.probe = zx201_probe,
	.id_table = zx201_spi_ids,
};
module_spi_driver(zx201_driver);
MODULE_DESCRIPTION("ZTE ZX279201 companion management interface");
MODULE_AUTHOR("Enceka <enceka@yeah.net>");
MODULE_LICENSE("GPL");
