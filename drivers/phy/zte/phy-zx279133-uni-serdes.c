// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 internal Uni SerDes PHY.
 *
 * The SR1010 LAN CPU uplink uses XMAC0 work mode 5: Uni SerDes mode 1
 * (the vendor 10G Ethernet profile) followed by XPCS0 USXGMII mode 0.
 * This provider owns only the internal Uni SerDes block; XMAC0/XPCS0 and
 * the RTL8372N switch are separate consumers.
 */

#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/phy.h>
#include <linux/phy/phy.h>
#include <linux/platform_device.h>
#include <linux/reset.h>

#define ZX279133_UNI_SERDES_PROFILE_WORDS	49
#define ZX279133_UNI_SERDES_MODE_CTRL		0x54
#define ZX279133_UNI_SERDES_ENABLE		BIT(0)
#define ZX279133_UNI_SERDES_SC_PLL_STATUS	0xcc
#define ZX279133_UNI_SERDES_SC_PLL_LOCK		GENMASK(2, 0)
#define ZX279133_UNI_SERDES_PLL_STATUS		0xd0
#define ZX279133_UNI_SERDES_PLL_LOCK		BIT(0)
#define ZX279133_UNI_SERDES_RX_STATUS		0xe4
#define ZX279133_UNI_SERDES_RX_LOS		BIT(0)
#define ZX279133_UNI_SERDES_CDR_LOCK		BIT(1)
#define ZX279133_UNI_SERDES_POLL_US		2000
#define ZX279133_UNI_SERDES_TIMEOUT_US		2000000
#define ZX279133_UNI_SERDES_CDR_WAIT_US		50000
#define ZX279133_UNI_RESET_PHASE_US		4300

#define ZX279132_UNI_SERDES_PROFILE_WORDS	27
#define ZX279132_UNI_SERDES_LANE_STRIDE		0x200
#define ZX279132_UNI_SERDES_CFG0		0x00
#define ZX279132_UNI_SERDES_CFG0_EN		BIT(12)
#define ZX279132_UNI_SERDES_LANE1_REG58_VAL	0x08b80050U
#define ZX279132_UNI_SERDES_RX_STATUS		0x6c
#define ZX279132_UNI_SERDES_READY_MASK		(BIT(2) | BIT(0))
#define ZX279132_UNI_SERDES_PLL_STATUS		0x94
#define ZX279132_UNI_SERDES_PLL_LOCK		BIT(23)
#define ZX279132_UNI_SERDES_LANE_CTRL		0x400
#define ZX279132_UNI_SERDES_LANE0_RX_EN		BIT(8)
#define ZX279132_UNI_SERDES_LANE0_TX_EN		BIT(9)
#define ZX279132_UNI_SERDES_LANE0_EN_MASK	GENMASK(9, 8)
#define ZX279132_UNI_SERDES_LANE1_RX_EN		BIT(6)
#define ZX279132_UNI_SERDES_LANE1_TX_EN		BIT(7)
#define ZX279132_UNI_SERDES_LANE1_EN_MASK	GENMASK(7, 6)
#define ZX279132_UNI_SERDES_STEP_US		1000
#define ZX279132_UNI_SERDES_CDR_WAIT_US		20000

struct zx279133_uni_serdes {
	struct device *dev;
	void __iomem *serdes;
	struct clk_bulk_data clocks[2];
	struct reset_control_bulk_data resets[2];
	struct phy *phy;
	/* Protects the powered state and clock/reset lifecycle. */
	struct mutex lock;
	phy_interface_t interface;
	u32 lane;
	bool is_zx279132;
	bool mode_changed;
	bool powered;
};

static inline u32 zx279132_uni_lane_off(const struct zx279133_uni_serdes *priv)
{
	return priv->lane ? ZX279132_UNI_SERDES_LANE_STRIDE : 0U;
}

static inline u32 zx279132_uni_tx_en(const struct zx279133_uni_serdes *priv)
{
	return priv->lane ? ZX279132_UNI_SERDES_LANE1_TX_EN :
			    ZX279132_UNI_SERDES_LANE0_TX_EN;
}

static inline u32 zx279132_uni_rx_en(const struct zx279133_uni_serdes *priv)
{
	return priv->lane ? ZX279132_UNI_SERDES_LANE1_RX_EN :
			    ZX279132_UNI_SERDES_LANE0_RX_EN;
}

static inline u32 zx279132_uni_en_mask(const struct zx279133_uni_serdes *priv)
{
	return priv->lane ? ZX279132_UNI_SERDES_LANE1_EN_MASK :
			    ZX279132_UNI_SERDES_LANE0_EN_MASK;
}

/* Vendor uni_mode_eth_10gbase_r_cfg(), used for Uni mode 1. */
static const u32 zx279133_uni_10g_profile[] = {
	0xe0000004, 0x50a840a3, 0x013e8687, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238020,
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

/*
 * ZX279133 UNI mode 5/6 (2500BASE-X / HSGMII), recovered from
 * uni_mode_eth_2p5gbase_x_cfg() in np_133.ko.
 */
static const u32 zx279133_uni_2500_profile[] = {
	0xe0000004, 0x4fa8c0a2, 0x013e8604, 0x1f51c8f3,
	0x00000044, 0x00194000, 0x0b080000, 0x00238220,
	0x80000100, 0x00050000, 0x0c633830, 0x00000000,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x00000000, 0x04005b6a, 0x60002220,
	0x34000003, 0x00000408, 0x00000080, 0x00000000,
	0x200574a8, 0x00649052, 0x01000000, 0x40007700,
	0xa9004000, 0x01108002, 0x000000da, 0x800000c8,
	0x10371037, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x802dc000, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

/*
 * ZX279133 UNI mode 7/8 (1G SGMII / 1000BASE-X), recovered from
 * uni_mode_eth_1gbase_x_cfg() at offset 0x9574 in SG351 np_133.ko.
 */
static const u32 zx279133_uni_sgmii_profile[] = {
	0xe0000004, 0x4fa840a3, 0x013e860f, 0x0210c073,
	0x00000048, 0x00000000, 0x0b016100, 0x00238620,
	0x80000000, 0x00050000, 0x0c633830, 0x00000007,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0xc5a85100, 0x00000000, 0x01045b2a, 0x66002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x00648091, 0x01000000, 0x00003700,
	0xa9004000, 0x10640002, 0x000000da, 0xf20000c8,
	0x10371037, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x8000c000, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

/*
 * ZX279132 Uni-SerDes0 27-word profiles (offsets 0x00..0x68), recovered from
 * plat_132.ko:uni_serdes0_mode_set @ 0x7260 & uni_serdes_init @ 0x82b4.
 */
static const u32 zx279132_uni_10g_profile[] = {
	0x04b3d002, 0x05768004, 0x21520ae6, 0x047ba080,
	0x0000000f, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x0c010000, 0x00a07020, 0x24000220,
	0x00600000, 0x00000000, 0x00200000, 0x00000000,
	0x00000000, 0x18000000, 0x00000020, 0x00000000,
	0x00800800, 0x50118142, 0x28b80050, 0x00000000,
	0x0108c800, 0x00000000, 0x0002e066,
};

static const u32 zx279132_uni_2500_profile[] = {
	0x04b25002, 0x05368003, 0x213a0b66, 0x047ba080,
	0x0000000f, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x0c010000, 0x00a07020, 0x00000220,
	0x00600000, 0x00842108, 0x00000000, 0x00000000,
	0x00000000, 0x08000000, 0x00000030, 0x00000000,
	0x00800e00, 0x40000142, 0x28b80050, 0x00000000,
	0x00a0c800, 0x00000000, 0x0000e066,
};

static const u32 zx279132_uni_sgmii_profile[] = {
	0x04b11002, 0x05168003, 0x212a0b66, 0x047ba080,
	0x0000000f, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x0c010000, 0x00a07020, 0x00000220,
	0x00600000, 0x00842108, 0x00000000, 0x00000000,
	0x00000000, 0x08000000, 0x00000030, 0x00000000,
	0x00800e00, 0x40000142, 0x28b80050, 0x00000000,
	0x0080c800, 0x00000000, 0x0000e066,
};

static_assert(ARRAY_SIZE(zx279133_uni_2500_profile) ==
	      ZX279133_UNI_SERDES_PROFILE_WORDS);
static_assert(ARRAY_SIZE(zx279133_uni_sgmii_profile) ==
	      ZX279133_UNI_SERDES_PROFILE_WORDS);
static_assert(ARRAY_SIZE(zx279133_uni_10g_profile) ==
	      ZX279133_UNI_SERDES_PROFILE_WORDS);
static_assert(ARRAY_SIZE(zx279132_uni_2500_profile) ==
	      ZX279132_UNI_SERDES_PROFILE_WORDS);
static_assert(ARRAY_SIZE(zx279132_uni_sgmii_profile) ==
	      ZX279132_UNI_SERDES_PROFILE_WORDS);
static_assert(ARRAY_SIZE(zx279132_uni_10g_profile) ==
	      ZX279132_UNI_SERDES_PROFILE_WORDS);

static int zx279133_uni_serdes_reset_pulse(struct zx279133_uni_serdes *priv)
{
	int ret;

	ret = reset_control_bulk_assert(ARRAY_SIZE(priv->resets), priv->resets);
	if (ret)
		return ret;
	usleep_range(ZX279133_UNI_RESET_PHASE_US,
		     ZX279133_UNI_RESET_PHASE_US + 500);

	ret = reset_control_bulk_deassert(ARRAY_SIZE(priv->resets), priv->resets);
	if (ret)
		return ret;
	usleep_range(ZX279133_UNI_RESET_PHASE_US,
		     ZX279133_UNI_RESET_PHASE_US + 500);

	return 0;
}

static void zx279133_uni_serdes_disable_hw(struct zx279133_uni_serdes *priv)
{
	if (priv->is_zx279132) {
		u32 lane_off = zx279132_uni_lane_off(priv);

		writel(readl(priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL) &
		       ~zx279132_uni_en_mask(priv),
		       priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		writel(readl(priv->serdes + lane_off + ZX279132_UNI_SERDES_CFG0) &
		       ~ZX279132_UNI_SERDES_CFG0_EN,
		       priv->serdes + lane_off + ZX279132_UNI_SERDES_CFG0);
	} else {
		writel(readl(priv->serdes + ZX279133_UNI_SERDES_MODE_CTRL) &
		       ~ZX279133_UNI_SERDES_ENABLE,
		       priv->serdes + ZX279133_UNI_SERDES_MODE_CTRL);
	}
}

static void zx279133_uni_serdes_write_profile(struct zx279133_uni_serdes *priv)
{
	const u32 *profile;
	unsigned int count;
	unsigned int i;
	u32 base_off = priv->is_zx279132 ? zx279132_uni_lane_off(priv) : 0U;

	if (priv->is_zx279132) {
		count = ZX279132_UNI_SERDES_PROFILE_WORDS;
		switch (priv->interface) {
		case PHY_INTERFACE_MODE_2500BASEX:
			profile = zx279132_uni_2500_profile;
			break;
		case PHY_INTERFACE_MODE_SGMII:
		case PHY_INTERFACE_MODE_1000BASEX:
			profile = zx279132_uni_sgmii_profile;
			break;
		default:
			profile = zx279132_uni_10g_profile;
			break;
		}
	} else {
		count = ZX279133_UNI_SERDES_PROFILE_WORDS;
		switch (priv->interface) {
		case PHY_INTERFACE_MODE_2500BASEX:
			profile = zx279133_uni_2500_profile;
			break;
		case PHY_INTERFACE_MODE_SGMII:
		case PHY_INTERFACE_MODE_1000BASEX:
			profile = zx279133_uni_sgmii_profile;
			break;
		default:
			profile = zx279133_uni_10g_profile;
			break;
		}
	}

	for (i = 0; i < count; i++) {
		u32 val = profile[i];

		/* Preserve factory analog calibration word (+0x228) on ZX279132. */
		if (priv->is_zx279132 && i == 10)
			continue;

		/*
		 * OEM plat_132.ko:uni_serdes1_mode_set() keeps offset +0x258
		 * at 0x08b80050 (whereas uni_serdes_init(0) overrides +0x58 to
		 * 0x28b80050 for lane 0).
		 */
		if (priv->is_zx279132 && priv->lane == 1 && i == 22)
			val = ZX279132_UNI_SERDES_LANE1_REG58_VAL;
		else if (!priv->is_zx279132 && i == 6 &&
			 priv->interface == PHY_INTERFACE_MODE_10GBASER)
			val = 0x0b016000;
		writel(val, priv->serdes + base_off + i * 4);
	}
}

static int zx279133_uni_serdes_set_mode(struct phy *phy, enum phy_mode mode,
					int submode)
{
	struct zx279133_uni_serdes *priv = phy_get_drvdata(phy);

	if (mode != PHY_MODE_ETHERNET)
		return -EOPNOTSUPP;

	if (submode != PHY_INTERFACE_MODE_USXGMII &&
	    submode != PHY_INTERFACE_MODE_10GBASER &&
	    submode != PHY_INTERFACE_MODE_2500BASEX &&
	    submode != PHY_INTERFACE_MODE_SGMII &&
	    submode != PHY_INTERFACE_MODE_1000BASEX)
		return -EOPNOTSUPP;

	mutex_lock(&priv->lock);
	if (priv->interface != submode) {
		priv->interface = submode;
		priv->mode_changed = true;
	}
	mutex_unlock(&priv->lock);

	return 0;
}

static int zx279133_uni_serdes_power_on(struct phy *phy)
{
	struct zx279133_uni_serdes *priv = phy_get_drvdata(phy);
	u32 pll_reg, pll_mask, status;
	int ret;

	mutex_lock(&priv->lock);
	if (priv->powered && !priv->mode_changed) {
		ret = 0;
		goto out_unlock;
	}

	if (!priv->powered) {
		ret = clk_bulk_prepare_enable(ARRAY_SIZE(priv->clocks),
					      priv->clocks);
		if (ret)
			goto out_unlock;
	} else {
		zx279133_uni_serdes_disable_hw(priv);
	}

	/*
	 * On ZX279132, local_reset (0x10e10070) BIT(5) must remain 0; pulsing
	 * both RX/TX local_reset bits breaks lane 1 PLL lock on G7615 V1.
	 */
	if (!priv->is_zx279132) {
		ret = zx279133_uni_serdes_reset_pulse(priv);
		if (ret)
			goto err_disable_clocks;
	}

	if (priv->is_zx279132) {
		u32 lane_off = zx279132_uni_lane_off(priv);

		status = readl(priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		writel(status & ~zx279132_uni_en_mask(priv),
		       priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		usleep_range(ZX279132_UNI_SERDES_STEP_US,
			     ZX279132_UNI_SERDES_STEP_US + 200);

		zx279133_uni_serdes_write_profile(priv);

		status = readl(priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		writel(status | zx279132_uni_tx_en(priv),
		       priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		usleep_range(ZX279132_UNI_SERDES_STEP_US,
			     ZX279132_UNI_SERDES_STEP_US + 200);

		status = readl(priv->serdes + lane_off + ZX279132_UNI_SERDES_CFG0);
		writel(status | ZX279132_UNI_SERDES_CFG0_EN,
		       priv->serdes + lane_off + ZX279132_UNI_SERDES_CFG0);
		usleep_range(ZX279132_UNI_SERDES_STEP_US,
			     ZX279132_UNI_SERDES_STEP_US + 200);

		status = readl(priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		writel(status | zx279132_uni_rx_en(priv),
		       priv->serdes + ZX279132_UNI_SERDES_LANE_CTRL);
		usleep_range(ZX279132_UNI_SERDES_STEP_US,
			     ZX279132_UNI_SERDES_STEP_US + 200);

		pll_reg = lane_off + ZX279132_UNI_SERDES_PLL_STATUS;
		pll_mask = ZX279132_UNI_SERDES_PLL_LOCK;
		ret = readl_poll_timeout(priv->serdes + pll_reg,
					 status, (status & pll_mask) == pll_mask,
					 ZX279133_UNI_SERDES_POLL_US,
					 ZX279133_UNI_SERDES_TIMEOUT_US);
		if (ret)
			goto err_disable_clocks;

		/*
		 * External C45 PHYs (e.g. RTL8221B) bring up their host-side
		 * SerDes TX after phylink powers on the MAC SerDes, so poll RX
		 * CDR ready briefly without aborting probe, matching OEM
		 * plat_132.ko:uni_serdes_init @ 0x8398..0x83bc / 0x8474..0x8484.
		 */
		readl_poll_timeout(priv->serdes + lane_off +
				   ZX279132_UNI_SERDES_RX_STATUS,
				   status,
				   (status & ZX279132_UNI_SERDES_READY_MASK) ==
				   ZX279132_UNI_SERDES_READY_MASK,
				   1000, ZX279132_UNI_SERDES_CDR_WAIT_US);
	} else {
		zx279133_uni_serdes_write_profile(priv);
		status = readl(priv->serdes + ZX279133_UNI_SERDES_MODE_CTRL);
		writel(status | ZX279133_UNI_SERDES_ENABLE,
		       priv->serdes + ZX279133_UNI_SERDES_MODE_CTRL);

		if (priv->interface == PHY_INTERFACE_MODE_2500BASEX) {
			pll_reg = ZX279133_UNI_SERDES_SC_PLL_STATUS;
			pll_mask = ZX279133_UNI_SERDES_SC_PLL_LOCK;
		} else {
			pll_reg = ZX279133_UNI_SERDES_PLL_STATUS;
			pll_mask = ZX279133_UNI_SERDES_PLL_LOCK;
		}
		ret = readl_poll_timeout(priv->serdes + pll_reg,
					 status, (status & pll_mask) == pll_mask,
					 ZX279133_UNI_SERDES_POLL_US,
					 ZX279133_UNI_SERDES_TIMEOUT_US);
		if (ret)
			goto err_disable_clocks;

		/*
		 * External multi-rate PHYs (e.g. RTL8221B / GPY211C) may still
		 * transmit SGMII 1.25G when the MAC brings up Uni SerDes in
		 * initial 2500BASE-X mode before phylink switches interfaces,
		 * keeping RX_LOS=0 while CDR cannot lock at the mismatched rate.
		 * Poll CDR briefly and warn without powering down the SerDes,
		 * matching OEM plat_132.ko:uni_serdes_init @ 0x98b0..0x9904.
		 */
		status = readl(priv->serdes + ZX279133_UNI_SERDES_RX_STATUS);
		if (!(status & ZX279133_UNI_SERDES_RX_LOS)) {
			ret = readl_poll_timeout(
				priv->serdes + ZX279133_UNI_SERDES_RX_STATUS,
				status,
				status & ZX279133_UNI_SERDES_CDR_LOCK,
				ZX279133_UNI_SERDES_POLL_US,
				ZX279133_UNI_SERDES_CDR_WAIT_US);
			if (ret)
				dev_warn(priv->dev,
					 "Uni SerDes %s CDR not yet locked (rx_status=%#x); deferring to peer rate switch\n",
					 phy_modes(priv->interface), status);
		}
	}

	if (priv->is_zx279132)
		dev_info(priv->dev,
			 "Uni SerDes lane %u %s profile ready, status %#x/%#x\n",
			 priv->lane, phy_modes(priv->interface),
			 readl(priv->serdes + pll_reg),
			 readl(priv->serdes + zx279132_uni_lane_off(priv) +
			       ZX279132_UNI_SERDES_RX_STATUS));
	else
		dev_info(priv->dev, "Uni SerDes %s profile ready, status %#x/%#x\n",
			 phy_modes(priv->interface),
			 readl(priv->serdes + pll_reg),
			 readl(priv->serdes + ZX279133_UNI_SERDES_RX_STATUS));
	priv->powered = true;
	priv->mode_changed = false;
	ret = 0;
	goto out_unlock;

err_disable_clocks:
	zx279133_uni_serdes_disable_hw(priv);
	clk_bulk_disable_unprepare(ARRAY_SIZE(priv->clocks), priv->clocks);
	priv->powered = false;
out_unlock:
	mutex_unlock(&priv->lock);
	return ret;
}

static int zx279133_uni_serdes_power_off(struct phy *phy)
{
	struct zx279133_uni_serdes *priv = phy_get_drvdata(phy);

	mutex_lock(&priv->lock);
	if (priv->powered) {
		zx279133_uni_serdes_disable_hw(priv);
		clk_bulk_disable_unprepare(ARRAY_SIZE(priv->clocks), priv->clocks);
		priv->powered = false;
	}
	mutex_unlock(&priv->lock);

	return 0;
}

static const struct phy_ops zx279133_uni_serdes_ops = {
	.set_mode = zx279133_uni_serdes_set_mode,
	.power_on = zx279133_uni_serdes_power_on,
	.power_off = zx279133_uni_serdes_power_off,
	.owner = THIS_MODULE,
};

static void zx279133_uni_serdes_cleanup(void *data)
{
	struct zx279133_uni_serdes *priv = data;

	if (priv->phy)
		zx279133_uni_serdes_power_off(priv->phy);
}

static int zx279133_uni_serdes_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct zx279133_uni_serdes *priv;
	struct phy_provider *provider;
	struct phy *phy;
	int ret;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->dev = dev;
	priv->is_zx279132 = of_device_is_compatible(dev->of_node,
						     "zte,zx279132-uni-serdes");
	if (priv->is_zx279132) {
		of_property_read_u32(dev->of_node, "zte,serdes-lane",
				     &priv->lane);
		if (priv->lane > 1)
			return dev_err_probe(dev, -EINVAL,
					     "unsupported ZX279132 Uni SerDes lane %u\n",
					     priv->lane);
	}
	mutex_init(&priv->lock);
	priv->serdes = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(priv->serdes))
		return PTR_ERR(priv->serdes);

	priv->clocks[0].id = "pclk";
	priv->clocks[1].id = "ref50m";
	ret = devm_clk_bulk_get(dev, ARRAY_SIZE(priv->clocks), priv->clocks);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get Uni SerDes clocks\n");

	priv->resets[0].id = "rx";
	priv->resets[1].id = "tx";
	ret = devm_reset_control_bulk_get_exclusive(dev,
						    ARRAY_SIZE(priv->resets),
						    priv->resets);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get Uni SerDes resets\n");

	phy = devm_phy_create(dev, NULL, &zx279133_uni_serdes_ops);
	if (IS_ERR(phy))
		return dev_err_probe(dev, PTR_ERR(phy), "failed to create PHY\n");

	phy_set_drvdata(phy, priv);
	priv->phy = phy;
	platform_set_drvdata(pdev, priv);

	ret = devm_add_action_or_reset(dev, zx279133_uni_serdes_cleanup, priv);
	if (ret)
		return ret;

	provider = devm_of_phy_provider_register(dev, of_phy_simple_xlate);
	return PTR_ERR_OR_ZERO(provider);
}

static const struct of_device_id zx279133_uni_serdes_of_match[] = {
	{ .compatible = "zte,zx279132-uni-serdes" },
	{ .compatible = "zte,zx279133-uni-serdes" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx279133_uni_serdes_of_match);

static struct platform_driver zx279133_uni_serdes_driver = {
	.probe = zx279133_uni_serdes_probe,
	.driver = {
		.name = "zx279133-uni-serdes",
		.of_match_table = zx279133_uni_serdes_of_match,
	},
};
module_platform_driver(zx279133_uni_serdes_driver);

MODULE_DESCRIPTION("ZTE ZX279133 internal Uni SerDes PHY");
MODULE_LICENSE("GPL");
