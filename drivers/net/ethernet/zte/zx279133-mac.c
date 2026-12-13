// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/mdio.h>
#include <linux/mii.h>
#include <linux/pcs/pcs-xpcs.h>
#include <linux/phy.h>
#include <linux/phy/phy.h>
#include <linux/phylink.h>

#include "zx279133.h"

static inline u32 zx279133_xmac_base(struct zx279133_eth *eth)
{
	return eth->primary_xmac_index == 0 ? ZX279133_XMAC0_BASE :
					      ZX279133_XMAC1_BASE;
}

static inline u32 zx279133_xmac_reset_mask(struct zx279133_eth *eth)
{
	return eth->primary_xmac_index == 0 ? BIT(10) : BIT(11);
}

static inline u32 zx279133_xmac_sopc_ready_reg(struct zx279133_eth *eth)
{
	return eth->primary_xmac_index == 0 ? 0x342a4 : 0x342a8;
}

static inline u32 zx279133_xmac_sopc_send_reg(struct zx279133_eth *eth)
{
	return eth->primary_xmac_index == 0 ? 0x342c0 : 0x342c4;
}

static inline u32 zx279133_xmac_sopc_duplex_mask(struct zx279133_eth *eth)
{
	return eth->primary_xmac_index == 0 ? BIT(4) : BIT(5);
}

static struct phylink_pcs *
zx279133_mac_select_pcs(struct phylink_config *config,
			phy_interface_t interface)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);

	if (interface != PHY_INTERFACE_MODE_10GBASER &&
	    interface != PHY_INTERFACE_MODE_2500BASEX &&
	    interface != PHY_INTERFACE_MODE_SGMII)
		return ERR_PTR(-EOPNOTSUPP);

	return xpcs_to_phylink_pcs(eth->xpcs);
}

void zx279133_xmac_set_enabled(struct zx279133_eth *eth, bool enabled)
{
	void __iomem *xmac = eth->base + zx279133_xmac_base(eth);
	u32 value;

	value = readl(xmac + ZX279133_XMAC_RX_CTRL);
	writel(enabled ? value | ZX279133_XMAC_ENABLE :
			 value & ~ZX279133_XMAC_ENABLE,
	       xmac + ZX279133_XMAC_RX_CTRL);

	value = readl(xmac + ZX279133_XMAC_TX_CTRL);
	writel(enabled ? value | ZX279133_XMAC_ENABLE :
			 value & ~ZX279133_XMAC_ENABLE,
	       xmac + ZX279133_XMAC_TX_CTRL);
}

/*
 * Vendor-Linux XPCS SGMII bring-up for ZX279133, recovered from
 * xpcs_1g_mode_conf() and xpcs_auto_negotiation_conf_in_sgmii_mode() in
 * plat_132.ko. The generic dw-xpcs C37 SGMII programming alone does not
 * complete AN on this SoC: the PCS-type, XAUI, speed-select, low-power/
 * PSEQ, and SR-MII speed/duplex writes are required. The vendor's initial
 * mode-3 path leaves the link timer and CL37 override at their reset values.
 * C45 registers are accessed through the XPCS MDIO device.
 */
#define ZX279133_XPCS_VR_MII_DIG_CTRL1	0x8000
#define ZX279133_XPCS_VR_MII_AN_CTRL	0x8001
#define ZX279133_XPCS_VR_MII_AN_INTR_STS 0x8002
#define ZX279133_XPCS_VR_MII_LINK_TIMER	0x800a
#define ZX279133_XPCS_VR_XS_PCS_DIG_CTRL1 0x8000
#define ZX279133_XPCS_VR_XS_PCS_XAUI_CTRL 0x8004
#define ZX279133_XPCS_VR_XS_PCS_DIG_STS	0x8010
#define ZX279133_XPCS_MAC_AUTO_SW	BIT(9)
#define ZX279133_XPCS_CL37_TMR_OVR	BIT(3)
#define ZX279133_XPCS_2G5_EN		BIT(2)
#define ZX279133_XPCS_AN_INTR_EN	BIT(0)
#define ZX279133_XPCS_SGMII_LINK_STS	BIT(4)
#define ZX279133_XPCS_PCS_MODE_MASK	GENMASK(2, 1)
#define ZX279133_XPCS_LOW_POWER		BIT(11)
#define ZX279133_XPCS_SPEED_SEL		BIT(13)
#define ZX279133_XPCS_SR_MII_SPEED_MASK (BIT(13) | BIT(6) | BIT(5))
#define ZX279133_XPCS_DUPLEX		BIT(8)
#define ZX279133_XPCS_LINK_TIMER_VALUE	1953
#define ZX279133_XPCS_PSEQ_MASK		GENMASK(4, 2)
#define ZX279133_XPCS_PSEQ_IDLE		0x4

/*
 * Use the dw-xpcs platform MDIO device. Earlier bring-up used the external
 * ZX279133 MDIO controller by mistake; those C45 writes never reached the
 * 0x1b000000 window. mdiodev_c45_* hits pcs-xpcs-plat's direct MMIO path.
 */
static int zx279133_xpcs_read(struct zx279133_eth *eth, int devad, int reg)
{
	return mdiodev_c45_read(eth->xpcs_mdiodev, devad, reg);
}

static int zx279133_xpcs_write(struct zx279133_eth *eth, int devad, int reg,
			       u16 val)
{
	return mdiodev_c45_write(eth->xpcs_mdiodev, devad, reg, val);
}

static int zx279133_xpcs_modify(struct zx279133_eth *eth, int devad, int reg,
				u16 mask, u16 set)
{
	return mdiodev_c45_modify(eth->xpcs_mdiodev, devad, reg, mask, set);
}

static int zx279133_xpcs_init(struct zx279133_eth *eth)
{
	int val;
	int ret;

	ret = read_poll_timeout(zx279133_xpcs_read, val,
				val < 0 || !(val & BIT(15)), 859, 859 * 400,
				false, eth, MDIO_MMD_PCS, MII_BMCR);
	if (ret)
		return ret;
	if (val < 0)
		return val;

	ret = read_poll_timeout(zx279133_xpcs_read, val,
				val < 0 || !(val & BIT(15)), 859, 859 * 400,
				false, eth, MDIO_MMD_VEND2, MII_BMCR);
	if (ret)
		return ret;
	if (val < 0)
		return val;

	return zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				      ZX279133_XPCS_VR_MII_AN_CTRL,
				      BIT(3) | BIT(8), 0);
}

static int zx279133_xpcs_apply_sgmii_vend2(struct zx279133_eth *eth,
					   int speed, int duplex,
					   bool sgmii_an)
{
	u32 an_ctrl = ZX279133_XPCS_SGMII_LINK_STS |
		      FIELD_PREP(ZX279133_XPCS_PCS_MODE_MASK, 2);
	u32 dig_ctrl1 = 0x2000;
	u32 bmcr = 0;
	int ret;

	switch (speed) {
	case SPEED_1000:
		bmcr |= BMCR_SPEED1000;
		break;
	case SPEED_100:
		bmcr |= BMCR_SPEED100;
		break;
	case SPEED_10:
		break;
	default:
		return -EOPNOTSUPP;
	}

	if (duplex != DUPLEX_HALF)
		bmcr |= BMCR_FULLDPLX;
	if (sgmii_an) {
		an_ctrl |= ZX279133_XPCS_AN_INTR_EN;
		dig_ctrl1 |= ZX279133_XPCS_MAC_AUTO_SW;
		bmcr |= BMCR_ANENABLE;
	}

	ret = zx279133_xpcs_write(eth, MDIO_MMD_VEND2,
				  ZX279133_XPCS_VR_MII_AN_CTRL, an_ctrl);
	if (ret)
		return ret;

	ret = zx279133_xpcs_write(eth, MDIO_MMD_VEND2,
				  ZX279133_XPCS_VR_MII_DIG_CTRL1, dig_ctrl1);
	if (ret)
		return ret;

	return zx279133_xpcs_write(eth, MDIO_MMD_VEND2, MII_BMCR, bmcr);
}

static int zx279133_xpcs_sgmii_quirk(struct zx279133_eth *eth)
{
	int val;
	int ret;

	ret = zx279133_xpcs_init(eth);
	if (ret)
		return ret;

	/* xpcs_exit_sgmii_mode(): clear any previous mode state. */
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2, MII_BMCR,
				   BMCR_ANENABLE, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_AN_CTRL,
				  ZX279133_XPCS_AN_INTR_EN |
				  ZX279133_XPCS_SGMII_LINK_STS, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_DIG_CTRL1,
				  ZX279133_XPCS_MAC_AUTO_SW |
				  ZX279133_XPCS_2G5_EN, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS,
				   ZX279133_XPCS_VR_XS_PCS_DIG_CTRL1,
				  ZX279133_XPCS_2G5_EN, 0);
	if (ret)
		return ret;

	/* xpcs_1g_mode_conf(xmac, speed=3, duplex=1, pcs_mode=2). */
	ret = zx279133_xpcs_write(eth, MDIO_MMD_PCS, 7, 1);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS,
				   ZX279133_XPCS_VR_XS_PCS_XAUI_CTRL,
				  BIT(0), 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PMAPMD, MII_BMCR,
				   ZX279133_XPCS_SPEED_SEL, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS, MII_BMCR,
				   ZX279133_XPCS_SPEED_SEL, 0);
	if (ret)
		return ret;
	/* SGMII SerDes stays 1.25G; 10/100/1000 are in-band. Vendor
	 * xpcs_sgmii_mode_conf() always programs SR-MII speed 3 / full.
	 */
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2, MII_BMCR,
				   ZX279133_XPCS_SR_MII_SPEED_MASK, BIT(6));
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2, MII_BMCR,
				   ZX279133_XPCS_DUPLEX, ZX279133_XPCS_DUPLEX);
	if (ret)
		return ret;
	/*
	 * After a 2500BASE-X -> SGMII switch, phylink's xpcs_pre_config()
	 * issues xpcs_soft_reset(VEND2 BMCR_RESET). Wait briefly for PSEQ
	 * to settle at Power_Good (4) before pulsing PCS LOW_POWER so the
	 * PSEQ != 4 poll cannot exit on iteration 0 with a 0 us pulse, and
	 * wait for Power_Good (4) again after deasserting LOW_POWER.
	 */
	read_poll_timeout(zx279133_xpcs_read, val,
			  val < 0 ||
			  FIELD_GET(ZX279133_XPCS_PSEQ_MASK, val) ==
			  ZX279133_XPCS_PSEQ_IDLE,
			  859, 20000, false, eth, MDIO_MMD_PCS,
			  ZX279133_XPCS_VR_XS_PCS_DIG_STS);
	if (val < 0)
		return val;

	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS, MII_BMCR,
				   ZX279133_XPCS_LOW_POWER,
				   ZX279133_XPCS_LOW_POWER);
	if (ret)
		return ret;

	ret = read_poll_timeout(zx279133_xpcs_read, val,
				val < 0 ||
				FIELD_GET(ZX279133_XPCS_PSEQ_MASK, val) !=
				ZX279133_XPCS_PSEQ_IDLE,
				859, 859 * 400, true, eth, MDIO_MMD_PCS,
				ZX279133_XPCS_VR_XS_PCS_DIG_STS);
	if (ret)
		return ret;
	if (val < 0)
		return val;

	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS, MII_BMCR,
				   ZX279133_XPCS_LOW_POWER, 0);
	if (ret)
		return ret;

	read_poll_timeout(zx279133_xpcs_read, val,
			  val < 0 ||
			  FIELD_GET(ZX279133_XPCS_PSEQ_MASK, val) ==
			  ZX279133_XPCS_PSEQ_IDLE,
			  859, 50000, false, eth, MDIO_MMD_PCS,
			  ZX279133_XPCS_VR_XS_PCS_DIG_STS);
	if (val < 0)
		return val;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_AN_CTRL,
				  ZX279133_XPCS_PCS_MODE_MASK,
				  FIELD_PREP(ZX279133_XPCS_PCS_MODE_MASK, 2));
	if (ret)
		return ret;

	/*
	 * xmac_init_by_work_mode(3) calls xmac_sgmii_conf(..., auto=0).
	 * After 2.5GBASE-X, ANENABLE will not stick; use the vendor
	 * AN-disabled path: PCS mode 2 + SGMII_LINK_STS, no MAC_AUTO_SW.
	 */
	ret = zx279133_xpcs_write(eth, MDIO_MMD_VEND2,
				  ZX279133_XPCS_VR_MII_AN_CTRL,
				 ZX279133_XPCS_SGMII_LINK_STS |
				 FIELD_PREP(ZX279133_XPCS_PCS_MODE_MASK, 2));
	if (ret)
		return ret;
	ret = zx279133_xpcs_write(eth, MDIO_MMD_VEND2,
				  ZX279133_XPCS_VR_MII_DIG_CTRL1, 0x2000);
	if (ret)
		return ret;

	return zx279133_xpcs_write(eth, MDIO_MMD_VEND2, MII_BMCR,
				     BMCR_SPEED1000 | BMCR_FULLDPLX);
}

static int zx279133_xpcs_2500basex_quirk(struct zx279133_eth *eth)
{
	int val;
	int ret;

	ret = zx279133_xpcs_init(eth);
	if (ret)
		return ret;

	/*
	 * Vendor xpcs_prepare_for_switch_mode() -> xpcs_exit_sgmii_mode():
	 * clear any previous SGMII or xpcs_config_2500basex() 2G5_EN state
	 * before programming PCS type 0xe and pulsing PMA low power.
	 */
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2, MII_BMCR,
				   BMCR_ANENABLE, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_AN_CTRL,
				   ZX279133_XPCS_AN_INTR_EN |
				   ZX279133_XPCS_SGMII_LINK_STS, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_DIG_CTRL1,
				   ZX279133_XPCS_MAC_AUTO_SW |
				   ZX279133_XPCS_2G5_EN, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PCS,
				   ZX279133_XPCS_VR_XS_PCS_DIG_CTRL1,
				   ZX279133_XPCS_2G5_EN, 0);
	if (ret)
		return ret;

	/*
	 * Vendor xpcs_2p5gbase_x_conf(): program PCS type 0xe and pulse
	 * PMA low power. The fixed VEND2 image is the live vendor-Linux
	 * 2.5G state after the mode-3-to-mode-4 transition.
	 */
	ret = zx279133_xpcs_write(eth, MDIO_MMD_PCS, 7, 0x0e);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PMAPMD, MII_BMCR,
				   ZX279133_XPCS_SPEED_SEL, 0);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PMAPMD, MII_BMCR,
				   ZX279133_XPCS_LOW_POWER,
				   ZX279133_XPCS_LOW_POWER);
	if (ret)
		return ret;
	usleep_range(859, 959);
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_PMAPMD, MII_BMCR,
				   ZX279133_XPCS_LOW_POWER, 0);
	if (ret)
		return ret;

	read_poll_timeout(zx279133_xpcs_read, val,
			  val < 0 ||
			  FIELD_GET(ZX279133_XPCS_PSEQ_MASK, val) ==
			  ZX279133_XPCS_PSEQ_IDLE,
			  859, 20000, false, eth, MDIO_MMD_PCS,
			  ZX279133_XPCS_VR_XS_PCS_DIG_STS);
	if (val < 0)
		return val;

	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2, MII_BMCR,
				   BMCR_ANENABLE | BMCR_SPEED1000 | BMCR_SPEED100 |
				   BMCR_FULLDPLX,
				   BMCR_SPEED1000 | BMCR_FULLDPLX);
	if (ret)
		return ret;
	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_DIG_CTRL1,
				   ZX279133_XPCS_MAC_AUTO_SW |
				   ZX279133_XPCS_2G5_EN | BIT(13), BIT(13));
	if (ret)
		return ret;

	ret = zx279133_xpcs_modify(eth, MDIO_MMD_VEND2,
				   ZX279133_XPCS_VR_MII_AN_CTRL,
				   ZX279133_XPCS_AN_INTR_EN |
				   ZX279133_XPCS_SGMII_LINK_STS |
				   ZX279133_XPCS_PCS_MODE_MASK,
				   eth->is_zx279132 ? 0 :
				   FIELD_PREP(ZX279133_XPCS_PCS_MODE_MASK, 2));
	if (ret)
		return ret;

	/*
	 * Board instrumentation: the lane-fix findings for the 1G-class lane
	 * pinned the working/broken distinction to VEND2 BMCR BIT(12) (AN
	 * enable: the loader leaves 0x1140, the AN-disabled path here writes
	 * 0x0140 and the lane loses its code).  Whether BIT(12) matters for
	 * the 2.5GBASE-X PCS class is untested, so log the readback instead
	 * of changing the polarity blind.
	 */
	val = zx279133_xpcs_read(eth, MDIO_MMD_VEND2, MII_BMCR);
	if (val >= 0)
		dev_info(eth->dev,
			 "XPCS0 VEND2 BMCR after 2500basex quirk: 0x%04x\n",
			 (unsigned int)val);

	return 0;
}

int zx279133_xpcs_set_bypass(struct zx279133_eth *eth, bool enabled)
{
	int value;

	if (eth->is_zx279132)
		enabled = false;

	value = zx279133_xpcs_read(eth, MDIO_MMD_PCS, ZX279133_XPCS_BYPASS_REG);
	if (value < 0)
		return value;

	if (enabled)
		value |= ZX279133_XPCS_BYPASS_EN;
	else
		value &= ~ZX279133_XPCS_BYPASS_EN;

	return zx279133_xpcs_write(eth, MDIO_MMD_PCS,
				     ZX279133_XPCS_BYPASS_REG, value);
}

static int zx279133_mac_prepare(struct phylink_config *config,
				unsigned int mode, phy_interface_t interface)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);
	phy_interface_t previous;
	int restore_ret;
	int ret;

	if (!eth->hardware_prepared || eth->serdes_interface == interface)
		return 0;
	if (interface != PHY_INTERFACE_MODE_10GBASER &&
	    interface != PHY_INTERFACE_MODE_2500BASEX &&
	    interface != PHY_INTERFACE_MODE_SGMII)
		return -EOPNOTSUPP;

	previous = eth->serdes_interface;
	zx279133_xmac_set_enabled(eth, false);
	ret = phy_power_off(eth->serdes);
	if (ret) {
		dev_err(eth->dev, "failed to power off SerDes for %s: %d\n",
			phy_modes(interface), ret);
		return ret;
	}
	eth->serdes_powered = false;

	ret = phy_set_mode_ext(eth->serdes, PHY_MODE_ETHERNET, interface);
	if (!ret)
		ret = phy_power_on(eth->serdes);
	if (!ret) {
		eth->serdes_powered = true;
		eth->serdes_interface = interface;
		eth->host_interface = interface;
		eth->serdes_rearm_needed = true;
		usleep_range(2000, 2500);
		return 0;
	}

	restore_ret = phy_set_mode_ext(eth->serdes, PHY_MODE_ETHERNET,
				       previous);
	if (!restore_ret)
		restore_ret = phy_power_on(eth->serdes);
	if (!restore_ret)
		eth->serdes_powered = true;
	else
		eth->serdes_powered = false;
	if (restore_ret) {
		eth->serdes_interface = PHY_INTERFACE_MODE_NA;
		dev_err(eth->dev,
			"failed to restore %s SerDes mode: %d\n",
			phy_modes(previous), restore_ret);
	}

	return ret;
}

static void zx279133_mac_config(struct phylink_config *config,
				unsigned int mode,
			       const struct phylink_link_state *state)
{
	/* XMAC1 is programmed by mac_link_up() once link parameters resolve. */
	if (state->interface != PHY_INTERFACE_MODE_10GBASER &&
	    state->interface != PHY_INTERFACE_MODE_2500BASEX &&
	    state->interface != PHY_INTERFACE_MODE_SGMII)
		return;
}

/*
 * xamc_init_conf_by_speed(): the vendor XMAC1 register image, identical for
 * every mode except the speed code in TX_CTRL bits 31:29
 * (xmac_set_speed_sel(): 7 = 10M, 4 = 100M, 3 = 1G SGMII, 6 = 2.5G).
 */
static u32 zx279133_xmac_speed_code(int speed)
{
	switch (speed) {
	case SPEED_10:
		return 7;
	case SPEED_100:
		return 4;
	case SPEED_1000:
		return ZX279133_XMAC1_SGMII_SPEED;
	case SPEED_2500:
		return 6;
	default:
		return U32_MAX;
	}
}

static void zx279133_xmac_program(struct zx279133_eth *eth, u32 speed_code,
				  int duplex)
{
	void __iomem *xmac = eth->base + zx279133_xmac_base(eth);
	u32 value;

	writel(0x00010000, xmac + ZX279133_XMAC_TX_CTRL);
	value = readl(xmac + ZX279133_XMAC_TX_CTRL);
	writel((value & ~ZX279133_XMAC_SPEED_MASK) |
	       FIELD_PREP(ZX279133_XMAC_SPEED_MASK, speed_code),
	       xmac + ZX279133_XMAC_TX_CTRL);

	value = readl(xmac + ZX279133_XMAC_DUPLEX);
	if (duplex == DUPLEX_HALF)
		writel(value | ZX279133_XMAC_HALF_DUPLEX,
		       xmac + ZX279133_XMAC_DUPLEX);
	else
		writel(value & ~ZX279133_XMAC_HALF_DUPLEX,
		       xmac + ZX279133_XMAC_DUPLEX);
	writel(eth->is_zx279132 ? 0x3e800086U : (0x3e800086U | ZX279133_XMAC_RX_IPC),
	       xmac + ZX279133_XMAC_RX_CTRL);
	writel(0x80000001, xmac + ZX279133_XMAC_FRAME_CFG);
	writel(2, xmac + ZX279133_XMAC_MODE_CFG);

	value = readl(xmac + ZX279133_XMAC_MISC_CFG);
	writel(value | BIT(9), xmac + ZX279133_XMAC_MISC_CFG);
}

/*
 * Vendor xmac_flow_send_ctrl_set(): TFE (id 34, +0x1c0 bit1) honors
 * received pause; PT (id 35, +0x1c0[31:16]) is pause_time; RX_FLOW
 * (id 37, +0x240 bit0) generates pause. phylink rx_pause maps to TFE
 * and tx_pause maps to RX_FLOW.
 */
static void zx279133_xmac_set_pause(struct zx279133_eth *eth,
				    bool tx_pause, bool rx_pause)
{
	void __iomem *xmac = eth->base + zx279133_xmac_base(eth);
	u32 flow;

	flow = readl(xmac + ZX279133_XMAC_FLOW_CTRL);
	if (rx_pause)
		flow |= ZX279133_XMAC_TFE;
	else
		flow &= ~ZX279133_XMAC_TFE;
	flow &= ~ZX279133_XMAC_PT_MASK;
	if (tx_pause || rx_pause)
		flow |= FIELD_PREP(ZX279133_XMAC_PT_MASK,
				  ZX279133_XMAC_PAUSE_TIME);
	writel(flow, xmac + ZX279133_XMAC_FLOW_CTRL);

	flow = readl(xmac + ZX279133_XMAC_RX_FLOW);
	if (tx_pause)
		flow |= ZX279133_XMAC_RX_FLOW_EN;
	else
		flow &= ~ZX279133_XMAC_RX_FLOW_EN;
	writel(flow, xmac + ZX279133_XMAC_RX_FLOW);
}

static void zx279133_xmac_reset(struct zx279133_eth *eth)
{
	void __iomem *reset = eth->base + ZX279133_SYS_SOFT_RESET;
	bool counting;
	u32 mask = zx279133_xmac_reset_mask(eth);
	u32 value;

	counting = zx279133_xmac_stats_stop(eth);
	/* smac_reset(): preserve the shared reset word and pulse XMAC1 only. */
	value = readl(reset);
	writel(value & ~mask, reset);
	/* Vendor smac_reset(): __const_udelay(1718000) ~= 1.718 ms. */
	usleep_range(1718, 1818);
	writel(value | mask, reset);
	if (counting)
		zx279133_xmac_stats_start(eth);
}

static int zx279133_xpcs_10gbaser_quirk(struct zx279133_eth *eth)
{
	int control;
	int ret;

	ret = zx279133_xpcs_write(eth, MDIO_MMD_PCS, MDIO_CTRL2, 0);
	if (ret)
		return ret;
	control = zx279133_xpcs_read(eth, MDIO_MMD_PCS, MDIO_CTRL1);
	if (control < 0)
		return control;
	ret = zx279133_xpcs_write(eth, MDIO_MMD_PCS, MDIO_CTRL1,
				   control | MDIO_CTRL1_LPOWER);
	if (ret)
		return ret;
	usleep_range(1000, 1100);
	return zx279133_xpcs_write(eth, MDIO_MMD_PCS, MDIO_CTRL1,
				   control & ~MDIO_CTRL1_LPOWER);
}

static int zx279133_xmac_post_uni_rearm(struct zx279133_eth *eth,
					const char *mode)
{
	unsigned long link_timeout_us;
	u32 xmac_link = 0;
	int ret;

	if (!eth->serdes)
		return 0;

	if (eth->is_zx279132) {
		link_timeout_us = 1000000;
	} else {
		/*
		 * OEM sg351/np_133.ko:xmac_{sgmii,2pt5gbase_x}_conf() always
		 * runs uni_serdes_init() after xpcs_*_mode_conf(), XMAC
		 * programming, and byPassEnableSet(1) + 2 ms delay. Under
		 * phylink, mac_prepare() powers on Uni SerDes BEFORE
		 * xpcs_pre_config() (xpcs_soft_reset) and mac_link_up()
		 * (xpcs_*_quirk), leaving XPCS0/Uni-SerDes RX out of sync on
		 * the first link-up after a SerDes interface switch (e.g.
		 * 2500BASE-X -> SGMII). Re-arm Uni SerDes here once after a
		 * mode switch to match the OEM silicon ordering.
		 */
		if (eth->primary_xmac_index != 0 || eth->zx201_tagging)
			return 0;

		/*
		 * Even without a SerDes interface mode switch (e.g. cold boot
		 * or PHY LPOWER down->up where the peer turned its SerDes off
		 * and back on), verify NPPT_GLB_LINK_STATUS (0x84 BIT(0)) per
		 * OEM plat_132.ko:phy_rlt8226_check. Take the zero-bounce fast
		 * path when XPCS0 is already linked; otherwise fall through and
		 * re-arm Uni-SerDes to recover RX/TX sync.
		 */
		if (!eth->serdes_rearm_needed) {
			readl_poll_timeout(eth->base + 0x84, xmac_link,
					   xmac_link & BIT(eth->primary_xmac_index),
					   1000, 20000);
			if (xmac_link & BIT(eth->primary_xmac_index))
				return 0;
		}

		usleep_range(2000, 2500);
		link_timeout_us = 200000;
	}

	if (eth->serdes_powered) {
		ret = phy_power_off(eth->serdes);
		if (ret)
			return ret;
		eth->serdes_powered = false;
	}
	ret = phy_power_on(eth->serdes);
	if (ret)
		return ret;
	eth->serdes_powered = true;
	eth->serdes_rearm_needed = false;

	if (!eth->is_zx279132)
		usleep_range(2000, 2500);

	readl_poll_timeout(eth->base + 0x84, xmac_link,
			   xmac_link & BIT(eth->primary_xmac_index),
			   1000, link_timeout_us);
	if (!eth->is_zx279132 && !(xmac_link & BIT(eth->primary_xmac_index))) {
		dev_warn(eth->dev,
			 "XMAC%u %s XPCS link down after Uni-SerDes rearm (0x84=%#x vend2 bmcr=%#x bmsr=%#x dig1=%#x an_ctrl=%#x an_sts=%#x)\n",
			 eth->primary_xmac_index, mode, xmac_link,
			 zx279133_xpcs_read(eth, MDIO_MMD_VEND2, MII_BMCR),
			 zx279133_xpcs_read(eth, MDIO_MMD_VEND2, MII_BMSR),
			 zx279133_xpcs_read(eth, MDIO_MMD_VEND2,
					    ZX279133_XPCS_VR_MII_DIG_CTRL1),
			 zx279133_xpcs_read(eth, MDIO_MMD_VEND2,
					    ZX279133_XPCS_VR_MII_AN_CTRL),
			 zx279133_xpcs_read(eth, MDIO_MMD_VEND2,
					    ZX279133_XPCS_VR_MII_AN_INTR_STS));
	} else {
		dev_dbg(eth->dev, "%s XMAC%u %s post-uni link=%#x\n",
			eth->is_zx279132 ? "ZX279132" : "ZX279133",
			eth->primary_xmac_index, mode, xmac_link);
	}
	return 0;
}

static int zx279133_xmac_baser_init(struct zx279133_eth *eth,
				    phy_interface_t interface)
{
	bool restart_uni = !eth->is_zx279132 && eth->zx201_tagging &&
			   interface == PHY_INTERFACE_MODE_10GBASER;
	u32 gate, value;
	int poll_ret, ret;

	/*
	 * xmac_init_by_work_mode(1/4): disable SOPC auto clock-gating
	 * (0x00b8 BIT(4)) before touching any SOPC register, reset/configure
	 * XMAC, then publish SOPC enable and restore auto-gating.
	 */
	zx279133_xmac_set_enabled(eth, false);
	gate = zx279133_nppt_gate_get(eth, BIT(4));
	writel(0, eth->base + zx279133_xmac_sopc_send_reg(eth));

	ret = zx279133_xpcs_init(eth);
	if (ret)
		goto out_restore_gate;
	if (restart_uni) {
		ret = phy_power_off(eth->serdes);
		if (ret)
			goto out_restore_gate;
		eth->serdes_powered = false;
	}
	zx279133_xmac_reset(eth);
	if (restart_uni) {
		ret = phy_power_on(eth->serdes);
		if (ret)
			goto out_restore_gate;
		eth->serdes_powered = true;
		usleep_range(2000, 2500);
	}
	if (interface == PHY_INTERFACE_MODE_10GBASER)
		ret = zx279133_xpcs_10gbaser_quirk(eth);
	else
		ret = zx279133_xpcs_2500basex_quirk(eth);
	if (ret)
		goto out_restore_gate;
	ret = zx279133_xpcs_set_bypass(eth, true);
	if (ret)
		goto out_restore_gate;

	zx279133_xmac_program(eth,
		interface == PHY_INTERFACE_MODE_10GBASER ? 0 : 6, DUPLEX_FULL);
	ret = zx279133_xmac_post_uni_rearm(eth, "baser");
	if (ret)
		goto out_restore_gate;
	value = readl(eth->base + 0x343f0);
	writel(value & ~zx279133_xmac_sopc_duplex_mask(eth),
	       eth->base + 0x343f0);
	poll_ret = readl_poll_timeout(eth->base + zx279133_xmac_sopc_ready_reg(eth),
				      value, value & BIT(0), 100, 10000);
	if (poll_ret)
		dev_warn(eth->dev,
			 "%s: XMAC%u SOPC clear-ready timeout (0x%x=0x%08x)\n",
			 phy_modes(interface), eth->primary_xmac_index,
			 zx279133_xmac_sopc_ready_reg(eth), value);
	usleep_range(4295, 4395);
	writel(1, eth->base + zx279133_xmac_sopc_send_reg(eth));
	zx279133_xmac_set_enabled(eth, true);
	ret = 0;

out_restore_gate:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

static int zx279133_xmac_sgmii_init(struct zx279133_eth *eth, int speed,
				    int duplex, bool sgmii_an)
{
	u32 gate, value;
	u32 speed_code;
	int poll_ret, ret;

	speed_code = zx279133_xmac_speed_code(speed);
	if (speed_code == U32_MAX)
		return -EOPNOTSUPP;

	/*
	 * xmac_init_by_work_mode(3): disable SOPC auto clock-gating
	 * (0x00b8 BIT(4)) before touching any SOPC register, reset/configure
	 * XMAC, then publish SOPC enable and restore auto-gating.
	 */
	zx279133_xmac_set_enabled(eth, false);
	gate = zx279133_nppt_gate_get(eth, BIT(4));
	writel(0, eth->base + zx279133_xmac_sopc_send_reg(eth));
	zx279133_xmac_reset(eth);

	ret = zx279133_xpcs_sgmii_quirk(eth);
	if (ret)
		goto out_restore_gate;

	ret = zx279133_xpcs_set_bypass(eth, true);
	if (ret)
		goto out_restore_gate;

	zx279133_xmac_program(eth, speed_code, duplex);

	ret = zx279133_xmac_post_uni_rearm(eth, "sgmii");
	if (ret)
		goto out_restore_gate;
	value = readl(eth->base + 0x343f0);
	if (duplex == DUPLEX_HALF)
		writel(value | zx279133_xmac_sopc_duplex_mask(eth),
		       eth->base + 0x343f0);
	else
		writel(value & ~zx279133_xmac_sopc_duplex_mask(eth),
		       eth->base + 0x343f0);
	poll_ret = readl_poll_timeout(eth->base + zx279133_xmac_sopc_ready_reg(eth),
				      value, value & BIT(0), 100, 10000);
	if (poll_ret)
		dev_warn(eth->dev,
			 "sgmii: XMAC%u SOPC clear-ready timeout (0x%x=0x%08x)\n",
			 eth->primary_xmac_index,
			 zx279133_xmac_sopc_ready_reg(eth), value);
	/* Vendor xmac_init_by_work_mode(): __const_udelay(4295000). */
	usleep_range(4295, 4395);
	writel(1, eth->base + zx279133_xmac_sopc_send_reg(eth));
	zx279133_xmac_set_enabled(eth, true);
	/* Re-apply after XMAC/SOPC; C45 AN bits are otherwise lost. */
	ret = zx279133_xpcs_apply_sgmii_vend2(eth, speed, duplex, sgmii_an);
	if (ret) {
		zx279133_xmac_set_enabled(eth, false);
		writel(0, eth->base + zx279133_xmac_sopc_send_reg(eth));
		goto out_restore_gate;
	}

	ret = 0;

out_restore_gate:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

static int zx279133_mac_finish(struct phylink_config *config,
			       unsigned int mode, phy_interface_t interface)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);

	if (interface != PHY_INTERFACE_MODE_10GBASER &&
	    interface != PHY_INTERFACE_MODE_2500BASEX &&
	    interface != PHY_INTERFACE_MODE_SGMII)
		return -EOPNOTSUPP;

	/* The mode-specific image is applied in mac_link_up(), after PCS link-up. */
	return zx279133_xpcs_set_bypass(eth, true);
}

static void zx279133_mac_link_down(struct phylink_config *config,
				   unsigned int mode,
				  phy_interface_t interface)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);

	mutex_lock(&eth->xmac_lock);
	WRITE_ONCE(eth->primary_link_up, false);
	if (eth->hardware_prepared)
		zx279133_xmac_set_enabled(eth, false);
	mutex_unlock(&eth->xmac_lock);
	zx279133_miniolt_update_carrier(eth);
	zx279133_wan_port_schedule_sync(eth);
}

static void zx279133_mac_link_up(struct phylink_config *config,
				 struct phy_device *phy, unsigned int mode,
				phy_interface_t interface, int speed, int duplex,
				bool tx_pause, bool rx_pause)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);
	int ret;

	mutex_lock(&eth->xmac_lock);
	if (!eth->hardware_prepared)
		goto out_unlock;

	if (interface == PHY_INTERFACE_MODE_SGMII) {
		if (speed != SPEED_10 && speed != SPEED_100 &&
		    speed != SPEED_1000) {
			dev_info(eth->dev,
				 "unsupported SGMII link speed %d, XMAC not enabled\n",
				 speed);
			goto out_unlock;
		}

		/*
		 * PHYs implementing config_inband() (e.g. GPY211C, RTL8221B)
		 * disable SGMII in-band AN under MLO_AN_PHY; match their
		 * polarity on XPCS while keeping AN enabled for PHYs without
		 * config_inband() (e.g. SR1010 ZX279051) or MLO_AN_INBAND.
		 */
		ret = zx279133_xmac_sgmii_init(eth, speed, duplex,
					       phylink_autoneg_inband(mode) ||
					       !(phy && phy->drv &&
						 phy->drv->config_inband));
		if (ret) {
			dev_err(eth->dev,
				"SGMII XMAC initialization failed: %d\n", ret);
			goto out_unlock;
		}
	} else {
		int expected = (interface == PHY_INTERFACE_MODE_10GBASER) ?
			       SPEED_10000 : SPEED_2500;

		if (speed != expected) {
			dev_info(eth->dev,
				 "unsupported %s link speed %d, XMAC not enabled\n",
				 phy_modes(interface), speed);
			goto out_unlock;
		}

		ret = zx279133_xmac_baser_init(eth, interface);
		if (ret) {
			dev_err(eth->dev,
				"%s XMAC initialization failed: %d\n",
				phy_modes(interface), ret);
			goto out_unlock;
		}
	}

	if (eth->zx201_tagging) {
		ret = zx279133_spa_install_zx201_tpids(eth);
		if (ret)
			dev_warn(eth->dev,
				 "ZX279201 SPA TPID setup failed: %d\n", ret);
	}

	zx279133_xmac_set_pause(eth, tx_pause, rx_pause);
	WRITE_ONCE(eth->primary_link_up, true);

	if (!eth->multi_port_mode && zx279133_wan_port_bringup(eth))
		dev_err(eth->dev, "WAN port bring-up failed\n");

out_unlock:
	mutex_unlock(&eth->xmac_lock);
	zx279133_miniolt_update_carrier(eth);
	zx279133_wan_port_schedule_sync(eth);
}

/*
 * Exact vendor SMAC0..3 initialization recovered from SG351 np_133.ko:
 * - zte_gephy_set_ref_clk_25M (0x1db14): base + 0x200018 |= BIT(12)
 * - nppt_smac_set_uni_mode (0xd068): base + 0x14 + 4*idx &= ~GENMASK(25, 23)
 * - greg_smac_mask_runt_err (0xd018): base + 0x34 + 4*idx &= ~BIT(18)
 * - nppt_smac_init (0xda1c), nppt_smac_config_speed_duplex (0xd330),
 *   nppt_smac_enable (0xd1c4), smac_reset (0xd29c), cf8c (0xcf8c).
 */
void zx279133_smac_init(struct zx279133_eth *eth, unsigned int smac_idx)
{
	void __iomem *smac = eth->base + ZX279133_SMAC_BASE(smac_idx);
	void __iomem *reset = eth->base + ZX279133_SYS_SOFT_RESET;
	void __iomem *uni_reg = eth->base + 0x0014 + 4 * smac_idx;
	void __iomem *runt_reg = eth->base + 0x0034 + 4 * smac_idx;
	u32 val;

	/* Ensure 25MHz reference clock is enabled for internal GEPHYs */
	val = readl(eth->base + ZX279133_GEPHY_REFCLK_REG);
	writel(val | ZX279133_GEPHY_REFCLK_25M,
	       eth->base + ZX279133_GEPHY_REFCLK_REG);

	/* nppt_smac_set_uni_mode(smac_idx, 0) */
	val = readl(uni_reg);
	writel(val & ~GENMASK(25, 23), uni_reg);

	/* greg_smac_mask_runt_err(smac_idx, 0) */
	val = readl(runt_reg);
	if (!val)
		val = 0x01010080;
	writel(val & ~BIT(18), runt_reg);

	/* Disable SOPC auto gate (0x00b8 BIT(4) = 0) */
	{
		u32 gate = zx279133_nppt_gate_get(eth, BIT(4));

		/* Disable SOPC send and SMAC TX/RX (BIT(0) | BIT(1)) */
		writel(0, eth->base + ZX279133_SMAC_SOPC_SEND_ENABLE(smac_idx));
		writel(0x00ba2200, smac + 0x0000);

		/* Pulse SMAC reset bit BIT(smac_idx) in 0x2c0004 */
		zx279133_smac_stats_pre_reset(eth, smac_idx);
		val = readl(reset);
		writel(val & ~ZX279133_SMAC_RESET_BIT(smac_idx), reset);
		usleep_range(1718, 1818);
		writel(val | ZX279133_SMAC_RESET_BIT(smac_idx), reset);
		zx279133_smac_stats_post_reset(eth, smac_idx);

		/* Vendor sub-register initialization from nppt_smac_init(0xda1c) */
		writel(0x00003fff, smac + 0x0004);
		writel(0x80000001, smac + 0x0008);
		writel(0xffff0006, smac + 0x0018);
		writel(0x00011200, smac + 0x00e0);
		writel(readl(smac + 0x0b00) | BIT(9), smac + 0x0b00);
		writel(readl(smac + 0x0d00) | BIT(1), smac + 0x0d00);
		writel(readl(smac + 0x0d30) | BIT(5), smac + 0x0d30);

		/* Re-enable SOPC auto gate */
		zx279133_nppt_gate_put(eth, gate);
	}
}

void zx279133_smac_link_up(struct zx279133_eth *eth, unsigned int smac_idx,
			   int speed, int duplex)
{
	void __iomem *smac = eth->base + ZX279133_SMAC_BASE(smac_idx);
	u32 conf = 0x00fa2203; /* Includes RX_EN (BIT 0) | TX_EN (BIT 1) */
	u32 gate, val;

	zx279133_smac_init(eth, smac_idx);

	/* Disable SOPC auto gate while updating speed/duplex & SOPC state */
	gate = zx279133_nppt_gate_get(eth, BIT(4));

	/*
	 * Vendor nppt_smac_config_speed_duplex(0xd330):
	 * BIT(15) = PS (0: GMII 1000M, 1: MII 10/100M)
	 * BIT(14) = FES (0: 10M, 1: 100M)
	 * BIT(13) = Full Duplex (1: Full, 0: Half)
	 * BIT(0) | BIT(1) = RX_EN | TX_EN
	 */
	if (speed == SPEED_1000) {
		if (duplex == DUPLEX_FULL)
			conf = (conf & ~0x8000) | 0x2000;
		else
			conf = conf & ~0xa000;
	} else if (speed == SPEED_100) {
		if (duplex == DUPLEX_FULL)
			conf |= 0xe000;
		else
			conf = (conf & ~0x2000) | 0xc000;
	} else {
		if (duplex == DUPLEX_FULL)
			conf = (conf & ~0x4000) | 0xa000;
		else
			conf = (conf & ~0x6000) | 0x8000;
	}

	writel(conf, smac + 0x0000);

	/* Update SOPC duplex in 0x343f0 (0 = Full, 1 = Half) */
	val = readl(eth->base + 0x343f0);
	if (duplex == DUPLEX_HALF)
		val |= ZX279133_SMAC_SOPC_DUPLEX_BIT(smac_idx);
	else
		val &= ~ZX279133_SMAC_SOPC_DUPLEX_BIT(smac_idx);
	writel(val, eth->base + 0x343f0);

	/* Poll SOPC ready at 0x34294 + 4*smac_idx, then enable SOPC send */
	readl_poll_timeout(eth->base + ZX279133_SMAC_SOPC_READY(smac_idx),
			   val, val & BIT(0), 100, 10000);
	usleep_range(4295, 4395);
	writel(1, eth->base + ZX279133_SMAC_SOPC_SEND_ENABLE(smac_idx));

	/* Re-enable SOPC auto gate */
	zx279133_nppt_gate_put(eth, gate);
}

void zx279133_smac_link_down(struct zx279133_eth *eth, unsigned int smac_idx)
{
	void __iomem *smac = eth->base + ZX279133_SMAC_BASE(smac_idx);
	u32 val;

	writel(0, eth->base + ZX279133_SMAC_SOPC_SEND_ENABLE(smac_idx));
	val = readl(smac + 0x0000);
	writel(val & ~(BIT(0) | BIT(1)), smac + 0x0000);
}


static void zx279133_mac_disable_tx_lpi(struct phylink_config *config)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);
	void __iomem *xmac = eth->base + zx279133_xmac_base(eth);
	u32 val;

	/* XMAC programming recovered from factory xmac_eee_conf(idx, enable). */
	mutex_lock(&eth->xmac_lock);
	val = readl(xmac + 0x0340);
	writel(val & ~ZX279133_XMAC_EEE_ENABLE_MASK, xmac + 0x0340);
	writel(readl(xmac + 0x0350) & ~ZX279133_XMAC_EEE_TIMER_ENABLE,
	       xmac + 0x0350);
	mutex_unlock(&eth->xmac_lock);
}

static int zx279133_mac_enable_tx_lpi(struct phylink_config *config, u32 timer,
				      bool tx_clk_stop)
{
	struct zx279133_eth *eth = container_of(config, struct zx279133_eth,
					       phylink_config);
	void __iomem *xmac = eth->base + zx279133_xmac_base(eth);
	u32 val;

	if (timer > FIELD_MAX(ZX279133_XMAC_EEE_TIMER_MASK))
		return -EINVAL;

	mutex_lock(&eth->xmac_lock);
	val = readl(xmac + 0x0340);
	writel(val | ZX279133_XMAC_EEE_ENABLE_MASK, xmac + 0x0340);
	writel(FIELD_PREP(ZX279133_XMAC_EEE_TIMER_MASK, timer) |
	       ZX279133_XMAC_EEE_TIMER_ENABLE,
	       xmac + 0x0350);
	mutex_unlock(&eth->xmac_lock);
	return 0;
}

const struct phylink_mac_ops zx279133_phylink_ops = {
	.mac_select_pcs = zx279133_mac_select_pcs,
	.mac_prepare = zx279133_mac_prepare,
	.mac_config = zx279133_mac_config,
	.mac_finish = zx279133_mac_finish,
	.mac_link_down = zx279133_mac_link_down,
	.mac_link_up = zx279133_mac_link_up,
	.mac_disable_tx_lpi = zx279133_mac_disable_tx_lpi,
	.mac_enable_tx_lpi = zx279133_mac_enable_tx_lpi,
};
