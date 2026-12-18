// SPDX-License-Identifier: GPL-2.0
/*
 * xhci-plat.c - xHCI host controller driver platform Bus Glue.
 *
 * Copyright (C) 2012 Texas Instruments Incorporated - https://www.ti.com
 * Author: Sebastian Andrzej Siewior <bigeasy@linutronix.de>
 *
 * A lot of code borrowed from the Linux xHCI driver.
 */

#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/iopoll.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/regmap.h>
#include <linux/pci.h>
#include <linux/of.h>
#include <linux/of_device.h>
#include <linux/platform_device.h>
#include <linux/usb/phy.h>
#include <linux/slab.h>
#include <linux/acpi.h>
#include <linux/usb/of.h>
#include <linux/reset.h>
#include <linux/usb/xhci-sideband.h>

#include "xhci.h"
#include "xhci-plat.h"
#include "xhci-mvebu.h"

static struct hc_driver __read_mostly xhci_plat_hc_driver;

static int xhci_plat_setup(struct usb_hcd *hcd);
static int xhci_plat_start(struct usb_hcd *hcd);

static const struct xhci_driver_overrides xhci_plat_overrides __initconst = {
	.extra_priv_size = sizeof(struct xhci_plat_priv),
	.reset = xhci_plat_setup,
	.start = xhci_plat_start,
};

static void xhci_priv_plat_start(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (priv->plat_start)
		priv->plat_start(hcd);
}

static int xhci_priv_init_quirk(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (!priv->init_quirk)
		return 0;

	return priv->init_quirk(hcd);
}

static int xhci_priv_suspend_quirk(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (!priv->suspend_quirk)
		return 0;

	return priv->suspend_quirk(hcd);
}

static int xhci_priv_resume_quirk(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (!priv->resume_quirk)
		return 0;

	return priv->resume_quirk(hcd);
}

static int xhci_priv_post_resume_quirk(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (!priv->post_resume_quirk)
		return 0;

	return priv->post_resume_quirk(hcd);
}

static void xhci_plat_quirks(struct device *dev, struct xhci_hcd *xhci)
{
	struct xhci_plat_priv *priv = xhci_to_priv(xhci);

	xhci->quirks |= priv->quirks;
}

/* called during probe() after chip reset completes */
static int xhci_plat_setup(struct usb_hcd *hcd)
{
	int ret;


	ret = xhci_priv_init_quirk(hcd);
	if (ret)
		return ret;

	return xhci_gen_setup(hcd, xhci_plat_quirks);
}

static int xhci_plat_start(struct usb_hcd *hcd)
{
	xhci_priv_plat_start(hcd);
	return xhci_run(hcd);
}

#ifdef CONFIG_OF
static const struct xhci_plat_priv xhci_plat_marvell_armada = {
	.init_quirk = xhci_mvebu_mbus_init_quirk,
};

static const struct xhci_plat_priv xhci_plat_marvell_armada3700 = {
	.quirks = XHCI_RESET_ON_RESUME,
};

static const struct xhci_plat_priv xhci_plat_brcm = {
	.quirks = XHCI_RESET_ON_RESUME | XHCI_SUSPEND_RESUME_CLKS,
};

/* ZTE ZX279133 / ZX279132 USB subsystem wrapper (0x15000000) & PHY glue */
#define ZX_USB_TOP_PORT0_CLK_RST	0x00
#define ZX_USB_TOP_PORT0_PHY_CTRL	0x04
#define ZX_USB_TOP_PORT1_CLK_RST	0x08
#define ZX_USB_TOP_PORT1_PHY_CTRL	0x0c
#define ZX_USB_TOP_PORT0_AUX		0x10
#define ZX_USB_TOP_MODE			0x14
#define ZX_USB_TOP_AXI0			0x1c
#define ZX_USB_TOP_AXI1			0x20

#define ZX_USB_CLK_RST_ENABLE		0x07U
#define ZX_USB_CLK_RST_CAL_LO		0x03U
#define ZX_USB_PHY_CTRL_STEP1		0x70U
#define ZX_USB_PHY_CTRL_STEP2		0x72U
#define ZX_USB_PHY_CTRL_STEP3		0x0cU
#define ZX_USB_PHY_CTRL_STEP4		0x0dU
#define ZX_USB_PHY_CTRL_READY_MASK	0x7fU
#define ZX_USB_MODE_ZX133_MASK		0x1fU
#define ZX_USB_MODE_ZX133_VAL		0x07U
#define ZX_USB_MODE_ZX132_VAL		0x03U
#define ZX_USB_AXI_NONCOHERENT_VAL	0x00020002U
#define ZX_USB_AXI_COHERENT_VAL		0x20022002U

#define ZX_USB_CCI_S2_SNOOP_EN		BIT(0)
#define ZX_USB_CCI_S2_ENABLE		0x40000001U

#define ZX_USB_XHCI_WRAPPER_OFF		0x20b0
#define ZX_USB_XHCI_WRAPPER_BIT		BIT(26)

#define ZX_USB_PHY_TRIM_OFF		0x14
#define ZX_USB_PHY_TRIM_ZX133_BIT	BIT(6)
#define ZX_USB_PHY_CAL_IDX_OFF		0x2c
#define ZX_USB_PHY_CAL_LOOPS		0x6faU

static DEFINE_MUTEX(zx279133_usb_init_lock);
static unsigned long zx279133_usb_active_mask;
static unsigned long zx279133_usb_port_ready;
static bool zx279133_usb_did_top_reset;

static const struct {
	u32 off;
	u32 val;
} zx279132_usb_phy_cal_seq[] = {
	{ 0x48, 0x010f0f00U },
	{ 0x50, 0x0000a304U },
	{ 0x54, 0x00000006U },
	{ 0x6c, 0x00800100U },
	{ 0x70, 0x005a005cU },
	{ 0x74, 0x000e0300U },
	{ 0x78, 0x04000000U },
	{ 0x7c, 0x02000000U },
	{ 0x80, 0x0008c890U },
	{ 0x94, 0x12420804U },
};

static void xhci_zx279132_phy_calibrate(struct regmap *usb_top,
					struct regmap *usb_phy)
{
	u32 i;

	for (i = 0; i < ZX_USB_PHY_CAL_LOOPS; i++) {
		regmap_write(usb_top, ZX_USB_TOP_PORT0_CLK_RST,
			     ZX_USB_CLK_RST_CAL_LO);
		regmap_write(usb_phy, ZX_USB_PHY_CAL_IDX_OFF, i);
		regmap_write(usb_top, ZX_USB_TOP_PORT0_CLK_RST,
			     ZX_USB_CLK_RST_ENABLE);
	}

	regmap_write(usb_top, ZX_USB_TOP_PORT0_CLK_RST, ZX_USB_CLK_RST_CAL_LO);
	regmap_write(usb_phy, ZX_USB_PHY_CAL_IDX_OFF, 0);

	for (i = 0; i < ARRAY_SIZE(zx279132_usb_phy_cal_seq); i++)
		regmap_write(usb_phy, zx279132_usb_phy_cal_seq[i].off,
			     zx279132_usb_phy_cal_seq[i].val);

	regmap_update_bits(usb_phy, ZX_USB_PHY_TRIM_OFF, BIT(3), BIT(3));
	regmap_update_bits(usb_phy, ZX_USB_PHY_TRIM_OFF,
			   BIT(5) | BIT(6), BIT(5) | BIT(6));
}

static void xhci_zx279133_set_wrapper_bit(struct usb_hcd *hcd)
{
	u32 val;

	if (hcd->rsrc_len >= ZX_USB_XHCI_WRAPPER_OFF + 4) {
		val = readl(hcd->regs + ZX_USB_XHCI_WRAPPER_OFF);
		if (!(val & ZX_USB_XHCI_WRAPPER_BIT)) {
			writel(val | ZX_USB_XHCI_WRAPPER_BIT,
			       hcd->regs + ZX_USB_XHCI_WRAPPER_OFF);
			/* Flush posted MMIO write before xHCI DMA/ring ops */
			readl(hcd->regs + ZX_USB_XHCI_WRAPPER_OFF);
		}
	}
}

static void xhci_zx279133_plat_start(struct usb_hcd *hcd)
{
	if (!usb_hcd_is_primary_hcd(hcd))
		return;

	/* Re-assert wrapper bit in case xhci_reset() (USBCMD.HCRST) cleared it */
	xhci_zx279133_set_wrapper_bit(hcd);
}

static __maybe_unused void xhci_zx279133_force_noncoherent(struct device *dev,
					    struct usb_hcd *hcd)
{
	dev_clear_dma_coherent(dev);
	dev_clear_dma_skip_sync(dev);
	if (hcd->self.sysdev && hcd->self.sysdev != dev) {
		dev_clear_dma_coherent(hcd->self.sysdev);
		dev_clear_dma_skip_sync(hcd->self.sysdev);
	}
}

static void xhci_zx279133_quiesce_before_axi_switch(struct device *dev,
						    struct usb_hcd *hcd,
						    u32 port)
{
	struct xhci_op_regs __iomem *op_regs =
		hcd->regs + (readl(hcd->regs) & HC_LENGTH);
	u32 cmd = readl(&op_regs->command);
	u32 sts = 0;

	if (!(cmd & CMD_RUN))
		return;

	writel(cmd & ~(CMD_RUN | XHCI_IRQS), &op_regs->command);
	if (readl_poll_timeout_atomic(&op_regs->status, sts, sts & STS_HALT,
				      100, XHCI_MAX_HALT_USEC))
		dev_warn(dev, "USB%u timed out halting before AXI mode switch (sts=0x%x)\n",
			 port, sts);
}

static int xhci_zx279133_resume_quirk(struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);
	u32 clk_rst_off, clk_rst = 0;

	if (!priv->zx_active)
		return 0;
	if (!priv->zx_is_132 && priv->zx_usb_phy)
		regmap_update_bits(priv->zx_usb_phy, ZX_USB_PHY_TRIM_OFF,
				   ZX_USB_PHY_TRIM_ZX133_BIT,
				   ZX_USB_PHY_TRIM_ZX133_BIT);
	if (priv->zx_usb_top) {
		if (priv->zx_axi_val)
			regmap_write(priv->zx_usb_top, priv->zx_axi_off,
				     priv->zx_axi_val);
		clk_rst_off = priv->zx_port ? ZX_USB_TOP_PORT1_CLK_RST :
					      ZX_USB_TOP_PORT0_CLK_RST;
		if (!regmap_read(priv->zx_usb_top, clk_rst_off, &clk_rst) &&
		    (clk_rst & ZX_USB_CLK_RST_ENABLE) == ZX_USB_CLK_RST_ENABLE)
			xhci_zx279133_set_wrapper_bit(hcd);
	}
	return 0;
}

static int xhci_zx279133_post_resume_quirk(struct usb_hcd *hcd)
{
	/* Re-assert wrapper bit in case xhci_resume() triggered a reset */
	xhci_zx279133_set_wrapper_bit(hcd);
	return 0;
}

static void xhci_zx279133_ensure_coherency(struct device *dev,
					   struct usb_hcd *hcd,
					   struct regmap *usb_top,
					   struct regmap *usb_phy,
					   struct regmap *usb_cci,
					   u32 port, u32 axi_off,
					   bool is_zx279132)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);
	bool coherent = dev_dma_coherent(dev);
	u32 axi_cur = 0, axi_target, cci_cur = 0;

	/* Ensure xHCI wrapper (+0x20b0 BIT(26)) is active before xhci_gen_setup */
	xhci_zx279133_set_wrapper_bit(hcd);

	/* Ensure ZX279133 PHY trim (+0x14 BIT(6)) is active */
	if (!is_zx279132 && usb_phy)
		regmap_update_bits(usb_phy, ZX_USB_PHY_TRIM_OFF,
				   ZX_USB_PHY_TRIM_ZX133_BIT,
				   ZX_USB_PHY_TRIM_ZX133_BIT);

	/*
	 * If DT requests dma-coherent on ZX279133/ZX279132, check CCI-400 S2
	 * snoop control (0x01903000). Board-proven 2026-12-18: 0x01903000 is
	 * SECURE-WORLD-ONLY — RAZ/WI from EL1 (kernel always reads 0x0), but
	 * EL3/BL31 CAN write it and the write sticks (BL31 probe:
	 * before=0x40000000, write 0x40000001, readback 0x40000001). The
	 * boot chain leaves S2 snoop DISABLED (bit0=0) unless BL31 enables
	 * it; coherent AXI without S2 snoop wedges the command engine
	 * (CRCR/doorbell RAZ/WI). The kernel cannot verify or enable S2 from
	 * EL1, so TRUST the BL31 enablement (ZX279133-Bootloader enables S2
	 * at every boot) and keep coherent DMA.
	 * DEPENDENCY: this kernel requires a BL31 that enables CCI S2 snoop.
	 */
	if (coherent) {
		bool cci_verified = false;

		if (!is_zx279132 && usb_cci) {
			regmap_read(usb_cci, 0, &cci_cur);
			if (cci_cur & ZX_USB_CCI_S2_SNOOP_EN) {
				cci_verified = true;
			} else {
				u32 cci_verify = 0;

				regmap_write(usb_cci, 0, ZX_USB_CCI_S2_ENABLE);
				regmap_read(usb_cci, 0, &cci_verify);
				if (cci_verify & ZX_USB_CCI_S2_SNOOP_EN) {
					cci_verified = true;
					dev_info(dev, "USB%u enabled CCI S2 snoop (0x%x -> 0x%x)\n",
						 port, cci_cur, cci_verify);
				} else {
					dev_info(dev, "USB%u CCI S2 not controllable from EL1 (0x%x -> 0x%x)\n",
						 port, cci_cur, cci_verify);
				}
			}
		} else {
			dev_info(dev, "USB%u dma-coherent DT without CCI S2 visibility\n",
				 port);
		}

		if (!cci_verified) {
			/*
			 * EL1 cannot see 0x01903000 (secure-world-only);
			 * BL31 (EL3) enables CCI S2 snoop at boot. Trust it
			 * and keep coherent DMA + coherent AXI.
			 */
			dev_info(dev, "USB%u trusting EL3/BL31 CCI S2 snoop enablement, keeping coherent DMA\n",
				 port);
			coherent = true;
		}
	}

	/*
	 * Match USB AXI DMA attributes (0x1500001c/0x15000020) to Linux DMA
	 * coherency: 0x20022002 (shareable/coherent) only when hardware CCI
	 * snoop is verified, or 0x00020002 (OEM EL1 non-coherent, sg351 @
	 * 0x48fa4) for software-managed non-coherent DMA (MT_NORMAL_NC rings
	 * + dc cvac/ivac), bypassing CCI-400 S2 completely.
	 */
	axi_target = coherent ? ZX_USB_AXI_COHERENT_VAL :
				ZX_USB_AXI_NONCOHERENT_VAL;
	regmap_read(usb_top, axi_off, &axi_cur);
	if (axi_cur != axi_target) {
		u32 axi_verify = 0;

		xhci_zx279133_quiesce_before_axi_switch(dev, hcd, port);
		regmap_write(usb_top, axi_off, axi_target);
		regmap_read(usb_top, axi_off, &axi_verify);
		dev_info(dev, "USB%u configured %s AXI DMA (0x%x -> 0x%x)\n",
			 port, coherent ? "coherent" : "non-coherent",
			 axi_cur, axi_verify);
	}

	priv->zx_usb_top = usb_top;
	priv->zx_usb_phy = usb_phy;
	priv->zx_axi_off = axi_off;
	priv->zx_axi_val = axi_target;
	priv->zx_is_132 = is_zx279132;
}

static int xhci_zx279133_pre_hcd_init_common(struct platform_device *pdev,
					     struct usb_hcd *hcd,
					     bool is_zx279132)
{
	struct device *dev = &pdev->dev;
	struct device_node *np = dev->of_node;
	struct xhci_hcd *xhci = hcd_to_xhci(hcd);
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);
	struct regmap *usb_top, *usb_phy = NULL, *usb_cci = NULL;
	u32 port, clk_rst_off, phy_ctrl_off, axi_off;
	u32 clk_rst = 0, phy_ctrl = 0, aux = 0, mode = 0, axi0 = 0, axi1 = 0;
	u32 mode_req, v0, v1, val;
	bool is_warm;
	int ret;

	if (!np)
		return 0;

	usb_top = syscon_regmap_lookup_by_phandle(np, "zte,usb-top");
	if (IS_ERR(usb_top)) {
		ret = PTR_ERR(usb_top);
		if (ret == -ENOENT || ret == -ENODEV || ret == -ENOTSUPP)
			return 0;
		return ret;
	}

	usb_phy = syscon_regmap_lookup_by_phandle(np, "zte,usb-phy");
	if (IS_ERR(usb_phy))
		usb_phy = NULL;

	if (!is_zx279132) {
		usb_cci = syscon_regmap_lookup_by_phandle(np, "zte,usb-cci");
		if (IS_ERR(usb_cci))
			usb_cci = NULL;
	}

	if (of_property_read_u32(np, "zte,usb-port", &port))
		port = (hcd->rsrc_start == 0x15010000) ? 1 : 0;
	if (port > 1)
		return -EINVAL;

	clk_rst_off = port ? ZX_USB_TOP_PORT1_CLK_RST : ZX_USB_TOP_PORT0_CLK_RST;
	phy_ctrl_off = port ? ZX_USB_TOP_PORT1_PHY_CTRL : ZX_USB_TOP_PORT0_PHY_CTRL;
	axi_off = port ? ZX_USB_TOP_AXI1 : ZX_USB_TOP_AXI0;
	mode_req = is_zx279132 ? ZX_USB_MODE_ZX132_VAL : ZX_USB_MODE_ZX133_VAL;

	mutex_lock(&zx279133_usb_init_lock);

	regmap_read(usb_top, clk_rst_off, &clk_rst);
	regmap_read(usb_top, phy_ctrl_off, &phy_ctrl);
	regmap_read(usb_top, ZX_USB_TOP_PORT0_AUX, &aux);
	regmap_read(usb_top, ZX_USB_TOP_MODE, &mode);
	regmap_read(usb_top, ZX_USB_TOP_AXI0, &axi0);
	regmap_read(usb_top, ZX_USB_TOP_AXI1, &axi1);

	is_warm = ((clk_rst & ZX_USB_CLK_RST_ENABLE) == ZX_USB_CLK_RST_ENABLE) &&
		  ((phy_ctrl & ZX_USB_PHY_CTRL_READY_MASK) == ZX_USB_PHY_CTRL_READY_MASK) &&
		  ((mode & mode_req) == mode_req);

	if (is_warm && (!zx279133_usb_did_top_reset ||
			(zx279133_usb_port_ready & BIT(port)))) {
		dev_dbg(dev,
			"USB%u already warm from bootloader (rst=0x%x phy=0x%x aux=0x%x mode=0x%x axi=0x%x/0x%x)\n",
			port, clk_rst, phy_ctrl, aux, mode, axi0, axi1);
		xhci_zx279133_ensure_coherency(dev, hcd, usb_top, usb_phy,
					       usb_cci, port, axi_off,
					       is_zx279132);
		zx279133_usb_port_ready |= BIT(port);
		zx279133_usb_active_mask |= BIT(port);
		priv->zx_port = port;
		priv->zx_active = true;
		mutex_unlock(&zx279133_usb_init_lock);
		return 0;
	}

	dev_info(dev,
		 "USB%u cold/gated (rst=0x%x phy=0x%x aux=0x%x mode=0x%x axi=0x%x/0x%x), running cold-boot init\n",
		 port, clk_rst, phy_ctrl, aux, mode, axi0, axi1);

	/*
	 * When no controller is live yet, pulse the shared TOPCRM USB reset
	 * (0x10e10060 BIT(7)) so USB-TOP registers cleared by U-Boot
	 * usb_close() (including port0 aux 0x15000010) return to POR state.
	 */
	if (!zx279133_usb_active_mask && !zx279133_usb_did_top_reset) {
		if (xhci->reset) {
			ret = reset_control_assert(xhci->reset);
			if (ret)
				goto out_unlock;
			usleep_range(1600, 2000);
			ret = reset_control_deassert(xhci->reset);
			if (ret)
				goto out_unlock;
			usleep_range(100, 200);
		}
		zx279133_usb_did_top_reset = true;
		zx279133_usb_port_ready = 0;

		regmap_read(usb_top, ZX_USB_TOP_MODE, &val);
		if (is_zx279132)
			val |= ZX_USB_MODE_ZX132_VAL;
		else
			val = (val & ~ZX_USB_MODE_ZX133_MASK) | ZX_USB_MODE_ZX133_VAL;
		regmap_write(usb_top, ZX_USB_TOP_MODE, val);
		usleep_range(1600, 2000);
	} else if ((mode & mode_req) != mode_req) {
		regmap_read(usb_top, ZX_USB_TOP_MODE, &val);
		if (is_zx279132)
			val |= ZX_USB_MODE_ZX132_VAL;
		else
			val = (val & ~ZX_USB_MODE_ZX133_MASK) | ZX_USB_MODE_ZX133_VAL;
		regmap_write(usb_top, ZX_USB_TOP_MODE, val);
		usleep_range(1600, 2000);
	}

	/* Staged PHY power/POR/PLL release (matches OEM U-Boot init) */
	regmap_read(usb_top, phy_ctrl_off, &v0);
	regmap_write(usb_top, phy_ctrl_off, v0 | ZX_USB_PHY_CTRL_STEP1);
	usleep_range(1600, 2000);

	if (is_zx279132 && usb_phy &&
	    (port == 0 || !(zx279133_usb_active_mask & BIT(0))))
		xhci_zx279132_phy_calibrate(usb_top, usb_phy);

	regmap_write(usb_top, phy_ctrl_off, v0 | ZX_USB_PHY_CTRL_STEP2);
	usleep_range(1600, 2000);

	regmap_read(usb_top, phy_ctrl_off, &v1);
	regmap_write(usb_top, phy_ctrl_off, v1 | ZX_USB_PHY_CTRL_STEP3);
	msleep(16);
	regmap_write(usb_top, phy_ctrl_off, v1 | ZX_USB_PHY_CTRL_STEP4);
	msleep(16);

	/* Release local USB controller clock/reset gate before xHCI MMIO */
	regmap_write(usb_top, clk_rst_off, ZX_USB_CLK_RST_ENABLE);
	usleep_range(100, 200);

	xhci_zx279133_ensure_coherency(dev, hcd, usb_top, usb_phy, usb_cci,
				       port, axi_off, is_zx279132);

	zx279133_usb_port_ready |= BIT(port);
	zx279133_usb_active_mask |= BIT(port);
	priv->zx_port = port;
	priv->zx_active = true;
	ret = 0;

out_unlock:
	mutex_unlock(&zx279133_usb_init_lock);
	return ret;
}

static int xhci_zx279133_pre_hcd_init(struct platform_device *pdev,
				      struct usb_hcd *hcd)
{
	return xhci_zx279133_pre_hcd_init_common(pdev, hcd, false);
}

static int xhci_zx279132_pre_hcd_init(struct platform_device *pdev,
				      struct usb_hcd *hcd)
{
	return xhci_zx279133_pre_hcd_init_common(pdev, hcd, true);
}

static void xhci_zx279133_post_hcd_remove(struct platform_device *pdev,
					  struct usb_hcd *hcd)
{
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	mutex_lock(&zx279133_usb_init_lock);
	if (priv->zx_active) {
		zx279133_usb_active_mask &= ~BIT(priv->zx_port);
		priv->zx_active = false;
		if (!zx279133_usb_active_mask) {
			zx279133_usb_did_top_reset = false;
			zx279133_usb_port_ready = 0;
		}
	}
	mutex_unlock(&zx279133_usb_init_lock);
}

static const struct xhci_plat_priv xhci_plat_zx279133 = {
	.extra_clk_name = "cci",
	.quirks = XHCI_TRB_OVERFETCH | XHCI_NO_SOFT_RETRY |
		  XHCI_SG_TRB_CACHE_SIZE_QUIRK,
	.plat_start = xhci_zx279133_plat_start,
	.pre_hcd_init = xhci_zx279133_pre_hcd_init,
	.post_hcd_remove = xhci_zx279133_post_hcd_remove,
	.resume_quirk = xhci_zx279133_resume_quirk,
	.post_resume_quirk = xhci_zx279133_post_resume_quirk,
};

static const struct xhci_plat_priv xhci_plat_zx279132 = {
	.extra_clk_name = "cci",
	.quirks = XHCI_TRB_OVERFETCH | XHCI_NO_SOFT_RETRY |
		  XHCI_SG_TRB_CACHE_SIZE_QUIRK,
	.plat_start = xhci_zx279133_plat_start,
	.pre_hcd_init = xhci_zx279132_pre_hcd_init,
	.post_hcd_remove = xhci_zx279133_post_hcd_remove,
	.resume_quirk = xhci_zx279133_resume_quirk,
	.post_resume_quirk = xhci_zx279133_post_resume_quirk,
};

static const struct of_device_id usb_xhci_of_match[] = {
	{
		.compatible = "zte,zx279132-xhci",
		.data = &xhci_plat_zx279132,
	}, {
		.compatible = "zte,zx279133-xhci",
		.data = &xhci_plat_zx279133,
	}, {
		.compatible = "generic-xhci",
	}, {
		.compatible = "xhci-platform",
	}, {
		.compatible = "marvell,armada-375-xhci",
		.data = &xhci_plat_marvell_armada,
	}, {
		.compatible = "marvell,armada-380-xhci",
		.data = &xhci_plat_marvell_armada,
	}, {
		.compatible = "marvell,armada3700-xhci",
		.data = &xhci_plat_marvell_armada3700,
	}, {
		.compatible = "brcm,xhci-brcm-v2",
		.data = &xhci_plat_brcm,
	}, {
		.compatible = "brcm,bcm2711-xhci",
		.data = &xhci_plat_brcm,
	}, {
		.compatible = "brcm,bcm7445-xhci",
		.data = &xhci_plat_brcm,
	},
	{},
};
MODULE_DEVICE_TABLE(of, usb_xhci_of_match);
#endif

static int xhci_plat_enable_extra_clk(struct xhci_hcd *xhci)
{
	struct xhci_plat_priv *priv = xhci_to_priv(xhci);

	return clk_prepare_enable(priv->extra_clk);
}

static void xhci_plat_disable_extra_clk(struct xhci_hcd *xhci)
{
	struct xhci_plat_priv *priv = xhci_to_priv(xhci);

	clk_disable_unprepare(priv->extra_clk);
}

int xhci_plat_probe(struct platform_device *pdev, struct device *sysdev, const struct xhci_plat_priv *priv_match)
{
	const struct hc_driver	*driver;
	struct device		*tmpdev;
	struct xhci_hcd		*xhci;
	struct resource         *res;
	struct usb_hcd		*hcd, *usb3_hcd;
	int			ret;
	int			irq;
	struct xhci_plat_priv	*priv;
	const struct of_device_id *of_match;

	if (usb_disabled())
		return -ENODEV;

	driver = &xhci_plat_hc_driver;

	irq = platform_get_irq(pdev, 0);
	if (irq < 0)
		return irq;

	if (!sysdev)
		sysdev = &pdev->dev;

	ret = dma_set_mask_and_coherent(sysdev, DMA_BIT_MASK(64));
	if (ret)
		return ret;

	pm_runtime_set_active(&pdev->dev);
	pm_runtime_use_autosuspend(&pdev->dev);
	pm_runtime_enable(&pdev->dev);
	pm_runtime_get_noresume(&pdev->dev);

	hcd = __usb_create_hcd(driver, sysdev, &pdev->dev,
			       dev_name(&pdev->dev), NULL);
	if (!hcd) {
		ret = -ENOMEM;
		goto disable_runtime;
	}

	hcd->regs = devm_platform_get_and_ioremap_resource(pdev, 0, &res);
	if (IS_ERR(hcd->regs)) {
		ret = PTR_ERR(hcd->regs);
		goto put_hcd;
	}

	hcd->rsrc_start = res->start;
	hcd->rsrc_len = resource_size(res);

	xhci = hcd_to_xhci(hcd);
	priv = hcd_to_xhci_priv(hcd);
	if (priv_match)
		*priv = *priv_match;

	xhci->allow_single_roothub = 1;

	/*
	 * Not all platforms have clks so it is not an error if the
	 * clock do not exist.
	 */
	xhci->reg_clk = devm_clk_get_optional(&pdev->dev, "reg");
	if (IS_ERR(xhci->reg_clk)) {
		ret = PTR_ERR(xhci->reg_clk);
		goto put_hcd;
	}

	xhci->clk = devm_clk_get_optional(&pdev->dev, NULL);
	if (IS_ERR(xhci->clk)) {
		ret = PTR_ERR(xhci->clk);
		goto put_hcd;
	}

	if (priv->extra_clk_name) {
		priv->extra_clk = devm_clk_get(&pdev->dev,
					       priv->extra_clk_name);
		if (IS_ERR(priv->extra_clk)) {
			ret = dev_err_probe(&pdev->dev, PTR_ERR(priv->extra_clk),
					    "failed to get %s clock\n",
					    priv->extra_clk_name);
			goto put_hcd;
		}
	}

	xhci->reset = devm_reset_control_array_get_optional_shared(&pdev->dev);
	if (IS_ERR(xhci->reset)) {
		ret = PTR_ERR(xhci->reset);
		goto put_hcd;
	}

	ret = reset_control_deassert(xhci->reset);
	if (ret)
		goto put_hcd;

	ret = xhci_plat_enable_extra_clk(xhci);
	if (ret)
		goto err_reset;

	ret = clk_prepare_enable(xhci->reg_clk);
	if (ret)
		goto disable_extra_clk;

	ret = clk_prepare_enable(xhci->clk);
	if (ret)
		goto disable_reg_clk;

	if (priv->pre_hcd_init) {
		ret = priv->pre_hcd_init(pdev, hcd);
		if (ret)
			goto disable_clk;
	}

	device_set_wakeup_capable(&pdev->dev, true);

	xhci->main_hcd = hcd;

	/* imod_interval is the interrupt moderation value in nanoseconds. */
	xhci->imod_interval = 40000;

	/* Iterate over all parent nodes for finding quirks */
	for (tmpdev = &pdev->dev; tmpdev; tmpdev = tmpdev->parent) {

		if (device_property_read_bool(tmpdev, "usb2-lpm-disable"))
			xhci->quirks |= XHCI_HW_LPM_DISABLE;

		if (device_property_read_bool(tmpdev, "usb3-lpm-capable"))
			xhci->quirks |= XHCI_LPM_SUPPORT;

		if (device_property_read_bool(tmpdev, "quirk-broken-port-ped"))
			xhci->quirks |= XHCI_BROKEN_PORT_PED;

		if (device_property_read_bool(tmpdev, "xhci-sg-trb-cache-size-quirk"))
			xhci->quirks |= XHCI_SG_TRB_CACHE_SIZE_QUIRK;

		if (device_property_read_bool(tmpdev, "write-64-hi-lo-quirk"))
			xhci->quirks |= XHCI_WRITE_64_HI_LO;

		if (device_property_read_bool(tmpdev, "xhci-missing-cas-quirk"))
			xhci->quirks |= XHCI_MISSING_CAS;

		if (device_property_read_bool(tmpdev, "xhci-skip-phy-init-quirk"))
			xhci->quirks |= XHCI_SKIP_PHY_INIT;

		device_property_read_u32(tmpdev, "imod-interval-ns",
					 &xhci->imod_interval);
		device_property_read_u16(tmpdev, "num-hc-interrupters",
					 &xhci->max_interrupters);
	}

	/*
	 * Drivers such as dwc3 manages PHYs themself (and rely on driver name
	 * matching for the xhci platform device).
	 */
	of_match = of_match_device(pdev->dev.driver->of_match_table, &pdev->dev);
	if (of_match) {
		hcd->usb_phy = devm_usb_get_phy_by_phandle(sysdev, "usb-phy", 0);
		if (IS_ERR(hcd->usb_phy)) {
			ret = PTR_ERR(hcd->usb_phy);
			if (ret == -EPROBE_DEFER)
				goto disable_clk;
			hcd->usb_phy = NULL;
		} else {
			ret = usb_phy_init(hcd->usb_phy);
			if (ret)
				goto disable_clk;
		}
	}

	hcd->tpl_support = of_usb_host_tpl_support(sysdev->of_node);

	if ((priv && (priv->quirks & XHCI_SKIP_PHY_INIT)) ||
	    (xhci->quirks & XHCI_SKIP_PHY_INIT))
		hcd->skip_phy_initialization = 1;

	if (priv && (priv->quirks & XHCI_SG_TRB_CACHE_SIZE_QUIRK))
		xhci->quirks |= XHCI_SG_TRB_CACHE_SIZE_QUIRK;

	ret = usb_add_hcd(hcd, irq, IRQF_SHARED);
	if (ret)
		goto disable_usb_phy;

	if (!xhci_has_one_roothub(xhci)) {
		xhci->shared_hcd = __usb_create_hcd(driver, sysdev, &pdev->dev,
						    dev_name(&pdev->dev), hcd);
		if (!xhci->shared_hcd) {
			ret = -ENOMEM;
			goto dealloc_usb2_hcd;
		}

		if (of_match) {
			xhci->shared_hcd->usb_phy = devm_usb_get_phy_by_phandle(sysdev,
										"usb-phy", 1);
			if (IS_ERR(xhci->shared_hcd->usb_phy)) {
				xhci->shared_hcd->usb_phy = NULL;
			} else {
				ret = usb_phy_init(xhci->shared_hcd->usb_phy);
				if (ret)
					dev_err(sysdev, "%s init usb3phy fail (ret=%d)\n",
						__func__, ret);
			}
		}

		xhci->shared_hcd->tpl_support = hcd->tpl_support;
	}

	usb3_hcd = xhci_get_usb3_hcd(xhci);
	if (usb3_hcd && GET_MAX_PSA_SIZE(xhci->hcc_params) >= 4 &&
	    !(xhci->quirks & XHCI_BROKEN_STREAMS))
		usb3_hcd->can_do_streams = 1;

	if (xhci->shared_hcd) {
		xhci->shared_hcd->rsrc_start = hcd->rsrc_start;
		xhci->shared_hcd->rsrc_len = hcd->rsrc_len;
		ret = usb_add_hcd(xhci->shared_hcd, irq, IRQF_SHARED);
		if (ret)
			goto put_usb3_hcd;
	}

	device_enable_async_suspend(&pdev->dev);
	pm_runtime_put_noidle(&pdev->dev);

	/*
	 * Prevent runtime pm from being on as default, users should enable
	 * runtime pm using power/control in sysfs.
	 */
	pm_runtime_forbid(&pdev->dev);

	return 0;


put_usb3_hcd:
	usb_put_hcd(xhci->shared_hcd);

dealloc_usb2_hcd:
	usb_remove_hcd(hcd);

disable_usb_phy:
	usb_phy_shutdown(hcd->usb_phy);

disable_clk:
	if (priv->post_hcd_remove)
		priv->post_hcd_remove(pdev, hcd);
	clk_disable_unprepare(xhci->clk);

disable_reg_clk:
	clk_disable_unprepare(xhci->reg_clk);

disable_extra_clk:
	xhci_plat_disable_extra_clk(xhci);

err_reset:
	reset_control_assert(xhci->reset);

put_hcd:
	usb_put_hcd(hcd);

disable_runtime:
	pm_runtime_put_noidle(&pdev->dev);
	pm_runtime_disable(&pdev->dev);

	return ret;
}
EXPORT_SYMBOL_GPL(xhci_plat_probe);

static int xhci_generic_plat_probe(struct platform_device *pdev)
{
	const struct xhci_plat_priv *priv_match;
	struct device *sysdev;
	int ret;

	/*
	 * sysdev must point to a device that is known to the system firmware
	 * or PCI hardware. We handle these three cases here:
	 * 1. xhci_plat comes from firmware
	 * 2. xhci_plat is child of a device from firmware (dwc3-plat)
	 * 3. xhci_plat is grandchild of a pci device (dwc3-pci)
	 */
	for (sysdev = &pdev->dev; sysdev; sysdev = sysdev->parent) {
		if (is_of_node(sysdev->fwnode) ||
			is_acpi_device_node(sysdev->fwnode))
			break;
		else if (dev_is_pci(sysdev))
			break;
	}

	if (!sysdev)
		sysdev = &pdev->dev;

	if (WARN_ON(!sysdev->dma_mask)) {
		/* Platform did not initialize dma_mask */
		ret = dma_coerce_mask_and_coherent(sysdev, DMA_BIT_MASK(64));
		if (ret)
			return ret;
	}

	if (pdev->dev.of_node)
		priv_match = of_device_get_match_data(&pdev->dev);
	else
		priv_match = dev_get_platdata(&pdev->dev);

	return xhci_plat_probe(pdev, sysdev, priv_match);
}

void xhci_plat_remove(struct platform_device *dev)
{
	struct usb_hcd	*hcd = platform_get_drvdata(dev);
	struct xhci_hcd	*xhci = hcd_to_xhci(hcd);
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);
	struct clk *clk = xhci->clk;
	struct clk *reg_clk = xhci->reg_clk;
	struct usb_hcd *shared_hcd = xhci->shared_hcd;

	xhci->xhc_state |= XHCI_STATE_REMOVING;
	pm_runtime_get_sync(&dev->dev);

	if (shared_hcd) {
		usb_remove_hcd(shared_hcd);
		xhci->shared_hcd = NULL;
	}

	usb_phy_shutdown(hcd->usb_phy);

	usb_remove_hcd(hcd);

	if (shared_hcd)
		usb_put_hcd(shared_hcd);

	clk_disable_unprepare(clk);
	clk_disable_unprepare(reg_clk);
	xhci_plat_disable_extra_clk(xhci);
	reset_control_assert(xhci->reset);
	if (priv->post_hcd_remove)
		priv->post_hcd_remove(dev, hcd);
	usb_put_hcd(hcd);

	pm_runtime_disable(&dev->dev);
	pm_runtime_put_noidle(&dev->dev);
	pm_runtime_set_suspended(&dev->dev);
}
EXPORT_SYMBOL_GPL(xhci_plat_remove);

static int xhci_plat_suspend_common(struct device *dev)
{
	struct usb_hcd	*hcd = dev_get_drvdata(dev);
	struct xhci_hcd	*xhci = hcd_to_xhci(hcd);
	int ret;

	if (pm_runtime_suspended(dev))
		pm_runtime_resume(dev);

	ret = xhci_priv_suspend_quirk(hcd);
	if (ret)
		return ret;
	/*
	 * xhci_suspend() needs `do_wakeup` to know whether host is allowed
	 * to do wakeup during suspend.
	 */
	ret = xhci_suspend(xhci, device_may_wakeup(dev));
	if (ret)
		return ret;

	if (!device_may_wakeup(dev) && (xhci->quirks & XHCI_SUSPEND_RESUME_CLKS)) {
		clk_disable_unprepare(xhci->clk);
		clk_disable_unprepare(xhci->reg_clk);
		xhci_plat_disable_extra_clk(xhci);
	}

	return 0;
}

static int xhci_plat_suspend(struct device *dev)
{
	struct usb_hcd	*hcd = dev_get_drvdata(dev);
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (xhci_sideband_check(hcd)) {
		priv->sideband_at_suspend = 1;
		dev_dbg(dev, "sideband instance active, skip suspend.\n");
		return 0;
	}

	return xhci_plat_suspend_common(dev);
}

static int xhci_plat_freeze(struct device *dev)
{
	return xhci_plat_suspend_common(dev);
}

static int xhci_plat_resume_common(struct device *dev, bool power_lost)
{
	struct usb_hcd	*hcd = dev_get_drvdata(dev);
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);
	struct xhci_hcd	*xhci = hcd_to_xhci(hcd);
	int ret;

	if (!device_may_wakeup(dev) && (xhci->quirks & XHCI_SUSPEND_RESUME_CLKS)) {
		ret = xhci_plat_enable_extra_clk(xhci);
		if (ret)
			return ret;

		ret = clk_prepare_enable(xhci->clk);
		if (ret) {
			xhci_plat_disable_extra_clk(xhci);
			return ret;
		}

		ret = clk_prepare_enable(xhci->reg_clk);
		if (ret) {
			clk_disable_unprepare(xhci->clk);
			xhci_plat_disable_extra_clk(xhci);
			return ret;
		}
	}

	ret = xhci_priv_resume_quirk(hcd);
	if (ret)
		goto disable_clks;

	ret = xhci_resume(xhci, power_lost || priv->power_lost, false);
	if (ret)
		goto disable_clks;

	ret = xhci_priv_post_resume_quirk(hcd);
	if (ret)
		goto disable_clks;

	pm_runtime_disable(dev);
	pm_runtime_set_active(dev);
	pm_runtime_enable(dev);

	return 0;

disable_clks:
	if (!device_may_wakeup(dev) && (xhci->quirks & XHCI_SUSPEND_RESUME_CLKS)) {
		clk_disable_unprepare(xhci->clk);
		clk_disable_unprepare(xhci->reg_clk);
		xhci_plat_disable_extra_clk(xhci);
	}

	return ret;
}

static int xhci_plat_resume(struct device *dev)
{
	struct usb_hcd	*hcd = dev_get_drvdata(dev);
	struct xhci_plat_priv *priv = hcd_to_xhci_priv(hcd);

	if (priv->sideband_at_suspend) {
		priv->sideband_at_suspend = 0;
		dev_dbg(dev, "sideband instance active, skip resume.\n");
		return 0;
	}

	return xhci_plat_resume_common(dev, false);
}

static int xhci_plat_thaw(struct device *dev)
{
	return xhci_plat_resume_common(dev, false);
}

static int xhci_plat_restore(struct device *dev)
{
	return xhci_plat_resume_common(dev, true);
}

static int __maybe_unused xhci_plat_runtime_suspend(struct device *dev)
{
	struct usb_hcd  *hcd = dev_get_drvdata(dev);
	struct xhci_hcd *xhci = hcd_to_xhci(hcd);
	int ret;

	ret = xhci_priv_suspend_quirk(hcd);
	if (ret)
		return ret;

	return xhci_suspend(xhci, true);
}

static int __maybe_unused xhci_plat_runtime_resume(struct device *dev)
{
	struct usb_hcd  *hcd = dev_get_drvdata(dev);
	struct xhci_hcd *xhci = hcd_to_xhci(hcd);

	return xhci_resume(xhci, false, true);
}

const struct dev_pm_ops xhci_plat_pm_ops = {
	.suspend = pm_sleep_ptr(xhci_plat_suspend),
	.resume = pm_sleep_ptr(xhci_plat_resume),
	.freeze = pm_sleep_ptr(xhci_plat_freeze),
	.thaw = pm_sleep_ptr(xhci_plat_thaw),
	.poweroff = pm_sleep_ptr(xhci_plat_freeze),
	.restore = pm_sleep_ptr(xhci_plat_restore),

	SET_RUNTIME_PM_OPS(xhci_plat_runtime_suspend,
			   xhci_plat_runtime_resume,
			   NULL)
};
EXPORT_SYMBOL_GPL(xhci_plat_pm_ops);

#ifdef CONFIG_ACPI
static const struct acpi_device_id usb_xhci_acpi_match[] = {
	/* XHCI-compliant USB Controller */
	{ "PNP0D10", },
	{ "PNP0D15", },
	{ }
};
MODULE_DEVICE_TABLE(acpi, usb_xhci_acpi_match);
#endif

static struct platform_driver usb_generic_xhci_driver = {
	.probe	= xhci_generic_plat_probe,
	.remove = xhci_plat_remove,
	.shutdown = usb_hcd_platform_shutdown,
	.driver	= {
		.name = "xhci-hcd",
		.pm = &xhci_plat_pm_ops,
		.of_match_table = of_match_ptr(usb_xhci_of_match),
		.acpi_match_table = ACPI_PTR(usb_xhci_acpi_match),
	},
};
MODULE_ALIAS("platform:xhci-hcd");

static int __init xhci_plat_init(void)
{
	xhci_init_driver(&xhci_plat_hc_driver, &xhci_plat_overrides);
	return platform_driver_register(&usb_generic_xhci_driver);
}
module_init(xhci_plat_init);

static void __exit xhci_plat_exit(void)
{
	platform_driver_unregister(&usb_generic_xhci_driver);
}
module_exit(xhci_plat_exit);

MODULE_DESCRIPTION("xHCI Platform Host Controller Driver");
MODULE_LICENSE("GPL");
