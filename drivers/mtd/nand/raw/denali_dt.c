// SPDX-License-Identifier: GPL-2.0
/*
 * NAND Flash Controller Device Driver for DT
 *
 * Copyright © 2011, Picochip.
 */

#include <linux/bitops.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/kernel.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/reset.h>

#include "denali.h"

struct denali_dt {
	struct denali_controller controller;
	struct clk *clk;	/* core clock */
	struct clk *clk_x;	/* bus interface clock */
	struct clk *clk_ecc;	/* ECC circuit clock */
	struct reset_control *rst;	/* core reset */
	struct reset_control *rst_reg;	/* register reset */
};

struct denali_dt_data {
	unsigned int revision;
	unsigned int caps;
	unsigned int oob_skip_bytes;
	const struct nand_ecc_caps *ecc_caps;
};

NAND_ECC_CAPS_SINGLE(denali_socfpga_ecc_caps, denali_calc_ecc_bytes,
		     512, 8, 15);
static const struct denali_dt_data denali_socfpga_data = {
	.caps = DENALI_CAP_HW_ECC_FIXUP,
	.oob_skip_bytes = 2,
	.ecc_caps = &denali_socfpga_ecc_caps,
};

NAND_ECC_CAPS_SINGLE(denali_uniphier_v5a_ecc_caps, denali_calc_ecc_bytes,
		     1024, 8, 16, 24);
static const struct denali_dt_data denali_uniphier_v5a_data = {
	.caps = DENALI_CAP_HW_ECC_FIXUP |
		DENALI_CAP_DMA_64BIT,
	.oob_skip_bytes = 8,
	.ecc_caps = &denali_uniphier_v5a_ecc_caps,
};

NAND_ECC_CAPS_SINGLE(denali_uniphier_v5b_ecc_caps, denali_calc_ecc_bytes,
		     1024, 8, 16);
static const struct denali_dt_data denali_uniphier_v5b_data = {
	.revision = 0x0501,
	.caps = DENALI_CAP_HW_ECC_FIXUP |
		DENALI_CAP_DMA_64BIT,
	.oob_skip_bytes = 8,
	.ecc_caps = &denali_uniphier_v5b_ecc_caps,
};

/* ZTE ZX279133/ZX279132 Denali supports 4-bit and 8-bit BCH per 512-byte step. */
NAND_ECC_CAPS_SINGLE(denali_zte_zx279133_ecc_caps, denali_calc_ecc_bytes,
		     512, 4, 8);
static const struct denali_dt_data denali_zte_zx279133_data = {
	.caps = DENALI_CAP_HW_ECC_FIXUP | DENALI_CAP_NO_DMA |
		DENALI_CAP_ZTE_AUTO_ECC,
	.oob_skip_bytes = 2,
	.ecc_caps = &denali_zte_zx279133_ecc_caps,
};

static void denali_dt_read_zte_strap_ecc(struct denali_controller *denali)
{
	struct regmap *boot_ctrl;
	u32 mask, val, mode;

	if (of_property_read_u32(denali->dev->of_node,
				 "nand-ecc-strength-mask", &mask) || !mask)
		return;

	boot_ctrl = syscon_regmap_lookup_by_compatible("zxic,boot-ctrl");
	if (IS_ERR(boot_ctrl))
		return;

	if (regmap_read(boot_ctrl, 0, &val))
		return;

	mode = (val & mask) >> __ffs(mask);
	if (mode == 0)
		denali->strap_ecc_strength = 4;
	else if (mode == 1)
		denali->strap_ecc_strength = 8;
}

static const struct of_device_id denali_nand_dt_ids[] = {
	{
		.compatible = "zxic,zx-denali-nand",
		.data = &denali_zte_zx279133_data,
	},
	{
		.compatible = "altr,socfpga-denali-nand",
		.data = &denali_socfpga_data,
	},
	{
		.compatible = "socionext,uniphier-denali-nand-v5a",
		.data = &denali_uniphier_v5a_data,
	},
	{
		.compatible = "socionext,uniphier-denali-nand-v5b",
		.data = &denali_uniphier_v5b_data,
	},
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, denali_nand_dt_ids);

static int denali_dt_chip_init(struct denali_controller *denali,
			       struct device_node *chip_np)
{
	struct denali_chip *dchip;
	struct device_node *flash_np = chip_np;
	bool direct_partitions = of_device_is_compatible(chip_np,
						"fixed-partitions");
	u32 bank, max_banks;
	int nsels, i, ret;

	if (of_device_is_compatible(chip_np, "dynamic-partitions")) {
		if (!(denali->caps & DENALI_CAP_READ_ONLY) ||
		    of_property_read_u32(denali->dev->of_node, "max-banks",
					 &max_banks) || max_banks != 1 ||
		    of_property_present(chip_np, "reg"))
			return -EINVAL;
		direct_partitions = true;
	}

	nsels = of_property_count_u32_elems(chip_np, "reg");
	if (nsels < 0 && direct_partitions) {
		/*
		 * Some bootloader FDTs place the fixed-partitions node directly
		 * below the Denali controller. The controller describes one NAND
		 * bank; keep that proven FDT layout and attach the partition parser
		 * to the controller node instead of treating "partitions" as a
		 * chip-select node.
		 */
		nsels = 1;
		flash_np = denali->dev->of_node;
	} else if (nsels < 0) {
		return nsels;
	}
	if (!nsels)
		return -EINVAL;

	dchip = devm_kzalloc(denali->dev, struct_size(dchip, sels, nsels),
			     GFP_KERNEL);
	if (!dchip)
		return -ENOMEM;

	dchip->nsels = nsels;

	for (i = 0; i < nsels; i++) {
		if (direct_partitions && flash_np != chip_np) {
			if (i)
				return -EINVAL;
			bank = 0;
		} else {
			ret = of_property_read_u32_index(chip_np, "reg", i, &bank);
			if (ret)
				return ret;
		}

		dchip->sels[i].bank = bank;
	}

	nand_set_flash_node(&dchip->chip, flash_np);
	if (direct_partitions && flash_np != chip_np)
		dev_info(denali->dev,
			 "using controller partition table with NAND bank 0\n");

	return denali_chip_init(denali, dchip);
}

static int denali_dt_boot_mode_matches(struct device *dev)
{
#if IS_ENABLED(CONFIG_MFD_SYSCON)
	u32 mask, match, val;
	struct regmap *boot_ctrl;
	int ret;

	if (of_property_read_u32(dev->of_node, "zte,boot-mode-mask", &mask))
		return 0;

	ret = of_property_read_u32(dev->of_node, "zte,boot-mode-match",
				   &match);
	if (ret)
		return dev_err_probe(dev, ret, "missing zte,boot-mode-match\n");

	boot_ctrl = syscon_regmap_lookup_by_compatible("zxic,boot-ctrl");
	if (IS_ERR(boot_ctrl))
		return dev_err_probe(dev, PTR_ERR(boot_ctrl),
				     "failed to get boot-ctrl syscon\n");

	ret = regmap_read(boot_ctrl, 0, &val);
	if (ret)
		return ret;

	if ((val & mask) != (match & mask))
		return -ENODEV;
#endif
	return 0;
}

static int denali_dt_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct denali_dt *dt;
	const struct denali_dt_data *data;
	struct denali_controller *denali;
	int ret;

	ret = denali_dt_boot_mode_matches(dev);
	if (ret)
		return ret;

	dt = devm_kzalloc(dev, sizeof(*dt), GFP_KERNEL);
	if (!dt)
		return -ENOMEM;
	denali = &dt->controller;

	data = of_device_get_match_data(dev);
	if (WARN_ON(!data))
		return -EINVAL;

	denali->revision = data->revision;
	denali->caps = data->caps;
	denali->oob_skip_bytes = data->oob_skip_bytes;
	denali->ecc_caps = data->ecc_caps;

	if (of_machine_is_compatible("zte,133") &&
	    of_device_is_compatible(dev->of_node, "zxic,zx-denali-nand") &&
	    of_property_read_bool(dev->of_node, "bbt-use-ram"))
		denali->caps |= DENALI_CAP_READ_ONLY;

	denali->dev = dev;
	if (denali->caps & DENALI_CAP_ZTE_AUTO_ECC)
		denali_dt_read_zte_strap_ecc(denali);

	denali->irq = platform_get_irq(pdev, 0);
	if (denali->irq < 0)
		return denali->irq;

	denali->reg = devm_platform_ioremap_resource_byname(pdev, "denali_reg");
	if (IS_ERR(denali->reg))
		return PTR_ERR(denali->reg);

	denali->host = devm_platform_ioremap_resource_byname(pdev, "nand_data");
	if (IS_ERR(denali->host))
		return PTR_ERR(denali->host);

	dt->clk = devm_clk_get_enabled(dev, "nand");
	if (IS_ERR(dt->clk))
		return PTR_ERR(dt->clk);

	dt->clk_x = devm_clk_get_enabled(dev, "nand_x");
	if (IS_ERR(dt->clk_x))
		return PTR_ERR(dt->clk_x);

	dt->clk_ecc = devm_clk_get_enabled(dev, "ecc");
	if (IS_ERR(dt->clk_ecc))
		return PTR_ERR(dt->clk_ecc);

	dt->rst = devm_reset_control_get_optional_shared(dev, "nand");
	if (IS_ERR(dt->rst))
		return PTR_ERR(dt->rst);

	dt->rst_reg = devm_reset_control_get_optional_shared(dev, "reg");
	if (IS_ERR(dt->rst_reg))
		return PTR_ERR(dt->rst_reg);

	denali->clk_rate = clk_get_rate(dt->clk);
	denali->clk_x_rate = clk_get_rate(dt->clk_x);

	/*
	 * Deassert the register reset, and the core reset in this order.
	 * Deasserting the core reset while the register reset is asserted
	 * will cause unpredictable behavior in the controller.
	 */
	ret = reset_control_deassert(dt->rst_reg);
	if (ret)
		return ret;

	ret = reset_control_deassert(dt->rst);
	if (ret)
		goto out_assert_rst_reg;

	/*
	 * When the reset is deasserted, the initialization sequence is kicked
	 * (bootstrap process). The driver must wait until it finished.
	 * Otherwise, it will result in unpredictable behavior.
	 */
	usleep_range(200, 1000);

	ret = denali_init(denali);
	if (ret)
		goto out_assert_rst;

	for_each_child_of_node_scoped(dev->of_node, np) {
		ret = denali_dt_chip_init(denali, np);
		if (ret)
			goto out_remove_denali;
	}

	platform_set_drvdata(pdev, dt);

	return 0;

out_remove_denali:
	denali_remove(denali);
out_assert_rst:
	reset_control_assert(dt->rst);
out_assert_rst_reg:
	reset_control_assert(dt->rst_reg);

	return ret;
}

static void denali_dt_remove(struct platform_device *pdev)
{
	struct denali_dt *dt = platform_get_drvdata(pdev);

	denali_remove(&dt->controller);
	reset_control_assert(dt->rst);
	reset_control_assert(dt->rst_reg);
}

static struct platform_driver denali_dt_driver = {
	.probe		= denali_dt_probe,
	.remove		= denali_dt_remove,
	.driver		= {
		.name	= "denali-nand-dt",
		.of_match_table	= denali_nand_dt_ids,
	},
};
module_platform_driver(denali_dt_driver);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Jamie Iles");
MODULE_DESCRIPTION("DT driver for Denali NAND controller");
