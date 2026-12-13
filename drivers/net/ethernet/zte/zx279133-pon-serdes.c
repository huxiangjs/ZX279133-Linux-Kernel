// SPDX-License-Identifier: GPL-2.0-only
/*
 * Declarative SoC × Optical-Mode PON SerDes & PLL Hardware Abstraction Layer
 * for ZTE ZX279133 and ZX279132 (GPON, XG-PON1, XGS-PON, EPON, 10G-EPON Asym/Sym).
 */
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>

#include "zx279133-pon.h"

/*
 * Vendor PON SerDes 49-word profiles for ZX279133 SoC (np_133.ko, cputype=8) (cputype=8):
 * - mode 0: EPON (1.25G/1.25G)
 * - mode 1: 10G-EPON Asymmetric (10.3125G/1.25G)
 * - mode 4: 10G-EPON Symmetric (10.3125G/10.3125G)
 * - mode 6: GPON (2.488G/1.244G)
 * - mode 7: 10G XG-PON1 Asymmetric (9.953G/2.488G)
 * - mode 8: 10G XGS-PON Symmetric (9.953G/9.953G)
 */
static const u32 zx279133_pon_gpon_profile[49] = {
	0xe0000004, 0x50a840a1, 0x013e860f, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238720,
	0x80000300, 0x00070000, 0x0c633830, 0x00000e46,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x85a85100, 0x00000000, 0x03006b2a, 0x64002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x63f48091, 0x01000000, 0x10cb3f00,
	0xa9404000, 0x10670002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x8028c000, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279133_pon_epon_profile[49] = {
	0xe0000004, 0x4fa840a1, 0x013e860f, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238720,
	0x80000000, 0x00020000, 0x0c633830, 0x00000007,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0xc5a85100, 0x00000000, 0x01002a2a, 0x66002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x00648091, 0x01000000, 0x00003700,
	0xa9404000, 0x10640002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x80000007, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279133_pon_xgpon_profile[49] = {
	0xe0000004, 0x50a840a1, 0x013e860f, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238520,
	0x80000200, 0x00030000, 0x0c633830, 0x00000007,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x00000000, 0x0f002b2a, 0x60002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x63f48091, 0x01000000, 0x10cb3f00,
	0xa9404000, 0x10670002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x802dc100, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279133_pon_xgspon_profile[49] = {
	0xe0000004, 0x50a840a1, 0x013e860f, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238120,
	0x80001000, 0x00020000, 0x0c633830, 0x00000e46,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x00000000, 0x0f002b2a, 0x60002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x63f48091, 0x01000000, 0x10cb3f00,
	0xa9404000, 0x10670002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x802dc500, 0x000000ff, 0x55555555,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279133_pon_10gepon_asym_profile[49] = {
	0xe0000004, 0x50a840a1, 0x013e864f, 0x0418c1f3,
	0x0000004c, 0x00290000, 0x00ff8000, 0x00238220,
	0x80000100, 0x00050000, 0x0c633830, 0x00000e46,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x02000000, 0x4f002b2a, 0x60002220,
	0x34000003, 0x00000d00, 0x00000080, 0x00000000,
	0x200574a8, 0x67748093, 0x01000000, 0x40003f00,
	0xa9404000, 0x10108002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000201c, 0x8028e100, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279133_pon_10gepon_sym_profile[49] = {
	0xe0000004, 0x50a840a1, 0x013e864f, 0x0210c073,
	0x00000048, 0x00000000, 0x00ff8000, 0x00238120,
	0x80001000, 0x00020000, 0x0c633830, 0x00000e46,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a85100, 0x00000000, 0x4f002b2a, 0x60002200,
	0x34000003, 0x00000100, 0x00000080, 0x00000000,
	0x200554a8, 0x67748091, 0x01000000, 0x40003f00,
	0xa9404000, 0x10670002, 0x000000da, 0xf20000c8,
	0x103f103f, 0x01000200, 0x00020001, 0x10000000,
	0x0000001c, 0x802dc500, 0x000000ff, 0x55555500,
	0x55555555, 0x00555555, 0x30000818, 0x40002000,
	0x0000000c, 0x01000000, 0x00000080, 0x00010000,
	0x00000000,
};

/*
 * Vendor ZX279132 PON SerDes 49-word profiles recovered from G7615 CT
 * plat_132.ko (mode_*_cfg @ 0x2a88..0x3774, paired with AN1 PLL @ 0x16010000):
 * - EPON (1.25G/1.25G):                mode_epon_cfg @ 0x2a88
 * - 10G-EPON Asymmetric (10.3G/1.25G): mode_10g_epon_nsyn_dpll_cfg @ 0x2c50
 * - 10G-EPON Symmetric (10.3G/10.3G):  mode_10g_epon_syn_cfg @ 0x31b0
 * - GPON (2.488G/1.244G):              mode_gpon_cfg @ 0x33b4
 * - 10G XG-PON1 Asymmetric (10G/2.5G): mode_xgpon_nsyn_cfg @ 0x357c
 * - 10G XGS-PON Symmetric (10G/10G):   mode_xgpon_syn_cfg @ 0x3774
 */
static const u32 zx279132_pon_gpon_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0105c787, 0x18d80200,
	0x21965008, 0x00190002, 0x00000800, 0x00020325,
	0x8f000000, 0x0047000a, 0x0c633930, 0x00000007,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x03a81140, 0x00000000, 0x030068ea, 0x24092210,
	0x00000009, 0x00000000, 0x00000080, 0x00000000,
	0x200514a8, 0x00000091, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000001c, 0x00000000, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279132_pon_epon_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0105c787, 0x19000200,
	0x21965008, 0x00190002, 0x00000800, 0x00020125,
	0x8f000000, 0x0045000a, 0x0c633930, 0x00000007,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x03a81140, 0x00000000, 0x010058ea, 0x26292210,
	0x00000029, 0x00000000, 0x00000080, 0x00000000,
	0x200514a8, 0x00000091, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000001c, 0x00000000, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279132_pon_xgpon_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0105c787, 0x18d80200,
	0x21965008, 0x00190002, 0x00000800, 0x00020525,
	0x8f000300, 0x0043000a, 0x0c633930, 0x000000ab,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x05a81140, 0x00000000, 0x0f00296a, 0xa00d2210,
	0x0000000d, 0x00000000, 0x00000080, 0x00000000,
	0x200514a8, 0x00000091, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000001c, 0x00000100, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279132_pon_xgspon_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0105c787, 0x18d80200,
	0x21965008, 0x00190002, 0x00000800, 0x00020125,
	0x8f000300, 0x0042000a, 0x0c633930, 0x000000ab,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x04681140, 0x00000000, 0x0f00281a, 0xa00d2210,
	0x0000000d, 0x00000000, 0x00000080, 0x00000000,
	0x200514a8, 0x00000091, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000005c, 0x00000500, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279132_pon_10gepon_asym_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0145c787, 0x04000300,
	0x21965008, 0x00190002, 0x00000800, 0x00020425,
	0x8f000000, 0x0045000a, 0x0c633930, 0x00000aa8,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x04681140, 0x00000000, 0x8f04281a, 0xa00d2230,
	0x0000000d, 0x00000400, 0x00000080, 0x00000000,
	0x200554a8, 0x00002013, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000005c, 0x00000100, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};

static const u32 zx279132_pon_10gepon_sym_profile[49] = {
	0x2af8c874, 0x41d124a0, 0x0145c787, 0x19000200,
	0x21965008, 0x00190002, 0x00000800, 0x00020125,
	0x8f000504, 0x0042000a, 0x0c633930, 0x00000aa8,
	0x00000020, 0x00002000, 0x00000000, 0x00ff0000,
	0x04681140, 0x00000000, 0x8f00281a, 0xa00d2210,
	0x0000000d, 0x00000000, 0x00000080, 0x00000000,
	0x200514a8, 0x00000091, 0x01000000, 0x00003a00,
	0x005fff0f, 0x00000002, 0x000000da, 0x00000048,
	0x00000000, 0x00000400, 0xffff0000, 0x10000000,
	0x0000005c, 0x00000500, 0xa352943f, 0x33333333,
	0x33333333, 0x03003333, 0x00000818, 0x0000000d,
	0x00000000, 0x00000000, 0x00000080, 0x00010000,
	0x00000000,
};



static const struct zx279133_pon_serdes_desc zx279133_pon_serdes_descs[] = {
	/* ZX279133 (133 / 133s) 6 optical modes */
	{
		.mode = ZTE_PON_MODE_EPON,
		.is_zx279132 = false,
		.is_epon = true,
		.mac_mode = 1,
		.pll_cfg0 = 0x20101054U,
		.pll_cfg1 = 0x04000000U,
		.seq_name = "oem-epon",
		.profile = zx279133_pon_epon_profile,
	},
	{
		.mode = ZTE_PON_MODE_10GEPON_ASYM,
		.is_zx279132 = false,
		.is_epon = true,
		.mac_mode = 4,
		.pll_cfg0 = 0x20101054U,
		.pll_cfg1 = 0x04000000U,
		.seq_name = "oem-epon",
		.profile = zx279133_pon_10gepon_asym_profile,
	},
	{
		.mode = ZTE_PON_MODE_10GEPON_SYM,
		.is_zx279132 = false,
		.is_epon = true,
		.mac_mode = 6,
		.pll_cfg0 = 0x20101054U,
		.pll_cfg1 = 0x04000000U,
		.seq_name = "oem-epon",
		.profile = zx279133_pon_10gepon_sym_profile,
	},
	{
		.mode = ZTE_PON_MODE_GPON,
		.is_zx279132 = false,
		.is_epon = false,
		.mac_mode = 0,
		.pll_cfg0 = 0x00202054U,
		.pll_cfg1 = 0x042673e2U,
		.seq_name = "oem-gpon",
		.profile = zx279133_pon_gpon_profile,
	},
	{
		.mode = ZTE_PON_MODE_XGSPON,
		.is_zx279132 = false,
		.is_epon = false,
		.mac_mode = 7,
		.pll_cfg0 = 0x00202054U,
		.pll_cfg1 = 0x042673e2U,
		.seq_name = "oem-xgspon",
		.profile = zx279133_pon_xgspon_profile,
	},
	{
		.mode = ZTE_PON_MODE_XGPON,
		.is_zx279132 = false,
		.is_epon = false,
		.mac_mode = 3,
		.pll_cfg0 = 0x00202054U,
		.pll_cfg1 = 0x042673e2U,
		.seq_name = "oem-xgpon",
		.profile = zx279133_pon_xgpon_profile,
	},
	/* ZX279132 (AN1 PLL @ 0x16010000) 6 optical modes */
	{
		.mode = ZTE_PON_MODE_EPON,
		.is_zx279132 = true,
		.is_epon = true,
		.mac_mode = 1,
		.pll_cfg0 = 0x00202855U,
		.pll_cfg1 = 0x0a000000U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_epon_profile,
	},
	{
		.mode = ZTE_PON_MODE_10GEPON_ASYM,
		.is_zx279132 = true,
		.is_epon = true,
		.mac_mode = 4,
		.pll_cfg0 = 0x00202855U,
		.pll_cfg1 = 0x0a000000U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_10gepon_asym_profile,
	},
	{
		.mode = ZTE_PON_MODE_10GEPON_SYM,
		.is_zx279132 = true,
		.is_epon = true,
		.mac_mode = 6,
		.pll_cfg0 = 0x00202855U,
		.pll_cfg1 = 0x0a000000U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_10gepon_sym_profile,
	},
	{
		.mode = ZTE_PON_MODE_GPON,
		.is_zx279132 = true,
		.is_epon = false,
		.mac_mode = 0,
		.pll_cfg0 = 0x20202054U,
		.pll_cfg1 = 0x0a2673e3U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_gpon_profile,
	},
	{
		.mode = ZTE_PON_MODE_XGSPON,
		.is_zx279132 = true,
		.is_epon = false,
		.mac_mode = 7,
		.pll_cfg0 = 0x20202054U,
		.pll_cfg1 = 0x0a2673e3U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_xgspon_profile,
	},
	{
		.mode = ZTE_PON_MODE_XGPON,
		.is_zx279132 = true,
		.is_epon = false,
		.mac_mode = 3,
		.pll_cfg0 = 0x20202054U,
		.pll_cfg1 = 0x0a2673e3U,
		.seq_name = "zx279132-an1",
		.profile = zx279132_pon_xgpon_profile,
	},
};

const struct zx279133_pon_serdes_desc *
zx279133_pon_serdes_lookup(bool is_zx279132, u8 *mode_inout)
{
	unsigned int i;
	u8 mode = mode_inout ? *mode_inout : ZTE_PON_MODE_XGPON;

	for (i = 0; i < ARRAY_SIZE(zx279133_pon_serdes_descs); i++) {
		const struct zx279133_pon_serdes_desc *d =
			&zx279133_pon_serdes_descs[i];

		if (d->is_zx279132 == is_zx279132 && d->mode == mode)
			return d;
	}

	if (mode_inout)
		*mode_inout = ZTE_PON_MODE_XGPON;
	return is_zx279132 ? &zx279133_pon_serdes_descs[11] :
			     &zx279133_pon_serdes_descs[5];
}

void zx279133_pon_serdes_isolate(struct zx279133_pon *pon)
{
	u32 val;

	if (!pon || pon->is_zx279132 || !pon->pon_serdes_base ||
	    !pon->topcrm_base)
		return;
	if (!(readl(pon->topcrm_base + 0x44) & BIT(0)) ||
	    (readl(pon->topcrm_base + 0x70) & GENMASK(1, 0)) != GENMASK(1, 0))
		return;

	/*
	 * OEM np.ko zteChangePonMode(): squelch SerDes RX/CDR (+0x90 BIT(14),
	 * +0x40 BIT(15)) WITHOUT clearing SerDes clock output (+0x54 BIT(0))
	 * so the synchronous PON_TOP MAC mux (pon_base + 0x18) retains its
	 * source clock while switching MAC domains.
	 */
	val = readl(pon->pon_serdes_base + 0x90);
	writel((val & ~GENMASK(14, 13)) | BIT(14), pon->pon_serdes_base + 0x90);
	val = readl(pon->pon_serdes_base + 0x40);
	writel(val | BIT(15), pon->pon_serdes_base + 0x40);
	(void)readl(pon->pon_serdes_base + 0x40);
}

void zx279133_pon_serdes_unlock(struct zx279133_pon *pon)
{
	if (!pon || !pon->pon_serdes_base || !pon->topcrm_base)
		return;
	if (!(readl(pon->topcrm_base + 0x44) & BIT(0)) ||
	    (readl(pon->topcrm_base + 0x70) & GENMASK(1, 0)) != GENMASK(1, 0))
		return;

	writel(readl(pon->pon_serdes_base + 0x90) & ~GENMASK(14, 13),
	       pon->pon_serdes_base + 0x90);
	writel(readl(pon->pon_serdes_base + 0x40) & ~BIT(15),
	       pon->pon_serdes_base + 0x40);
	(void)readl(pon->pon_serdes_base + 0x40);
}

static void zx279133_pon_write_serdes_profile(struct zx279133_pon *pon,
					      const u32 *profile,
					      bool override_a0)
{
	unsigned int i;

	for (i = 0; i < 49; i++) {
		u32 reg_val = profile[i];

		if (override_a0 && i == 40)
			reg_val = pon->gpon_serdes_a0;
		writel(reg_val, pon->pon_serdes_base + i * 4);
	}
}

static void zx279132_pon_serdes_hw_init(struct zx279133_pon *pon,
					const struct zx279133_pon_serdes_desc *desc,
					bool force)
{
	const u32 *profile = desc->profile;
	bool epon_pll = desc->is_epon;
	u32 cfg0 = desc->pll_cfg0;
	u32 cfg1 = desc->pll_cfg1;
	u32 val;
	unsigned int i;
	int ret;

	if (!force &&
	    (readl(pon->pon_serdes_pll_base + 0x20) & BIT(0)) &&
	    (readl(pon->pon_serdes_base + 0xd0) & BIT(0)) &&
	    readl(pon->topcrm_base + 0xc0) == cfg0 &&
	    readl(pon->pon_serdes_base + 0x1c) == profile[0x1c / 4] &&
	    readl(pon->pon_serdes_base + 0x48) == profile[0x48 / 4] &&
	    readl(pon->pon_serdes_base + 0x94) == profile[0x94 / 4]) {
		pon->serdes_sequence = "zx279132-retained";
		pon->first_pll_status = readl(pon->pon_serdes_base + 0xd0);
		return;
	}

	val = readl(pon->topcrm_base + 0x10);
	writel((val & ~GENMASK(5, 4)) | BIT(5), pon->topcrm_base + 0x10);
	writel(cfg0, pon->topcrm_base + 0xc0);
	writel(cfg1, pon->topcrm_base + 0xc4);
	writel(cfg1 | BIT(28), pon->topcrm_base + 0xc4);

	val = readl(pon->topcrm_base + 0x0c);
	writel(val | BIT(9), pon->topcrm_base + 0x0c);
	val = readl(pon->topcrm_base + 0x0c);
	writel(val & ~BIT(8), pon->topcrm_base + 0x0c);

	val = readl(pon->topcrm_base + 0x70);
	writel(val & ~BIT(0), pon->topcrm_base + 0x70);
	val = readl(pon->topcrm_base + 0x70);
	writel(val & ~BIT(1), pon->topcrm_base + 0x70);
	usleep_range(10000, 11000);
	val = readl(pon->topcrm_base + 0x70);
	writel(val | BIT(0), pon->topcrm_base + 0x70);
	val = readl(pon->topcrm_base + 0x70);
	writel(val | BIT(1), pon->topcrm_base + 0x70);
	udelay(50);

	writel(0xffffffffU, pon->pon_base + 0x44);
	writel(1U, pon->pon_base + 0x80);

	writel(0x2af8c074U, pon->pon_serdes_pll_base + 0x00);
	writel(0x447424a0U, pon->pon_serdes_pll_base + 0x04);
	writel(epon_pll ? 0x01050707U : 0x01050700U,
	       pon->pon_serdes_pll_base + 0x08);
	writel(0x00000107U, pon->pon_serdes_pll_base + 0x0c);
	writel(0x00003100U, pon->pon_serdes_pll_base + 0x10);
	writel(0x4000003aU, pon->pon_serdes_pll_base + 0x14);
	writel(0x00000002U, pon->pon_serdes_pll_base + 0x18);
	writel(epon_pll ? 0x00130200U : 0x00130000U,
	       pon->pon_serdes_pll_base + 0x1c);
	writel(0x00003101U, pon->pon_serdes_pll_base + 0x10);

	if (readl_poll_timeout(pon->pon_serdes_pll_base + 0x20, val,
			       val & BIT(0), 200, 20000))
		dev_warn(pon->dev,
			 "ZX279132 PON AN1 PLL lock pending (0x16010020=%#x)\n",
			 val);

	for (i = 0; i < 49; i++)
		writel(profile[i], pon->pon_serdes_base + i * 4);

	val = readl(pon->pon_serdes_base + 0x90);
	writel((val & ~GENMASK(14, 13)) | BIT(14),
	       pon->pon_serdes_base + 0x90);
	val = readl(pon->pon_serdes_base + 0x40);
	writel(val | BIT(15), pon->pon_serdes_base + 0x40);
	val = readl(pon->pon_serdes_base + 0x7c);
	writel(val | BIT(30), pon->pon_serdes_base + 0x7c);
	val = readl(pon->pon_serdes_base + 0x7c);
	writel((val & 0xc0ffffffU) | 0x15000000U, pon->pon_serdes_base + 0x7c);
	val = readl(pon->pon_serdes_base + 0x80);
	writel(val | BIT(12), pon->pon_serdes_base + 0x80);
	val = readl(pon->pon_serdes_base + 0x80);
	writel((val & 0xfffff000U) | 0x00000ff0U, pon->pon_serdes_base + 0x80);
	val = readl(pon->pon_serdes_base + 0x80);
	writel(val | BIT(28), pon->pon_serdes_base + 0x80);
	val = readl(pon->pon_serdes_base + 0x80);
	writel((val & 0xf000ffffU) | 0x0ff00000U, pon->pon_serdes_base + 0x80);
	writel(0x00808020U, pon->pon_serdes_base + 0xb4);
	writel(0x20200000U, pon->pon_serdes_base + 0xb0);
	val = readl(pon->pon_serdes_base + 0x54);
	writel(val | BIT(0), pon->pon_serdes_base + 0x54);

	pon->serdes_sequence = desc->seq_name;
	ret = readl_poll_timeout(pon->pon_serdes_base + 0xd0, val,
				 val & BIT(0), 1000, 80000);
	pon->first_pll_status = val;
	if (ret)
		dev_warn(pon->dev,
			 "ZX279132 PON SerDes PLL lock pending (an1=%#x, pll=%#x, rx=%#x), continuing XGMAC init\n",
			 readl(pon->pon_serdes_pll_base + 0x20), val,
			 readl(pon->pon_serdes_base + 0xe4));
}

int zx279133_pon_serdes_apply(struct zx279133_pon *pon,
			      const struct zx279133_pon_serdes_desc *desc,
			      bool keep_profile, bool force,
			      u32 saved_mux)
{
	const u32 *profile = desc->profile;
	u32 cfg0 = desc->pll_cfg0;
	u32 cfg1 = desc->pll_cfg1;
	u8 mode = desc->mode;
	bool factory_gpon = pon->has_gpon_serdes_a0 && mode == ZTE_PON_MODE_GPON;
	unsigned int attempt, i;
	u32 val;
	int ret = 0;

	if (pon->is_zx279132) {
		zx279132_pon_serdes_hw_init(pon, desc, force);
		return 0;
	}

	if (desc->is_epon) {
		val = readl(pon->topcrm_base + 0x10);
		writel((val & ~GENMASK(5, 4)) | BIT(5), pon->topcrm_base + 0x10);
		(void)readl(pon->topcrm_base + 0x10);

		val = readl(pon->topcrm_base + 0xc4);
		writel(val | BIT(28), pon->topcrm_base + 0xc4);
		(void)readl(pon->topcrm_base + 0xc4);
		udelay(20);
		writel(cfg0, pon->topcrm_base + 0xc0);
		writel(cfg1, pon->topcrm_base + 0xc4);
		(void)readl(pon->topcrm_base + 0xc4);
		udelay(50);

		val = readl(pon->topcrm_base + 0x0c);
		writel((val | BIT(9)) & ~BIT(8), pon->topcrm_base + 0x0c);
		(void)readl(pon->topcrm_base + 0x0c);
		udelay(20);

		val = readl(pon->topcrm_base + 0x70);
		writel(val & ~BIT(0), pon->topcrm_base + 0x70);
		val = readl(pon->topcrm_base + 0x70);
		writel(val & ~BIT(1), pon->topcrm_base + 0x70);
		(void)readl(pon->topcrm_base + 0x70);
		usleep_range(10000, 11000);
		val = readl(pon->topcrm_base + 0x70);
		writel(val | BIT(0), pon->topcrm_base + 0x70);
		val = readl(pon->topcrm_base + 0x70);
		writel(val | BIT(1), pon->topcrm_base + 0x70);
		(void)readl(pon->topcrm_base + 0x70);
		usleep_range(10000, 11000);

		for (i = 0; i < 49; i++)
			writel(profile[i], pon->pon_serdes_base + i * 4);

		val = readl(pon->pon_serdes_base + 0x90);
		writel((val & ~GENMASK(14, 13)) | BIT(14),
		       pon->pon_serdes_base + 0x90);
		val = readl(pon->pon_serdes_base + 0x40);
		writel(val | BIT(15), pon->pon_serdes_base + 0x40);
		val = readl(pon->pon_serdes_base + 0x54);
		writel(val | BIT(0), pon->pon_serdes_base + 0x54);

		ret = readl_poll_timeout(pon->pon_serdes_base + 0xd0, val,
					 val & BIT(0), 2000, 500000);
		pon->first_pll_status = val;
		pon->serdes_sequence = ret ? "oem-epon-pending" : "oem-epon";
		if (ret) {
			dev_warn(pon->dev,
				 "EPON SerDes PLL lock pending (%s, pll=%#x, rx=%#x), continuing EPON MAC init\n",
				 pon->serdes_sequence, val,
				 readl(pon->pon_serdes_base + 0xe4));
			ret = 0;
		}
		return ret;
	}

	pon->serdes_sequence = keep_profile ? "retained" : "primary";
	for (attempt = 0; !keep_profile && attempt < 2U; attempt++) {
		bool legacy = (attempt == 1);

		val = readl(pon->topcrm_base + 0x10);
		writel((val & ~GENMASK(5, 4)) | BIT(5), pon->topcrm_base + 0x10);
		(void)readl(pon->topcrm_base + 0x10);

		if (legacy) {
			pon->serdes_sequence = "uboot-preserve";
			writel(BIT(30) | cfg0, pon->topcrm_base + 0xc0);
			writel(cfg1, pon->topcrm_base + 0xc4);
			(void)readl(pon->topcrm_base + 0xc4);
			udelay(50);

			val = readl(pon->topcrm_base + 0x0c);
			writel((val & ~GENMASK(9, 8)) | (saved_mux & GENMASK(9, 8)),
			       pon->topcrm_base + 0x0c);
			(void)readl(pon->topcrm_base + 0x0c);
			udelay(20);
			val = readl(pon->topcrm_base + 0x70);
			writel(val & ~GENMASK(1, 0), pon->topcrm_base + 0x70);
			(void)readl(pon->topcrm_base + 0x70);
			usleep_range(4300, 4800);
			val = readl(pon->topcrm_base + 0x70);
			writel(val | GENMASK(1, 0), pon->topcrm_base + 0x70);
			(void)readl(pon->topcrm_base + 0x70);
			usleep_range(4300, 4800);
		} else {
			pon->serdes_sequence = factory_gpon ?
				"dt-gpon-a0" : desc->seq_name;
			val = readl(pon->topcrm_base + 0xc4);
			writel(val | BIT(28), pon->topcrm_base + 0xc4);
			(void)readl(pon->topcrm_base + 0xc4);
			udelay(20);
			writel(cfg0, pon->topcrm_base + 0xc0);
			writel(cfg1, pon->topcrm_base + 0xc4);
			(void)readl(pon->topcrm_base + 0xc4);
			udelay(50);

			val = readl(pon->topcrm_base + 0x0c);
			writel(val | BIT(9), pon->topcrm_base + 0x0c);
			val = readl(pon->topcrm_base + 0x0c);
			writel(val & ~BIT(8), pon->topcrm_base + 0x0c);
			(void)readl(pon->topcrm_base + 0x0c);
			udelay(20);

			val = readl(pon->topcrm_base + 0x70);
			writel(val & ~BIT(0), pon->topcrm_base + 0x70);
			val = readl(pon->topcrm_base + 0x70);
			writel(val & ~BIT(1), pon->topcrm_base + 0x70);
			(void)readl(pon->topcrm_base + 0x70);
			usleep_range(10000, 11000);
			val = readl(pon->topcrm_base + 0x70);
			writel(val | BIT(0), pon->topcrm_base + 0x70);
			val = readl(pon->topcrm_base + 0x70);
			writel(val | BIT(1), pon->topcrm_base + 0x70);
			(void)readl(pon->topcrm_base + 0x70);
			usleep_range(10000, 11000);
		}

		zx279133_pon_write_serdes_profile(pon, profile, factory_gpon);

		val = readl(pon->pon_serdes_base + 0x90);
		writel((val & ~GENMASK(14, 13)) | BIT(14), pon->pon_serdes_base + 0x90);
		val = readl(pon->pon_serdes_base + 0x40);
		writel(val | BIT(15), pon->pon_serdes_base + 0x40);
		val = readl(pon->pon_serdes_base + 0x54);
		writel(val | BIT(0), pon->pon_serdes_base + 0x54);

		ret = readl_poll_timeout(pon->pon_serdes_base + 0xd0, val,
					 val & BIT(0), 1000,
					 factory_gpon ? 2000000 :
					 (mode == ZTE_PON_MODE_GPON ?
					  500000 : 250000));
		if (!attempt)
			pon->first_pll_status = val;
		if (!ret)
			break;
	}
	if (ret) {
		writel(BIT(30) | cfg0, pon->topcrm_base + 0xc0);
		writel(cfg1, pon->topcrm_base + 0xc4);
		(void)readl(pon->topcrm_base + 0xc4);
		udelay(50);
		val = readl(pon->topcrm_base + 0x0c);
		writel((val & ~GENMASK(9, 8)) | (saved_mux & GENMASK(9, 8)),
		       pon->topcrm_base + 0x0c);
		val = readl(pon->topcrm_base + 0x70);
		writel(val | GENMASK(1, 0), pon->topcrm_base + 0x70);
		(void)readl(pon->topcrm_base + 0x70);
		usleep_range(4300, 4800);
		zx279133_pon_write_serdes_profile(pon, profile, factory_gpon);
		val = readl(pon->pon_serdes_base + 0x90);
		writel((val & ~GENMASK(14, 13)) | BIT(14), pon->pon_serdes_base + 0x90);
		val = readl(pon->pon_serdes_base + 0x40);
		writel(val | BIT(15), pon->pon_serdes_base + 0x40);
		val = readl(pon->pon_serdes_base + 0x54);
		writel(val | BIT(0), pon->pon_serdes_base + 0x54);
		ret = readl_poll_timeout(pon->pon_serdes_base + 0xd0, val,
					 val & BIT(0), 2000, 250000);
		pon->serdes_sequence = ret ? "uboot-fallback-pending" :
					     "uboot-fallback";
		if (ret) {
			dev_warn(pon->dev,
				 "PON SerDes PLL lock bit pending (%s, pll=%#x, rx=%#x), continuing XGMAC init\n",
				 pon->serdes_sequence, val,
				 readl(pon->pon_serdes_base + 0xe4));
			ret = 0;
		}
	}
	return ret;
}
