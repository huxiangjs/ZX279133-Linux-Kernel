// SPDX-License-Identifier: GPL-2.0-only
/* CPU133 NP primitives reconstructed from OEM np.ko. No init-time caller.
 * Source locations and limitations: docs/NP-NATIVE-API-R1.md in the project.
 */
#include <linux/bitfield.h>
#include <linux/io.h>
#include <linux/iopoll.h>

#include "zx279133.h"
#include "zx279133-native.h"

#define PLCR_PROFILE_BASE	0x40000
#define PLCR_MODE		0x280016
#define PLCR_BASE		0x280017
#define PLCR_CONFIGURED_BASE	40960
#define PLCR_ZX279132_BASE	45056
#define SSCH_GATE		0x00b8
#define SSCH_GATE_BIT		BIT(6)
#define SSCH_COMMAND		0x2c014
#define SSCH_DONE		0x2c018
#define SSCH_DATA		0x2c01c
#define SSCH_COMMAND_MASK	0xffc0007f
#define SSCH_MODE0		0x2c02c
#define SSCH_MODE1		0x2c030
#define SSCH_QUEUE_ENABLE0	0x2c060
#define SSCH_QUEUE_ENABLE1	0x2c064

/* OEM red_ind_{read,write}: command precedes data; the last data word is
 * written first. Caller holds np_ind_lock, including snapshot/rollback.
 * Unlike the OEM wrapper, a timeout is not overwritten by gate restoration.
 */
static int zx279133_red_transfer(struct zx279133_eth *eth, u8 ram, u16 queue,
				 u32 words[4], bool write)
{
	u32 gate, val;
	int i, ret;

	gate = zx279133_nppt_gate_get(eth, ZX279133_RED_AUTO_GATE_BIT);
	ret = readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
					val & ZX279133_RED_IND_DONE_BIT, 1, 1000);
	if (ret)
		goto restore_gate;
	writel(FIELD_PREP(ZX279133_RED_IND_RAM_ID_MASK, ram) | queue |
	       (write ? 0 : BIT(27)), eth->base + ZX279133_RED_IND_CMD);
	if (write) {
		for (i = 3; i >= 0; i--)
			writel(words[i], eth->base + ZX279133_RED_IND_DATA + 4 * i);
	}
	ret = readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
					val & ZX279133_RED_IND_DONE_BIT, 1, 1000);
	if (!ret && !write)
		for (i = 3; i >= 0; i--)
			words[i] = readl(eth->base + ZX279133_RED_IND_DATA + 4 * i);
restore_gate:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

static int zx279133_red_pack(const struct zte_nppt_red_buffer *c, u32 w[4])
{
	if (!c || c->max_space > 0xffff || c->yellow_p0 > 0xff ||
	    c->yellow_p1 > 0xff || c->green_p0 > 0xff || c->green_p1 > 0xff ||
	    c->yellow_th0 > 0xffff || c->yellow_th1 > 0xffff ||
	    c->green_th0 > 0xffff || c->green_th1 > 0xffff)
		return -EINVAL;
	w[0] = c->max_space | c->yellow_p0 << 16 | c->yellow_p1 << 24;
	w[1] = c->green_p0 | c->green_p1 << 8 | c->yellow_th0 << 16;
	w[2] = c->yellow_th1 | c->green_th0 << 16;
	w[3] = c->green_th1;
	return 0;
}

static void zx279133_red_unpack(const u32 w[4], struct zte_nppt_red_buffer *c)
{
	*c = (struct zte_nppt_red_buffer) {
		.max_space = w[0] & 0xffff,
		.yellow_p0 = (w[0] >> 16) & 0xff,
		.yellow_p1 = w[0] >> 24,
		.green_p0 = w[1] & 0xff,
		.green_p1 = (w[1] >> 8) & 0xff,
		.yellow_th0 = w[1] >> 16,
		.yellow_th1 = w[2] & 0xffff,
		.green_th0 = w[2] >> 16,
		.green_th1 = w[3] & 0xffff,
	};
}

int zx279133_native_red_buffer_get(struct zx279133_eth *eth, u16 queue,
				   struct zte_nppt_red_buffer *config)
{
	u32 words[4];
	int ret;

	if (!config || queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_transfer(eth, 4, queue, words, false);
	mutex_unlock(&eth->np_ind_lock);
	if (!ret)
		zx279133_red_unpack(words, config);
	return ret;
}

int zx279133_native_red_buffer_set(struct zx279133_eth *eth, u16 queue,
				   const struct zte_nppt_red_buffer *config)
{
	u32 before[4], after[4], words[4];
	int ret, restore;

	if (queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	ret = zx279133_red_pack(config, words);
	if (ret)
		return ret;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_transfer(eth, 4, queue, before, false);
	if (ret)
		goto out;
	/* Only low 16 bits of the fourth word are defined by the OEM API. */
	words[3] |= before[3] & GENMASK(31, 16);
	if (!memcmp(before, words, sizeof(words)))
		goto out;
	ret = zx279133_red_transfer(eth, 4, queue, words, true);
	if (!ret)
		ret = zx279133_red_transfer(eth, 4, queue, after, false);
	if (!ret && memcmp(words, after, sizeof(words)))
		ret = -EIO;
	if (ret) {
		restore = zx279133_red_transfer(eth, 4, queue, before, true);
		if (!restore)
			restore = zx279133_red_transfer(eth, 4, queue, after, false);
		if (restore || memcmp(before, after, sizeof(before)))
			ret = -EUCLEAN;
	}
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

static int zx279133_red_word_io(struct zx279133_eth *eth, u8 ram, u16 queue,
				u32 *word, bool write)
{
	u32 gate, val;
	int ret;

	gate = zx279133_nppt_gate_get(eth, ZX279133_RED_AUTO_GATE_BIT);
	ret = readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
					val & ZX279133_RED_IND_DONE_BIT, 1, 1000);
	if (ret)
		goto restore_gate;
	writel(FIELD_PREP(ZX279133_RED_IND_RAM_ID_MASK, ram) | queue |
	       (write ? 0 : BIT(27)), eth->base + ZX279133_RED_IND_CMD);
	if (write)
		writel(*word, eth->base + ZX279133_RED_IND_DATA);
	ret = readl_poll_timeout_atomic(eth->base + ZX279133_RED_IND_DONE, val,
					val & ZX279133_RED_IND_DONE_BIT, 1, 1000);
	if (!ret && !write)
		*word = readl(eth->base + ZX279133_RED_IND_DATA);
restore_gate:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

int zx279133_native_red_limits_get(struct zx279133_eth *eth, u16 queue,
				   u32 *out_word, u32 *in_word)
{
	u32 out_val = 0, in_val = 0;
	int ret;

	if (!out_word || !in_word || queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_word_io(eth, 0, queue, &out_val, false);
	if (!ret)
		ret = zx279133_red_word_io(eth, 2, queue, &in_val, false);
	mutex_unlock(&eth->np_ind_lock);
	if (!ret) {
		*out_word = out_val;
		*in_word = in_val;
	}
	return ret;
}

int zx279133_native_red_limits_set(struct zx279133_eth *eth, u16 queue,
				   u32 out_word, u32 in_word)
{
	u32 cur_out = 0, cur_in = 0;
	int ret;

	if (queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_word_io(eth, 0, queue, &cur_out, false);
	if (ret)
		goto out;
	if (cur_out != out_word) {
		ret = zx279133_red_word_io(eth, 0, queue, &out_word, true);
		if (ret)
			goto out;
	}
	ret = zx279133_red_word_io(eth, 2, queue, &cur_in, false);
	if (ret)
		goto out;
	if (cur_in != in_word)
		ret = zx279133_red_word_io(eth, 2, queue, &in_word, true);
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_red_usage_full_get(struct zx279133_eth *eth, u16 queue,
				       struct zte_nppt_red_usage_full *usage)
{
	struct zte_nppt_red_usage_full sample;
	u32 words[4];
	int ret;

	if (!usage || queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_transfer(eth, 3, queue, words, false);
	if (ret)
		goto out;
	sample.shared.input_raw = FIELD_GET(GENMASK(27, 14), words[0]);
	sample.input_self_raw = words[0] & GENMASK(13, 0);
	ret = zx279133_red_transfer(eth, 1, queue, words, false);
	if (ret)
		goto out;
	sample.shared.output_raw = FIELD_GET(GENMASK(27, 12), words[0]);
	sample.output_self_raw = words[0] & GENMASK(11, 0);
	ret = zx279133_red_transfer(eth, 5, queue, words, false);
	if (!ret) {
		sample.shared.buffer_raw = words[0] & 0xffff;
		*usage = sample;
	}
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_red_output_qlen_get(struct zx279133_eth *eth, u16 queue,
					u32 *out_qlen)
{
	u32 word = 0;
	int ret;

	if (!out_qlen || queue >= ZTE_NPPT_RED_QUEUES)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_red_word_io(eth, 1, queue, &word, false);
	mutex_unlock(&eth->np_ind_lock);
	if (!ret)
		*out_qlen = (word & GENMASK(11, 0)) +
			    FIELD_GET(GENMASK(27, 12), word);
	return ret;
}

static int zx279133_plcr_pack(const struct zte_nppt_plcr_profile *p, u32 *w)
{
	if (!p || p->cir > GENMASK(17, 0) || p->eir > GENMASK(17, 0) ||
	    p->cbs > GENMASK(26, 0) || p->ebs > GENMASK(26, 0) ||
	    p->cd_mode != 2 || p->cf_flag > 1 || p->cm_flag > 1 ||
	    p->pkt_sign > 1)
		return -EINVAL;
	w[0] = p->cir | p->cbs << 18;
	w[1] = (p->cbs >> 14) | p->eir << 13 | p->ebs << 31;
	w[2] = (p->ebs >> 1) | (u32)p->cd_mode << 26 |
		(u32)p->cf_flag << 28 | (u32)p->cm_flag << 29 |
		(u32)p->pkt_sign << 30;
	return 0;
}

static void zx279133_plcr_unpack(const u32 *w, struct zte_nppt_plcr_profile *p)
{
	*p = (struct zte_nppt_plcr_profile) {
		.cir = w[0] & GENMASK(17, 0),
		.cbs = (w[0] >> 18) | (w[1] & GENMASK(12, 0)) << 14,
		.eir = (w[1] >> 13) & GENMASK(17, 0),
		.ebs = (w[1] >> 31) | (w[2] & GENMASK(25, 0)) << 1,
		.cd_mode = (w[2] >> 26) & 3,
		.cf_flag = (w[2] >> 28) & 1,
		.cm_flag = (w[2] >> 29) & 1,
		.pkt_sign = (w[2] >> 30) & 1,
	};
}

int zx279133_native_plcr_profile_get(struct zx279133_eth *eth, u8 id,
				     struct zte_nppt_plcr_profile *profile)
{
	u32 words[3];
	unsigned int i;
	int ret;

	if (!profile || id >= ZTE_NPPT_PLCR_PROFILES)
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(words); i++) {
		ret = zx279133_native_plcr_io(eth, PLCR_PROFILE_BASE + id * 4 + i,
					      &words[i], false);
		if (ret)
			return ret;
	}
	zx279133_plcr_unpack(words, profile);
	return 0;
}

int zx279133_native_plcr_profile_set(struct zx279133_eth *eth, u8 id,
				     const struct zte_nppt_plcr_profile *profile)
{
	u32 words[3];
	unsigned int i;
	int ret;

	if (id >= ZTE_NPPT_PLCR_PROFILES)
		return -EINVAL;
	ret = zx279133_plcr_pack(profile, words);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(words); i++) {
		ret = zx279133_native_plcr_io(eth, PLCR_PROFILE_BASE + id * 4 + i,
					      &words[i], true);
		if (ret)
			return ret;
	}
	return 0;
}

static int zx279133_plcr_binding_io(struct zx279133_eth *eth, u16 id,
				    u32 *words, bool write)
{
	u32 base, mode;
	int ret;

	if (id >= ZTE_NPPT_PLCR_FLOWS)
		return -EINVAL;
	if (id < 128)
		return zx279133_native_plcr_io(eth, id * 4 + 3, &words[3], write);
	/* OEM se_plcr_init builds a mode-3 128-bit descriptor at this pool end.
	 * Read the live configuration before using the driver's reserved region.
	 */
	ret = zx279133_native_plcr_io(eth, PLCR_MODE, &mode, false);
	if (ret)
		return ret;
	ret = zx279133_native_plcr_io(eth, PLCR_BASE, &base, false);
	if (ret)
		return ret;
	if (mode != 3 || base != (eth->is_zx279132 ? PLCR_ZX279132_BASE : PLCR_CONFIGURED_BASE))
		return -ESTALE;
	return zx279133_native_eram_io(eth, base + id, words, write);
}

int zx279133_native_plcr_binding_get(struct zx279133_eth *eth, u16 id,
				     struct zte_nppt_plcr_binding *binding)
{
	u32 words[4] = {};
	int ret;

	if (!binding)
		return -EINVAL;
	ret = zx279133_plcr_binding_io(eth, id, words, false);
	if (ret)
		return ret;
	*binding = (struct zte_nppt_plcr_binding) {
		.profile = (words[3] >> 15) & 0x7f,
		.enabled = !!(words[3] & BIT(22)),
	};
	return 0;
}

int zx279133_native_plcr_binding_set(struct zx279133_eth *eth, u16 id,
				     const struct zte_nppt_plcr_binding *binding)
{
	u32 words[4] = {};

	if (!binding || binding->profile >= ZTE_NPPT_PLCR_PROFILES)
		return -EINVAL;
	words[3] = (u32)binding->profile << 15 | (u32)binding->enabled << 22;
	return zx279133_plcr_binding_io(eth, id, words, true);
}

int zx279133_native_plcr_timing_get(struct zx279133_eth *eth,
				    struct zte_nppt_plcr_timing *timing)
{
	static const u32 addresses[] = { 0x280018, 0x300010, 0x30000e, 0x28001f };
	u32 value[ARRAY_SIZE(addresses)];
	unsigned int i;
	int ret;

	if (!timing)
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(addresses); i++) {
		ret = zx279133_native_plcr_io(eth, addresses[i], &value[i], false);
		if (ret)
			return ret;
	}
	*timing = (struct zte_nppt_plcr_timing) {
		.time_count = value[0], .packet_length = value[1],
		.packet_offset = value[2], .loose_length = value[3],
	};
	return 0;
}

/* np.ko ssch_ind_{read,write}: command -> wait -> data, also for writes.
 * Do not substitute the data-before-command protocol used by other windows.
 * np_ind_lock protects the shared scheduler gate and the entire transaction.
 */
static int zx279133_ssch_ind(struct zx279133_eth *eth, u8 ram, u8 index,
			     u32 *value, bool write)
{
	u32 gate = zx279133_nppt_gate_get(eth, SSCH_GATE_BIT);
	u32 command, status;
	int ret;

	ret = readl_poll_timeout_atomic(eth->base + SSCH_DONE, status,
					status & BIT(0), 1, 1000);
	if (ret)
		goto restore;
	command = (u32)ram << 22 | index | (write ? 0 : BIT(27));
	command |= readl(eth->base + SSCH_COMMAND) & ~SSCH_COMMAND_MASK;
	writel(command, eth->base + SSCH_COMMAND);
	ret = readl_poll_timeout_atomic(eth->base + SSCH_DONE, status,
					status & BIT(0), 1, 1000);
	if (ret)
		goto restore;
	if (write)
		writel(*value, eth->base + SSCH_DATA);
	else
		*value = readl(eth->base + SSCH_DATA);
restore:
	zx279133_nppt_gate_put(eth, gate);
	return ret;
}

int zx279133_native_ssch_global_get(struct zx279133_eth *eth,
				    struct zte_nppt_ssch_global *config)
{
	u32 value;

	if (!config)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	value = readl(eth->base + ZX279133_SSCH_CFG);
	*config = (struct zte_nppt_ssch_global) {
		.shaping = !!(value & BIT(0)), .dwrr = !!(value & BIT(1)),
		.fill_time = readl(eth->base + ZX279133_SSCH_FILL_TIME) &
			     ZX279133_SSCH_FILL_TIME_MASK,
	};
	mutex_unlock(&eth->np_ind_lock);
	return 0;
}

int zx279133_native_ssch_global_set(struct zx279133_eth *eth,
				    const struct zte_nppt_ssch_global *config)
{
	u32 value;

	if (!config || config->fill_time > ZX279133_SSCH_FILL_TIME_MASK)
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	value = readl(eth->base + ZX279133_SSCH_FILL_TIME);
	writel((value & ~ZX279133_SSCH_FILL_TIME_MASK) | config->fill_time,
	       eth->base + ZX279133_SSCH_FILL_TIME);
	value = readl(eth->base + ZX279133_SSCH_CFG);
	writel((value & ~GENMASK(1, 0)) | (u32)config->shaping |
	       (u32)config->dwrr << 1, eth->base + ZX279133_SSCH_CFG);
	mutex_unlock(&eth->np_ind_lock);
	return 0;
}

static int zx279133_ssch_mode_io(struct zx279133_eth *eth, u8 port, u8 queue,
				 u8 *mode_bit, bool write)
{
	u32 reg, value, bit;

	if (!mode_bit || port > 7 || queue > 7 || (write && *mode_bit > 1))
		return -EINVAL;
	reg = port < 4 ? SSCH_MODE0 : SSCH_MODE1;
	bit = BIT((port % 4) * 8 + queue);
	/* ssch_regtable_init expands descriptor 18 to all 32 bits on CPU133. */
	mutex_lock(&eth->np_ind_lock);
	value = readl(eth->base + reg);
	if (write)
		writel((value & ~bit) | (*mode_bit ? bit : 0), eth->base + reg);
	else
		*mode_bit = !!(value & bit);
	mutex_unlock(&eth->np_ind_lock);
	return 0;
}

int zx279133_native_ssch_mode_get(struct zx279133_eth *eth, u8 port, u8 queue,
				  u8 *mode_bit)
{
	return zx279133_ssch_mode_io(eth, port, queue, mode_bit, false);
}

int zx279133_native_ssch_mode_set(struct zx279133_eth *eth, u8 port, u8 queue,
				  u8 mode_bit)
{
	return zx279133_ssch_mode_io(eth, port, queue, &mode_bit, true);
}

static int zx279133_ssch_weight_io(struct zx279133_eth *eth, u8 port, u8 queue,
				   u32 *weight, bool write)
{
	int ret;

	if (!weight || port > 7 || queue > 7 ||
	    (write && *weight > GENMASK(17, 0)))
		return -EINVAL;
	mutex_lock(&eth->np_ind_lock);
	ret = zx279133_ssch_ind(eth, 0, port * 8 + queue, weight, write);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_ssch_weight_get(struct zx279133_eth *eth, u8 port, u8 queue,
				    u32 *weight)
{
	return zx279133_ssch_weight_io(eth, port, queue, weight, false);
}

int zx279133_native_ssch_weight_set(struct zx279133_eth *eth, u8 port, u8 queue,
				    u32 weight)
{
	return zx279133_ssch_weight_io(eth, port, queue, &weight, true);
}

static int zx279133_ssch_shaper_io(struct zx279133_eth *eth, u8 port, u8 queue,
				   struct zte_nppt_ssch_shaper *shaper,
				   bool per_queue, bool write, bool exact)
{
	struct zte_nppt_ssch_shaper result;
	u8 index = per_queue ? port * 8 + queue : port;
	u8 fill_ram = per_queue ? 3 : 1;
	u32 reg, bit, value, fill, cap;
	int ret;

	if (!shaper || port > 7 || queue > 7 ||
	    (write && !exact && (shaper->fill > GENMASK(28, 0) ||
		       shaper->cap > GENMASK(20, 0))))
		return -EINVAL;
	reg = per_queue ? (index < 32 ? SSCH_QUEUE_ENABLE0 : SSCH_QUEUE_ENABLE1) :
			 ZX279133_SSCH_CFG;
	bit = per_queue ? BIT(index % 32) : BIT(port + 2);
	mutex_lock(&eth->np_ind_lock);
	value = readl(eth->base + reg);
	if (write) {
		/* OEM queue/port setters quiesce this shaper before replacement. */
		writel(value & ~bit, eth->base + reg);
		fill = shaper->fill;
		cap = shaper->cap;
	} else {
		result.enabled = !!(value & bit);
	}
	ret = zx279133_ssch_ind(eth, fill_ram, index, &fill, write);
	if (ret)
		goto out;
	ret = zx279133_ssch_ind(eth, fill_ram + 1, index, &cap, write);
	if (ret)
		goto out;
	if (write) {
		value = readl(eth->base + reg) & ~bit;
		writel(value | (shaper->enabled ? bit : 0), eth->base + reg);
	} else {
		result.fill = fill;
		result.cap = cap;
		*shaper = result;
	}
out:
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_ssch_queue_get(struct zx279133_eth *eth, u8 port, u8 queue,
				   struct zte_nppt_ssch_shaper *shaper)
{
	return zx279133_ssch_shaper_io(eth, port, queue, shaper, true, false, false);
}

int zx279133_native_ssch_queue_set(struct zx279133_eth *eth, u8 port, u8 queue,
				   const struct zte_nppt_ssch_shaper *shaper)
{
	struct zte_nppt_ssch_shaper config;

	if (!shaper)
		return -EINVAL;
	config = *shaper;
	return zx279133_ssch_shaper_io(eth, port, queue, &config, true, true, false);
}

int zx279133_native_ssch_port_get(struct zx279133_eth *eth, u8 port,
				  struct zte_nppt_ssch_shaper *shaper)
{
	return zx279133_ssch_shaper_io(eth, port, 0, shaper, false, false, false);
}

int zx279133_native_ssch_port_set(struct zx279133_eth *eth, u8 port,
				  const struct zte_nppt_ssch_shaper *shaper)
{
	struct zte_nppt_ssch_shaper config;

	if (!shaper)
		return -EINVAL;
	config = *shaper;
	return zx279133_ssch_shaper_io(eth, port, 0, &config, false, true, false);
}

/* Manager-only exact snapshots: never exposed as an arbitrary RAM writer. */
int zx279133_native_ssch_exact_set(struct zx279133_eth *eth, u8 port, u8 queue,
				   const struct zte_nppt_ssch_shaper *shaper)
{
	struct zte_nppt_ssch_shaper copy = *shaper;

	return zx279133_ssch_shaper_io(eth, port,
				     queue == ZTE_NPPT_SHAPER_PORT ? 0 : queue,
				     &copy, queue != ZTE_NPPT_SHAPER_PORT, true, true);
}

void zx279133_native_ssch_disable(struct zx279133_eth *eth, u8 port, u8 queue)
{
	u32 index = port * 8 + queue;
	u32 reg, bit;

	if (queue == ZTE_NPPT_SHAPER_PORT) {
		if (eth->zx201_tagging &&
		    port == 4U + eth->primary_xmac_index) {
			u32 comp_fill = zx279133_ssch_companion_fill(eth);

			if (comp_fill < 0x1fffffffU) {
				struct zte_nppt_ssch_shaper comp = {
					.fill = comp_fill,
					.cap = 2560U,
					.enabled = true,
				};

				(void)zx279133_native_ssch_exact_set(
					eth, port, ZTE_NPPT_SHAPER_PORT, &comp);
				return;
			}
		}
		reg = ZX279133_SSCH_CFG;
		bit = BIT(port + 2);
	} else {
		reg = index < 32 ? SSCH_QUEUE_ENABLE0 : SSCH_QUEUE_ENABLE1;
		bit = BIT(index % 32);
	}
	mutex_lock(&eth->np_ind_lock);
	writel(readl(eth->base + reg) & ~bit, eth->base + reg);
	/* Flush the disable before the caller shuts down the working clock. */
	readl(eth->base + reg);
	mutex_unlock(&eth->np_ind_lock);
}

int zx279133_native_vlan_get(struct zx279133_eth *eth, u16 vid,
			     struct zte_nppt_vlan_row *row)
{
	if (!row || vid > 4095)
		return -EINVAL;
	return zx279133_native_sdt128_io(eth, 0, vid, row->words, false);
}

int zx279133_native_vlan_set(struct zx279133_eth *eth, u16 vid,
			     const struct zte_nppt_vlan_row *row)
{
	struct zte_nppt_vlan_row data;

	if (!row || vid > 4095)
		return -EINVAL;
	data = *row;
	return zx279133_native_sdt128_io(eth, 0, vid, data.words, true);
}

static bool zx279133_vlan_port_valid(u8 port)
{
	return port <= 7 || (port >= 16 && port <= 39) ||
		(port >= 58 && port <= 63);
}

int zx279133_native_vlan_mode_get(struct zx279133_eth *eth, u16 vid, u8 port,
				  u8 *mode)
{
	struct zte_nppt_vlan_row row;
	int ret;

	if (!mode || !zx279133_vlan_port_valid(port))
		return -EINVAL;
	ret = zx279133_native_vlan_get(eth, vid, &row);
	if (!ret)
		*mode = (row.words[3 - port / 16] >> ((port % 16) * 2)) & 3;
	return ret;
}

int zx279133_native_vlan_mode_set(struct zx279133_eth *eth, u16 vid, u8 port,
				  u8 mode)
{
	struct zte_nppt_vlan_row row;
	u32 shift;
	int ret;

	if (mode > 3 || !zx279133_vlan_port_valid(port))
		return -EINVAL;
	ret = zx279133_native_vlan_get(eth, vid, &row);
	if (ret)
		return ret;
	shift = (port % 16) * 2;
	row.words[3 - port / 16] &= ~(3U << shift);
	row.words[3 - port / 16] |= (u32)mode << shift;
	return zx279133_native_vlan_set(eth, vid, &row);
}

int zx279133_native_pvid_get(struct zx279133_eth *eth, u8 mem, u16 *vid, u8 *prio)
{
	u32 words[2];
	int ret;

	if (!vid || !prio)
		return -EINVAL;
	ret = zx279133_native_spa_io(eth, mem, 1, &words[0], false);
	if (ret)
		return ret;
	ret = zx279133_native_spa_io(eth, mem, 2, &words[1], false);
	if (!ret) {
		*prio = FIELD_GET(GENMASK(27, 25), words[0]);
		*vid = FIELD_GET(GENMASK(29, 18), words[1]);
	}
	return ret;
}

int zx279133_native_pvid_set(struct zx279133_eth *eth, u8 mem, u16 vid, u8 prio)
{
	u32 words[2];
	int ret;

	if (vid > 4095 || prio > 7)
		return -EINVAL;
	ret = zx279133_native_spa_io(eth, mem, 1, &words[0], false);
	if (ret)
		return ret;
	ret = zx279133_native_spa_io(eth, mem, 2, &words[1], false);
	if (ret)
		return ret;
	words[0] = (words[0] & ~GENMASK(27, 25)) | FIELD_PREP(GENMASK(27, 25), prio);
	words[1] = (words[1] & ~GENMASK(29, 18)) | FIELD_PREP(GENMASK(29, 18), vid);
	ret = zx279133_native_spa_io(eth, mem, 1, &words[0], true);
	if (ret)
		return ret;
	return zx279133_native_spa_io(eth, mem, 2, &words[1], true);
}

static bool zx279133_native_port_valid(u8 port)
{
	/* port_mem_id_get is identity for these CPU133 NP indices. */
	return port <= 8 || port == 10 || port == 14 || port == 15 ||
		(port >= 16 && port <= 48) || (port >= 57 && port <= 63);
}

int zx279133_native_invlan_get(struct zx279133_eth *eth, u8 mem, bool *enabled)
{
	u32 word;
	int ret;

	if (!enabled || !zx279133_native_port_valid(mem))
		return -EINVAL;
	ret = zx279133_native_spa_io(eth, mem, 19, &word, false);
	if (!ret)
		*enabled = !!(word & BIT(27));
	return ret;
}

int zx279133_native_invlan_set(struct zx279133_eth *eth, u8 mem, bool enabled)
{
	u32 row[4], word;
	int ret;

	if (!zx279133_native_port_valid(mem))
		return -EINVAL;
	ret = zx279133_native_spa_io(eth, mem, 19, &word, false);
	if (ret)
		return ret;
	ret = zx279133_native_sdt128_io(eth, 0x32, mem, row, false);
	if (ret)
		return ret;
	/* OEM modifies bit 3 of byte 3 of the selector-0x47 word: bit 27. */
	word = (word & ~BIT(27)) | (enabled ? BIT(27) : 0);
	ret = zx279133_native_spa_io(eth, mem, 19, &word, true);
	if (ret)
		return ret;
	if (mem == 0 || mem == 5) {
		ret = zx279133_native_spa_io(eth, mem ? 10 : 14, 19, &word, true);
		if (ret)
			return ret;
	}
	/* OEM mf_port_invlancheck_set also mirrors the whole SPA word to SDT50. */
	row[3] = word;
	return zx279133_native_sdt128_io(eth, 0x32, mem, row, true);
}

/* Restore captured state, including disabled cd_mode=0 and reserved bits.
 * This is intentionally not exposed as a raw-write debug command.
 */
int zx279133_native_profile_words(struct zx279133_eth *eth, u8 id,
				  u32 words[3], bool restore)
{
	unsigned int i;
	int ret;

	if (id >= ZTE_NPPT_PLCR_PROFILES || !words)
		return -EINVAL;
	for (i = 0; i < 3; i++) {
		ret = zx279133_native_plcr_io(eth, PLCR_PROFILE_BASE + id * 4 + i,
					      &words[i], restore);
		if (ret)
			return ret;
	}
	return 0;
}

int zx279133_native_binding_words(struct zx279133_eth *eth, u16 id,
				  u32 words[4], bool restore)
{
	return zx279133_plcr_binding_io(eth, id, words, restore);
}

/*
 * PON Upstream USCH (0x28000) managed QoS primitives:
 *   - OEM UschRegTable (f7005mv3/np.ko + sg351/np_133.ko) USCH_CFG bit map:
 *       BIT(0)=pq_sharp_enable, BIT(1)=dwrr_enable, BIT(2)=queue_age_enable,
 *       BIT(3)=queue_age_mode, BIT(4)=tcont_sharp_enable,
 *       BIT(5)=quesch_sharp_enable, BIT(6)=secsch_dwrr_enable,
 *       BIT(7)=pon_sharp_enable (must stay 0 so OMCI T-CONT 0 is unshaped).
 *     Offset 0x28008 is sw_age_pqid[8:0] / sw_age_enable[9], NOT a shaper reg.
 *   - GPON/XG-PON/XGS-PON: STRICT OMCI PROTECTION keeps T-CONT 0 (OMCI GEM 46)
 *     wide open and programs business T-CONTs 1..39 (RAM 0/1/5/6) and 1..15
 *     (RAM 2/3 PQ shapers).
 *   - EPON/10G-EPON (pon_mode 0/1/4): LLID 0 maps to T-CONT 0 with no OMCI,
 *     so T-CONT 0 is included alongside T-CONTs 1..39 (1..15 for RAM 2/3).
 */
#define USCH_SQM_TCONT_FIRST	1U
#define USCH_SQM_TCONT_LAST	(ZX279133_USCH_TCONT_COUNT - 1U)
#define USCH_SQM_PQ_TCONT_LAST	(ZX279133_USCH_PQ_SHARP_TCONTS - 1U)

static inline bool zx279133_usch_is_epon(const struct zx279133_eth *eth)
{
	u8 mode = READ_ONCE(eth->pon_mode);

	return eth->has_pon_port && (mode == 0 || mode == 1 || mode == 4);
}

static inline bool zx279133_usch_tcont_is_data(bool is_epon, unsigned int tcont)
{
	/*
	 * GPON/XG(S)-PON: T-CONT 0 carries OMCI control, T-CONTs 1..39 data.
	 * EPON/10G-EPON : Even T-CONTs (2*llid) carry data, odd T-CONTs
	 *                 (2*llid + 1, esp. T-CONT 1 Q0 = qidx 8) carry OAM.
	 */
	return is_epon ? ((tcont & 1U) == 0U) : (tcont >= USCH_SQM_TCONT_FIRST);
}

static inline unsigned int zx279133_usch_ref_tcont(const struct zx279133_eth *eth,
						   bool is_epon, bool is_pq)
{
	if (!is_epon)
		return USCH_SQM_TCONT_FIRST;
	if (is_pq && READ_ONCE(eth->epon_usch_quiesced))
		return 2U;
	return 0U;
}

static int zx279133_native_usch_ind_io(struct zx279133_eth *eth, u8 ram,
				       u16 index, u32 *val, bool write)
{
	u32 cmd, gate, status;
	int ret;

	mutex_lock(&eth->np_ind_lock);
	gate = zx279133_nppt_gate_get(eth, ZX279133_SCH_AUTO_GATE_BIT);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_USCH_IND_DONE,
					status,
					status & ZX279133_USCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		goto out_gate;

	/* OEM np.ko:usch_ind_read (0x5efc8) + 0x5e920: BIT(27) = read, 0 = write */
	cmd = (readl(eth->base + ZX279133_USCH_IND_CMD) &
	       ~ZX279133_USCH_IND_CMD_MASK) |
	      (write ? 0U : BIT(27)) | ((u32)(ram & 0xfU) << 22) |
	      (index & 0x1ffU);
	writel(cmd, eth->base + ZX279133_USCH_IND_CMD);

	ret = readl_poll_timeout_atomic(eth->base + ZX279133_USCH_IND_DONE,
					status,
					status & ZX279133_USCH_IND_DONE_BIT,
					1, 1000);
	if (ret)
		goto out_gate;

	if (write)
		writel(*val, eth->base + ZX279133_USCH_IND_DATA);
	else
		*val = readl(eth->base + ZX279133_USCH_IND_DATA);

out_gate:
	zx279133_nppt_gate_put(eth, gate);
	mutex_unlock(&eth->np_ind_lock);
	return ret;
}

int zx279133_native_usch_global_get(struct zx279133_eth *eth,
				    struct zte_nppt_ssch_global *config)
{
	u32 cfg;

	if (!config || !eth->usch_prepared)
		return -EINVAL;
	cfg = readl(eth->base + ZX279133_USCH_CFG);
	config->fill_time = readl(eth->base + ZX279133_USCH_FILL_TIME) &
			    ZX279133_USCH_FILL_TIME_MASK;
	config->shaping = true;
	config->dwrr = !!(cfg & ZX279133_USCH_DWRR_EN);
	return 0;
}

int zx279133_native_usch_mode_get(struct zx279133_eth *eth, u8 queue,
				  u8 *mode_bit)
{
	unsigned int ref = zx279133_usch_ref_tcont(eth,
						   zx279133_usch_is_epon(eth),
						   false);
	u32 mask = 0;
	int ret;

	if (!mode_bit || queue >= 8)
		return -EINVAL;
	ret = zx279133_native_usch_ind_io(eth, 0, ref, &mask, false);
	if (!ret)
		*mode_bit = !!(mask & BIT(queue));
	return ret;
}

int zx279133_native_usch_mode_set(struct zx279133_eth *eth, u8 queue,
				  u8 mode_bit)
{
	bool is_epon = zx279133_usch_is_epon(eth);
	unsigned int ref = zx279133_usch_ref_tcont(eth, is_epon, false);
	unsigned int tcont;
	u32 mask = 0;
	int ret;

	if (queue >= 8 || mode_bit > 1)
		return -EINVAL;
	ret = zx279133_native_usch_ind_io(eth, 0, ref, &mask, false);
	if (ret)
		return ret;
	if (mode_bit)
		mask |= BIT(queue);
	else
		mask &= ~BIT(queue);
	mask &= 0xffU;

	for (tcont = 0; tcont <= USCH_SQM_TCONT_LAST; tcont++) {
		u32 v = zx279133_usch_tcont_is_data(is_epon, tcont) ? mask : 0U;

		ret = zx279133_native_usch_ind_io(eth, 0, tcont, &v, true);
		if (ret)
			return ret;
	}
	return 0;
}

int zx279133_native_usch_weight_get(struct zx279133_eth *eth, u8 queue,
				    u32 *weight)
{
	unsigned int ref = zx279133_usch_ref_tcont(eth,
						   zx279133_usch_is_epon(eth),
						   false);
	u32 raw = 0;
	int ret;

	if (!weight || queue >= 8)
		return -EINVAL;
	ret = zx279133_native_usch_ind_io(eth, 1, ref * 8U + queue,
					  &raw, false);
	if (!ret)
		*weight = raw & GENMASK(17, 0);
	return ret;
}

int zx279133_native_usch_weight_set(struct zx279133_eth *eth, u8 queue,
				    u32 weight)
{
	bool is_epon = zx279133_usch_is_epon(eth);
	unsigned int tcont;
	int ret;

	if (queue >= 8 || !weight || weight > GENMASK(17, 0))
		return -EINVAL;
	for (tcont = 0; tcont <= USCH_SQM_TCONT_LAST; tcont++) {
		u32 v = zx279133_usch_tcont_is_data(is_epon, tcont) ?
			weight : 0x100U;

		ret = zx279133_native_usch_ind_io(eth, 1, tcont * 8U + queue,
						  &v, true);
		if (ret)
			return ret;
	}
	return 0;
}

int zx279133_native_usch_shaper_get(struct zx279133_eth *eth, u8 queue,
				    struct zte_nppt_ssch_shaper *shaper)
{
	bool is_epon = zx279133_usch_is_epon(eth);
	u32 fill = 0, cap = 0, cfg;
	int ret;

	if (!shaper || queue > ZTE_NPPT_SHAPER_PORT)
		return -EINVAL;

	cfg = readl(eth->base + ZX279133_USCH_CFG);
	if (queue == ZTE_NPPT_SHAPER_PORT) {
		unsigned int ref = zx279133_usch_ref_tcont(eth, is_epon, false);

		ret = zx279133_native_usch_ind_io(eth, 5, ref, &fill, false);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 6, ref, &cap, false);
		if (ret)
			return ret;
		shaper->enabled = !!(cfg & ZX279133_USCH_TCONT_SHARP_EN);
	} else {
		unsigned int ref = zx279133_usch_ref_tcont(eth, is_epon, true);
		u16 qidx = ref * 8U + queue;

		ret = zx279133_native_usch_ind_io(eth, 2, qidx, &fill, false);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 3, qidx, &cap, false);
		if (ret)
			return ret;
		shaper->enabled = !!(cfg & ZX279133_USCH_PQ_SHARP_EN) &&
				  ((fill & ZX279133_USCH_SHARP_FILL_MASK) <
				   ZX279133_USCH_SHARP_FILL_MASK);
	}
	shaper->fill = fill & ZX279133_USCH_SHARP_FILL_MASK;
	shaper->cap = cap & ZX279133_USCH_SHARP_MAX_MASK;
	return 0;
}

int zx279133_native_usch_exact_set(struct zx279133_eth *eth, u8 queue,
				   const struct zte_nppt_ssch_shaper *shaper)
{
	bool is_epon = zx279133_usch_is_epon(eth);
	bool quiesced = is_epon && READ_ONCE(eth->epon_usch_quiesced);
	u32 open_fill = ZX279133_USCH_SHARP_FILL_MASK;
	u32 open_cap = ZX279133_USCH_SHARP_MAX_MASK;
	u32 fill, cap, cfg;
	unsigned int tcont, q;
	bool any_pq = false;
	int ret;

	if (!shaper || queue > ZTE_NPPT_SHAPER_PORT)
		return -EINVAL;

	fill = shaper->enabled ?
	       min_t(u32, shaper->fill, ZX279133_USCH_SHARP_FILL_MASK) :
	       ZX279133_USCH_SHARP_FILL_MASK;
	cap = shaper->enabled ?
	      min_t(u32, shaper->cap, ZX279133_USCH_SHARP_MAX_MASK) :
	      ZX279133_USCH_SHARP_MAX_MASK;

	if (queue == ZTE_NPPT_SHAPER_PORT) {
		for (tcont = 0; tcont <= USCH_SQM_TCONT_LAST; tcont++) {
			bool data = zx279133_usch_tcont_is_data(is_epon, tcont);
			u32 f = data ? fill : open_fill;
			u32 c = data ? cap : open_cap;

			ret = zx279133_native_usch_ind_io(eth, 5, tcont, &f, true);
			if (ret)
				return ret;
			ret = zx279133_native_usch_ind_io(eth, 6, tcont, &c, true);
			if (ret)
				return ret;
		}
		mutex_lock(&eth->np_ind_lock);
		cfg = readl(eth->base + ZX279133_USCH_CFG);
		cfg &= ~(ZX279133_USCH_PON_SHARP_EN |
			 ZX279133_USCH_QUESCH_SHARP_EN);
		cfg |= ZX279133_USCH_FLAT_CFG_MASK;
		if (shaper->enabled)
			cfg |= ZX279133_USCH_TCONT_SHARP_EN;
		else
			cfg &= ~ZX279133_USCH_TCONT_SHARP_EN;
		writel(cfg, eth->base + ZX279133_USCH_CFG);
		mutex_unlock(&eth->np_ind_lock);
		return 0;
	}

	for (tcont = 0; tcont <= USCH_SQM_PQ_TCONT_LAST; tcont++) {
		bool data = zx279133_usch_tcont_is_data(is_epon, tcont);
		u32 f = data ? fill : open_fill;
		u32 c = data ? cap : open_cap;
		u16 qidx = tcont * 8U + queue;

		/* Preserve offline USCH quiesce (0/0) on EPON LLID0 T-CONT 0 */
		if (quiesced && tcont == 0U)
			continue;
		ret = zx279133_native_usch_ind_io(eth, 2, qidx, &f, true);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 3, qidx, &c, true);
		if (ret)
			return ret;
	}
	if (!shaper->enabled) {
		unsigned int ref = zx279133_usch_ref_tcont(eth, is_epon, true);

		if (quiesced) {
			any_pq = true;
		} else {
			for (q = 0; q < 8; q++) {
				u32 qf = ZX279133_USCH_SHARP_FILL_MASK;

				if (!zx279133_native_usch_ind_io(
					    eth, 2, ref * 8U + q, &qf, false) &&
				    (qf & ZX279133_USCH_SHARP_FILL_MASK) <
					    ZX279133_USCH_SHARP_FILL_MASK) {
					any_pq = true;
					break;
				}
			}
		}
	}
	mutex_lock(&eth->np_ind_lock);
	cfg = readl(eth->base + ZX279133_USCH_CFG);
	cfg &= ~(ZX279133_USCH_PON_SHARP_EN | ZX279133_USCH_QUESCH_SHARP_EN);
	cfg |= ZX279133_USCH_FLAT_CFG_MASK;
	if (shaper->enabled || any_pq)
		cfg |= ZX279133_USCH_PQ_SHARP_EN;
	else
		cfg &= ~ZX279133_USCH_PQ_SHARP_EN;
	writel(cfg, eth->base + ZX279133_USCH_CFG);
	mutex_unlock(&eth->np_ind_lock);
	return 0;
}

void zx279133_native_usch_disable(struct zx279133_eth *eth, u8 queue)
{
	struct zte_nppt_ssch_shaper open = {
		.fill = ZX279133_USCH_SHARP_FILL_MASK,
		.cap = ZX279133_USCH_SHARP_MAX_MASK,
		.enabled = false,
	};

	(void)zx279133_native_usch_exact_set(eth, queue, &open);
}

int zx279133_native_usch_sync_tcont0(struct zx279133_eth *eth, bool is_epon)
{
	bool quiesced;
	u32 open_fill = ZX279133_USCH_SHARP_FILL_MASK;
	u32 open_cap = ZX279133_USCH_SHARP_MAX_MASK;
	u32 mode = 0, fill = open_fill, cap = open_cap;
	u32 q_w[8], q_f[8], q_c[8];
	unsigned int src_tcont, src_pq_tcont, tcont, q;
	int ret;

	if (!eth || !eth->usch_prepared)
		return 0;

	quiesced = is_epon && READ_ONCE(eth->epon_usch_quiesced);

	/*
	 * If USCH already uses the requested EPON/GPON control-vs-data layout,
	 * only re-assert open control T-CONTs (odd T-CONTs / OAM Q8 in EPON;
	 * T-CONT 0 / OMCI in GPON) without disturbing active data shapers or
	 * offline T-CONT 0 quiesce.
	 */
	if (eth->usch_epon_layout == is_epon) {
		for (tcont = 0; tcont <= USCH_SQM_TCONT_LAST; tcont++) {
			u32 f = open_fill, c = open_cap, m = 0U;

			if (zx279133_usch_tcont_is_data(is_epon, tcont))
				continue;
			ret = zx279133_native_usch_ind_io(eth, 0, tcont, &m, true);
			if (ret)
				return ret;
			ret = zx279133_native_usch_ind_io(eth, 5, tcont, &f, true);
			if (ret)
				return ret;
			ret = zx279133_native_usch_ind_io(eth, 6, tcont, &c, true);
			if (ret)
				return ret;
			for (q = 0; q < 8; q++) {
				u32 w = 0x100U, qf = open_fill, qc = open_cap;
				u16 qidx = tcont * 8U + q;

				ret = zx279133_native_usch_ind_io(eth, 1, qidx, &w, true);
				if (ret)
					return ret;
				if (tcont <= USCH_SQM_PQ_TCONT_LAST) {
					ret = zx279133_native_usch_ind_io(eth, 2, qidx, &qf, true);
					if (ret)
						return ret;
					ret = zx279133_native_usch_ind_io(eth, 3, qidx, &qc, true);
					if (ret)
						return ret;
				}
			}
		}
		return 0;
	}

	/* Switching layout: copy live data profile from old canonical data T-CONT */
	src_tcont = is_epon ? USCH_SQM_TCONT_FIRST : 0U;
	src_pq_tcont = (!is_epon && READ_ONCE(eth->epon_usch_quiesced)) ? 2U : src_tcont;

	ret = zx279133_native_usch_ind_io(eth, 0, src_tcont, &mode, false);
	if (ret)
		return ret;
	ret = zx279133_native_usch_ind_io(eth, 5, src_tcont, &fill, false);
	if (ret)
		return ret;
	ret = zx279133_native_usch_ind_io(eth, 6, src_tcont, &cap, false);
	if (ret)
		return ret;
	for (q = 0; q < 8; q++) {
		u16 src_w = src_tcont * 8U + q;
		u16 src_pq = src_pq_tcont * 8U + q;

		ret = zx279133_native_usch_ind_io(eth, 1, src_w, &q_w[q], false);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 2, src_pq, &q_f[q], false);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 3, src_pq, &q_c[q], false);
		if (ret)
			return ret;
	}

	for (tcont = 0; tcont <= USCH_SQM_TCONT_LAST; tcont++) {
		bool data = zx279133_usch_tcont_is_data(is_epon, tcont);
		u32 m = data ? mode : 0U;
		u32 f = data ? fill : open_fill;
		u32 c = data ? cap : open_cap;

		ret = zx279133_native_usch_ind_io(eth, 0, tcont, &m, true);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 5, tcont, &f, true);
		if (ret)
			return ret;
		ret = zx279133_native_usch_ind_io(eth, 6, tcont, &c, true);
		if (ret)
			return ret;
		for (q = 0; q < 8; q++) {
			u32 w = data ? q_w[q] : 0x100U;
			u32 qf = data ? q_f[q] : open_fill;
			u32 qc = data ? q_c[q] : open_cap;
			u16 qidx = tcont * 8U + q;

			ret = zx279133_native_usch_ind_io(eth, 1, qidx, &w, true);
			if (ret)
				return ret;
			if (tcont <= USCH_SQM_PQ_TCONT_LAST) {
				if (quiesced && tcont == 0U)
					continue;
				ret = zx279133_native_usch_ind_io(eth, 2, qidx, &qf, true);
				if (ret)
					return ret;
				ret = zx279133_native_usch_ind_io(eth, 3, qidx, &qc, true);
				if (ret)
					return ret;
			}
		}
	}
	eth->usch_epon_layout = is_epon;
	return 0;
}
