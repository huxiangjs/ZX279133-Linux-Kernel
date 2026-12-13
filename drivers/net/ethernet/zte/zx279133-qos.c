// SPDX-License-Identifier: GPL-2.0-only
/*
 * Unified managed NPU QoS controller across all 4 ZTE ZX279133 / ZX279132 boards:
 *   - Slots 0..5: Physical Ethernet SSCH ports (SMAC0..3, XMAC0..1)
 *     Strictly forbids touching SSCH Port 8 (Q64..71 = RED 384..391 CPU/OMCI).
 *   - Slot 6: PON optical upstream USCH (GPON/XG-PON T-CONTs 1..15; EPON 0..15)
 *     Protects GPON/XG-PON T-CONT 0 (RED 0..7 OMCI) and keeps queue_age_mode=1.
 *   - BDP-proportional dynamic RED buffer watermarks per shaped port.
 *   - Zero-risk flat-Q0 fallback when experimental_sqm=0.
 */
#include <linux/bitfield.h>
#include <linux/capability.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <uapi/linux/zte_npu_ctl.h>

#include "zx279133.h"
#include "zx279133-native.h"

static bool experimental_sqm;
static bool qos_split_enabled;
static u8 qos_live_default_qmask = 0xffU;
static DEFINE_MUTEX(zx279133_sqm_flag_lock);

static bool zx279133_qos_recalc_qmask_locked(struct zx279133_eth *eth)
{
	u8 mask = 0xffU, prev;
	unsigned int p, q;

	lockdep_assert_held(&eth->datapath_lock);
	if (READ_ONCE(experimental_sqm) && READ_ONCE(qos_split_enabled)) {
		const struct zx279133_scheduler_policy *sp = NULL;
		unsigned int chosen_p = 0;

		/* Prefer WAN / PON scheduler policy, fallback to first applied port */
		if (eth->has_pon_port &&
		    eth->qos.scheduler[ZX279133_QOS_PORT_PON].applied) {
			sp = &eth->qos.scheduler[ZX279133_QOS_PORT_PON];
			chosen_p = ZX279133_QOS_PORT_PON;
		} else {
			for (p = 0; p < ARRAY_SIZE(eth->qos.scheduler); p++) {
				if (eth->qos.scheduler[p].applied) {
					sp = &eth->qos.scheduler[p];
					chosen_p = p;
					break;
				}
			}
		}
		if (sp) {
			u32 w_def = sp->weight[4];

			mask = 0U;
			for (q = 0; q < 8U; q++) {
				if (q == sp->strict_queue)
					continue;
				if (eth->qos.policy[chosen_p][q].status.configured)
					continue;
				if (sp->weight[q] == w_def)
					mask |= BIT(q);
			}
			if (!mask)
				mask = BIT(4);
		}
	}
	prev = READ_ONCE(qos_live_default_qmask);
	WRITE_ONCE(qos_live_default_qmask, mask);
	return prev != mask;
}

int zx279133_qos_set_enabled(bool val)
{
	bool prev, prev_split;
	int ret = 0;

	mutex_lock(&zx279133_sqm_flag_lock);
	prev = READ_ONCE(experimental_sqm);
	prev_split = READ_ONCE(qos_split_enabled);
	if (!val && prev_split) {
		WRITE_ONCE(qos_split_enabled, false);
		WRITE_ONCE(qos_live_default_qmask, 0xffU);
	}
	if (prev != val) {
		WRITE_ONCE(experimental_sqm, val);
		ret = zx279133_sqm_global_sync(val);
		if (ret) {
			WRITE_ONCE(experimental_sqm, prev);
			WRITE_ONCE(qos_split_enabled, prev_split);
		}
	}
	mutex_unlock(&zx279133_sqm_flag_lock);
	return ret;
}

bool zx279133_qos_split_enabled(void)
{
	return READ_ONCE(experimental_sqm) && READ_ONCE(qos_split_enabled);
}
EXPORT_SYMBOL_GPL(zx279133_qos_split_enabled);

u8 zx279133_qos_live_qmask(void)
{
	return zx279133_qos_split_enabled() ?
	       READ_ONCE(qos_live_default_qmask) : 0xffU;
}
EXPORT_SYMBOL_GPL(zx279133_qos_live_qmask);

int zx279133_qos_set_split_enabled(struct zx279133_eth *eth, bool val)
{
	bool eff_val, changed = false;

	if (!eth)
		return -ENODEV;
	mutex_lock(&zx279133_sqm_flag_lock);
	eff_val = val && READ_ONCE(experimental_sqm);
	mutex_lock(&eth->datapath_lock);
	if (READ_ONCE(qos_split_enabled) != eff_val) {
		WRITE_ONCE(qos_split_enabled, eff_val);
		changed = true;
	}
	if (zx279133_qos_recalc_qmask_locked(eth))
		changed = true;
	if (changed && eth->hardware_prepared) {
		zx279133_flow_offload_sqm_sync(eth, READ_ONCE(experimental_sqm));
		zx279133_wifi_sync_global_locked(eth);
	}
	mutex_unlock(&eth->datapath_lock);
	mutex_unlock(&zx279133_sqm_flag_lock);
	return 0;
}

static int zx279133_experimental_sqm_set(const char *val,
					 const struct kernel_param *kp)
{
	bool parsed = false;
	int ret = kstrtobool(val, &parsed);

	if (!ret)
		ret = zx279133_qos_set_enabled(parsed);
	return ret;
}

static const struct kernel_param_ops zx279133_sqm_param_ops = {
	.set = zx279133_experimental_sqm_set,
	.get = param_get_bool,
};
module_param_cb(experimental_sqm, &zx279133_sqm_param_ops, &experimental_sqm, 0644);
MODULE_PARM_DESC(experimental_sqm,
		 "Enable unified SSCH + PON USCH hardware SQM scheduling, BDP RED watermarks, and PLCR");

bool zx279133_qos_enabled(void)
{
	return READ_ONCE(experimental_sqm);
}
EXPORT_SYMBOL_GPL(zx279133_qos_enabled);

bool zx279133_qos_port_shaped(const struct zx279133_eth *eth, u8 slot)
{
	return eth && slot < ZX279133_QOS_PORTS && zx279133_qos_enabled() &&
	       READ_ONCE(eth->qos.policy[slot][ZTE_NPPT_SHAPER_PORT].status.applied);
}

static const u8 zx279133_qos_ports[ZX279133_QOS_PORTS] = {
	0, 1, 2, 3, 4, 5, ZX279133_QOS_PORT_PON
};

#define ZX279133_SSCH_RATE_CLOCK_NUM	768ULL
#define ZX279133_SSCH_RATE_CLOCK_DEN	1000ULL

static int zx279133_qos_slot(struct zx279133_eth *eth, struct net_device *dev)
{
	int i;

	if (!dev)
		return -EOPNOTSUPP;
	if (zx279133_usb_dev_owned(eth, dev) &&
	    zx279133_usb_smac0_available(eth))
		return 0;
	if (eth->has_pon_port && dev == eth->pon_ndev)
		return ZX279133_QOS_PORT_PON;
	if (dev == eth->ndev ||
	    (eth->zx201_tagging &&
	     dev == rcu_access_pointer(eth->companion_lan_ndev))) {
		u8 ssch = 4 + eth->primary_xmac_index;

		return ssch < ZX279133_QOS_SSCH_PORTS ? ssch : -EOPNOTSUPP;
	}
	if (dev == eth->lan_ndev)
		return 4;
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
		if (READ_ONCE(eth->phys_ports[i].ndev) == dev &&
		    eth->phys_ports[i].mac_index < ZX279133_QOS_SSCH_PORTS)
			return eth->phys_ports[i].mac_index;
	}
	return -EOPNOTSUPP;
}

static struct net_device *zx279133_qos_slot_ndev(struct zx279133_eth *eth,
						 unsigned int slot)
{
	int i;

	if (slot == ZX279133_QOS_PORT_PON)
		return eth->has_pon_port ? eth->pon_ndev : NULL;
	if (slot == 4U + eth->primary_xmac_index) {
		struct net_device *c_lan =
			eth->zx201_tagging ?
			rcu_access_pointer(eth->companion_lan_ndev) : NULL;

		if (c_lan)
			return c_lan;
		if (eth->ndev)
			return eth->ndev;
	}
	if (slot == 4U && eth->lan_ndev)
		return eth->lan_ndev;
	for (i = 0; i < ARRAY_SIZE(eth->phys_ports); i++) {
		struct net_device *ndev = READ_ONCE(eth->phys_ports[i].ndev);

		if (ndev && eth->phys_ports[i].mac_index == slot)
			return ndev;
	}
	if (slot == 0U && zx279133_usb_smac0_available(eth))
		return rcu_access_pointer(eth->usb.usb_ndev);
	return NULL;
}

static u32 zx279133_qos_cap(u32 fill)
{
	static const u32 table[][2] = {
		{ 128, 16000 }, { 256, 32000 }, { 512, 64000 },
		{ 1024, 128000 }, { 2048, 200000 },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(table); i++)
		if (fill <= table[i][0])
			return table[i][1];
	return clamp_t(u32, fill >> 8, 200000, GENMASK(20, 0));
}

static inline bool zx279133_qos_is_epon(const struct zx279133_eth *eth)
{
	u8 mode = READ_ONCE(eth->pon_mode);

	return eth->has_pon_port && (mode == 0 || mode == 1 || mode == 4);
}

static int zx279133_qos_plan(struct zx279133_eth *eth, u8 port,
			     const struct zte_nppt_shaper_request *request,
			     struct zte_nppt_shaper_status *status,
			     bool require_shaping);
static int zx279133_qos_write(struct zx279133_eth *eth, u8 port, u8 queue,
			      const struct zte_nppt_ssch_shaper *value);

static u32 zx279133_qos_red_in_max(u8 port)
{
	/* Match per-queue RAM2 in_max limits from zx279133_red_buffer_prepare()
	 * so WRED thresholds never exceed the queue hard admission ceiling.
	 */
	if (port == ZX279133_QOS_PORT_PON)
		return 0x0834U;
	if (port < 5U)
		return 0x0200U;
	return 0x0400U;
}

static void zx279133_qos_red_apply(struct zx279133_eth *eth,
				   struct zx279133_shaper_policy *policy,
				   u8 port, u32 rate_kbps)
{
	static const u32 target_ms[8] = { 4, 5, 6, 12, 12, 15, 25, 25 };
	static const u32 hard_ms[8] = { 8, 10, 12, 16, 16, 18, 25, 30 };
	u32 in_max_cap = zx279133_qos_red_in_max(port);
	unsigned int q;

	if (!eth->red_prepared)
		return;

	if (!policy->red_saved) {
		for (q = 0; q < 8; q++) {
			u16 rqid = (port == ZX279133_QOS_PORT_PON) ?
				   (16U + q) : (320U + port * 8U + q);

			if (zx279133_native_red_buffer_get(
				    eth, rqid, &policy->red_original[q]))
				return;
		}
		policy->red_saved = true;
	}
	if (!policy->red_limits_saved) {
		bool ok = true;

		for (q = 0; q < 8; q++) {
			u16 rqid = (port == ZX279133_QOS_PORT_PON) ?
				   (16U + q) : (320U + port * 8U + q);

			if (zx279133_native_red_limits_get(
				    eth, rqid,
				    &policy->red_out_original[q],
				    &policy->red_in_original[q])) {
				ok = false;
				break;
			}
		}
		policy->red_limits_saved = ok;
	}

	for (q = 0; q < 8; q++) {
		struct zte_nppt_red_buffer cfg = policy->red_original[q];
		u64 bdp_bytes = div_u64((u64)rate_kbps * target_ms[q], 8U);
		u64 raw_blocks = div_u64(bdp_bytes + 255U, 256U);
		u32 max_blocks = min_t(u32, cfg.max_space ?: 0x0e00U, in_max_cap);
		u32 min_blocks = min_t(u32, 64U, max_blocks);
		u32 blocks = (u32)clamp_t(u64, raw_blocks, min_blocks, max_blocks);
		u32 new_out = policy->red_out_original[q];
		u32 new_in = policy->red_in_original[q];

		cfg.green_th0 = clamp_t(u32, (blocks * 3U) / 4U,
					min_t(u32, 32U, blocks), blocks);
		cfg.green_th1 = blocks;
		cfg.yellow_th0 = cfg.green_th0;
		cfg.yellow_th1 = cfg.green_th1;

		/*
		 * RED_CFG BIT(0) (WRED probabilistic drop) stays disabled to
		 * match OEM baseline across unshaped/WOE/CPU queues, so silicon
		 * enforces per-queue hard ceilings in RAM 0 (DDR BMU 1-pkt
		 * buffers) + RAM 2 (256 B SRAM cells). Scale both proportionally
		 * to BDP so low uplink rates stay in the ~16 ms range instead of
		 * buffering the OEM 5 MB (3072 DDR pkts + 2100 SRAM cells).
		 */
		if (policy->red_limits_saved) {
			u32 orig_out = policy->red_out_original[q];
			u32 orig_in = policy->red_in_original[q];
			u32 orig_out_guard = orig_out & GENMASK(11, 0);
			u32 orig_out_max = FIELD_GET(GENMASK(27, 12), orig_out);
			u32 orig_in_guard = orig_in & GENMASK(13, 0);
			u32 orig_in_max = FIELD_GET(GENMASK(27, 14), orig_in);
			u64 hard_bytes = div_u64((u64)rate_kbps * hard_ms[q], 8U);
			u32 q_in_max = orig_in_max;
			u32 q_in_guard = orig_in_guard;
			u32 q_out_max = orig_out_max;
			u32 q_out_guard = orig_out_guard;

			if (orig_in_max) {
				u64 sram_cells = div_u64((hard_bytes / 4U) + 255U, 256U);
				u32 min_in = min_t(u32, 16U, orig_in_max);

				q_in_max = (u32)clamp_t(u64, sram_cells, min_in, orig_in_max);
				q_in_guard = min_t(u32, orig_in_guard,
						   max_t(u32, q_in_max / 2U, 1U));
			}
			if (orig_out_max) {
				u64 sram_used = (u64)q_in_max * 256U;
				u64 ddr_bytes = hard_bytes > sram_used ?
						hard_bytes - sram_used : 0;
				u64 ddr_pkts = div_u64(ddr_bytes + 1499U, 1500U);
				u32 min_out = min_t(u32, 12U, orig_out_max);

				q_out_max = (u32)clamp_t(u64, ddr_pkts, min_out, orig_out_max);
				q_out_guard = min_t(u32, orig_out_guard,
						    max_t(u32, q_out_max / 2U, 1U));
			}
			new_out = (orig_out & ~GENMASK(27, 0)) |
				  (q_out_guard & GENMASK(11, 0)) |
				  FIELD_PREP(GENMASK(27, 12), q_out_max);
			new_in = (orig_in & ~GENMASK(27, 0)) |
				 (q_in_guard & GENMASK(13, 0)) |
				 FIELD_PREP(GENMASK(27, 14), q_in_max);
		}

		if (port == ZX279133_QOS_PORT_PON) {
			bool is_epon = zx279133_qos_is_epon(eth);
			unsigned int t;

			policy->red_tcont0 = is_epon;
			/*
			 * Protect control T-CONTs from RED tightening:
			 *  - EPON/10G-EPON: odd T-CONTs (esp. T-CONT 1 Q0 = OAM Q8)
			 *  - GPON/XG(S)-PON: T-CONT 0 (OMCI)
			 */
			for (t = 0; t < ZX279133_USCH_TCONT_COUNT; t++) {
				bool data = is_epon ? ((t & 1U) == 0U) : (t >= 1U);
				u16 rqid = t * 8U + q;

				(void)zx279133_native_red_buffer_set(
					eth, rqid,
					data ? &cfg : &policy->red_original[q]);
				if (policy->red_limits_saved)
					(void)zx279133_native_red_limits_set(
						eth, rqid,
						data ? new_out : policy->red_out_original[q],
						data ? new_in : policy->red_in_original[q]);
			}
		} else if (port < ZX279133_QOS_SSCH_PORTS) {
			u16 rqid = 320U + port * 8U + q;

			(void)zx279133_native_red_buffer_set(eth, rqid, &cfg);
			if (policy->red_limits_saved)
				(void)zx279133_native_red_limits_set(
					eth, rqid, new_out, new_in);
		}
	}
}

static void zx279133_qos_red_restore(struct zx279133_eth *eth,
				     struct zx279133_shaper_policy *policy,
				     u8 port)
{
	unsigned int q, t;

	if (!policy->red_saved || !eth->red_prepared)
		return;
	for (q = 0; q < 8; q++) {
		if (port == ZX279133_QOS_PORT_PON) {
			for (t = 0; t < ZX279133_USCH_TCONT_COUNT; t++) {
				u16 rqid = t * 8U + q;

				(void)zx279133_native_red_buffer_set(
					eth, rqid, &policy->red_original[q]);
				if (policy->red_limits_saved)
					(void)zx279133_native_red_limits_set(
						eth, rqid,
						policy->red_out_original[q],
						policy->red_in_original[q]);
			}
		} else if (port < ZX279133_QOS_SSCH_PORTS) {
			u16 rqid = 320U + port * 8U + q;

			(void)zx279133_native_red_buffer_set(
				eth, rqid, &policy->red_original[q]);
			if (policy->red_limits_saved)
				(void)zx279133_native_red_limits_set(
					eth, rqid,
					policy->red_out_original[q],
					policy->red_in_original[q]);
		}
	}
	policy->red_tcont0 = false;
}

static void zx279133_qos_sync_epon_1g_cap(struct zx279133_eth *eth)
{
	struct zx279133_shaper_policy *policy;
	u8 mode;
	bool want_cap;

	if (!eth || !eth->has_pon_port || !eth->hardware_prepared ||
	    !eth->usch_prepared)
		return;

	lockdep_assert_held(&eth->datapath_lock);
	policy = &eth->qos.policy[ZX279133_QOS_PORT_PON][ZTE_NPPT_SHAPER_PORT];
	if (policy->status.configured && policy->status.applied) {
		WRITE_ONCE(eth->epon_1g_cap_applied, false);
		return;
	}

	mode = READ_ONCE(eth->pon_mode);
	/*
	 * OEM switch.ko:sw_qos_set_overall_bandwidth caps 1G-US EPON modes
	 * (10G-EPON Asym mode 1 & 1G-EPON mode 0) to 1,000,000 kbps on even
	 * data T-CONTs while odd OAM T-CONTs (Q8) stay unshaped, preventing
	 * 2.5G LAN bursts from overrunning the 1G EMAC and causing EOP ERR.
	 */
	want_cap = (mode == 0 || mode == 1);
	if (want_cap) {
		struct zte_nppt_shaper_request req = { .rate_kbps = 1000000U };
		struct zte_nppt_shaper_status plan = {};

		if (!zx279133_qos_plan(eth, ZX279133_QOS_PORT_PON, &req,
				       &plan, true) &&
		    !zx279133_qos_write(eth, ZX279133_QOS_PORT_PON,
					ZTE_NPPT_SHAPER_PORT, &plan.hardware))
			WRITE_ONCE(eth->epon_1g_cap_applied, true);
	} else if (READ_ONCE(eth->epon_1g_cap_applied)) {
		zx279133_native_usch_disable(eth, ZTE_NPPT_SHAPER_PORT);
		WRITE_ONCE(eth->epon_1g_cap_applied, false);
	}
}

void zx279133_qos_sync_pon_mode(struct zx279133_eth *eth)
{
	struct zx279133_shaper_policy *policy;
	bool want_tcont0;

	if (!eth || !eth->has_pon_port || !eth->hardware_prepared)
		return;

	lockdep_assert_held(&eth->datapath_lock);
	zx279133_qos_sync_epon_1g_cap(eth);

	if (!eth->red_prepared || !zx279133_qos_enabled())
		return;

	policy = &eth->qos.policy[ZX279133_QOS_PORT_PON][ZTE_NPPT_SHAPER_PORT];
	if (!policy->status.configured || !policy->status.applied ||
	    !policy->status.rate_kbps)
		return;

	want_tcont0 = zx279133_qos_is_epon(eth);
	if (policy->red_saved && policy->red_tcont0 == want_tcont0)
		return;

	zx279133_qos_red_apply(eth, policy, ZX279133_QOS_PORT_PON,
			       policy->status.rate_kbps);
}

static int zx279133_qos_plan(struct zx279133_eth *eth, u8 port,
			     const struct zte_nppt_shaper_request *request,
			     struct zte_nppt_shaper_status *status,
			     bool require_shaping)
{
	struct zte_nppt_ssch_global global;
	u64 clock = 0, interval, fill;
	u32 max_fill = (port == ZX279133_QOS_PORT_PON) ?
		       ZX279133_USCH_SHARP_FILL_MASK : GENMASK(28, 0);
	u32 max_cap = (port == ZX279133_QOS_PORT_PON) ?
		      ZX279133_USCH_SHARP_MAX_MASK : GENMASK(20, 0);
	unsigned int i;
	int ret;

	if (!request || !request->rate_kbps || request->rate_kbps > 10000000 ||
	    request->cap_raw > max_cap)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(eth->clocks); i++)
		if (!strcmp(eth->clocks[i].id, "woe1-wclk"))
			clock = clk_get_rate(eth->clocks[i].clk);
	if (!clock || clock > U32_MAX)
		return -ERANGE;
	/*
	 * Ethernet SSCH (ports 0..5) was empirically calibrated on SR1010 at
	 * 0.768 * woe1-wclk (320 MHz at 416.667 MHz NPPT wclk). PON USCH ticks
	 * directly at raw woe1-wclk; applying 768/1000 to USCH inflates fill by
	 * 1000/768 (+30.2%).
	 */
	if (port != ZX279133_QOS_PORT_PON) {
		clock = div64_u64(clock * ZX279133_SSCH_RATE_CLOCK_NUM,
				  ZX279133_SSCH_RATE_CLOCK_DEN);
		if (!clock)
			return -ERANGE;
	}

	if (port == ZX279133_QOS_PORT_PON)
		ret = zx279133_native_usch_global_get(eth, &global);
	else
		ret = zx279133_native_ssch_global_get(eth, &global);
	if (ret)
		return ret;
	if (require_shaping && !global.shaping)
		return -EOPNOTSUPP;

	interval = 32000ULL * (global.fill_time + 1);
	fill = div64_u64(interval * request->rate_kbps, clock);
	if (!fill || fill > max_fill)
		return -ERANGE;

	status->clock_hz = clock;
	status->rate_kbps = request->rate_kbps;
	status->nominal_kbps = div64_u64(fill * clock, interval);
	status->fill_time = global.fill_time;
	status->hardware = (struct zte_nppt_ssch_shaper) {
		.fill = fill,
		.cap = request->cap_raw ?: zx279133_qos_cap(fill),
		.enabled = true,
	};
	return 0;
}

static int zx279133_qos_read(struct zx279133_eth *eth, u8 port, u8 queue,
			     struct zte_nppt_ssch_shaper *value)
{
	if (port == ZX279133_QOS_PORT_PON)
		return zx279133_native_usch_shaper_get(eth, queue, value);
	if (queue == ZTE_NPPT_SHAPER_PORT)
		return zx279133_native_ssch_port_get(eth, port, value);
	return zx279133_native_ssch_queue_get(eth, port, queue, value);
}

static bool zx279133_qos_equal(const struct zte_nppt_ssch_shaper *a,
			       const struct zte_nppt_ssch_shaper *b)
{
	return a->fill == b->fill && a->cap == b->cap && a->enabled == b->enabled;
}

static int zx279133_qos_write(struct zx279133_eth *eth, u8 port, u8 queue,
			      const struct zte_nppt_ssch_shaper *value)
{
	struct zte_nppt_ssch_shaper actual;
	int ret;

	if (port == ZX279133_QOS_PORT_PON)
		ret = zx279133_native_usch_exact_set(eth, queue, value);
	else
		ret = zx279133_native_ssch_exact_set(eth, port, queue, value);
	if (!ret)
		ret = zx279133_qos_read(eth, port, queue, &actual);
	if (!ret && !zx279133_qos_equal(value, &actual))
		ret = -EIO;
	return ret;
}

static void zx279133_qos_hw_disable(struct zx279133_eth *eth, u8 port, u8 queue)
{
	if (port == ZX279133_QOS_PORT_PON)
		zx279133_native_usch_disable(eth, queue);
	else
		zx279133_native_ssch_disable(eth, port, queue);
}

static int zx279133_qos_apply(struct zx279133_eth *eth,
			      struct zx279133_shaper_policy *policy,
			      const struct zte_nppt_shaper_request *request,
			      u64 owner, u8 port, u8 queue)
{
	struct zte_nppt_shaper_status next = { .owner = owner, .port = port,
		.queue = queue, .configured = true, .applied = true };
	struct zte_nppt_ssch_shaper before;
	u32 fill_mask = (port == ZX279133_QOS_PORT_PON) ?
			ZX279133_USCH_SHARP_FILL_MASK : GENMASK(28, 0);
	u32 cap_mask = (port == ZX279133_QOS_PORT_PON) ?
		       ZX279133_USCH_SHARP_MAX_MASK : GENMASK(20, 0);
	int ret;

	ret = zx279133_qos_plan(eth, port, request, &next,
				port == ZX279133_QOS_PORT_PON);
	if (ret)
		return ret;
	ret = zx279133_qos_read(eth, port, queue, &before);
	if (ret)
		return ret;
	if (policy->status.applied &&
	    !zx279133_qos_equal(&before, &policy->status.hardware)) {
		policy->status.uncertain = true;
		return -ESTALE;
	}
	if (port != ZX279133_QOS_PORT_PON) {
		u32 cfg;

		if (!eth->ssch_prepared)
			return -EOPNOTSUPP;
		mutex_lock(&eth->np_ind_lock);
		cfg = readl(eth->base + ZX279133_SSCH_CFG);
		if ((cfg & GENMASK(1, 0)) != GENMASK(1, 0))
			writel(cfg | GENMASK(1, 0),
			       eth->base + ZX279133_SSCH_CFG);
		mutex_unlock(&eth->np_ind_lock);
	}
	next.hardware.fill |= before.fill & ~fill_mask;
	next.hardware.cap |= before.cap & ~cap_mask;
	if (!zx279133_qos_equal(&before, &next.hardware)) {
		ret = zx279133_qos_write(eth, port, queue, &next.hardware);
		if (ret && zx279133_qos_write(eth, port, queue, &before)) {
			if (!policy->status.configured) {
				policy->status = next;
				policy->original = before;
				policy->request = *request;
			}
			policy->status.uncertain = true;
			return -EUCLEAN;
		}
		if (ret)
			return ret;
	}
	if (!policy->status.configured || !policy->status.applied)
		policy->original = before;
	policy->request = *request;
	policy->status = next;
	if (port == ZX279133_QOS_PORT_PON && queue == ZTE_NPPT_SHAPER_PORT)
		WRITE_ONCE(eth->epon_1g_cap_applied, false);
	if (queue == ZTE_NPPT_SHAPER_PORT)
		zx279133_qos_red_apply(eth, policy, port, request->rate_kbps);
	return 0;
}

static int zx279133_qos_scheduler_read(struct zx279133_eth *eth, u8 port,
				       u8 mode[8], u32 weight[8])
{
	unsigned int q;
	int ret;

	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_mode_get(eth, q, &mode[q]) :
		      zx279133_native_ssch_mode_get(eth, port, q, &mode[q]);
		if (ret)
			return ret;
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_weight_get(eth, q, &weight[q]) :
		      zx279133_native_ssch_weight_get(eth, port, q, &weight[q]);
		if (ret)
			return ret;
	}
	return 0;
}

static int zx279133_qos_scheduler_restore(struct zx279133_eth *eth, u8 port,
					  const u8 mode[8],
					  const u32 weight[8])
{
	u8 actual_mode[8], dwrr = 0;
	u32 actual_weight[8];
	unsigned int q;
	int ret, first = 0;

	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_mode_set(eth, q, dwrr) :
		      zx279133_native_ssch_mode_set(eth, port, q, dwrr);
		if (ret && !first)
			first = ret;
	}
	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_weight_set(eth, q, weight[q]) :
		      zx279133_native_ssch_weight_set(eth, port, q, weight[q]);
		if (ret && !first)
			first = ret;
	}
	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_mode_set(eth, q, mode[q]) :
		      zx279133_native_ssch_mode_set(eth, port, q, mode[q]);
		if (ret && !first)
			first = ret;
	}
	ret = zx279133_qos_scheduler_read(eth, port, actual_mode, actual_weight);
	if (ret)
		return ret;
	for (q = 0; q < 8; q++)
		if (actual_mode[q] != mode[q] || actual_weight[q] != weight[q])
			return first ?: -EIO;
	return 0;
}

static bool zx279133_qos_scheduler_matches(const u8 mode[8],
					   const u32 weight[8],
					   u8 strict_queue,
					   const u32 requested_weight[8])
{
	unsigned int q;

	for (q = 0; q < 8; q++)
		if (mode[q] != (q == strict_queue) ||
		    weight[q] != requested_weight[q])
			return false;
	return true;
}

static int zx279133_qos_scheduler_write(struct zx279133_eth *eth, u8 port,
					u8 strict_queue, const u32 weight[8])
{
	u8 actual_mode[8], dwrr = 0, strict = 1;
	u32 actual_weight[8];
	unsigned int q;
	int ret;

	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_mode_set(eth, q, dwrr) :
		      zx279133_native_ssch_mode_set(eth, port, q, dwrr);
		if (ret)
			return ret;
	}
	for (q = 0; q < 8; q++) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_weight_set(eth, q, weight[q]) :
		      zx279133_native_ssch_weight_set(eth, port, q, weight[q]);
		if (ret)
			return ret;
	}
	if (strict_queue < 8) {
		ret = (port == ZX279133_QOS_PORT_PON) ?
		      zx279133_native_usch_mode_set(eth, strict_queue, strict) :
		      zx279133_native_ssch_mode_set(eth, port, strict_queue, strict);
		if (ret)
			return ret;
	}
	ret = zx279133_qos_scheduler_read(eth, port, actual_mode, actual_weight);
	if (ret)
		return ret;
	return zx279133_qos_scheduler_matches(actual_mode, actual_weight,
					      strict_queue, weight) ? 0 : -EIO;
}

static int zx279133_qos_scheduler_apply(struct zx279133_eth *eth,
					struct zx279133_scheduler_policy *policy,
					u8 port, u8 strict_queue,
					const u32 weight[8])
{
	u8 before_mode[8];
	u32 before_weight[8];
	int ret;

	ret = zx279133_qos_scheduler_read(eth, port, before_mode, before_weight);
	if (ret)
		return ret;
	if (policy->applied &&
	    !zx279133_qos_scheduler_matches(before_mode, before_weight,
					    policy->strict_queue, policy->weight)) {
		policy->uncertain = true;
		return -ESTALE;
	}
	if (!zx279133_qos_scheduler_matches(before_mode, before_weight,
					    strict_queue, weight)) {
		ret = zx279133_qos_scheduler_write(eth, port, strict_queue, weight);
		if (ret) {
			int restore = zx279133_qos_scheduler_restore(
				eth, port, before_mode, before_weight);

			if (restore) {
				if (!policy->configured) {
					memcpy(policy->original_mode, before_mode,
					       sizeof(before_mode));
					memcpy(policy->original_weight, before_weight,
					       sizeof(before_weight));
					policy->configured = true;
				}
				policy->uncertain = true;
				return -EUCLEAN;
			}
			return ret;
		}
	}
	if (!policy->configured || !policy->applied) {
		memcpy(policy->original_mode, before_mode, sizeof(before_mode));
		memcpy(policy->original_weight, before_weight, sizeof(before_weight));
	}
	policy->configured = true;
	policy->applied = true;
	policy->uncertain = false;
	policy->strict_queue = strict_queue;
	memcpy(policy->weight, weight, sizeof(policy->weight));
	return 0;
}

bool zx279133_qos_conflicts(struct zx279133_eth *eth, int port)
{
	unsigned int p, q;

	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++)
		if (port < 0 || port == zx279133_qos_ports[p]) {
			for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++)
				if (eth->qos.policy[p][q].status.configured)
					return true;
			if (eth->qos.scheduler[p].configured)
				return true;
		}
	return false;
}

bool zx279133_qos_uncertain(struct zx279133_eth *eth)
{
	unsigned int p, q;

	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++)
		for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++)
			if (eth->qos.policy[p][q].status.uncertain)
				return true;
	for (p = 0; p < ARRAY_SIZE(eth->qos.scheduler); p++)
		if (eth->qos.scheduler[p].uncertain)
			return true;
	return false;
}

int zx279133_qos_set(struct zx279133_eth *eth, struct net_device *dev, u8 queue,
		     u64 owner, const struct zte_nppt_shaper_request *request)
{
	struct zx279133_shaper_policy *policy;
	int slot = zx279133_qos_slot(eth, dev);
	unsigned int q;

	lockdep_assert_held(&eth->datapath_lock);
	if (slot < 0)
		return slot;
	if (!owner || queue > ZTE_NPPT_SHAPER_PORT)
		return -EINVAL;
	if (!READ_ONCE(experimental_sqm) &&
	    owner != ZTE_NPPT_SHAPER_CONTROL_OWNER)
		return -EOPNOTSUPP;
	if (!eth->hardware_prepared)
		return -ENETDOWN;
	for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
		policy = &eth->qos.policy[slot][q];
		if (policy->status.configured && policy->status.owner != owner)
			return -EBUSY;
		if (policy->status.uncertain)
			return -EUCLEAN;
	}
	if (eth->qos.scheduler[slot].configured &&
	    eth->qos.scheduler[slot].owner != owner)
		return -EBUSY;
	if (eth->qos.scheduler[slot].uncertain)
		return -EUCLEAN;
	if (!READ_ONCE(experimental_sqm)) {
		struct zte_nppt_shaper_status staged = {
			.owner = owner,
			.port = zx279133_qos_ports[slot],
			.queue = queue,
			.configured = true,
			.applied = false,
		};
		int ret = zx279133_qos_plan(eth, zx279133_qos_ports[slot],
					    request, &staged, false);
		if (ret)
			return ret;
		policy = &eth->qos.policy[slot][queue];
		policy->request = *request;
		policy->status = staged;
		return 0;
	}
	{
		int ret = zx279133_qos_apply(eth, &eth->qos.policy[slot][queue],
					     request, owner,
					     zx279133_qos_ports[slot], queue);

		if (!ret && queue < ZTE_NPPT_SHAPER_PORT &&
		    zx279133_qos_recalc_qmask_locked(eth))
			zx279133_flow_offload_sqm_sync(eth, true);
		return ret;
	}
}

int zx279133_qos_clear(struct zx279133_eth *eth, struct net_device *dev, u8 queue,
		       u64 owner)
{
	struct zx279133_shaper_policy *policy;
	int ret, slot = zx279133_qos_slot(eth, dev);

	lockdep_assert_held(&eth->datapath_lock);
	if (slot < 0)
		return slot;
	if (!owner || queue > ZTE_NPPT_SHAPER_PORT)
		return -EINVAL;
	policy = &eth->qos.policy[slot][queue];
	if (!policy->status.configured)
		return 0;
	if (policy->status.owner != owner)
		return -EBUSY;
	if (policy->status.applied || policy->status.uncertain) {
		if (!eth->hardware_prepared)
			return -ENETDOWN;
		if (queue == ZTE_NPPT_SHAPER_PORT)
			zx279133_qos_red_restore(eth, policy,
						 zx279133_qos_ports[slot]);
		ret = zx279133_qos_write(eth, zx279133_qos_ports[slot], queue,
					 &policy->original);
		if (ret) {
			policy->status.uncertain = true;
			return -EUCLEAN;
		}
	}
	memset(policy, 0, sizeof(*policy));
	if (zx279133_qos_ports[slot] == ZX279133_QOS_PORT_PON &&
	    queue == ZTE_NPPT_SHAPER_PORT && eth->hardware_prepared)
		zx279133_qos_sync_pon_mode(eth);
	if (queue < ZTE_NPPT_SHAPER_PORT &&
	    zx279133_qos_recalc_qmask_locked(eth) &&
	    READ_ONCE(experimental_sqm))
		zx279133_flow_offload_sqm_sync(eth, true);
	return 0;
}

int zx279133_qos_scheduler_set(struct zx279133_eth *eth,
			       struct net_device *dev, u8 strict_queue,
			       const u32 weight[8], u64 owner)
{
	struct zx279133_scheduler_policy *policy;
	unsigned int q;
	int slot = zx279133_qos_slot(eth, dev);
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (slot < 0)
		return slot;
	if (!weight || !owner || strict_queue > ZTE_NPPT_SHAPER_PORT)
		return -EINVAL;
	if (!READ_ONCE(experimental_sqm) &&
	    owner != ZTE_NPPT_SHAPER_CONTROL_OWNER)
		return -EOPNOTSUPP;
	if (!eth->hardware_prepared)
		return -ENETDOWN;
	policy = &eth->qos.scheduler[slot];
	if (policy->configured && policy->owner != owner)
		return -EBUSY;
	if (policy->uncertain)
		return -EUCLEAN;
	for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
		struct zx279133_shaper_policy *shaper = &eth->qos.policy[slot][q];

		if (shaper->status.configured && shaper->status.owner != owner)
			return -EBUSY;
		if (shaper->status.uncertain)
			return -EUCLEAN;
	}
	for (q = 0; q < 8; q++)
		if (!weight[q] || weight[q] > GENMASK(17, 0))
			return -ERANGE;

	if (!READ_ONCE(experimental_sqm)) {
		policy->configured = true;
		policy->applied = false;
		policy->uncertain = false;
		policy->strict_queue = strict_queue;
		memcpy(policy->weight, weight, sizeof(policy->weight));
		policy->owner = owner;
		return 0;
	}

	ret = zx279133_qos_scheduler_apply(eth, policy,
					   zx279133_qos_ports[slot],
					   strict_queue, weight);
	if (policy->configured && policy->uncertain)
		policy->owner = owner;
	if (!ret) {
		policy->owner = owner;
		if (zx279133_qos_recalc_qmask_locked(eth))
			zx279133_flow_offload_sqm_sync(eth, true);
	}
	return ret;
}

int zx279133_qos_scheduler_clear(struct zx279133_eth *eth,
				 struct net_device *dev, u64 owner)
{
	struct zx279133_scheduler_policy *policy;
	int slot = zx279133_qos_slot(eth, dev);
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (slot < 0)
		return slot;
	if (!owner)
		return -EINVAL;
	policy = &eth->qos.scheduler[slot];
	if (!policy->configured)
		return 0;
	if (policy->owner != owner)
		return -EBUSY;
	if (policy->applied || policy->uncertain) {
		if (!eth->hardware_prepared)
			return -ENETDOWN;
		ret = zx279133_qos_scheduler_restore(eth,
						     zx279133_qos_ports[slot],
						     policy->original_mode,
						     policy->original_weight);
		if (ret) {
			policy->uncertain = true;
			return -EUCLEAN;
		}
	}
	memset(policy, 0, sizeof(*policy));
	if (zx279133_qos_recalc_qmask_locked(eth) &&
	    READ_ONCE(experimental_sqm))
		zx279133_flow_offload_sqm_sync(eth, true);
	return 0;
}

void zx279133_qos_forget_dev(struct zx279133_eth *eth, struct net_device *dev)
{
	struct zx279133_shaper_policy *policy;
	struct zx279133_scheduler_policy *scheduler;
	int slot = zx279133_qos_slot(eth, dev);
	unsigned int q;

	lockdep_assert_held(&eth->datapath_lock);
	if (slot < 0)
		return;
	scheduler = &eth->qos.scheduler[slot];
	if (scheduler->configured &&
	    zx279133_qos_scheduler_clear(eth, dev, scheduler->owner)) {
		scheduler->uncertain = true;
		dev_err(eth->dev,
			"QoS slot %u scheduler detached with unverified restoration\n",
			zx279133_qos_ports[slot]);
	}
	for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
		policy = &eth->qos.policy[slot][q];
		if (!policy->status.configured)
			continue;
		if (zx279133_qos_clear(eth, dev, q, policy->status.owner)) {
			policy->status.uncertain = true;
			if (eth->hardware_prepared)
				zx279133_qos_hw_disable(eth, zx279133_qos_ports[slot], q);
			dev_err(eth->dev, "QoS %u/%u detached with unverified restoration\n",
				zx279133_qos_ports[slot], q);
		}
	}
}

void zx279133_qos_stop(struct zx279133_eth *eth)
{
	struct zx279133_shaper_policy *policy;
	struct zx279133_scheduler_policy *scheduler;
	unsigned int p, q;

	lockdep_assert_held(&eth->datapath_lock);
	WRITE_ONCE(qos_live_default_qmask, 0xffU);
	for (p = 0; p < ARRAY_SIZE(eth->qos.scheduler); p++) {
		scheduler = &eth->qos.scheduler[p];
		if (!scheduler->applied && !scheduler->uncertain)
			continue;
		if (zx279133_qos_scheduler_restore(eth, zx279133_qos_ports[p],
						   scheduler->original_mode,
						   scheduler->original_weight)) {
			scheduler->uncertain = true;
			dev_err(eth->dev, "QoS %u scheduler restore unverified\n",
				zx279133_qos_ports[p]);
		} else {
			scheduler->uncertain = false;
		}
		scheduler->applied = false;
	}
	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++) {
		for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
			policy = &eth->qos.policy[p][q];
			if (!policy->status.applied && !policy->status.uncertain)
				continue;
			if (q == ZTE_NPPT_SHAPER_PORT)
				zx279133_qos_red_restore(eth, policy,
							 zx279133_qos_ports[p]);
			if (zx279133_qos_write(eth, zx279133_qos_ports[p], q,
					       &policy->original)) {
				policy->status.uncertain = true;
				zx279133_qos_hw_disable(eth, zx279133_qos_ports[p], q);
				dev_err(eth->dev, "QoS %u/%u restore unverified\n",
					zx279133_qos_ports[p], q);
			} else {
				policy->status.uncertain = false;
			}
			policy->status.applied = false;
		}
	}
	if (eth->hardware_prepared)
		zx279133_qos_sync_pon_mode(eth);
}

int zx279133_qos_resume(struct zx279133_eth *eth)
{
	struct zx279133_shaper_policy *policy;
	struct zx279133_scheduler_policy *scheduler;
	unsigned int p, q;
	int ret;

	lockdep_assert_held(&eth->datapath_lock);
	if (zx279133_qos_uncertain(eth))
		return -EUCLEAN;
	for (p = 0; p < ARRAY_SIZE(eth->qos.scheduler); p++) {
		scheduler = &eth->qos.scheduler[p];
		if (!scheduler->configured || scheduler->applied)
			continue;
		ret = zx279133_qos_scheduler_apply(eth, scheduler,
						   zx279133_qos_ports[p],
						   scheduler->strict_queue,
						   scheduler->weight);
		if (ret) {
			zx279133_qos_stop(eth);
			return ret;
		}
	}
	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++)
		for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
			policy = &eth->qos.policy[p][q];
			if (!policy->status.configured || policy->status.applied)
				continue;
			ret = zx279133_qos_apply(eth, policy, &policy->request,
						 policy->status.owner,
						 zx279133_qos_ports[p], q);
			if (ret) {
				zx279133_qos_stop(eth);
				return ret;
			}
		}
	(void)zx279133_qos_recalc_qmask_locked(eth);
	return 0;
}

static struct net_device *zx279133_qos_resolve_dev(struct zx279133_eth *eth,
						   const char *name)
{
	struct net_device *ndev = dev_get_by_name(&init_net, name);

	if (ndev)
		return ndev;
	if (eth->has_pon_port) {
		mutex_lock(&eth->datapath_lock);
		if (eth->pon_ndev &&
		    READ_ONCE(eth->pon_ndev->reg_state) == NETREG_REGISTERED &&
		    !strcmp(name, eth->pon_ndev->name)) {
			ndev = eth->pon_ndev;
			dev_hold(ndev);
		}
		mutex_unlock(&eth->datapath_lock);
	}
	return ndev;
}

void zx279133_qos_fill_status(struct zx279133_eth *eth,
			      struct zte_npu_qos_status *st)
{
	struct net_device *ndev;
	unsigned int p, q;

	lockdep_assert_held(&eth->datapath_lock);
	st->version = ZTE_NPU_CTL_VERSION;
	if (READ_ONCE(experimental_sqm)) {
		st->flags |= ZTE_NPU_QOS_F_SQM_ENABLED;
		if (READ_ONCE(qos_split_enabled))
			st->flags |= ZTE_NPU_QOS_F_QUEUE_SPLIT;
	}
	st->seddr_mb = (u32)(eth->se_ddr_size >> 20);
	st->plcr_buckets = eth->ppu_sqm_ext_active ? 2028U : 32U;
	st->shaper_count = 0;
	st->sched_count = 0;

	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++) {
		ndev = zx279133_qos_slot_ndev(eth, p);
		for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
			struct zte_nppt_shaper_status *s =
				&eth->qos.policy[p][q].status;
			struct zte_npu_qos_shaper_entry *dst;

			if (!s->configured ||
			    st->shaper_count >= ZTE_NPU_QOS_MAX_SHAPERS)
				continue;
			dst = &st->shapers[st->shaper_count++];
			memset(dst, 0, sizeof(*dst));
			strscpy(dst->ifname, ndev ? ndev->name : "detached",
				sizeof(dst->ifname));
			dst->port = s->port;
			dst->queue = s->queue;
			dst->applied = s->applied ? 1U : 0U;
			dst->uncertain = s->uncertain ? 1U : 0U;
			dst->bdp_red = eth->qos.policy[p][q].red_saved ? 1U : 0U;
			dst->rate_kbps = s->rate_kbps;
			dst->nominal_kbps = s->nominal_kbps;
			dst->fill_time = s->fill_time;
			dst->fill = (u32)(s->hardware.fill & GENMASK(28, 0));
			dst->cap_raw = (u32)(s->hardware.cap &
					     (s->port == ZX279133_QOS_PORT_PON ?
					      ZX279133_USCH_SHARP_MAX_MASK :
					      GENMASK(20, 0)));
			dst->owner = s->owner;
			dst->clock_hz = s->clock_hz;
		}
		if (eth->qos.scheduler[p].configured &&
		    st->sched_count < ZTE_NPU_QOS_MAX_SCHEDS) {
			struct zx279133_scheduler_policy *sp =
				&eth->qos.scheduler[p];
			struct zte_npu_qos_sched_entry *dst =
				&st->scheds[st->sched_count++];

			memset(dst, 0, sizeof(*dst));
			strscpy(dst->ifname, ndev ? ndev->name : "detached",
				sizeof(dst->ifname));
			dst->port = zx279133_qos_ports[p];
			dst->strict_queue = sp->strict_queue;
			dst->applied = sp->applied ? 1U : 0U;
			dst->uncertain = sp->uncertain ? 1U : 0U;
			dst->owner = sp->owner;
			memcpy(dst->weights, sp->weight, sizeof(dst->weights));
		}
	}
}

int zx279133_qos_ctl_op(struct zx279133_eth *eth,
			const struct zte_npu_qos_op_req *req)
{
	struct zte_nppt_shaper_request sreq = {};
	struct net_device *ndev;
	char name[IFNAMSIZ];
	size_t nlen;
	int ret;

	if (!eth || !req)
		return -EINVAL;

	nlen = strnlen(req->ifname, sizeof(req->ifname));
	if (!nlen || nlen >= sizeof(name))
		return -EINVAL;
	memcpy(name, req->ifname, nlen);
	name[nlen] = '\0';

	ndev = zx279133_qos_resolve_dev(eth, name);
	if (!ndev)
		return -ENODEV;

	mutex_lock(&eth->datapath_lock);
	switch (req->op) {
	case ZTE_NPU_QOS_OP_SET_SHAPER:
		if (req->queue > ZTE_NPPT_SHAPER_PORT) {
			ret = -EINVAL;
			break;
		}
		sreq.rate_kbps = req->rate_kbps;
		sreq.cap_raw = req->cap_raw;
		ret = zx279133_qos_set(eth, ndev, req->queue,
				       ZTE_NPPT_SHAPER_CONTROL_OWNER, &sreq);
		break;
	case ZTE_NPU_QOS_OP_CLEAR_SHAPER:
		if (req->queue > ZTE_NPPT_SHAPER_PORT) {
			ret = -EINVAL;
			break;
		}
		ret = zx279133_qos_clear(eth, ndev, req->queue,
					 ZTE_NPPT_SHAPER_CONTROL_OWNER);
		break;
	case ZTE_NPU_QOS_OP_SET_SCHED:
		if (req->strict_queue > ZTE_NPPT_SHAPER_PORT) {
			ret = -EINVAL;
			break;
		}
		ret = zx279133_qos_scheduler_set(eth, ndev, req->strict_queue,
						 req->weights,
						 ZTE_NPPT_SHAPER_CONTROL_OWNER);
		break;
	case ZTE_NPU_QOS_OP_CLEAR_SCHED:
		ret = zx279133_qos_scheduler_clear(eth, ndev,
						   ZTE_NPPT_SHAPER_CONTROL_OWNER);
		break;
	default:
		ret = -EINVAL;
		break;
	}
	mutex_unlock(&eth->datapath_lock);
	dev_put(ndev);
	return ret;
}

static struct zx279133_eth *zx279133_qos_device(struct device *dev)
{
	struct zx279133_lan_service *service = dev_get_drvdata(dev);

	return service ? container_of(service, struct zx279133_eth,
				      lan_service) : NULL;
}

static ssize_t npu_qos_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct zx279133_eth *eth = zx279133_qos_device(dev);
	struct zte_nppt_shaper_status *s;
	struct net_device *ndev;
	unsigned int p, q;
	ssize_t len;

	if (!eth)
		return -ENODEV;

	mutex_lock(&eth->datapath_lock);
	len = sysfs_emit(buf,
			 "version=2 enabled=%u seddr_mb=%u plcr_buckets=%u rate_unit=kbps cap_unit=raw full_sqm=1\n",
			 READ_ONCE(experimental_sqm),
			 (u32)(eth->se_ddr_size >> 20),
			 eth->ppu_sqm_ext_active ? 2028U : 32U);
	for (p = 0; p < ARRAY_SIZE(eth->qos.policy); p++) {
		ndev = zx279133_qos_slot_ndev(eth, p);
		for (q = 0; q <= ZTE_NPPT_SHAPER_PORT; q++) {
			s = &eth->qos.policy[p][q].status;
			if (!s->configured)
				continue;
			len += sysfs_emit_at(buf, len,
				"if=%s hw_domain=%s ssch_port=%u queue=%u owner=%llu rate_kbps=%u nominal_kbps=%u clock_hz=%llu fill_time=%u fill=%u cap_raw=%u bdp_red=%u applied=%u uncertain=%u\n",
				ndev ? ndev->name : "detached",
				s->port == ZX279133_QOS_PORT_PON ? "usch" : "ssch",
				s->port, s->queue, s->owner, s->rate_kbps,
				s->nominal_kbps, s->clock_hz, s->fill_time,
				(u32)(s->hardware.fill & GENMASK(28, 0)),
				(u32)(s->hardware.cap &
				      (s->port == ZX279133_QOS_PORT_PON ?
				       ZX279133_USCH_SHARP_MAX_MASK :
				       GENMASK(20, 0))),
				eth->qos.policy[p][q].red_saved ? 1U : 0U,
				s->applied, s->uncertain);
		}
		if (eth->qos.scheduler[p].configured) {
			struct zx279133_scheduler_policy *sp = &eth->qos.scheduler[p];

			len += sysfs_emit_at(buf, len,
				"if=%s hw_domain=%s ssch_port=%u scheduler=1 strict_queue=%u owner=%llu applied=%u uncertain=%u weights=",
				ndev ? ndev->name : "detached",
				zx279133_qos_ports[p] == ZX279133_QOS_PORT_PON ? "usch" : "ssch",
				zx279133_qos_ports[p], sp->strict_queue,
				sp->owner, sp->applied, sp->uncertain);
			for (q = 0; q < 8; q++)
				len += sysfs_emit_at(buf, len, "%s%u",
						     q ? "," : "", sp->weight[q]);
			len += sysfs_emit_at(buf, len, "\n");
		}
	}
	mutex_unlock(&eth->datapath_lock);
	return len;
}

static ssize_t npu_qos_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct zx279133_eth *eth = zx279133_qos_device(dev);
	struct zte_nppt_shaper_request request = {};
	struct net_device *ndev;
	char *text, *next, *arg, *argv[11];
	u32 weight[8];
	unsigned int argc = 0;
	u8 queue = 0, strict_queue = 0;
	bool schedule;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!eth)
		return -ENODEV;
	if (!count || count > 160 || memchr(buf, '\0', count))
		return -EINVAL;
	text = kmemdup_nul(buf, count, GFP_KERNEL);
	if (!text)
		return -ENOMEM;
	next = text;
	while ((arg = strsep(&next, " \t\r\n"))) {
		if (!*arg)
			continue;
		if (argc == ARRAY_SIZE(argv)) {
			ret = -E2BIG;
			goto free;
		}
		argv[argc++] = arg;
	}
	schedule = argc == 11 && !strcmp(argv[0], "schedule");
	if (!((argc == 5 && !strcmp(argv[0], "set")) ||
	      (argc == 3 && !strcmp(argv[0], "clear")) ||
	      (argc == 2 && !strcmp(argv[0], "clear-scheduler")) || schedule)) {
		ret = -EINVAL;
		goto free;
	}
	if (!schedule && (argc == 5 || argc == 3) && !strcmp(argv[2], "port")) {
		queue = ZTE_NPPT_SHAPER_PORT;
	} else if (!schedule && (argc == 5 || argc == 3)) {
		ret = kstrtou8(argv[2], 0, &queue);
		if (ret || queue >= ZTE_NPPT_SHAPER_PORT) {
			ret = -EINVAL;
			goto free;
		}
	}
	if (schedule) {
		if (!strcmp(argv[2], "none")) {
			strict_queue = ZTE_NPPT_SHAPER_PORT;
		} else {
			ret = kstrtou8(argv[2], 0, &strict_queue);
			if (ret || strict_queue >= ZTE_NPPT_SHAPER_PORT) {
				ret = -EINVAL;
				goto free;
			}
		}
		for (queue = 0; queue < 8; queue++) {
			ret = kstrtou32(argv[3 + queue], 0, &weight[queue]);
			if (ret)
				goto free;
		}
	} else if (argc == 5) {
		ret = kstrtou32(argv[3], 0, &request.rate_kbps);
		if (!ret)
			ret = kstrtou32(argv[4], 0, &request.cap_raw);
		if (ret)
			goto free;
	}
	ndev = zx279133_qos_resolve_dev(eth, argv[1]);
	if (!ndev) {
		ret = -ENODEV;
		goto free;
	}
	mutex_lock(&eth->datapath_lock);
	if (schedule)
		ret = zx279133_qos_scheduler_set(eth, ndev, strict_queue, weight,
						 ZTE_NPPT_SHAPER_CONTROL_OWNER);
	else if (!strcmp(argv[0], "clear-scheduler"))
		ret = zx279133_qos_scheduler_clear(eth, ndev,
						   ZTE_NPPT_SHAPER_CONTROL_OWNER);
	else if (argc == 5)
		ret = zx279133_qos_set(eth, ndev, queue,
				       ZTE_NPPT_SHAPER_CONTROL_OWNER, &request);
	else
		ret = zx279133_qos_clear(eth, ndev, queue,
					 ZTE_NPPT_SHAPER_CONTROL_OWNER);
	mutex_unlock(&eth->datapath_lock);
	dev_put(ndev);
free:
	kfree(text);
	return ret ?: count;
}

static DEVICE_ATTR_RW(npu_qos);

static struct attribute *zx279133_qos_attrs[] = {
	&dev_attr_npu_qos.attr,
	NULL,
};

static const struct attribute_group zx279133_qos_group = {
	.attrs = zx279133_qos_attrs,
};

const struct attribute_group *zx279133_qos_groups[] = {
	&zx279133_qos_group,
	NULL,
};
