// SPDX-License-Identifier: GPL-2.0-only
/*
 * Managed PLCR leases:
 *   - 32 legacy 5-bit fast[19] buckets (PLCR 192..223)
 *   - 64 per-MAC upstream/downstream buckets (PLCR 0x414..0x433 & 0x814..0x833)
 *   - 1,996 extended 12-bit PLCR-4K buckets (PLCR 2100..4095 via zfp-sqm at
 *     PC 10800..10807, 100% disjoint from MAC buckets) = 2,028 flow buckets
 *   - 128-profile shared pool with logarithmic mantissa quantization under load
 */
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "zx279133.h"
#include "zx279133-native.h"
#include "zx279133-meter.h"

#define METER_FAST_BUCKETS	32U
#define METER_MAC_CLIENTS	32U
#define METER_BASE_BUCKETS	(METER_FAST_BUCKETS + 2U * METER_MAC_CLIENTS)
#define METER_EXT_FLOW_BASE	2100U
#define METER_EXT_BUCKETS	(ZTE_NPPT_PLCR_FLOWS - METER_EXT_FLOW_BASE) /* 1996 */
#define METER_BUCKETS		(METER_BASE_BUCKETS + METER_EXT_BUCKETS)    /* 2092 */
#define METER_FLOW_BASE		192U

struct meter_profile {
	struct zte_nppt_plcr_profile config;
	u32 saved[3];
	unsigned int refs;
	bool dirty;
};

struct zte_nppt_meter {
	struct hlist_node shared_node;
	u32 saved[4];
	const void *scope;
	u32 action_index;
	unsigned int refs;
	unsigned int orphan_refs;
	u16 bucket;
	u8 profile;
	bool used;
	bool hashed;
	bool binding_restored;
	bool uncertain;
};

struct zx279133_meter_pool {
	struct meter_profile profiles[ZTE_NPPT_PLCR_PROFILES];
	struct zte_nppt_meter buckets[METER_BUCKETS];
	DECLARE_HASHTABLE(shared_ht, 8);
	DECLARE_BITMAP(external_profiles, ZTE_NPPT_PLCR_PROFILES);
	DECLARE_BITMAP(external_buckets, METER_BUCKETS);
	u32 active_profiles;
	u32 active_buckets;
	u16 cursor_fast;
	u16 cursor_ext;
	bool inventoried;
};

static u32 meter_shared_hash(const void *scope, u32 action_index)
{
	uintptr_t s = (uintptr_t)scope;

	return jhash_2words((u32)s, action_index, (u32)((u64)s >> 32));
}

static void meter_shared_unhash(struct zte_nppt_meter *m)
{
	if (m->hashed) {
		hash_del(&m->shared_node);
		m->hashed = false;
	}
}

static u16 meter_flow_id(unsigned int bucket)
{
	if (bucket < METER_FAST_BUCKETS)
		return METER_FLOW_BASE + bucket;
	if (bucket < METER_BASE_BUCKETS) {
		unsigned int mac = bucket - METER_FAST_BUCKETS;

		return (mac & 1U ? 0x814U : 0x414U) + mac / 2U;
	}
	return METER_EXT_FLOW_BASE + (bucket - METER_BASE_BUCKETS);
}

static bool meter_flow_id_to_bucket(u16 id, unsigned int *slot)
{
	if (id >= METER_FLOW_BASE && id < METER_FLOW_BASE + METER_FAST_BUCKETS) {
		*slot = id - METER_FLOW_BASE;
		return true;
	}
	if (id >= 0x414U && id < 0x414U + METER_MAC_CLIENTS) {
		*slot = METER_FAST_BUCKETS + (id - 0x414U) * 2U;
		return true;
	}
	if (id >= 0x814U && id < 0x814U + METER_MAC_CLIENTS) {
		*slot = METER_FAST_BUCKETS + (id - 0x814U) * 2U + 1U;
		return true;
	}
	if (id >= METER_EXT_FLOW_BASE && id < ZTE_NPPT_PLCR_FLOWS) {
		*slot = METER_BASE_BUCKETS + (id - METER_EXT_FLOW_BASE);
		return true;
	}
	return false;
}

static void meter_quantize_profile(struct zte_nppt_plcr_profile *p,
				   u32 active_profiles)
{
	if (active_profiles < 48U || p->cir <= 32U)
		return;
	{
		unsigned int msb = fls(p->cir);
		unsigned int shift = msb > 5 ? msb - 5 : 0;

		p->cir = (p->cir >> shift) << shift;
		if (!p->cir)
			p->cir = 1;
	}
	if (p->cbs > 64U) {
		unsigned int cmsb = fls(p->cbs);
		unsigned int cshift = cmsb > 4 ? cmsb - 4 : 0;

		p->cbs = (p->cbs >> cshift) << cshift;
	}
}

static bool meter_profile_equal(const struct zte_nppt_plcr_profile *a,
				const struct zte_nppt_plcr_profile *b)
{
	return a->cir == b->cir && a->eir == b->eir && a->cbs == b->cbs &&
	       a->ebs == b->ebs && a->cd_mode == b->cd_mode &&
	       a->cf_flag == b->cf_flag && a->cm_flag == b->cm_flag &&
	       a->pkt_sign == b->pkt_sign;
}

static int meter_profile_restore(struct zx279133_eth *eth, u8 id, u32 *saved)
{
	u32 actual[3];
	int ret = zx279133_native_profile_words(eth, id, saved, true);

	if (!ret)
		ret = zx279133_native_profile_words(eth, id, actual, false);
	if (!ret && memcmp(saved, actual, sizeof(actual)))
		ret = -EIO;
	return ret;
}

static int meter_binding_restore(struct zx279133_eth *eth, u16 id, u32 *saved)
{
	u32 actual[4];
	int ret = zx279133_native_binding_words(eth, id, saved, true);

	if (!ret)
		ret = zx279133_native_binding_words(eth, id, actual, false);
	if (!ret && memcmp(saved, actual, sizeof(actual)))
		ret = -EIO;
	return ret;
}

int zx279133_meter_put(struct zx279133_meter_pool *p,
		       struct zx279133_eth *eth, struct zte_nppt_meter *m)
{
	struct meter_profile *profile;
	int ret;

	if (!p || !m || m->bucket >= METER_BUCKETS ||
	    m != &p->buckets[m->bucket] || !m->used)
		return -EINVAL;
	if (m->refs > 1) {
		m->refs--;
		return 0;
	}
	profile = &p->profiles[m->profile];
	meter_shared_unhash(m);
	m->uncertain = true;
	if (!m->binding_restored) {
		ret = meter_binding_restore(eth, meter_flow_id(m->bucket), m->saved);
		if (ret)
			return ret;
		m->binding_restored = true;
	}
	if (profile->refs == 1) {
		profile->dirty = true;
		ret = meter_profile_restore(eth, m->profile, profile->saved);
		if (ret)
			return ret;
		profile->dirty = false;
		if (p->active_profiles)
			p->active_profiles--;
	}
	profile->refs--;
	m->refs = 0;
	m->orphan_refs = 0;
	m->used = false;
	if (p->active_buckets)
		p->active_buckets--;
	WRITE_ONCE(eth->seddr_plcr_active, p->active_buckets);
	return 0;
}

void zx279133_meter_abandon(struct zx279133_meter_pool *p,
			    struct zte_nppt_meter *m)
{
	if (p && m && m->bucket < METER_BUCKETS && m == &p->buckets[m->bucket] &&
	    m->used && m->orphan_refs < m->refs) {
		m->orphan_refs++;
		if (m->orphan_refs >= m->refs)
			meter_shared_unhash(m);
	}
}

static int meter_reap(struct zx279133_meter_pool *p, struct zx279133_eth *eth)
{
	unsigned int i;
	int ret;

	for (i = 0; i < METER_BUCKETS; i++) {
		while (p->buckets[i].used && p->buckets[i].orphan_refs > 0) {
			ret = zx279133_meter_put(p, eth, &p->buckets[i]);
			if (ret)
				return ret;
			if (p->buckets[i].used && p->buckets[i].orphan_refs > 0)
				p->buckets[i].orphan_refs--;
		}
	}
	return 0;
}

int zx279133_meter_drain(struct zx279133_meter_pool *p, struct zx279133_eth *eth)
{
	unsigned int i;
	int ret;

	if (!p)
		return 0;
	ret = meter_reap(p, eth);
	if (ret)
		return ret;
	for (i = 0; i < METER_BUCKETS; i++)
		if (p->buckets[i].used)
			return -EBUSY;
	p->cursor_fast = 0;
	p->cursor_ext = METER_BASE_BUCKETS;
	return 0;
}

static int meter_inventory(struct zx279133_meter_pool *p, struct zx279133_eth *eth)
{
	struct zte_nppt_plcr_binding binding;
	unsigned int id, slot = 0;
	int ret;

	bitmap_zero(p->external_profiles, ZTE_NPPT_PLCR_PROFILES);
	bitmap_zero(p->external_buckets, METER_BUCKETS);
	for (id = 0; id < ZTE_NPPT_PLCR_FLOWS; id++) {
		bool mapped = meter_flow_id_to_bucket(id, &slot);

		if (mapped && p->buckets[slot].used)
			continue;
		ret = zx279133_native_plcr_binding_get(eth, id, &binding);
		if (ret)
			return ret;
		if (binding.enabled) {
			__set_bit(binding.profile, p->external_profiles);
			if (mapped)
				__set_bit(slot, p->external_buckets);
		}
	}
	p->inventoried = true;
	return 0;
}

static int zx279133_meter_alloc_range(struct zx279133_meter_pool *p,
				      struct zx279133_eth *eth,
				      unsigned int first, unsigned int end,
				      struct zte_nppt_meter **out_m)
{
	struct zte_nppt_plcr_binding binding;
	unsigned int span, step, start, i;
	u16 *cursor = NULL;
	int ret;

	if (first >= end)
		return 0;
	if (first == 0 && end == METER_FAST_BUCKETS)
		cursor = &p->cursor_fast;
	else if (first >= METER_BASE_BUCKETS)
		cursor = &p->cursor_ext;

	span = end - first;
	start = (cursor && *cursor >= first && *cursor < end) ? *cursor : first;
	for (step = 0, i = start; step < span; step++,
	     i = (i + 1 < end) ? (i + 1) : first) {
		if (p->buckets[i].used || test_bit(i, p->external_buckets))
			continue;
		ret = zx279133_native_plcr_binding_get(eth, meter_flow_id(i),
						       &binding);
		if (ret)
			return ret;
		if (binding.enabled) {
			__set_bit(i, p->external_buckets);
			__set_bit(binding.profile, p->external_profiles);
			continue;
		}
		if (cursor)
			*cursor = (i + 1 < end) ? (u16)(i + 1) : (u16)first;
		*out_m = &p->buckets[i];
		(*out_m)->bucket = i;
		return 0;
	}
	return 0;
}

static int meter_get(struct zx279133_meter_pool **pool,
		     struct zx279133_eth *eth,
		     const struct zte_nppt_plcr_profile *wanted_in,
		     const void *scope, u32 action_index,
		     unsigned int first, unsigned int end,
		     bool allow_extended,
		     struct zte_nppt_meter **out)
{
	struct zte_nppt_plcr_profile wanted, actual;
	struct zte_nppt_plcr_binding binding;
	struct zx279133_meter_pool *p;
	struct meter_profile *profile;
	struct zte_nppt_meter *m = NULL;
	unsigned int i, id = ZTE_NPPT_PLCR_PROFILES;
	int ret;

	*out = NULL;
	if (!wanted_in || wanted_in->cir > 0x3ffff || wanted_in->eir > 0x3ffff ||
	    wanted_in->cbs > 0x7ffffff || wanted_in->ebs > 0x7ffffff ||
	    wanted_in->cd_mode != 2 || wanted_in->cf_flag > 1 ||
	    wanted_in->cm_flag > 1 || wanted_in->pkt_sign > 1)
		return -EINVAL;
	if (!*pool) {
		*pool = kvzalloc(sizeof(**pool), GFP_KERNEL);
		if (!*pool)
			return -ENOMEM;
		hash_init((*pool)->shared_ht);
		(*pool)->cursor_ext = METER_BASE_BUCKETS;
	}
	p = *pool;

	ret = meter_reap(p, eth);
	if (ret)
		return ret;
	if (!p->inventoried) {
		ret = meter_inventory(p, eth);
		if (ret)
			return ret;
	}
	if (scope && action_index) {
		struct zte_nppt_plcr_profile q_wanted = *wanted_in;
		struct zte_nppt_meter *shared;
		u32 shash = meter_shared_hash(scope, action_index);

		meter_quantize_profile(&q_wanted, 48U);
		hash_for_each_possible(p->shared_ht, shared, shared_node,
				       shash) {
			bool in_range = (shared->bucket >= first &&
					 shared->bucket < end) ||
					(allow_extended &&
					 shared->bucket >= METER_BASE_BUCKETS &&
					 shared->bucket < METER_BUCKETS);

			if (!in_range || !shared->used ||
			    shared->orphan_refs >= shared->refs ||
			    shared->scope != scope ||
			    shared->action_index != action_index)
				continue;
			profile = &p->profiles[shared->profile];
			if (profile->dirty || shared->binding_restored ||
			    shared->uncertain ||
			    (!meter_profile_equal(&profile->config, wanted_in) &&
			     !meter_profile_equal(&profile->config, &q_wanted)))
				return -EBUSY;
			shared->refs++;
			*out = shared;
			return 0;
		}
	}

	wanted = *wanted_in;
	meter_quantize_profile(&wanted, p->active_profiles);

	ret = zx279133_meter_alloc_range(p, eth, first, end, &m);
	if (ret)
		return ret;
	if (!m && allow_extended) {
		ret = zx279133_meter_alloc_range(p, eth, METER_BASE_BUCKETS,
						 METER_BUCKETS, &m);
		if (ret)
			return ret;
	}
	if (!m)
		return -ENOSPC;

	for (i = 0; i < ZTE_NPPT_PLCR_PROFILES; i++)
		if (p->profiles[i].refs && !p->profiles[i].dirty &&
		    meter_profile_equal(&p->profiles[i].config, &wanted)) {
			id = i;
			break;
		}
	if (id == ZTE_NPPT_PLCR_PROFILES)
		for (i = 0; i < ZTE_NPPT_PLCR_PROFILES; i++)
			if (!p->profiles[i].refs && !test_bit(i, p->external_profiles)) {
				id = i;
				break;
			}
	if (id == ZTE_NPPT_PLCR_PROFILES)
		return -ENOSPC;

	profile = &p->profiles[id];
	ret = zx279133_native_binding_words(eth, meter_flow_id(m->bucket),
					    m->saved, false);
	if (ret)
		return ret;
	if (!profile->refs) {
		ret = zx279133_native_profile_words(eth, id, profile->saved, false);
		if (ret)
			return ret;
		profile->config = wanted;
	}
	m->scope = scope;
	m->action_index = action_index;
	m->refs = 1;
	m->orphan_refs = 0;
	m->profile = id;
	m->used = true;
	m->binding_restored = false;
	m->uncertain = false;
	profile->refs++;
	p->active_buckets++;
	WRITE_ONCE(eth->seddr_plcr_active, p->active_buckets);

	if (profile->refs == 1) {
		p->active_profiles++;
		profile->dirty = true;
		ret = zx279133_native_plcr_profile_set(eth, id, &wanted);
		if (ret)
			goto rollback;
		ret = zx279133_native_plcr_profile_get(eth, id, &actual);
		if (ret)
			goto rollback;
		if (!meter_profile_equal(&actual, &wanted)) {
			ret = -EIO;
			goto rollback;
		}
		profile->dirty = false;
	}
	binding.profile = id;
	binding.enabled = true;
	ret = zx279133_native_plcr_binding_set(eth, meter_flow_id(m->bucket), &binding);
	if (ret)
		goto rollback;
	ret = zx279133_native_plcr_binding_get(eth, meter_flow_id(m->bucket), &binding);
	if (ret)
		goto rollback;
	if (!binding.enabled || binding.profile != id) {
		ret = -EIO;
		goto rollback;
	}
	if (scope && action_index) {
		hash_add(p->shared_ht, &m->shared_node,
			 meter_shared_hash(scope, action_index));
		m->hashed = true;
	}
	*out = m;
	return 0;
rollback:
	if (zx279133_meter_put(p, eth, m))
		zx279133_meter_abandon(p, m);
	return ret;
}

int zx279133_meter_get(struct zx279133_meter_pool **pool,
		       struct zx279133_eth *eth,
		       const struct zte_nppt_plcr_profile *wanted,
		       const void *scope, u32 action_index,
		       struct zte_nppt_meter **out)
{
	bool ext_ok = eth && READ_ONCE(eth->ppu_sqm_ext_active);

	return meter_get(pool, eth, wanted, scope, action_index,
			 0, METER_FAST_BUCKETS, ext_ok, out);
}

int zx279133_meter_mac_get(struct zx279133_meter_pool **pool,
			   struct zx279133_eth *eth,
			   const struct zte_nppt_plcr_profile *wanted,
			   u8 slot, bool download, struct zte_nppt_meter **out)
{
	unsigned int bucket = METER_FAST_BUCKETS + slot * 2U + download;

	if (slot >= METER_MAC_CLIENTS)
		return -EINVAL;
	return meter_get(pool, eth, wanted, NULL, 0, bucket, bucket + 1U,
			 false, out);
}

bool zx279133_meter_active(struct zx279133_meter_pool *p)
{
	return p && p->active_buckets > 0;
}

void zx279133_meter_destroy(struct zx279133_meter_pool *p)
{
	kvfree(p);
}

bool zx279133_meter_profile_busy(struct zx279133_meter_pool *p, u8 id)
{
	return p && id < ZTE_NPPT_PLCR_PROFILES && p->profiles[id].refs;
}

bool zx279133_meter_binding_busy(struct zx279133_meter_pool *p, u16 id)
{
	unsigned int slot;

	return p && meter_flow_id_to_bucket(id, &slot) && p->buckets[slot].used;
}

void zx279133_meter_inventory_changed(struct zx279133_meter_pool *p)
{
	if (p)
		p->inventoried = false;
}

u32 zx279133_meter_active_count(struct zx279133_meter_pool *p)
{
	return p ? p->active_buckets : 0;
}

u32 zx279133_meter_flow_capacity(struct zx279133_eth *eth)
{
	if (eth && READ_ONCE(eth->ppu_sqm_ext_active))
		return METER_FAST_BUCKETS + METER_EXT_BUCKETS;
	return METER_FAST_BUCKETS;
}

u16 zte_nppt_meter_bucket(const struct zte_nppt_meter *m)
{
	return m->bucket;
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_bucket);

u16 zte_nppt_meter_flow_id(const struct zte_nppt_meter *m)
{
	return meter_flow_id(m->bucket);
}
EXPORT_SYMBOL_GPL(zte_nppt_meter_flow_id);
