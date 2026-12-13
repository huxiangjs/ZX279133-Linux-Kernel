/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ZX279133_WOE_SER_H
#define _ZX279133_WOE_SER_H

#include <linux/bits.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/types.h>

enum woe_ser_stage {
	WOE_SER_NEW,
	WOE_SER_TX_DRAIN,
	WOE_SER_RX_DRAIN,
	WOE_SER_RX_RECLAIM,
	WOE_SER_FREE_RESET,
	WOE_SER_QUIESCED,
	WOE_SER_QUARANTINED,
};

struct woe_ser_io {
	void *private;
	u32 (*read)(void *private, u32 reg);
	void (*write)(void *private, u32 reg, u32 value);
	void (*pause)(void *private);
	int (*recycle)(void *private, u32 dma);
};

struct woe_ser_state {
	enum woe_ser_stage stage;
	enum woe_ser_stage failed;
	u32 reclaimed;
};

static inline u32 woe_ser_read(const struct woe_ser_io *io, u32 reg)
{
	return io->read(io->private, reg);
}

static inline void woe_ser_write(const struct woe_ser_io *io, u32 reg,
				 u32 value)
{
	io->write(io->private, reg, value);
	io->read(io->private, reg);
}

static inline int woe_ser_mask(const struct woe_ser_io *io, u32 reg,
			       u32 mask, u32 value)
{
	woe_ser_write(io, reg, (woe_ser_read(io, reg) & ~mask) | value);
	return (woe_ser_read(io, reg) & mask) == value ? 0 : -EIO;
}

static inline int woe_ser_equal(const struct woe_ser_io *io, u32 left,
				u32 right, u32 mask)
{
	unsigned int attempt;

	for (attempt = 0; attempt < 10000; attempt++) {
		if ((woe_ser_read(io, left) & mask) ==
		    (woe_ser_read(io, right) & mask))
			return 0;
		io->pause(io->private);
	}
	return -ETIMEDOUT;
}

static inline int woe_ser_poll(const struct woe_ser_io *io, u32 reg,
			       u32 mask, u32 value)
{
	unsigned int attempt;

	for (attempt = 0; attempt < 10000; attempt++) {
		if ((woe_ser_read(io, reg) & mask) == value)
			return 0;
		io->pause(io->private);
	}
	return -ETIMEDOUT;
}

static inline int woe_ser_rx_idle(const struct woe_ser_io *io)
{
	unsigned int attempt;
	u32 entered;

	for (attempt = 0; attempt < 10000; attempt++) {
		entered = woe_ser_read(io, 0x205914) & 0xffff;
		if (entered == (woe_ser_read(io, 0x2059c0) & 0xffff) &&
		    entered == (woe_ser_read(io, 0x2059d8) & 0xffff) &&
		    (woe_ser_read(io, 0x205adc) & 0xffff) ==
		    (woe_ser_read(io, 0x205af4) & 0xffff) &&
		    (woe_ser_read(io, 0x205b14) & 0xffff) ==
		    (woe_ser_read(io, 0x205b2c) & 0xffff))
			return 0;
		io->pause(io->private);
	}
	return -ETIMEDOUT;
}

static inline int woe_ser_tx_drain(const struct woe_ser_io *io)
{
	u32 remaining;
	int ret;

	for (remaining = 0; remaining < 10000; remaining++) {
		if ((woe_ser_read(io, 0x24088) >> 16) ==
		    (woe_ser_read(io, 0x24094) & 0xffff))
			break;
		io->pause(io->private);
	}
	if (remaining == 10000)
		return -ETIMEDOUT;
	ret = woe_ser_mask(io, 0x20474c, BIT(0), BIT(0));
	if (ret)
		return ret;
	ret = woe_ser_equal(io, 0x205c80, 0x205d10, U32_MAX);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x20474c, BIT(9), BIT(9));
	if (ret)
		return ret;
	ret = woe_ser_equal(io, 0x205fb8, 0x205fdc, 0xffff);
	if (ret)
		return ret;
	return woe_ser_mask(io, 0x204754, BIT(0) | BIT(6) | BIT(12), 0);
}

static inline int woe_ser_free_reset(const struct woe_ser_io *io)
{
	int ret;

	ret = woe_ser_mask(io, 0x28047c, BIT(0), BIT(0));
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x2c0010, BIT(25) | BIT(28), 0);
	if (ret)
		return ret;
	ret = woe_ser_poll(io, 0x2804d8, 0x1ff, 0);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x2c0010, BIT(25) | BIT(28),
			   BIT(25) | BIT(28));
	if (ret)
		return ret;
	woe_ser_write(io, 0x280464, 0);
	woe_ser_write(io, 0x2804cc, BIT(16));
	woe_ser_write(io, 0x2804cc, 0);
	ret = woe_ser_poll(io, 0x280470, U32_MAX, 0);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x28047c, BIT(0), 0);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x20474c, BIT(0) | BIT(9), 0);
	if (ret)
		return ret;
	woe_ser_write(io, 0x204750, woe_ser_read(io, 0x204750) | BIT(6));
	woe_ser_write(io, 0x204750, woe_ser_read(io, 0x204750) & ~BIT(6));
	return 0;
}

static inline int woe_ser_tx_free_quiesce(const struct woe_ser_io *io)
{
	int ret;

	ret = woe_ser_tx_drain(io);
	if (ret)
		return ret;
	return woe_ser_free_reset(io);
}

static inline int woe_ser_prepare(const struct woe_ser_io *io,
				  struct woe_ser_state *state)
{
	u32 remaining, ack, dma;
	unsigned int budget = 511;
	int ret;

	if (state->stage == WOE_SER_QUIESCED)
		return 0;
	if (state->stage != WOE_SER_NEW)
		return -EUCLEAN;
	state->stage = WOE_SER_TX_DRAIN;
	ret = woe_ser_tx_drain(io);
	if (ret)
		goto fault;
	state->stage = WOE_SER_RX_DRAIN;
	ret = woe_ser_mask(io, 0x20504c, BIT(7) | BIT(1), BIT(1));
	if (ret)
		goto fault;
	ret = woe_ser_mask(io, 0x204ffc, BIT(12), BIT(12));
	if (ret)
		goto fault;
	ret = woe_ser_mask(io, 0x205004, BIT(0), BIT(0));
	if (ret)
		goto fault;
	ret = woe_ser_rx_idle(io);
	if (ret)
		goto fault;
	ret = woe_ser_mask(io, 0x205000, BIT(0), 0);
	if (ret)
		goto fault;
	woe_ser_write(io, 0x204ffc, woe_ser_read(io, 0x204ffc) | BIT(6));
	woe_ser_write(io, 0x205354, 0);
	woe_ser_write(io, 0x205380, 0);
	woe_ser_write(io, 0x2051e8, 0);
	woe_ser_write(io, 0x2051c0, 0);
	state->stage = WOE_SER_RX_RECLAIM;
	ack = woe_ser_read(io, 0x2802a8) & 0xffffff;
	while ((remaining = woe_ser_read(io, 0x280510) & 0x1ff)) {
		if (remaining > budget) {
			ret = -EOVERFLOW;
			goto fault;
		}
		budget -= remaining;
		while (remaining--) {
			woe_ser_write(io, 0x280500,
				      woe_ser_read(io, 0x280500) | BIT(0));
			ret = woe_ser_poll(io, 0x280504, BIT(0), BIT(0));
			if (ret)
				goto fault;
			dma = woe_ser_read(io, 0x280508);
			ret = io->recycle(io->private, dma);
			if (ret)
				goto fault;
			state->reclaimed++;
			woe_ser_write(io, 0x28050c, ack);
		}
	}
	state->stage = WOE_SER_FREE_RESET;
	ret = woe_ser_free_reset(io);
	if (ret)
		goto fault;
	woe_ser_write(io, 0x204000, 0);
	ret = woe_ser_poll(io, 0x204000, 7, 0);
	if (ret)
		goto fault;
	state->stage = WOE_SER_QUIESCED;
	return 0;

fault:
	state->failed = state->stage;
	state->stage = WOE_SER_QUARANTINED;
	woe_ser_write(io, 0x204ffc, woe_ser_read(io, 0x204ffc) | BIT(12));
	woe_ser_write(io, 0x205004, woe_ser_read(io, 0x205004) | BIT(0));
	return ret;
}

static inline int woe_ser_restart(const struct woe_ser_io *io)
{
	int ret;

	ret = woe_ser_mask(io, 0x205004, BIT(0), 0);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x204d98, BIT(0), 0);
	if (ret)
		return ret;
	woe_ser_write(io, 0x2051e8, 0);
	woe_ser_write(io, 0x2051ec, 0);
	woe_ser_write(io, 0x205354, 0);
	woe_ser_write(io, 0x205380, 0);
	woe_ser_write(io, 0x2051c0, 0);
	ret = woe_ser_mask(io, 0x204ffc, BIT(12), 0);
	if (ret)
		return ret;
	ret = woe_ser_mask(io, 0x205000, BIT(0), BIT(0));
	if (ret)
		return ret;
	return woe_ser_mask(io, 0x204d98, BIT(0), 0);
}

#endif /* _ZX279133_WOE_SER_H */
