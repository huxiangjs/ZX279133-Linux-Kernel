// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 Enceka <enceka@yeah.net> */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/reset.h>
#include <linux/spi/spi.h>

#define SSP_CONTROL	0x04
#define SSP_CONFIG	0x08
#define SSP_DATA	0x0c
#define SSP_FIFO_CONTROL 0x10
#define SSP_STATUS	0x14
#define SSP_START	BIT(1)
#define SSP_DONE	BIT(4)
#define SSP_BUSY	BIT(4)
#define SSP_RX_COUNT	GENMASK(9, 5)
#define SSP_TX_SPACE	GENMASK(14, 10)
#define SSP_FIFO_DEPTH	16
#define SSP_TIMEOUT_US	100000

struct zx_ssp {
	void __iomem *base;
	struct clk *wclk;
	struct reset_control *reset;
	u32 frame_format;
};

/* Hardware releases CS at the end of each FIFO transaction. */
static int zx_ssp_prepare_message(struct spi_controller *ctlr,
				  struct spi_message *message)
{
	if (!list_is_singular(&message->transfers))
		return -EOPNOTSUPP;
	return 0;
}

static size_t zx_ssp_max_transfer_size(struct spi_device *spi)
{
	return SSP_FIFO_DEPTH;
}

static int zx_ssp_transfer_one(struct spi_controller *ctlr,
			       struct spi_device *spi, struct spi_transfer *xfer)
{
	struct zx_ssp *ssp = spi_controller_get_devdata(ctlr);
	const u8 *tx = xfer->tx_buf;
	u8 *rx = xfer->rx_buf;
	u32 status, config = ((8 - 1) << 4) | ssp->frame_format;
	unsigned int i;
	int ret;

	if (!xfer->len)
		return 0;
	if (xfer->len > SSP_FIFO_DEPTH || xfer->bits_per_word != 8)
		return -EINVAL;

	ret = clk_set_rate(ssp->wclk, xfer->speed_hz * 2);
	if (ret)
		return ret;
	xfer->effective_speed_hz = clk_get_rate(ssp->wclk) / 2;
	if (xfer->effective_speed_hz > xfer->speed_hz)
		return -EINVAL;

	ret = readl_poll_timeout(ssp->base + SSP_CONTROL, status,
				 !(status & SSP_DONE), 1, SSP_TIMEOUT_US);
	if (ret)
		goto stop;
	if (spi->mode & SPI_CPHA)
		config |= BIT(3);
	if (spi->mode & SPI_CPOL)
		config |= BIT(2);
	writel(config, ssp->base + SSP_CONFIG);
	writel(0x770, ssp->base + SSP_FIFO_CONTROL);

	/* Drain stale receive data before starting a new CS transaction. */
	status = readl(ssp->base + SSP_STATUS);
	for (i = 0; i < FIELD_GET(SSP_RX_COUNT, status); i++)
		readb(ssp->base + SSP_DATA);
	if (FIELD_GET(SSP_TX_SPACE, status) < xfer->len) {
		ret = -EIO;
		goto stop;
	}
	for (i = 0; i < xfer->len; i++)
		writeb(tx ? tx[i] : 0, ssp->base + SSP_DATA);
	writel(SSP_START, ssp->base + SSP_CONTROL);

	ret = readl_poll_timeout(ssp->base + SSP_CONTROL, status,
				 status & SSP_DONE, 1, SSP_TIMEOUT_US);
	if (ret)
		goto stop;
	ret = readl_poll_timeout(ssp->base + SSP_STATUS, status,
				 !(status & SSP_BUSY), 1, SSP_TIMEOUT_US);
	if (ret)
		goto stop;
	if (FIELD_GET(SSP_RX_COUNT, status) != xfer->len) {
		ret = -EIO;
		goto stop;
	}
	for (i = 0; i < xfer->len; i++) {
		u8 value = readb(ssp->base + SSP_DATA);

		if (rx)
			rx[i] = value;
	}
stop:
	writel(0, ssp->base + SSP_CONTROL);
	if (ret)
		reset_control_reset(ssp->reset);
	return ret;
}

static int zx_ssp_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct spi_controller *ctlr;
	struct zx_ssp *ssp;
	struct clk *pclk;
	int ret;

	ctlr = devm_spi_alloc_host(dev, sizeof(*ssp));
	if (!ctlr)
		return -ENOMEM;
	ssp = spi_controller_get_devdata(ctlr);
	ssp->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(ssp->base))
		return PTR_ERR(ssp->base);
	pclk = devm_clk_get_enabled(dev, "pclk");
	if (IS_ERR(pclk))
		return dev_err_probe(dev, PTR_ERR(pclk), "PCLK unavailable\n");
	ssp->wclk = devm_clk_get_enabled(dev, "wclk");
	if (IS_ERR(ssp->wclk))
		return dev_err_probe(dev, PTR_ERR(ssp->wclk), "WCLK unavailable\n");
	ssp->reset = devm_reset_control_get_exclusive(dev, NULL);
	if (IS_ERR(ssp->reset))
		return dev_err_probe(dev, PTR_ERR(ssp->reset), "reset unavailable\n");
	device_property_read_u32(dev, "zte,frame-format", &ssp->frame_format);
	if (ssp->frame_format > 2)
		return -EINVAL;
	ret = reset_control_reset(ssp->reset);
	if (ret)
		return ret;
	writel(0, ssp->base + SSP_CONTROL);
	ctlr->dev.of_node = dev->of_node;
	ctlr->num_chipselect = 1;
	ctlr->mode_bits = SPI_CPOL | SPI_CPHA;
	ctlr->bits_per_word_mask = SPI_BPW_MASK(8);
	ctlr->min_speed_hz = 200000;
	ctlr->max_speed_hz = 12500000;
	ctlr->prepare_message = zx_ssp_prepare_message;
	ctlr->max_transfer_size = zx_ssp_max_transfer_size;
	ctlr->max_message_size = zx_ssp_max_transfer_size;
	ctlr->transfer_one = zx_ssp_transfer_one;
	return devm_spi_register_controller(dev, ctlr);
}

static const struct of_device_id zx_ssp_of_match[] = {
	{ .compatible = "zte,zx279133-ssp" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx_ssp_of_match);

static struct platform_driver zx_ssp_driver = {
	.probe = zx_ssp_probe,
	.driver = {
		.name = "zx279133-ssp",
		.of_match_table = zx_ssp_of_match,
	},
};
module_platform_driver(zx_ssp_driver);
MODULE_DESCRIPTION("ZTE ZX279133 SSP controller");
MODULE_AUTHOR("Enceka <enceka@yeah.net>");
MODULE_LICENSE("GPL");
