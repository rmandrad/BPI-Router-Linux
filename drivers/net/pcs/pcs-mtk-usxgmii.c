// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2023 MediaTek Inc.
 * Author: Henry Yen <henry.yen@mediatek.com>
 *         Daniel Golle <daniel@makrotopia.org>
 */

#include <linux/clk.h>
#include <linux/debugfs.h>
#include <linux/io.h>
#include <linux/mfd/syscon.h>
#include <linux/mdio.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/reset.h>
#include <linux/pcs/pcs-provider.h>
#include <linux/phy/phy-common-props.h>
#include <linux/phy/phy.h>
#include <linux/phy/phy-mtk-xfi-tphy.h>
#include <linux/phylink.h>
#include <linux/platform_device.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>

/* USXGMII subsystem config registers */
/* Register to control speed */
#define RG_PHY_TOP_SPEED_CTRL1			0x80c
#define USXGMII_RATE_UPDATE_MODE		BIT(31)
#define USXGMII_MAC_CK_GATED			BIT(29)
#define USXGMII_IF_FORCE_EN			BIT(28)
#define USXGMII_RATE_ADAPT_MODE			GENMASK(10, 8)
#define USXGMII_RATE_ADAPT_MODE_X1		0
#define USXGMII_RATE_ADAPT_MODE_X2		1
#define USXGMII_RATE_ADAPT_MODE_X4		2
#define USXGMII_RATE_ADAPT_MODE_X10		3
#define USXGMII_RATE_ADAPT_MODE_X100		4
#define USXGMII_RATE_ADAPT_MODE_X5		5
#define USXGMII_RATE_ADAPT_MODE_X50		6
#define USXGMII_XFI_RX_MODE			GENMASK(6, 4)
#define USXGMII_XFI_TX_MODE			GENMASK(2, 0)
#define USXGMII_XFI_MODE_10G			0
#define USXGMII_XFI_MODE_5G			1
#define USXGMII_XFI_MODE_2P5G			3

/* Register to control PCS AN */
#define RG_PCS_AN_CTRL0				0x810
#define USXGMII_AN_RESTART			BIT(31)
#define USXGMII_AN_SYNC_CNT			GENMASK(30, 11)
#define USXGMII_AN_ENABLE			BIT(0)

#define RG_PCS_AN_CTRL2				0x818
#define USXGMII_LINK_TIMER_IDLE_DETECT		GENMASK(29, 20)
#define USXGMII_LINK_TIMER_COMP_ACK_DETECT	GENMASK(19, 10)
#define USXGMII_LINK_TIMER_AN_RESTART		GENMASK(9, 0)

/* Register to read PCS AN status */
#define RG_PCS_AN_STS0				0x81c
#define USXGMII_LPA				GENMASK(15, 0)
#define USXGMII_LPA_LATCH			BIT(31)

/* Register to control SerDes lane polarity */
#define RG_PHY_TOP_CTRL0			0x82c
#define USXGMII_PN_SWAP_MASK			GENMASK(1, 0)
#define USXGMII_PN_SWAP_RX			BIT(1)
#define USXGMII_PN_SWAP_TX			BIT(0)

/* Register to read PCS link status */
#define RG_PCS_RX_STATUS0			0x904
#define RG_PCS_RX_STATUS_UPDATE			BIT(16)
#define RG_PCS_RX_LINK_STATUS			BIT(2)

/* Log at most one pair of signal messages in this many seconds */
#define MTK_USXGMII_SIGNAL_LOG_INTERVAL		60

/* struct mtk_usxgmii_signal - RX signal statistics of a USXGMII link
 * @lock:		Protects this structure
 * @samples:		Number of samples taken while the link was up
 * @poor:		Number of samples above MTK_XFI_TPHY_CTLE_MAX
 * @last_poor:		Uptime in seconds of the last poor sample
 * @last_log:		Uptime in seconds of the last poor signal message
 * @cur:		Last CTLE value
 * @min:		Lowest CTLE value
 * @max:		Highest CTLE value
 * @is_poor:		The last sample was poor
 * @logged:		A poor signal was logged, but not yet its end
 * @rx_lost:		Number of link drops because the RX link was lost
 * @rx_blips:		Those where the RX link was back on an immediate re-read
 * @bad_word:		Number of link drops because of an invalid in-band word
 */
struct mtk_usxgmii_signal {
	spinlock_t			lock;
	u64				samples;
	u64				poor;
	time64_t			last_poor;
	time64_t			last_log;
	unsigned int			cur;
	unsigned int			min;
	unsigned int			max;
	bool				is_poor;
	bool				logged;
	unsigned int			rx_lost;
	unsigned int			rx_blips;
	unsigned int			bad_word;
};

/* struct mtk_usxgmii_pcs - This structure holds each usxgmii PCS
 * @pcs:		Phylink PCS structure
 * @dev:		Pointer to device structure
 * @base:		IO memory to access PCS hardware
 * @clk:		Pointer to USXGMII clk
 * @reset:		Pointer to USXGMII reset control
 * @fwnode:		Firmware node of the PCS, used to look up
 *			rx-polarity / tx-polarity properties
 * @interface:		Currently selected interface mode
 * @neg_mode:		Currently used phylink neg_mode
 * @link_up:		The link was up and no drop was logged since
 * @signal:		RX signal statistics, USXGMII mode only
 * @node:		List node
 */
struct mtk_usxgmii_pcs {
	struct phylink_pcs		pcs;
	struct device			*dev;
	void __iomem			*base;
	struct clk			*clk;
	struct reset_control		*reset;
	struct phy			*xfi_tphy;
	struct fwnode_handle		*fwnode;
	phy_interface_t			interface;
	unsigned int			neg_mode;
	bool				link_up;
	struct mtk_usxgmii_signal	signal;
	struct list_head		node;
};

static u32 mtk_r32(struct mtk_usxgmii_pcs *mpcs, unsigned int reg)
{
	return ioread32(mpcs->base + reg);
}

static void mtk_m32(struct mtk_usxgmii_pcs *mpcs, unsigned int reg, u32 mask, u32 set)
{
	u32 val;

	val = ioread32(mpcs->base + reg);
	val &= ~mask;
	val |= set;
	iowrite32(val, mpcs->base + reg);
}

static struct mtk_usxgmii_pcs *pcs_to_mtk_usxgmii_pcs(struct phylink_pcs *pcs)
{
	return container_of(pcs, struct mtk_usxgmii_pcs, pcs);
}

static void mtk_usxgmii_reset(struct mtk_usxgmii_pcs *mpcs)
{
	reset_control_assert(mpcs->reset);
	udelay(100);
	reset_control_deassert(mpcs->reset);

	mdelay(10);
}

static int mtk_usxgmii_config_polarity(struct mtk_usxgmii_pcs *mpcs,
				       phy_interface_t interface)
{
	unsigned int pol;
	u32 val = 0;
	int ret;

	if (!mpcs->fwnode)
		return 0;

	ret = phy_get_rx_polarity(mpcs->fwnode, phy_modes(interface),
				  BIT(PHY_POL_NORMAL) | BIT(PHY_POL_INVERT),
				  PHY_POL_NORMAL, &pol);
	if (ret)
		return ret;
	if (pol == PHY_POL_INVERT)
		val |= USXGMII_PN_SWAP_RX;

	ret = phy_get_tx_polarity(mpcs->fwnode, phy_modes(interface),
				  BIT(PHY_POL_NORMAL) | BIT(PHY_POL_INVERT),
				  PHY_POL_NORMAL, &pol);
	if (ret)
		return ret;
	if (pol == PHY_POL_INVERT)
		val |= USXGMII_PN_SWAP_TX;

	mtk_m32(mpcs, RG_PHY_TOP_CTRL0, USXGMII_PN_SWAP_MASK, val);
	return 0;
}

static int mtk_usxgmii_pcs_config(struct phylink_pcs *pcs, unsigned int neg_mode,
				  phy_interface_t interface,
				  const unsigned long *advertising,
				  bool permit_pause_to_mac)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);
	unsigned int an_ctrl = 0, link_timer = 0, xfi_mode = 0, adapt_mode = 0;
	bool mode_changed = false;
	int ret;

	if (interface == PHY_INTERFACE_MODE_USXGMII) {
		an_ctrl = FIELD_PREP(USXGMII_AN_SYNC_CNT, 0x1FF);
		if (neg_mode == PHYLINK_PCS_NEG_INBAND_ENABLED)
			an_ctrl |= USXGMII_AN_ENABLE;
		link_timer = FIELD_PREP(USXGMII_LINK_TIMER_IDLE_DETECT, 0x7B) |
			     FIELD_PREP(USXGMII_LINK_TIMER_COMP_ACK_DETECT, 0x7B) |
			     FIELD_PREP(USXGMII_LINK_TIMER_AN_RESTART, 0x7B);
		xfi_mode = FIELD_PREP(USXGMII_XFI_RX_MODE, USXGMII_XFI_MODE_10G) |
			   FIELD_PREP(USXGMII_XFI_TX_MODE, USXGMII_XFI_MODE_10G);
	} else if (interface == PHY_INTERFACE_MODE_10GBASER) {
		an_ctrl = FIELD_PREP(USXGMII_AN_SYNC_CNT, 0x1FF);
		link_timer = FIELD_PREP(USXGMII_LINK_TIMER_IDLE_DETECT, 0x7B) |
			     FIELD_PREP(USXGMII_LINK_TIMER_COMP_ACK_DETECT, 0x7B) |
			     FIELD_PREP(USXGMII_LINK_TIMER_AN_RESTART, 0x7B);
		xfi_mode = FIELD_PREP(USXGMII_XFI_RX_MODE, USXGMII_XFI_MODE_10G) |
			   FIELD_PREP(USXGMII_XFI_TX_MODE, USXGMII_XFI_MODE_10G);
		adapt_mode = USXGMII_RATE_UPDATE_MODE;
	} else if (interface == PHY_INTERFACE_MODE_5GBASER) {
		an_ctrl = FIELD_PREP(USXGMII_AN_SYNC_CNT, 0xFF);
		link_timer = FIELD_PREP(USXGMII_LINK_TIMER_IDLE_DETECT, 0x3D) |
			     FIELD_PREP(USXGMII_LINK_TIMER_COMP_ACK_DETECT, 0x3D) |
			     FIELD_PREP(USXGMII_LINK_TIMER_AN_RESTART, 0x3D);
		xfi_mode = FIELD_PREP(USXGMII_XFI_RX_MODE, USXGMII_XFI_MODE_5G) |
			   FIELD_PREP(USXGMII_XFI_TX_MODE, USXGMII_XFI_MODE_5G);
		adapt_mode = USXGMII_RATE_UPDATE_MODE;
	} else {
		return -EINVAL;
	}

	adapt_mode |= FIELD_PREP(USXGMII_RATE_ADAPT_MODE, USXGMII_RATE_ADAPT_MODE_X1);

	if (mpcs->interface != interface) {
		mpcs->interface = interface;
		mode_changed = true;
	}

	phy_reset(mpcs->xfi_tphy);
	mtk_usxgmii_reset(mpcs);

	ret = mtk_usxgmii_config_polarity(mpcs, interface);
	if (ret)
		return ret;

	/* Setup USXGMII AN ctrl */
	mtk_m32(mpcs, RG_PCS_AN_CTRL0,
		USXGMII_AN_SYNC_CNT | USXGMII_AN_ENABLE,
		an_ctrl);

	mtk_m32(mpcs, RG_PCS_AN_CTRL2,
		USXGMII_LINK_TIMER_IDLE_DETECT |
		USXGMII_LINK_TIMER_COMP_ACK_DETECT |
		USXGMII_LINK_TIMER_AN_RESTART,
		link_timer);

	mpcs->neg_mode = neg_mode;

	/* Gated MAC CK */
	mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1,
		USXGMII_MAC_CK_GATED, USXGMII_MAC_CK_GATED);

	/* Enable interface force mode */
	mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1,
		USXGMII_IF_FORCE_EN, USXGMII_IF_FORCE_EN);

	/* Setup USXGMII adapt mode */
	mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1,
		USXGMII_RATE_UPDATE_MODE | USXGMII_RATE_ADAPT_MODE,
		adapt_mode);

	/* Setup USXGMII speed */
	mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1,
		USXGMII_XFI_RX_MODE | USXGMII_XFI_TX_MODE,
		xfi_mode);

	usleep_range(1, 10);

	/* Un-gated MAC CK */
	mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1, USXGMII_MAC_CK_GATED, 0);

	usleep_range(1, 10);

	/* Disable interface force mode for the AN mode */
	if (an_ctrl & USXGMII_AN_ENABLE)
		mtk_m32(mpcs, RG_PHY_TOP_SPEED_CTRL1, USXGMII_IF_FORCE_EN, 0);

	/* Setup PMA/PMD */
	phy_set_mode_ext(mpcs->xfi_tphy, PHY_MODE_ETHERNET, interface);

	return mode_changed;
}

static void mtk_usxgmii_pcs_get_fixed_speed(struct mtk_usxgmii_pcs *mpcs,
					    struct phylink_link_state *state)
{
	u32 val = mtk_r32(mpcs, RG_PHY_TOP_SPEED_CTRL1);
	int speed;

	/* Calculate speed from interface speed and rate adapt mode */
	switch (FIELD_GET(USXGMII_XFI_RX_MODE, val)) {
	case USXGMII_XFI_MODE_10G:
		speed = 10000;
		break;
	case USXGMII_XFI_MODE_5G:
		speed = 5000;
		break;
	case USXGMII_XFI_MODE_2P5G:
		speed = 2500;
		break;
	default:
		state->speed = SPEED_UNKNOWN;
		return;
	}

	switch (FIELD_GET(USXGMII_RATE_ADAPT_MODE, val)) {
	case USXGMII_RATE_ADAPT_MODE_X100:
		speed /= 100;
		break;
	case USXGMII_RATE_ADAPT_MODE_X50:
		speed /= 50;
		break;
	case USXGMII_RATE_ADAPT_MODE_X10:
		speed /= 10;
		break;
	case USXGMII_RATE_ADAPT_MODE_X5:
		speed /= 5;
		break;
	case USXGMII_RATE_ADAPT_MODE_X4:
		speed /= 4;
		break;
	case USXGMII_RATE_ADAPT_MODE_X2:
		speed /= 2;
		break;
	case USXGMII_RATE_ADAPT_MODE_X1:
		break;
	default:
		state->speed = SPEED_UNKNOWN;
		return;
	}

	state->speed = speed;
	state->duplex = DUPLEX_FULL;
}

static u32 mtk_usxgmii_pcs_rx_status(struct mtk_usxgmii_pcs *mpcs)
{
	/* Refresh USXGMII link status by toggling RG_PCS_RX_STATUS_UPDATE */
	mtk_m32(mpcs, RG_PCS_RX_STATUS0, RG_PCS_RX_STATUS_UPDATE,
		RG_PCS_RX_STATUS_UPDATE);
	ndelay(1020);
	mtk_m32(mpcs, RG_PCS_RX_STATUS0, RG_PCS_RX_STATUS_UPDATE, 0);
	ndelay(1020);

	return mtk_r32(mpcs, RG_PCS_RX_STATUS0);
}

static u16 mtk_usxgmii_pcs_an_word(struct mtk_usxgmii_pcs *mpcs)
{
	/* Refresh LPA by toggling LPA_LATCH */
	mtk_m32(mpcs, RG_PCS_AN_STS0, USXGMII_LPA_LATCH, USXGMII_LPA_LATCH);
	ndelay(1020);
	mtk_m32(mpcs, RG_PCS_AN_STS0, USXGMII_LPA_LATCH, 0);
	ndelay(1020);

	return FIELD_GET(USXGMII_LPA, mtk_r32(mpcs, RG_PCS_AN_STS0));
}

/* Log why a link that was up is reported down. This has to run before the
 * PCS is configured again, which resets it and clears the evidence. Only the
 * first loss after a link up is logged, so this is one line per link drop.
 */
static void mtk_usxgmii_log_rx_lost(struct mtk_usxgmii_pcs *mpcs, u32 status)
{
	struct mtk_usxgmii_signal *sig = &mpcs->signal;
	u32 again;
	bool blip;

	if (!mpcs->link_up)
		return;
	mpcs->link_up = false;

	/* Tell a single bad reading from a link that is really lost */
	again = mtk_usxgmii_pcs_rx_status(mpcs);
	blip = again & RG_PCS_RX_LINK_STATUS;

	spin_lock(&sig->lock);
	sig->rx_lost++;
	if (blip)
		sig->rx_blips++;
	spin_unlock(&sig->lock);

	dev_info(mpcs->dev,
		 "link drop: RX link lost%s (status %08x, re-read %08x, in-band word %04x, CTLE %u)\n",
		 blip ? ", but back on re-read" : "", status, again,
		 mtk_usxgmii_pcs_an_word(mpcs),
		 mtk_xfi_tphy_get_ctle(mpcs->xfi_tphy));
}

static void mtk_usxgmii_log_bad_word(struct mtk_usxgmii_pcs *mpcs, u16 lpa)
{
	struct mtk_usxgmii_signal *sig = &mpcs->signal;

	if (!mpcs->link_up)
		return;
	mpcs->link_up = false;

	spin_lock(&sig->lock);
	sig->bad_word++;
	spin_unlock(&sig->lock);

	dev_info(mpcs->dev, "link drop: invalid in-band word %04x\n", lpa);
}

static void mtk_usxgmii_pcs_get_an_state(struct mtk_usxgmii_pcs *mpcs,
					 struct phylink_link_state *state)
{
	u16 lpa = mtk_usxgmii_pcs_an_word(mpcs);

	phylink_decode_usxgmii_word(state, lpa);
	if (!state->link)
		mtk_usxgmii_log_bad_word(mpcs, lpa);
}

/* Only observe the signal, never act on it. phylink polls the state of an
 * in-band link once a second, so this needs no timer of its own.
 */
static void mtk_usxgmii_signal_sample(struct mtk_usxgmii_pcs *mpcs)
{
	unsigned int ctle = mtk_xfi_tphy_get_ctle(mpcs->xfi_tphy);
	struct mtk_usxgmii_signal *sig = &mpcs->signal;
	time64_t now = ktime_get_boottime_seconds();
	bool is_poor = ctle > MTK_XFI_TPHY_CTLE_MAX;
	bool log = false;

	spin_lock(&sig->lock);

	sig->min = sig->samples ? min(sig->min, ctle) : ctle;
	sig->max = max(sig->max, ctle);
	sig->cur = ctle;
	sig->samples++;

	if (is_poor) {
		sig->poor++;
		sig->last_poor = now;
	}

	if (is_poor && !sig->is_poor) {
		log = !sig->last_log ||
		      now - sig->last_log >= MTK_USXGMII_SIGNAL_LOG_INTERVAL;
		if (log) {
			sig->last_log = now;
			sig->logged = true;
		}
	} else if (!is_poor && sig->logged) {
		sig->logged = false;
		log = true;
	}
	sig->is_poor = is_poor;

	spin_unlock(&sig->lock);

	if (log)
		dev_info(mpcs->dev, "RX signal %s (CTLE %u, limit %u)\n",
			 is_poor ? "poor" : "good again", ctle,
			 MTK_XFI_TPHY_CTLE_MAX);
}

static int mtk_usxgmii_signal_show(struct seq_file *s, void *unused)
{
	struct mtk_usxgmii_pcs *mpcs = s->private;
	struct mtk_usxgmii_signal *sig = &mpcs->signal;

	spin_lock(&sig->lock);

	seq_printf(s, "samples: %llu\n", sig->samples);
	if (sig->samples) {
		seq_printf(s, "ctle: %u (min %u, max %u, limit %u)\n",
			   sig->cur, sig->min, sig->max,
			   MTK_XFI_TPHY_CTLE_MAX);
		seq_printf(s, "poor samples: %llu\n", sig->poor);
	}
	if (sig->poor)
		seq_printf(s, "last poor sample: %lld s ago\n",
			   ktime_get_boottime_seconds() - sig->last_poor);
	seq_printf(s, "link drops: %u RX link lost (%u back on re-read), %u invalid in-band word\n",
		   sig->rx_lost, sig->rx_blips, sig->bad_word);

	spin_unlock(&sig->lock);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(mtk_usxgmii_signal);

static void mtk_usxgmii_debugfs_remove(void *dir)
{
	debugfs_remove_recursive(dir);
}

static void mtk_usxgmii_pcs_get_state(struct phylink_pcs *pcs,
				      unsigned int neg_mode,
				      struct phylink_link_state *state)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);
	u32 status = mtk_usxgmii_pcs_rx_status(mpcs);

	state->link = FIELD_GET(RG_PCS_RX_LINK_STATUS, status);

	/* Continuously repeat re-configuration sequence until link comes up */
	if (!state->link) {
		mtk_usxgmii_log_rx_lost(mpcs, status);
		mtk_usxgmii_pcs_config(pcs, mpcs->neg_mode,
				       state->interface, NULL, false);
		return;
	}

	if (mpcs->interface == PHY_INTERFACE_MODE_USXGMII)
		mtk_usxgmii_signal_sample(mpcs);

	if (FIELD_GET(USXGMII_AN_ENABLE, mtk_r32(mpcs, RG_PCS_AN_CTRL0)))
		mtk_usxgmii_pcs_get_an_state(mpcs, state);
	else
		mtk_usxgmii_pcs_get_fixed_speed(mpcs, state);
}

static void mtk_usxgmii_pcs_restart_an(struct phylink_pcs *pcs)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);

	mtk_m32(mpcs, RG_PCS_AN_CTRL0, USXGMII_AN_RESTART, USXGMII_AN_RESTART);
}

static void mtk_usxgmii_pcs_link_up(struct phylink_pcs *pcs, unsigned int neg_mode,
				    phy_interface_t interface,
				    int speed, int duplex)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);

	mpcs->link_up = true;

	/* Reconfiguring USXGMII to ensure the quality of the RX signal
	 * after the line side link up.
	 */
	if ((mtk_usxgmii_pcs_rx_status(mpcs) & RG_PCS_RX_LINK_STATUS) &&
	    mtk_xfi_tphy_valid_ctle(mpcs->xfi_tphy))
		return;

	mtk_usxgmii_pcs_config(pcs, neg_mode, interface, NULL, false);
}

static int mtk_usxgmii_pcs_enable(struct phylink_pcs *pcs)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);

	phy_power_on(mpcs->xfi_tphy);

	return 0;
}

static void mtk_usxgmii_pcs_disable(struct phylink_pcs *pcs)
{
	struct mtk_usxgmii_pcs *mpcs = pcs_to_mtk_usxgmii_pcs(pcs);

	mpcs->interface = PHY_INTERFACE_MODE_NA;
	mpcs->neg_mode = -1;
	mpcs->link_up = false;

	phy_power_off(mpcs->xfi_tphy);
}

static unsigned int mtk_usxgmii_pcs_inband_caps(struct phylink_pcs *pcs,
						phy_interface_t interface)
{
	switch (interface) {
	case PHY_INTERFACE_MODE_USXGMII:
		return LINK_INBAND_ENABLE | LINK_INBAND_DISABLE;

	case PHY_INTERFACE_MODE_5GBASER:
	case PHY_INTERFACE_MODE_10GBASER:
		return LINK_INBAND_DISABLE;

	default:
		return 0;
	}
}

static const struct phylink_pcs_ops mtk_usxgmii_pcs_ops = {
	.pcs_inband_caps = mtk_usxgmii_pcs_inband_caps,
	.pcs_config = mtk_usxgmii_pcs_config,
	.pcs_get_state = mtk_usxgmii_pcs_get_state,
	.pcs_an_restart = mtk_usxgmii_pcs_restart_an,
	.pcs_link_up = mtk_usxgmii_pcs_link_up,
	.pcs_enable = mtk_usxgmii_pcs_enable,
	.pcs_disable = mtk_usxgmii_pcs_disable,
};

static int mtk_usxgmii_probe(struct platform_device *pdev)
{
	struct fwnode_pcs_provider *pcs_provider;
	struct device *dev = &pdev->dev;
	struct mtk_usxgmii_pcs *mpcs;
	struct dentry *dir;
	int ret;

	mpcs = devm_kzalloc(dev, sizeof(*mpcs), GFP_KERNEL);
	if (!mpcs)
		return -ENOMEM;

	mpcs->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(mpcs->base))
		return PTR_ERR(mpcs->base);

	mpcs->dev = dev;
	mpcs->pcs.ops = &mtk_usxgmii_pcs_ops;
	mpcs->pcs.poll = true;
	mpcs->interface = PHY_INTERFACE_MODE_NA;
	mpcs->neg_mode = -1;
	mpcs->fwnode = fwnode_handle_get(dev_fwnode(dev));
	spin_lock_init(&mpcs->signal.lock);

	__set_bit(PHY_INTERFACE_MODE_5GBASER, mpcs->pcs.supported_interfaces);
	__set_bit(PHY_INTERFACE_MODE_10GBASER, mpcs->pcs.supported_interfaces);
	__set_bit(PHY_INTERFACE_MODE_USXGMII, mpcs->pcs.supported_interfaces);

	mpcs->clk = devm_clk_get_enabled(mpcs->dev, NULL);
	if (IS_ERR(mpcs->clk))
		return PTR_ERR(mpcs->clk);

	mpcs->xfi_tphy = devm_of_phy_get(mpcs->dev, dev->of_node, NULL);
	if (IS_ERR(mpcs->xfi_tphy))
		return PTR_ERR(mpcs->xfi_tphy);

	mpcs->reset = devm_reset_control_get_shared(dev, NULL);
	if (IS_ERR(mpcs->reset))
		return PTR_ERR(mpcs->reset);

	reset_control_deassert(mpcs->reset);

	platform_set_drvdata(pdev, mpcs);

	dir = debugfs_create_dir(dev_name(dev), NULL);
	ret = devm_add_action_or_reset(dev, mtk_usxgmii_debugfs_remove, dir);
	if (ret)
		return ret;
	debugfs_create_file("signal", 0444, dir, mpcs,
			    &mtk_usxgmii_signal_fops);

	pcs_provider = devm_fwnode_pcs_add_provider(dev, dev_fwnode(dev), fwnode_pcs_simple_xlate, &mpcs->pcs);
	if (IS_ERR(pcs_provider))
		return PTR_ERR(pcs_provider);

	return 0;
}

static const struct of_device_id mtk_usxgmii_of_mtable[] = {
	{ .compatible = "mediatek,mt7988-usxgmiisys" },
	{ /* sentinel */ },
};
MODULE_DEVICE_TABLE(of, mtk_usxgmii_of_mtable);

static struct platform_driver mtk_usxgmii_driver = {
	.driver = {
		.name			= "mtk-pcs-usxgmii",
		.of_match_table		= mtk_usxgmii_of_mtable,
	},
	.probe = mtk_usxgmii_probe,
};
module_platform_driver(mtk_usxgmii_driver);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MediaTek USXGMII PCS driver");
MODULE_AUTHOR("Daniel Golle <daniel@makrotopia.org>");
