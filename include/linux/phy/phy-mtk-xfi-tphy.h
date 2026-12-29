/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __LINUX_PHY_MTK_XFI_TPHY_H
#define __LINUX_PHY_MTK_XFI_TPHY_H

#include <linux/types.h>

struct phy;

/* A higher RX equaliser (CTLE) value means a poor signal */
#define MTK_XFI_TPHY_CTLE_MAX	10

unsigned int mtk_xfi_tphy_get_ctle(struct phy *phy);
bool mtk_xfi_tphy_valid_ctle(struct phy *phy);

#endif /* __LINUX_PHY_MTK_XFI_TPHY_H */
