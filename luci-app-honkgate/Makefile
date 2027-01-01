# Copyright (C) 2026 COFFEELB
# SPDX-License-Identifier: GPL-3.0-only
#
# HonkGate - minimal LuCI app for honk: service control + raw .dae config editor

include $(TOPDIR)/rules.mk

PKG_VERSION:=0.2.1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

LUCI_TITLE:=HonkGate - minimal honk service control and DAE config editor
LUCI_DEPENDS:=+luci-base +luci-app-firewall +honk \
	+kmod-veth +kmod-sched-core +kmod-sched-bpf \
	+kmod-nft-core +kmod-nft-queue +kmod-nfnetlink-queue \
	+kmod-nf-conntrack +vmlinux-btf +v2ray-geoip +v2ray-geosite +ca-bundle
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

define Package/luci-app-honkgate/conffiles
/etc/config/honkgate
/etc/honkgate/config.dae
endef

# call BuildPackage - OpenWrt buildroot signature
