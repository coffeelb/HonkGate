# Copyright (C) 2026 COFFEELB
# SPDX-License-Identifier: GPL-3.0-only
#
# OpenWrt package: honk-core (https://github.com/daeuniverse/honk)
#
# Self-maintained lightweight honk-core build for HonkGate:
# - Default features: clash-api, jemalloc, rprx + ebpf (TC/NFQUEUE),
#   without native-ui (doona) bloat.
# - Provides virtual package `honk` without shipping a conflicting
#   /etc/init.d/honk service; service lifecycle is managed by luci-app-honkgate.
# - Automatically fetches the pinned upstream tag via git, or builds from a
#   pre-checked-out ./src directory when present.

PKG_DIR:=$(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))

include $(TOPDIR)/rules.mk

PKG_NAME:=honk-core
PKG_VERSION:=$(if $(HONK_VERSION),$(HONK_VERSION),0.1.0_beta8)
PKG_RELEASE:=1

HONK_GIT_REPO:=$(if $(HONK_GIT_REPO),$(HONK_GIT_REPO),daeuniverse/honk)
HONK_GIT_TAG:=$(if $(HONK_GIT_TAG),$(HONK_GIT_TAG),v0.1.0-beta.8)
HONK_FEATURES:=$(if $(HONK_FEATURES),$(HONK_FEATURES),ebpf)

ifeq ($(HONK_PREBUILT_BIN),)
  ifeq ($(wildcard $(PKG_DIR)/src/Cargo.toml),)
    PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
    PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_VERSION)
    PKG_SOURCE_PROTO:=git
    PKG_SOURCE_URL:=https://github.com/$(HONK_GIT_REPO).git
    PKG_SOURCE_VERSION:=$(HONK_GIT_TAG)
    PKG_MIRROR_HASH:=skip
  endif
endif

PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

HONK_SRC:=$(PKG_DIR)/src

define Package/honk-core
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=eBPF transparent proxy engine (honk-core, clash-api variant)
  URL:=https://github.com/daeuniverse/honk
  LICENSE:=GPL-3.0-only
  PROVIDES:=honk
  CONFLICTS:=honk
  DEPENDS:=@(x86_64||aarch64) $(if $(HONK_PREBUILT_BIN),,+libstdcpp) +kmod-veth +kmod-sched-core +kmod-sched-bpf \
           +kmod-nft-core +kmod-nft-queue +kmod-nfnetlink-queue \
           +kmod-nf-conntrack +vmlinux-btf
endef

define Package/honk-core/description
 honk is an eBPF transparent proxy engine. This lightweight package builds
 honk-core with the Clash-compatible API (Zashboard) and Linux TC/NFQUEUE eBPF
 datapath, omitting the embedded native-ui dashboard and standalone init script
 so HonkGate (luci-app-honkgate) owns configuration and service supervision.
endef

# honk-core embeds its eBPF ELF object and is already stripped by Cargo.
RSTRIP:=:

ifneq ($(HONK_PREBUILT_BIN),)
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) "$(HONK_PREBUILT_BIN)" $(PKG_BUILD_DIR)/honk-core
	$(CP) "$(if $(HONK_PREBUILT_LICENSE),$(HONK_PREBUILT_LICENSE),$(PKG_DIR)/../LICENSE)" $(PKG_BUILD_DIR)/LICENSE
endef

define Build/Compile
	@echo "honk-core: using verified prebuilt binary $(HONK_PREBUILT_BIN)"
endef
else
  ifneq ($(wildcard $(HONK_SRC)/Cargo.toml),)
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(HONK_SRC)/. $(PKG_BUILD_DIR)/
endef
  endif

define Build/Compile
	HONK_SRC="$(PKG_BUILD_DIR)" \
	HONK_VERSION="$(PKG_VERSION)" \
	HONK_GIT_TAG="$(HONK_GIT_TAG)" \
	HONK_FEATURES="$(HONK_FEATURES)" \
	HONK_ARCH_PACKAGES="$(ARCH_PACKAGES)" \
	OPENWRT_CC="$(TARGET_CROSS)gcc" \
	OPENWRT_CXX="$(TARGET_CROSS)g++" \
	sh "$(PKG_DIR)/build.sh"
endef
endif

define Package/honk-core/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/honk-core $(1)/usr/bin/honk-core
	$(INSTALL_DIR) $(1)/usr/share/licenses/honk-core
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/licenses/honk-core/LICENSE
	# v2ray-geoip/geosite install the files under /usr/share/v2ray. honk's
	# find_dat looks in /usr/share/honk before /usr/share/dae.
	$(INSTALL_DIR) $(1)/usr/share/honk
	$(LN) ../v2ray/geoip.dat $(1)/usr/share/honk/geoip.dat
	$(LN) ../v2ray/geosite.dat $(1)/usr/share/honk/geosite.dat
endef

$(eval $(call BuildPackage,honk-core))
