# Copyright (C) 2026 COFFEELB
# SPDX-License-Identifier: GPL-3.0-or-later
#
# OpenWrt package: vmlinux-btf-builtin
# Satisfies the vmlinux-btf dependency on kernels carrying built-in BTF
# (/sys/kernel/btf/vmlinux), such as ImmortalWrt or custom BTF-enabled builds.

include $(TOPDIR)/rules.mk

PKG_NAME:=vmlinux-btf-builtin
PKG_VERSION:=1
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later

include $(INCLUDE_DIR)/package.mk

define Package/vmlinux-btf-builtin
  SECTION:=kernel
  CATEGORY:=Kernel
  TITLE:=Stands in for vmlinux-btf on a kernel with its own BTF
  PKGARCH:=all
  PROVIDES:=@vmlinux-btf
  DEFAULT_VARIANT:=1
endef

define Package/vmlinux-btf-builtin/description
 Satisfies the vmlinux-btf dependency of honk on kernels that carry built-in
 BTF (/sys/kernel/btf/vmlinux).
endef

define Package/vmlinux-btf-builtin/preinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
[ -e /sys/kernel/btf/vmlinux ] && exit 0
echo "This kernel has no built-in BTF (/sys/kernel/btf/vmlinux): install the detached vmlinux-btf package matching your kernel." >&2
exit 1
endef

define Build/Compile
endef

define Package/vmlinux-btf-builtin/install
	true
endef

$(eval $(call BuildPackage,vmlinux-btf-builtin))
