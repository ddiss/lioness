include $(sort $(wildcard $(BR2_EXTERNAL_LIONESS_PROJ_PATH)/package/*/*.mk))

ifneq ($(findstring rk3588,$(BR2_PACKAGE_ROCKCHIP_RKBIN_TPL_FILENAME)),)
define ROCKCHIP_DOWNCLOCK_DRAM_BIN
	python3 $(@D)/tools/ddrbin_tool.py rk3588 \
		$(TOPDIR)/../board-rock-5b/ddrbin_param.txt \
		$(BINARIES_DIR)/$(notdir $(call qstrip,$(BR2_PACKAGE_ROCKCHIP_RKBIN_TPL_FILENAME)))
endef
ROCKCHIP_RKBIN_POST_INSTALL_IMAGES_HOOKS += ROCKCHIP_DOWNCLOCK_DRAM_BIN
endif
