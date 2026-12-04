MASKED_RELO_LICENSE = GPL-3.0
MASKED_RELO_METHOD = local
MASKED_RELO_INSTALL_IMAGES = YES
MASKED_RELO_INSTALL_TARGET = NO
MASKED_RELO_SITE = $(MASKED_RELO_PKGDIR)
MASKED_RELO_SITE_METHOD = local

# Values below are hardcoded to reflect board-rock-5b uboot_config settings.
# TODO: accept these via buildroot variables
#
# SPL slot size in bytes
SPL_BYTES = 0x40000
# FLASH_BYTES_LSL16 are left shifted 16
FLASH_BYTES_LSL16 = 0x0100
# copy flash.img to this address, left shifted 16
FLASH_DEST_LSL16 = 0x2000

define MASKED_RELO_EXTRACT_CMDS
	cp $(MASKED_RELO_PKGDIR)/*.S $(@D)/
endef

define MASKED_RELO_BUILD_CMDS
	(cd $(@D); \
	 $(TARGET_CC) -nostdlib -ffreestanding \
		-DSPL_BYTES=$(SPL_BYTES) \
		-DFLASH_BYTES_LSL16=$(FLASH_BYTES_LSL16) \
		-DFLASH_DEST_LSL16=$(FLASH_DEST_LSL16) \
		-c masked-relo.S -o masked-relo.o; \
	 $(TARGET_OBJCOPY) -O binary masked-relo.o masked-relo.bin)
endef

define MASKED_RELO_INSTALL_IMAGES_CMDS
	$(INSTALL) -D -m 0644 -t $(BINARIES_DIR) $(@D)/masked-relo.bin
endef

$(eval $(generic-package))
