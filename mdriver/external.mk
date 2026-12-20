# Linux 6.12 also requests the RTL8125D firmware missing from Buildroot's list.
ifeq ($(BR2_PACKAGE_LINUX_FIRMWARE_RTL_8169),y)
LINUX_FIRMWARE_FILES += rtl_nic/rtl8125d-1.fw
endif

# Buildroot caches the selected files in br-firmware.tar.
ifeq ($(BR2_PACKAGE_LINUX_FIRMWARE),y)
$(LINUX_FIRMWARE_TARGET_BUILD): $(BR2_EXTERNAL_MDRIVER_PATH)/external.mk \
	$(BR2_CONFIG)
endif

include $(sort $(wildcard $(BR2_EXTERNAL_MDRIVER_PATH)/package/*/*.mk))
