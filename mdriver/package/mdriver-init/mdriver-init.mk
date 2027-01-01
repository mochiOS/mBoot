################################################################################
# mdriver-init
################################################################################

MDRIVER_INIT_VERSION = 1
MDRIVER_INIT_SITE = $(BR2_EXTERNAL_MDRIVER_PATH)/init
MDRIVER_INIT_SITE_METHOD = local
MDRIVER_INIT_LICENSE = Apache-2.0
MDRIVER_INIT_LICENSE_FILES = license

ifeq ($(BR2_PACKAGE_MDRIVER_SIGNED_LOG),y)
MDRIVER_INIT_FLAGS = -DMDRIVER_SIGNED_LOG
define MDRIVER_BUILD_SIGNED_LOG
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -static -no-pie \
		$(@D)/log-relay.c -o $(@D)/mdriver-log-static $(TARGET_LDFLAGS)
endef
define MDRIVER_INSTALL_SIGNED_LOG
	$(INSTALL) -D -m 0755 $(@D)/mdriver-log-static $(TARGET_DIR)/usr/libexec/mdriver-log
endef
endif

define MDRIVER_INIT_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) $(MDRIVER_INIT_FLAGS) -static -nostdlib -fno-stack-protector \
		-Wl,-e,_start -Wl,--build-id=none $(@D)/init.c -o $(@D)/init
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra $(@D)/log-relay.c \
		-o $(@D)/mdriver-log $(TARGET_LDFLAGS)
	$(MDRIVER_BUILD_SIGNED_LOG)
endef

define MDRIVER_INIT_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/init $(TARGET_DIR)/init
	$(INSTALL) -D -m 0755 $(@D)/mdriver-log $(TARGET_DIR)/usr/bin/mdriver-log
	$(MDRIVER_INSTALL_SIGNED_LOG)
endef

# ビルド先の既定 ACL によってシステム情報がグループ書き込み可になるのを防ぐ。
define MDRIVER_INIT_PERMISSIONS
	/etc/hostname f 0644 0 0 - - - - -
	/etc/issue f 0644 0 0 - - - - -
	/usr/lib/os-release f 0644 0 0 - - - - -
endef

$(eval $(generic-package))
