APPLICATION_INIT_VERSION = 1
APPLICATION_INIT_SITE = $(BR2_EXTERNAL_APPLICATION_PATH)/init
APPLICATION_INIT_SITE_METHOD = local
APPLICATION_INIT_LICENSE = Apache-2.0

define APPLICATION_INIT_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -static -no-pie -Wl,--build-id=none \
		$(@D)/init.c -o $(@D)/init $(TARGET_LDFLAGS)
endef

define APPLICATION_INIT_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/init $(TARGET_DIR)/init
endef

$(eval $(generic-package))
