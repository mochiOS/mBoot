OUTPUT_DIR ?= $(CURDIR)/output
CONFIG ?= $(CURDIR)/config/qemu.toml
MNU_DIR ?= $(abspath $(if $(wildcard $(CURDIR)/../core/crates/abi/Cargo.toml),$(CURDIR)/../core,$(CURDIR)/../mnu))
MOCHIOS_SYSTEM_DIR ?= $(abspath $(CURDIR)/../boot)
IMAGE ?= $(OUTPUT_DIR)/mochiOS.img
PXE_DIR ?= $(OUTPUT_DIR)/pxe
UEFI_NET_DIR ?= $(OUTPUT_DIR)/uefi-net
MDRIVER_KERNEL ?=
MDRIVER_INITRAMFS ?=
MOCHIOS_INITFS ?=
MOCHIOS_ROOTFS ?=
MOCHIOS_SYSTEM_ELF ?=

CARGO ?= $(shell command -v cargo 2>/dev/null)
RUSTC ?= $(shell command -v rustc 2>/dev/null)
BOOTUI_DIR ?= $(abspath $(CURDIR)/../libraries/bootui)
MBOOT_UI_LOGO ?= $(abspath $(CURDIR)/../resources/system/icons/mochimochi-kun.png)
MNU_ABI_PATCH = $(if $(wildcard $(MNU_DIR)/crates/abi/Cargo.toml),--config 'patch."https://github.com/mochiOS/mnu".mnu-abi.path="$(MNU_DIR)/crates/abi"')
BOOTUI_INPUTS := $(shell find $(BOOTUI_DIR)/src -type f -print 2>/dev/null) \
	$(wildcard $(BOOTUI_DIR)/Cargo.toml)
MBOOT_INPUTS := $(shell find $(CURDIR)/src $(CURDIR)/scripts -type f -print 2>/dev/null) \
	$(CURDIR)/Cargo.toml $(CURDIR)/Cargo.lock $(CURDIR)/build.rs \
	$(BOOTUI_INPUTS) $(MBOOT_UI_LOGO)
MNU_INPUTS := $(shell find $(MNU_DIR)/src $(MNU_DIR)/crates/abi/src \
	-type f -print 2>/dev/null) \
	$(wildcard $(MNU_DIR)/Cargo.toml $(MNU_DIR)/crates/abi/Cargo.toml)
MOCHIOS_SYSTEM_INPUTS := $(shell find $(MOCHIOS_SYSTEM_DIR)/src $(MOCHIOS_SYSTEM_DIR)/crates \
	-type f -print 2>/dev/null) \
	$(wildcard $(MOCHIOS_SYSTEM_DIR)/Cargo.toml $(MOCHIOS_SYSTEM_DIR)/Cargo.lock \
		$(MOCHIOS_SYSTEM_DIR)/build.rs $(MOCHIOS_SYSTEM_DIR)/domain.ld)
IPM_DIR ?= $(abspath $(CURDIR)/../ipm)
ifeq ($(shell $(CURDIR)/scripts/config-value.pl "$(CONFIG)" protected),1)
IPM_INPUTS := $(shell find "$(IPM_DIR)/include" "$(IPM_DIR)/src" -type f -print 2>/dev/null) \
	$(wildcard $(IPM_DIR)/CMakeLists.txt) $(IPM_MODULES)
endif
IMAGE_INPUTS := $(MBOOT_INPUTS) $(IPM_INPUTS) $(MNU_INPUTS) $(MOCHIOS_SYSTEM_INPUTS) $(CONFIG) \
	$(wildcard $(MDRIVER_KERNEL) $(MDRIVER_INITRAMFS) $(MOCHIOS_INITFS) $(MOCHIOS_ROOTFS) $(MOCHIOS_SYSTEM_ELF))

.PHONY: all build clean device-io-test protected-device-io-test system-device-io-test isolated-nvme-test isolated-nvme-code-test isolated-nvme-code-reject-test isolated-nvme-code-batch-test isolated-nvme-code-batch-reject-test isolated-nvme-pair-test isolated-nvme-pair-failure-test isolated-nvme-reads-test isolated-nvme-mismatch-test isolated-nvme-timeout-test isolated-nvme-failure-test mdriver-test help image image-test qemu-test setup test
.PHONY: hv-build hv-device-io-test hv-mdriver-test hv-image hv-image-test hv-qemu-test hv-test

all: image

SETUP_STAMP := $(CURDIR)/mdriver/.cache/setup-complete

$(SETUP_STAMP): setup.sh mdriver/configs/mdriver_x86_64_defconfig \
		mdriver/board/mdriver/linux.config
	@MNU_DIR="$(MNU_DIR)" MBOOT_CONFIG="$(CONFIG)" ./setup.sh

setup:
	@MNU_DIR="$(MNU_DIR)" MBOOT_CONFIG="$(CONFIG)" ./setup.sh

build: image

test: development-key-test
	@perl scripts/test-protected-config.pl
	@test -n "$(CARGO)" || { echo 'cargo was not found' >&2; exit 1; }
	$(CARGO) test --package mboot --lib $(MNU_ABI_PATCH)

# 開発用の署名はこのビルドの間だけ使う。配布用の出力先と分ける。
.PHONY: development-image development-key-test
DEVELOPMENT_CASE ?= nvme-code-batch
development-image:
	+@MDRIVER_KERNEL="$(MDRIVER_KERNEL)" bash scripts/development-image.sh "$(DEVELOPMENT_CASE)" \
		$(MAKE) image CONFIG="$(CURDIR)/config/qemu-isolated-nvme.toml" \
		OUTPUT_DIR="$(OUTPUT_DIR)/development" \
		IMAGE="$(if $(filter command line,$(origin IMAGE)),$(IMAGE),$(OUTPUT_DIR)/development/mochiOS.img)" \
		MDRIVER_KERNEL="$(or $(MDRIVER_KERNEL),$(CURDIR)/mdriver/output/artifacts/vmlinux)" \
		MDRIVER_INITRAMFS="$(or $(MDRIVER_INITRAMFS),$(CURDIR)/mdriver/output/artifacts/initramfs.cpio)"

development-key-test:
	@bash scripts/test-development-key.sh

image: $(IMAGE)

# 起動設定、モジュール、公開鍵の差し替えや指定解除もイメージの更新条件に含める。
RULE_STAMP := $(IMAGE).code-rule-key
.PHONY: check-rule-key
$(RULE_STAMP): check-rule-key
	@mkdir -p "$(@D)"
	@set -eu; digest=none; \
	if test -n "$${MBOOT_CODE_RULE_KEY:-}"; then \
		digest=$$(sha256sum < "$$MBOOT_CODE_RULE_KEY"); digest=$${digest%% *}; \
	fi; \
	rule=none; \
	if test -n "$${MBOOT_CODE_RULE:-}"; then \
		rule=$$(sha256sum < "$$MBOOT_CODE_RULE"); rule=$${rule%% *}; \
	fi; \
	profile=$$(sha256sum < "$(CONFIG)"); modules=none; \
	if test -n "$(IPM_MODULES)"; then \
		modules=$$(sha256sum < "$(IPM_MODULES)"); modules=$${modules%% *}; \
	fi; \
	digest="$$digest $$rule $${profile%% *} $$modules"; \
	if ! test -f "$@" || ! grep -Fqx "$$digest" "$@"; then \
		printf '%s\n' "$$digest" > "$@.new"; mv -f "$@.new" "$@"; \
	fi

$(IMAGE): $(SETUP_STAMP) $(IMAGE_INPUTS) $(RULE_STAMP)
	@test -f "$(MNU_DIR)/Cargo.toml" || { \
		echo 'mnu repository was not found; set MNU_DIR=/path/to/mnu' >&2; exit 1; \
	}
	@test -f "$(MOCHIOS_SYSTEM_DIR)/Cargo.toml" || { \
		echo 'mochiOS system repository was not found; set MOCHIOS_SYSTEM_DIR=/path/to/mochiOS' >&2; exit 1; \
	}
	MBOOT_RULE_DIGEST="$$(cut -d' ' -f1 "$(RULE_STAMP)")" MBOOT_BODY_DIGEST="$$(cut -d' ' -f2 "$(RULE_STAMP)")" \
	IPM_DIR="$(IPM_DIR)" \
	MBOOT_IPM_MODULES="$(IPM_MODULES)" \
	MBOOT_HOST_CARGO="$(CARGO)" \
	MBOOT_OUTPUT_DIR="$(OUTPUT_DIR)" \
	MBOOT_MDRIVER_KERNEL="$(MDRIVER_KERNEL)" \
	MBOOT_MDRIVER_INITRAMFS="$(MDRIVER_INITRAMFS)" \
	MBOOT_MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
	MBOOT_MOCHIOS_ROOTFS="$(MOCHIOS_ROOTFS)" \
	MBOOT_MOCHIOS_SYSTEM_ELF="$(MOCHIOS_SYSTEM_ELF)" \
		scripts/build-image.pl \
		--config "$(CONFIG)" \
		--mnu-dir "$(MNU_DIR)" \
		--system-dir "$(MOCHIOS_SYSTEM_DIR)" \
		--output "$(IMAGE)" \
		--pxe-output "$(PXE_DIR)" \
		--uefi-net-output "$(UEFI_NET_DIR)"

image-test: image
	HV_CONFIG="$(CONFIG)" HV_DISK_IMAGE="$(IMAGE)" scripts/test-image.sh

device-io-test:
	MBOOT_HOST_CARGO="$(CARGO)" MBOOT_HOST_RUSTC="$(RUSTC)" \
		MNU_DIR="$(MNU_DIR)" scripts/test-device-io.sh

protected-device-io-test:
	$(MAKE) -C mdriver build
	MBOOT_HOST_CARGO="$(CARGO)" MNU_DIR="$(MNU_DIR)" scripts/test-device-io.sh protected

isolated-nvme-test isolated-nvme-code-test isolated-nvme-code-reject-test isolated-nvme-code-batch-test isolated-nvme-code-batch-reject-test isolated-nvme-pair-test isolated-nvme-pair-failure-test isolated-nvme-reads-test isolated-nvme-mismatch-test isolated-nvme-timeout-test isolated-nvme-failure-test:
	$(MAKE) -C mdriver build
	MBOOT_HOST_CARGO="$(CARGO)" MNU_DIR="$(MNU_DIR)" \
		MOCHIOS_INITFS="$(MOCHIOS_INITFS)" MOCHIOS_SYSTEM_ELF="$(MOCHIOS_SYSTEM_ELF)" \
		scripts/test-device-io.sh $(patsubst isolated-%-test,%,$@)

system-device-io-test:
	$(MAKE) -C mdriver build
	MBOOT_HOST_CARGO="$(CARGO)" MNU_DIR="$(MNU_DIR)" \
		MOCHIOS_INITFS="$(MOCHIOS_INITFS)" MOCHIOS_SYSTEM_ELF="$(MOCHIOS_SYSTEM_ELF)" \
		scripts/test-device-io.sh system

mdriver-test:
	@test -n "$(MDRIVER_KERNEL)" || { echo 'set MDRIVER_KERNEL=/path/to/vmlinux' >&2; exit 1; }
	@test -n "$(MDRIVER_INITRAMFS)" || { echo 'set MDRIVER_INITRAMFS=/path/to/initramfs.cpio' >&2; exit 1; }
	MBOOT_HOST_CARGO="$(CARGO)" MNU_DIR="$(MNU_DIR)" \
		MDRIVER_KERNEL="$(MDRIVER_KERNEL)" MDRIVER_INITRAMFS="$(MDRIVER_INITRAMFS)" \
		scripts/test-device-io.sh protected

qemu-test:
	$(MAKE) image CONFIG="$(CURDIR)/config/qemu.toml" IMAGE="$(OUTPUT_DIR)/qemu.img"
	RING_BOOTSTRAP_DOMAIN_ELF="$(MOCHIOS_SYSTEM_DIR)/target/x86_64-unknown-none/release/ring-bootstrap" \
	MBOOT_LAUNCH_MANIFEST="$(OUTPUT_DIR)/launch.manifest" scripts/test-qemu.sh

clean:
	rm -rf "$(OUTPUT_DIR)"
	rm -f "$(SETUP_STAMP)"

# Compatibility aliases for callers that used the temporary hv-* target names.
hv-build: build
hv-test: test
hv-image: image
hv-image-test: image-test
hv-device-io-test: device-io-test
hv-mdriver-test: mdriver-test
hv-qemu-test: qemu-test

help:
	@echo 'mBoot targets:'
	@echo '  make image             Build the bootable Type-1 mBoot image'
	@echo '  make test              Run hypervisor unit tests'
	@echo '  make image-test        Build and boot the configured image with QEMU'
	@echo '  make qemu-test         Test scheduling and Domain recovery with QEMU'
	@echo '  make device-io-test    Test PCI, DMA, IOMMU, and interrupt routing'
	@echo '  make protected-device-io-test  Test an IPM-authorized sector read in a dedicated VM'
	@echo '  make system-device-io-test Boot System with isolated mDriver and the block adapter'
	@echo '  make isolated-nvme-test   Verify exclusive Linux NVMe access and revocation'
	@echo '  make isolated-nvme-pair-test   Verify two independent Linux NVMe owners'
	@echo '  make isolated-nvme-pair-failure-test   Revoke both devices after one driver fails'
	@echo '  make isolated-nvme-reads-test   Check 256 uncached reads and report driver exits'
	@echo '  make isolated-nvme-mismatch-test   Reject a controller in a different slot'
	@echo '  make isolated-nvme-timeout-test   Revoke NVMe when Linux does not acknowledge'
	@echo '  make isolated-nvme-failure-test   Revoke NVMe after a driver failure'
	@echo '  make mdriver-test Boot externally supplied mDriver artifacts'
