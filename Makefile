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
MNU_ABI_PATCH += $(if $(wildcard $(MNU_DIR)/crates/time-core/Cargo.toml),--config 'patch."https://github.com/mochiOS/mnu".mnu-time-core.path="$(MNU_DIR)/crates/time-core"')
BOOTUI_INPUTS := $(shell find $(BOOTUI_DIR)/src -type f -print 2>/dev/null) \
	$(wildcard $(BOOTUI_DIR)/Cargo.toml)
MBOOT_INPUTS := $(CURDIR)/Makefile $(shell find $(CURDIR)/src $(CURDIR)/scripts -type f -print 2>/dev/null) \
	$(CURDIR)/Cargo.toml $(CURDIR)/Cargo.lock $(CURDIR)/build.rs \
	$(BOOTUI_INPUTS) $(MBOOT_UI_LOGO)
MNU_INPUTS := $(shell find $(MNU_DIR)/src $(MNU_DIR)/crates/abi/src $(MNU_DIR)/crates/time-core/src \
	-type f -print 2>/dev/null) \
	$(wildcard $(MNU_DIR)/Cargo.toml $(MNU_DIR)/crates/abi/Cargo.toml $(MNU_DIR)/crates/time-core/Cargo.toml)
MOCHIOS_SYSTEM_INPUTS := $(shell find $(MOCHIOS_SYSTEM_DIR)/src $(MOCHIOS_SYSTEM_DIR)/crates \
	-type f -print 2>/dev/null) \
	$(wildcard $(MOCHIOS_SYSTEM_DIR)/Cargo.toml $(MOCHIOS_SYSTEM_DIR)/Cargo.lock \
		$(MOCHIOS_SYSTEM_DIR)/build.rs $(MOCHIOS_SYSTEM_DIR)/domain.ld)
IPM_DIR ?= $(abspath $(CURDIR)/../ipm)
ifeq ($(shell $(CURDIR)/scripts/config-value.pl "$(CONFIG)" protected),1)
IPM_INPUTS := $(shell find "$(IPM_DIR)/include" "$(IPM_DIR)/src" -type f -print 2>/dev/null) \
	$(wildcard $(IPM_DIR)/CMakeLists.txt) $(IPM_MODULES) $(MBOOT_PRIVATE_ELF) $(MBOOT_PRIVATE_POLICY)
endif
DRIVER_ASSET_NAMES := $(sort $(filter MBOOT_MDRIVER_KERNEL_% MBOOT_MDRIVER_INITRAMFS_%,$(.VARIABLES)))
DRIVER_ASSET_INPUTS := $(foreach name,$(DRIVER_ASSET_NAMES),$($(name)))
IMAGE_INPUTS := $(MBOOT_INPUTS) $(IPM_INPUTS) $(MNU_INPUTS) $(MOCHIOS_SYSTEM_INPUTS) $(CONFIG) \
	$(wildcard $(MDRIVER_KERNEL) $(MDRIVER_INITRAMFS) $(DRIVER_ASSET_INPUTS) $(MOCHIOS_INITFS) $(MOCHIOS_ROOTFS) $(MOCHIOS_SYSTEM_ELF) $(MBOOT_DATA_ADAPTER))

.PHONY: all build clean device-io-test protected-device-io-test system-device-io-test isolated-nvme-test isolated-nvme-code-test isolated-nvme-code-alt-test isolated-nvme-code-alt-linux-test isolated-nvme-code-alt-linux-pair-test isolated-nvme-code-alt-linux-pair-images-test isolated-nvme-code-alt-linux-reject-test isolated-nvme-code-alt-list-test isolated-nvme-code-alt-list-reject-test isolated-nvme-code-alt-reject-test isolated-nvme-code-reject-test isolated-nvme-code-batch-test isolated-nvme-code-batch-reject-test isolated-nvme-pair-test isolated-nvme-pair-release-test isolated-nvme-pair-timeout-test isolated-nvme-pair-timeout-reverse-test isolated-nvme-pair-failure-test isolated-nvme-reads-test isolated-nvme-mismatch-test isolated-nvme-timeout-test isolated-nvme-failure-test isolated-nvme-release-test isolated-nvme-pending-test isolated-nvme-stop-test isolated-nvme-route-test isolated-nvme-quarantine-stall-test mdriver-test help image image-test qemu-test setup test
.PHONY: hv-build hv-device-io-test hv-mdriver-test hv-image hv-image-test hv-qemu-test hv-test

all: image

SETUP_STAMP := $(CURDIR)/mdriver/.cache/setup-complete

IMAGE_SETUP := $(CURDIR)/mdriver/.cache/image-setup-complete

$(IMAGE_SETUP): setup.sh $(CONFIG) Cargo.toml
	@MAKEFLAGS= MNU_DIR="$(MNU_DIR)" MBOOT_CONFIG="$(CONFIG)" ./setup.sh --image
	@mkdir -p "$(@D)"
	@touch "$@"

setup:
	@MAKEFLAGS= MNU_DIR="$(MNU_DIR)" MBOOT_CONFIG="$(CONFIG)" ./setup.sh

build: image

# mBoot と IPM の両方があるワークスペースでのみ実行する。
.PHONY: linux-module-test
linux-module-test:
	@cd "$(IPM_DIR)" && cmake --preset host-debug && cmake --build --preset host-debug --target ipm_linux_module_test
	IPM_MODULE_TEST="$(IPM_DIR)/out/host-debug/ipm_linux_module_test" \
		$(CARGO) test --package mboot --test linux_module $(MNU_ABI_PATCH) -- --ignored

test: development-key-test
	@bash mdriver/tests/artifact-cache.sh
	@python3 -B scripts/test-interrupt-routes.py
	@python3 -B scripts/test-usb-handoff.py
	@perl scripts/test-protected-config.pl
	@test -n "$(CARGO)" || { echo 'cargo was not found' >&2; exit 1; }
	$(CARGO) test --package mboot --lib $(MNU_ABI_PATCH)

# 開発用の署名はこのビルドの間だけ使う。配布用の出力先と分ける。
.PHONY: development-image development-key-test
DEVELOPMENT_CASE ?= nvme-code-batch
DEVELOPMENT_CONFIG := $(if $(filter system-%,$(DEVELOPMENT_CASE)),qemu-system,qemu-isolated-nvme)
ifneq ($(filter protected-block protected-block-reject,$(DEVELOPMENT_CASE)),)
DEVELOPMENT_CONFIG := qemu-protected-block
else ifeq ($(DEVELOPMENT_CASE),system-disk-data)
DEVELOPMENT_CONFIG := qemu-system-data
else ifeq ($(DEVELOPMENT_CASE),nvme-code-alt-linux-pair)
DEVELOPMENT_CONFIG := qemu-isolated-pair
else ifeq ($(DEVELOPMENT_CASE),nvme-code-alt-linux-pair-images)
DEVELOPMENT_CONFIG := qemu-isolated-pair-images
else ifneq ($(filter system-disk-input system-disk-input-profile-reject system-disk-input-dma-reject system-disk-input-mmio-reject system-disk-input-offset-reject system-disk-input-group-reject,$(DEVELOPMENT_CASE)),)
DEVELOPMENT_CONFIG := qemu-system-input
else ifneq ($(filter system-disk-display system-disk-profile-reject,$(DEVELOPMENT_CASE)),)
DEVELOPMENT_CONFIG := qemu-system-display
endif

development-image:
	+@MDRIVER_KERNEL="$(MDRIVER_KERNEL)" MDRIVER_INITRAMFS="$(or $(MDRIVER_INITRAMFS),$(CURDIR)/mdriver/output/artifacts/initramfs.cpio)" bash scripts/development-image.sh "$(DEVELOPMENT_CASE)" \
		$(MAKE) image CONFIG="$(if $(filter command line,$(origin CONFIG)),$(CONFIG),$(CURDIR)/config/$(DEVELOPMENT_CONFIG).toml)" \
		OUTPUT_DIR="$(OUTPUT_DIR)/development" \
		IMAGE="$(if $(filter command line,$(origin IMAGE)),$(IMAGE),$(OUTPUT_DIR)/development/mochiOS.img)" \
		MDRIVER_KERNEL="$(or $(MDRIVER_KERNEL),$(CURDIR)/mdriver/output/artifacts/vmlinux)" \
		MDRIVER_INITRAMFS="$(or $(MDRIVER_INITRAMFS),$(CURDIR)/mdriver/output/artifacts/initramfs.cpio)"

.PHONY: data-file-policy-test
data-file-policy-test:
	@bash scripts/test-data-file-policy.sh

.PHONY: system-data-directory-stop-test system-data-directory-loss-test
.PHONY: system-data-policy-test system-data-policy-stale-test system-data-policy-moved-test system-data-policy-mask-test system-data-directory-unbound-test system-data-directory-reserved-test system-data-directory-update-test system-data-directory-extent-test system-data-directory-content-test system-data-directory-readback-test system-data-directory-disclosure-test
.PHONY: system-data-file-stale-test system-data-file-metadata-test system-data-file-renamed-test system-data-file-moved-test system-data-file-failure-test system-data-file-test system-data-readonly-test system-late-event-test system-window-replay-test system-data-replay-test system-data-frame-replay-test system-data-slot-test system-pci-start-test system-window-event-test system-display-test system-input-test system-input-failure-test system-peer-failure-test system-window-timeout-test system-window-idle-test system-window-stall-test system-window-moved-test system-input-desktop-test system-objects-desktop-test system-display-failure-test system-login-test system-data-flush-test system-data-flush-failure-test system-desktop-test system-profile-reject-test system-input-profile-reject-test system-input-dma-reject-test system-input-mmio-reject-test system-input-offset-reject-test system-input-group-reject-test
system-data-directory-loss-test system-data-directory-stop-test system-data-policy-test system-data-policy-stale-test system-data-policy-moved-test system-data-policy-mask-test system-data-directory-unbound-test system-data-directory-reserved-test system-data-directory-update-test system-data-directory-extent-test system-data-directory-content-test system-data-directory-readback-test system-data-directory-disclosure-test \
system-data-file-stale-test system-data-file-metadata-test system-data-file-renamed-test system-data-file-moved-test system-data-file-failure-test system-data-file-test system-data-readonly-test system-late-event-test system-window-replay-test system-data-replay-test system-data-frame-replay-test system-data-slot-test system-pci-start-test system-window-event-test system-display-test system-input-test system-input-failure-test system-peer-failure-test system-window-timeout-test system-window-idle-test system-window-stall-test system-window-moved-test system-input-desktop-test system-objects-desktop-test system-display-failure-test system-login-test system-data-flush-test system-data-flush-failure-test system-desktop-test system-profile-reject-test system-input-profile-reject-test system-input-dma-reject-test system-input-mmio-reject-test system-input-offset-reject-test system-input-group-reject-test:
	+@MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		MDRIVER_KERNEL="$(MDRIVER_KERNEL)" MDRIVER_INITRAMFS="$(MDRIVER_INITRAMFS)" \
		IPM_DIR="$(IPM_DIR)" bash scripts/test-system-data.sh "$(MAKE)" $(patsubst system-%-test,%,$@)

.PHONY: system-operations-test system-transfer-test system-allocate-test system-allocate-limits-test system-process-test system-process-limits-test system-process-control-test system-process-control-limits-test system-process-ipc-test system-process-ipc-limits-test system-process-ipc-delayed-test system-process-ipc-retry-test system-process-ipc-exit-retry-test system-process-ipc-fault-retry-test system-process-ipc-cancel-test system-process-ipc-exit-test system-process-ipc-fault-test system-process-ipc-disconnect-test system-process-share-test system-process-share-layout-test system-process-dual-test system-process-dual-limits-test system-process-dual-retry-test system-process-dual-exit-retry-test system-process-dual-fault-retry-test
system-operations-test system-transfer-test system-allocate-test system-allocate-limits-test system-process-test system-process-limits-test system-process-control-test system-process-control-limits-test system-process-ipc-test system-process-ipc-limits-test system-process-ipc-delayed-test system-process-ipc-retry-test system-process-ipc-exit-retry-test system-process-ipc-fault-retry-test system-process-ipc-cancel-test system-process-ipc-exit-test system-process-ipc-fault-test system-process-ipc-disconnect-test system-process-share-test system-process-share-layout-test system-process-dual-test system-process-dual-limits-test system-process-dual-retry-test system-process-dual-exit-retry-test system-process-dual-fault-retry-test:
	+@IPM_DIR="$(IPM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		bash scripts/test-system-operations.sh "$(MAKE)" "$@"

.PHONY: system-data-test
system-data-test:
	+@MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		bash scripts/test-system-data.sh "$(MAKE)"

.PHONY: system-disk-test system-exec-replay-test
system-disk-test system-exec-replay-test:
	+@MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		bash scripts/test-system-disk.sh "$(MAKE)" $(patsubst system-%-test,%,$@)

.PHONY: system-code-test
system-code-test:
	+@MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		bash scripts/test-system-code.sh "$(MAKE)"

.PHONY: driver-image-cache-test
driver-image-cache-test:
	+@MOCHIOS_INITFS="$(MOCHIOS_INITFS)" MDRIVER_KERNEL="$(MDRIVER_KERNEL)" \
		MDRIVER_INITRAMFS="$(MDRIVER_INITRAMFS)" bash scripts/test-driver-image-cache.sh "$(MAKE)"

.PHONY: isolated-nvme-pages-test
isolated-nvme-pages-test:
	+@MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		MDRIVER_KERNEL="$(MDRIVER_KERNEL)" MDRIVER_INITRAMFS="$(MDRIVER_INITRAMFS)" \
		bash scripts/test-nvme-pages.sh "$(MAKE)"

development-key-test:
	@bash scripts/test-development-key.sh

image: $(IMAGE)

# 署名設定は更新時刻に依存せず、最後に成功したビルドの内容と比較する。
RULE_STAMP := $(IMAGE).code-rule-key
.PHONY: check-rule-key
# 試験ターゲットから明示した場合だけ有効にする。環境変数は引き継がない。
bootstrap_test := $(if $(and $(findstring command line,$(origin TEST_QEMU_BOOTSTRAP)),$(filter 1,$(TEST_QEMU_BOOTSTRAP))),1,0)
effect_test := $(if $(and $(findstring command line,$(origin TEST_SYSTEM_EFFECT)),$(filter 1,$(TEST_SYSTEM_EFFECT))),1,0)
process_test := $(if $(and $(findstring command line,$(origin TEST_SYSTEM_PROCESS)),$(filter 1 2 3 4 5 6 7 8 9,$(TEST_SYSTEM_PROCESS))),$(TEST_SYSTEM_PROCESS),0)
allocation_test := $(if $(and $(findstring command line,$(origin TEST_SYSTEM_ALLOCATION)),$(filter 1,$(TEST_SYSTEM_ALLOCATION))),1,0)
query_test := $(if $(and $(findstring command line,$(origin TEST_SYSTEM_QUERY)),$(filter 1,$(TEST_SYSTEM_QUERY))),1,0)
exec_replay := $(if $(findstring command line,$(origin TEST_EXEC_REPLAY)),$(filter source replay,$(TEST_EXEC_REPLAY)))
window_replay := $(if $(findstring command line,$(origin TEST_WINDOW_REPLAY)),$(filter source replay,$(TEST_WINDOW_REPLAY)))
data_replay := $(if $(findstring command line,$(origin TEST_DATA_REPLAY)),$(filter source replay,$(TEST_DATA_REPLAY)))
file_sector := $(if $(findstring command line,$(origin TEST_FILE_SECTOR)),$(TEST_FILE_SECTOR))
data_readonly := $(if $(and $(findstring command line,$(origin TEST_DATA_READONLY)),$(filter 1,$(TEST_DATA_READONLY))),1,0)
data_response := $(if $(findstring command line,$(origin TEST_DATA_RESPONSE)),$(filter readback disclosure,$(TEST_DATA_RESPONSE)))
directory_loss := $(if $(and $(findstring command line,$(origin TEST_DIRECTORY_LOSS)),$(filter 1,$(TEST_DIRECTORY_LOSS))),1,0)
directory_stop := $(if $(and $(findstring command line,$(origin TEST_DIRECTORY_STOP)),$(filter 1,$(TEST_DIRECTORY_STOP))),1,0)
data_trace := $(if $(and $(findstring command line,$(origin TEST_DATA_TRACE)),$(filter 1,$(TEST_DATA_TRACE))),1,0)
data_slot := $(if $(findstring command line,$(origin TEST_DATA_SLOT)),$(filter 1 late-event pci-start,$(TEST_DATA_SLOT)),0)
window_event := $(if $(and $(findstring command line,$(origin TEST_WINDOW_EVENT)),$(filter 1,$(TEST_WINDOW_EVENT))),1,0)
window_idle := $(if $(and $(findstring command line,$(origin TEST_WINDOW_IDLE)),$(filter 1,$(TEST_WINDOW_IDLE))),1,0)
quarantine_epoch := $(if $(and $(findstring command line,$(origin TEST_QUARANTINE_EPOCH)),$(filter 1,$(TEST_QUARANTINE_EPOCH))),1,0)
nvme_stop := $(if $(findstring command line,$(origin TEST_NVME_STOP)),$(filter 1 route,$(TEST_NVME_STOP)),0)
nvme_pending := $(if $(and $(findstring command line,$(origin TEST_NVME_PENDING)),$(filter 1,$(TEST_NVME_PENDING))),1,0)
nvme_stall := $(if $(and $(findstring command line,$(origin TEST_NVME_STALL)),$(filter 1,$(TEST_NVME_STALL))),1,0)
window_stall := $(if $(and $(findstring command line,$(origin TEST_WINDOW_STALL)),$(filter 1,$(TEST_WINDOW_STALL))),1,0)
window_moved := $(if $(and $(findstring command line,$(origin TEST_WINDOW_MOVED)),$(filter 1,$(TEST_WINDOW_MOVED))),1,0)

$(IMAGE): $(IMAGE_SETUP) $(IMAGE_INPUTS) check-rule-key
	@mkdir -p "$(@D)"
	@set -eu; digest=none; \
	if test -n "$${MBOOT_CODE_RULE_KEY:-}"; then \
		digest=$$(sha256sum < "$$MBOOT_CODE_RULE_KEY"); digest=$${digest%% *}; \
	fi; \
	rule=none; \
	if test -n "$${MBOOT_CODE_RULE:-}"; then \
		rule=$$(sha256sum < "$$MBOOT_CODE_RULE"); rule=$${rule%% *}; \
	fi; \
	pages=none; \
	if test -n "$${MBOOT_EXEC_PAGES:-}"; then \
		pages=$$(sha256sum < "$$MBOOT_EXEC_PAGES"); pages=$${pages%% *}; \
	fi; \
	linux_exec=none; \
	if test -n "$${MBOOT_LINUX_EXEC:-}"; then \
		linux_exec=$$(sha256sum < "$$MBOOT_LINUX_EXEC"); linux_exec=$${linux_exec%% *}; \
	fi; \
	linux_modules=none; \
	if test -n "$${MBOOT_LINUX_MODULES:-}"; then \
		linux_modules=$$(sha256sum < "$$MBOOT_LINUX_MODULES"); linux_modules=$${linux_modules%% *}; \
	fi; \
	window=none; \
	if test -n "$${MBOOT_PCI_WINDOW:-}"; then \
		window=$$(sha256sum < "$$MBOOT_PCI_WINDOW"); window=$${window%% *}; \
	fi; \
	data=none; \
	if test -n "$${MBOOT_DATA_POLICY:-}"; then \
		data=$$(sha256sum < "$$MBOOT_DATA_POLICY"); data=$${data%% *}; \
	fi; \
	profile=$$(sha256sum < "$(CONFIG)"); modules=none; \
	if test -n "$(IPM_MODULES)"; then \
		modules=$$(sha256sum < "$(IPM_MODULES)"); modules=$${modules%% *}; \
	fi; \
	transfer=none; \
	if test -n "$${MBOOT_TRANSFER_KEY:-}$${MBOOT_TRANSFER_SIGNATURE:-}" || test "$${MBOOT_DEVELOPMENT_TRANSFER:-0}" = 1; then \
		transfer=sign; \
	fi; \
	if test -n "$${MBOOT_UEFI_SIGNING_DIR:-}$${MBOOT_REQUIRE_SECURE_BOOT:-}"; then \
		transfer=sign; \
	fi; \
	drivers=none; \
	driver_hash() { \
		test -n "$$2" || return 0; \
		hash=$$(sha256sum < "$$2"); drivers="$$drivers $$1=$${hash%% *}"; \
	}; \
	if test "$$transfer" = none; then \
		$(foreach name,MDRIVER_KERNEL MDRIVER_INITRAMFS $(DRIVER_ASSET_NAMES),driver_hash "$(name)" "$($(name))";) \
	fi; \
	signature="v15 $$transfer $$drivers $(quarantine_epoch) $(directory_loss) $(directory_stop) $(process_test) $(allocation_test) $(bootstrap_test) $(file_sector) $(exec_replay) $(window_replay) $(data_response) $(data_trace) $(data_slot) $(data_readonly) $(data_replay) $(effect_test) $(query_test) $(window_stall) $(window_moved) $(window_idle) $(window_event) $(nvme_stop) $(nvme_pending) $(nvme_stall) $$digest $$rule $$pages $$linux_exec $$linux_modules $$window $$data $${profile%% *} $$modules"; \
	if test "$$transfer" = none && test -z "$(filter replay,$(exec_replay) $(data_replay) $(window_replay))" && test -z "$(if $(filter-out check-rule-key,$?),changed)" && test -f "$@" && \
		grep -Fqx "$$signature" "$(RULE_STAMP)" 2>/dev/null; then exit 0; fi; \
	test -f "$(MNU_DIR)/Cargo.toml" || { \
		echo 'mnu repository was not found; set MNU_DIR=/path/to/mnu' >&2; exit 1; \
	}; \
	test -f "$(MOCHIOS_SYSTEM_DIR)/Cargo.toml" || { \
		echo 'mochiOS system repository was not found; set MOCHIOS_SYSTEM_DIR=/path/to/mochiOS' >&2; exit 1; \
	}; \
	printf 'building\n' > "$(RULE_STAMP)"; \
	MBOOT_TEST_SYSTEM_PROCESS="$(process_test)" MBOOT_TEST_SYSTEM_ALLOCATION="$(allocation_test)" MBOOT_TEST_FILE_SECTOR="$(file_sector)" MBOOT_TEST_SYSTEM_EFFECT="$(effect_test)" MBOOT_TEST_SYSTEM_QUERY="$(query_test)" \
	MBOOT_TEST_EXEC_REPLAY="$(exec_replay)" MBOOT_TEST_WINDOW_REPLAY="$(window_replay)" MBOOT_TEST_DATA_REPLAY="$(data_replay)" MBOOT_TEST_DATA_READONLY="$(data_readonly)" MBOOT_TEST_DATA_RESPONSE="$(data_response)" MBOOT_TEST_DIRECTORY_LOSS="$(directory_loss)" MBOOT_TEST_DIRECTORY_STOP="$(directory_stop)" MBOOT_TEST_DATA_TRACE="$(data_trace)" MBOOT_TEST_DATA_SLOT="$(data_slot)" MBOOT_TEST_WINDOW_EVENT="$(window_event)" MBOOT_TEST_QUARANTINE_EPOCH="$(quarantine_epoch)" MBOOT_TEST_NVME_STOP="$(nvme_stop)" MBOOT_TEST_NVME_PENDING="$(nvme_pending)" MBOOT_TEST_NVME_STALL="$(nvme_stall)" MBOOT_TEST_WINDOW_IDLE="$(window_idle)" MBOOT_TEST_WINDOW_STALL="$(window_stall)" MBOOT_TEST_WINDOW_MOVED="$(window_moved)" MBOOT_DATA_DIGEST="$$data" MBOOT_WINDOW_DIGEST="$$window" MBOOT_EXEC_DIGEST="$$pages" MBOOT_LINUX_EXEC_DIGEST="$$linux_exec" MBOOT_LINUX_MODULES_DIGEST="$$linux_modules" MBOOT_RULE_DIGEST="$$digest" MBOOT_BODY_DIGEST="$$rule" \
	IPM_DIR="$(IPM_DIR)" \
	MBOOT_IPM_MODULES="$(IPM_MODULES)" \
	MBOOT_HOST_CARGO="$(CARGO)" \
	MBOOT_TEST_QEMU_BOOTSTRAP="$(bootstrap_test)" \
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
		$(if $(UEFI_NET_DIR),--uefi-net-output "$(UEFI_NET_DIR)"); \
	printf '%s\n' "$$signature" > "$(RULE_STAMP).new"; \
	mv -f "$(RULE_STAMP).new" "$(RULE_STAMP)"

image-test: image
	HV_TEST_SYSTEM_PROCESS="$(process_test)" HV_TEST_SYSTEM_EFFECT="$(effect_test)" HV_TEST_SYSTEM_QUERY="$(query_test)" \
	HV_CONFIG="$(CONFIG)" HV_DISK_IMAGE="$(IMAGE)" scripts/test-image.sh

device-io-test:
	MBOOT_HOST_CARGO="$(CARGO)" MBOOT_HOST_RUSTC="$(RUSTC)" \
		MNU_DIR="$(MNU_DIR)" scripts/test-device-io.sh

protected-device-io-test:
	$(MAKE) -C mdriver build
	MBOOT_HOST_CARGO="$(CARGO)" MNU_DIR="$(MNU_DIR)" scripts/test-device-io.sh protected

isolated-nvme-test isolated-nvme-code-test isolated-nvme-code-alt-test isolated-nvme-code-alt-linux-test isolated-nvme-code-alt-linux-pair-test isolated-nvme-code-alt-linux-pair-images-test isolated-nvme-code-alt-linux-reject-test isolated-nvme-code-alt-list-test isolated-nvme-code-alt-list-reject-test isolated-nvme-code-alt-reject-test isolated-nvme-code-reject-test isolated-nvme-code-batch-test isolated-nvme-code-batch-reject-test isolated-nvme-pair-test isolated-nvme-pair-release-test isolated-nvme-pair-timeout-test isolated-nvme-pair-timeout-reverse-test isolated-nvme-pair-failure-test isolated-nvme-reads-test isolated-nvme-mismatch-test isolated-nvme-timeout-test isolated-nvme-failure-test isolated-nvme-release-test isolated-nvme-pending-test isolated-nvme-stop-test isolated-nvme-route-test isolated-nvme-quarantine-stall-test:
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

.PHONY: input-pair-test
input-pair-test:
	python3 -B scripts/build-mdp.py --input-pair-test

.PHONY: input-media-loss-test
input-media-loss-test:
	python3 -B scripts/build-mdp.py --input-media-loss-test

.PHONY: input-msi-test
input-msi-test:
	python3 -B scripts/build-mdp.py --input-msi-test

qemu-test:
	$(MAKE) image TEST_QEMU_BOOTSTRAP=1 CONFIG="$(CURDIR)/config/qemu.toml" IMAGE="$(OUTPUT_DIR)/qemu.img"
	RING_BOOTSTRAP_DOMAIN_ELF="$(MOCHIOS_SYSTEM_DIR)/target/x86_64-unknown-none/release/ring-bootstrap" \
	MBOOT_LAUNCH_MANIFEST="$(OUTPUT_DIR)/launch.manifest" scripts/test-qemu.sh

clean:
	rm -rf "$(OUTPUT_DIR)"
	rm -f "$(SETUP_STAMP)" "$(IMAGE_SETUP)"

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
	@echo '  make system-profile-reject-test  Reject an unregistered display profile before entry'
	@echo '  make system-input-profile-reject-test  Reject an unregistered input profile after a valid display contract'
	@echo '  make system-input-dma-reject-test  Reject a signed DMA range beyond the VM limit'
	@echo '  make system-input-mmio-reject-test  Reject a signed MMIO range beyond the VM limit'
	@echo '  make system-input-offset-reject-test  Reject a shifted MMIO range beyond the VM limit'
	@echo '  make system-input-group-reject-test  Reject a signed group inconsistent with the PCI slot'
	@echo '  make system-data-flush-test  Check Data sync and account settings across two protected boots'
	@echo '  make system-data-flush-failure-test  Verify quarantine when the Data flush fails'
	@echo '  make system-login-test    Verify the secure login screen on a temporary Data copy'
	@echo '  make system-desktop-test  Check signed startup through Binder.app'
	@echo '  make input-pair-test      Verify two isolated USB input VMs on AMD-V with KVM'
	@echo '  make system-input-test    Check the dedicated USB VM and both shared page endpoints'
	@echo '  make system-input-failure-test  Verify both device groups are quarantined'
	@echo '  make system-window-replay-test Reject a previous boot display and input renewal'
	@echo '  make system-data-frame-replay-test   Reject prior Data requests and completions at IPM'
	@echo '  make system-data-replay-test   Reject a previous boot Data decision before delivery'
	@echo '  make system-late-event-test    Verify a second fault during device quarantine'
	@echo '  make data-file-policy-test         Check offline Data file registration'
	@echo '  make system-data-policy-test       Check signed Data metadata across two boots'
	@echo '  make system-data-policy-moved-test Reject relocation and content changes on restart'
	@echo '  make system-data-directory-unbound-test Reject signed names without a storage reservation'
	@echo '  make system-data-policy-mask-test  Check permitted and denied changes within one byte'
	@echo '  make system-data-policy-stale-test Reject changed Data metadata before System I/O'
	@echo '  make system-data-file-stale-test  Check metadata before the first System request'
	@echo '  make system-data-file-metadata-test  Reject a write with changed inode bytes'
	@echo '  make system-data-file-renamed-test  Check quarantine after a rename at the same sector'
	@echo '  make system-data-file-moved-test  Check quarantine after a Data file changes location'
	@echo '  make system-data-file-failure-test  Check quarantine after a protected file flush failure'
	@echo '  make system-data-file-test   Verify a protected file write and flush on a disposable Data copy'
	@echo '  make system-data-readonly-test Verify isolation after a Data destination loses write access'
	@echo '  make system-pci-start-test     Verify quarantine before enabling Data DMA'
	@echo '  make system-data-slot-test     Verify isolation on a simulated Data PCI read failure'
	@echo '  make system-window-event-test  Verify isolation after a simulated AMD-Vi event'
	@echo '  make system-window-idle-test   Wait for renewal before starting device owners'
	@echo '  make system-window-moved-test  Check revocation after input backing changes'
	@echo '  make system-window-stall-test  Check revocation when IPM stops responding'
	@echo '  make system-window-timeout-test  Check signed device renewal and final expiry'
	@echo '  make system-peer-failure-test  Verify device quarantine on Data VM failure'
	@echo '  make system-objects-desktop-test  Check read-only EAM state with the input desktop'
	@echo '  make system-input-desktop-test  Verify keyboard and mouse input on the desktop'
	@echo '  make system-display-failure-test  Verify display quarantine after driver failure'
	@echo '  make system-display-test  Verify display device isolation alongside Data I/O'
	@echo '  make system-data-test     Verify dedicated Data I/O across two boots'
	@echo '  make system-exec-replay-test   Reject previous boot approvals for init and a service'
	@echo '  make system-disk-test     Verify the signed read-only System partition'
	@echo '  make isolated-nvme-pages-test   Check signed init pages before NVMe startup'
	@echo '  make isolated-nvme-test   Verify exclusive Linux NVMe access and revocation'
	@echo '  make isolated-nvme-pair-test   Verify two independent Linux NVMe owners'
	@echo '  make isolated-nvme-pair-release-test   Verify explicit release by both NVMe owners'
	@echo '  make isolated-nvme-pair-timeout-test   Expire one NVMe owner after its peer returns'
	@echo '  make isolated-nvme-pair-timeout-reverse-test   Swap returning and expiring owners'
	@echo '  make isolated-nvme-pair-failure-test   Revoke both devices after one driver fails'
	@echo '  make isolated-nvme-reads-test   Check 256 uncached reads and report driver exits'
	@echo '  make isolated-nvme-mismatch-test   Reject a controller in a different slot'
	@echo '  make isolated-nvme-release-test  Check explicit release and quarantine after a Linux NVMe read'
	@echo '  make isolated-nvme-route-test  Check unconfirmed interrupt routing before DMA start'
	@echo '  make isolated-nvme-stop-test   Check containment after an unconfirmed device stop'
	@echo '  make isolated-nvme-pending-test  Keep a pending NVMe requester quarantined'
	@echo '  make isolated-nvme-quarantine-stall-test  Check missing quarantine confirmation after return'
	@echo '  make isolated-nvme-timeout-test   Revoke NVMe when Linux does not acknowledge'
	@echo '  make isolated-nvme-failure-test   Revoke NVMe after a driver failure'
	@echo '  make driver-image-cache-test  Verify driver payload changes and EFI signing requirements'
	@echo '  make mdriver-test Boot externally supplied mDriver artifacts'

.PHONY: linux-application-system
linux-application-system:
	MBOOT_HOST_CARGO="$(CARGO)" MBOOT_OUTPUT_DIR="$(OUTPUT_DIR)" \
	perl scripts/build-image.pl --config config/qemu-linux-application.toml \
		--mnu-dir "$(MNU_DIR)" --system-dir "$(MOCHIOS_SYSTEM_DIR)" \
		--system-only --output "$(OUTPUT_DIR)/linux-application-system.elf"

APP_BUILD := $(OUTPUT_DIR)/linux-application
APP_BR := $(CURDIR)/mdriver/scripts/buildroot-make.sh O="$(APP_BUILD)" BR2_EXTERNAL="$(CURDIR)/mdriver:$(CURDIR)/application"
.PHONY: linux-application-guest
APP_KERNEL_INPUTS := application/defconfig application/linux.config $(wildcard application/patches/linux/* mdriver/board/mdriver/patches/linux/*)
linux-application-guest: $(APP_BUILD)/images/rootfs.cpio.gz

$(APP_BUILD)/images/rootfs.cpio.gz: $(APP_KERNEL_INPUTS) $(wildcard application/init/* application/package/application-init/*) application/Config.in application/external.mk
	$(CURDIR)/mdriver/scripts/setup-buildroot.sh
	$(APP_BR) BR2_DEFCONFIG="$(CURDIR)/application/defconfig" defconfig
	if test -n "$(filter $(APP_KERNEL_INPUTS),$?)"; then $(APP_BR) linux-dirclean; fi
	$(APP_BR) application-init-dirclean
	# OpenSSL installation creates shared-library links from multiple targets.
	$(APP_BR) host-libopenssl-build
	$(APP_BR) BR2_JLEVEL=1 host-libopenssl
	$(APP_BR) all

.PHONY: linux-application-test
linux-application-test: linux-application-system linux-application-guest
	+@IPM_DIR="$(IPM_DIR)" MOCHIOS_INITFS="$(MOCHIOS_INITFS)" \
		MNU_DIR="$(MNU_DIR)" MOCHIOS_SYSTEM_DIR="$(MOCHIOS_SYSTEM_DIR)" \
		MOCHIOS_SYSTEM_ELF="$(OUTPUT_DIR)/linux-application-system.elf" \
		MBOOT_APPLICATION_KERNEL="$(APP_BUILD)/images/vmlinux" \
		MBOOT_APPLICATION_INITRAMFS="$(APP_BUILD)/images/rootfs.cpio.gz" \
		bash scripts/test-system-operations.sh "$(MAKE)" "$@"
