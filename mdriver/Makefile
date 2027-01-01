MDRIVER_DIR := $(CURDIR)
BUILDROOT_DIR := $(MDRIVER_DIR)/buildroot
OUTPUT_DIR := $(MDRIVER_DIR)/output
DL_DIR := $(MDRIVER_DIR)/dl
BR2_EXTERNAL := $(MDRIVER_DIR)
BR2_MAKE := $(MDRIVER_DIR)/scripts/buildroot-make.sh
SETUP_STAMP := $(MDRIVER_DIR)/.cache/setup-complete
ARTIFACTS_STAMP := $(OUTPUT_DIR)/.artifacts-ready
LINUX_INPUT_STATE := $(MDRIVER_DIR)/.cache/linux-inputs.sha256
LOCAL_INPUT_STATE := $(MDRIVER_DIR)/.cache/local-inputs.sha256
MDRIVER_INPUTS := $(shell find \
	$(MDRIVER_DIR)/board \
	$(MDRIVER_DIR)/configs \
	$(MDRIVER_DIR)/gpu \
	$(MDRIVER_DIR)/package \
	$(MDRIVER_DIR)/scripts \
	-type f -print 2>/dev/null)
JOBS ?= $(shell getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)

.PHONY: all build build-offline clean defconfig distclean legal-info prepare-linux prepare-local setup source

all: build

setup:
	@$(MDRIVER_DIR)/scripts/setup-buildroot.sh

defconfig: setup
	@$(BR2_MAKE) mdriver_x86_64_defconfig
	@$(BR2_MAKE) check-dependencies

source: defconfig
	@$(BR2_MAKE) source

$(SETUP_STAMP): $(MDRIVER_DIR)/../setup.sh \
		$(MDRIVER_DIR)/configs/mdriver_x86_64_defconfig \
		$(MDRIVER_DIR)/board/mdriver/linux.config
	@MNU_DIR="$(abspath $(MDRIVER_DIR)/../../core)" $(MDRIVER_DIR)/../setup.sh

build: prepare-linux prepare-local
	@$(MAKE) $(ARTIFACTS_STAMP)

prepare-linux: $(SETUP_STAMP)
	@$(MDRIVER_DIR)/scripts/prepare-linux-inputs.sh

prepare-local: $(SETUP_STAMP)
	@$(MDRIVER_DIR)/scripts/prepare-local-inputs.sh

$(ARTIFACTS_STAMP): $(SETUP_STAMP) $(LINUX_INPUT_STATE) $(LOCAL_INPUT_STATE) $(MDRIVER_INPUTS) $(MDRIVER_DIR)/Makefile $(MDRIVER_DIR)/external.mk
	@$(BR2_MAKE) BR2_JLEVEL=$(JOBS) -j$(JOBS)
	@$(MDRIVER_DIR)/scripts/publish-artifacts.sh
	@touch "$@"

build-offline: defconfig
	@$(BR2_MAKE) BR2_PRIMARY_SITE_ONLY=y BR2_JLEVEL=$(JOBS) -j$(JOBS)
	@$(MDRIVER_DIR)/scripts/publish-artifacts.sh
	@touch "$(ARTIFACTS_STAMP)"

legal-info: build
	@$(BR2_MAKE) legal-info

clean:
	@$(BR2_MAKE) clean
	@rm -f "$(SETUP_STAMP)" "$(ARTIFACTS_STAMP)"

distclean:
	@rm -rf "$(BUILDROOT_DIR)" "$(OUTPUT_DIR)" "$(DL_DIR)" "$(MDRIVER_DIR)/.cache"

# The input VM has its own Buildroot tree. Never reuse the hardware VM's
# kernel or initramfs: it includes storage and graphics drivers.
MDRIVER_INPUT_OUTPUT ?= $(OUTPUT_DIR)/input-build
INPUT_ARTIFACTS := $(OUTPUT_DIR)/artifacts/input
INPUT_MAKE := $(BR2_MAKE) O="$(MDRIVER_INPUT_OUTPUT)"
.PHONY: input input-build input-digest
input-digest: SHELL := /bin/bash
input-digest:
	@set -eo pipefail; find board/mdriver/patches board/mdriver/input.config init package/mdriver-init \
		configs/mdriver_input_x86_64_defconfig scripts Makefile external.mk Config.in \
		-type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum

input:
	@set -eu; digest=$$($(MAKE) --no-print-directory -s input-digest); \
	if test -s "$(INPUT_ARTIFACTS)/inputs" && \
		test "$$digest" = "$$(cat "$(INPUT_ARTIFACTS)/inputs")" && \
		(cd "$(INPUT_ARTIFACTS)" && sha256sum --check --status SHA256SUMS); then \
		echo "mDriver: verified cached input VM"; \
	else \
		$(MAKE) input-build; \
		test "$$digest" = "$$($(MAKE) --no-print-directory -s input-digest)" || \
			{ echo "mDriver inputs changed during build" >&2; exit 1; }; \
		printf '%s\n' "$$digest" >"$(INPUT_ARTIFACTS)/inputs"; \
	fi

input-build: setup
	@$(INPUT_MAKE) mdriver_input_x86_64_defconfig
	@set -eu; state="$(MDRIVER_INPUT_OUTPUT)/.input-sources"; \
	digest=$$($(MAKE) --no-print-directory -s input-digest); \
	if ! test -f "$$state" || test "$$digest" != "$$(cat "$$state")"; then \
		$(INPUT_MAKE) linux-dirclean mdriver-init-dirclean; \
		printf '%s\n' "$$digest" >"$$state"; \
	fi
	@$(INPUT_MAKE) BR2_JLEVEL=$(or $(MDP_JOBS),$(JOBS)) -j$(or $(MDP_JOBS),$(JOBS))
	@$(MDRIVER_DIR)/scripts/publish-artifacts.sh "$(MDRIVER_INPUT_OUTPUT)" input
