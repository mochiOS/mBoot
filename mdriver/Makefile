MDRIVER_DIR := $(CURDIR)
BUILDROOT_DIR := $(MDRIVER_DIR)/buildroot
OUTPUT_DIR := $(MDRIVER_DIR)/output
DL_DIR := $(MDRIVER_DIR)/dl
BR2_EXTERNAL := $(MDRIVER_DIR)
BR2_MAKE := $(MDRIVER_DIR)/scripts/buildroot-make.sh
SETUP_STAMP := $(MDRIVER_DIR)/.cache/setup-complete
ARTIFACTS_STAMP := $(OUTPUT_DIR)/.artifacts-ready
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
		$(MDRIVER_DIR)/scripts/setup-buildroot.sh \
		$(MDRIVER_DIR)/configs/mdriver_x86_64_defconfig \
		$(MDRIVER_DIR)/board/mdriver/linux.config
	@MNU_DIR="$(abspath $(MDRIVER_DIR)/../../core)" $(MDRIVER_DIR)/../setup.sh

# 入力と配布する3ファイルが一致するときだけ、前回のビルドを利用する。
.PHONY: generic-build generic-offline generic-digest
generic-digest:
	@scripts/artifact-cache.sh digest generic

build build-offline:
	@set -eu; digest=$$($(MAKE) --no-print-directory -s generic-digest); \
	if test -f "$(ARTIFACTS_STAMP)" && scripts/artifact-cache.sh verify generic "$$digest"; then \
		echo "mDriver: verified cached generic VM"; \
	else \
		$(MAKE) $(if $(filter build-offline,$@),generic-offline,generic-build); \
		scripts/artifact-cache.sh record generic "$$digest"; \
		touch "$(ARTIFACTS_STAMP)"; \
	fi

generic-build: $(SETUP_STAMP)
	@$(MAKE) defconfig
	@$(MAKE) generic-compile

generic-offline: defconfig
	@$(MAKE) generic-compile BR2_PRIMARY_SITE_ONLY=y

.PHONY: generic-compile
generic-compile:
	@$(MDRIVER_DIR)/scripts/artifact-cache.sh prepare generic
	@$(MDRIVER_DIR)/scripts/prepare-linux-inputs.sh
	@$(MDRIVER_DIR)/scripts/prepare-local-inputs.sh
	@$(BR2_MAKE) BR2_JLEVEL=$(JOBS) -j$(JOBS)
	@$(MDRIVER_DIR)/scripts/publish-artifacts.sh

prepare-linux: $(SETUP_STAMP)
	@$(MDRIVER_DIR)/scripts/prepare-linux-inputs.sh

prepare-local: $(SETUP_STAMP)
	@$(MDRIVER_DIR)/scripts/prepare-local-inputs.sh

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
INPUT_MAKE := $(BR2_MAKE) O="$(MDRIVER_INPUT_OUTPUT)"
.PHONY: input input-build input-digest
input-digest:
	@scripts/artifact-cache.sh digest input

input:
	@set -eu; digest=$$($(MAKE) --no-print-directory -s input-digest); \
	if scripts/artifact-cache.sh verify input "$$digest"; then \
		echo "mDriver: verified cached input VM"; \
	else \
		$(MAKE) input-build; \
		scripts/artifact-cache.sh record input "$$digest"; \
	fi

input-build: setup
	@$(INPUT_MAKE) mdriver_input_x86_64_defconfig
	@scripts/artifact-cache.sh prepare input "$(MDRIVER_INPUT_OUTPUT)"
	@set -eu; state="$(MDRIVER_INPUT_OUTPUT)/.input-sources"; \
	digest=$$($(MAKE) --no-print-directory -s input-digest); \
	if ! test -f "$$state" || test "$$digest" != "$$(cat "$$state")"; then \
		$(INPUT_MAKE) linux-dirclean mdriver-init-dirclean; \
		printf '%s\n' "$$digest" >"$$state"; \
	fi
	@$(INPUT_MAKE) BR2_JLEVEL=$(or $(MDP_JOBS),$(JOBS)) -j$(or $(MDP_JOBS),$(JOBS))
	@$(MDRIVER_DIR)/scripts/publish-artifacts.sh "$(MDRIVER_INPUT_OUTPUT)" input
