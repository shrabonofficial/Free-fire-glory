# Makefile for Linux 4.9.337-MiThorium Standalone KPM (main.kpm)
# Author: shrabonofficial
# Follows official bmax121/KernelPatch KPM build ABI.

KP_DIR ?= $(firstword $(wildcard ../KernelPatch /tmp/KernelPatch))
ifeq ($(strip $(KP_DIR)),)
  $(error KP_DIR is not set and KernelPatch source was not found in ../KernelPatch or /tmp/KernelPatch)
endif

ifdef TARGET_COMPILE
  CC      := $(TARGET_COMPILE)gcc
  LD      := $(TARGET_COMPILE)ld
  STRIP   := $(TARGET_COMPILE)strip
  READELF := $(TARGET_COMPILE)readelf
  NM      := $(TARGET_COMPILE)nm
  CC_TYPE := gcc
else ifneq ($(shell command -v aarch64-none-elf-gcc 2>/dev/null),)
  CC      := aarch64-none-elf-gcc
  LD      := aarch64-none-elf-ld
  STRIP   := aarch64-none-elf-strip
  READELF := aarch64-none-elf-readelf
  NM      := aarch64-none-elf-nm
  CC_TYPE := gcc
else
  ANDROID_NDK_ROOT ?= $(firstword $(wildcard /opt/android/sdk/ndk/26.1.10909125 $(ANDROID_HOME)/ndk/26.1.10909125 $(ANDROID_SDK_ROOT)/ndk/26.1.10909125 $(sort $(wildcard $(ANDROID_HOME)/ndk/*))))
  NDK_BIN := $(ANDROID_NDK_ROOT)/toolchains/llvm/prebuilt/linux-x86_64/bin
  ifneq ($(wildcard $(NDK_BIN)/clang),)
    CC      := $(NDK_BIN)/clang --target=aarch64-none-elf
    LD      := $(NDK_BIN)/ld.lld
    STRIP   := $(NDK_BIN)/llvm-strip
    READELF := $(NDK_BIN)/llvm-readelf
    NM      := $(NDK_BIN)/llvm-nm
    CC_TYPE := clang
  else
    CC      := aarch64-linux-gnu-gcc
    LD      := aarch64-linux-gnu-ld
    STRIP   := aarch64-linux-gnu-strip
    READELF := aarch64-linux-gnu-readelf
    NM      := aarch64-linux-gnu-nm
    CC_TYPE := gcc
  endif
endif

BUILD_DIR := build
TARGET    := $(BUILD_DIR)/main.kpm
LDS_FILE  := $(KP_DIR)/kpms/demo-hello/hello.lds

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS := -Wall -Wextra -Werror -std=gnu11 -nostdinc -O2 \
          -fno-builtin -fno-pic -fno-PIC -fno-pie \
          -fno-stack-protector -fno-asynchronous-unwind-tables \
          -fno-unwind-tables -fno-common -mgeneral-regs-only -ffixed-x18

ifeq ($(CC_TYPE),gcc)
  CFLAGS += -fno-exceptions -mno-outline-atomics
endif

OBJS := $(BUILD_DIR)/Main.o

.PHONY: all clean verify

all: $(TARGET) verify

$(BUILD_DIR)/Main.o: Main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c $< -o $@

$(TARGET): $(OBJS)
	@mkdir -p $(BUILD_DIR)
ifeq ($(CC_TYPE),gcc)
	$(CC) -r -nostdlib -T $(LDS_FILE) $(OBJS) -o $@
else
	$(LD) -r -nostdlib -T $(LDS_FILE) $(OBJS) -o $@
endif
	$(STRIP) -g $@
	@echo "[OK] Built Linux 4.9.337-MiThorium KPM: $(TARGET)"

verify: $(TARGET)
	@echo "=== ELF Header & KPM Sections ==="
	$(READELF) -h -S $(TARGET) | grep -E "Type:|Machine:|\.kpm\."
	@echo "=== Undefined Kernel Imports ==="
	$(NM) -u $(TARGET)
	@echo "=== Relocation Types ==="
	$(READELF) -r $(TARGET) | awk '/R_AARCH64_/ {print $$3}' | sort -u

clean:
	rm -rf $(BUILD_DIR)
