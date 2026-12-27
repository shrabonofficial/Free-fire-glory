#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Resolve or fetch official bmax121/KernelPatch headers
if [ -z "${KP_DIR:-}" ]; then
  if [ -d "${SCRIPT_DIR}/../KernelPatch/kernel/patch/include" ]; then
    KP_DIR="$(cd "${SCRIPT_DIR}/../KernelPatch" && pwd)"
  elif [ -d "/tmp/KernelPatch/kernel/patch/include" ]; then
    KP_DIR="/tmp/KernelPatch"
  else
    echo "[KP] Cloning official bmax121/KernelPatch headers to /tmp/KernelPatch..."
    git clone --depth=1 https://github.com/bmax121/KernelPatch.git /tmp/KernelPatch
    KP_DIR="/tmp/KernelPatch"
  fi
fi

LDS_FILE="${KP_DIR}/kpms/demo-hello/hello.lds"
if [ ! -f "$LDS_FILE" ]; then
  echo "ERROR: KernelPatch linker script not found at $LDS_FILE"
  exit 1
fi

CC_TYPE="gcc"
if [ -n "${TARGET_COMPILE:-}" ] && command -v "${TARGET_COMPILE}gcc" >/dev/null 2>&1; then
  CC="${TARGET_COMPILE}gcc"
  LD="${TARGET_COMPILE}ld"
  STRIP="${TARGET_COMPILE}strip"
  READELF="${TARGET_COMPILE}readelf"
  NM="${TARGET_COMPILE}nm"
  CC_FLAGS=()
elif command -v aarch64-none-elf-gcc >/dev/null 2>&1; then
  CC="aarch64-none-elf-gcc"
  LD="aarch64-none-elf-ld"
  STRIP="aarch64-none-elf-strip"
  READELF="aarch64-none-elf-readelf"
  NM="aarch64-none-elf-nm"
  CC_FLAGS=()
else
  NDK_ROOT="${ANDROID_NDK_ROOT:-}"
  if [ -z "$NDK_ROOT" ]; then
    for candidate in \
      "/opt/android/sdk/ndk/26.1.10909125" \
      "${ANDROID_HOME:-}/ndk/26.1.10909125" \
      "${ANDROID_SDK_ROOT:-}/ndk/26.1.10909125"; do
      if [ -d "$candidate" ]; then
        NDK_ROOT="$candidate"
        break
      fi
    done
  fi
  if [ -z "$NDK_ROOT" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
    NDK_ROOT="$(find "${ANDROID_HOME}/ndk" -maxdepth 1 -mindepth 1 -type d | sort -V | tail -n 1 || true)"
  fi
  NDK_BIN="${NDK_ROOT}/toolchains/llvm/prebuilt/linux-x86_64/bin"
  if [ -x "${NDK_BIN}/clang" ] && [ -x "${NDK_BIN}/ld.lld" ]; then
    CC="${NDK_BIN}/clang"
    CC_FLAGS=(--target=aarch64-none-elf)
    LD="${NDK_BIN}/ld.lld"
    STRIP="${NDK_BIN}/llvm-strip"
    READELF="${NDK_BIN}/llvm-readelf"
    NM="${NDK_BIN}/llvm-nm"
    CC_TYPE="clang"
  elif command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
    CC="aarch64-linux-gnu-gcc"
    CC_FLAGS=()
    LD="aarch64-linux-gnu-ld"
    STRIP="aarch64-linux-gnu-strip"
    READELF="aarch64-linux-gnu-readelf"
    NM="aarch64-linux-gnu-nm"
  else
    echo "ERROR: No AArch64 cross-compiler found (aarch64-none-elf-gcc, NDK clang, or aarch64-linux-gnu-gcc)."
    exit 1
  fi
fi

BUILD_DIR="${SCRIPT_DIR}/build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

INCLUDE_FLAGS=(
  -I"${KP_DIR}/kernel"
  -I"${KP_DIR}/kernel/include"
  -I"${KP_DIR}/kernel/patch/include"
  -I"${KP_DIR}/kernel/linux/include"
  -I"${KP_DIR}/kernel/linux/arch/arm64/include"
  -I"${KP_DIR}/kernel/linux/tools/arch/arm64/include"
)

CFLAGS=(
  -Wall -Wextra -Werror -std=gnu11 -nostdinc -O2
  -fno-builtin -fno-pic -fno-PIC -fno-pie
  -fno-stack-protector -fno-asynchronous-unwind-tables
  -fno-unwind-tables -fno-common -mgeneral-regs-only -ffixed-x18
)

if [ "$CC_TYPE" = "gcc" ]; then
  CFLAGS+=(-fno-exceptions -mno-outline-atomics)
fi

OBJ="${BUILD_DIR}/Main.o"
TARGET="${BUILD_DIR}/main.kpm"

echo "[CC] Main.c -> $OBJ (KP_DIR=$KP_DIR, CC=$CC)"
"$CC" "${CC_FLAGS[@]}" "${CFLAGS[@]}" "${INCLUDE_FLAGS[@]}" -c "${SCRIPT_DIR}/Main.c" -o "$OBJ"

echo "[LD] Relocatable KPM link -> $TARGET"
if [ "$CC_TYPE" = "gcc" ]; then
  "$CC" -r -nostdlib -T "$LDS_FILE" "$OBJ" -o "$TARGET"
else
  "$LD" -r -nostdlib -T "$LDS_FILE" "$OBJ" -o "$TARGET"
fi

if [ -x "$STRIP" ] || command -v "$STRIP" >/dev/null 2>&1; then
  "$STRIP" -g "$TARGET"
fi

echo "=== ELF Header & KPM Sections ==="
"$READELF" -h -S "$TARGET" | grep -E "Type:|Machine:|\.kpm\." || true

echo "=== Undefined Kernel Imports ==="
UNDEFS="$("$NM" -u "$TARGET" | awk '{print $NF}' | sort -u)"
echo "$UNDEFS"

ALLOWED_REGEX='^(compat_copy_to_user|compat_strncpy_from_user|compat_sys_call_table|current_uid|has_syscall_wrapper|hook_compat_syscalln|hook_syscalln|kallsyms_lookup_name|kpver|kver|printk|sp_el0_is_current|sp_el0_is_thread_info|task_in_thread_info_offset|thread_info_in_task|thread_size|unhook_compat_syscalln|unhook_syscalln)$'
for sym in $UNDEFS; do
  if ! echo "$sym" | grep -qE "$ALLOWED_REGEX"; then
    echo "ERROR: Unexpected undefined symbol in main.kpm: $sym"
    exit 1
  fi
done

echo "=== Relocation Types Check ==="
RELOCS="$("$READELF" -r "$TARGET" | awk '/R_AARCH64_/ {print $3}' | sort -u)"
echo "$RELOCS"
if echo "$RELOCS" | grep -qE "MOVW_UABS|GOT|PREL32"; then
  echo "ERROR: Unsupported AArch64 relocation found in main.kpm!"
  exit 1
fi

OUT_ROOT_DIST="${SCRIPT_DIR}/../dist"
mkdir -p "$OUT_ROOT_DIST"
cp -f "$TARGET" "${OUT_ROOT_DIST}/main.kpm"

echo "[SUCCESS] Boot-safe 4.9.337-MiThorium main.kpm built:"
echo "  - ${TARGET}"
echo "  - ${OUT_ROOT_DIST}/main.kpm"
ls -lh "$TARGET"
