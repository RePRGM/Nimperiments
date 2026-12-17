#!/usr/bin/env bash
# reproduce_android_poc.sh
# Reproduces: Nimony native backend -> Android AArch64 PIE executable -> runs on device
set -euo pipefail

# ---------- Configuration ----------
NDK_VERSION="r30"
NDK_DIR="$HOME/android-ndk-${NDK_VERSION}"
API=31
TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$TOOLCHAIN/aarch64-linux-android${API}-clang"
NIMONY_DIR="$HOME/.local/opt/nimony"
WORKDIR="$HOME/nimony-android-poc"
DEVICE_PATH="/data/local/tmp/nimony_test"

# ---------- 1. Verify prerequisites ----------
command -v curl >/dev/null || { echo "curl not found"; exit 1; }
command -v tar  >/dev/null || { echo "tar not found";  exit 1; }
command -v adb  >/dev/null || { echo "adb not found";  exit 1; }
[ -x "$NIMONY_DIR/bin/nimony" ] || { echo "Nimony not found at $NIMONY_DIR"; exit 1; }

# ---------- 2. Download NDK if missing ----------
if [ ! -d "$NDK_DIR" ]; then
  echo "Downloading Android NDK ${NDK_VERSION}..."
  ZIP="android-ndk-${NDK_VERSION}-linux.zip"
  curl -fSL --retry 3 -o "/tmp/$ZIP" \
    "https://dl.google.com/android/repository/${ZIP}"
  unzip -q "/tmp/$ZIP" -d "$HOME"
  rm "/tmp/$ZIP"
fi

[ -x "$CLANG" ] || { echo "clang not found at $CLANG"; exit 1; }

# ---------- 3. Create workdir and errno stub ----------
mkdir -p "$WORKDIR"
cd "$WORKDIR"

cat > errno_stub.c <<'EOF'
#include <errno.h>

int *__errno_location(void) {
    return __errno();
}
EOF

echo "Compiling errno stub..."
"$CLANG" -c errno_stub.c -o errno_stub.o

# ---------- 4. Create Nimony PoC ----------
cat > test.nim <<'EOF'
import std/syncio

proc nimony_add(a, b: int): int {.exportc: "nimony_add".} =
  result = a + b

when isMainModule:
  echo nimony_add(3, 4)
EOF

# ---------- 5. Compile and link for Android (PIE) ----------
echo "Building for Android AArch64 (PIE)..."
"$NIMONY_DIR/bin/nimony" n -d:useLibc --cpu:arm64 \
  --passL:"-pie" \
  --passL:"$WORKDIR/errno_stub.o" \
  --linker:"$CLANG" \
  test.nim

# Locate the produced binary (nifmake puts it under nimcache/n/<hash>/test)
BIN=$(find nimcache -type f -name test | head -n 1)
[ -n "$BIN" ] || { echo "Built binary not found"; exit 1; }
echo "Built: $BIN"

# ---------- 6. Verify ELF (should now be DYN, not EXEC) ----------
echo "Verifying ELF..."
"$TOOLCHAIN/llvm-readelf" -h "$BIN" | grep -E "Class|Machine|Type"
"$TOOLCHAIN/llvm-readelf" -d "$BIN" | grep NEEDED

# ---------- 7. Push and run on device ----------
echo "Pushing to device..."
adb push "$BIN" "$DEVICE_PATH"
adb shell chmod +x "$DEVICE_PATH"
echo "Running on device:"
adb shell "$DEVICE_PATH"
