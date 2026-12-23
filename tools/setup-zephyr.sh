#!/usr/bin/env bash
# Reproducible Zephyr toolchain setup for ble-sniffer-firmware (no root rights needed).
#
# Installs Zephyr v3.7.0 (with the three modules the firmware needs) and the Zephyr SDK
# 0.16.8 (minimal package + ARM toolchain + host tools) into one directory and writes
# <dir>/env.sh, which activates everything:
#
#   tools/setup-zephyr.sh "$HOME/zephyr-build"
#   . "$HOME/zephyr-build/env.sh"
#   west build -b nrf52840_mdk_usb_dongle -p always -d build firmware
#
# Idempotent: a finished setup is detected by <dir>/.setup-done and not repeated.
# Used by the GitHub workflows and described in firmware/README.md.
#
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

ZEPHYR_VERSION=v3.7.0
SDK_VERSION=0.16.8
SDK_BASE="https://github.com/zephyrproject-rtos/sdk-ng/releases/download/v${SDK_VERSION}"

# Target directory (absolute path, created if needed)
[ $# -eq 1 ] || { echo "usage: $0 <install-dir>" >&2; exit 2; }
mkdir -p "$1"
ZEP="$(cd "$1" && pwd)"

if [ -f "$ZEP/.setup-done" ]; then
	echo "Zephyr toolchain already set up in $ZEP"
	exit 0
fi
cd "$ZEP"

# Python environment with west and the build tools ('cmake<4': Zephyr 3.7 is too old for cmake 4)
python3 -m venv venv
. venv/bin/activate
pip install --quiet west ninja pyelftools pyyaml packaging pykwalify colorama canopen intelhex 'cmake<4'

# Zephyr itself plus nRF HAL, CMSIS and the C library (shallow clones)
if [ ! -d ws/zephyr ]; then
	mkdir -p ws && (cd ws && west init --mr "$ZEPHYR_VERSION")
fi
(cd ws && west update --narrow -o=--depth=1 hal_nordic cmsis picolibc)
pip install --quiet -r ws/zephyr/scripts/requirements-base.txt

# Zephyr SDK: minimal package, ARM toolchain, host tools (provides dtc)
SDK_DIR="zephyr-sdk-${SDK_VERSION}"
if [ ! -d "$SDK_DIR" ]; then
	curl -fsSLO "$SDK_BASE/zephyr-sdk-${SDK_VERSION}_linux-x86_64_minimal.tar.xz"
	curl -fsSLO "$SDK_BASE/toolchain_linux-x86_64_arm-zephyr-eabi.tar.xz"
	tar xf "zephyr-sdk-${SDK_VERSION}_linux-x86_64_minimal.tar.xz"
	tar xf toolchain_linux-x86_64_arm-zephyr-eabi.tar.xz -C "$SDK_DIR"
	sh "$SDK_DIR/zephyr-sdk-x86_64-hosttools-standalone-0.9.sh" -y -d "$ZEP/$SDK_DIR/hosttools"
	rm -f ./*.tar.xz
fi

# Environment script for every new shell (paths derived from its own location)
cat > env.sh <<'ENVEOF'
# Activate the Zephyr toolchain: `. <dir>/env.sh`
Z="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export ZEPHYR_BASE="$Z/ws/zephyr" ZEPHYR_TOOLCHAIN_VARIANT=zephyr
export ZEPHYR_SDK_INSTALL_DIR="$Z/zephyr-sdk-0.16.8"
export PATH="$Z/zephyr-sdk-0.16.8/hosttools/sysroots/x86_64-pokysdk-linux/usr/bin:$PATH"
. "$Z/venv/bin/activate"
ENVEOF

touch .setup-done
echo "Zephyr toolchain ready: . $ZEP/env.sh"
