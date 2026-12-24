#!/usr/bin/env python3
"""
Release manifest generator of ble-sniffer-firmware (standard library only).

Reads the firmware version from firmware/src/main.c and inspects the built UF2
file, then writes into --out-dir:
  * ble-sniffer-firmware-<version>-<board>.uf2   copy of the image (release asset)
  * manifest.json                                machine readable description (schema 1)
  * SHA256SUMS                                   `sha256sum` format, covers both files

The manifest is the contract between this repository and ble-sniffer-studio
(field list: RELEASING.md). The UF2 is parsed, never trusted: the flash range
comes from the block addresses, and an image the UF2 bootloader of the dongle
would reject (wrong family id, outside the application area, ...) fails the run.

Usage:
  release_manifest.py --main firmware/src/main.c --uf2 build/zephyr/zephyr.uf2 \
      --out-dir dist --commit <40 hex> [--tag v2.2.0] [--min-studio 0.5.2]

SPDX-License-Identifier: Apache-2.0
"""

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import struct
import sys

SCHEMA = 1
NAME = "ble-sniffer-firmware"
BOARD = "nrf52840_mdk_usb_dongle"
BOOTLOADER = {
    "model": "nRF52840 MDK USB Dongle",   # INFO_UF2.TXT "Model:" (primary identity, bootloader 0.2.13)
    "board_id": "nRF52840-Dongle-v1",     # INFO_UF2.TXT "Board-ID:"
    "min_version": "0.2.13",
    # Further identities the studio accepts (form defined by ble-sniffer-studio task 181). The
    # primary pair stays the 0.2.13 one: older studios only read the three keys above.
    "accepted": [
        {"model": "Makerdiary nRF52840 MDK USB Dongle",     # bootloader 0.7.1 (Jul 20 2023)
         "board_id": "nRF52840-MDK-USB-DONGLE"},
    ],
}
CAPS = ["ble", "uf2boot"]
FAMILY_ID = 0xADA52840                    # CONFIG_BUILD_OUTPUT_UF2_FAMILY_ID in firmware/prj.conf
BUILT_WITH = {"zephyr": "3.7.0", "sdk": "0.16.8"}
DEFAULT_MIN_STUDIO = "0.5.2"

# Application area accepted by the UF2 bootloader of the dongle: USER_FLASH_START /
# USER_FLASH_END of Adafruit_nRF52_Bootloader commit 82464f9 (src/usb/uf2/uf2cfg.h).
# Below 0x1000 is the Nordic MBR, from 0xAD000 on the bootloader's FAT area.
FLASH_MIN = 0x1000
FLASH_MAX = 0xAD000

# UF2 container constants (https://github.com/microsoft/uf2)
UF2_BLOCK = 512
MAGIC_START0 = 0x0A324655
MAGIC_START1 = 0x9E5D5157
MAGIC_END = 0x0AB16F30
FLAG_FAMILY_ID = 0x00002000
FLAG_NOT_MAIN_FLASH = 0x00000001
MAX_PAYLOAD = 256                         # the bootloader rejects larger payloads


class ManifestError(Exception):
    """Raised for every reason that must stop the release."""


def read_version(main_c_path):
    """Return the X.Y.Z string of `#define FW_VERSION` in main.c."""
    with open(main_c_path, encoding="utf-8") as f:
        text = f.read()
    match = re.search(r'^#define\s+FW_VERSION\s+"(\d+\.\d+\.\d+)"\s*$', text, re.M)
    if not match:
        raise ManifestError("FW_VERSION (plain X.Y.Z) not found in " + main_c_path)
    return match.group(1)


def check_tag(tag, version):
    """The tag must be exactly v<version> (no suffix, see RELEASING.md)."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ManifestError("tag %r is not of the form vX.Y.Z" % tag)
    if tag != "v" + version:
        raise ManifestError("tag %s does not match FW_VERSION %s in main.c" % (tag, version))


def parse_uf2(data):
    """
    Validate a UF2 image and return (blocks, flash_start, flash_end).
    flash_end is exclusive (highest block address + its payload size).
    """
    if len(data) == 0 or len(data) % UF2_BLOCK != 0:
        raise ManifestError("UF2 size %d is not a multiple of %d" % (len(data), UF2_BLOCK))
    count = len(data) // UF2_BLOCK
    start, end = None, 0
    for n in range(count):
        block = data[n * UF2_BLOCK:(n + 1) * UF2_BLOCK]
        m0, m1, flags, addr, size, block_no, num_blocks, family = struct.unpack_from("<8I", block, 0)
        (m_end,) = struct.unpack_from("<I", block, UF2_BLOCK - 4)
        if (m0, m1, m_end) != (MAGIC_START0, MAGIC_START1, MAGIC_END):
            raise ManifestError("block %d: bad UF2 magic" % n)
        if not flags & FLAG_FAMILY_ID or family != FAMILY_ID:
            raise ManifestError("block %d: family id 0x%08X, expected 0x%08X" % (n, family, FAMILY_ID))
        if flags & FLAG_NOT_MAIN_FLASH:
            raise ManifestError("block %d: not-main-flash block" % n)
        if block_no != n or num_blocks != count:
            raise ManifestError("block %d: numbering %d/%d, expected %d/%d" % (n, block_no, num_blocks, n, count))
        if size == 0 or size > MAX_PAYLOAD or addr % 256 != 0:
            raise ManifestError("block %d: payload size %d / address 0x%X not accepted by the bootloader" % (n, size, addr))
        start = addr if start is None else min(start, addr)
        end = max(end, addr + size)
    if start < FLASH_MIN or end > FLASH_MAX:
        raise ManifestError("flash range 0x%X-0x%X is outside 0x%X-0x%X" % (start, end, FLASH_MIN, FLASH_MAX))
    return count, start, end


def build_manifest(version, tag, commit, uf2_name, data, min_studio):
    """Assemble the manifest dict; the key order is part of the contract."""
    blocks, flash_start, flash_end = parse_uf2(data)
    return {
        "schema": SCHEMA,
        "name": NAME,
        "version": version,
        "tag": tag,
        "board": BOARD,
        "bootloader": copy.deepcopy(BOOTLOADER),
        "caps": list(CAPS),
        "uf2": {
            "file": uf2_name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "family_id": "0x%08X" % FAMILY_ID,
            "flash_start": "0x%X" % flash_start,
            "flash_end": "0x%X" % flash_end,
            "blocks": blocks,
        },
        "min_studio": min_studio,
        "commit": commit,
        "built_with": dict(BUILT_WITH),
    }


def write_release(main_c, uf2_path, out_dir, commit, tag=None, min_studio=DEFAULT_MIN_STUDIO):
    """Write the three release assets into out_dir and return the manifest."""
    version = read_version(main_c)
    if tag is not None:
        check_tag(tag, version)
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ManifestError("commit must be 40 lower case hex digits")
    if not re.fullmatch(r"\d+\.\d+\.\d+", min_studio):
        raise ManifestError("min-studio must be X.Y.Z")
    with open(uf2_path, "rb") as f:
        data = f.read()
    uf2_name = "%s-%s-%s.uf2" % (NAME, version, BOARD)
    manifest = build_manifest(version, "v" + version, commit, uf2_name, data, min_studio)

    os.makedirs(out_dir, exist_ok=True)
    shutil.copyfile(uf2_path, os.path.join(out_dir, uf2_name))
    manifest_text = json.dumps(manifest, indent=2) + "\n"
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(manifest_text)
    # SHA256SUMS in `sha256sum` format ("<hex>  <name>"), verifiable with sha256sum -c
    sums = "%s  %s\n%s  manifest.json\n" % (
        manifest["uf2"]["sha256"], uf2_name, hashlib.sha256(manifest_text.encode("utf-8")).hexdigest())
    with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        f.write(sums)
    return manifest


def main(argv=None):
    """Command line entry point; returns the process exit code."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--main", required=True, help="firmware/src/main.c (FW_VERSION)")
    ap.add_argument("--uf2", required=True, help="built UF2 image")
    ap.add_argument("--out-dir", required=True, help="directory for the release assets")
    ap.add_argument("--commit", required=True, help="40 hex digits of the built commit")
    ap.add_argument("--tag", help="release tag, must be v<FW_VERSION>")
    ap.add_argument("--min-studio", default=DEFAULT_MIN_STUDIO, help="default %(default)s")
    args = ap.parse_args(argv)
    try:
        manifest = write_release(args.main, args.uf2, args.out_dir, args.commit, args.tag, args.min_studio)
    except (ManifestError, OSError) as e:
        print("release_manifest: " + str(e), file=sys.stderr)
        return 1
    print("release_manifest: %s %s, %d bytes, sha256 %s"
          % (manifest["name"], manifest["version"], manifest["uf2"]["size"], manifest["uf2"]["sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
