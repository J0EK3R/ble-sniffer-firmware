#!/usr/bin/env python3
"""
Tests of tools/release_manifest.py with synthetic UF2 files and with the real prebuilt image:
manifest fields and key order, hashes, flash range taken from the file, tag check and every
reason that must stop a release.
"""

import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import release_manifest as rm  # noqa: E402

MAIN_C = os.path.join(ROOT, "firmware", "src", "main.c")
PREBUILT = os.path.join(ROOT, "firmware", "prebuilt", "xn297l_sniffer_nrf52840_mdk_usb_dongle.uf2")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
TOP_KEYS = ["schema", "name", "version", "tag", "board", "bootloader", "caps", "uf2",
            "min_studio", "commit", "built_with"]
UF2_KEYS = ["file", "size", "sha256", "family_id", "flash_start", "flash_end", "blocks"]


def make_uf2(addrs, family=rm.FAMILY_ID, flags=rm.FLAG_FAMILY_ID, size=256, total=None):
    """Build a UF2 image with one block per address (payload filled with the block number)."""
    total = len(addrs) if total is None else total
    out = b""
    for n, addr in enumerate(addrs):
        head = struct.pack("<8I", rm.MAGIC_START0, rm.MAGIC_START1, flags, addr, size, n, total, family)
        out += head + bytes([n & 0xFF]) * 476 + struct.pack("<I", rm.MAGIC_END)
    return out


def contiguous(count, start=0x1000):
    """Addresses of count consecutive 256 byte blocks."""
    return [start + 256 * i for i in range(count)]


class Env(unittest.TestCase):
    """Temporary directory with a fake main.c and helpers to run the generator."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def main_c(self, version="2.2.0", line=None):
        path = os.path.join(self.dir, "main.c")
        with open(path, "w") as f:
            f.write(line if line is not None else '#define FW_VERSION "%s"\n' % version)
        return path

    def uf2(self, data):
        path = os.path.join(self.dir, "in.uf2")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def run_release(self, data, **kw):
        out = os.path.join(self.dir, "out")
        main = kw.pop("main", None) or self.main_c()
        manifest = rm.write_release(main, self.uf2(data), out, kw.pop("commit", COMMIT), **kw)
        return manifest, out


class ManifestContent(Env):
    def test_fields_and_order(self):
        data = make_uf2(contiguous(4))
        manifest, out = self.run_release(data, tag="v2.2.0")
        with open(os.path.join(out, "manifest.json")) as f:
            parsed = json.loads(f.read(), object_pairs_hook=list)
        self.assertEqual([k for k, _ in parsed], TOP_KEYS)
        uf2 = dict(parsed)["uf2"]
        self.assertEqual([k for k, _ in uf2], UF2_KEYS)
        self.assertEqual(manifest["uf2"], {
            "file": "ble-sniffer-firmware-2.2.0-nrf52840_mdk_usb_dongle.uf2",
            "size": 2048, "sha256": hashlib.sha256(data).hexdigest(),
            "family_id": "0xADA52840", "flash_start": "0x1000", "flash_end": "0x1400", "blocks": 4})
        self.assertEqual(manifest["version"], "2.2.0")
        self.assertEqual(manifest["tag"], "v2.2.0")
        self.assertEqual(manifest["board"], "nrf52840_mdk_usb_dongle")
        self.assertEqual(manifest["caps"], ["ble", "uf2boot"])
        self.assertEqual(manifest["bootloader"], {
            "model": "nRF52840 MDK USB Dongle", "board_id": "nRF52840-Dongle-v1", "min_version": "0.2.13",
            "accepted": [{"model": "Makerdiary nRF52840 MDK USB Dongle", "board_id": "nRF52840-MDK-USB-DONGLE"}]})
        self.assertEqual(manifest["min_studio"], "0.5.2")
        self.assertEqual(manifest["commit"], COMMIT)
        self.assertEqual(manifest["built_with"], {"zephyr": "3.7.0", "sdk": "0.16.8"})

    def test_bootloader_key_order_and_primary_is_0_2_13(self):
        manifest, _ = self.run_release(make_uf2(contiguous(1)))
        self.assertEqual(list(manifest["bootloader"]), ["model", "board_id", "min_version", "accepted"])
        self.assertEqual(manifest["bootloader"]["board_id"], "nRF52840-Dongle-v1")

    def test_accepted_identities_are_complete_and_not_shared(self):
        manifest, _ = self.run_release(make_uf2(contiguous(1)))
        for entry in manifest["bootloader"]["accepted"]:
            self.assertEqual(list(entry), ["model", "board_id"])
            self.assertTrue(entry["model"] and entry["board_id"])
        manifest["bootloader"]["accepted"].clear()      # must not change the module constant
        self.assertEqual(len(rm.BOOTLOADER["accepted"]), 1)

    def test_file_ends_with_newline_and_uses_two_space_indent(self):
        _, out = self.run_release(make_uf2(contiguous(1)))
        with open(os.path.join(out, "manifest.json"), "rb") as f:
            raw = f.read()
        self.assertTrue(raw.endswith(b"}\n"))
        self.assertIn(b'\n  "schema": 1,', raw)

    def test_range_comes_from_the_file(self):
        manifest, _ = self.run_release(make_uf2([0x2000, 0x2100, 0x2200]))
        self.assertEqual((manifest["uf2"]["flash_start"], manifest["uf2"]["flash_end"]), ("0x2000", "0x2300"))

    def test_size_is_512_times_blocks(self):
        manifest, _ = self.run_release(make_uf2(contiguous(7)))
        self.assertEqual(manifest["uf2"]["size"], 512 * manifest["uf2"]["blocks"])

    def test_min_studio_parameter(self):
        manifest, _ = self.run_release(make_uf2(contiguous(1)), min_studio="0.6.0")
        self.assertEqual(manifest["min_studio"], "0.6.0")

    def test_assets_and_sums(self):
        data = make_uf2(contiguous(3))
        manifest, out = self.run_release(data)
        name = manifest["uf2"]["file"]
        self.assertEqual(sorted(os.listdir(out)), sorted([name, "manifest.json", "SHA256SUMS"]))
        self.assertNotRegex(name, r"[/\\]|\.\.")
        with open(os.path.join(out, name), "rb") as f:
            self.assertEqual(f.read(), data)
        with open(os.path.join(out, "SHA256SUMS")) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            digest, fname = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line).groups()
            with open(os.path.join(out, fname), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest)
        self.assertEqual(lines[0].split()[1], name)
        self.assertEqual(lines[1].split()[1], "manifest.json")


class Tag(Env):
    def test_match(self):
        self.run_release(make_uf2(contiguous(1)), tag="v2.2.0")

    def test_no_tag_is_allowed(self):
        manifest, _ = self.run_release(make_uf2(contiguous(1)))
        self.assertEqual(manifest["tag"], "v2.2.0")

    def test_mismatch(self):
        with self.assertRaisesRegex(rm.ManifestError, "does not match"):
            self.run_release(make_uf2(contiguous(1)), tag="v2.1.0")

    def test_without_v(self):
        with self.assertRaises(rm.ManifestError):
            self.run_release(make_uf2(contiguous(1)), tag="2.2.0")

    def test_suffix_rejected(self):
        for tag in ("v2.2.0-rc1", "v2.2", "v2.2.0.1", "refs/tags/v2.2.0"):
            with self.assertRaises(rm.ManifestError, msg=tag):
                self.run_release(make_uf2(contiguous(1)), tag=tag)

    def test_version_with_suffix_in_source_rejected(self):
        with self.assertRaisesRegex(rm.ManifestError, "FW_VERSION"):
            self.run_release(make_uf2(contiguous(1)), main=self.main_c(line='#define FW_VERSION "2.2.0-rc1"\n'))

    def test_missing_version(self):
        with self.assertRaisesRegex(rm.ManifestError, "FW_VERSION"):
            self.run_release(make_uf2(contiguous(1)), main=self.main_c(line="int x;\n"))


class Rejections(Env):
    def assertRejected(self, data, pattern):
        with self.assertRaisesRegex(rm.ManifestError, pattern):
            self.run_release(data)

    def test_truncated(self):
        self.assertRejected(make_uf2(contiguous(2))[:-1], "multiple of 512")

    def test_empty(self):
        self.assertRejected(b"", "multiple of 512")

    def test_bad_magic(self):
        data = bytearray(make_uf2(contiguous(2)))
        data[512] ^= 0xFF
        self.assertRejected(bytes(data), "magic")

    def test_bad_end_magic(self):
        data = bytearray(make_uf2(contiguous(1)))
        data[-1] ^= 0xFF
        self.assertRejected(bytes(data), "magic")

    def test_wrong_family(self):
        self.assertRejected(make_uf2(contiguous(1), family=0xADA52840 + 1), "family id")

    def test_family_flag_missing(self):
        self.assertRejected(make_uf2(contiguous(1), flags=0), "family id")

    def test_mixed_family(self):
        data = make_uf2(contiguous(2))
        other = make_uf2(contiguous(2), family=0x1234)
        self.assertRejected(data[:512] + other[512:], "family id")

    def test_numbering_gap(self):
        data = make_uf2(contiguous(3))
        self.assertRejected(data[:512] + data[1024:], "numbering")

    def test_block_count_field_wrong(self):
        self.assertRejected(make_uf2(contiguous(2), total=3), "numbering")

    def test_below_mbr(self):
        self.assertRejected(make_uf2([0x0F00, 0x1000]), "outside")

    def test_above_application_area(self):
        self.assertRejected(make_uf2([0xAC000, 0xAD000]), "outside")

    def test_last_allowed_block(self):
        manifest, _ = self.run_release(make_uf2([0xACF00]))
        self.assertEqual(manifest["uf2"]["flash_end"], "0xAD000")

    def test_payload_too_large(self):
        self.assertRejected(make_uf2(contiguous(1), size=257), "payload")

    def test_unaligned_address(self):
        self.assertRejected(make_uf2([0x1010]), "payload")

    def test_bad_commit(self):
        with self.assertRaisesRegex(rm.ManifestError, "commit"):
            self.run_release(make_uf2(contiguous(1)), commit="abc")

    def test_bad_min_studio(self):
        with self.assertRaisesRegex(rm.ManifestError, "min-studio"):
            self.run_release(make_uf2(contiguous(1)), min_studio="latest")

    def test_cli_returns_1_on_error(self):
        code = rm.main(["--main", self.main_c(), "--uf2", self.uf2(b"x"), "--out-dir",
                        os.path.join(self.dir, "o"), "--commit", COMMIT])
        self.assertEqual(code, 1)


class RealImage(Env):
    """The committed prebuilt image must be releasable and match the source."""

    def test_prebuilt_manifest(self):
        with open(PREBUILT, "rb") as f:
            data = f.read()
        manifest, _ = self.run_release(data, main=MAIN_C)
        self.assertEqual(manifest["uf2"]["flash_start"], "0x1000")
        self.assertEqual(manifest["uf2"]["family_id"], "0xADA52840")
        self.assertEqual(manifest["uf2"]["size"], len(data))
        self.assertEqual(manifest["version"], rm.read_version(MAIN_C))
        self.assertLessEqual(int(manifest["uf2"]["flash_end"], 16), rm.FLASH_MAX)

    def test_family_id_matches_prj_conf(self):
        with open(os.path.join(ROOT, "firmware", "prj.conf")) as f:
            conf = f.read()
        self.assertIn('CONFIG_BUILD_OUTPUT_UF2_FAMILY_ID="0x%08X"' % rm.FAMILY_ID, conf)


if __name__ == "__main__":
    unittest.main()
