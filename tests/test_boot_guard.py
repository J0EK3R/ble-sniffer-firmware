#!/usr/bin/env python3
"""
Tests of the boot stage markers and the one-shot self-reset (task 182, firmware 2.2.3):
the pure logic of firmware/src/boot_guard.h is compiled on the host, the wiring in main.c
is pinned at source level.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "firmware", "src")
MAIN = open(os.path.join(SRC, "main.c"), encoding="utf-8").read()


def build_driver():
    """Compile the driver; None without a C compiler."""
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        return None
    exe = os.path.join(tempfile.mkdtemp(prefix="boot_guard_"), "driver")
    subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", SRC,
                    os.path.join(HERE, "c", "boot_guard_driver.c"), "-o", exe], check=True)
    return exe


DRIVER = build_driver()


def run(*lines):
    out = subprocess.run([DRIVER], input="\n".join(lines) + "\n", capture_output=True,
                         text=True, check=True)
    return out.stdout.split()


@unittest.skipIf(DRIVER is None, "no C compiler")
class Logic(unittest.TestCase):
    def test_soft_reset_without_marker_resets(self):
        # SREQ (bit 2), nothing (0, power-on or cleared by the bootloader), LOCKUP (bit 3)
        self.assertEqual(run("reas 4 0", "reas 0 0", "reas 8 0", "reas 4 3"), ["reset=1"] * 4)

    def test_fresh_causes_do_not_reset(self):
        for bit in (0, 1, 16, 17, 18, 19, 20):
            self.assertEqual(run("reas %x 0" % (1 << bit)), ["reset=0"], bit)
        self.assertEqual(run("reas 5 0"), ["reset=0"])       # pin reset together with SREQ

    def test_marker_blocks_every_reason(self):
        for reas in (0, 4, 8, 1, 2):
            self.assertEqual(run("reas %x 81" % reas), ["reset=0"], reas)
            self.assertEqual(run("reas %x 87" % reas), ["reset=0"], reas)

    def test_cannot_loop(self):
        # after the self-reset the register holds the marker value: the next boot never resets again
        marker = run("marker")[0]
        self.assertEqual(marker, "81")
        self.assertEqual(run("reas 4 %s" % marker, "reas 0 %s" % marker), ["reset=0"] * 2)

    def test_stage_advance_is_monotonic_and_keeps_marker(self):
        self.assertEqual(run("adv 01 02", "adv 05 03", "adv 07 06", "adv 81 03", "adv 00 07"),
                         ["02", "05", "07", "83", "07"])


class Wiring(unittest.TestCase):
    def test_version(self):
        self.assertIn('#define FW_VERSION "2.2.3"', MAIN)

    def test_gpregret2_and_gpregret_not_mixed(self):
        # the bootloader magic register (index 0) is only written with the UF2 magic and 0
        sets0 = re.findall(r"nrf_power_gpregret_set\(NRF_POWER, 0, ([^)]*)\)", MAIN)
        self.assertEqual(sorted(sets0), ["0", "DFU_MAGIC_UF2_RESET"])
        sets1 = re.findall(r"nrf_power_gpregret_set\(NRF_POWER, 1,", MAIN)
        self.assertEqual(len(sets1), 2)      # stage_set + stage_advance only

    def test_resetreas_cleared_after_read(self):
        body = re.search(r"^static bool capture_boot_state\(void\).*?^}", MAIN, re.M | re.S).group(0)
        self.assertLess(body.index("nrf_power_resetreas_get"), body.index("nrf_power_resetreas_clear"))
        self.assertLess(body.index("boot_prev_stage = reg"), body.index("stage_set(BOOT_STAGE_MAIN_START)"))

    def test_self_reset_is_first_thing_in_main(self):
        body = re.search(r"^int main\(void\)\n\{.*?^}", MAIN, re.M | re.S).group(0)
        reset = body.index("sys_reboot(SYS_REBOOT_COLD)")
        self.assertIn("stage_set(boot_marker_value())", body[:reset])
        self.assertLess(reset, body.index("gpio_pin_configure_dt"))
        self.assertLess(reset, body.index("radio_hfclk_start"))
        self.assertLess(reset, body.index("usb_enable"))

    def test_stage_order_in_main(self):
        body = re.search(r"^int main\(void\)\n\{.*?^}", MAIN, re.M | re.S).group(0)
        order = ["capture_boot_state()", "BOOT_STAGE_LED_INIT", "radio_hfclk_start", "BOOT_STAGE_HFXO",
                 "BOOT_STAGE_USB_ENABLING", "usb_enable(usb_status_cb)", "BOOT_STAGE_USB_ENABLED",
                 "BOOT_STAGE_MAIN_LOOP"]
        pos = [body.index(x) for x in order]
        self.assertEqual(pos, sorted(pos))
        self.assertIn("BOOT_STAGE_USB_CONFIGURED", MAIN.split("static void usb_status_cb")[1][:600])

    def test_info_tokens(self):
        body = re.search(r"^static void print_info\(void\).*?^}", MAIN, re.M | re.S).group(0)
        self.assertEqual(body.count('" mode=ble caps=ble,uf2boot"'), 1)
        positions = [body.index(x) for x in ('" reset="', '" gpregret="', '" prev_stage="', '" prev_reset="')]
        self.assertEqual(positions, sorted(positions))


if __name__ == "__main__":
    unittest.main()
