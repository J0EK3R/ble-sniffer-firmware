#!/usr/bin/env python3
"""
Tests of the boot stage breadcrumb and the USB power guard (task 182, firmware 2.2.4):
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
    return out.stdout.strip().splitlines()


def body_of(name):
    """Body of the static function `name` in main.c."""
    return re.search(r"^static \w+ %s\(.*?^}" % name, MAIN, re.M | re.S).group(0)


@unittest.skipIf(DRIVER is None, "no C compiler")
class Logic(unittest.TestCase):
    def test_pack_layout(self):
        self.assertEqual(run("pack 0", "pack 7", "pack 8"), ["D1A600FF", "D1A607F8", "D1A608F7"])

    def test_unpack_roundtrip(self):
        for stage in range(0, 9):
            word = run("pack %x" % stage)[0]
            self.assertEqual(run("unpack " + word), ["ok %02X" % stage])

    def test_unpack_rejects_garbage(self):
        # power-on RAM, a wrong magic, a wrong complement
        for word in ("00000000", "FFFFFFFF", "12345678", "D1A60700", "D1A507F8", "D1A707F8"):
            self.assertEqual(run("unpack " + word), ["bad 00"], word)

    def test_stage_advance_is_monotonic(self):
        self.assertEqual(run("adv 01 02", "adv 05 03", "adv 07 06", "adv 08 07", "adv 00 08"),
                         ["02", "05", "07", "08", "08"])


class Wiring(unittest.TestCase):
    def test_version(self):
        self.assertIn('#define FW_VERSION "2.2.4"', MAIN)

    def test_gpregret2_is_not_used(self):
        # a pin reset clears it (measured with 2.2.3): the breadcrumb lives in RAM
        self.assertNotIn("gpregret_set(NRF_POWER, 1", MAIN)
        self.assertNotIn("gpregret_get(NRF_POWER, 1", MAIN)
        self.assertNotIn("sys_reboot(SYS_REBOOT_COLD)", body_of("capture_boot_state"))

    def test_breadcrumb_is_noinit_and_below_the_bootloader_ram(self):
        self.assertRegex(MAIN, r"static uint32_t boot_diag_word __noinit;")
        self.assertRegex(MAIN, r"static uint32_t boot_diag_reset __noinit;")
        self.assertIn("#define BOOT_DIAG_RAM_LIMIT 0x20007F7Cu", MAIN)
        body = body_of("stage_advance")
        self.assertIn("diag_usable()", body)

    def test_resetreas_cleared_after_read(self):
        body = body_of("capture_boot_state")
        self.assertLess(body.index("nrf_power_resetreas_get"), body.index("nrf_power_resetreas_clear"))
        # the previous breadcrumb is read before it is restarted
        self.assertLess(body.index("boot_diag_unpack"), body.index("boot_diag_pack(BOOT_STAGE_MAIN_START)"))

    def test_stage_order_in_main(self):
        body = re.search(r"^int main\(void\)\n\{.*?^}", MAIN, re.M | re.S).group(0)
        order = ["capture_boot_state()", "BOOT_STAGE_LED_INIT", "radio_hfclk_start", "BOOT_STAGE_HFXO",
                 "BOOT_STAGE_USB_ENABLING", "usb_enable(usb_status_cb)", "BOOT_STAGE_USB_ENABLED",
                 "BOOT_STAGE_MAIN_LOOP", "usb_power_guard()"]
        pos = [body.index(x) for x in order]
        self.assertEqual(pos, sorted(pos))
        cb = body_of("usb_status_cb")
        self.assertIn("BOOT_STAGE_USB_POWERED", cb)
        self.assertIn("BOOT_STAGE_USB_CONFIGURED", cb)

    def test_info_tokens(self):
        body = body_of("print_info")
        self.assertEqual(body.count('" mode=ble caps=ble,uf2boot"'), 1)
        tokens = ('" reset="', '" gpregret="', '" prev_stage="', '" prev_reset="', '" usbreg="', '" kicks="')
        positions = [body.index(x) for x in tokens]
        self.assertEqual(positions, sorted(positions))

    def test_power_guard_generates_the_event_only_with_power(self):
        body = body_of("usb_power_guard")
        # bounded, needs VBUS and a ready regulator, sets the event flag by hand, stops once powered
        self.assertIn("usb_host_seen", body)
        self.assertIn("tries >= USB_POWER_TRIES_MAX", body)
        self.assertIn("NRF_POWER->EVENTS_USBPWRRDY = 1", body)
        self.assertLess(body.index("nrf_power_usbregstatus_vbusdet_get"),
                        body.index("NRF_POWER->EVENTS_USBPWRRDY = 1"))
        self.assertLess(body.index("nrf_power_usbregstatus_outrdy_get"),
                        body.index("NRF_POWER->EVENTS_USBPWRRDY = 1"))
        self.assertIn("usb_kicks++", body)


if __name__ == "__main__":
    unittest.main()
