#!/usr/bin/env python3
"""
Tests of the boot stage breadcrumb and the USB power guard (task 182, firmware 2.2.4 / 2.2.5):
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

    def test_hf_record_layout(self):
        self.assertEqual(run("hfpack 0 1 3", "hfpack F 0 80", "hfpack 3 2 3FF"),
                         ["C10C0403", "C10CF080", "C10C3BFF"])

    def test_hf_record_roundtrip_and_garbage(self):
        self.assertEqual(run("hfunpack C10C0403", "hfunpack C10CF080"), ["ok 0 1 003", "ok F 0 080"])
        for word in ("00000000", "FFFFFFFF", "D1A60403", "C10D0403"):
            self.assertEqual(run("hfunpack " + word), ["bad"], word)


class Wiring(unittest.TestCase):
    def test_version(self):
        self.assertIn('#define FW_VERSION "2.2.5"', MAIN)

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


RADIO = open(os.path.join(SRC, "radio.c"), encoding="utf-8").read()


def radio_body(name):
    return re.search(r"^(?:static )?\w+ %s\(.*?^}" % name, RADIO, re.M | re.S).group(0)


class HfclkStart(unittest.TestCase):
    """The HF crystal start is bounded and goes through the Zephyr clock driver (2.2.5)."""

    def test_uses_zephyr_onoff_not_a_raw_spin(self):
        body = radio_body("radio_hfclk_start") + radio_body("hfclk_request_bounded")
        self.assertIn("z_nrf_clock_control_get_onoff(CLOCK_CONTROL_NRF_SUBSYS_HF)", body)
        self.assertIn("onoff_request", body)
        self.assertNotIn("TASKS_HFCLKSTART", RADIO)

    def test_every_wait_is_bounded(self):
        req = radio_body("hfclk_request_bounded")
        self.assertIn("HFCLK_REQUEST_WAIT_MS", req)
        self.assertNotRegex(req, r"while \(err == -EAGAIN\)")
        self.assertIn("HFCLK_STOP_WAIT_MS", radio_body("hfclk_force_stopped"))
        self.assertIn("RADIO_DISABLE_SPIN_MAX", radio_body("radio_disable_and_wait"))
        self.assertNotIn("while (NRF_RADIO->EVENTS_DISABLED == 0)", RADIO)

    def test_retry_then_give_up(self):
        body = radio_body("radio_hfclk_start")
        self.assertIn("HFCLK_ATTEMPTS", body)
        self.assertIn("onoff_cancel_or_release", body)
        self.assertIn("HF_OUTCOME_FAILED", body)
        # the pending record is written before the first request: a hang leaves it behind
        self.assertLess(body.index("HF_OUTCOME_PENDING"), body.index("hfclk_request_bounded"))

    def test_start_up_failures_reboot_instead_of_looping(self):
        body = re.search(r"^int main\(void\)\n\{.*?^}", MAIN, re.M | re.S).group(0)
        self.assertEqual(body.count("fail_and_reboot("), 2)
        self.assertNotIn("for (;;) {\n\t\t\tgpio_pin_toggle_dt", body)
        self.assertIn("sys_reboot(SYS_REBOOT_COLD)", body_of("fail_and_reboot"))

    def test_info_reports_the_hf_record(self):
        body = body_of("print_info")
        self.assertLess(body.index('" kicks="'), body.index('" hf="'))
        self.assertLess(body.index('" hf="'), body.index('" prev_hf="'))
        self.assertIn("boot_prev_hf = hf_diag_word", body_of("capture_boot_state"))
