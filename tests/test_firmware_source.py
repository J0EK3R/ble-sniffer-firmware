#!/usr/bin/env python3
"""
Source level checks of firmware/src/main.c and the docs. The Zephyr code cannot be compiled
on the host, so these tests pin the parts the host side relies on: the version format, the
caps announcement, the help text and the guards of the `bootloader uf2` command.
"""

import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


MAIN = read("firmware", "src", "main.c")
VERSION = re.search(r'#define FW_VERSION "([^"]*)"', MAIN).group(1)


def function_body(name):
    """Text of the C function `name` (from its signature to the closing brace in column 0)."""
    match = re.search(r"^static void %s\(.*?^}" % name, MAIN, re.M | re.S)
    assert match, name
    return match.group(0)


class Version(unittest.TestCase):
    def test_plain_version(self):
        self.assertRegex(VERSION, r"^\d+\.\d+\.\d+$")

    def test_docs_name_the_same_version(self):
        self.assertIn("**%s**" % VERSION, read("firmware", "prebuilt", "README.md"))
        self.assertIn(VERSION, read("README.md"))


class Caps(unittest.TestCase):
    def test_caps_in_both_modes(self):
        self.assertEqual(MAIN.count('" mode=ble caps=ble,uf2boot"'), 1)
        self.assertEqual(MAIN.count('" mode=xn297l caps=ble,uf2boot"'), 1)

    def test_no_other_caps_string(self):
        self.assertEqual(len(re.findall(r"caps=", MAIN.split("Responses (dongle")[1])), 2)


class BootloaderCommand(unittest.TestCase):
    def test_help_lists_the_command(self):
        help_text = re.search(r'"I commands:.*?\\n"\);', MAIN, re.S).group(0)
        self.assertIn("bootloader uf2", help_text)

    def test_dispatch(self):
        self.assertRegex(MAIN, r'strcmp\(cmd, "bootloader"\) == 0\) \{\s*handle_bootloader\(arg\);')

    def test_guards_in_order(self):
        body = function_body("handle_bootloader")
        arg = body.index('strcmp(arg, "uf2") != 0')
        running = body.index("if (running)")
        ok = body.index('out_str("OK\\n")')
        self.assertLess(arg, running)
        self.assertLess(running, ok)
        self.assertIn("E bootloader needs the argument uf2\\n", body)
        self.assertIn("E stop the receiver first\\n", body)
        self.assertLess(ok, body.index("enter_uf2_bootloader()"))

    def test_magic_only_in_bootloader_code(self):
        self.assertIn("#define DFU_MAGIC_UF2_RESET 0x57u", MAIN)
        self.assertEqual(len(re.findall(r"0x57", MAIN)), 2)   # the define and its comment
        uses = [m.start() for m in re.finditer(r"nrf_power_gpregret_set", MAIN)]
        self.assertEqual(len(uses), 2)    # the magic in the entry sequence, the clear (0) at boot
        self.assertIn("nrf_power_gpregret_set", function_body("enter_uf2_bootloader"))
        body = re.search(r"^static void capture_boot_state\(void\).*?^}", MAIN, re.M | re.S).group(0)
        self.assertIn("nrf_power_gpregret_set(NRF_POWER, 0, 0)", body)

    def test_reset_sequence(self):
        body = function_body("enter_uf2_bootloader")
        order = ["backend_stop()", "nrf_power_gpregret_set(NRF_POWER, 0, DFU_MAGIC_UF2_RESET)",
                 "usb_disable()", "sys_reboot(SYS_REBOOT_COLD)"]
        positions = [body.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))

    def test_gpregret_read_only_for_the_boot_diagnostic(self):
        # read once in capture_boot_state() (reported by info), never used for decisions;
        # GPREGRET2 (index 1) is not used at all since 2.2.4 (a pin reset clears it)
        self.assertEqual(len(re.findall(r"nrf_power_gpregret_get\(NRF_POWER, 0\)", MAIN)), 1)
        body = re.search(r"^static void capture_boot_state\(void\).*?^}", MAIN, re.M | re.S).group(0)
        self.assertIn("nrf_power_gpregret_get(NRF_POWER, 0)", body)

    def test_reboot_enabled(self):
        self.assertRegex(read("firmware", "prj.conf"), r"(?m)^CONFIG_REBOOT=y$")


class Docs(unittest.TestCase):
    def test_command_table_row(self):
        self.assertRegex(read("README.md"), r"(?m)^\| `bootloader uf2` \|")

    def test_header_comment(self):
        self.assertIn("bootloader uf2       answer OK", MAIN)


if __name__ == "__main__":
    unittest.main()


class BootState(unittest.TestCase):
    """Reset diagnostics, GPREGRET clearing and the USB re-attach guard (task 182)."""

    def test_capture_is_first_in_main(self):
        body = re.search(r"^int main\(void\)\n\{.*?^}", MAIN, re.M | re.S).group(0)
        self.assertLess(body.index("capture_boot_state()"), body.index("gpio_pin_configure_dt"))
        self.assertLess(body.index("capture_boot_state()"), body.index("radio_hfclk_start"))

    def test_capture_clears_gpregret_and_resetreas(self):
        body = re.search(r"^static void capture_boot_state\(void\).*?^}", MAIN, re.M | re.S).group(0)
        self.assertIn("nrf_power_resetreas_get", body)
        self.assertIn("nrf_power_gpregret_set(NRF_POWER, 0, 0)", body)
        self.assertIn("nrf_power_resetreas_clear", body)

    def test_info_reports_reset_and_gpregret(self):
        body = function_body("print_info")
        self.assertIn('" reset="', body)
        self.assertLess(body.index('" reset="'), body.index('" gpregret="'))
        self.assertLess(body.index('" bfollow="'), body.index('" reset="'))   # appended at the end

    def test_usb_guard_is_bounded_and_needs_vbus(self):
        body = function_body("usb_power_guard")
        self.assertIn("USB_POWER_TRIES_MAX", body)
        self.assertIn("nrf_power_usbregstatus_vbusdet_get", body)
        self.assertIn("nrf_power_usbregstatus_outrdy_get", body)
        self.assertIn("usb_enable(usb_status_cb)", MAIN)

    def test_only_the_entry_sequence_sets_the_magic(self):
        self.assertEqual(MAIN.count("DFU_MAGIC_UF2_RESET)"), 1)
