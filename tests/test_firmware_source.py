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
        self.assertEqual(len(uses), 1)
        self.assertIn("nrf_power_gpregret_set", function_body("enter_uf2_bootloader"))

    def test_reset_sequence(self):
        body = function_body("enter_uf2_bootloader")
        order = ["backend_stop()", "nrf_power_gpregret_set(NRF_POWER, 0, DFU_MAGIC_UF2_RESET)",
                 "usb_disable()", "sys_reboot(SYS_REBOOT_COLD)"]
        positions = [body.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))

    def test_gpregret_never_read(self):
        self.assertNotIn("gpregret_get", MAIN)

    def test_reboot_enabled(self):
        self.assertRegex(read("firmware", "prj.conf"), r"(?m)^CONFIG_REBOOT=y$")


class Docs(unittest.TestCase):
    def test_command_table_row(self):
        self.assertRegex(read("README.md"), r"(?m)^\| `bootloader uf2` \|")

    def test_header_comment(self):
        self.assertIn("bootloader uf2       answer OK", MAIN)


if __name__ == "__main__":
    unittest.main()
