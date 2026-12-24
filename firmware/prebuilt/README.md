# XN297L sniffer – Prebuilt firmware

Ready-to-flash firmware **2.2.5** (XN297L sniffer + BLE sniffer with connection following + serial command `bootloader uf2`, 99328 bytes), built from [../](../README.md) (Zephyr 3.7.0, SDK 0.16.8).
Releases with a manifest and checksums: [GitHub releases](https://github.com/J0EK3R/ble-sniffer-firmware/releases) (the release asset is this build under the name `ble-sniffer-firmware-<version>-nrf52840_mdk_usb_dongle.uf2`).
Version 2.2.4 (98304 bytes), 2.2.3 (97792 bytes), 2.2.2 (97280 bytes), 2.2.0 / 2.2.1 (96768 bytes), 2.1.0 (95232 bytes), 2.0.0 (BLE advertising scan only, 86016 bytes) and 1.1.0 (XN297L only, 80896 bytes) are available in the git history.

| File | Content |
|---|---|
| `xn297l_sniffer_nrf52840_mdk_usb_dongle.uf2` | UF2 image for the nRF52840 MDK USB Dongle, application at `0x1000` (same start address as the nRF Sniffer for Bluetooth LE) |

To flash: with the dongle plugged in, press the button once (drive **UF2BOOT** appears; with firmware 2.2.0 running the serial command `bootloader uf2` does the same) and copy the `.uf2`
file onto the drive. Details: [../../README.md](../../README.md#21-flashing-uf2-bootloader).
[ble-sniffer-studio](../../README.md#updating-the-firmware) downloads, verifies and flashes a release from its settings page.
