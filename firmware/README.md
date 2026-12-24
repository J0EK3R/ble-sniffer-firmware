# XN297L sniffer – Firmware

Zephyr application for the **nRF52840 MDK USB Dongle** (makerdiary). It uses no Bluetooth stack:
the `RADIO` peripheral is programmed directly. Two receiver backends share one image, selected with
the serial command `mode`:

- `xn297l` (default after boot): raw GFSK receiver that synchronises on an XN297L sync word and
  reports the captured bytes as `P` lines.
- `ble`: Bluetooth LE sniffer (advertising channels 37/38/39, LE 1M, hardware whitening and CRC-24,
  every packet incl. bad CRC reported as `B` line). With a selected device (`bfollow`) it follows the
  device's connection (CSA #1/#2, connection / channel map updates, both directions). Extended
  advertising, 2M / Coded PHY and decryption follow in later releases.

Both report as text lines over USB CDC.
Usage, command set, flashing and building: [../README.md](../README.md).
Host software: [ble-sniffer-studio](../README.md#ble-sniffer-studio-recommended) or [Wireshark](../README.md#3-wireshark).

## Contents

| Path | Content |
|---|---|
| `CMakeLists.txt` | Zephyr build file (`west build -b nrf52840_mdk_usb_dongle firmware`) |
| `prj.conf` | Kconfig: USB CDC ACM, no Bluetooth stack, no logging/console on the data port, UF2 output |
| [boards/](boards/README.md) | devicetree overlay for the dongle (CDC ACM UART) |
| [src/](src/README.md) | C sources: command parser and main loop, buffered USB output, XN297L RADIO driver, BLE RADIO driver, hardware independent BLE logic (channel selection, PDU parsing, connection following) |
| [prebuilt/](prebuilt/README.md) | ready-to-flash `.uf2` built from this source |

## Build

```bash
# inside a west workspace (nRF Connect SDK or plain Zephyr), tested with Zephyr v3.7.0 / SDK 0.16.8
west build -b nrf52840_mdk_usb_dongle -p always path/to/ble-sniffer-firmware/firmware
# result: build/zephyr/zephyr.uf2
```

### Toolchain without root rights (Linux, x86_64)

One script installs everything into one folder, nothing is installed system-wide (Python 3.12 or newer,
`git`, `curl` and `tar` are needed; `cmake` and `dtc` are not needed on the system). The GitHub workflows
use the same script:

```bash
tools/setup-zephyr.sh "$HOME/zephyr-build"      # once (about 1.5 GB: Zephyr v3.7.0, SDK 0.16.8, venv)
. "$HOME/zephyr-build/env.sh"                   # every new shell
west build -b nrf52840_mdk_usb_dongle -p always -d build firmware
```

The script follows the manual procedure: venv with `west ninja pyelftools pyyaml packaging pykwalify colorama
canopen intelhex 'cmake<4'`, `west init --mr v3.7.0`, `west update --narrow -o=--depth=1 hal_nordic cmsis
picolibc`, SDK 0.16.8 minimal package + ARM toolchain + host tools (provides `dtc`).

`cmake` 4.x is too new for Zephyr 3.7 (hence `cmake<4`). The unchanged 1.1.0 sources built with this
setup are byte-identical to `prebuilt/xn297l_sniffer_nrf52840_mdk_usb_dongle.uf2`, i.e. the build is reproducible.

## Entering the UF2 bootloader from the application

Since 2.2.0 the command `bootloader uf2` (see [../README.md](../README.md#24-serial-protocol)) restarts the dongle into
its UF2 bootloader. Sequence in `enter_uf2_bootloader()` (`src/main.c`): answer `OK`, wait until the answer has left the
ring (at most 100 ms), stop the receiver, write `0x57` to `NRF_POWER->GPREGRET`, `usb_disable()`, `sys_reboot()`.
The command is refused unless the argument is `uf2` and the receiver is stopped. `CONFIG_REBOOT=y` is needed for
`sys_reboot()`.

### Return after a flash (2.2.2, task 182)

Measured on real hardware (UF2 bootloader 0.7.1, 2.2.1): after a flash that started with `bootloader uf2` the dongle
was absent from USB with a **steady red LED** until the reset button was pressed (then 2.2.1 ran at once); after
button entry it returned. Steady red is the application's normal "stopped" LED, set right after the GPIO setup in
`main()`: so the application runs, the bootloader is not involved (no `2886:F00F`), and what is missing is the dongle
appearing on the USB bus (or, less likely, the unbounded HFXO wait before `usb_enable()`). The sources of the
bootloader are not part of this repository and the code shows no difference in the application between the two
paths except `RESETREAS` (soft reset instead of pin reset) and `GPREGRET`; the exact trigger was therefore **not
proven**. 2.2.2 changes the following, all cheap and independent of the unknown cause:

- `capture_boot_state()` is the first call in `main()`: `RESETREAS` and `GPREGRET` are read into statics and `GPREGRET`
  is cleared (no stale magic can reach a later boot). `info` ends with `reset=<hex8> gpregret=<hex2>` so the next
  test shows which reset started the application.
- `usb_enable()` gets a status callback; `usb_watchdog()` in the main loop waits 3 s for a USB bus reset from the host
  and, if none came while VBUS is present, does `usb_disable()`, 200 ms, `usb_enable()` (at most 3 times). This repeats
  the driver's power handshake (USBDETECTED / USBPWRRDY, D+ pull-up) that a reset-button press otherwise provides.
  Without VBUS nothing happens.

Not changed: the entry sequence (it works; entering the bootloader succeeded every time). Fallbacks if the dongle still
does not return: bounded HFXO wait with a retry in `radio_hfclk_start()`, entry via the double-reset RAM magic.
Verification is on real hardware only (checklist in [../RELEASING.md](../RELEASING.md)).

### Boot stages and the one-shot self-reset (2.2.3, task 182)

2.2.2 did not cure the hang (it also happens after button entry; only a pin reset helps; the USB watchdog did not
help). 2.2.3 therefore adds a diagnostic and one more fix attempt (`src/boot_guard.h`, `capture_boot_state()`).

**Stage byte** in `NRF_POWER->GPREGRET2` (retained over all resets except power-on). Chosen instead of a `__noinit`
RAM word because the Adafruit bootloader keeps its double-reset magic in RAM and its stack/data may overwrite
anything; as far as known it uses only `GPREGRET` (DFU magics) of the two registers. This is from memory of the
bootloader sources, which are not in this repository; if it did write `GPREGRET2`, `prev_stage` would show
implausible values and the marker logic still cannot loop (see below).

| value | stage |
|---|---|
| `0` | nothing written (power-on, or older firmware) |
| `1` | `main()` entered, boot state captured |
| `2` | LED GPIOs configured |
| `3` | HFXO running |
| `4` | about to call `usb_enable()` |
| `5` | `usb_enable()` returned |
| `6` | main loop reached |
| `7` | USB configured by the host (everything worked) |
| bit 7 (`8x`) | one-shot self-reset marker (`81` = marker set, reset requested at stage 1) |

At start `RESETREAS` and the stage byte are saved, then `RESETREAS` is cleared (write 1). `info` ends with
`reset=<hex8> gpregret=<hex2> prev_stage=<hex2> prev_reset=<hex8>`: `prev_stage` is the byte the previous run left (a
hang shows its last stage; `06` after a normal idle run without a host, `07` with a host), `prev_reset` is the
`RESETREAS` that ended it (the same value as `reset=`, since it is cleared at every start). The `caps` token is unchanged.

**Self-reset.** If the marker is not set and `RESETREAS` has none of pin / watchdog / System-OFF wake / LPCOMP / debug /
NFC / VBUS (i.e. it is `0` or only soft reset / lockup: the reset a bootloader does after a flash), `main()` writes the
marker (`81`) and calls `sys_reboot()` before touching LEDs, clocks or USB. The reset passes through the bootloader
again and the application starts a second time. That boot sees the marker and goes on; the first write of the stage
byte (`1`) clears the marker. It cannot loop: the decision needs "marker not set", the marker is written before
the reset and cleared only by a boot that does not reset. A power-on (RESETREAS also `0`) costs one extra bootloader
pass; the reset button, the double-press entry and a replug with the host's VBUS are unaffected.

**Soft reset instead of a watchdog reset.** On the nRF52840 a watchdog reset and `SYSRESETREQ` reset the same
peripherals (everything except debug, the retained registers and RAM); the only peripheral-level difference to a pin
reset is the debug logic, which USB does not use. A WDT reset would therefore not be "closer" to a pin reset, and the
WDT cannot be stopped once started and keeps its configuration over the reset, which could re-reset the bootloader
in a loop. So the soft reset was chosen. What it can change: the second start comes from a clean bootloader pass
that was not preceded by the USB mass storage session, with RESETREAS and GPREGRET in the state of a normal boot.

**Bootloader 0.7.x without a SoftDevice (conclusion, not proven).** From memory of the Adafruit nRF52 bootloader
(sources not available offline): after the UF2 write `check_dfu_mode()`'s caller resets with `NVIC_SystemReset()`,
the next start finds a valid application at `0x1000` and `bootloader_app_start()` jumps to it through the MBR
(it re-points `SCB->VTOR`, sets up the MBR vector forward and, when a SoftDevice is present, calls `sd_softdevice_vector_table_base_set`;
without a SoftDevice it only forwards the vector table). Differences against a pin-reset start that the application can
see: RESETREAS (`SREQ` instead of `RESETPIN`) and no pending double-reset wait. 0.2.13 and 0.7.1 differ in the USB stack
(0.7.x: TinyUSB) and in what stays configured (clock, USB regulator events, `POWER` USBDETECTED/USBPWRRDY events that
the Zephyr nrfx USB driver waits for). The first flash over Nordic firmware (SoftDevice present) returned; later ones
(`SoftDevice: not found`) hang. The 2.2.3 stage bytes will show where the application stops; the next real-device
test decides between "reset cured it" and "hang is after `usb_enable()` (USB power events)".

### What was confirmed from sources (2026-12-23)

| Fact | Source |
|---|---|
| The bootloader the dongle reports (`UF2 Bootloader 0.2.13-42-g82464f9`, Model `nRF52840 MDK USB Dongle`, Board-ID `nRF52840-Dongle-v1`, Feb 3 2020) is built from commit `82464f9f6390724cc6c6e21cd285f8c799cdda6f` of [adafruit/Adafruit_nRF52_Bootloader](https://github.com/adafruit/Adafruit_nRF52_Bootloader) (commit date 2020-02-03; the board folder `src/boards/mdk_nrf52840_dongle` of that commit has the strings above) | `INFO_UF2.TXT` of the dongle ([bluetooth-protocols](https://github.com/J0EK3R/bluetooth-protocols/tree/main/Tools/nrf-sniffer-ble/firmware)), commit page |
| `#define DFU_MAGIC_UF2_RESET 0x57`; at start-up `dfu_start = ... \|\| NRF_POWER->GPREGRET == DFU_MAGIC_UF2_RESET \|\| ...`, then `if (dfu_start) NRF_POWER->GPREGRET = 0;` (so the magic is not sticky) and `usb_init()` + `bootloader_dfu_start()` run the USB mass storage (UF2) mode | `src/main.c` lines 105, 164-168 of that commit; unchanged in current `master` (`c5c0ae3`, `DFU_MAGIC_UF2_RESET`, `check_dfu_mode()`) and in [makerdiary/uf2-bootloader](https://github.com/makerdiary/uf2-bootloader) (`4d08cbb`, 2020-02-04, same lines) |
| The application area accepted by the UF2 writer is `0x1000 ... 0xAD000`; blocks need the family id `0xADA52840`, a payload of at most 256 bytes and a 256 byte aligned address; the file name is irrelevant; after the last block (`numWritten >= numBlocks`) the flash is flushed and the bootloader resets into the application | `src/usb/uf2/uf2cfg.h` (`USER_FLASH_START/END`, `UF2_FAMILY_ID`) and `ghostfat.c` of the commit |
| The bootloader itself sits at `0xE0000` (linker script, `UICR.BOOTLOADERADDR` is checked at start-up) | `src/linker/nrf52840_s140_v6.ld` of the commit |
| Zephyr does not touch `GPREGRET` on reboot: `sys_arch_reboot()` is `NVIC_SystemReset()` | Zephyr 3.7.0 `arch/arm/core/cortex_m/scb.c` |

Not confirmed from sources (the MBR is closed source): that the Nordic MBR leaves `GPREGRET` untouched on the reset
path, and that `GPREGRET` survives `NVIC_SystemReset` on the dongle. The nRF52840 product specification documents
`GPREGRET` as retained over a system reset, and the Adafruit bootloader family relies on exactly this for its own
applications, but **it was not tested on a real dongle**. The checklist is in [../RELEASING.md](../RELEASING.md).
If the magic were not honoured the dongle would simply restart into the application (nothing is damaged); the
fallback would be the double reset RAM magic `DFU_DBL_RESET_MAGIC 0x5A1AD5` at `0x20007F7C` (same source file), which
the commit also contains.

## Reproducibility

The build is reproducible: for 2.2.0 the same source built with different build directories, different source paths
and a toolchain freshly installed by `tools/setup-zephyr.sh` into another directory gives byte-identical UF2 files,
and the committed `prebuilt/*.uf2` is that build. The release workflow fails if its build differs from the
committed image (`ci.yml` only warns). Not checked: other host operating systems.
