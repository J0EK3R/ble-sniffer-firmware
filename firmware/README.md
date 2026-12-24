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

### Return after a flash (task 182)

Summary: with 2.2.5 the dongle returns by itself after a flash (about 6 s), but through the bounded fallback reboot; the
root cause of the failed first HF start after the bootloader jump is not understood (see "Test of 2.2.5" below).

**Symptom** (UF2 bootloader 0.7.1, firmware 2.2.1 to 2.2.4, measured on real hardware 2026-12-24): after a flash the
dongle stays off the USB bus (no `lsusb` entry, no `2886:F00F`) with a **steady red LED** (the application's
"stopped" LED, so the application runs) until the reset button is pressed; then the new image runs at once. It
happens after entry by `bootloader uf2` and after entry by double press alike; only the first flash over the Nordic
connectivity firmware (SoftDevice present) returned by itself. 2.2.2 (USB re-attach after 3 s) and 2.2.3 (soft reset
at start, stage bytes in `GPREGRET2`) did not help; 2.2.4 (USB power-ready guard) hung as well.

**Which sources.** The 0.7.1 bootloader of the dongle is a binary only: [makerdiary/nrf52840-mdk-usb-dongle](https://github.com/makerdiary/nrf52840-mdk-usb-dongle)
`firmware/uf2_bootloader/0.7.1/` (`...-0.7.1-nosd.hex`; its strings: `UF2 Bootloader 0.7.1 lib/nrfx (v2.0.0)
lib/tinyusb (0.12.0-145-g9775e7691) lib/uf2 (remotes/origin/configupdate-9-gadbb8c7)`, Board-ID
`nRF52840-MDK-USB-DONGLE`). It is built from [adafruit/Adafruit_nRF52_Bootloader](https://github.com/adafruit/Adafruit_nRF52_Bootloader)
(tag `0.7.0` = `6f86906`, tinyusb submodule `9775e76`, uf2 submodule `adbb8c7`); makerdiary's own repository
[makerdiary/uf2-bootloader](https://github.com/makerdiary/uf2-bootloader) stops at 0.2.x. The structure of `main()` was
checked in the 0.7.1 hex by disassembly (`arm-zephyr-eabi-objdump -D`): the same order of calls, `GPREGRET = 0` at
`0xF48B8`, the double-reset magic `0x5A1AD5` / `0x4EE5677E` and the variable at `0x20007F7C`. All line numbers below are
`Adafruit_nRF52_Bootloader` tag `0.7.0` (0.2.13 checked for comparison, tag `0.2.13`).

**What the bootloader does after the last UF2 block** (the earlier version of this README assumed a reset - wrong):

| Step | Source |
|---|---|
| The last write completes the transfer: `numWritten >= numBlocks` -> `bootloader_dfu_update_process(DFU_UPDATE_APP_COMPLETE)` saves the settings page, the status becomes `BOOTLOADER_COMPLETE`; `wait_for_events()` returns | `src/usb/msc_uf2.c:189-229`, `lib/sdk11/components/libraries/bootloader_dfu/bootloader.c:72`, `:137-143` |
| `check_dfu_mode()` calls `usb_teardown()` = simulated "USB removed" event: `USBPULLUP = 0`, `NVIC_DisableIRQ(USBD)`, `USBD->INTENCLR`, `USBD->ENABLE = 0`, `HFCLKSTOP` | `src/main.c:339`, `src/usb/usb.c:112-116`, tinyusb `src/portable/nordic/nrf5x/dcd_nrf5x.c:1072-1092` |
| `board_teardown()`: SysTick off, LED PWM off, RTC1 stopped, `LFCLKSTOP`, all pins back to default | `src/main.c:201`, `src/boards/boards.c:132-162` |
| **No reset.** `bootloader_app_is_valid()` -> `bootloader_app_start()`: `NVIC->ICER/ICPR` cleared, no SoftDevice: `SD_MBR_COMMAND_IRQ_FORWARD_ADDRESS_SET(0x1000)` (fallback: `*(0x20000000) = 0x1000`), then `bootloader_util_app_start()` loads MSP and the reset vector of the application and branches to it (the `NVIC_SystemReset()` at `main.c:230` is only reached without a valid application) | `src/main.c:222-230`, `bootloader.c:357-402`, `bootloader_util.c:69-107` |
| `GPREGRET` is cleared if the bootloader was entered by a magic or double reset (`main.c:255`); `*dbl_reset_mem = 0` before the jump (`main.c:224`). `GPREGRET2`, `RESETREAS` and the POWER / CLOCK / USBD registers are **not** touched (the 0.7.1 binary has no store with offset `0x520` from the POWER base; the three `0x520` stores in it belong to the PWM / SPI base addresses) | `src/main.c:224, 255`, `src/boards/boards.c` |
| RAM written by the bootloader: `0x20007F7C` (double-reset magic), its own data from `0x20008000` (linker `RAM`), the stack down from `0x20040000`, the MBR vector forward word at `0x20000000`. `0x20000008 ... 0x20007F7B` is never written | `linker/nrf52840.ld:28-35`, `main.c:397` |
| 0.2.13 is the same flow with a SoftDevice (`sd_softdevice_disable()` before the jump); its `usb_teardown()` additionally disables the three USB power events of the SoftDevice | tag `0.2.13`, `src/main.c:222-263`, `src/usb/usb.c:120-141` |

**The USB power events.** `usb_init()` of the bootloader (no SoftDevice running) registers its own POWER handler and
enables `USBDETECTED | USBREMOVED | USBPWRRDY` (`src/usb/usb.c:83-101`, `nrfx_power_usbevt_enable()`). The nrfx handler
reads **and clears** each event before calling it (`nrfx_power_irq_handler()`, `drivers/src/nrfx_power.c`). So when the
application starts, the events are gone, the regulator is ready (`USBREGSTATUS` = `VBUSDETECT | OUTPUTRDY`) and the
`INTEN` bits are still set. After a pin reset the events are generated by the hardware again and stay latched in the
registers until the application enables the interrupt. The Zephyr 3.7 driver (`drivers/usb/device/usb_dc_nrfx.c`)
knows this case only half: `usb_dc_attach()` (line 1298-1307) synthesises `USBDETECTED` ("target application will not
receive this event"), which only enables the peripheral and requests the HFXO (`case USBD_ATTACHED`, line 676); the
step that starts the peripheral, enables the endpoints and **turns on the D+ pull-up** is `case USBD_POWERED`
(line 689), triggered only by the `USBPWRRDY` event (line 516). It never arrives, `usb_enable()` returns without an
error, the pull-up stays off and the host sees nothing: exactly "red LED, no USB device, cured by a pin reset".
This is derived from the sources and fits every observation, but it is **not yet confirmed on hardware** (the test of
2.2.4 decides; `usbreg=` / `kicks=` in `info` show it). Likewise inferred: the first flash over Nordic firmware
returned because there a SoftDevice is present and `bootloader_app_start()` runs the MBR / SoftDevice start-up and
`sd_softdevice_disable()` first (`main.c:213-221`), which resets the POWER state again.

**Why the earlier attempts failed.** 2.2.2's `usb_disable()`/`usb_enable()` repeats `DETECTED` only, the regulator
stays ready, again no `USBPWRRDY`. 2.2.3's soft reset assumed the bootloader had reset before the jump (it did not) and,
and a system reset keeps the USB regulator running, so it probably does not regenerate the event either (not measured
separately: the hang was also seen with it active). The stage bytes in `GPREGRET2` were lost because a pin reset clears `GPREGRET2` (`prev_stage`
read `00` after a normal run + reset button, the bootloader binary never writes `POWER+0x520`).

**Fix (2.2.4).** `usb_power_guard()` in the main loop: if the driver has not reported `USB_DC_CONNECTED` 150 ms after
`usb_enable()` and `USBREGSTATUS` shows VBUS and a ready regulator, it sets `NRF_POWER->EVENTS_USBPWRRDY = 1` by
hand. The driver's POWER interrupt is already enabled by `usb_enable()`, its handler turns the event into
`USBD_POWERED` exactly like the hardware event after a pin reset (the `ATTACHED` event synthesised by `usb_dc_attach()`
is queued before it). Bounded to 6 attempts 150 ms apart; every third attempt also repeats `usb_disable()` /
`usb_enable()`. Without VBUS (battery) or while the regulator is not ready nothing is done; after a normal start the
driver reports `USB_DC_CONNECTED` within a few ms and the guard never fires (`kicks=0`).

**Measured cause (2.2.4 on hardware, 2026-12-24).** After a command-entered flash, `info` after the reset button read
`prev_stage=02 prev_reset=00000004 usbreg=01 kicks=0`: the hung run stopped after stage 2 (LED GPIOs configured) and
before stage 3 (HFXO running). **The hang is the start of the HF crystal in `main()`, not USB** (`kicks=0` and
`usbreg=01` only say that the USB code was never reached). The USB "power ready" analysis above is therefore not the
cause of the symptom; the 2.2.4 guard stays as a harmless safeguard.

What the bootloader leaves (`usb_teardown()` stops the HFCLK, `board_teardown()` stops the LFCLK, no reset, see the
table above) does not by itself explain the hang; the Zephyr 3.7 clock driver (`clock_control_nrf.c` on top of
`nrfx_clock`) completes a request only from the `HFCLKSTARTED` event interrupt and clears that event itself, so a
raw `TASKS_HFCLKSTART` plus a spin on the event would race with it; the application already used the driver's onoff
manager (`z_nrf_clock_control_get_onoff(CLOCK_CONTROL_NRF_SUBSYS_HF)`) but waited for it **without a bound**. Which of
the possible states (oscillator left running so that no new `STARTED` event is raised, stale event, `POWER_CLOCK`
interrupt not delivered) is the real one cannot be decided from the sources; 2.2.5 handles all of them and records
which one it met (`hf=`).

**Fix (2.2.5).** `radio_hfclk_start()` is bounded everywhere:

1. at entry the oscillator is stopped if it runs and a stale `HFCLKSTARTED` event is cleared (`HFCLKSTOP`, waits at
   most 5 ms for `HFCLKSTAT.STATE` to drop), so that the driver's own start always produces a fresh event;
2. the request goes through the Zephyr onoff manager and is awaited for at most 300 ms (poll with `k_msleep(1)`);
3. on a timeout with the crystal running (`HFCLKSTAT.STATE`) the `POWER_CLOCK` interrupt is enabled and set pending
   once (the driver then sees the event and completes the request, outcome `1`); otherwise the request is cancelled
   (`onoff_cancel_or_release`) and the whole ladder runs a second time (outcome `2`);
4. after two failed attempts (outcome `3`) `main()` blinks red for 4 s and calls `sys_reboot()`. The same applies if
   `usb_enable()` fails. There is no endless loop in the start-up path any more; the RADIO "disabled" wait is bounded
   too (200000 iterations).

`hf=<hex4>` / `prev_hf=<hex4>` report the record of this and of the previous run (low 16 bits of the `__noinit` word
`hf_diag_word`): nibble 3 outcome (`0` ok, `1` ok after the interrupt kick, `2` ok after a retry, `3` failed, `F` the
start never finished - what a hang leaves behind), bits 11..10 attempts, bits 9..0 flags (`001` oscillator running,
`002` source is the crystal, `004` `STARTED` event set, `008` `STARTED` interrupt enabled in `CLOCK`, `010` / `020`
`POWER_CLOCK` enabled / pending in the NVIC, `040` start task triggered, `080` oscillator was already running at entry,
`100` event was already set at entry, `200` USB power events enabled in `POWER`). After a flash that still misbehaves,
`prev_hf` and `hf` show which state the bootloader left behind.

**Test of 2.2.5 on hardware (2026-12-24).**

Proven:
- A flash entered by `bootloader uf2` and finished by copying 2.2.5 came back by itself after about 6 s, no button and
  no replug, 3 of 3 times. `info` each time: `reset=00000004 ... hf=04D3 prev_hf=3891`.
- A flash through the studio (0.8.1, "Use a local .uf2 file", 2.2.5) ran end to end: the dongle reported firmware
  2.2.5 about 22 s after the start.
- The return works through the **bounded fallback reboot**: the first start after the bootloader jump still fails the
  HF start (outcome `3`, see below), the red 4 s blink ends in `sys_reboot()` and the second start is clean (`hf` outcome
  `0`). The return therefore currently **relies on this fallback**, not on a repaired first start.

Not understood: why the first HF start after the bootloader jump fails. `prev_hf=3891` decodes (layout above) as
outcome `3` (failed), attempts `2`, flags `091` = `001` oscillator running + `010` `POWER_CLOCK` enabled in the NVIC +
`080` oscillator was already running at entry. Not set: `002` (the running source is the internal RC oscillator, not the
crystal), `004` (no `STARTED` event), `008` (`STARTED` interrupt not enabled in `CLOCK`), `040` (no start task
triggered), `020` (nothing pending), `100`, `200`. So in both attempts the driver's request never got the crystal to
start and never raised a `STARTED` event, although the stop at entry and the interrupt kick ran. Whether the driver
never issued the start, or the crystal itself does not start in that state, is open; the record cannot tell.

Not repeated: entry by double press of the button with 2.2.5 (the hang is in the application start after the
bootloader jump, which is the same for both entries, but it was not measured).

Known limitation: a permanent HFXO (or `usb_enable()`) fault gives an endless cycle of a 4 s red blink and a reboot.
It is visible, harmless (no flash is written, so no wear) and no single boot waits forever; the bootloader entry
(double press) still works to flash another image.

**Diagnostics.** The boot stage breadcrumb moved from `GPREGRET2` to two `__noinit` RAM words (`boot_diag_word`,
`boot_diag_reset`; layout and stages in `src/boot_guard.h`). RAM is kept over every reset except a power-on, including
the pin reset used to recover (the bootloader itself relies on that for its double-reset magic at `0x20007F7C`), and
the bootloader never writes below `0x20007F7C` (table above). The words are only used if the linker placed them below
that address (`diag_usable()`; they are at `0x20005E00` in the 2.2.5 build: `hf_diag_word` `0x20005E00`, `boot_diag_reset` `0x20005E04`, `boot_diag_word` `0x20005E08`). `info` ends with
`reset=<hex8> gpregret=<hex2> prev_stage=<hex2> prev_reset=<hex8> usbreg=<hex2> kicks=<n> hf=<hex4> prev_hf=<hex4>`
(`hf` / `prev_hf` since 2.2.5, see below):

| `prev_stage` | meaning |
|---|---|
| `00` | unknown (power-on, RAM invalid, or a previous firmware) |
| `01`..`06` | `main()` entered / LEDs / HFXO / before `usb_enable()` / after it / main loop |
| `07` | the USB driver reported `USB_DC_CONNECTED` (power ready, pull-up on) |
| `08` | the host configured the device (everything worked) |

`usbreg=03` is the expected value after a flash with a USB session in the bootloader (VBUS and ready regulator at the
start, no new event to come); `kicks=1` (or more) then shows that the guard had to step in. A hang before `usb_enable()`
would leave `prev_stage` at `01`-`04` after the reset button. Not changed: the entry sequence (it works).

### What was confirmed from sources (2026-12-23)

| Fact | Source |
|---|---|
| The bootloader the dongle reports (`UF2 Bootloader 0.2.13-42-g82464f9`, Model `nRF52840 MDK USB Dongle`, Board-ID `nRF52840-Dongle-v1`, Feb 3 2020) is built from commit `82464f9f6390724cc6c6e21cd285f8c799cdda6f` of [adafruit/Adafruit_nRF52_Bootloader](https://github.com/adafruit/Adafruit_nRF52_Bootloader) (commit date 2020-02-03; the board folder `src/boards/mdk_nrf52840_dongle` of that commit has the strings above) | `INFO_UF2.TXT` of the dongle ([bluetooth-protocols](https://github.com/J0EK3R/bluetooth-protocols/tree/main/Tools/nrf-sniffer-ble/firmware)), commit page |
| `#define DFU_MAGIC_UF2_RESET 0x57`; at start-up `dfu_start = ... \|\| NRF_POWER->GPREGRET == DFU_MAGIC_UF2_RESET \|\| ...`, then `if (dfu_start) NRF_POWER->GPREGRET = 0;` (so the magic is not sticky) and `usb_init()` + `bootloader_dfu_start()` run the USB mass storage (UF2) mode | `src/main.c` lines 105, 164-168 of that commit; unchanged in current `master` (`c5c0ae3`, `DFU_MAGIC_UF2_RESET`, `check_dfu_mode()`) and in [makerdiary/uf2-bootloader](https://github.com/makerdiary/uf2-bootloader) (`4d08cbb`, 2020-02-04, same lines) |
| The application area accepted by the UF2 writer is `0x1000 ... 0xAD000`; blocks need the family id `0xADA52840`, a payload of at most 256 bytes and a 256 byte aligned address; the file name is irrelevant; after the last block (`numWritten >= numBlocks`) the flash is flushed and the bootloader jumps into the application without a reset (see "Return after a flash") | `src/usb/uf2/uf2cfg.h` (`USER_FLASH_START/END`, `UF2_FAMILY_ID`) and `ghostfat.c` of the commit |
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
