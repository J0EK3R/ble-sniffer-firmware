# Releasing the firmware

Releases are built by GitHub Actions from a tag (`.github/workflows/release.yml`). Hosts such as
[ble-sniffer-studio](https://github.com/J0EK3R/ble-sniffer-studio) find, check and download them from the GitHub
releases of this repository. Back to the tool: [README.md](README.md).

## Procedure

1. Change the code, bump `FW_VERSION` in `firmware/src/main.c` (plain `X.Y.Z`, no suffix).
2. Build (`tools/setup-zephyr.sh` once, then `. <dir>/env.sh` and `west build -b nrf52840_mdk_usb_dongle -p always -d build firmware`,
   see [firmware/README.md](firmware/README.md)) and copy `build/zephyr/zephyr.uf2` to
   `firmware/prebuilt/xn297l_sniffer_nrf52840_mdk_usb_dongle.uf2`. Update the version and size in
   `firmware/prebuilt/README.md` and `README.md`.
3. `cd tests && python3 -m unittest` must pass (CI runs the same on every push and pull request).
4. Merge to `main`, then tag exactly `v<version>` and push the tag:
   `git tag v2.2.0 && git push origin v2.2.0`. The workflow fails before building if the tag does not match `FW_VERSION`.
5. The run builds the firmware (Zephyr 3.7.0, SDK 0.16.8), writes `manifest.json` and `SHA256SUMS` with
   `tools/release_manifest.py` and creates the GitHub release with the three assets below.
6. **Every release is created as pre-release** unless the repository variable `RELEASE_STABLE` is `true`
   (Settings - Secrets and variables - Actions - Variables). After the hardware check below passed, promote the release
   in the GitHub UI (untick *pre-release*, tick *latest*).
7. Trial run without a release: Actions - Release - *Run workflow* (builds, writes the assets, uploads them as the
   workflow artifact `release-assets`, creates nothing).

The firmware build is reproducible (same UF2 for other build / source / toolchain directories): a tag build **fails** if
it differs from the committed `prebuilt` image (refresh the image, step 2). `ci.yml` and the manual dry run only warn.

## Assets of a release

| Asset | Content |
|---|---|
| `ble-sniffer-firmware-<version>-nrf52840_mdk_usb_dongle.uf2` | the image (drag and drop onto the UF2BOOT drive) |
| `manifest.json` | machine readable description, schema 1 (below) |
| `SHA256SUMS` | `sha256sum` format, covers the `.uf2` and `manifest.json` (`sha256sum -c SHA256SUMS`) |

Hosts list `https://api.github.com/repos/J0EK3R/ble-sniffer-firmware/releases` (not `releases/latest`, which hides
pre-releases), ignore drafts and releases without these three assets, and download only from
`https://github.com/J0EK3R/ble-sniffer-firmware/releases/download/`. The `.uf2` is always the sibling asset named by
`uf2.file`, never a URL taken from the manifest. There is no signature: integrity is HTTPS to github.com plus the
SHA-256 in the manifest.

## `manifest.json` (schema 1)

```json
{
  "schema": 1,
  "name": "ble-sniffer-firmware",
  "version": "2.2.0",
  "tag": "v2.2.0",
  "board": "nrf52840_mdk_usb_dongle",
  "bootloader": { "model": "nRF52840 MDK USB Dongle", "board_id": "nRF52840-Dongle-v1", "min_version": "0.2.13",
                  "accepted": [ { "model": "Makerdiary nRF52840 MDK USB Dongle", "board_id": "nRF52840-MDK-USB-DONGLE" } ] },
  "caps": ["ble", "uf2boot"],
  "uf2": {
    "file": "ble-sniffer-firmware-2.2.0-nrf52840_mdk_usb_dongle.uf2",
    "size": 96768,
    "sha256": "<64 lower case hex digits>",
    "family_id": "0xADA52840",
    "flash_start": "0x1000",
    "flash_end": "0xCD00",
    "blocks": 189
  },
  "min_studio": "0.5.2",
  "commit": "<40 hex digits of the built commit>",
  "built_with": { "zephyr": "3.7.0", "sdk": "0.16.8" }
}
```

| Field | Rule |
|---|---|
| `schema` | integer; a reader rejects a value larger than it knows |
| `version`, `tag` | `X.Y.Z` = `FW_VERSION` in `main.c`; `tag` = `v` + version |
| `board` | Zephyr board name |
| `bootloader` | values the drive's `INFO_UF2.TXT` shows in `Model:` and `Board-ID:`; `min_version` = lowest tested UF2 bootloader. `model`/`board_id` are the primary identity (bootloader 0.2.13); `accepted` (optional, since 2.2.2) lists further identities (bootloader 0.7.1 `Makerdiary nRF52840 MDK USB Dongle` / `nRF52840-MDK-USB-DONGLE`); the studio accepts primary + `accepted`, compared exactly. Readers that do not know `accepted` ignore it |
| `caps` | capability tokens of the firmware as in `info` (`caps=ble,uf2boot`) |
| `uf2.file` | plain file name without path, sibling asset of the release |
| `uf2.size`, `sha256` | size in bytes (`512 * blocks`) and SHA-256 of the whole file |
| `uf2.family_id` | UF2 family id (`CONFIG_BUILD_OUTPUT_UF2_FAMILY_ID`) |
| `uf2.flash_start`, `flash_end` | lowest block address / highest block address + payload (exclusive), **read from the UF2 file**; the generator fails unless `0x1000 <= start < end <= 0xAD000` (the range the UF2 bootloader of the dongle accepts) |
| `min_studio` | lowest ble-sniffer-studio version that may flash this image (`--min-studio`) |
| `commit` | commit that was built |
| `built_with` | toolchain versions |

Hex numbers are strings because JSON has none. `tools/release_manifest.py` also refuses wrong or mixed family ids,
non-contiguous block numbering, payloads over 256 bytes, unaligned addresses, a size that is no multiple of 512 and a tag
that does not match the version.

## Hardware check before a release becomes stable

The reset into the bootloader could not be tested without a real dongle, so a release stays a pre-release until this
list was done on a dongle (Windows and Linux):

1. Dongle with 2.1.0: press the button, flash the new UF2 (the first flash always needs the button). `info` shows
   `version=2.2.0 ... caps=ble,uf2boot`.
2. Send `bootloader uf2` in a terminal: answer `OK`, the COM port disappears, the drive **UF2BOOT** appears within a few
   seconds, `INFO_UF2.TXT` shows the Model / Board-ID of the manifest.
3. Copy the UF2 onto it: the dongle returns as serial port, `info` still shows the version, a BLE capture starts.
4. Unplug and plug in again: the dongle boots the **application**, not the bootloader (the magic is not sticky).
5. `bootloader`, `bootloader foo`, and `bootloader uf2` while `state=running` answer `E ...`, the dongle stays up.
6. `bootloader uf2` immediately followed by closing the port: the dongle still reaches the bootloader.
7. Old extcap / Python bridge with the new firmware: `info` parsing and capture unchanged.
8. Copy a deliberately truncated or wrong-family UF2 onto the drive: the bootloader rejects it and stays in UF2BOOT.
