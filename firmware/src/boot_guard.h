/* SPDX-License-Identifier: Apache-2.0
 *
 * boot_guard.h - pure logic of the boot stage breadcrumb (task 182, firmware
 * 2.2.4). No Zephyr / nrfx dependency, so the host tests compile it with a
 * plain C compiler (tests/c/boot_guard_driver.c).
 *
 * The breadcrumb is one 32 bit word in a `__noinit` RAM variable of the
 * application (see main.c). RAM is kept over every reset except a power-on,
 * and the UF2 bootloader of the dongle only writes RAM at 0x20007F7C and from
 * 0x20008000 upwards (and 0x20000000 for the MBR vector forward address), see
 * firmware/README.md "Return after a flash". GPREGRET2 is NOT usable: a pin
 * reset clears it (measured, 2.2.3), RAM survives a pin reset.
 *
 * Word layout (self validating, a power-on leaves random RAM):
 *
 *   bit 31..16  BOOT_DIAG_MAGIC (0xD1A6)
 *   bit 15..8   boot stage, see enum boot_stage
 *   bit  7..0   bitwise complement of the stage
 */
#ifndef BOOT_GUARD_H
#define BOOT_GUARD_H

#include <stdbool.h>
#include <stdint.h>

/* Boot stages (monotonic within one boot) */
enum boot_stage {
	BOOT_STAGE_NONE = 0x0,          /* nothing written (power-on, or old firmware) */
	BOOT_STAGE_MAIN_START = 0x1,    /* main() entered, boot state captured          */
	BOOT_STAGE_LED_INIT = 0x2,      /* LED GPIOs configured                         */
	BOOT_STAGE_HFXO = 0x3,          /* HF crystal running                           */
	BOOT_STAGE_USB_ENABLING = 0x4,  /* about to call usb_enable()                   */
	BOOT_STAGE_USB_ENABLED = 0x5,   /* usb_enable() returned                        */
	BOOT_STAGE_MAIN_LOOP = 0x6,     /* main loop reached                            */
	BOOT_STAGE_USB_POWERED = 0x7,   /* the USB driver reported USB_DC_CONNECTED     */
	BOOT_STAGE_USB_CONFIGURED = 0x8,/* the host configured the device (all good)    */
};

#define BOOT_DIAG_MAGIC 0xD1A60000u

/* Pack a stage into the self validating word */
static inline uint32_t boot_diag_pack(uint8_t stage)
{
	return BOOT_DIAG_MAGIC | ((uint32_t)stage << 8) | (uint8_t)~stage;
}

/*
 * Unpack a word: true and *stage set if it is a valid breadcrumb, false (and
 * *stage = 0) for anything else (random RAM after a power-on, a word that
 * was never written).
 */
static inline bool boot_diag_unpack(uint32_t word, uint8_t *stage)
{
	const uint8_t value = (uint8_t)(word >> 8);

	if ((word & 0xFFFF0000u) != BOOT_DIAG_MAGIC || (uint8_t)~value != (uint8_t)word) {
		*stage = 0;
		return false;
	}
	*stage = value;
	return true;
}

/* New stage value: `stage` only if it is further than the current one */
static inline uint8_t boot_stage_advance(uint8_t current, uint8_t stage)
{
	return (current >= stage) ? current : stage;
}

#endif /* BOOT_GUARD_H */
