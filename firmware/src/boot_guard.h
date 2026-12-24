/* SPDX-License-Identifier: Apache-2.0
 *
 * boot_guard.h - pure logic of the boot stage markers and the one-shot
 * self-reset (task 182, firmware 2.2.3). No Zephyr / nrfx dependency, so the
 * host tests compile it with a plain C compiler (tests/c/boot_guard_driver.c).
 *
 * One byte lives in NRF_POWER->GPREGRET2 (retained over every reset except a
 * power-on; the Adafruit UF2 bootloader only uses GPREGRET for its magics):
 *
 *   bit 7     BOOT_SELF_RESET_MARKER  "the application already reset itself once"
 *   bit 6..4  unused (0)
 *   bit 3..0  boot stage, see enum boot_stage
 */
#ifndef BOOT_GUARD_H
#define BOOT_GUARD_H

#include <stdbool.h>
#include <stdint.h>

/* Boot stages written to the low nibble of GPREGRET2 (monotonic within one boot) */
enum boot_stage {
	BOOT_STAGE_NONE = 0x0,          /* nothing written (power-on, or old firmware) */
	BOOT_STAGE_MAIN_START = 0x1,    /* main() entered, boot state captured          */
	BOOT_STAGE_LED_INIT = 0x2,      /* LED GPIOs configured                         */
	BOOT_STAGE_HFXO = 0x3,          /* HF crystal running                           */
	BOOT_STAGE_USB_ENABLING = 0x4,  /* about to call usb_enable()                   */
	BOOT_STAGE_USB_ENABLED = 0x5,   /* usb_enable() returned                        */
	BOOT_STAGE_MAIN_LOOP = 0x6,     /* main loop reached                            */
	BOOT_STAGE_USB_CONFIGURED = 0x7,/* the host configured the device (all good)    */
};

#define BOOT_STAGE_MASK 0x0Fu
#define BOOT_SELF_RESET_MARKER 0x80u

/* RESETREAS bits that mean "the chip was really reset from outside" */
#define RESETREAS_RESETPIN (1u << 0)
#define RESETREAS_DOG      (1u << 1)
#define RESETREAS_OFF      (1u << 16)   /* wake from System OFF (GPIO)  */
#define RESETREAS_LPCOMP   (1u << 17)
#define RESETREAS_DIF      (1u << 18)   /* debug interface              */
#define RESETREAS_NFC      (1u << 19)
#define RESETREAS_VBUS     (1u << 20)
#define RESETREAS_FRESH (RESETREAS_RESETPIN | RESETREAS_DOG | RESETREAS_OFF | \
			 RESETREAS_LPCOMP | RESETREAS_DIF | RESETREAS_NFC | RESETREAS_VBUS)

/*
 * Decide whether the application must reset itself once, before touching
 * clocks or USB. True only if the marker is NOT set (so it can never repeat:
 * the next boot sees the marker) and RESETREAS shows none of the "fresh"
 * causes, i.e. it is 0 (power-on, or cleared by the bootloader) or only
 * SREQ / LOCKUP (the soft reset the bootloader does after a flash).
 */
static inline bool boot_needs_self_reset(uint32_t resetreas, uint8_t reg)
{
	if ((reg & BOOT_SELF_RESET_MARKER) != 0u) {
		return false;
	}
	return (resetreas & RESETREAS_FRESH) == 0u;
}

/* Register value that requests the self-reset (marker + the stage reached) */
static inline uint8_t boot_marker_value(void)
{
	return (uint8_t)(BOOT_SELF_RESET_MARKER | BOOT_STAGE_MAIN_START);
}

/* New register value for `stage`, only if it is further than the current one; keeps the marker */
static inline uint8_t boot_stage_advance(uint8_t reg, uint8_t stage)
{
	if ((reg & BOOT_STAGE_MASK) >= stage) {
		return reg;
	}
	return (uint8_t)((reg & ~BOOT_STAGE_MASK) | (stage & BOOT_STAGE_MASK));
}

#endif /* BOOT_GUARD_H */
