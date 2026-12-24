/* SPDX-License-Identifier: Apache-2.0
 *
 * boot_guard.h - pure logic of the boot stage breadcrumb (task 182, firmware
 * 2.2.4) and of the HFXO start record (firmware 2.2.5). No Zephyr / nrfx dependency, so the host tests compile it with a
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

/*
 * HFXO start record (firmware 2.2.5): what the HF crystal start looked like,
 * kept in a second `__noinit` word so that "info" can report it after the
 * next reset, even if the run hung inside the start (see radio_hfclk_start()).
 *
 *   bit 31..16  HF_DIAG_MAGIC (0xC10C)
 *   bit 15..12  outcome, see enum hf_outcome
 *   bit 11..10  attempts used (0..3)
 *   bit  9..0   register snapshot flags, see HF_FLAG_*
 */
enum hf_outcome {
	HF_OUTCOME_OK = 0x0,       /* the Zephyr request completed                        */
	HF_OUTCOME_ISR_KICK = 0x1, /* completed only after the POWER_CLOCK ISR was kicked */
	HF_OUTCOME_RETRY = 0x2,    /* completed after a retry                             */
	HF_OUTCOME_FAILED = 0x3,   /* gave up, the caller resets the chip                 */
	HF_OUTCOME_PENDING = 0xF,  /* start in progress: a record with this outcome is what a hung start leaves */
};

#define HF_FLAG_RUNNING 0x001u      /* HFCLKSTAT.STATE: oscillator running   */
#define HF_FLAG_XTAL 0x002u         /* HFCLKSTAT.SRC = Xtal                  */
#define HF_FLAG_EVENT 0x004u        /* EVENTS_HFCLKSTARTED set               */
#define HF_FLAG_INTEN 0x008u        /* INTENSET.HFCLKSTARTED set             */
#define HF_FLAG_NVIC_ON 0x010u      /* POWER_CLOCK interrupt enabled         */
#define HF_FLAG_NVIC_PEND 0x020u    /* POWER_CLOCK interrupt pending         */
#define HF_FLAG_START_TASK 0x040u   /* HFCLKRUN.STATUS: a start was triggered */
#define HF_FLAG_PRE_RUNNING 0x080u  /* oscillator was already running at entry (stopped by us) */
#define HF_FLAG_PRE_EVENT 0x100u    /* STARTED event was already set at entry */
#define HF_FLAG_USB_PWR 0x200u      /* POWER_CLOCK has USB power events enabled in INTEN */

#define HF_DIAG_MAGIC 0xC10C0000u

/* Pack outcome, attempts and flags into the self validating word */
static inline uint32_t hf_diag_pack(uint8_t outcome, uint8_t attempts, uint16_t flags)
{
	return HF_DIAG_MAGIC | ((uint32_t)(outcome & 0xFu) << 12) |
	       ((uint32_t)(attempts & 0x3u) << 10) | (flags & 0x3FFu);
}

/* Unpack: true if the word is a valid record; on false all outputs are 0 */
static inline bool hf_diag_unpack(uint32_t word, uint8_t *outcome, uint8_t *attempts, uint16_t *flags)
{
	if ((word & 0xFFFF0000u) != HF_DIAG_MAGIC) {
		*outcome = 0;
		*attempts = 0;
		*flags = 0;
		return false;
	}
	*outcome = (uint8_t)((word >> 12) & 0xFu);
	*attempts = (uint8_t)((word >> 10) & 0x3u);
	*flags = (uint16_t)(word & 0x3FFu);
	return true;
}

#endif /* BOOT_GUARD_H */
