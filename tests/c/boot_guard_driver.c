/*
 * Host test driver for firmware/src/boot_guard.h. Reads lines
 *   pack <stage hex>        -> prints the packed word in hex
 *   unpack <word hex>       -> prints "ok <stage hex>" or "bad"
 *   adv <current hex> <stage hex> -> prints the new stage in hex
 *   hfpack <outcome> <attempts> <flags> -> prints the packed HF record in hex
 *   hfunpack <word hex>     -> prints "ok <outcome> <attempts> <flags>" or "bad"
 */
#include <stdio.h>
#include <string.h>

#include "boot_guard.h"

int main(void)
{
	char line[128];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		unsigned int a, b, c;
		uint8_t stage;

		if (sscanf(line, "pack %x", &a) == 1) {
			printf("%08X\n", boot_diag_pack((uint8_t)a));
		} else if (sscanf(line, "unpack %x", &a) == 1) {
			if (boot_diag_unpack(a, &stage)) {
				printf("ok %02X\n", stage);
			} else {
				printf("bad %02X\n", stage);
			}
		} else if (sscanf(line, "hfpack %x %x %x", &a, &b, &c) == 3) {
			printf("%08X\n", hf_diag_pack((uint8_t)a, (uint8_t)b, (uint16_t)c));
		} else if (sscanf(line, "hfunpack %x", &a) == 1) {
			uint8_t outcome, attempts;
			uint16_t flags;

			if (hf_diag_unpack(a, &outcome, &attempts, &flags)) {
				printf("ok %X %X %03X\n", outcome, attempts, flags);
			} else {
				printf("bad\n");
			}
		} else if (sscanf(line, "adv %x %x", &a, &b) == 2) {
			printf("%02X\n", boot_stage_advance((uint8_t)a, (uint8_t)b));
		}
	}
	return 0;
}
