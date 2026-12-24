/*
 * Host test driver for firmware/src/boot_guard.h. Reads lines
 *   pack <stage hex>        -> prints the packed word in hex
 *   unpack <word hex>       -> prints "ok <stage hex>" or "bad"
 *   adv <current hex> <stage hex> -> prints the new stage in hex
 */
#include <stdio.h>
#include <string.h>

#include "boot_guard.h"

int main(void)
{
	char line[128];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		unsigned int a, b;
		uint8_t stage;

		if (sscanf(line, "pack %x", &a) == 1) {
			printf("%08X\n", boot_diag_pack((uint8_t)a));
		} else if (sscanf(line, "unpack %x", &a) == 1) {
			if (boot_diag_unpack(a, &stage)) {
				printf("ok %02X\n", stage);
			} else {
				printf("bad %02X\n", stage);
			}
		} else if (sscanf(line, "adv %x %x", &a, &b) == 2) {
			printf("%02X\n", boot_stage_advance((uint8_t)a, (uint8_t)b));
		}
	}
	return 0;
}
