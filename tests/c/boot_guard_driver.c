/*
 * Host test driver for firmware/src/boot_guard.h. Reads lines
 *   reas <resetreas hex> <reg hex>  -> prints "reset=0|1"
 *   adv <reg hex> <stage hex>      -> prints the new register in hex
 *   marker                          -> prints the marker register value in hex
 */
#include <stdio.h>
#include <string.h>

#include "boot_guard.h"

int main(void)
{
	char line[128];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		unsigned int a, b;

		if (sscanf(line, "reas %x %x", &a, &b) == 2) {
			printf("reset=%d\n", boot_needs_self_reset(a, (uint8_t)b) ? 1 : 0);
		} else if (sscanf(line, "adv %x %x", &a, &b) == 2) {
			printf("%02X\n", boot_stage_advance((uint8_t)a, (uint8_t)b));
		} else if (strncmp(line, "marker", 6) == 0) {
			printf("%02X\n", boot_marker_value());
		}
	}
	return 0;
}
