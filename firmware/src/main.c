/*
 * XN297L sniffer firmware for the nRF52840 MDK USB Dongle.
 *
 * The dongle enumerates as a USB CDC ACM device (virtual COM port).
 * Communication is line based ASCII, terminated by '\n' ('\r' is ignored).
 *
 * Commands (host -> dongle)
 * -------------------------
 *   help                 list commands
 *   info                 print the current configuration
 *   sync <hex>           sync word, 3..5 bytes, on-air order, MSB first
 *                        e.g. "sync 710F55" or "sync 2675882844"
 *   len <n>              number of bytes captured after the sync word (1..250)
 *   ch <list>            RF channel list, channel = MHz - 2400 (0..100),
 *                        single channels and ranges, e.g. "23", "2,26,80",
 *                        "0-83" (all channels), "10-20,40"; max. 84 entries
 *   dwell <ms>           time per channel when hopping, 0 = stay on first
 *   rate <r>             nrf1m (default) | ble1m | nrf2m
 *   start                start receiving
 *   stop                 stop receiving
 *   mode <m>             xn297l (default after boot) | ble; selects the receiver
 *                        backend, stops the receiver
 *   bootloader uf2       answer OK, then restart into the UF2 bootloader (drive
 *                        UF2BOOT) for flashing; only while stopped, the argument
 *                        "uf2" is mandatory; announced by "uf2boot" in caps=
 *
 * BLE mode only (backend "ble", see ble_radio.c; commands are accepted in
 * any mode and stored, they take effect when the BLE receiver is started):
 *   bch <list>           advertising channels to scan, subset of 37,38,39 in
 *                        hop order, e.g. "37,38,39" (default)
 *   bdwell <ms>          time per advertising channel, 0 = stay on the first
 *   brssi <dBm>          advertising RSSI threshold -127..0 (-127 = off);
 *                        never applied to packets of a followed connection
 *   badv on|off          "only advertising": never follow connections
 *   bfollow off|<addr>[,<type>]
 *                        follow a device: only its advertising packets are
 *                        reported and its connection is followed. <addr> is
 *                        6 hex bytes in display order, e.g. "AABBCCDDEEFF" or
 *                        "AA:BB:CC:DD:EE:FF"; <type> 0 = public, 1 = random
 *                        (default: any). "off" = report all devices.
 *   bconn on|off         follow connections of the followed device (default on)
 *   brsp on|off          report scan requests / responses of the followed
 *                        device (default on)
 *
 * Responses (dongle -> host)
 * --------------------------
 *   OK                   command accepted
 *   E <text>             error
 *   I <key>=<value> ...  information
 *   P <t_us> <ch> <rssi> <hex>
 *                        received packet: device time in microseconds,
 *                        RF channel, RSSI in dBm, sync word + captured bytes
 *                        as hex (on-air order, MSB first)   [mode xn297l]
 *   B <t_us> <ch> <rssi> <phy> <flags> <evt> <hex>                  [mode ble]
 *                        BLE packet: device time of the packet start in us,
 *                        BLE channel index 0..39, RSSI in dBm, PHY (1 = LE 1M),
 *                        flags (hex, bit0 = CRC ok), connection event counter,
 *                        access address + PDU header + payload + CRC as hex
 *                        (dewhitened, on-air byte order)
 *   I ... reset=<hex8> gpregret=<hex2>
 *                        last tokens of "info": NRF_POWER->RESETREAS and GPREGRET as
 *                        found at start-up (e.g. 00000004 = soft reset, 00000001 = pin
 *                        reset); gpregret is cleared right after reading it
 *   I ... prev_stage=<hex2> prev_reset=<hex8>      (since 2.2.3, after gpregret=)
 *                        boot stage byte (GPREGRET2, see boot_guard.h; bit7 = the one-shot
 *                        self-reset was done) the previous run left, and the RESETREAS
 *                        that ended it
 *   I drop n=<count>     packets lost because the queue or the USB link was full
 *   I conn new aa=<hex8> crcinit=<hex6> int=<n> lat=<n> to=<n> map=<hex10> hop=<n> chsel=1|2 sca=<n> t=<us>
 *                        a connection is followed (int in 1.25 ms, to in 10 ms units)
 *   I conn upd evt=<n> int=<n> lat=<n> to=<n> map=<hex10> t=<us>
 *                        a connection / channel map update took effect
 *   I conn lost reason=timeout|terminate|establish evt=<n> t=<us>
 *                        the connection ended, the scan resumes
 *   In follow mode the "flags" of a B line also use bit1 = slave to master,
 *   bit2 = data channel packet, bit5 = first packet of a connection event,
 *   bit6 = gap anomaly (a packet was probably missed); "evt" is the event counter.
 *
 * Output goes through a ring buffer (out.c) and never blocks the receiver.
 *
 * Data is only sent while the host has the port open (DTR asserted).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/usb/usb_device.h>

#include <hal/nrf_power.h>

#include "ble_radio.h"
#include "boot_guard.h"
#include "out.h"
#include "radio.h"

#define FW_VERSION "2.2.3"

/* ------------------------------------------------------------------------ */
/* Devices                                                                   */
/* ------------------------------------------------------------------------ */

/* CDC ACM UART defined in boards/nrf52840_mdk_usb_dongle.overlay */
static const struct device *const cdc_dev = DEVICE_DT_GET(DT_NODELABEL(cdc_acm_uart0));

/* RGB LED of the dongle (active low, handled by the GPIO flags) */
static const struct gpio_dt_spec led_red   = GPIO_DT_SPEC_GET(DT_NODELABEL(led0_red), gpios);
static const struct gpio_dt_spec led_green = GPIO_DT_SPEC_GET(DT_NODELABEL(led0_green), gpios);
static const struct gpio_dt_spec led_blue  = GPIO_DT_SPEC_GET(DT_NODELABEL(led0_blue), gpios);

/* ------------------------------------------------------------------------ */
/* Boot state                                                                */
/* ------------------------------------------------------------------------ */

/*
 * NRF_POWER->RESETREAS and ->GPREGRET as found at the start of main(),
 * reported by "info" (reset=<hex> gpregret=<hex>). They are the only state a
 * reset leaves behind besides RAM, so they show whether the application was
 * started by a pin reset (button), a soft reset (the UF2 bootloader after a
 * flash) or a power-on.
 */
static uint32_t boot_resetreas;
static uint8_t boot_gpregret;

/*
 * USB bus state seen by the status callback of usb_enable(): set as soon as
 * the host reset the bus or configured the device, i.e. the dongle is really
 * visible on the USB bus. Written from the USB thread, read from main().
 */
static volatile bool usb_host_seen;

/* Attempts to re-attach USB when no host was seen (see usb_watchdog()) */
#define USB_REATTACH_MAX 3
#define USB_HOST_TIMEOUT_MS 3000

/* Stage byte and reset cause of the previous run, reported by "info" */
static uint8_t boot_prev_stage;
static uint32_t boot_prev_reset;

/* Write the whole stage byte (GPREGRET2) */
static void stage_set(uint8_t value)
{
	nrf_power_gpregret_set(NRF_POWER, 1, value);
}

/* Advance the stage byte to `stage` (never backwards) */
static void stage_advance(uint8_t stage)
{
	nrf_power_gpregret_set(NRF_POWER, 1,
		boot_stage_advance(nrf_power_gpregret_get(NRF_POWER, 1), stage));
}

/*
 * Capture the reset state and clear the bootloader handshake.
 * GPREGRET is cleared so that a stale magic (the magic left by
 * "bootloader uf2") can never survive into a later boot, whatever the
 * bootloader does with it. RESETREAS is read, then cleared (write 1) so that
 * the next boot sees only the reset that happened after this one. The stage
 * byte of the previous run is saved before it is overwritten.
 *
 * Returns true if the one-shot self-reset has to be done now (see
 * boot_needs_self_reset()); the caller resets before anything else is touched.
 */
static bool capture_boot_state(void)
{
	const uint8_t reg = nrf_power_gpregret_get(NRF_POWER, 1);

	boot_resetreas = nrf_power_resetreas_get(NRF_POWER);
	boot_gpregret = nrf_power_gpregret_get(NRF_POWER, 0);
	boot_prev_stage = reg;
	boot_prev_reset = boot_resetreas;
	nrf_power_gpregret_set(NRF_POWER, 0, 0);
	nrf_power_resetreas_clear(NRF_POWER, 0xFFFFFFFFu);

	if (boot_needs_self_reset(boot_resetreas, reg)) {
		return true;
	}
	/* Normal boot (this also clears the marker of a finished self-reset) */
	stage_set(BOOT_STAGE_MAIN_START);
	return false;
}

/* ------------------------------------------------------------------------ */
/* State                                                                     */
/* ------------------------------------------------------------------------ */

/*
 * Default configuration: promiscuous XN297L mode.
 *   sync = XN297L preamble 71 0F 55
 *   len  = 5 address + 32 payload + 2 CRC = 39 bytes
 *   channels 2402, 2426, 2480 MHz (the BLE advertising frequencies)
 */
static struct radio_config cfg = {
	.sync = { 0x71, 0x0F, 0x55 },
	.sync_len = 3,
	.capture_len = 39,
	.channels = { 2, 26, 80 },
	.channel_count = 3,
	.dwell_ms = 300,
	.rate = RADIO_RATE_NRF_1M,
};

/* Receiver backends selectable with the "mode" command */
enum backend_mode {
	MODE_XN297L = 0,            /* raw XN297L / generic GFSK receiver (radio.c) */
	MODE_BLE = 1,               /* Bluetooth LE sniffer (ble_radio.c)           */
};

/*
 * BLE scanner configuration. Defaults: all three advertising channels,
 * 300 ms dwell, no RSSI filter. The "b..." commands change it.
 */
static struct ble_config ble_cfg = {
	.channels = { 37, 38, 39 },
	.channel_count = 3,
	.dwell_ms = 300,
	.rssi_min = BLE_RSSI_OFF,
	.only_adv = false,
	.follow = false,
	.follow_type = BLE_TARGET_ANY,
	.follow_conn = true,
	.follow_rsp = true,
};

static enum backend_mode mode = MODE_XN297L;   /* boots as XN297L sniffer (compatible) */
static bool running;            /* receiver active                      */
static bool host_connected;     /* DTR asserted by the host             */
static int64_t green_off_ms;    /* time to switch the packet LED off    */

/* Command line buffer */
static char line[128];
static size_t line_len;

/* ------------------------------------------------------------------------ */
/* Parsing helpers                                                           */
/* ------------------------------------------------------------------------ */

/* Convert one hex digit, returns -1 on error. */
static int hex_digit(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

/*
 * Parse a hex string ("710F55", spaces/colons allowed) into out[].
 * Returns the number of bytes or -1 on error.
 */
static int parse_hex(const char *s, uint8_t *out, size_t max)
{
	size_t n = 0;
	int hi = -1;

	for (; *s != '\0'; s++) {
		if (*s == ' ' || *s == ':' || *s == '-') {
			continue;
		}
		int d = hex_digit(*s);

		if (d < 0) {
			return -1;
		}
		if (hi < 0) {
			hi = d;
		} else {
			if (n >= max) {
				return -1;
			}
			out[n++] = (uint8_t)(hi << 4 | d);
			hi = -1;
		}
	}
	return (hi < 0) ? (int)n : -1;   /* odd number of digits = error */
}

/* Parse an unsigned decimal number, advancing *s. Returns false on error. */
static bool parse_uint(const char **s, uint32_t *value)
{
	uint32_t v = 0;
	const char *p = *s;

	if (*p < '0' || *p > '9') {
		return false;
	}
	while (*p >= '0' && *p <= '9') {
		v = v * 10u + (uint32_t)(*p - '0');
		if (v > 100000u) {
			return false;
		}
		p++;
	}
	*s = p;
	*value = v;
	return true;
}

/* ------------------------------------------------------------------------ */
/* Commands                                                                  */
/* ------------------------------------------------------------------------ */

static const char *rate_name(enum radio_rate r)
{
	switch (r) {
	case RADIO_RATE_NRF_2M:
		return "nrf2m";
	case RADIO_RATE_BLE_1M:
		return "ble1m";
	default:
		return "nrf1m";
	}
}

/* Print a 32 bit value as 8 upper case hex digits (big endian, like out_hex). */
static void print_hex32(uint32_t value)
{
	const uint8_t be[4] = {
		(uint8_t)(value >> 24), (uint8_t)(value >> 16),
		(uint8_t)(value >> 8), (uint8_t)value,
	};

	out_hex(be, sizeof(be));
}

/* Print the configuration as one "I" line. */
static void print_info(void)
{
	out_str("I version=" FW_VERSION " sync=");
	out_hex(cfg.sync, cfg.sync_len);
	out_str(" len=");
	out_u32(cfg.capture_len);
	out_str(" ch=");
	for (uint8_t i = 0; i < cfg.channel_count; i++) {
		if (i != 0u) {
			out_str(",");
		}
		out_u32(cfg.channels[i]);
	}
	out_str(" dwell=");
	out_u32(cfg.dwell_ms);
	out_str(" rate=");
	out_str(rate_name(cfg.rate));
	out_str(running ? " state=running" : " state=stopped");
	out_str(mode == MODE_BLE ? " mode=ble caps=ble,uf2boot" : " mode=xn297l caps=ble,uf2boot");
	if (mode == MODE_BLE) {
		out_str(" bch=");
		for (uint8_t i = 0; i < ble_cfg.channel_count; i++) {
			if (i != 0u) {
				out_str(",");
			}
			out_u32(ble_cfg.channels[i]);
		}
		out_str(" bdwell=");
		out_u32(ble_cfg.dwell_ms);
		out_str(" brssi=");
		out_i32(ble_cfg.rssi_min);
		out_str(ble_cfg.only_adv ? " badv=on" : " badv=off");
		out_str(ble_cfg.follow_conn ? " bconn=on" : " bconn=off");
		out_str(ble_cfg.follow_rsp ? " brsp=on" : " brsp=off");
		out_str(" bfollow=");
		if (ble_cfg.follow) {
			for (int i = 5; i >= 0; i--) {        /* display order: last on-air byte first */
				out_hex(&ble_cfg.follow_addr[i], 1);
			}
		} else {
			out_str("off");
		}
	}
	out_str(" reset=");
	print_hex32(boot_resetreas);
	out_str(" gpregret=");
	out_hex(&boot_gpregret, 1);
	out_str(" prev_stage=");
	out_hex(&boot_prev_stage, 1);
	out_str(" prev_reset=");
	print_hex32(boot_prev_reset);
	out_str("\n");
}

/* Update the status LEDs: blue = running, red = stopped. */
static void update_state_leds(void)
{
	gpio_pin_set_dt(&led_blue, running ? 1 : 0);
	gpio_pin_set_dt(&led_red, running ? 0 : 1);
}

/* Start the receiver of the selected backend. */
static void backend_start(void)
{
	if (mode == MODE_BLE) {
		ble_radio_start(&ble_cfg);
	} else {
		radio_start(&cfg);
	}
}

/* Stop the receiver of the selected backend. */
static void backend_stop(void)
{
	if (mode == MODE_BLE) {
		ble_radio_stop();
	} else {
		radio_stop();
	}
}

/*
 * Restart the receiver with the new configuration if it is running.
 * Only a change of the setting of the ACTIVE backend restarts the receiver
 * (XN297L settings do not disturb a BLE capture and vice versa).
 */
static void apply_config(enum backend_mode changed)
{
	if (running && mode == changed) {
		backend_start();
	}
}

/*
 * "bch <list>": BLE advertising scan channels, subset of 37,38,39 in hop
 * order (no duplicates), separated by commas or spaces.
 */
static void handle_bch(const char *arg)
{
	struct ble_config tmp = ble_cfg;
	const char *p = arg;
	uint32_t v;

	tmp.channel_count = 0;
	while (*p != '\0') {
		if (!parse_uint(&p, &v) || v < 37u || v > 39u ||
		    tmp.channel_count >= BLE_ADV_CH_MAX) {
			out_str("E bch must be a list of 37,38,39 without repeats\n");
			return;
		}
		for (uint8_t i = 0; i < tmp.channel_count; i++) {
			if (tmp.channels[i] == v) {
				out_str("E bch must be a list of 37,38,39 without repeats\n");
				return;
			}
		}
		tmp.channels[tmp.channel_count++] = (uint8_t)v;
		while (*p == ',' || *p == ' ') {
			p++;
		}
	}
	if (tmp.channel_count == 0u) {
		out_str("E bch needs at least one channel\n");
		return;
	}
	ble_cfg = tmp;
	apply_config(MODE_BLE);
	out_str("OK\n");
}

/*
 * "bfollow off" or "bfollow <addr>[,<type>]": select the device to follow.
 * The address is given in display order (as shown by Wireshark), the
 * firmware stores it in on-air order (least significant byte first).
 */
static void handle_bfollow(const char *arg)
{
	struct ble_config tmp = ble_cfg;

	if (strcmp(arg, "off") == 0) {
		tmp.follow = false;
	} else {
		char text[24];
		uint8_t display[6];
		const char *comma = strchr(arg, ',');
		size_t n = (comma != NULL) ? (size_t)(comma - arg) : strlen(arg);

		if (n >= sizeof(text)) {
			out_str("E bfollow needs off or an address like AABBCCDDEEFF[,0|1]\n");
			return;
		}
		memcpy(text, arg, n);
		text[n] = '\0';
		tmp.follow_type = BLE_TARGET_ANY;
		if (comma != NULL) {
			if (strcmp(comma, ",0") == 0) {
				tmp.follow_type = BLE_TARGET_PUBLIC;
			} else if (strcmp(comma, ",1") == 0) {
				tmp.follow_type = BLE_TARGET_RANDOM;
			} else {
				out_str("E bfollow address type must be 0 (public) or 1 (random)\n");
				return;
			}
		}
		if (parse_hex(text, display, sizeof(display)) != (int)sizeof(display)) {
			out_str("E bfollow needs off or an address like AABBCCDDEEFF[,0|1]\n");
			return;
		}
		for (size_t i = 0; i < sizeof(display); i++) {
			tmp.follow_addr[i] = display[sizeof(display) - 1u - i];   /* on-air order */
		}
		tmp.follow = true;
	}
	/* Re-selecting the same device must not restart the receiver (it would drop a followed connection) */
	bool same = tmp.follow == ble_cfg.follow &&
		    (!tmp.follow || (tmp.follow_type == ble_cfg.follow_type &&
				     memcmp(tmp.follow_addr, ble_cfg.follow_addr, 6) == 0));

	ble_cfg = tmp;
	if (!same) {
		apply_config(MODE_BLE);
	}
	out_str("OK\n");
}

/* Parse "on" / "off" into *value; reports an error naming `what` otherwise. */
static bool parse_on_off(const char *arg, const char *what, bool *value)
{
	if (strcmp(arg, "on") == 0) {
		*value = true;
	} else if (strcmp(arg, "off") == 0) {
		*value = false;
	} else {
		out_str("E ");
		out_str(what);
		out_str(" must be on or off\n");
		return false;
	}
	return true;
}

/*
 * Magic for NRF_POWER->GPREGRET that makes the UF2 bootloader of the dongle
 * stay in USB mass storage mode (drive UF2BOOT) after the next reset.
 * Source: Adafruit_nRF52_Bootloader commit 82464f9 (the version the dongle
 * ships, "UF2 Bootloader 0.2.13-42-g82464f9"), src/main.c:
 *   #define DFU_MAGIC_UF2_RESET 0x57
 *   dfu_start = ... || GPREGRET == DFU_MAGIC_UF2_RESET ...; GPREGRET is cleared
 * by the bootloader, so the next normal reset boots the application again.
 * Details and open hardware checks: firmware/README.md.
 */
#define DFU_MAGIC_UF2_RESET 0x57u

/*
 * Restart into the UF2 bootloader. Never returns.
 * Called after the reply "OK" was queued: give it time to leave the ring,
 * stop the receiver, set the magic and reset. GPREGRET is written here and
 * nowhere else; the application never reads it.
 */
static void enter_uf2_bootloader(void)
{
	/* Let the "OK" reach the host (bounded: at most 100 ms) */
	for (int i = 0; i < 20 && !out_is_empty(); i++) {
		out_flush();
		k_msleep(5);
	}
	k_msleep(20);                       /* the last USB transfer needs a moment */

	backend_stop();
	nrf_power_gpregret_set(NRF_POWER, 0, DFU_MAGIC_UF2_RESET);
	usb_disable();                      /* clean disconnect for the host */
	k_msleep(50);
	sys_reboot(SYS_REBOOT_COLD);
}

/*
 * "bootloader uf2": the argument is mandatory (a stray "bootloader" must not
 * restart the dongle) and a running receiver is never interrupted.
 */
static void handle_bootloader(const char *arg)
{
	if (strcmp(arg, "uf2") != 0) {
		out_str("E bootloader needs the argument uf2\n");
		return;
	}
	if (running) {
		out_str("E stop the receiver first\n");
		return;
	}
	out_str("OK\n");
	enter_uf2_bootloader();
}

/* Execute one command line. */
static void handle_command(char *cmd)
{
	/* Split "keyword argument" */
	char *arg = strchr(cmd, ' ');

	if (arg != NULL) {
		*arg++ = '\0';
		while (*arg == ' ') {
			arg++;
		}
	} else {
		arg = cmd + strlen(cmd);   /* empty argument */
	}

	if (cmd[0] == '\0') {
		return;                    /* empty line: ignore silently */
	}

	if (strcmp(cmd, "help") == 0) {
		out_str("I commands: help info start stop sync <hex> len <n> "
			"ch <list, e.g. 2,26,80 or 0-83> dwell <ms> rate <nrf1m|ble1m|nrf2m> "
			"mode <xn297l|ble> bch <37,38,39> bdwell <ms> brssi <dBm> badv <on|off> "
			"bfollow <off|AABBCCDDEEFF[,0|1]> bconn <on|off> brsp <on|off> "
			"bootloader uf2\n");
		out_str("OK\n");

	} else if (strcmp(cmd, "info") == 0) {
		print_info();
		out_str("OK\n");

	} else if (strcmp(cmd, "start") == 0) {
		running = true;
		backend_start();
		update_state_leds();
		out_str("OK\n");

	} else if (strcmp(cmd, "stop") == 0) {
		running = false;
		backend_stop();
		update_state_leds();
		out_str("OK\n");

	} else if (strcmp(cmd, "sync") == 0) {
		uint8_t tmp[RADIO_SYNC_MAX];
		int n = parse_hex(arg, tmp, sizeof(tmp));

		if (n < (int)RADIO_SYNC_MIN || n > (int)RADIO_SYNC_MAX) {
			out_str("E sync must be 3..5 hex bytes\n");
			return;
		}
		memcpy(cfg.sync, tmp, (size_t)n);
		cfg.sync_len = (uint8_t)n;
		apply_config(MODE_XN297L);
		out_str("OK\n");

	} else if (strcmp(cmd, "len") == 0) {
		const char *p = arg;
		uint32_t v;

		if (!parse_uint(&p, &v) || v < 1u || v > RADIO_LEN_MAX) {
			out_str("E len must be 1..250\n");
			return;
		}
		cfg.capture_len = (uint8_t)v;
		apply_config(MODE_XN297L);
		out_str("OK\n");

	} else if (strcmp(cmd, "ch") == 0) {
		struct radio_config tmp = cfg;
		const char *p = arg;
		uint32_t first;
		uint32_t last;

		tmp.channel_count = 0;
		while (*p != '\0') {
			/* one entry: "n" or a range "n-m" */
			if (!parse_uint(&p, &first) || first > 100u) {
				out_str("E ch must be channels 0..100, e.g. 2,26,80 or 0-83\n");
				return;
			}
			last = first;
			if (*p == '-') {
				p++;
				if (!parse_uint(&p, &last) || last > 100u || last < first) {
					out_str("E ch range must be n-m with n <= m <= 100\n");
					return;
				}
			}
			for (uint32_t c = first; c <= last; c++) {
				if (tmp.channel_count >= RADIO_CHANNELS_MAX) {
					out_str("E ch list has more than 84 entries\n");
					return;
				}
				tmp.channels[tmp.channel_count++] = (uint8_t)c;
			}
			while (*p == ',' || *p == ' ') {
				p++;
			}
		}
		if (tmp.channel_count == 0u) {
			out_str("E ch needs at least one channel\n");
			return;
		}
		cfg = tmp;
		apply_config(MODE_XN297L);
		out_str("OK\n");

	} else if (strcmp(cmd, "dwell") == 0) {
		const char *p = arg;
		uint32_t v;

		if (!parse_uint(&p, &v) || v > 60000u) {
			out_str("E dwell must be 0..60000 ms\n");
			return;
		}
		cfg.dwell_ms = (uint16_t)v;
		apply_config(MODE_XN297L);
		out_str("OK\n");

	} else if (strcmp(cmd, "rate") == 0) {
		if (strcmp(arg, "nrf1m") == 0) {
			cfg.rate = RADIO_RATE_NRF_1M;
		} else if (strcmp(arg, "ble1m") == 0) {
			cfg.rate = RADIO_RATE_BLE_1M;
		} else if (strcmp(arg, "nrf2m") == 0) {
			cfg.rate = RADIO_RATE_NRF_2M;
		} else {
			out_str("E rate must be nrf1m, ble1m or nrf2m\n");
			return;
		}
		apply_config(MODE_XN297L);
		out_str("OK\n");

	} else if (strcmp(cmd, "mode") == 0) {
		enum backend_mode m;

		if (strcmp(arg, "xn297l") == 0) {
			m = MODE_XN297L;
		} else if (strcmp(arg, "ble") == 0) {
			m = MODE_BLE;
		} else {
			out_str("E mode must be xn297l or ble\n");
			return;
		}
		/* Switching the backend stops the receiver; "start" starts the new one */
		if (running) {
			backend_stop();
			running = false;
		}
		mode = m;
		update_state_leds();
		out_str("OK\n");

	} else if (strcmp(cmd, "bch") == 0) {
		handle_bch(arg);

	} else if (strcmp(cmd, "bdwell") == 0) {
		const char *p = arg;
		uint32_t v;

		if (!parse_uint(&p, &v) || v > 60000u) {
			out_str("E bdwell must be 0..60000 ms\n");
			return;
		}
		ble_cfg.dwell_ms = (uint16_t)v;
		apply_config(MODE_BLE);
		out_str("OK\n");

	} else if (strcmp(cmd, "brssi") == 0) {
		const char *p = arg;
		uint32_t v;

		/* "-NN" or "NN" (0 = no weaker than 0 dBm, i.e. nearly everything filtered) */
		bool negative = (*p == '-');

		if (negative) {
			p++;
		}
		if (!parse_uint(&p, &v) || v > 127u || (!negative && v != 0u)) {
			out_str("E brssi must be -127..0 dBm\n");
			return;
		}
		ble_cfg.rssi_min = negative ? (int8_t)(-(int)v) : 0;
		apply_config(MODE_BLE);
		out_str("OK\n");

	} else if (strcmp(cmd, "badv") == 0) {
		if (!parse_on_off(arg, "badv", &ble_cfg.only_adv)) {
			return;
		}
		apply_config(MODE_BLE);
		out_str("OK\n");

	} else if (strcmp(cmd, "bfollow") == 0) {
		handle_bfollow(arg);

	} else if (strcmp(cmd, "bconn") == 0) {
		bool old = ble_cfg.follow_conn;

		if (!parse_on_off(arg, "bconn", &ble_cfg.follow_conn)) {
			return;
		}
		if (old != ble_cfg.follow_conn) {
			apply_config(MODE_BLE);
		}
		out_str("OK\n");

	} else if (strcmp(cmd, "brsp") == 0) {
		bool old = ble_cfg.follow_rsp;

		if (!parse_on_off(arg, "brsp", &ble_cfg.follow_rsp)) {
			return;
		}
		if (old != ble_cfg.follow_rsp) {
			apply_config(MODE_BLE);
		}
		out_str("OK\n");

	} else if (strcmp(cmd, "bootloader") == 0) {
		handle_bootloader(arg);

	} else {
		out_str("E unknown command (try 'help')\n");
	}
}

/* Read all pending characters from the host and execute complete lines. */
static void poll_input(void)
{
	unsigned char c;

	while (uart_poll_in(cdc_dev, &c) == 0) {
		if (c == '\r') {
			continue;
		}
		if (c == '\n') {
			line[line_len] = '\0';
			handle_command(line);
			line_len = 0;
			continue;
		}
		if (line_len < sizeof(line) - 1u) {
			/* store lower case so commands are case-insensitive */
			line[line_len++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
		}
	}
}

/* Track the DTR line: the host opened or closed the port. */
static void poll_dtr(void)
{
	uint32_t dtr = 0;

	if (uart_line_ctrl_get(cdc_dev, UART_LINE_CTRL_DTR, &dtr) != 0) {
		return;
	}

	if (dtr != 0u && !host_connected) {
		host_connected = true;
		line_len = 0;
		/*
		 * A new host always starts in the compatible XN297L mode: a BLE
		 * capture of a previous host does not survive the port close.
		 */
		if (mode == MODE_BLE) {
			backend_stop();
			running = false;
			mode = MODE_XN297L;
			update_state_leds();
		}
		out_enable(true);
		out_str("I XN297L sniffer ready\n");
		print_info();
	} else if (dtr == 0u && host_connected) {
		host_connected = false;
		out_enable(false);
	}
}

/* Longest report line: "B ..." with 255 byte payload = about 600 characters. */
#define REPORT_LINE_MAX 640u

/* Send one XN297L packet report line ("P ..."). */
static void report_packet(const struct radio_packet *pkt)
{
	out_str("P ");
	out_u32(pkt->timestamp_us);
	out_str(" ");
	out_u32(pkt->channel);
	out_str(" ");
	out_i32(pkt->rssi_dbm);
	out_str(" ");
	out_hex(cfg.sync, cfg.sync_len);   /* sync word first ...           */
	out_hex(pkt->data, pkt->len);      /* ... then the captured bytes   */
	out_str("\n");
}

/*
 * Send one BLE packet report line ("B ...").
 * hex = access address + PDU header (2) + payload + CRC (3), upper case.
 */
static void report_ble_packet(const struct ble_packet *p)
{
	out_str("B ");
	out_u32(p->t_us);
	out_str(" ");
	out_u32(p->channel);
	out_str(" ");
	out_i32(p->rssi);
	out_str(" ");
	out_u32(p->phy);
	out_str(" ");
	/* flags as hex without prefix (one or two digits) */
	out_hex(&p->flags, 1);
	out_str(" ");
	out_u32(p->evt);
	out_str(" ");
	/* access address in on-air byte order (least significant byte first) */
	const uint8_t aa[4] = { (uint8_t)p->aa, (uint8_t)(p->aa >> 8), (uint8_t)(p->aa >> 16),
				(uint8_t)(p->aa >> 24) };

	out_hex(aa, sizeof(aa));
	out_hex(p->raw, 2u + (size_t)p->raw[1]);   /* S0 + LENGTH + payload */
	out_hex(p->crc, sizeof(p->crc));
	out_str("\n");
}

/* Print a 5 byte channel map as hex (channel 0 = lowest bit of the first byte). */
static void out_chmap(const uint8_t map[BLE_CHMAP_LEN])
{
	out_hex(map, BLE_CHMAP_LEN);
}

/* Print " <key>=<value>" for a decimal value. */
static void out_kv_u32(const char *key, uint32_t value)
{
	out_str(" ");
	out_str(key);
	out_str("=");
	out_u32(value);
}

/*
 * Send a status line about the followed connection ("I conn ...", see the
 * command overview at the top of this file).
 */
static void report_conn_status(const struct ble_packet *p)
{
	const struct ble_conn_info *i = &p->info;

	switch (p->kind) {
	case BLE_KIND_CONN_NEW: {
		const uint8_t aa_be[4] = { (uint8_t)(i->access_address >> 24),
					   (uint8_t)(i->access_address >> 16),
					   (uint8_t)(i->access_address >> 8),
					   (uint8_t)i->access_address };
		const uint8_t crc_be[3] = { (uint8_t)(i->crc_init >> 16), (uint8_t)(i->crc_init >> 8),
					    (uint8_t)i->crc_init };

		out_str("I conn new aa=");
		out_hex(aa_be, sizeof(aa_be));
		out_str(" crcinit=");
		out_hex(crc_be, sizeof(crc_be));
		out_kv_u32("int", i->interval);
		out_kv_u32("lat", i->latency);
		out_kv_u32("to", i->timeout);
		out_str(" map=");
		out_chmap(i->chmap);
		out_kv_u32("hop", i->hop);
		out_kv_u32("chsel", i->csa);
		out_kv_u32("sca", i->sca);
		break;
	}
	case BLE_KIND_CONN_UPD:
		out_str("I conn upd");
		out_kv_u32("evt", i->counter);
		out_kv_u32("int", i->interval);
		out_kv_u32("lat", i->latency);
		out_kv_u32("to", i->timeout);
		out_str(" map=");
		out_chmap(i->chmap);
		break;
	default:
		out_str("I conn lost reason=");
		out_str(i->reason == BLE_LOST_TERMINATE ? "terminate" :
			i->reason == BLE_LOST_ESTABLISH ? "establish" : "timeout");
		out_kv_u32("evt", i->counter);
		break;
	}
	out_kv_u32("t", p->t_us);
	out_str("\n");
}

/* Tell the host about reports lost in the dongle (queue overflow) or on the way (USB too slow). */
static void report_drops(void)
{
	/* No host: nobody can read the count, so discard it silently. */
	if (!out_is_enabled()) {
		(void)out_take_drops();
		if (mode == MODE_BLE) {
			(void)ble_radio_take_drops();
		}
		return;
	}
	/* Only take (and thereby clear) the counters when the line fits, else keep them for later. */
	if (!out_reserve(REPORT_LINE_MAX)) {
		return;
	}

	uint32_t lost = out_take_drops();

	if (mode == MODE_BLE) {
		lost += ble_radio_take_drops();
	}
	if (lost != 0u) {
		out_str("I drop n=");
		out_u32(lost);
		out_str("\n");
	}
}

/*
 * Report all packets that the active backend has finished. A packet is
 * dropped (and counted) instead of blocking if the output ring is full.
 */
static void report_packets(void)
{
	static struct radio_packet pkt;   /* static: keep it off the stack */

	if (mode == MODE_BLE) {
		const struct ble_packet *p;

		while ((p = ble_radio_peek()) != NULL) {
			if (out_reserve(REPORT_LINE_MAX)) {
				if (p->kind == BLE_KIND_PACKET) {
					report_ble_packet(p);
				} else {
					report_conn_status(p);
				}
			} else if (out_is_enabled()) {
				out_note_drop();   /* only a connected host can be told about it */
			}
			ble_radio_release();
			gpio_pin_set_dt(&led_green, 1);
			green_off_ms = k_uptime_get() + 20;
		}
	} else {
		while (radio_poll(&pkt)) {
			if (out_reserve(REPORT_LINE_MAX)) {
				report_packet(&pkt);
			} else if (out_is_enabled()) {
				out_note_drop();   /* only a connected host can be told about it */
			}
			gpio_pin_set_dt(&led_green, 1);
			green_off_ms = k_uptime_get() + 20;
		}
	}
	report_drops();
}

/* ------------------------------------------------------------------------ */
/* Main                                                                      */
/* ------------------------------------------------------------------------ */

/* Status callback of the USB stack: remember that a host talks to us. */
static void usb_status_cb(enum usb_dc_status_code status, const uint8_t *param)
{
	ARG_UNUSED(param);
	if (status == USB_DC_RESET || status == USB_DC_CONNECTED || status == USB_DC_CONFIGURED) {
		usb_host_seen = true;
	}
	if (status == USB_DC_CONFIGURED) {
		stage_advance(BOOT_STAGE_USB_CONFIGURED);
	}
}

/*
 * Re-attach USB when the dongle sits on a powered port but no host ever
 * reset the bus (observed on hardware after a flash with the bootloader that
 * was entered by command: steady red LED, absent from lsusb, cured by a pin
 * reset). usb_disable()/usb_enable() makes the driver redo the whole power
 * handshake (USBDETECTED/USBPWRRDY, pull-up). Bounded to USB_REATTACH_MAX
 * tries; without VBUS (battery, no host) nothing is done.
 */
static void usb_watchdog(void)
{
	static int64_t deadline;
	static int tries;

	if (usb_host_seen || tries >= USB_REATTACH_MAX) {
		return;
	}
	if (deadline == 0) {
		deadline = k_uptime_get() + USB_HOST_TIMEOUT_MS;
		return;
	}
	if (k_uptime_get() < deadline) {
		return;
	}
	if (nrf_power_usbregstatus_vbusdet_get(NRF_POWER)) {
		tries++;
		usb_disable();
		k_msleep(200);
		(void)usb_enable(usb_status_cb);
	}
	deadline = k_uptime_get() + USB_HOST_TIMEOUT_MS;
}

int main(void)
{
	int64_t last_dtr_check = 0;

	/* Very first: remember why we were reset and drop the bootloader magic */
	if (capture_boot_state()) {
		/*
		 * Started by the bootloader's soft reset (or power-on) and not yet
		 * reset once: leave a marker and restart through the bootloader,
		 * before clocks and USB are touched. The next boot sees the
		 * marker and goes on, so this happens at most once per cycle.
		 */
		stage_set(boot_marker_value());
		sys_reboot(SYS_REBOOT_COLD);
	}

	/* LEDs */
	gpio_pin_configure_dt(&led_red, GPIO_OUTPUT_INACTIVE);
	gpio_pin_configure_dt(&led_green, GPIO_OUTPUT_INACTIVE);
	gpio_pin_configure_dt(&led_blue, GPIO_OUTPUT_INACTIVE);
	update_state_leds();
	stage_advance(BOOT_STAGE_LED_INIT);

	/* The RADIO needs the HF crystal */
	if (radio_hfclk_start() != 0) {
		/* Without HFXO the RADIO cannot work: blink red forever */
		for (;;) {
			gpio_pin_toggle_dt(&led_red);
			k_msleep(200);
		}
	}

	stage_advance(BOOT_STAGE_HFXO);

	/* USB CDC ACM */
	out_init(cdc_dev);
	stage_advance(BOOT_STAGE_USB_ENABLING);
	if (!device_is_ready(cdc_dev) || usb_enable(usb_status_cb) != 0) {
		for (;;) {
			gpio_pin_toggle_dt(&led_red);
			k_msleep(1000);
		}
	}
	stage_advance(BOOT_STAGE_USB_ENABLED);
	stage_advance(BOOT_STAGE_MAIN_LOOP);

	for (;;) {
		/* Commands from the host */
		poll_input();

		/* Port opened/closed? (checked every 50 ms) */
		if (k_uptime_get() - last_dtr_check >= 50) {
			last_dtr_check = k_uptime_get();
			poll_dtr();
		}

		/* Recover from a USB stack that never attached to the host */
		usb_watchdog();

		/* Received packets (drain everything that is available) */
		report_packets();

		/* Hand queued output to the USB stack */
		out_flush();

		/* Packet LED: short green flash */
		if (green_off_ms != 0 && k_uptime_get() >= green_off_ms) {
			gpio_pin_set_dt(&led_green, 0);
			green_off_ms = 0;
		}

		/*
		 * Give the USB stack time to run. While receiving, poll the
		 * RADIO roughly every 60 us (a 40 byte packet takes ~350 us
		 * at 1 Mbps); while stopped, a slower loop is fine.
		 */
		if (running && mode == MODE_XN297L) {
			k_usleep(50);
		} else if (running) {
			k_usleep(500);          /* BLE: the RADIO interrupt does the work */
		} else {
			k_msleep(5);
		}
	}

	return 0;
}
