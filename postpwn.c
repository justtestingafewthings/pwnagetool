/* After -p: repair what the pwn damaged and put the ROM back in dfuIDLE, so a plain
 * irecovery -f works. */
#include "postpwn.h"
#include "checkm8_a8.h"
#include "dfu.h"
#include "exec.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>

/* Only writes words that are still zero (or already repaired); any other value means the
 * heap layout differs from the one the table was taken from. */
static void
repair_heap(usb_handle_t *handle, const device_config_t *cfg) {
	uint32_t cur[8];
	unsigned i;

	for(i = 0; i < cfg->cm8.nheap_fix; ++i) {
		if(!exec_read32(handle, cfg, cfg->cm8.heap_fix[i].addr, &cur[i])) {
			return;
		}
		if(cur[i] != 0 && cur[i] != cfg->cm8.heap_fix[i].val) {
			DBG("heap: 0x%08" PRIX32 " = 0x%08" PRIX32 ", unexpected; not repairing\n", cfg->cm8.heap_fix[i].addr, cur[i]);
			return;
		}
	}
	for(i = 0; i < cfg->cm8.nheap_fix; ++i) {
		if(cur[i] == 0 && !exec_write32(handle, cfg, cfg->cm8.heap_fix[i].addr, cfg->cm8.heap_fix[i].val)) {
			DBG("heap: write to 0x%08" PRIX32 " failed\n", cfg->cm8.heap_fix[i].addr);
			return;
		}
	}
	if(cfg->cm8.nheap_fix != 0) {
		DBG("heap: block headers repaired\n");
	}
}

/* iBoot-2651 heaps (t8002/t8004) pad every allocation with a canary (byte j of an n-byte pad =
 * 0x100-n+j; block+0x38 = pad offset, +0x3c = pad length) that free() checks. The checkm8 armv7
 * payload writes 32 bytes of configuration descriptor into the two 25-byte descriptor buffers
 * (gUSBDescriptors[0..1]), over 7 canary bytes, so freeing them at DFU exit (irecovery -f)
 * panics. Restore the pads. */
static void
repair_canaries(usb_handle_t *handle, const device_config_t *cfg) {
	unsigned s;

	for(s = 0; cfg->cm8.descriptor_canaries && s < 2; ++s) {
		uint32_t p = 0, off = 0, len = 0, j, bad = 0;
		uint8_t pad[0x40];

		if(!exec_read32(handle, cfg, (uint32_t)cfg->cm8.gUSBDescriptors + 4 * s, &p) || p == 0 ||
		   !exec_read32(handle, cfg, p - 0x40U + 0x38, &off) || !exec_read32(handle, cfg, p - 0x40U + 0x3C, &len)) {
			continue;
		}
		if(len == 0 || len > sizeof(pad) || off < 0x40) {
			DBG("heap: canary at 0x%08" PRIX32 " has implausible pad (off 0x%" PRIX32 " len %" PRIu32 "), skipping\n", p, off, len);
			continue;
		}
		for(j = 0; j < len; j += 4) {
			uint32_t w = 0, k;

			if(!exec_read32(handle, cfg, p - 0x40U + off + j, &w)) {
				return;
			}
			for(k = 0; k < 4 && j + k < len; ++k) {
				bad += ((w >> (8 * k)) & 0xFF) != ((0x100 - len + j + k) & 0xFF);
			}
		}
		if(bad == 0) {
			continue;
		}
		for(j = 0; j < len; ++j) {
			pad[j] = (uint8_t)(0x100 - len + j);
		}
		if(!exec_write_buf(handle, cfg, p - 0x40U + off, pad, len)) {
			DBG("heap: canary repair at 0x%08" PRIX32 " failed\n", p);
			return;
		}
		DBG("heap: restored %" PRIu32 " of %" PRIu32 " canary bytes after 0x%08" PRIX32 "\n", bad, len, p);
	}
}

/* The pwn and the post-pwn exec traffic leave the ROM outside dfuIDLE, where a plain
 * irecovery -f only cleans up and fails. */
void
postpwn_cleanup(usb_handle_t *handle, const device_config_t *cfg) {
	int attempt;
	/* checkm8: never ABORT. It ends the DFU wait: 8947 then normal-boots, and the re-entered DFU
	 * re-installs the ROM's request handler over the exec hook. armv7 rewrites the ROM's DFU state;
	 * the arm64 handler leaves dfuIDLE after any command, so a no-op echo is enough. */
	if(cfg->technique == TECH_CHECKM8 && cfg->cm8.dfu_state != 0) {
		int st = -1;

		if(exec_open(handle, cfg)) {
			if((cfg->chip_flags & CHIP_ARM64)) {
				if(cfg->cm8.dfu_bus_reset_fn != 0) {
					/* Gaster's A8+ payloads clear the bus-reset handler. The handler's stub ends DFU
					 * like the ROM's, after unhooking (A10 crashes booting an image with the hook in). */
					if(!exec_write64(handle, cfg, cfg->cm8.dfu_handle_bus_reset, checkm8_a8_handler_addr(cfg) + 8)) {
						DBG("idle: installing the bus-reset handler failed\n");
					}
				} else if(!exec_echo(handle, cfg, false)) {
					DBG("idle: echo failed\n");
				}
			} else {
				repair_heap(handle, cfg);
				repair_canaries(handle, cfg);
				if(!exec_reset_dfu_state(handle, cfg)) {
					DBG("idle: DFU state rewrite failed\n");
				}
			}
			exec_close(handle);
		}
		if(usb_acquire(handle, USB_ACQUIRE_TIMEOUT)) {
			st = dfu_get_state(handle);
			usb_release(handle);
		}
		DBG("idle: DFU state now %d\n", st);
		return;
	}
	for(attempt = 0; attempt < 3; ++attempt) {
		bool idle;

		if(!usb_acquire(handle, USB_ACQUIRE_TIMEOUT)) {
			DBG("idle: device not found\n");
			return;
		}
		idle = dfu_to_idle(handle);
		usb_release(handle);
		if(idle) {
			return;
		}
		DBG("idle: not in dfuIDLE yet, reconnecting\n");
		sleep_ms(500);
	}
	DBG("idle: device did not return to dfuIDLE\n");
}
