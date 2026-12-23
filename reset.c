/* --reset: reboot a pwned device from the ROM, over exec.c. */
#include "reset.h"
#include "exec.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

bool
reset_device(usb_handle_t *handle, const device_config_t *cfg) {
	uint64_t args[EXEC_NARGS] = { 0 };
	uint64_t rv = 0, func;
	const char *e = getenv("PWNAGE_RESET_FUNC");
	bool seq_ok, ok = true;

	func = e != NULL ? strtoull(e, NULL, 0) : (cfg != NULL ? cfg->cm8.reset_func : 0);
	/* arm64 memc splits MMIO writes into byte stores, so an arm64 sequence needs the str gadget. */
	seq_ok = cfg != NULL && cfg->cm8.nreset_seq != 0 &&
	         (cfg->cm8.store32_gadget != 0 || !(cfg->chip_flags & CHIP_ARM64));
	if(cfg == NULL || (func == 0 && cfg->cm8.reset_reg == 0 && !seq_ok)) {
		fputs("ERROR: --reset is not supported on this device yet.\n", stderr);
		return false;
	}
	if(!exec_open(handle, cfg)) {
		return false;
	}
	exec_expect_reboot(true);   /* the arming exec reboots the device; don't wait for it */
	if(func != 0) {
		printf("Resetting via SecureROM 0x%" PRIx64 "...\n", func);
		exec_call(handle, cfg, func, args, NULL, 0, NULL, 0, &rv);
	} else if(seq_ok) {
		bool gadget = cfg->cm8.store32_gadget != 0;
		unsigned i;

		printf("Resetting via the watchdog (0x%" PRIx64 ")...\n", cfg->cm8.reset_seq[0].reg & ~(uint64_t)0xFFF);
		for(i = 0; i < cfg->cm8.nreset_seq; ++i) {
			uint64_t reg = cfg->cm8.reset_seq[i].reg;
			uint32_t val = cfg->cm8.reset_seq[i].val;
			bool wrote;

			DBG("reset: [0x%" PRIx64 "] <- 0x%" PRIX32 "\n", reg, val);
			if(gadget) {
				args[0] = reg - 4;   /* str w1,[x0,#4] */
				args[1] = val;
				wrote = exec_call(handle, cfg, cfg->cm8.store32_gadget, args, NULL, 0, NULL, 0, &rv) == EXEC_OK;
			} else {
				wrote = exec_write32(handle, cfg, reg, val);
			}
			if(!wrote && i + 1 < cfg->cm8.nreset_seq) {
				fprintf(stderr, "ERROR: watchdog write %u failed; not arming the reset.\n", i);
				ok = false;
				break;
			}
		}
	} else {
		printf("Resetting via 0x%" PRIx64 " <- 0x%" PRIx32 "...\n", cfg->cm8.reset_reg, cfg->cm8.reset_val);
		exec_write32(handle, cfg, cfg->cm8.reset_reg, cfg->cm8.reset_val);
	}
	exec_expect_reboot(false);
	exec_close(handle);
	return ok;
}
