/* --demote: clear the SoC's production-mode bit so JTAG can attach, over exec.c. */
#include "demote.h"
#include "exec.h"
#include <inttypes.h>
#include <stdio.h>

static bool
demote_rom(usb_handle_t *handle, const device_config_t *cfg) {
	uint64_t prod = 0;

	if(!exec_rom_call(handle, cfg, cfg->prod_mode_get, 0, &prod)) {
		return false;
	}
	printf("production mode: %u\n", (unsigned)(prod & 1));
	if((prod & 1) == 0) {
		puts("Already demoted.");
		return true;
	}
	if(!exec_rom_call(handle, cfg, cfg->prod_mode_clear, 0, NULL) || !exec_rom_call(handle, cfg, cfg->prod_mode_get, 0, &prod)) {
		return false;
	}
	if((prod & 1) != 0) {
		fputs("ERROR: Demotion failed (production mode still set).\n", stderr);
		return false;
	}
	puts("demote: success");
	return true;
}

bool
demote_device(usb_handle_t *handle, const device_config_t *cfg) {
	uint32_t value = 0, verify = 0;
	bool ret = false;

	if(cfg->demotion_reg == 0) {
		fprintf(stderr, "ERROR: Demotion is not supported on CPID 0x%" PRIX16 ".\n", cfg->cpid);
		return false;
	}
	if(!exec_open(handle, cfg)) {
		return false;
	}
	if(cfg->prod_mode_clear != 0) {
		ret = demote_rom(handle, cfg);
		exec_close(handle);
		return ret;
	}
	if(exec_read32(handle, cfg, cfg->demotion_reg, &value)) {
		printf("demotion register: 0x%08" PRIX32 "\n", value);
		if(value == 0 || value == 0xFFFFFFFFU) {
			fprintf(stderr, "ERROR: Implausible value at 0x%" PRIX64 " (wrong demotion register?), not writing.\n", cfg->demotion_reg);
		} else if((value & 0x1U) == 0) {
			puts("Already demoted.");
			ret = true;
		} else if(exec_write32(handle, cfg, cfg->demotion_reg, value & ~0x1U) &&
		          exec_read32(handle, cfg, cfg->demotion_reg, &verify)) {
			if(verify == value) {
				fputs("ERROR: Demotion failed (the register did not change).\n", stderr);
			} else {
				puts("demote: success");
				ret = true;
			}
		}
	}
	exec_close(handle);
	return ret;
}
