/* -l: raw image boot over exec.c. */
#include "boot.h"
#include "dfu.h"
#include "exec.h"
#include "pwnage2.h"
#include "util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "payloads/payload_boot.h"
#include "payloads/payload_boot_watch.h"

#define ARM_RESET_VECTOR 0xEA00000EU
#define PATCH_MAGIC 0xDEAD0001U

typedef struct {
	uint32_t magic, magic2, function;
	uint8_t padding[4];
} usb_command_t;

typedef struct __attribute__((packed)) {
	uint32_t loadaddr, security_consolidate_environment, security_sidp_seal_rom_manifest,
	         platform_get_boot_trampoline, platform_bootprep, usb_controller_stop,
	         interrupt_mask_all, timer_stop_all, clocks_quiesce, enter_critical_section,
	         arch_cpu_quiesce;
} payload_offsets_watch_t;

typedef struct __attribute__((packed)) {
	uint32_t loadaddr, imageaddr, imagesize, memmove, platform_get_boot_trampoline,
	         platform_bootprep, usb_quiesce_no_free, interrupt_mask_all, timer_stop_all,
	         clocks_quiesce, enter_critical_section, arch_cpu_quiesce, prepare_and_jump;
} payload_offsets_t;

static void *
find_bytes(const void *data, size_t length, const void *needle, size_t size) {
	const unsigned char *bytes = data;
	size_t i;

	if(size == 0 || size > length) {
		return NULL;
	}
	for(i = 0; i <= length - size; ++i) {
		if(bytes[i] == *(const unsigned char *)needle && memcmp(bytes + i, needle, size) == 0) {
			return (void *)(bytes + i);
		}
	}
	return NULL;
}

/* Copy a boot payload to dst with offsets written over its PATCH_MAGIC marker. */
static bool
place_boot_payload(unsigned char *dst, const unsigned char *bin, size_t bin_len, const void *offsets, size_t offsets_len) {
	uint32_t magic = PATCH_MAGIC;
	unsigned char *marker;

	memcpy(dst, bin, bin_len);
	marker = find_bytes(dst, bin_len, &magic, sizeof(magic));
	if(marker == NULL || bin_len - (size_t)(marker - dst) < offsets_len) {
		fputs("ERROR: The boot payload has no offset table.\n", stderr);
		return false;
	}
	memcpy(marker, offsets, offsets_len);
	return true;
}

static bool
fits_load_area(const device_config_t *cfg, size_t command_length) {
	if(command_length > cfg->loadsize) {
		fprintf(stderr, "ERROR: Image too big by %zu bytes.\n", command_length - cfg->loadsize);
		return false;
	}
	return true;
}

static bool
boot_watch(usb_handle_t *handle, const device_config_t *cfg, const uint8_t *bootloader, size_t bootloader_length) {
	const watch_boot_t *wb = &cfg->watch_boot;
	payload_offsets_watch_t off = {
		cfg->loadaddr, wb->security_consolidate_environment, wb->security_sidp_seal_rom_manifest,
		wb->platform_get_boot_trampoline, wb->platform_bootprep, wb->usb_controller_stop,
		wb->interrupt_mask_all, wb->timer_stop_all, wb->clocks_quiesce, wb->enter_critical_section,
		wb->arch_cpu_quiesce
	};
	size_t command_length = payload_boot_watch_bin_len + bootloader_length;
	uint32_t func_ptr = cfg->loadaddr + (uint32_t)bootloader_length + 1, verify = 0;
	unsigned char *buffer;
	bool ret = false;

	if(!fits_load_area(cfg, command_length) || (buffer = calloc(1, command_length)) == NULL) {
		return false;
	}
	memcpy(buffer, bootloader, bootloader_length);
	if(place_boot_payload(buffer + bootloader_length, payload_boot_watch_bin, payload_boot_watch_bin_len, &off, sizeof(off)) &&
	   exec_write32(handle, cfg, wb->func_ptr, func_ptr) && exec_read32(handle, cfg, wb->func_ptr, &verify)) {
		if(verify != func_ptr) {
			fputs("ERROR: The boot function pointer did not take the new value.\n", stderr);
		} else if(exec_send(handle, cfg, buffer, command_length)) {
			/* The watch payload runs on the counter reset, not the exec trigger. */
			usb_ctrl(handle, DFU_REQ_OUT, DFU_CLR_STATUS, 0, 0, NULL, 0, 100);
			ret = true;
		}
	}
	free(buffer);
	return ret;
}

static bool
boot_classic(usb_handle_t *handle, const device_config_t *cfg, const uint8_t *bootloader, size_t bootloader_length) {
	const boot_config_t *b = &cfg->boot;
	size_t bootloader_offset = sizeof(usb_command_t);
	size_t payload_offset = bootloader_offset + bootloader_length;
	size_t command_length = payload_boot_bin_len + bootloader_length + sizeof(usb_command_t);
	payload_offsets_t off = {
		cfg->loadaddr, cfg->loadaddr + (uint32_t)bootloader_offset, (uint32_t)bootloader_length, b->memmove,
		b->platform_get_boot_trampoline, b->platform_bootprep, b->usb_quiesce_no_free, b->interrupt_mask_all,
		b->timer_stop_all, b->clocks_quiesce, b->enter_critical_section, b->arch_cpu_quiesce, b->prepare_and_jump
	};
	usb_command_t *command;
	unsigned char *buffer;
	bool ret = false;

	if(!fits_load_area(cfg, command_length) || (buffer = calloc(1, command_length)) == NULL) {
		return false;
	}
	command = (usb_command_t *)buffer;
	command->magic = command->magic2 = EXEC_MAGIC;
	command->function = cfg->loadaddr + (uint32_t)payload_offset + 1;
	memcpy(buffer + bootloader_offset, bootloader, bootloader_length);
	if(place_boot_payload(buffer + payload_offset, payload_boot_bin, payload_boot_bin_len, &off, sizeof(off)) &&
	   exec_send(handle, cfg, buffer, command_length)) {
		exec_fire(handle);
		ret = true;
	}
	free(buffer);
	return ret;
}

/* The checkm8-a5 rig's handler jumps straight to the uploaded image. */
static bool
boot_raw(usb_handle_t *handle, const device_config_t *cfg, const uint8_t *bootloader, size_t bootloader_length) {
	if(!exec_send(handle, cfg, bootloader, bootloader_length)) {
		return false;
	}
	exec_fire(handle);
	return true;
}

/* -l: hand the raw image to the device and trigger; the device then drops off USB. */
bool
boot_image(usb_handle_t *handle, const device_config_t *cfg, const char *image) {
	uint8_t *bootloader = NULL;
	size_t bootloader_length = 0;
	bool ret;

	if(!read_file(image, &bootloader, &bootloader_length, 4, SIZE_MAX)) {
		return false;
	}
	if(cfg->technique == TECH_PWNAGE2) {
		ret = pwnage2_boot(handle, bootloader, bootloader_length);
	} else if(get_le(bootloader, 4) != ARM_RESET_VECTOR) {
		fputs("ERROR: Image does not start with an ARM reset vector.\n", stderr);
		ret = false;
	} else if((ret = exec_open(handle, cfg))) {
		ret = cfg->technique == TECH_EXTERNAL
			? boot_raw(handle, cfg, bootloader, bootloader_length)
			: cfg->watch_boot.watch
				? boot_watch(handle, cfg, bootloader, bootloader_length)
				: boot_classic(handle, cfg, bootloader, bootloader_length);
		exec_close(handle);
	}
	if(ret) {
		puts("loaded iBoot.");
	}
	free(bootloader);
	return ret;
}
