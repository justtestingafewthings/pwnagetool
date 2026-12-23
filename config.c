/* Device routing table: checkm8 offsets from gaster, demotion regs from ipwndfu,
 * legacy/external by CPID. */
#include "config.h"
#include <string.h>

/* arm64 checkm8: pwn + GID decrypt (native boot deferred; no known demote reg). */
#define CM8  (CAP_PWN | CAP_DECRYPT)
/* arm64 checkm8 with a known demotion register: adds 64-bit-memc demote. */
#define CM8_DEM  (CAP_PWN | CAP_DECRYPT | CAP_DEMOTE)
/* armv7/armv7k checkm8 with a ported exec-protocol boot + demote. */
#define CM8_FULL (CAP_PWN | CAP_DECRYPT | CAP_BOOT | CAP_DEMOTE)

#define THUMB_RET0     0x47702000U /* movs r0, #0; bx lr */

/* A6/A6X (1145.3 / 1145.3.3, same layout): image3ValidateSignature (0x4370) → return 0,
 * and image3_load's trusted path (0x4d10 bne.w 0x49c6 into the tag constraints) →
 * b.w 0x4b5e, the label every constraint success exit reaches. */
#define A6_SIGPATCH(clean, icache) { .supported = true, .page = 0x4000, .ttbr0_base = 0x1007C000, \
	.arm_flush_tlbs = 0x698, .clean_lines = (clean), \
	.clean_block = 64, .invalidate_icache = (icache), \
	.words = { { 0x4370, THUMB_RET0, 0xFFFFFFFF }, { 0x4D10, 0xBF25F7FFU, 0xFFFFFFFF } }, .nwords = 2 }

#define A64_MOV_W1_1   0x52800021U
#define A64_STRB_W1(o) (0x390003E1U | ((uint32_t)(o) << 10))
#define A64_NOP        0xD503201FU
/* image4_load's check_untrusted (iBoot image4_wrapper.c): instead of rolling the
 * image properties back and enforcing the untrusted-execution policy, set
 * enable_keys (so encrypted payloads are GID-decrypted and keys stay on, as
 * rmsigchks' s5l8960x patch does), valid_effective_production_status,
 * effective_security_mode and valid_effective_security_mode (rmsigchks' t8011
 * patch). Offsets come from each ROM's own uses of those bytes; the remaining
 * policy instructions are nopped per chip. */
#define UNTRUSTED_OK(z, ek, vp, es, vs) \
	{ (z), A64_MOV_W1_1 }, { (z) + 4, A64_STRB_W1(ek) }, { (z) + 8, A64_STRB_W1(vp) }, \
	{ (z) + 12, A64_STRB_W1(es) }, { (z) + 16, A64_STRB_W1(vs) }
#define A9_SYS_WDT_RESET { { 0x2102B001C, 0 }, { 0x2102B0014, 1 }, { 0x2102B0010, 0x80000000U }, \
	{ 0x2102B001C, 4 }, { 0x2102B0010, 0 } }
/* s7002 iBoot wdt_system_reset: PMGR SYS watchdog (PMGR_BASE 0x46C00000 + 0x2701x). */
#define S7002_SYS_WDT_RESET { { 0x46C2701C, 0 }, { 0x46C27014, 1 }, { 0x46C27010, 0x80000000U }, \
	{ 0x46C2701C, 4 }, { 0x46C27010, 0 } }
/* s5l8940x iBoot wdt_chip_reset (PMGR_WDG_VERSION 0): PMGR_BASE 0x3F100000 + 0x302C/3024/3020. */
#define S5L8940_WDT_RESET { { 0x3F10302C, 0 }, { 0x3F103024, 1 }, { 0x3F103020, 0x80000000U }, \
	{ 0x3F10302C, 4 }, { 0x3F103020, 0 } }

static const device_config_t configs[] = {
	/* ---- checkm8 (matched by SRTG) ---- */
	{ .srtg = " SRTG:[iBoot-1145.3]", .cpid = 0x8950, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_DORA, .demotion_reg = 0x3F500000,
	  .loadaddr = 0x10000000, .loadsize = 0x60000,
	  .boot = { .memmove = 0x9ACC, .platform_get_boot_trampoline = 0x6E84 + 1, .platform_bootprep = 0x562C + 1,
		.usb_quiesce_no_free = 0x381C + 1, .interrupt_mask_all = 0xDC4 + 1, .timer_stop_all = 0xAF40 + 1,
		.clocks_quiesce = 0x5C38 + 1, .enter_critical_section = 0x6340 + 1, .arch_cpu_quiesce = 0x6ECC + 1 },
	  .cm8 = {
		.config_large_leak = 659, .config_overwrite_pad = 0x640, .memcpy_addr = 0x9ACC, .aes_crypto_cmd = 0x7301,
		.gUSBSerialNumber = 0x10061F80, .dfu_handle_request = 0x10061A24,
		.dfu_state = 0x10061A64, .dfu_status = 0x10061A4C, .dfu_total_received = 0x10061A7C,
		.usb_core_do_transfer = 0x7621, .dfu_handle_bus_reset = 0x10061A3C, .insecure_memory_base = 0x10000000,
		.handle_interface_request = 0x8161, .usb_create_string_descriptor = 0x7C55, .usb_serial_number_string_descriptor = 0x100600D8,
		.gUSBDescriptors = 0x10061988, .payload_dest = 0x10079800,
		.reset_func = 0x5F39 },
	  .sigpatch = A6_SIGPATCH(0x6B80, 0x6C38) },
	{ .srtg = " SRTG:[iBoot-1145.3.3]", .cpid = 0x8955, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_DORA, .demotion_reg = 0x3F500000,
	  .loadaddr = 0x10000000, .loadsize = 0x60000,
	  .boot = { .memmove = 0x9B0C, .platform_get_boot_trampoline = 0x6EC4 + 1, .platform_bootprep = 0x5628 + 1,
		.usb_quiesce_no_free = 0x381C + 1, .interrupt_mask_all = 0xDC4 + 1, .timer_stop_all = 0xAB7E + 1,
		.clocks_quiesce = 0x5C70 + 1, .enter_critical_section = 0x6380 + 1, .arch_cpu_quiesce = 0x6F0C + 1 },
	  .cm8 = {
		.config_large_leak = 659, .config_overwrite_pad = 0x640, .memcpy_addr = 0x9B0C, .aes_crypto_cmd = 0x7341,
		.gUSBSerialNumber = 0x10061F80, .dfu_handle_request = 0x10061A24,
		.dfu_state = 0x10061A64, .dfu_status = 0x10061A4C, .dfu_total_received = 0x10061A7C,
		.usb_core_do_transfer = 0x7661, .dfu_handle_bus_reset = 0x10061A3C, .insecure_memory_base = 0x10000000,
		.handle_interface_request = 0x81A1, .usb_create_string_descriptor = 0x7C95, .usb_serial_number_string_descriptor = 0x100600D8,
		.gUSBDescriptors = 0x10061988, .payload_dest = 0x10079800,
		.reset_func = 0x5F79 },
	  .sigpatch = A6_SIGPATCH(0x6BC0, 0x6C78) },
	{ .srtg = " SRTG:[iBoot-1458.2]", .cpid = 0x8947, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_IPWNDER32, .demotion_reg = 0x3F500000,
	  .loadaddr = 0x34000000, .loadsize = 0x2C000,
	  .boot = { .memmove = 0x9A3C, .platform_get_boot_trampoline = 0x6C74 + 1, .platform_bootprep = 0x4EB0 + 1,
		.usb_quiesce_no_free = 0x324C + 1, .interrupt_mask_all = 0xD88 + 1, .timer_stop_all = 0xA338 + 1,
		.clocks_quiesce = 0x5A88 + 1, .enter_critical_section = 0x6054 + 1, .arch_cpu_quiesce = 0x6C44 + 1 },
	  .cm8 = {
		.config_large_leak = 626, .config_overwrite_pad = 0x674, .memcpy_addr = 0x9A3C, .aes_crypto_cmd = 0x7061,
		.gUSBSerialNumber = 0x3402DDF8, .dfu_handle_request = 0x3402D92C,
		.dfu_state = 0x3402D8D4, .dfu_status = 0x3402D8D8, .dfu_total_received = 0x3402D8F4,
		/* {prev_size<<2, this_size} in 32-byte units: usb_core+12 and +16 config descriptors
		 * after the 65-block io_buffer, then the hijacked io_request (0x3402E980 has prev_size 2). */
		.heap_fix = { { 0x3402E8C0, 65 << 2 }, { 0x3402E8C4, 2 }, { 0x3402E900, 2 << 2 }, { 0x3402E904, 2 },
		              { 0x3402E940, 2 << 2 }, { 0x3402E944, 2 } },
		.nheap_fix = 6,
		.usb_core_do_transfer = 0x79ED, .dfu_handle_bus_reset = 0x3402D944, .insecure_memory_base = 0x34000000,
		.handle_interface_request = 0x7BC9, .usb_create_string_descriptor = 0x72A9, .usb_serial_number_string_descriptor = 0x3402C2DA,
		.gUSBDescriptors = 0x3402D87C, .payload_dest = 0x34039800,
		.reset_func = 0x5B71 },
	  /* image3ValidateSignature (0x3f1c) → return 0: its caller in image3_load (0x4574) clears
	   * imageIncludesConstraints first, so constraints are skipped too. */
	  .sigpatch = { .supported = true, .page = 0x3000, .ttbr0_base = 0x3403C000,
		.arm_flush_tlbs = 0x69C, .clean_lines = 0x6840, .clean_block = 256, .invalidate_icache = 0x6998,
		.words = { { 0x3F1C, THUMB_RET0, 0xFFFFFFFF } }, .nwords = 1 } },
	{ .srtg = " SRTG:[iBoot-1704.10]", .cpid = 0x8960, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_DORA, .demotion_reg = 0x20E02A000,
	  .prod_mode_get = 0x100008000, .prod_mode_clear = 0x100008030, .cm8 = {
		.config_large_leak = 7942, .config_overwrite_pad = 0x5C0, .patch_addr = 0x100005CE0, .memcpy_addr = 0x10000ED50,
		.aes_crypto_cmd = 0x10000B9A8, .boot_tramp_end = 0x1800E1000, .gUSBSerialNumber = 0x180086CDC, .dfu_handle_request = 0x180086C70,
		.usb_core_do_transfer = 0x10000CC78, .dfu_handle_bus_reset = 0x180086CA0,
		.dfu_state = 0x180086CC4, .dfu_status = 0x180086CC5, .dfu_total_received = 0x180086C28, .insecure_memory_base = 0x180380000,
		.handle_interface_request = 0x10000CFB4, .usb_create_string_descriptor = 0x10000BFEC, .usb_serial_number_string_descriptor = 0x180080562,
		.gUSBDescriptors = 0x180086B58, .payload_dest = 0x18037FC00,
		/* rmsigchks s5l8960x (Linus Henze), applied after the pwn: A7 runs the dora flow. */
		.sigpatch64 = { { 0x1000054E4, A64_NOP }, { 0x1000054B4, A64_MOV_W1_1 }, { 0x1000054B8, A64_STRB_W1(0xA7) },
			{ 0x1000054BC, A64_NOP }, { 0x1000054C0, A64_STRB_W1(0xA9) }, { 0x1000054C4, A64_STRB_W1(0xAA) },
			{ 0x1000054C8, A64_NOP }, { 0x1000054CC, A64_NOP }, { 0x1000054D0, A64_NOP }, { 0x1000054D4, A64_NOP } },
		.nsigpatch64 = 10, .reset_func = 0x100000EBC } },
	{ .srtg = " SRTG:[iBoot-1991.0.0.2.16]", .cpid = 0x7001, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64, .demotion_reg = 0x20E02A000,
	  .prod_mode_get = 0x10000D000, .prod_mode_clear = 0x10000D030, .cm8 = {
		.config_overwrite_pad = 0x500, .patch_addr = 0x10000AD04, .memcpy_addr = 0x100013F10, .aes_crypto_cmd = 0x100010A90,
		.boot_tramp_end = 0x1800E1000, .gUSBSerialNumber = 0x180088E48, .dfu_handle_request = 0x180088DF8,
		.usb_core_do_transfer = 0x100011BB4, .dfu_handle_bus_reset = 0x180088E18,
		.dfu_state = 0x180088D72, .dfu_status = 0x180088D84, .dfu_total_received = 0x180088D7C, .dfu_bus_reset_fn = 0x100012210, .insecure_memory_base = 0x180380000,
		.handle_interface_request = 0x100011EE4, .usb_create_string_descriptor = 0x100011074, .usb_serial_number_string_descriptor = 0x180080C2A,
		/* 0x10000A71C (mov w9, #0: trustedImage = false) is kept. */
		.sigpatch64 = { { 0x10000A70C, A64_MOV_W1_1 }, { 0x10000A710, A64_STRB_W1(66) }, { 0x10000A714, A64_STRB_W1(69) },
			{ 0x10000A718, A64_STRB_W1(70) }, { 0x10000A720, A64_STRB_W1(71) } },
		.nsigpatch64 = 5, .reset_func = 0x1000013AC } },
	{ .srtg = " SRTG:[iBoot-1992.0.0.1.19]", .cpid = 0x7000, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64, .demotion_reg = 0x20E02A000,
	  .prod_mode_get = 0x10000A000, .prod_mode_clear = 0x10000A030, .cm8 = {
		.config_overwrite_pad = 0x500, .patch_addr = 0x100007E98, .memcpy_addr = 0x100010E70, .aes_crypto_cmd = 0x10000DA90,
		.boot_tramp_end = 0x1800E1000, .gUSBSerialNumber = 0x1800888C8, .dfu_handle_request = 0x180088878,
		.usb_core_do_transfer = 0x10000EBB4, .dfu_handle_bus_reset = 0x180088898,
		.dfu_state = 0x1800887F2, .dfu_status = 0x180088804, .dfu_total_received = 0x1800887FC, .dfu_bus_reset_fn = 0x10000F210, .insecure_memory_base = 0x180380000,
		.handle_interface_request = 0x10000EEE4, .usb_create_string_descriptor = 0x10000E074, .usb_serial_number_string_descriptor = 0x18008062A,
		/* 0x1000078BC (mov w9, #0: trustedImage = false) is kept. */
		.sigpatch64 = { { 0x1000078AC, A64_MOV_W1_1 }, { 0x1000078B0, A64_STRB_W1(66) }, { 0x1000078B4, A64_STRB_W1(69) },
			{ 0x1000078B8, A64_STRB_W1(70) }, { 0x1000078C0, A64_STRB_W1(71) } },
		.nsigpatch64 = 5, .reset_func = 0x10000138C } },
	{ .srtg = " SRTG:[iBoot-2098.0.0.2.4]", .cpid = 0x7002, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_IPWNDER32, .demotion_reg = 0x46C2A000,
	  .loadaddr = 0x46018000, .loadsize = 0x30000, .cm8 = {
		.config_hole = 80, .config_overwrite_pad = 0x300, .memcpy_addr = 0x89F4, .aes_crypto_cmd = 0x6341, .gUSBSerialNumber = 0x46005958,
		.dfu_handle_request = 0x46005898, .usb_core_do_transfer = 0x6E59,
		.dfu_state = 0x46005838, .dfu_status = 0x4600583C, .dfu_total_received = 0x46005860,
		.dfu_handle_bus_reset = 0x460058B0, .insecure_memory_base = 0x46018000, .handle_interface_request = 0x7081,
		.usb_create_string_descriptor = 0x6745, .usb_serial_number_string_descriptor = 0x4600034A,
		.gUSBDescriptors = 0x460057D8, .payload_dest = 0x46007800,
		.reset_seq = S7002_SYS_WDT_RESET, .nreset_seq = 5 },
	  .watch_boot = { .watch = true, .func_ptr = 0x4600FFA4,
		.security_consolidate_environment = 0x59DC + 1, .security_sidp_seal_rom_manifest = 0x2218 + 1,
		.platform_get_boot_trampoline = 0x46D8 + 1, .platform_bootprep = 0x42F4 + 1, .usb_controller_stop = 0x26FC + 1,
		.timer_stop_all = 0xD98 + 1, .interrupt_mask_all = 0x4C8C + 1, .clocks_quiesce = 0x4C0C + 1,
		.enter_critical_section = 0x50B0 + 1, .arch_cpu_quiesce = 0x5F24 + 1 },
	  /* UNTRUSTED_OK in Thumb at image4_load check_untrusted (0x3942): movs r0,#1 so the kept
	   * stores to enable_keys (50) and the valid/effective fields (53/54/55) write 1, the other
	   * rollback stores and both policy bne.w nopped; movs r1,#0 (untrusted) kept. */
	  .sigpatch = { .supported = true, .page = 0x3000, .ttbr0_base = 0x46008000,
		.arm_flush_tlbs = 0x69C, .clean_lines = 0x5A44, .clean_block = 512, .invalidate_icache = 0x5C90,
		.words = { { 0x3940, 0x00010000U, 0x00FF0000U }, { 0x3948, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x394C, 0x8000F3AFU, 0xFFFFFFFFU }, { 0x3950, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x3958, 0x8000F3AFU, 0xFFFFFFFFU }, { 0x3968, 0xF3AF0000U, 0xFFFF0000U },
			{ 0x396C, 0x00000000U, 0x000000FFU }, { 0x3974, 0xF3AF0000U, 0xFFFF0000U },
			{ 0x3978, 0x00000000U, 0x000000FFU } },
		.nwords = 9 } },
	{ .srtg = " SRTG:[iBoot-2234.0.0.2.22]", .cpid = 0x8003, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_A9_PAYLOAD, .demotion_reg = 0x2102BC000,
	  .prod_mode_get = 0x10000A31C, .prod_mode_clear = 0x10000A34C, .cm8 = {
		.config_overwrite_pad = 0x500, .patch_addr = 0x10000812C, .ttbr0_addr = 0x1800C8000, .memcpy_addr = 0x100011030,
		.aes_crypto_cmd = 0x10000DAA0, .ttbr0_vrom_off = 0x400, .boot_tramp_end = 0x1800E1000, .gUSBSerialNumber = 0x180087958,
		.dfu_handle_request = 0x1800878F8, .usb_core_do_transfer = 0x10000EE78, .dfu_handle_bus_reset = 0x180087928,
		.dfu_state = 0x180087872, .dfu_status = 0x180087884, .dfu_total_received = 0x18008787C, .dfu_bus_reset_fn = 0x10000F4DC,
		.insecure_memory_base = 0x180380000, .handle_interface_request = 0x10000F1B0, .usb_create_string_descriptor = 0x10000E354,
		.usb_serial_number_string_descriptor = 0x1800807DA,
		.sigpatch64 = { UNTRUSTED_OK(0x10000791C, 322, 325, 326, 327) }, .nsigpatch64 = 5,
		.reset_seq = A9_SYS_WDT_RESET, .nreset_seq = 5, .store32_gadget = 0x10000BD28 } },
	{ .srtg = " SRTG:[iBoot-2234.0.0.3.3]", .cpid = 0x8000, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_A9_PAYLOAD, .demotion_reg = 0x2102BC000,
	  .prod_mode_get = 0x10000A51C, .prod_mode_clear = 0x10000A54C, .cm8 = {
		.config_overwrite_pad = 0x500, .patch_addr = 0x10000812C, .ttbr0_addr = 0x1800C8000, .memcpy_addr = 0x100011030,
		.aes_crypto_cmd = 0x10000DAA0, .ttbr0_vrom_off = 0x400, .boot_tramp_end = 0x1800E1000, .gUSBSerialNumber = 0x180087958,
		.dfu_handle_request = 0x1800878F8, .usb_core_do_transfer = 0x10000EE78, .dfu_handle_bus_reset = 0x180087928,
		.dfu_state = 0x180087872, .dfu_status = 0x180087884, .dfu_total_received = 0x18008787C, .dfu_bus_reset_fn = 0x10000F4DC,
		.insecure_memory_base = 0x180380000, .handle_interface_request = 0x10000F1B0, .usb_create_string_descriptor = 0x10000E354,
		.usb_serial_number_string_descriptor = 0x1800807DA,
		.sigpatch64 = { UNTRUSTED_OK(0x10000791C, 322, 325, 326, 327) }, .nsigpatch64 = 5,
		.reset_seq = A9_SYS_WDT_RESET, .nreset_seq = 5, .store32_gadget = 0x10000C0A4 } },
	{ .srtg = " SRTG:[iBoot-2481.0.0.2.1]", .cpid = 0x8001, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_L2_ALIAS, .demotion_reg = 0x2102BC000,
	  .prod_mode_get = 0x100008B78, .prod_mode_clear = 0x100008BA8, .cm8 = {
		.config_hole = 6, .config_overwrite_pad = 0x5C0, .tlbi = 0x100000404, .nop_gadget = 0x10000CD60, .ret_gadget = 0x100000118,
		.patch_addr = 0x100007668, .ttbr0_addr = 0x180050000, .func_gadget = 0x10000CD40, .write_ttbr0 = 0x1000003B4,
		.memcpy_addr = 0x1000106F0, .aes_crypto_cmd = 0x10000C9D4, .boot_tramp_end = 0x180044000, .ttbr0_vrom_off = 0x400,
		.ttbr0_sram_off = 0x600, .gUSBSerialNumber = 0x180047578, .dfu_handle_request = 0x18004C378, .usb_core_do_transfer = 0x10000DDA4,
		.dfu_handle_bus_reset = 0x18004C3A8,
		.dfu_state = 0x18004C2F2, .dfu_status = 0x18004C304, .dfu_total_received = 0x18004C2FC, .dfu_bus_reset_fn = 0x10000E3E0, .insecure_memory_base = 0x180000000, .handle_interface_request = 0x10000E0B4,
		.usb_create_string_descriptor = 0x10000D280, .usb_serial_number_string_descriptor = 0x18004486A,
		.sigpatch64 = { UNTRUSTED_OK(0x100006D34, 322, 325, 326, 327) }, .nsigpatch64 = 5, .reset_func = 0x100001398 } },
	{ .srtg = " SRTG:[iBoot-2651.0.0.1.31]", .cpid = 0x8002, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_IPWNDER32, .demotion_reg = 0x481BC000,
	  .loadaddr = 0x48818000, .loadsize = 0x108000, .cm8 = {
		.config_hole = 5, .config_overwrite_pad = 0x5C0, .memcpy_addr = 0xB6F8, .aes_crypto_cmd = 0x86DD, .gUSBSerialNumber = 0x48802AB8,
		.dfu_handle_request = 0x48806344, .usb_core_do_transfer = 0x9411,
		.dfu_state = 0x488062F2, .dfu_status = 0x4880630C, .dfu_total_received = 0x48806304,
		.dfu_handle_bus_reset = 0x4880635C, .insecure_memory_base = 0x48818000, .handle_interface_request = 0x95F1,
		.usb_create_string_descriptor = 0x8CA5, .usb_serial_number_string_descriptor = 0x4880037A,
		.gUSBDescriptors = 0x4880629C, .payload_dest = 0x48806E00, .descriptor_canaries = true, .reset_func = 0x6E99 },
	  .watch_boot = { .watch = true, .func_ptr = 0x48806148,
		.security_consolidate_environment = 0x7DF4 + 1, .security_sidp_seal_rom_manifest = 0x3444 + 1,
		.platform_get_boot_trampoline = 0x6774 + 1, .platform_bootprep = 0x6260 + 1, .usb_controller_stop = 0x3444 + 1,
		.timer_stop_all = 0x124C + 1, .interrupt_mask_all = 0x1410 + 1, .clocks_quiesce = 0x6DE4 + 1,
		.enter_critical_section = 0x734C + 1, .arch_cpu_quiesce = 0x8328 + 1 },
	  /* As 0x7002 at check_untrusted 0x3dde (fields 153/156/157/158); the interleaved
	   * mov r4,r8 / mov ip,fp and the untrusted movs r5,#0 are kept. */
	  .sigpatch = { .supported = true, .page = 0x3000, .ttbr0_base = 0x48808000,
		.arm_flush_tlbs = 0x6E0, .clean_lines = 0x7E54, .clean_block = 512, .invalidate_icache = 0x80A0,
		.words = { { 0x3DDC, 0x00010000U, 0x00FF0000U }, { 0x3DE8, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x3DEC, 0x8000F3AFU, 0xFFFFFFFFU }, { 0x3DF4, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x3E04, 0xF3AF0000U, 0xFFFF0000U }, { 0x3E08, 0x00000000U, 0x000000FFU },
			{ 0x3E14, 0x0000F3AFU, 0x00FFFFFFU } },
		.nwords = 7 } },
	{ .srtg = " SRTG:[iBoot-2651.0.0.3.3]", .cpid = 0x8004, .technique = TECH_CHECKM8, .caps = CM8_FULL, .chip_flags = CHIP_IPWNDER32, .demotion_reg = 0x481BC000,
	  .loadaddr = 0x48818000, .loadsize = 0x128000, .cm8 = {
		.config_hole = 5, .config_overwrite_pad = 0x5C0, .memcpy_addr = 0xA884, .aes_crypto_cmd = 0x786D, .gUSBSerialNumber = 0x48802AE8,
		.dfu_handle_request = 0x48806384, .usb_core_do_transfer = 0x85A1,
		.dfu_state = 0x48806332, .dfu_status = 0x4880634C, .dfu_total_received = 0x48806344,
		.dfu_handle_bus_reset = 0x4880639C, .insecure_memory_base = 0x48818000, .handle_interface_request = 0x877D,
		.usb_create_string_descriptor = 0x7E35, .usb_serial_number_string_descriptor = 0x488003CA,
		.gUSBDescriptors = 0x488062DC, .payload_dest = 0x48806E00, .descriptor_canaries = true, .reset_func = 0x5FD9 },
	  .watch_boot = { .watch = true, .func_ptr = 0x48806178,
		.security_consolidate_environment = 0x6F34 + 1, .security_sidp_seal_rom_manifest = 0x6F94 + 1,
		.platform_get_boot_trampoline = 0x5864 + 1, .platform_bootprep = 0x52A0 + 1, .usb_controller_stop = 0x6264 + 1,
		.timer_stop_all = 0x1250 + 1, .interrupt_mask_all = 0x1414 + 1, .clocks_quiesce = 0x5F24 + 1,
		.enter_critical_section = 0x648C + 1, .arch_cpu_quiesce = 0x74B8 + 1 },
	  /* As 0x8002, shifted to check_untrusted 0x3df6. */
	  .sigpatch = { .supported = true, .page = 0x3000, .ttbr0_base = 0x48808000,
		.arm_flush_tlbs = 0x6E0, .clean_lines = 0x6FE4, .clean_block = 512, .invalidate_icache = 0x7230,
		.words = { { 0x3DF4, 0x00010000U, 0x00FF0000U }, { 0x3E00, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x3E04, 0x8000F3AFU, 0xFFFFFFFFU }, { 0x3E0C, 0x8000F3AFU, 0xFFFFFFFFU },
			{ 0x3E1C, 0xF3AF0000U, 0xFFFF0000U }, { 0x3E20, 0x00000000U, 0x000000FFU },
			{ 0x3E2C, 0x0000F3AFU, 0x00FFFFFFU } },
		.nwords = 7 } },
	{ .srtg = " SRTG:[iBoot-2696.0.0.1.33]", .cpid = 0x8010, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_L2_ALIAS, .demotion_reg = 0x2102BC000,
	  .prod_mode_get = 0x1000090A4, .prod_mode_clear = 0x1000090D4, .cm8 = {
		.config_hole = 5, .config_overwrite_pad = 0x5C0, .tlbi = 0x100000434, .nop_gadget = 0x10000CC6C, .ret_gadget = 0x10000015C,
		.patch_addr = 0x1000074AC, .ttbr0_addr = 0x1800A0000, .func_gadget = 0x10000CC4C, .write_ttbr0 = 0x1000003E4,
		.memcpy_addr = 0x100010730, .aes_crypto_cmd = 0x10000C8F4, .boot_tramp_end = 0x1800B0000, .ttbr0_vrom_off = 0x400,
		.ttbr0_sram_off = 0x600, .gUSBSerialNumber = 0x180083CF8, .dfu_handle_request = 0x180088B48, .usb_core_do_transfer = 0x10000DC98,
		.dfu_handle_bus_reset = 0x180088B78,
		.dfu_state = 0x180088AC2, .dfu_status = 0x180088AD4, .dfu_total_received = 0x180088ACC, .dfu_bus_reset_fn = 0x10000E2DC, .insecure_memory_base = 0x1800B0000, .handle_interface_request = 0x10000DFB8,
		.usb_create_string_descriptor = 0x10000D150, .usb_serial_number_string_descriptor = 0x1800805DA,
		.sigpatch64 = { UNTRUSTED_OK(0x100006C80, 249, 252, 253, 254), { 0x100006C94, A64_NOP },
			{ 0x100006C98, A64_NOP }, { 0x100006C9C, A64_NOP }, { 0x100006CA0, A64_NOP }, { 0x100006CA4, A64_NOP },
			{ 0x100006CA8, A64_NOP } },
		.nsigpatch64 = 11, .reset_func = 0x1000013E4 } },
	{ .srtg = " SRTG:[iBoot-3135.0.0.2.3]", .cpid = 0x8011, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_L2_ALIAS | CHIP_ONE_TRANSFER, .demotion_reg = 0x2102BC000,
	  .prod_mode_get = 0x100009160, .prod_mode_clear = 0x100009190, .cm8 = {
		.config_hole = 6, .config_overwrite_pad = 0x540, .tlbi = 0x100000444, .nop_gadget = 0x10000CD0C, .ret_gadget = 0x100000148,
		.patch_addr = 0x100007630, .ttbr0_addr = 0x1800A0000, .func_gadget = 0x10000CCEC, .write_ttbr0 = 0x1000003F4,
		.memcpy_addr = 0x100010950, .aes_crypto_cmd = 0x10000C994, .boot_tramp_end = 0x1800B0000, .ttbr0_vrom_off = 0x400,
		.ttbr0_sram_off = 0x600, .gUSBSerialNumber = 0x180083D28, .dfu_handle_request = 0x180088A58, .usb_core_do_transfer = 0x10000DD64,
		.dfu_handle_bus_reset = 0x180088A88,
		.dfu_state = 0x1800889D2, .dfu_status = 0x1800889E4, .dfu_total_received = 0x1800889DC, .dfu_bus_reset_fn = 0x10000E3AC, .insecure_memory_base = 0x1800B0000, .handle_interface_request = 0x10000E08C,
		.usb_create_string_descriptor = 0x10000D234, .usb_serial_number_string_descriptor = 0x18008062A,
		/* rmsigchks t8011 also stubs free() (0x10000F2D0) to mov x0, #0; ret. */
		.sigpatch64 = { UNTRUSTED_OK(0x100006DF8, 233, 236, 237, 238), { 0x100006E0C, A64_NOP },
			{ 0x100006E10, A64_NOP }, { 0x100006E14, A64_NOP }, { 0x10000F2D0, 0xD2800000U }, { 0x10000F2D4, 0xD65F03C0U } },
		.nsigpatch64 = 10, .reset_func = 0x1000013E4 } },
	{ .srtg = " SRTG:[iBoot-3332.0.0.1.23]", .cpid = 0x8015, .technique = TECH_CHECKM8, .caps = CM8_DEM, .chip_flags = CHIP_ARM64 | CHIP_L2_ALIAS, .demotion_reg = 0x2352BC000,
	  .prod_mode_get = 0x100008200, .prod_mode_clear = 0x100008230, .cm8 = {
		.config_hole = 6, .config_overwrite_pad = 0x540, .tlbi = 0x1000004AC, .nop_gadget = 0x10000A9C4, .ret_gadget = 0x100000148,
		.patch_addr = 0x10000624C, .ttbr0_addr = 0x18000C000, .func_gadget = 0x10000A9AC, .write_ttbr0 = 0x10000045C,
		.memcpy_addr = 0x10000E9D0, .aes_crypto_cmd = 0x100009E9C, .boot_tramp_end = 0x18001C000, .ttbr0_vrom_off = 0x400,
		.ttbr0_sram_off = 0x600, .gUSBSerialNumber = 0x180003A78, .dfu_handle_request = 0x180008638, .usb_core_do_transfer = 0x10000B9A8,
		.dfu_handle_bus_reset = 0x180008668,
		.dfu_state = 0x1800085B2, .dfu_status = 0x1800085C4, .dfu_total_received = 0x1800085BC, .dfu_bus_reset_fn = 0x10000BFEC, .insecure_memory_base = 0x18001C000, .handle_interface_request = 0x10000BCCC,
		.usb_create_string_descriptor = 0x10000AE80, .usb_serial_number_string_descriptor = 0x1800008FA,
		.sigpatch64 = { UNTRUSTED_OK(0x100006868, 289, 292, 293, 294), { 0x10000687C, A64_NOP },
			{ 0x100006880, A64_NOP }, { 0x100006884, A64_NOP } },
		.nsigpatch64 = 8, .reset_func = 0x100002754 } },
	{ .srtg = " SRTG:[iBoot-3401.0.0.1.16]", .cpid = 0x8012, .technique = TECH_CHECKM8, .caps = CM8, .chip_flags = CHIP_ARM64 | CHIP_L2_ALIAS | CHIP_ONE_TRANSFER, .cm8 = {
		.config_hole = 6, .config_overwrite_pad = 0x540, .tlbi = 0x100000494, .nop_gadget = 0x100008DB8, .ret_gadget = 0x10000012C,
		.patch_addr = 0x100004854, .ttbr0_addr = 0x18000C000, .func_gadget = 0x100008DA0, .write_ttbr0 = 0x100000444,
		.memcpy_addr = 0x10000EA30, .aes_crypto_cmd = 0x1000082AC, .boot_tramp_end = 0x18001C000, .ttbr0_vrom_off = 0x400,
		.ttbr0_sram_off = 0x600, .gUSBSerialNumber = 0x180003AF8, .dfu_handle_request = 0x180008B08, .usb_core_do_transfer = 0x10000BD20,
		.dfu_handle_bus_reset = 0x180008B38,
		.dfu_state = 0x180008A82, .dfu_status = 0x180008A94, .dfu_total_received = 0x180008A8C, .dfu_bus_reset_fn = 0x10000C31C, .insecure_memory_base = 0x18001C000, .handle_interface_request = 0x10000BFFC,
		.usb_create_string_descriptor = 0x10000B1CC, .usb_serial_number_string_descriptor = 0x18000082A,
		.sigpatch64 = { UNTRUSTED_OK(0x100004E74, 289, 292, 293, 294), { 0x100004E88, A64_NOP },
			{ 0x100004E8C, A64_NOP }, { 0x100004E90, A64_NOP } },
		.nsigpatch64 = 8, .reset_func = 0x100002764 } },

	/* ---- legacy A4-era (no image boot yet) ----
	 * Exec offsets from ipwndfu dfuexec.py; insecure_memory_base = the shellcode's
	 * LOAD_ADDRESS. Unknown SRTGs fall back to the pwn-only CPID entries. */
	{ .srtg = " SRTG:[iBoot-240.4]",   .cpid = 0x8720, .technique = TECH_STEAKS4UCE, .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x899, .memcpy_addr = 0x795C, .insecure_memory_base = 0x22000000, .reset_func = 0x4147 },
	  .loadaddr = 0x22000000, .loadsize = 0x24000 },
	{ .srtg = " SRTG:[iBoot-240.5.1]", .cpid = 0x8720, .technique = TECH_STEAKS4UCE, .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x899, .memcpy_addr = 0x7964, .insecure_memory_base = 0x22000000, .reset_func = 0x414F },
	  .loadaddr = 0x22000000, .loadsize = 0x24000 },
	{ .srtg = " SRTG:[iBoot-359.3]",   .cpid = 0x8920, .technique = TECH_LIMERA1N,   .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x925, .memcpy_addr = 0x83D4, .insecure_memory_base = 0x84000000, .reset_func = 0x546D },
	  .loadaddr = 0x84000000, .loadsize = 0x24000 },
	{ .srtg = " SRTG:[iBoot-359.3.2]", .cpid = 0x8920, .technique = TECH_LIMERA1N,   .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x925, .memcpy_addr = 0x83DC, .insecure_memory_base = 0x84000000, .reset_func = 0x5475 },
	  .loadaddr = 0x84000000, .loadsize = 0x24000 },
	{ .srtg = " SRTG:[iBoot-359.5]",   .cpid = 0x8922, .technique = TECH_LIMERA1N,   .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x919, .memcpy_addr = 0x8564, .insecure_memory_base = 0x84000000, .reset_func = 0x5157 },
	  .loadaddr = 0x84000000, .loadsize = 0x24000 },
	{ .srtg = " SRTG:[iBoot-574.4]",   .cpid = 0x8930, .technique = TECH_SHATTER,    .caps = CAP_PWN | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x686D, .memcpy_addr = 0x84DC, .insecure_memory_base = 0x84000000, .reset_func = 0x5759 },
	  .loadaddr = 0x84000000, .loadsize = 0x2C000 },
	{ .srtg = NULL, .cpid = 0x8720, .technique = TECH_STEAKS4UCE, .caps = CAP_PWN },
	{ .srtg = NULL, .cpid = 0x8920, .technique = TECH_LIMERA1N,   .caps = CAP_PWN },
	{ .srtg = NULL, .cpid = 0x8922, .technique = TECH_LIMERA1N,   .caps = CAP_PWN },
	{ .srtg = NULL, .cpid = 0x8930, .technique = TECH_SHATTER,    .caps = CAP_PWN },

	/* ---- Pwnage 2.0 (S5L8900: iPhone 2G/3G, iPod touch 1G) ----
	 * No SRTG; CPID comes from the serial prefix. aes_crypto_cmd is the ROM's in-place
	 * AES-128-CBC decrypt (buf, len, type, key, iv); insecure_memory_base is the DFU buffer. */
	{ .srtg = NULL, .cpid = 0x8900, .technique = TECH_PWNAGE2, .caps = CAP_PWN | CAP_BOOT | CAP_DECRYPT,
	  .cm8 = { .aes_crypto_cmd = 0x200023D4, .memcpy_addr = 0x2000A61C, .insecure_memory_base = 0x22000000,
		.reset_reg = 0x3E300000, .reset_val = 0x100000 },
	  .loadaddr = 0x22000000 },

	/* ---- external pwn (A5 via the checkm8-a5 rig, A12/A13) ---- */
	/* The checkm8-a5 rig installs ipwndfu's armv7 exec/memc handler. 0x8940 has two ROM revisions. */
	{ .srtg = " SRTG:[iBoot-838.2]", .cpid = 0x8940, .technique = TECH_EXTERNAL, .caps = CAP_BOOT | CAP_DECRYPT | CAP_DEMOTE, .demotion_reg = 0x3F500000,
	  .cm8 = { .aes_crypto_cmd = 0x7EFD, .insecure_memory_base = 0x34000000,
		.reset_seq = S5L8940_WDT_RESET, .nreset_seq = 5 } },
	{ .srtg = " SRTG:[iBoot-838.3]", .cpid = 0x8940, .technique = TECH_EXTERNAL, .caps = CAP_BOOT | CAP_DECRYPT | CAP_DEMOTE, .demotion_reg = 0x3F500000,
	  .cm8 = { .aes_crypto_cmd = 0x6F21, .insecure_memory_base = 0x34000000, .reset_func = 0x5E29 } },
	{ .srtg = NULL, .cpid = 0x8940, .technique = TECH_EXTERNAL, .caps = CAP_BOOT },
	{ .srtg = NULL, .cpid = 0x8942, .technique = TECH_EXTERNAL, .caps = CAP_BOOT | CAP_DECRYPT | CAP_DEMOTE, .demotion_reg = 0x3F500000,
	  .cm8 = { .aes_crypto_cmd = 0x7301, .insecure_memory_base = 0x34000000, .reset_func = 0x6055 } },
	{ .srtg = NULL, .cpid = 0x8945, .technique = TECH_EXTERNAL, .caps = CAP_BOOT | CAP_DECRYPT | CAP_DEMOTE, .demotion_reg = 0x3F500000,
	  .cm8 = { .aes_crypto_cmd = 0x7001, .insecure_memory_base = 0x34000000, .reset_func = 0x5E49 } },
	{ .srtg = NULL, .cpid = 0x8020, .technique = TECH_EXTERNAL, .caps = CAP_BOOT, .chip_flags = CHIP_USBLITER8 },
	{ .srtg = NULL, .cpid = 0x8030, .technique = TECH_EXTERNAL, .caps = CAP_BOOT, .chip_flags = CHIP_USBLITER8 },
};

const device_config_t *
config_match(const char *serial, uint16_t cpid) {
	size_t i;

	/* Prefer an exact SRTG match (gives checkm8 its per-iBoot offsets). */
	for(i = 0; i < sizeof(configs) / sizeof(configs[0]); ++i) {
		if(configs[i].srtg != NULL && strstr(serial, configs[i].srtg) != NULL) {
			return &configs[i];
		}
	}
	/* Fall back to the CPID class (legacy / external). */
	for(i = 0; cpid != 0 && i < sizeof(configs) / sizeof(configs[0]); ++i) {
		if(configs[i].srtg == NULL && configs[i].cpid == cpid) {
			return &configs[i];
		}
	}
	return NULL;
}

bool
config_needs_old_scheme(const device_config_t *cfg) {
	return cfg != NULL && (cfg->chip_flags & (CHIP_DORA | CHIP_IPWNDER32)) != 0;
}
