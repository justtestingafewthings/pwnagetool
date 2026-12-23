/* Device routing: CPID/SRTG -> exploit technique, capabilities, and checkm8 offsets. */
#ifndef PWNAGETOOL_CONFIG_H
#define PWNAGETOOL_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef enum {
	TECH_NONE = 0,
	TECH_CHECKM8,
	TECH_LIMERA1N,
	TECH_STEAKS4UCE,
	TECH_SHATTER,
	TECH_PWNAGE2,      /* S5L8900: Pwnage 2.0 IMG1 cert overflow */
	TECH_EXTERNAL      /* A5 / A12 / A13: pwned by external hardware; only driven afterwards */
} technique_t;

#define CAP_PWN     (1u << 0)
#define CAP_BOOT    (1u << 1)
#define CAP_DECRYPT (1u << 2)
#define CAP_DEMOTE  (1u << 3)

/* Chip class: what sets SoCs that share a technique apart. Code tests these, never CPID lists. */
#define CHIP_ARM64         (1u << 0) /* 64-bit exec/memc command width */
#define CHIP_DORA          (1u << 1) /* checkm8 via iPwnder32-dora's flow (checkm8_a6_a7.c) */
#define CHIP_IPWNDER32     (1u << 2) /* checkm8 via iPwnder32's stall-and-leak flow (checkm8_8947_watch.c) */
#define CHIP_A9_PAYLOAD    (1u << 3) /* gaster: payload_A9 (else payload_notA9) */
#define CHIP_L2_ALIAS      (1u << 4) /* gaster: ROP through the VROM's 16K TT L2 alias */
#define CHIP_ONE_TRANSFER  (1u << 5) /* gaster: the ROP fires on the first DNLOAD, so one transfer */
#define CHIP_USBLITER8     (1u << 6) /* external: boots a raw iBSS through usbliter8 */

/* arm64 ROM word patches that make image4_load boot untrusted images (rmsigchks-style). */
#define SIGPATCH64_MAX 12
typedef struct {
	uint64_t addr;
	uint32_t val;
} sigpatch64_t;

/* checkm8 groom parameters and the ROM/RAM symbols its payloads and exec handlers use
 * (gaster's per-SRTG globals, plus what the axi0mX armv7/A7 payloads need). */
typedef struct {
	/* Groom: no_leaks punched into the hole, leaks sprayed, and the offset from the
	 * aborted DNLOAD's buffer to the overwrite target. */
	size_t config_hole, ttbr0_vrom_off, ttbr0_sram_off, config_large_leak, config_overwrite_pad;
	uint64_t tlbi, nop_gadget, ret_gadget, patch_addr, ttbr0_addr, func_gadget, write_ttbr0,
	         memcpy_addr, aes_crypto_cmd, boot_tramp_end, gUSBSerialNumber, dfu_handle_request,
	         usb_core_do_transfer, dfu_handle_bus_reset, insecure_memory_base,
	         handle_interface_request, usb_create_string_descriptor, usb_serial_number_string_descriptor;
	/* axi0mX checkm8_armv7/arm64 payloads (A6, 8947, A7, watches): the USB descriptor table
	 * they rewrite, and where the shellcode copies the exec handler. */
	uint64_t gUSBDescriptors, payload_dest;
	/* usb_dfu.c globals that DFU_ABORT resets: dfu_state byte, 6-byte status_req, total_received
	 * u32. armv7 rewrites them from the host; the arm64 exec handlers reset them after each command. */
	uint64_t dfu_state, dfu_status, dfu_total_received;
	/* ROM handle_bus_reset that gaster's A8+ payloads clear from the dfu_handle_bus_reset slot;
	 * without it a host USB reset never ends DFU, so irecovery -f can't boot what it sent. */
	uint64_t dfu_bus_reset_fn;
	uint64_t reset_func;
	uint64_t reset_reg;
	uint32_t reset_val;
	struct { uint64_t reg; uint32_t val; } reset_seq[5];
	unsigned nreset_seq;
	uint64_t store32_gadget; /* ROM `str w1, [x0, #4]`: memc stores bytewise, which hangs the WDT */
	/* Heap block headers the overwrite zeroes; restored so usb_quiesce's frees on DFU exit don't panic. */
	struct { uint32_t addr, val; } heap_fix[8];
	unsigned nheap_fix;
	/* iBoot-2651 heap: the payload overwrites the allocation canaries of the two descriptor
	 * blocks that gUSBDescriptors points to; -p restores them. */
	bool descriptor_canaries;
	sigpatch64_t sigpatch64[SIGPATCH64_MAX];
	unsigned nsigpatch64;
} checkm8_offsets_t;

/* Non-watch exec-protocol boot offsets. */
typedef struct {
	uint32_t memmove, platform_get_boot_trampoline, platform_bootprep, usb_quiesce_no_free,
	         timer_stop_all, interrupt_mask_all, clocks_quiesce, enter_critical_section,
	         arch_cpu_quiesce, prepare_and_jump;
} boot_config_t;

/* Watch boot config. */
typedef struct {
	bool watch;
	uint32_t func_ptr;
	uint32_t security_consolidate_environment, security_sidp_seal_rom_manifest,
	         platform_get_boot_trampoline, platform_bootprep, usb_controller_stop,
	         timer_stop_all, interrupt_mask_all, clocks_quiesce, enter_critical_section,
	         arch_cpu_quiesce;
} watch_boot_t;

/* armv7/armv7k: the ROM is read-only, so -p remaps the one 4KB ROM page holding the
 * patches to a patched SRAM copy through an L2 coarse table (sigpatch.c). */
#define SIGPATCH_MAX_WORDS 12
typedef struct {
	bool supported;
	uint32_t page;           /* ROM VA of the 4KB page holding every patch */
	uint32_t ttbr0_base;     /* live 16KB L1 table */
	/* ARM-mode ROM helpers. clean_lines(addr) cleans clean_block bytes from addr to the
	 * point of coherency (DCCMVAC), as the ROM's own MMU code does after editing tables. */
	uint32_t arm_flush_tlbs, clean_lines, clean_block, invalidate_icache;
	struct { uint32_t va, val, mask; } words[SIGPATCH_MAX_WORDS]; /* word-aligned; mask selects bytes */
	unsigned nwords;
} sigpatch_t;

typedef struct device_config {
	const char *srtg;        /* matched as a substring of the device serial; NULL => CPID-only */
	uint16_t cpid;
	technique_t technique;
	unsigned caps;
	unsigned chip_flags;     /* CHIP_* */
	uint64_t demotion_reg;   /* 0 => demote unsupported */
	/* arm64: the ROM's own chipid production-mode getter / clear functions. The
	 * ROM memcpy behind memc reads MMIO bytewise, which faults these SoCs. */
	uint64_t prod_mode_get, prod_mode_clear;
	checkm8_offsets_t cm8;   /* meaningful when technique == TECH_CHECKM8 */
	uint32_t loadaddr, loadsize; /* exec-protocol scratch / boot staging area */
	boot_config_t boot;      /* non-watch native boot offsets */
	watch_boot_t watch_boot;
	sigpatch_t sigpatch;     /* signature-check removal (armv7/k chips without ROM remap) */
} device_config_t;

/* Match a device by the SRTG in its USB serial string, else by its CPID class.
 * Returns NULL if unknown. */
const device_config_t *config_match(const char *serial, uint16_t cpid);

/* The dora and iPwnder32 checkm8 flows bus-reset with DFU alive and EP0 requests queued,
 * which needs old-scheme enumeration on Linux. */
bool config_needs_old_scheme(const device_config_t *cfg);

#endif
