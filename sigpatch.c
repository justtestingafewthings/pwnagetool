/* Signature-check removal run by -p after the pwn. arm64 chips get their
 * sigpatch64 words from the pwn payload, except A7 (written here). armv7/k ROMs
 * are read-only: the 4KB page holding the patches is copied to SRAM, patched,
 * and swapped in through an L2 coarse table built for that page's 1MB section. */
#include "sigpatch.h"
#include "exec.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>

#define PAGE_SZ 0x1000U

static bool
clean_range(usb_handle_t *handle, const device_config_t *cfg, uint32_t addr, uint32_t len) {
	const sigpatch_t *sp = &cfg->sigpatch;
	uint32_t a;

	for(a = addr & ~(sp->clean_block - 1); a < addr + len; a += sp->clean_block) {
		if(!exec_rom_call(handle, cfg, sp->clean_lines, a, NULL)) {
			return false;
		}
	}
	return true;
}

/* gaster's payloads write sigpatch64 during the pwn; the dora flow's axi0mX payload
 * doesn't, but its ROM VA stays writable, so A7 is patched afterwards like ipwndfu's
 * rmsigchks. */
static bool
apply_sigpatch64(usb_handle_t *handle, const device_config_t *cfg) {
	unsigned i;
	bool ok = true;

	if(!exec_open(handle, cfg)) {
		return false;
	}
	for(i = 0; ok && i < cfg->cm8.nsigpatch64; ++i) {
		DBG("sigpatch: write %u/%u addr=0x%" PRIX64 " val=0x%" PRIX32 "\n",
		    i + 1, cfg->cm8.nsigpatch64, (uint64_t)cfg->cm8.sigpatch64[i].addr, (uint32_t)cfg->cm8.sigpatch64[i].val);
		ok = exec_write32(handle, cfg, cfg->cm8.sigpatch64[i].addr, cfg->cm8.sigpatch64[i].val);
		if(!ok) {
			fprintf(stderr, "ERROR: signature patch stopped at write %u of %u.\n", i + 1, cfg->cm8.nsigpatch64);
		}
	}
	exec_close(handle);
	return ok;
}

/* Small-page (L2) descriptor carrying a 1MB section descriptor's attributes. */
static uint32_t
small_page_from_section(uint32_t sec, uint32_t pa) {
	return 2u | ((sec >> 4) & 1u) |          /* XN */
	       (sec & 0xCu) |                    /* C, B */
	       (((sec >> 10) & 3u) << 4) |       /* AP[1:0] */
	       (((sec >> 12) & 7u) << 6) |       /* TEX */
	       (((sec >> 15) & 1u) << 9) |       /* APX */
	       (((sec >> 16) & 3u) << 10) |      /* S, nG */
	       (pa & 0xFFFFF000u);
}

/* The SVC stack runs deep during DFU work, the load buffer is wiped on every DFU
 * re-entry and the post-checkm8 heap is near full. The only owned, untouched SRAM is the
 * L1 table's tail: the ROM identity-maps all 4GB but never uses VA >= 0xB0000000
 * (vectors are low, no DRAM), so those 5KB of entries hold the L2 table and shadow. */
#define L2_TABLE_OFF 0x2C00U
#define SHADOW_OFF   0x3000U

static bool
apply_rom_remap(usb_handle_t *handle, const device_config_t *cfg) {
	const sigpatch_t *sp = &cfg->sigpatch;
	uint32_t l1_addr = sp->ttbr0_base + (sp->page >> 20) * 4, l2_table = sp->ttbr0_base + L2_TABLE_OFF,
	         shadow = sp->ttbr0_base + SHADOW_OFF, sec = 0, check = 0, l2[256], i;
	bool ok = false;

	if(!exec_open(handle, cfg)) {
		return false;
	}
	if(!exec_read32(handle, cfg, l1_addr, &sec)) {
		goto out;
	}
	if((sec & 3u) == 1u && (sec & 0xFFFFFC00u) == l2_table) {
		ok = true;
		goto out;
	}
	if((sec & 3u) != 2u || (sec & (1u << 18)) != 0) {
		fprintf(stderr, "ERROR: L1 entry 0x%08" PRIX32 " for 0x%" PRIX32 " is not a 1MB section.\n", sec, sp->page);
		goto out;
	}
	for(i = 0; i < 256; ++i) {
		uint32_t va = (sp->page & 0xFFF00000u) + i * PAGE_SZ;

		l2[i] = small_page_from_section(sec, va == sp->page ? shadow : (sec & 0xFFF00000u) + i * PAGE_SZ);
	}
	if(!exec_write_buf(handle, cfg, l2_table, l2, sizeof(l2)) ||
	   !exec_memcpy(handle, cfg, shadow, sp->page, PAGE_SZ)) {
		goto out;
	}
	for(i = 0; i < sp->nwords; ++i) {
		uint32_t dst = shadow + (sp->words[i].va - sp->page), w = 0;

		if(!exec_read32(handle, cfg, dst, &w) ||
		   !exec_write32(handle, cfg, dst, (w & ~sp->words[i].mask) | (sp->words[i].val & sp->words[i].mask))) {
			goto out;
		}
	}
	/* The table walk and instruction fetch must see the L2 table and the shadow (cleaned
	 * to the point of coherency) before the L1 entry switches. */
	if(!clean_range(handle, cfg, l2_table, sizeof(l2)) ||
	   !clean_range(handle, cfg, shadow, PAGE_SZ) ||
	   !exec_write32(handle, cfg, l1_addr, 1u | (((sec >> 19) & 1u) << 3) | (sec & 0x1E0u) | l2_table) ||
	   !clean_range(handle, cfg, l1_addr, 4) ||
	   !exec_rom_call(handle, cfg, sp->arm_flush_tlbs, 0, NULL) ||
	   !exec_rom_call(handle, cfg, sp->invalidate_icache, 0, NULL)) {
		goto out;
	}
	if(!exec_read32(handle, cfg, sp->words[0].va, &check)) {
		goto out;
	}
	if((check & sp->words[0].mask) != (sp->words[0].val & sp->words[0].mask)) {
		fprintf(stderr, "ERROR: Remap did not take effect (0x%" PRIX32 " reads 0x%08" PRIX32 ").\n", sp->words[0].va, check);
		goto out;
	}
	ok = true;
out:
	exec_close(handle);
	return ok;
}

bool
sigpatch_apply(usb_handle_t *handle, const device_config_t *cfg) {
	if((cfg->chip_flags & CHIP_DORA) && cfg->cm8.nsigpatch64 != 0) {
		return apply_sigpatch64(handle, cfg);
	}
	if(cfg->sigpatch.supported) {
		return apply_rom_remap(handle, cfg);
	}
	return true;
}
