/* Copyright 2023 0x7ff
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Modified for pwnagetool.
 */
/* Post-pwn command layer. checkm8 (gaster/ipwndfu usbexec, incl. the checkm8-a5 rig)
 * and A4 (ipwndfu dfuexec) differ in command layout and transport. */
#include "exec.h"
#include "dfu.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* UPLOAD wValue that makes the handler run the command it was sent. */
#define EXEC_TRIGGER      (0xFFFF)

#define AES_CMD_DEC       (1U)
#define AES_CMD_CBC       (16U)
#define AES_KEY_SZ_256    (0x20000000U)
#define AES_KEY_TYPE_GID0 (0x200U)

#define A4_REACQUIRE_TIMEOUT 3.0  /* "did not come back after the command" — keep short */
#define BOOT_TIMEOUT    1000
#define A4_TIMEOUT      5000

typedef enum { FAM_A4, FAM_ARMV7, FAM_ARM64 } family_t;

static family_t
family(const device_config_t *cfg) {
	switch(cfg->technique) {
		case TECH_LIMERA1N:
		case TECH_SHATTER:
		case TECH_STEAKS4UCE:
		case TECH_PWNAGE2:
			return FAM_A4;
		default:
			return (cfg->chip_flags & CHIP_ARM64) ? FAM_ARM64 : FAM_ARMV7;
	}
}

static size_t
arg_size(family_t f) {
	return f == FAM_ARM64 ? 8 : 4;
}

static size_t
exec_hdr_len(family_t f) {
	return f == FAM_A4 ? 8 + EXEC_NARGS * 4 : 16 + EXEC_NARGS * arg_size(f);
}

static size_t
memc_hdr_len(family_t f) {
	return 16 + 3 * arg_size(f);
}

static size_t
reply_hdr_len(family_t f) {
	return f == FAM_A4 ? 8 : 16;
}

uint64_t
exec_in_addr(const device_config_t *cfg) {
	return cfg->cm8.insecure_memory_base + exec_hdr_len(family(cfg));
}

uint64_t
exec_out_addr(const device_config_t *cfg) {
	return cfg->cm8.insecure_memory_base + reply_hdr_len(family(cfg));
}

bool
exec_open(usb_handle_t *h, const device_config_t *cfg) {
	usb_handle_init(h);
	if(!usb_acquire(h, USB_ACQUIRE_TIMEOUT)) {
		fputs("ERROR: No device in DFU mode found.\n", stderr);
		return false;
	}
	if(h->cpid != cfg->cpid) {
		fprintf(stderr, "ERROR: Expected CPID 0x%" PRIX16 " but found 0x%" PRIX16 ".\n", cfg->cpid, h->cpid);
		usb_release(h);
		return false;
	}
	if(!h->pwned) {
		fputs("ERROR: Device is not in pwned DFU mode. Run -p first.\n", stderr);
		usb_release(h);
		return false;
	}
	if(cfg->cm8.insecure_memory_base == 0) {
		fprintf(stderr, "ERROR: No exec-protocol offsets for CPID 0x%" PRIX16 " %s.\n", cfg->cpid, h->srtg != NULL ? h->srtg : "");
		usb_release(h);
		return false;
	}
	return true;
}

void
exec_close(usb_handle_t *h) {
	usb_release(h);
}

/* ---------------- checkm8 transport ---------------- */

/* Leaves the handle open on success, closed on failure. dnload_timeout 0 = usb_timeout. */
static bool
cm8_send(usb_handle_t *h, const device_config_t *cfg, const uint8_t *buf, size_t len, unsigned dnload_timeout) {
	uint8_t status[6];
	size_t i;
	int attempt, r = LIBUSB_ERROR_IO;
	/* The counter-clear also puts the ROM in manifest-wait-reset, the only state in
	 * which the handler runs on the 0xFFFF trigger. */
	bool do_reset = env_u("PWNAGE_EXEC_RESET", 0) != 0;
	bool do_clear = env_u("PWNAGE_EXEC_CLEAR", 1) != 0;
	bool do_abort = env_u("PWNAGE_EXEC_ABORT", 0) != 0;
	unsigned wait_ms = env_u("PWNAGE_EXEC_WAIT_MS", ~0U);   /* ~0 = poll for ready (default) */

	if(h->device == NULL && !usb_acquire(h, USB_ACQUIRE_TIMEOUT)) {
		DBG("exec: device did not come back\n");
		return false;
	}
	if(do_reset) {
		/* Off by default: re-enumerating per command destabilised the bus on 8947. */
		if(!usb_require_old_scheme(h, cfg)) {
			usb_release(h);
			return false;
		}
		if(!usb_reconnect(h, USB_RESET, 0.0, USB_ACQUIRE_TIMEOUT)) {
			DBG("exec: device did not come back after USB reset\n");
			return false;
		}
	}
	if(do_abort) {
		r = usb_xfer(h, DFU_REQ_OUT, DFU_ABORT, 0, 0, NULL, 0);
		memset(status, 0xFF, sizeof(status));
		usb_xfer(h, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, status, sizeof(status));
		DBG("exec: abort ret=%d, then bStatus=%u bState=%u\n", r, status[0], status[4]);
	}
	/* The arm64 handlers leave dfuIDLE with the byte counter at 0 after every command, so the
	 * manifest (whose wait-reset state arm64 eventually boots out of) is only needed when not idle. */
	if(do_clear && (cfg->chip_flags & CHIP_ARM64) && dfu_get_state(h) == DFU_STATE_IDLE) {
		do_clear = false;
	}
	DBG("exec: reset=%d clear=%d abort=%d wait_ms=%u len=%zu\n", do_reset, do_clear, do_abort, wait_ms, len);
	for(attempt = 0; do_clear; ++attempt) {
		bool zeros_ok, manifest_ok;

		zeros_ok = usb_xfer(h, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, NULL, 16) == 16;
		manifest_ok = usb_xfer(h, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, NULL, 0) >= 0;
		for(i = 0; i < 2; ++i) {
			memset(status, 0xFF, sizeof(status));
			r = usb_xfer(h, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, status, sizeof(status));
			DBG("exec: status[%zu] bStatus=%u bwPollTimeout=%u bState=%u\n", i, status[0], status[1] | status[2] << 8 | status[3] << 16, status[4]);
		}
		/* A half-enumerated device reads back 0xFF; a DNLOAD to it reboots it. */
		if(r != sizeof(status) || status[0] != DFU_STATUS_OK || status[4] > DFU_STATE_MANIFEST_WAIT_RESET) {
			DBG("exec: device not in a sane DFU state after clear, skipping command\n");
			usb_release(h);
			return false;
		}
		/* armv7: a partial clear leaves the last reply's DONE magic in place, acking with stale data. */
		if((cfg->chip_flags & CHIP_ARM64) || (zeros_ok && manifest_ok)) {
			break;
		}
		DBG("exec: clear incomplete (zeros=%d manifest=%d bState=%u), re-acquiring\n", zeros_ok, manifest_ok, status[4]);
		usb_release(h);
		if(attempt == 2) {
			return false;
		}
		sleep_ms(100);
		if(!usb_acquire(h, USB_ACQUIRE_TIMEOUT)) {
			DBG("exec: device did not come back\n");
			return false;
		}
	}
	if(do_clear) {
		/* DNLOAD STALLs in states 6/7 and the ROM self-re-enumerates if left in 8. */
		if(wait_ms != ~0U) {
			if(wait_ms != 0) {
				sleep_ms(wait_ms);
			}
		} else {
			unsigned cap_ms = env_u("PWNAGE_EXEC_CAP_MS", 3000), polled = 0;

			while((status[4] == DFU_STATE_MANIFEST_SYNC || status[4] == DFU_STATE_MANIFEST) && polled < cap_ms) {
				sleep_ms(1);
				++polled;
				memset(status, 0xFF, sizeof(status));
				r = usb_xfer(h, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, status, sizeof(status));
				if(r != sizeof(status)) {
					DBG("exec: poll getstatus failed at %ums (ret=%d)\n", polled, r);
					usb_release(h);
					return false;
				}
			}
			DBG("exec: settled after %ums, bState=%u\n", polled, status[4]);
			/* The armv7 hook only runs the command from manifest-wait-reset. */
			if(!(cfg->chip_flags & CHIP_ARM64) && status[4] != DFU_STATE_MANIFEST_WAIT_RESET) {
				DBG("exec: ROM did not reach manifest-wait-reset, skipping command\n");
				usb_release(h);
				return false;
			}
		}
	}
	if(!dfu_send(h, buf, len, dnload_timeout)) {
		usb_release(h);
		return false;
	}
	return true;
}

/* Why the last exec lost the device, captured before the handle is released; printed by report(). */
static char g_exec_fail[192];

static void
exec_probe_state(usb_handle_t *h, char *out, size_t out_len) {
	uint8_t status[6];

	memset(status, 0, sizeof(status));
	if(h->device != NULL && usb_xfer(h, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, status, sizeof(status)) == sizeof(status)) {
		snprintf(out, out_len, "device still in DFU, bStatus=%u bState=%u", status[0], status[4]);
	} else {
		snprintf(out, out_len, "device not answering (dropped off the bus / rebooted)");
	}
}

static bool g_expect_reboot;

void
exec_expect_reboot(bool on) {
	g_expect_reboot = on;
}

/* arm64 left in manifest-wait-reset eventually boots into iOS (~1/23k); armv7 re-enters pwned DFU by itself. */
static exec_result_t
cm8_transact(usb_handle_t *h, const device_config_t *cfg, const uint8_t *req, size_t req_len, uint8_t *resp, size_t resp_len) {
	bool post_reset = env_u("PWNAGE_EXEC_POST_RESET", 0) != 0;
	char where[96];
	uint8_t dummy;
	bool ok;
	int r;
	unsigned exploit_timeout = usb_timeout;

	g_exec_fail[0] = '\0';
	/* The 5ms exploit timeout cancels exec transfers mid-flight on host jitter, which can wedge EP0. */
	usb_timeout = BOOT_TIMEOUT;
	if(!cm8_send(h, cfg, req, req_len, 0)) {
		snprintf(g_exec_fail, sizeof(g_exec_fail), "command download failed (%zu bytes); run with PWNAGE_DEBUG=1 for the failing download stage", req_len);
		usb_timeout = exploit_timeout;
		return EXEC_LOST;
	}
	if(resp_len == 0) {
		ok = (r = usb_xfer(h, DFU_REQ_IN, DFU_UPLOAD, EXEC_TRIGGER, 0, &dummy, 1)) >= 0;
	} else {
		ok = (r = usb_xfer(h, DFU_REQ_IN, DFU_UPLOAD, EXEC_TRIGGER, 0, resp, (uint16_t)resp_len)) == (int)resp_len;
	}
	if(!ok) {
		DBG("exec: trigger fail ret=%d\n", r);
		exec_probe_state(h, where, sizeof(where));
		snprintf(g_exec_fail, sizeof(g_exec_fail), "exec trigger UPLOAD failed (ret=%d, wanted %zu); %s",
		         r, resp_len == 0 ? (size_t)1 : resp_len, where);
	}
	/* A handler from an older pwn doesn't reset the DFU state: don't leave arm64 in manifest-wait-reset. */
	if(!g_expect_reboot && !post_reset && (cfg->chip_flags & CHIP_ARM64) && dfu_get_state(h) != DFU_STATE_IDLE) {
		DBG("exec: handler left the ROM outside dfuIDLE, resetting\n");
		post_reset = true;
	}
	usb_timeout = exploit_timeout;
	if(post_reset && !g_expect_reboot) {
		usb_reset(h);
	}
	usb_release(h);
	return ok ? EXEC_OK : EXEC_LOST;
}

/* ---------------- A4 transport (ipwndfu dfuexec.execute) ---------------- */

/* 8720 (our steaks4uce shellcode's 256-byte EP0 buffer) and 8900 (ROM UPLOAD serves
 * wLength bytes; 0x800 requests time out) read the reply in one exactly-sized request. */
#define A4_SINGLE_UPLOAD_MAX 0x100

/* Shellcodes whose request handler runs the command on UPLOAD wValue 0xFFFF and stays in DFU,
 * and the most that UPLOAD returns. */
static size_t
a4_fast_max(const device_config_t *cfg) {
	switch(cfg->cpid) {
		case 0x8720: return A4_SINGLE_UPLOAD_MAX;
		case 0x8920: case 0x8922: case 0x8930: return 0x800;
		default: return 0;
	}
}

/* The limera1n/SHAtter ROMs' UPLOAD sends a full 0x800 regardless of wLength; 8720's handler sends wLength. */
static exec_result_t
a4_fast_transact(usb_handle_t *h, const device_config_t *cfg, const uint8_t *req, size_t req_len, uint8_t *resp, size_t resp_len) {
	uint8_t buf[0x800];
	size_t want = cfg->cpid == 0x8720 ? resp_len : sizeof(buf);
	int r;

	if(h->device == NULL && !usb_acquire(h, USB_ACQUIRE_TIMEOUT)) {
		DBG("exec: device not found\n");
		return EXEC_LOST;
	}
	if(!dfu_send(h, req, req_len, A4_TIMEOUT)) {
		DBG("exec: command dnload failed\n");
		usb_release(h);
		return EXEC_LOST;
	}
	r = usb_ctrl(h, DFU_REQ_IN, DFU_UPLOAD, EXEC_TRIGGER, 0, buf, (uint16_t)want, A4_TIMEOUT);
	usb_release(h);
	if(r < (int)resp_len) {
		DBG("exec: fast trigger returned %d\n", r);
		return EXEC_LOST;
	}
	memcpy(resp, buf, resp_len);
	return get_le(resp, 4) == 0 ? EXEC_OK : EXEC_NO_ACK;
}

static exec_result_t
a4_transact(usb_handle_t *h, const device_config_t *cfg, const uint8_t *req, size_t req_len, uint8_t *resp, size_t resp_len) {
	char serial[sizeof(h->serial)];
	bool single = cfg->cpid == 0x8720 || cfg->cpid == 0x8900;
	size_t chunk = single ? resp_len : 0x800, want = single ? resp_len : (resp_len + 0x7FF) & ~(size_t)0x7FF, off;
	uint8_t *buf;
	int r;

	if(single && resp_len > A4_SINGLE_UPLOAD_MAX) {
		DBG("exec: reply of %zu bytes exceeds the single-upload limit\n", resp_len);
		return EXEC_NO_ACK;
	}
	if(resp_len <= a4_fast_max(cfg)) {
		exec_result_t fr = a4_fast_transact(h, cfg, req, req_len, resp, resp_len);

		if(fr != EXEC_NO_ACK) {
			return fr;
		}
		/* An older shellcode served the buffer without running it; the manifest path resets the counter. */
		DBG("exec: no fast handler, using the manifest exec\n");
	}

	if(h->device == NULL && !usb_acquire(h, USB_ACQUIRE_TIMEOUT)) {
		DBG("exec: device not found\n");
		return EXEC_LOST;
	}
	memcpy(serial, h->serial, sizeof(serial));
	if(cfg->cpid == 0x8900) {
		/* The hook runs at manifest and returns -1, so the ROM goes back to dfuIDLE on the
		 * same connection: UPLOAD the reply without a reset. */
		if(!dfu_strict_download(h, req, req_len)) {
			DBG("exec: strict download failed\n");
			usb_release(h);
			return EXEC_LOST;
		}
	} else {
		if((r = usb_ctrl(h, DFU_REQ_OUT, DFU_CLR_STATUS, 0, 0, NULL, 0, 1000)) != 0) {
			DBG("exec: counter reset returned %d\n", r);
		}
		if(!dfu_send(h, req, req_len, A4_TIMEOUT)) {
			DBG("exec: command dnload failed\n");
			usb_release(h);
			return EXEC_LOST;
		}
		dfu_request_image_validation(h);
		usb_release(h);
		sleep_ms(500);
		if(!usb_acquire(h, A4_REACQUIRE_TIMEOUT)) {
			DBG("exec: device did not come back after the command\n");
			return EXEC_LOST;
		}
		if(strcmp(serial, h->serial) != 0) {
			DBG("exec: device changed identity (now \"%s\")\n", h->serial);
			usb_release(h);
			return EXEC_LOST;
		}
	}
	if((buf = calloc(1, want)) == NULL) {
		usb_release(h);
		return EXEC_LOST;
	}
	for(off = 0; off < want; off += chunk) {
		if((r = usb_ctrl(h, DFU_REQ_IN, DFU_UPLOAD, 0, 0, buf + off, (uint16_t)chunk, A4_TIMEOUT)) != (int)chunk) {
			DBG("exec: upload at 0x%zx returned %d\n", off, r);
			free(buf);
			usb_release(h);
			return EXEC_LOST;
		}
	}
	if(cfg->cpid == 0x8900) {
		/* A full UPLOAD leaves the ROM in dfuUPLOAD-IDLE; return to dfuIDLE for other tools. */
		usb_ctrl(h, DFU_REQ_OUT, DFU_ABORT, 0, 0, NULL, 0, 1000);
	}
	memcpy(resp, buf, resp_len);
	free(buf);
	usb_release(h);
	return EXEC_OK;
}

/* ---------------- commands ---------------- */

static exec_result_t
transact(usb_handle_t *h, const device_config_t *cfg, const uint8_t *req, size_t req_len, uint8_t *resp, size_t resp_len) {
	return family(cfg) == FAM_A4 ? a4_transact(h, cfg, req, req_len, resp, resp_len) : cm8_transact(h, cfg, req, req_len, resp, resp_len);
}

static bool
acked(family_t f, const uint8_t *resp) {
	return f == FAM_A4 ? get_le(resp, 4) == 0 : get_le(resp, 8) == MAGIC64(DONE_MAGIC);
}

exec_result_t
exec_call(usb_handle_t *h, const device_config_t *cfg, uint64_t func, const uint64_t args[EXEC_NARGS],
          const void *in, size_t in_len, void *out, size_t out_len, uint64_t *retval) {
	family_t f = family(cfg);
	size_t as = arg_size(f), hl = exec_hdr_len(f), rl = reply_hdr_len(f), off, i;
	uint8_t *req, *resp;
	exec_result_t r;

	g_exec_fail[0] = '\0';
	if((req = calloc(1, hl + in_len)) == NULL || (resp = calloc(1, rl + out_len)) == NULL) {
		free(req);
		return EXEC_LOST;
	}
	if(f == FAM_A4) {
		put_le(req, EXEC_MAGIC, 4);
		put_le(req + 4, func, 4);
		off = 8;
	} else {
		put_le(req, MAGIC64(EXEC_MAGIC), 8);
		put_le(req + 8, func, as);
		off = 16;
	}
	for(i = 0; i < EXEC_NARGS; ++i) {
		put_le(req + off + i * as, args[i], as);
	}
	if(in_len != 0) {
		memcpy(req + hl, in, in_len);
	}
	r = transact(h, cfg, req, hl + in_len, resp, rl + out_len);
	if(r == EXEC_OK && !acked(f, resp)) {
		DBG("exec: no acknowledgement (reply starts 0x%016" PRIx64 ")\n", get_le(resp, 8));
		r = EXEC_NO_ACK;
	}
	if(r == EXEC_OK) {
		if(retval != NULL) {
			*retval = f == FAM_A4 ? get_le(resp + 4, 4) : get_le(resp + 8, arg_size(f));
		}
		if(out_len != 0) {
			memcpy(out, resp + rl, out_len);
		}
	}
	free(req);
	free(resp);
	return r;
}

#define MEMC_MAX_INLINE 16

static bool
require_memc(const device_config_t *cfg) {
	if(family(cfg) == FAM_A4 && cfg->cm8.memcpy_addr == 0) {
		fprintf(stderr, "ERROR: Memory access is not supported on CPID 0x%" PRIX16 ".\n", cfg->cpid);
		return false;
	}
	return true;
}

static uint64_t
memc_in_addr(const device_config_t *cfg) {
	family_t f = family(cfg);

	return f == FAM_A4 ? exec_in_addr(cfg) : cfg->cm8.insecure_memory_base + memc_hdr_len(f);
}

/* The A4 shellcode has no memc, so there it is an exec of the ROM's memmove. */
static exec_result_t
memc(usb_handle_t *h, const device_config_t *cfg, uint64_t dest, uint64_t src, uint64_t len,
     const void *in, size_t in_len, void *out, size_t out_len) {
	family_t f = family(cfg);
	size_t as = arg_size(f), hl = memc_hdr_len(f);
	uint8_t req[16 + 3 * 8 + MEMC_MAX_INLINE] = { 0 }, resp[16 + MEMC_MAX_INLINE] = { 0 };
	exec_result_t r;

	g_exec_fail[0] = '\0';
	if(in_len > MEMC_MAX_INLINE || out_len > MEMC_MAX_INLINE) {
		return EXEC_LOST;
	}
	if(f == FAM_A4) {
		uint64_t args[EXEC_NARGS] = { dest, src, len };

		return exec_call(h, cfg, cfg->cm8.memcpy_addr, args, in, in_len, out, out_len, NULL);
	}
	put_le(req, MAGIC64(MEMC_MAGIC), 8);
	put_le(req + 16, dest, as);
	put_le(req + 16 + as, src, as);
	put_le(req + 16 + 2 * as, len, as);
	if(in_len != 0) {
		memcpy(req + hl, in, in_len);
	}
	r = cm8_transact(h, cfg, req, hl + in_len, resp, 16 + out_len);
	if(r == EXEC_OK && !acked(f, resp)) {
		DBG("exec: memc no acknowledgement\n");
		r = EXEC_NO_ACK;
	}
	if(r == EXEC_OK && out_len != 0) {
		memcpy(out, resp + 16, out_len);
	}
	return r;
}

static void
report(exec_result_t r, const char *what, uint64_t addr) {
	if(r == EXEC_LOST) {
		fprintf(stderr, "ERROR: Lost the device during %s 0x%" PRIX64 "%s%s.\n",
		        what, addr, g_exec_fail[0] != '\0' ? " - " : "", g_exec_fail);
	} else if(r == EXEC_NO_ACK) {
		fprintf(stderr, "ERROR: The device did not acknowledge %s 0x%" PRIX64 ".\n", what, addr);
	}
}

bool
exec_memcpy(usb_handle_t *h, const device_config_t *cfg, uint64_t dest, uint64_t src, uint32_t len) {
	exec_result_t r;

	if(!require_memc(cfg)) {
		return false;
	}
	r = memc(h, cfg, dest, src, len, NULL, 0, NULL, 0);
	report(r, "the memory copy to", dest);
	return r == EXEC_OK;
}

bool
exec_read32(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint32_t *val) {
	uint8_t v[4];
	exec_result_t r;

	if(!require_memc(cfg)) {
		return false;
	}
	r = memc(h, cfg, exec_out_addr(cfg), addr, 4, NULL, 0, v, 4);
	report(r, "the memory read at", addr);
	if(r == EXEC_OK) {
		*val = (uint32_t)get_le(v, 4);
	}
	return r == EXEC_OK;
}

static bool
exec_write(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint64_t val, size_t width) {
	uint8_t v[8];
	exec_result_t r;

	if(!require_memc(cfg)) {
		return false;
	}
	put_le(v, val, width);
	r = memc(h, cfg, addr, memc_in_addr(cfg), width, v, width, NULL, 0);
	report(r, "the memory write at", addr);
	return r == EXEC_OK;
}

bool
exec_write32(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint32_t val) {
	return exec_write(h, cfg, addr, val, 4);
}

bool
exec_write64(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint64_t val) {
	return exec_write(h, cfg, addr, val, 8);
}

bool
exec_write_buf(usb_handle_t *h, const device_config_t *cfg, uint64_t dest, const void *src, size_t len) {
	uint64_t args[EXEC_NARGS] = { dest, exec_in_addr(cfg), len };
	exec_result_t r = exec_call(h, cfg, cfg->cm8.memcpy_addr, args, src, len, NULL, 0, NULL);

	report(r, "the memory write at", dest);
	return r == EXEC_OK;
}

bool
exec_rom_call(usb_handle_t *h, const device_config_t *cfg, uint64_t func, uint64_t arg0, uint64_t *ret) {
	uint64_t args[EXEC_NARGS] = { arg0 };

	if(exec_call(h, cfg, func, args, NULL, 0, NULL, 0, ret) != EXEC_OK) {
		fprintf(stderr, "ERROR: On-device call to 0x%" PRIX64 " failed.\n", func);
		return false;
	}
	return true;
}

/* Every exec leaves the ROM in dfuDNLOAD-IDLE/MANIFEST-WAIT-RESET with total_received
 * counting the command, and DFU_ABORT would end the DFU wait (8947 then normal-boots).
 * Instead rewrite what ABORT resets, in one exec since each exec's own DNLOAD moves
 * these fields: the span is read, patched and copied back by a single memcpy. */
bool
exec_reset_dfu_state(usb_handle_t *h, const device_config_t *cfg) {
	static const uint8_t idle_status[6] = { DFU_STATUS_OK, 50, 0, 0, DFU_STATE_IDLE, 0 };
	const checkm8_offsets_t *o = &cfg->cm8;
	uint32_t state = (uint32_t)o->dfu_state, status = (uint32_t)o->dfu_status, total = (uint32_t)o->dfu_total_received;
	uint32_t lo, hi, off, w;
	uint8_t blk[64];

	if(o->dfu_state == 0 || (cfg->chip_flags & CHIP_ARM64)) {
		return true;
	}
	lo = MIN(state, MIN(status, total)) & ~3U;
	hi = (MAX(state + 1, MAX(status + 6, total + 4)) + 3) & ~3U;
	if(hi - lo > sizeof(blk)) {
		return false;
	}
	for(off = 0; off < hi - lo; off += 4) {
		if(!exec_read32(h, cfg, lo + off, &w)) {
			return false;
		}
		put_le(blk + off, w, 4);
	}
	blk[state - lo] = DFU_STATE_IDLE;
	memcpy(blk + (status - lo), idle_status, sizeof(idle_status));
	put_le(blk + (total - lo), 0, 4);
	return exec_write_buf(h, cfg, lo, blk, hi - lo);
}

static const uint8_t echo_pattern[16] = { 'p', 'w', 'n', 'a', 'g', 'e', 't', 'o', 'o', 'l', 0xA5, 0x5A, 0x00, 0xFF, 0x12, 0x34 };

bool
exec_echo(usb_handle_t *h, const device_config_t *cfg, bool verbose) {
	uint8_t back[16] = { 0 };
	exec_result_t r;

	if(!require_memc(cfg)) {
		return false;
	}
	r = memc(h, cfg, exec_out_addr(cfg), memc_in_addr(cfg), sizeof(echo_pattern), echo_pattern, sizeof(echo_pattern), back, sizeof(back));
	if(verbose) {
		report(r, "the echo through", exec_out_addr(cfg));
	}
	if(r != EXEC_OK) {
		return false;
	}
	if(memcmp(echo_pattern, back, sizeof(back)) != 0) {
		if(verbose) {
			fputs("exec test: FAILED (the command ran but the echoed bytes differ)\n", stderr);
		}
		return false;
	}
	if(verbose) {
		puts("exec test: OK (16 bytes echoed through the device's exec handler)");
	}
	return true;
}

/* A4 and s5l8940 panic on any AES error and return garbage on success. */
static bool
aes_retval_is_status(const device_config_t *cfg) {
	return family(cfg) != FAM_A4 && cfg->cpid != 0x8940;
}

/* s5l8720's aes_crypto_cmd has no key-size field and rejects any set top nibble. */
static uint64_t
aes_gid_key_option(const device_config_t *cfg) {
	return cfg->cpid == 0x8720 ? AES_KEY_TYPE_GID0 : AES_KEY_SZ_256 | AES_KEY_TYPE_GID0;
}

/* S5L8900 ROM AES: in-place CBC decrypt, func(buf, len, type, key, iv), type 1 = GID. The
 * command returns only its 8-byte header; the plaintext comes back via 16-byte memc reads.
 * +0x40 keeps the buffer clear of each memc download's DFU suffix+CRC (0x24..0x34). */
#define AES_TYPE_GID_8900 (1U)
#define AES_TIMEOUT_8900 (0xDEAD0001U)
#define AES_BUF_OFF_8900 (0x40U)
static exec_result_t
pwnage2_aes_gid(usb_handle_t *h, const device_config_t *cfg, uint8_t *buf, size_t len) {
	size_t rl = reply_hdr_len(FAM_A4), off;
	uint64_t aes_buf = cfg->cm8.insecure_memory_base + AES_BUF_OFF_8900, retval;
	uint8_t *req, resp[8] = { 0 };
	exec_result_t r;

	if((req = calloc(1, AES_BUF_OFF_8900 + len)) == NULL) {
		return EXEC_LOST;
	}
	put_le(req, EXEC_MAGIC, 4);
	put_le(req + 4, cfg->cm8.aes_crypto_cmd, 4);
	put_le(req + 8, aes_buf, 4);                  /* buf (in place) */
	put_le(req + 12, len, 4);                     /* len */
	put_le(req + 16, AES_TYPE_GID_8900, 4);       /* type = GID; key/iv args stay 0 */
	memcpy(req + AES_BUF_OFF_8900, buf, len);
	r = transact(h, cfg, req, AES_BUF_OFF_8900 + len, resp, rl);
	free(req);
	if(r != EXEC_OK) {
		return r;
	}
	if(get_le(resp, 4) != 0) {
		DBG("aes(8900): no acknowledgement (magic 0x%08" PRIx64 ")\n", get_le(resp, 4));
		return EXEC_NO_ACK;
	}
	retval = get_le(resp + 4, 4);
	DBG("aes(8900): hook status 0x%08" PRIx64 "\n", retval);
	if(retval == AES_TIMEOUT_8900) {
		fputs("ERROR: The device's AES engine did not signal completion.\n", stderr);
		return EXEC_REJECTED;
	}
	/* 8900's EP0 only sends single-packet (<= 64-byte) replies, so the plaintext comes back in 16-byte reads. */
	for(off = 0; off < len; off += 16) {
		if((r = memc(h, cfg, exec_out_addr(cfg), aes_buf + off, 16, NULL, 0, buf + off, 16)) != EXEC_OK) {
			DBG("aes(8900): readback at +0x%zx failed\n", off);
			return r;
		}
	}
	return EXEC_OK;
}

exec_result_t
exec_aes_gid_decrypt(usb_handle_t *h, const device_config_t *cfg, uint8_t *buf, size_t len) {
	uint64_t args[EXEC_NARGS] = { AES_CMD_CBC | AES_CMD_DEC, exec_in_addr(cfg), exec_out_addr(cfg), len, aes_gid_key_option(cfg), 0, 0 };
	/* Retry only LOST: the armv7 ROM self-re-enumerates (~0.3%) and comes back pwned. */
	unsigned attempts = family(cfg) == FAM_A4 ? 1 : env_u("PWNAGE_DECRYPT_RETRIES", 5), a;
	uint64_t retval = 0;
	exec_result_t r = EXEC_LOST;

	if(cfg->cm8.aes_crypto_cmd == 0) {
		fprintf(stderr, "ERROR: No AES offsets for CPID 0x%" PRIX16 ".\n", cfg->cpid);
		return EXEC_NO_ACK;
	}
	if(len == 0 || len % 16 != 0) {
		fputs("ERROR: AES data must be a non-empty multiple of 16 bytes.\n", stderr);
		return EXEC_REJECTED;
	}
	if(cfg->cpid == 0x8900) {
		r = pwnage2_aes_gid(h, cfg, buf, len);
	} else {
		for(a = 0; a < attempts; ++a) {
			if(a > 0) {
				DBG("aes: transient failure, re-acquiring (attempt %u/%u)\n", a + 1, attempts);
				sleep_ms(20);
			}
			if((r = exec_call(h, cfg, cfg->cm8.aes_crypto_cmd, args, buf, len, buf, len, &retval)) != EXEC_LOST) {
				break;
			}
		}
	}
	switch(r) {
		case EXEC_OK:
			DBG("aes: retval=0x%" PRIx64 "\n", retval);
			if(aes_retval_is_status(cfg) && (uint32_t)retval != 0) {
				fputs("ERROR: Device failed to decrypt the keybag using GID0.\n", stderr);
				return EXEC_REJECTED;
			}
			return EXEC_OK;
		case EXEC_NO_ACK:
			fputs("ERROR: The device did not acknowledge the AES command.\n", stderr);
			return r;
		case EXEC_REJECTED:
			return r;
		default:
			fputs("ERROR: Lost the device during the AES command.\n", stderr);
			return EXEC_LOST;
	}
}

bool
exec_send(usb_handle_t *h, const device_config_t *cfg, const void *buf, size_t len) {
	if(family(cfg) == FAM_A4) {
		fprintf(stderr, "ERROR: Image boot is not supported on CPID 0x%" PRIX16 ".\n", cfg->cpid);
		return false;
	}
	if(!cm8_send(h, cfg, buf, len, BOOT_TIMEOUT)) {
		fputs("ERROR: Failed to send the image to the device.\n", stderr);
		return false;
	}
	return true;
}

void
exec_fire(usb_handle_t *h) {
	uint8_t dummy = 0;

	if(h->device != NULL) {
		usb_ctrl(h, DFU_REQ_IN, DFU_UPLOAD, EXEC_TRIGGER, 0, &dummy, 1, BOOT_TIMEOUT);
	}
}
