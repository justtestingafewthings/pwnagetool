/* Post-pwn command layer over the exec/memc handler every supported pwn installs. */
#ifndef PWNAGETOOL_EXEC_H
#define PWNAGETOOL_EXEC_H

#include "usb.h"
#include "config.h"

#define EXEC_NARGS 7

/* Command and reply magics shared by every exec handler: 'exec', 'done', 'memc', 'mems' as
 * 32-bit words; the 64-bit handlers use each word twice. */
#define EXEC_MAGIC  0x65786563U
#define DONE_MAGIC  0x646F6E65U
#define MEMC_MAGIC  0x6D656D63U
#define MEMS_MAGIC  0x6D656D73U
#define MAGIC64(m)  ((uint64_t)(m) << 32 | (m))

typedef enum {
	EXEC_OK,
	EXEC_REJECTED,   /* ran, and the device reported failure */
	EXEC_NO_ACK,     /* reply wasn't the handler's acknowledgement */
	EXEC_LOST        /* transport failure; may not have run */
} exec_result_t;

/* Prints the reason on failure; callers print nothing more. */
bool exec_open(usb_handle_t *h, const device_config_t *cfg);
void exec_close(usb_handle_t *h);

/* --reset: skip exec's post-call device re-present, which would otherwise block
 * ~10s waiting for the device that the reset just rebooted. */
void exec_expect_reboot(bool on);

uint64_t exec_in_addr(const device_config_t *cfg);
uint64_t exec_out_addr(const device_config_t *cfg);

/* in is appended to the command (device address exec_in_addr); out_len bytes come back from exec_out_addr. */
exec_result_t exec_call(usb_handle_t *h, const device_config_t *cfg, uint64_t func, const uint64_t args[EXEC_NARGS],
                        const void *in, size_t in_len, void *out, size_t out_len, uint64_t *retval);

/* Call a ROM function with one argument; prints on failure. ret may be NULL. */
bool exec_rom_call(usb_handle_t *h, const device_config_t *cfg, uint64_t func, uint64_t arg0, uint64_t *ret);

bool exec_memcpy(usb_handle_t *h, const device_config_t *cfg, uint64_t dest, uint64_t src, uint32_t len);
/* Copy len host bytes to dest with the ROM's memcpy, in one command. */
bool exec_write_buf(usb_handle_t *h, const device_config_t *cfg, uint64_t dest, const void *src, size_t len);
bool exec_read32(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint32_t *val);
bool exec_write32(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint32_t val);
bool exec_write64(usb_handle_t *h, const device_config_t *cfg, uint64_t addr, uint64_t val);

/* Put the ROM back in dfuIDLE with total_received 0 (armv7 checkm8; no-op elsewhere). */
bool exec_reset_dfu_state(usb_handle_t *h, const device_config_t *cfg);

/* Echo 16 bytes through the handler with no crypto; verbose reports the outcome. */
bool exec_echo(usb_handle_t *h, const device_config_t *cfg, bool verbose);

exec_result_t exec_aes_gid_decrypt(usb_handle_t *h, const device_config_t *cfg, uint8_t *buf, size_t len);

/* Boot paths (checkm8 only): send without the usual trigger/response, leaving the handle open. */
bool exec_send(usb_handle_t *h, const device_config_t *cfg, const void *buf, size_t len);
void exec_fire(usb_handle_t *h);

#endif
