/* The shared USB device layer: discovery, identity, reconnects and the control-transfer
 * primitives that every exploit and post-pwn command is built on. */
#ifndef PWNAGETOOL_USB_H
#define PWNAGETOOL_USB_H

#include <libusb.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define APPLE_VID         (0x5AC)
#define DFU_MODE_PID      (0x1227)
#define DFU_MODE_PID_8900 (0x1222)

/* usb_acquire timeouts (s): a device coming back mid-exploit, and one that should be present. */
#define USB_EXPLOIT_TIMEOUT 5.0
#define USB_ACQUIRE_TIMEOUT 10.0

/* usb_reconnect flags. */
#define USB_NO_RESET (0)
#define USB_RESET    (1 << 0)

typedef struct {
	struct libusb_device_handle *device;
	/* Parsed from the USB serial string on acquire. */
	char serial[512];
	uint8_t serial_idx; /* iSerialNumber */
	uint16_t cpid;
	uint64_t ecid;
	const char *srtg;   /* points into serial, or NULL */
	bool pwned;
	char port_path[32]; /* sysfs device name, kept across release */
	bool macos_flow;    /* see usb_enable_macos_flow */
} usb_handle_t;

/* Timing knobs, settable from the environment (see usb_timing_init). */
extern unsigned usb_timeout, usb_abort_timeout_min;

/* ECID selection: 0 means "any device". */
extern uint64_t usb_selected_ecid;

void usb_timing_init(void);

/* ipwnder_lite-style EP0 timing for the armv7/A7 grooms on macOS 10.11+; no-op elsewhere. */
void usb_enable_macos_flow(usb_handle_t *handle, bool on);

/* One shared libusb context for the whole process. */
void usb_init(void);
void usb_fini(void);
/* Linux, config_needs_old_scheme devices only: ensure the device's port uses the old
 * (SET_ADDRESS-first) enumeration scheme, either globally or via a per-port quirk
 * set as root and restored on exit; else print how to enable it.
 * PWNAGE_ALLOW_NEW_SCHEME skips it. True when OK to proceed. */
struct device_config;
bool usb_require_old_scheme(const usb_handle_t *handle, const struct device_config *cfg);

/* --- persistent device model (shared by every exploit) --- */
void usb_handle_init(usb_handle_t *handle);
/* Open a DFU-mode device (honouring usb_selected_ecid) and parse its serial.
 * Retries until timeout_s elapses. Returns true on success. */
bool usb_acquire(usb_handle_t *handle, double timeout_s);
void usb_release(usb_handle_t *handle);
void usb_reset(const usb_handle_t *handle);
/* Release (after a USB reset with USB_RESET), wait, then re-acquire. */
bool usb_reconnect(usb_handle_t *handle, int flags, double wait_s, double timeout_s);
/* Devices currently in DFU mode: count (no open) and a listing for -e selection. */
int usb_dfu_count(void);
void usb_list_dfu_devices(void);

/* --- control transfers --- */
/* Synchronous transfers return the libusb count or error (LIBUSB_ERROR_PIPE = stall).
 * usb_ctrl: explicit timeout (ms), enforced exactly on macOS too. */
int usb_ctrl(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned timeout);
/* Submit, wait ns_time, then cancel; returns actual_length transferred.
 * Matches a6meowing/dora's async-with-cancel used for the checkm8 abort. */
int usb_async_cancel(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned ns_time);

/* Shared checkm8 groom requests (raw usb_ctrl result; caller checks it). */
#define USB_LEAK_LEN     0x40
#define USB_NO_LEAK_LEN  (USB_LEAK_LEN + 1)
int usb_req_stall(const usb_handle_t *handle);
int usb_req_leak(const usb_handle_t *handle, uint16_t len);
/* The leak via usb_async_cancel; returns the bytes transferred. */
int usb_req_leak_cancel(const usb_handle_t *handle, uint16_t len, unsigned ns_time);

/* usb_xfer: the default usb_timeout, left to the OS. NULL data with a length sends zeros. */
int usb_xfer(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len);
/* Cancelled after abort_ms of libusb event handling. Returns the bytes transferred whatever
 * the final status, or LIBUSB_ERROR_IO if it never completed. */
int usb_xfer_async(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned abort_ms);

#endif
