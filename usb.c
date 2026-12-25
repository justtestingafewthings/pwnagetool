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
/* The shared USB device layer. */
#include "usb.h"
#include "config.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#ifdef __linux__
#include <fcntl.h>
#include <signal.h>
#endif

unsigned usb_timeout, usb_abort_timeout_min;
uint64_t usb_selected_ecid;

static libusb_context *g_ctx;

/* Optional dora-format USB trace (PWNAGE_TRACE), for diffing against reference
 * captures. Resolved lazily so every path picks it up. */
static int g_trace = -1;
static int g_trace_seq;

static double
trace_ms(void) {
	static uint64_t t0;

	if(t0 == 0) {
		t0 = mono_nanos();
	}
	return (double)(mono_nanos() - t0) / 1e6;
}

static int
trace_on(void) {
	if(g_trace < 0) {
		g_trace = getenv("PWNAGE_TRACE") != NULL;
	}
	return g_trace;
}

#define PKTLOG(...) do { if(trace_on()) { fprintf(stderr, "[PKT %3d %9.3f] ", g_trace_seq++, trace_ms()); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); fflush(stderr); } } while(0)

#ifdef __APPLE__
static int
darwin_major(void) {
	char s[64];
	size_t n = sizeof(s);

	if(sysctlbyname("kern.osrelease", s, &n, NULL, 0) != 0) {
		return 0;
	}
	return atoi(s);
}
#endif

void
usb_enable_macos_flow(usb_handle_t *handle, bool on) {
#ifdef __APPLE__
	handle->macos_flow = on && darwin_major() >= 15;
#else
	(void)handle;
	(void)on;
#endif
}

void
usb_timing_init(void) {
	if((usb_timeout = env_u("USB_TIMEOUT", 5)) < 1) {
		usb_timeout = 5;
	}
	if((usb_abort_timeout_min = env_u("USB_ABORT_TIMEOUT_MIN", 0)) > usb_timeout) {
		usb_abort_timeout_min = 0;
	}
}

void
usb_init(void) {
	if(g_ctx == NULL) {
		libusb_init(&g_ctx);
	}
}

void
usb_fini(void) {
	if(g_ctx != NULL) {
		libusb_exit(g_ctx);
		g_ctx = NULL;
	}
}

#ifdef __linux__
#define OLD_SCHEME_PARAM "/sys/module/usbcore/parameters/old_scheme_first"

static int
read_old_scheme(void) {
	FILE *f = fopen(OLD_SCHEME_PARAM, "r");
	int c;

	if(f == NULL) {
		return EOF;
	}
	c = fgetc(f);
	fclose(f);
	return c;
}

/* USB_PORT_QUIRK_OLD_SCHEME in the port's sysfs "quirks" (hex). */
#define PORT_QUIRK_OLD_SCHEME 0x1u

static char g_quirk_path[128];
static char g_quirk_orig[16];
static volatile sig_atomic_t g_quirk_set;

/* open/read/write rather than stdio: the restore runs from a signal handler. */
static bool
read_sysfs(const char *path, char *buf, size_t len) {
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if(fd < 0) {
		return false;
	}
	n = read(fd, buf, len - 1);
	close(fd);
	if(n <= 0) {
		return false;
	}
	buf[n] = '\0';
	return true;
}

static bool
write_sysfs(const char *path, const char *buf) {
	size_t len = strlen(buf);
	int fd = open(path, O_WRONLY);
	ssize_t n;

	if(fd < 0) {
		return false;
	}
	n = write(fd, buf, len);
	close(fd);
	return n == (ssize_t)len;
}

static void
restore_port_quirk(void) {
	if(g_quirk_set) {
		g_quirk_set = 0;
		write_sysfs(g_quirk_path, g_quirk_orig);
	}
}

static void
restore_port_quirk_signal(int sig) {
	restore_port_quirk();
	signal(sig, SIG_DFL);
	raise(sig);
}

/* Force the old scheme on the device's own port until exit; root only. */
static bool
set_port_quirk(const usb_handle_t *handle) {
	char buf[16];
	uint32_t q;

	if(g_quirk_set) {
		return true;
	}
	if(handle == NULL || handle->port_path[0] == '\0') {
		DBG("quirk: no port path for device\n");
		return false;
	}
	snprintf(g_quirk_path, sizeof(g_quirk_path), "/sys/bus/usb/devices/%s/port/quirks", handle->port_path);
	if(!read_sysfs(g_quirk_path, buf, sizeof(buf))) {
		DBG("quirk: can't read %s\n", g_quirk_path);
		return false;
	}
	q = (uint32_t)strtoul(buf, NULL, 16);
	if(q & PORT_QUIRK_OLD_SCHEME) {
		DBG("quirk: %s already has old scheme (%08" PRIx32 ")\n", g_quirk_path, q);
		return true;
	}
	snprintf(g_quirk_orig, sizeof(g_quirk_orig), "%08" PRIx32, q);
	snprintf(buf, sizeof(buf), "%08" PRIx32, q | PORT_QUIRK_OLD_SCHEME);
	if(!write_sysfs(g_quirk_path, buf)) {
		DBG("quirk: can't write %s\n", g_quirk_path);
		return false;
	}
	g_quirk_set = 1;
	atexit(restore_port_quirk);
	signal(SIGINT, restore_port_quirk_signal);
	signal(SIGTERM, restore_port_quirk_signal);
	signal(SIGHUP, restore_port_quirk_signal);
	if(!read_sysfs(g_quirk_path, buf, sizeof(buf)) || (strtoul(buf, NULL, 16) & PORT_QUIRK_OLD_SCHEME) == 0) {
		DBG("quirk: %s did not take\n", g_quirk_path);
		restore_port_quirk();
		return false;
	}
	DBG("quirk: %s %s -> %08" PRIx32 " (restored on exit)\n", g_quirk_path, g_quirk_orig, q | PORT_QUIRK_OLD_SCHEME);
	return true;
}

#endif

/* Pre-A8 checkm8 bus-resets with DFU alive and IN requests queued on EP0, leaving a
 * stray ZLP armed. The old scheme's SET_ADDRESS status stage absorbs it (as macOS
 * does); the new scheme's first GET_DESCRIPTOR receives it, shifting every reply by
 * one, and use_both_schemes never fires because the replies look valid. A8+ exits
 * DFU before each reset, which wipes it. No-op off Linux. */
bool
usb_require_old_scheme(const usb_handle_t *handle, const device_config_t *cfg) {
#ifdef __linux__
	if(!config_needs_old_scheme(cfg) || getenv("PWNAGE_ALLOW_NEW_SCHEME") != NULL) {
		return true;
	}
	if(read_old_scheme() == 'Y' || set_port_quirk(handle)) {
		return true;
	}
	fputs("ERROR: this device needs the old USB enumeration scheme, which could not be enabled.\n"
	      "Run as root, or enable it permanently to run as a normal user, via one of:\n"
	      "  - add 'usbcore.old_scheme_first=1' to the kernel command line, or\n"
	      "  - add 'options usbcore old_scheme_first=1' to a file in /etc/modprobe.d/\n", stderr);
	return false;
#else
	(void)handle;
	(void)cfg;
#endif
	return true;
}

static void
parse_serial(usb_handle_t *handle) {
	const char *p;

	handle->cpid = 0;
	handle->ecid = 0;
	if((p = strstr(handle->serial, "CPID:")) != NULL) {
		sscanf(p, "CPID:%hx", &handle->cpid);
	} else if(strncmp(handle->serial, "8900", 4) == 0) {
		/* The S5L8900 SecureROM serial is just "89000000000001". */
		handle->cpid = 0x8900;
	}
	if((p = strstr(handle->serial, "ECID:")) != NULL) {
		handle->ecid = strtoull(p + 5, NULL, 16);
	}
	handle->srtg = strstr(handle->serial, "SRTG:[");
	handle->pwned = strstr(handle->serial, "PWND:[") != NULL;
}

void
usb_handle_init(usb_handle_t *handle) {
	memset(handle, 0, sizeof(*handle));
}

static void
close_device(usb_handle_t *handle) {
	libusb_close(handle->device);
	handle->device = NULL;
}

static bool
read_serial(usb_handle_t *handle, const struct libusb_device_descriptor *desc) {
	int n;

	handle->serial[0] = '\0';
	handle->serial_idx = desc->iSerialNumber;
	if(desc->iSerialNumber == 0) {
		return false;
	}
	n = libusb_get_string_descriptor_ascii(handle->device, desc->iSerialNumber, (unsigned char *)handle->serial, sizeof(handle->serial) - 1);
	if(n <= 0) {
		return false;
	}
	handle->serial[n] = '\0';
	return true;
}

/* An Apple device in DFU mode: 0x1227, or the S5L8900's 0x1222. */
static bool
is_dfu_device(libusb_device *dev, struct libusb_device_descriptor *desc) {
	return libusb_get_device_descriptor(dev, desc) == 0 && desc->idVendor == APPLE_VID &&
	       (desc->idProduct == DFU_MODE_PID || desc->idProduct == DFU_MODE_PID_8900);
}

/* Open dev and parse its serial; on failure the handle is left closed. The serial is read
 * from the device: that read fails until the device has actually finished re-enumerating
 * after a reset, so it doubles as a "device is really back" sync. (A sysfs cached read
 * avoids the on-wire request but can return the stale pre-reset serial mid-reset and make
 * us latch a half-ready node.) */
static bool
open_dfu_device(libusb_device *dev, const struct libusb_device_descriptor *desc, usb_handle_t *handle) {
	if(libusb_open(dev, &handle->device) != 0) {
		handle->device = NULL;
		return false;
	}
	libusb_set_auto_detach_kernel_driver(handle->device, 1);
	if(!read_serial(handle, desc)) {
		close_device(handle);
		return false;
	}
	parse_serial(handle);
	return true;
}

static ssize_t
device_list(libusb_device ***list) {
	*list = NULL;
	usb_init();
	return libusb_get_device_list(g_ctx, list);
}

static void
free_device_list(libusb_device **list) {
	if(list != NULL) {
		libusb_free_device_list(list, 1);
	}
}

/* sysfs device name, "<bus>-<port>[.<port>...]". */
static void
set_port_path(usb_handle_t *handle, libusb_device *dev) {
	uint8_t ports[8];
	int n = libusb_get_port_numbers(dev, ports, sizeof(ports)), i;
	size_t off;

	handle->port_path[0] = '\0';
	if(n <= 0) {
		return;
	}
	off = (size_t)snprintf(handle->port_path, sizeof(handle->port_path), "%u", libusb_get_bus_number(dev));
	for(i = 0; i < n && off < sizeof(handle->port_path); ++i) {
		off += (size_t)snprintf(handle->port_path + off, sizeof(handle->port_path) - off, "%c%u", i == 0 ? '-' : '.', ports[i]);
	}
}

/* Trace the PCI vendor:device of the xHCI the device hangs off (1022 AMD, 1b21 ASMedia). */
static void
trace_host_controller(const usb_handle_t *handle) {
#ifdef __linux__
	static bool done;
	char path[96], vid[16] = "?", did[16] = "?";
	size_t n = strcspn(handle->port_path, "-");
	FILE *f;

	if(done || !trace_on() || handle->port_path[0] == '\0') {
		return;
	}
	done = true;
	snprintf(path, sizeof(path), "/sys/bus/usb/devices/usb%.*s/../vendor", (int)n, handle->port_path);
	if((f = fopen(path, "r")) != NULL) {
		if(fscanf(f, "%15s", vid) != 1) {
			strcpy(vid, "?");
		}
		fclose(f);
	}
	snprintf(path, sizeof(path), "/sys/bus/usb/devices/usb%.*s/../device", (int)n, handle->port_path);
	if((f = fopen(path, "r")) != NULL) {
		if(fscanf(f, "%15s", did) != 1) {
			strcpy(did, "?");
		}
		fclose(f);
	}
	PKTLOG("HOST  port=%s pci=%s:%s", handle->port_path, vid, did);
#else
	(void)handle;
#endif
}

bool
usb_acquire(usb_handle_t *handle, double timeout_s) {
	uint64_t deadline = mono_nanos() + (uint64_t)(timeout_s * 1e9);

	do {
		libusb_device **list;
		ssize_t count = device_list(&list), i;

		for(i = 0; i < count; ++i) {
			struct libusb_device_descriptor desc;

			if(!is_dfu_device(list[i], &desc) || !open_dfu_device(list[i], &desc, handle)) {
				continue;
			}
			if((usb_selected_ecid != 0 && handle->ecid != usb_selected_ecid) ||
			   libusb_set_configuration(handle->device, 1) != 0 || libusb_claim_interface(handle->device, 0) != 0) {
				close_device(handle);
				continue;
			}
			set_port_path(handle, list[i]);
			free_device_list(list);
			PKTLOG("OPEN  ok serial=\"%s\"", handle->serial);
			trace_host_controller(handle);
			return true;
		}
		free_device_list(list);
		sleep_ms(1);
	} while(mono_nanos() < deadline);
	return false;
}

int
usb_dfu_count(void) {
	libusb_device **list;
	ssize_t count = device_list(&list), i;
	int n = 0;

	for(i = 0; i < count; ++i) {
		struct libusb_device_descriptor desc;

		n += is_dfu_device(list[i], &desc);
	}
	free_device_list(list);
	return n;
}

/* Print each DFU device's -e argument and serial. */
void
usb_list_dfu_devices(void) {
	libusb_device **list;
	ssize_t count = device_list(&list), i;

	for(i = 0; i < count; ++i) {
		struct libusb_device_descriptor desc;
		usb_handle_t tmp;

		if(is_dfu_device(list[i], &desc) && open_dfu_device(list[i], &desc, &tmp)) {
			fprintf(stderr, "  -e %llX\t%s\n", (unsigned long long)tmp.ecid, tmp.serial);
			close_device(&tmp);
		}
	}
	free_device_list(list);
}

void
usb_release(usb_handle_t *handle) {
	if(handle->device != NULL) {
		PKTLOG("CLOSE");
		libusb_release_interface(handle->device, 0);
		close_device(handle);
	}
}

void
usb_reset(const usb_handle_t *handle) {
	if(handle->device != NULL) {
		libusb_reset_device(handle->device);
	}
}

bool
usb_reconnect(usb_handle_t *handle, int flags, double wait_s, double timeout_s) {
	if(handle->device != NULL) {
		bool reset = (flags & USB_RESET) != 0;

		if(reset) {
			libusb_reset_device(handle->device);
			PKTLOG("RESET");
		}
		usb_release(handle);
#ifdef __APPLE__
		/* After a reset the device may fail to re-enumerate; libusb's darwin backend
		 * keeps the stale node and NULL-derefs in darwin_open on the reopen. Drop the
		 * context so usb_acquire rescans IOKit and never touches the dead node. Only
		 * after our own reset: libusb_exit deadlocks against a self-detach (DFU abort). */
		if(reset) {
			usb_fini();
		}
#endif
	}
	if(wait_s != 0) {
		sleep_ms((unsigned)(wait_s * 1000.0));
	}
	return usb_acquire(handle, timeout_s);
}

/* Completion state shared by the asynchronous control transfers below. */
typedef struct {
	int done, len;
	enum libusb_transfer_status status;
} ctrl_done_t;

static void LIBUSB_CALL
ctrl_done_cb(struct libusb_transfer *transfer) {
	ctrl_done_t *c = transfer->user_data;

	c->len = transfer->actual_length;
	c->status = transfer->status;
	c->done = 1;
}

/* An unsubmitted control transfer that owns its buffer, with OUT data copied in. */
static struct libusb_transfer *
ctrl_transfer_new(libusb_device_handle *dev, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, const void *data, uint16_t w_len, ctrl_done_t *c, unsigned timeout) {
	struct libusb_transfer *transfer = libusb_alloc_transfer(0);
	unsigned char *buf = calloc(1, LIBUSB_CONTROL_SETUP_SIZE + w_len);

	if(transfer == NULL || buf == NULL) {
		free(buf);
		libusb_free_transfer(transfer);
		return NULL;
	}
	if(data != NULL && (bm_request_type & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_OUT) {
		memcpy(buf + LIBUSB_CONTROL_SETUP_SIZE, data, w_len);
	}
	libusb_fill_control_setup(buf, bm_request_type, b_request, w_value, w_index, w_len);
	libusb_fill_control_transfer(transfer, dev, buf, ctrl_done_cb, c, timeout);
	transfer->flags |= LIBUSB_TRANSFER_FREE_BUFFER;
	c->done = c->len = 0;
	c->status = LIBUSB_TRANSFER_ERROR;
	return transfer;
}

/* Copy what an IN transfer received to data. */
static void
ctrl_transfer_copy_in(struct libusb_transfer *transfer, void *data, int len) {
	if(data != NULL && len > 0 && (transfer->buffer[0] & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_IN) {
		memcpy(data, libusb_control_transfer_get_data(transfer), (size_t)len);
	}
}

#ifdef __APPLE__
/* OS X only checks control-transfer timeouts on a ~2s kernel timer, so a request that is
 * meant to time out in 1ms (every checkm8 leak) takes seconds. Enforce the deadline here. */
static int
ctrl_deadline(libusb_device_handle *dev, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned timeout) {
	ctrl_done_t c;
	struct libusb_transfer *transfer = ctrl_transfer_new(dev, bm_request_type, b_request, w_value, w_index, data, w_len, &c, 0);
	uint64_t deadline = mono_nanos() + (uint64_t)timeout * 1000000ULL;
	bool cancelled = false;
	int rv;

	if(transfer == NULL) {
		return LIBUSB_ERROR_NO_MEM;
	}
	if((rv = libusb_submit_transfer(transfer)) != 0) {
		libusb_free_transfer(transfer);
		return rv;
	}
	while(!c.done) {
		uint64_t now = mono_nanos();
		struct timeval tv;

		if(now >= deadline) {
			if(!cancelled) {
				libusb_cancel_transfer(transfer);
				cancelled = true;
			}
			libusb_handle_events_completed(g_ctx, &c.done);
			continue;
		}
		tv.tv_sec = (long)((deadline - now) / 1000000000ULL);
		tv.tv_usec = (int)((deadline - now) % 1000000000ULL / 1000);
		libusb_handle_events_timeout_completed(g_ctx, &tv, &c.done);
	}
	switch(c.status) {
		case LIBUSB_TRANSFER_COMPLETED:
			ctrl_transfer_copy_in(transfer, data, c.len);
			rv = c.len;
			break;
		case LIBUSB_TRANSFER_CANCELLED:
		case LIBUSB_TRANSFER_TIMED_OUT: rv = LIBUSB_ERROR_TIMEOUT; break;
		case LIBUSB_TRANSFER_STALL: rv = LIBUSB_ERROR_PIPE; break;
		case LIBUSB_TRANSFER_NO_DEVICE: rv = LIBUSB_ERROR_NO_DEVICE; break;
		case LIBUSB_TRANSFER_OVERFLOW: rv = LIBUSB_ERROR_OVERFLOW; break;
		default: rv = LIBUSB_ERROR_IO; break;
	}
	libusb_free_transfer(transfer);
	return rv;
}
#endif

int
usb_ctrl(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned timeout) {
#ifdef __APPLE__
	int rv = timeout != 0
		? ctrl_deadline(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, timeout)
		: libusb_control_transfer(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, timeout);
#else
	int rv = libusb_control_transfer(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, timeout);
#endif

	PKTLOG("CTRL  bmRT=0x%02x bR=0x%02x wV=0x%04x wI=0x%04x wL=0x%04x to=%u -> %d (0x%x)",
	       bm_request_type, b_request, w_value, w_index, w_len, timeout, rv, (unsigned)rv);
	return rv;
}

int
usb_async_cancel(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned ns_time) {
	ctrl_done_t c;
	struct libusb_transfer *transfer = ctrl_transfer_new(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, &c, 0);

	if(transfer == NULL) {
		return 0;
	}
	if(libusb_submit_transfer(transfer) != 0) {
		libusb_free_transfer(transfer);
		return 0;
	}
	/* Busy-wait, not nanosleep: ipwndfu/dora abort precisely this way, where
	 * nanosleep's ~us kernel granularity would let extra packets through. The macOS
	 * flow mirrors ipwnder_lite instead: a spin there breaks the groom. */
#ifdef __APPLE__
	if(handle->macos_flow && ns_time >= 1000) {
		usleep(ns_time / 1000);
	} else
#endif
	{
		uint64_t start = mono_nanos();

		while(mono_nanos() - start < ns_time) { }
	}
	libusb_cancel_transfer(transfer);
#ifdef __APPLE__
	if(handle->macos_flow) {
		usleep(100);
	}
#endif
	while(!c.done) {
		libusb_handle_events(g_ctx);
	}
	ctrl_transfer_copy_in(transfer, data, c.len);
	libusb_free_transfer(transfer);
	PKTLOG("ACNCL bmRT=0x%02x bR=0x%02x wV=0x%04x wI=0x%04x wL=0x%04x ns=%u -> sent=%d (0x%x) st=%d",
	       bm_request_type, b_request, w_value, w_index, w_len, ns_time, c.len, (unsigned)c.len, (int)c.status);
	return c.len;
}

#define LEAK_WVALUE ((LIBUSB_DT_STRING << 8) | 4)
#define LEAK_WINDEX 0x40A

static unsigned char leak_buf[0x100];

/* ipwndfu/dora-style checkm8 groom requests (gaster's engine has its own in checkm8_a8.c).
 * They return the raw libusb result and the caller decides (STALL/TIMEOUT/length).
 * A no_leak is a leak of len+1. */
int
usb_req_stall(const usb_handle_t *handle) {
	return usb_ctrl(handle, LIBUSB_RECIPIENT_ENDPOINT, LIBUSB_REQUEST_SET_FEATURE, 0, 0x80, NULL, 0, 10);
}

int
usb_req_leak(const usb_handle_t *handle, uint16_t len) {
	return usb_ctrl(handle, LIBUSB_ENDPOINT_IN, LIBUSB_REQUEST_GET_DESCRIPTOR, LEAK_WVALUE, LEAK_WINDEX, leak_buf, len, 1);
}

int
usb_req_leak_cancel(const usb_handle_t *handle, uint16_t len, unsigned ns_time) {
	return usb_async_cancel(handle, LIBUSB_ENDPOINT_IN, LIBUSB_REQUEST_GET_DESCRIPTOR, LEAK_WVALUE, LEAK_WINDEX, leak_buf, len, ns_time);
}

/* Unlike usb_ctrl, the OS enforces the timeout (macOS rounds it up to ~2s); the checkm8
 * stages and exec transport were tuned against that. */
int
usb_xfer(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len) {
	void *zeros = NULL;
	int ret;

	if(data == NULL && w_len != 0 && (data = zeros = calloc(1, w_len)) == NULL) {
		return LIBUSB_ERROR_NO_MEM;
	}
	ret = libusb_control_transfer(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, usb_timeout);
	free(zeros);
	PKTLOG("CTRL  bmRT=0x%02x bR=0x%02x wV=0x%04x wI=0x%04x wL=0x%04x to=%u -> %d (%s)",
	       bm_request_type, b_request, w_value, w_index, w_len, usb_timeout, ret, ret < 0 ? libusb_error_name(ret) : "ok");
	return ret;
}

int
usb_xfer_async(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *data, uint16_t w_len, unsigned abort_ms) {
	ctrl_done_t c;
	struct libusb_transfer *transfer = ctrl_transfer_new(handle->device, bm_request_type, b_request, w_value, w_index, data, w_len, &c, usb_timeout);
	struct timeval tv;
	int ret = LIBUSB_ERROR_IO;

	if(transfer == NULL) {
		return ret;
	}
	if(libusb_submit_transfer(transfer) == LIBUSB_SUCCESS) {
		tv.tv_sec = abort_ms / 1000;
		tv.tv_usec = (abort_ms % 1000) * 1000;
		while(c.done == 0 && libusb_handle_events_timeout_completed(g_ctx, &tv, &c.done) == LIBUSB_SUCCESS) {
			libusb_cancel_transfer(transfer);
		}
		if(c.done != 0) {
			ret = c.len;
			ctrl_transfer_copy_in(transfer, data, ret);
		}
	}
	libusb_free_transfer(transfer);
	PKTLOG("ASYNC bmRT=0x%02x bR=0x%02x wV=0x%04x wI=0x%04x wL=0x%04x abort=%u -> %d (0x%x) st=%d",
	       bm_request_type, b_request, w_value, w_index, w_len, abort_ms, ret, (unsigned)ret, (int)c.status);
	return ret;
}
