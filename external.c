/* Raw iBSS transport for an already-exploited external DFU device.
 * Protocol reference: surrealra1n's liter8ctl boot flow (DFU requests 1/8/4).
 * This drives a device that another tool/firmware already pwned; it does not
 * itself exploit, demote, erase or write installed storage. */
#include "external.h"
#include "dfu.h"
#include "usb.h"
#include "util.h"
#include <stdio.h>
#include <stdlib.h>

/* usbliter8's request to jump to the uploaded image. */
#define LITER8_EXECUTE (8)

/* These requests can drop the device off USB; recovery mode is verified out of band. */
static bool
boot_request_ok(int status) {
	return status == 0 || status == LIBUSB_ERROR_NO_DEVICE || status == LIBUSB_ERROR_TIMEOUT;
}

bool
external_boot(const char *image) {
	uint8_t *data;
	size_t length;
	bool result = false;
	usb_handle_t handle;
	int status;

	usb_handle_init(&handle);
	if(!read_file(image, &data, &length, 0x340, 16 * 1024 * 1024)) {
		return false;
	}
	if(data[0] == 0x30) {
		fputs("ERROR: Expected a raw iBSS, not an IMG4/IM4P. Decrypt first.\n", stderr);
		goto cleanup;
	}
	if(!usb_acquire(&handle, USB_ACQUIRE_TIMEOUT)) {
		fputs("ERROR: No matching pwned DFU device found.\n", stderr);
		goto cleanup;
	}
	if(!handle.pwned) {
		fputs("ERROR: Device must already be in pwned DFU mode.\n", stderr);
		goto cleanup;
	}
	if(!dfu_send(&handle, data, length, 1000)) {
		fputs("ERROR: Raw iBSS upload failed.\n", stderr);
		goto cleanup;
	}
	if((status = usb_ctrl(&handle, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, NULL, 0, 100)) != 0) {
		fprintf(stderr, "ERROR: Cannot finalize raw iBSS: %d\n", status);
		goto cleanup;
	}
	status = usb_ctrl(&handle, DFU_REQ_OUT, LITER8_EXECUTE, 0, 0, NULL, 0, 100);
	if(!boot_request_ok(status)) {
		fprintf(stderr, "ERROR: Cannot execute raw iBSS: %d\n", status);
		goto cleanup;
	}
	if(status == 0 && !boot_request_ok(status = usb_ctrl(&handle, DFU_REQ_OUT, DFU_CLR_STATUS, 0, 0, NULL, 0, 100))) {
		fprintf(stderr, "ERROR: Cannot finish boot request: %d\n", status);
		goto cleanup;
	}
	result = true;
cleanup:
	usb_release(&handle);
	free(data);
	return result;
}
