/* DFU request vocabulary shared by the exploits, the exec transport and the boot paths. */
#ifndef PWNAGETOOL_DFU_H
#define PWNAGETOOL_DFU_H

#include "usb.h"

#define DFU_REQ_OUT                   (0x21)
#define DFU_REQ_IN                    (0xA1)
#define DFU_DNLOAD                    (1)
#define DFU_UPLOAD                    (2)
#define DFU_GET_STATUS                (3)
#define DFU_CLR_STATUS                (4)
#define DFU_GET_STATE                 (5)
#define DFU_ABORT                     (6)
#define DFU_STATUS_OK                 (0)
#define DFU_STATE_IDLE                (2)
#define DFU_STATE_DNLOAD_IDLE         (5)
#define DFU_STATE_MANIFEST_SYNC       (6)
#define DFU_STATE_MANIFEST            (7)
#define DFU_STATE_MANIFEST_WAIT_RESET (8)
#define DFU_STATE_ERROR               (10)
#define DFU_MAX_TRANSFER_SZ           (0x800)

bool dfu_check_status(const usb_handle_t *handle, uint8_t status, uint8_t state);
bool dfu_set_state_wait_reset(const usb_handle_t *handle);
/* ipwndfu request_image_validation: 0-length DNLOAD, 3x GET_STATUS, USB reset. */
void dfu_request_image_validation(usb_handle_t *handle);

/* DNLOAD in DFU_MAX_TRANSFER_SZ packets with wValue 0, stopping at the first failure.
 * timeout 0 uses usb_xfer (usb_timeout, enforced by the OS) instead of usb_ctrl. */
bool dfu_send(const usb_handle_t *handle, const void *data, size_t len, unsigned timeout);
/* UPLOAD amount bytes in DFU_MAX_TRANSFER_SZ packets and drop them. */
void dfu_upload_discard(const usb_handle_t *handle, size_t amount, unsigned timeout);
bool dfu_strict_download(usb_handle_t *handle, const unsigned char *data, size_t len);
/* libirecovery refuses to send (and only cleans up) unless the device is in dfuIDLE. */
bool dfu_to_idle(usb_handle_t *handle);
int dfu_get_state(const usb_handle_t *handle);

#endif
