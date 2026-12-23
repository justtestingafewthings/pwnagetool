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
/* DFU requests: gaster's status helpers, chunked transfers, libirecovery's strict download. */
#include "dfu.h"
#include "util.h"
#include <stdlib.h>
#include <string.h>

/* Reflected CRC32 (zlib/DFU poly), matching libirecovery's crc32_step: no final XOR. */
static uint32_t
dfu_crc32_step(uint32_t crc, uint8_t b) {
	int k;

	crc ^= b;
	for(k = 0; k < 8; ++k) {
		crc = (crc >> 1) ^ (0xEDB88320U & (uint32_t)-(int32_t)(crc & 1));
	}
	return crc;
}

bool
dfu_send(const usb_handle_t *handle, const void *data, size_t len, unsigned timeout) {
	const uint8_t *p = data;
	size_t off, n;
	int r;

	for(off = 0; off < len; off += n) {
		n = MIN(len - off, DFU_MAX_TRANSFER_SZ);
		r = timeout == 0 ? usb_xfer(handle, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, (void *)(p + off), (uint16_t)n)
		                 : usb_ctrl(handle, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, (void *)(p + off), (uint16_t)n, timeout);
		if(r != (int)n) {
			DBG("dfu: DNLOAD at 0x%zx returned %d\n", off, r);
			return false;
		}
	}
	return true;
}

void
dfu_upload_discard(const usb_handle_t *handle, size_t amount, unsigned timeout) {
	unsigned char part[DFU_MAX_TRANSFER_SZ];

	while(amount > 0) {
		size_t chunk = MIN(amount, DFU_MAX_TRANSFER_SZ);

		if(usb_ctrl(handle, DFU_REQ_IN, DFU_UPLOAD, 0, 0, part, (uint16_t)chunk, timeout) < 0) {
			return;
		}
		amount -= chunk;
	}
}

int
dfu_get_state(const usb_handle_t *handle) {
	uint8_t s = 0;

	return usb_ctrl(handle, DFU_REQ_IN, DFU_GET_STATE, 0, 0, &s, 1, 1000) == 1 ? s : -1;
}

/* CLR_STATUS out of dfuERROR, ABORT otherwise, until dfuIDLE. */
bool
dfu_to_idle(usb_handle_t *handle) {
	int i, st;

	for(i = 0; i < 10; ++i) {
		if((st = dfu_get_state(handle)) < 0) {
			return false;
		}
		if(st == DFU_STATE_IDLE) {
			return true;
		}
		usb_ctrl(handle, DFU_REQ_OUT, st == DFU_STATE_ERROR ? DFU_CLR_STATUS : DFU_ABORT, 0, 0, NULL, 0, 1000);
		sleep_ms(10);
	}
	return false;
}

/* libirecovery's DFU sequence: block numbers, GET_STATUS per block, suffix+CRC, zero-length
 * finish. The S5L8900 SecureROM stalls the lenient wValue=0 send. */
bool
dfu_strict_download(usb_handle_t *handle, const unsigned char *data, size_t len) {
	static const uint8_t suffix[12] = { 0xff, 0xff, 0xff, 0xff, 0xac, 0x05, 0x00, 0x01, 0x55, 0x46, 0x44, 0x10 };
	size_t packets = (len + DFU_MAX_TRANSFER_SZ - 1) / DFU_MAX_TRANSFER_SZ, i, j;
	uint32_t crc = 0xFFFFFFFF;
	uint8_t st[6];

	if(packets == 0) {
		packets = 1;
	}
	if(!dfu_to_idle(handle)) {
		DBG("dfu: could not reach dfuIDLE (state %d)\n", dfu_get_state(handle));
		return false;
	}
	for(i = 0; i < packets; ++i) {
		size_t off = i * DFU_MAX_TRANSFER_SZ, size = i + 1 < packets ? DFU_MAX_TRANSFER_SZ : len - off;
		int r;

		for(j = 0; j < size; ++j) {
			crc = dfu_crc32_step(crc, data[off + j]);
		}
		if(i + 1 == packets) {
			uint8_t *last = malloc(size + 16);

			if(last == NULL) {
				return false;
			}
			memcpy(last, data + off, size);
			memcpy(last + size, suffix, 12);
			for(j = 0; j < 12; ++j) {
				crc = dfu_crc32_step(crc, suffix[j]);
			}
			last[size + 12] = (uint8_t)crc;
			last[size + 13] = (uint8_t)(crc >> 8);
			last[size + 14] = (uint8_t)(crc >> 16);
			last[size + 15] = (uint8_t)(crc >> 24);
			r = usb_ctrl(handle, DFU_REQ_OUT, DFU_DNLOAD, (uint16_t)i, 0, last, (uint16_t)(size + 16), 5000);
			free(last);
			if(r != (int)(size + 16)) {
				DBG("dfu: final DNLOAD block %zu returned %d\n", i, r);
				return false;
			}
		} else if((r = usb_ctrl(handle, DFU_REQ_OUT, DFU_DNLOAD, (uint16_t)i, 0, (void *)(data + off), (uint16_t)size, 5000)) != (int)size) {
			DBG("dfu: DNLOAD block %zu returned %d\n", i, r);
			return false;
		}
		st[4] = 0xff;
		for(j = 0; j < 20; ++j) {
			if(usb_ctrl(handle, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, st, sizeof(st), 1000) == (int)sizeof(st) && st[4] == DFU_STATE_DNLOAD_IDLE) {
				break;
			}
			sleep_ms(50);
		}
		if(st[4] != DFU_STATE_DNLOAD_IDLE) {
			DBG("dfu: block %zu stuck at state %u\n", i, st[4]);
			return false;
		}
	}
	usb_ctrl(handle, DFU_REQ_OUT, DFU_DNLOAD, (uint16_t)packets, 0, NULL, 0, 5000);
	usb_ctrl(handle, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, st, sizeof(st), 5000);
	usb_ctrl(handle, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, st, sizeof(st), 5000);
	return true;
}

bool
dfu_check_status(const usb_handle_t *handle, uint8_t status, uint8_t state) {
	struct {
		uint8_t status, poll_timeout[3], state, str_idx;
	} dfu_status;

	return usb_xfer(handle, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, &dfu_status, sizeof(dfu_status)) == sizeof(dfu_status) &&
	       dfu_status.status == status && dfu_status.state == state;
}

bool
dfu_set_state_wait_reset(const usb_handle_t *handle) {
	return usb_xfer(handle, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, NULL, 0) == 0 &&
	       dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST_SYNC) &&
	       dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST) &&
	       dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST_WAIT_RESET);
}

void
dfu_request_image_validation(usb_handle_t *handle) {
	unsigned char dummy[6];
	int i;

	usb_ctrl(handle, DFU_REQ_OUT, DFU_DNLOAD, 0, 0, NULL, 0, 1000);
	for(i = 0; i < 3; ++i) {
		usb_ctrl(handle, DFU_REQ_IN, DFU_GET_STATUS, 0, 0, dummy, sizeof(dummy), 1000);
	}
	usb_reset(handle);
}
