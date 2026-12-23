/* Shellcode placeholder patching, and the axi0mX checkm8 payloads built from source. */
#ifndef PWNAGETOOL_PAYLOAD_H
#define PWNAGETOOL_PAYLOAD_H

#include <stddef.h>
#include <stdint.h>
#include "config.h"

/* Replace each width-byte (4 or 8) placeholder 0xBAD00001+i in code with consts[i], by value,
 * so literal-pool order doesn't matter. Returns how many were found, or -1 (with a message)
 * if one appears twice or an unpatched 0xBAD000xx word remains. */
int patch_placeholders(uint8_t *code, size_t len, size_t width, const void *consts, size_t n);

/* The axi0mX checkm8_armv7 shellcode (reports PWND:[checkm8]) padded to its payload offset,
 * then a Thumb trampoline to handle_interface_request and the gaster usb_0xA1_2 exec handler,
 * all patched from cfg->cm8. A6/A6X, s5l8947x and the watches. Returns the payload length,
 * or 0 on failure. */
size_t build_armv7_checkm8_payload(const device_config_t *cfg, uint8_t *out, size_t out_cap);

/* The A7 equivalent: checkm8_arm64, an LDR X7/BR X7 trampoline to handle_interface_request,
 * a relative branch, and usb_0xA1_2_arm64. */
size_t build_arm64_checkm8_payload(const device_config_t *cfg, uint8_t *out, size_t out_cap);

#endif
