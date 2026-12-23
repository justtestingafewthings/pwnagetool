/* S5L8900 Pwnage 2.0: send the resident-payload carrier over DFU, and boot through it. */
#ifndef PWNAGETOOL_PWNAGE2_H
#define PWNAGETOOL_PWNAGE2_H

#include "usb.h"
#include "config.h"

bool pwnage2_pwn(usb_handle_t *handle, const device_config_t *cfg);
/* Boot a raw image through the resident hook. */
bool pwnage2_boot(usb_handle_t *h, const uint8_t *image, size_t len);

#endif
