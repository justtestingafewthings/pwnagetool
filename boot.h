/* Boot/upload an iBSS to a pwned device via the exec protocol. */
#ifndef PWNAGETOOL_BOOT_H
#define PWNAGETOOL_BOOT_H

#include "usb.h"
#include "config.h"

bool boot_image(usb_handle_t *handle, const device_config_t *cfg, const char *image);

#endif
