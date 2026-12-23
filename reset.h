/* --reset: reboot a pwned device (cm8.reset_func / reset_seq / reset_reg). */
#ifndef PWNAGETOOL_RESET_H
#define PWNAGETOOL_RESET_H

#include "usb.h"
#include "config.h"

/* cfg may be NULL (unknown device): reports that --reset is unsupported. */
bool reset_device(usb_handle_t *handle, const device_config_t *cfg);

#endif
