/* --demote: clear production mode (JTAG) on a pwned device. */
#ifndef PWNAGETOOL_DEMOTE_H
#define PWNAGETOOL_DEMOTE_H

#include "usb.h"
#include "config.h"

bool demote_device(usb_handle_t *handle, const device_config_t *cfg);

#endif
