/* After -p: heap/canary repair and the return to dfuIDLE. */
#ifndef PWNAGETOOL_POSTPWN_H
#define PWNAGETOOL_POSTPWN_H

#include "usb.h"
#include "config.h"

/* Repair what the pwn damaged and leave the ROM in dfuIDLE, so a plain irecovery -f works. */
void postpwn_cleanup(usb_handle_t *handle, const device_config_t *cfg);

#endif
