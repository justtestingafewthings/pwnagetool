/* s5l8947x and armv7k watch (s7002/t8002/t8004) checkm8 flows. */
#ifndef PWNAGETOOL_CHECKM8_8947_WATCH_H
#define PWNAGETOOL_CHECKM8_8947_WATCH_H

#include "usb.h"
#include "config.h"

bool checkm8_8947_watch_pwn(usb_handle_t *handle, const device_config_t *cfg);

#endif
