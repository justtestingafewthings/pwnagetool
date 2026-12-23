/* A8+ (arm64) checkm8 engine (from gaster), driven by the config table. */
#ifndef PWNAGETOOL_CHECKM8_A8_H
#define PWNAGETOOL_CHECKM8_A8_H

#include "usb.h"
#include "config.h"

/* Run the checkm8 stages against a DFU-mode device; leaves it in pwned DFU. */
bool checkm8_a8_pwn(usb_handle_t *handle, const device_config_t *cfg);

/* Device address of the A8+ exec handler the pwn copies below boot_tramp_end; its bus-reset
 * stub is at +8. */
uint64_t checkm8_a8_handler_addr(const device_config_t *cfg);

#endif
