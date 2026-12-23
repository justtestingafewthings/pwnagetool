/* A6/A6X (s5l8950x / s5l8955x) and A7 (s5l8960x) checkm8, from dora. */
#ifndef PWNAGETOOL_CHECKM8_A6_A7_H
#define PWNAGETOOL_CHECKM8_A6_A7_H

#include "usb.h"
#include "config.h"

bool checkm8_a6_a7_pwn(usb_handle_t *handle, const device_config_t *cfg);

#endif
