/* A4-era exploits: limera1n / steaks4uce / SHAtter. */
#ifndef PWNAGETOOL_LEGACY_H
#define PWNAGETOOL_LEGACY_H

#include "usb.h"
#include "config.h"

/* use_limera1n: run limera1n instead of SHAtter on S5L8930. */
bool legacy_pwn(usb_handle_t *handle, const device_config_t *cfg, bool use_limera1n);

#endif
