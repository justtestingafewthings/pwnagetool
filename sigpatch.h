/* Signature-check removal that the pwn payload itself doesn't do: A7's word
 * patches and the armv7/k ROM page remap. Run from -p after the pwn. */
#ifndef PWNAGETOOL_SIGPATCH_H
#define PWNAGETOOL_SIGPATCH_H

#include "usb.h"
#include "config.h"

/* True when there is nothing to do or the patch verified. */
bool sigpatch_apply(usb_handle_t *handle, const device_config_t *cfg);

#endif
