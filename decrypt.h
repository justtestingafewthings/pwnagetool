/* KBAG decryption via the on-device GID AES engine. */
#ifndef PWNAGETOOL_DECRYPT_H
#define PWNAGETOOL_DECRYPT_H

#include "usb.h"
#include "config.h"

bool decrypt_kbag(usb_handle_t *handle, const device_config_t *cfg, const char *kbag_str);
bool decrypt_kbag_list(usb_handle_t *handle, const device_config_t *cfg, const char *src_filename);

#endif
