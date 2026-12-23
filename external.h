/* Transport to an A12/A13 already pwned by external hardware (usbliter8). */
#ifndef PWNAGETOOL_EXTERNAL_H
#define PWNAGETOOL_EXTERNAL_H

#include <stdbool.h>

/* Upload and execute a raw iBSS on the pwned DFU device (usb_selected_ecid, or any). */
bool external_boot(const char *image);

#endif
