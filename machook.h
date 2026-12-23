#ifndef PWNAGETOOL_MACHOOK_H
#define PWNAGETOOL_MACHOOK_H

#include <stdbool.h>

typedef struct machook machook_t;

/* OS X before 10.11 (Darwin < 15), whose USB stack reads the device descriptor before
 * SET_ADDRESS. False elsewhere, where the rest of this API is a no-op. */
bool machook_supported(void);

/* Fakes the next `arm` address-0 GET_DESCRIPTOR(device) requests (for at most
 * `deadline_secs`) so the device enumerates SET_ADDRESS-first. Needs root; prints the
 * reason and returns NULL on failure. */
machook_t *machook_install(int arm, int deadline_secs);

/* Disarms and restores the original vtable slots; no-op on NULL. */
void machook_restore(machook_t *h);

#endif
