/* Shared debug/env helpers used across the exploits. */
#ifndef PWNAGETOOL_UTIL_H
#define PWNAGETOOL_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

extern int g_debug;   /* set once from PWNAGE_DEBUG by debug_init() */
#define DBG(...) do { if(g_debug) fprintf(stderr, __VA_ARGS__); } while(0)

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

void debug_init(void);
uint64_t mono_nanos(void);
void sleep_ms(unsigned ms);
/* Parse an unsigned env knob (decimal/hex/octal), or return def. */
unsigned env_u(const char *name, unsigned def);
/* n-byte little-endian store/load (n <= 8). */
void put_le(uint8_t *p, uint64_t v, size_t n);
uint64_t get_le(const uint8_t *p, size_t n);
/* Read a whole file of min..max bytes into a malloc'd buffer; prints why on failure. */
bool read_file(const char *path, uint8_t **buf, size_t *len, size_t min, size_t max);

#endif
