#include "util.h"
#include <stdlib.h>
#include <time.h>
#ifdef __APPLE__
#	include <mach/mach_time.h>
#endif

int g_debug;

/* clock_gettime only exists from macOS 10.12. */
uint64_t
mono_nanos(void) {
#ifdef __APPLE__
	static mach_timebase_info_data_t tb;

	if(tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	return mach_absolute_time() * tb.numer / tb.denom;
#else
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

void
sleep_ms(unsigned ms) {
	struct timespec ts;

	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	nanosleep(&ts, NULL);
}

void
debug_init(void) {
	g_debug = getenv("PWNAGE_DEBUG") != NULL;
}

void
put_le(uint8_t *p, uint64_t v, size_t n) {
	size_t i;

	for(i = 0; i < n; ++i) {
		p[i] = (uint8_t)(v >> (8 * i));
	}
}

uint64_t
get_le(const uint8_t *p, size_t n) {
	uint64_t v = 0;
	size_t i;

	for(i = 0; i < n; ++i) {
		v |= (uint64_t)p[i] << (8 * i);
	}
	return v;
}

bool
read_file(const char *path, uint8_t **buf, size_t *len, size_t min, size_t max) {
	FILE *fp = fopen(path, "rb");
	long size;

	*buf = NULL;
	if(fp == NULL) {
		perror(path);
		return false;
	}
	if(fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET) != 0) {
		fprintf(stderr, "ERROR: Cannot read \"%s\".\n", path);
	} else if((size_t)size < min) {
		fprintf(stderr, "ERROR: \"%s\" is too small (%ld bytes, need at least %zu).\n", path, size, min);
	} else if((size_t)size > max) {
		fprintf(stderr, "ERROR: \"%s\" is too large (%ld bytes, limit %zu).\n", path, size, max);
	} else if((*buf = malloc((size_t)size)) == NULL || fread(*buf, 1, (size_t)size, fp) != (size_t)size) {
		fprintf(stderr, "ERROR: Cannot read \"%s\".\n", path);
		free(*buf);
		*buf = NULL;
	} else {
		*len = (size_t)size;
	}
	fclose(fp);
	return *buf != NULL;
}

unsigned
env_u(const char *name, unsigned def) {
	const char *v = getenv(name);
	unsigned long n;
	char *end;

	if(v == NULL || (n = strtoul(v, &end, 0), end == v || *end != '\0')) {
		return def;
	}
	return (unsigned)n;
}
