/* Copyright 2023 0x7ff
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Modified for pwnagetool.
 */
/* KBAG decryption via the on-device GID AES engine (single KBAGs and JSON lists). */
#include "decrypt.h"
#include "exec.h"
#include "json.h"
#include "util.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AES_BLOCK_SZ   16
#define AES_256_KEY_SZ 32
#define KBAG_SZ        (AES_BLOCK_SZ + AES_256_KEY_SZ)
#define KBAG_128_SZ    (AES_BLOCK_SZ + 16)

/* IV + AES-128 key on s5l8900/s5l8720, IV + AES-256 key everywhere else. */
static size_t
kbag_size(const device_config_t *cfg) {
	return cfg->cpid == 0x8900 || cfg->cpid == 0x8720 ? KBAG_128_SZ : KBAG_SZ;
}

static size_t
parse_kbag_hex(const device_config_t *cfg, const char *kbag_str, uint8_t kbag[KBAG_SZ]) {
	size_t i, len = kbag_size(cfg);

	if(strlen(kbag_str) != 2 * len) {
		return 0;
	}
	for(i = 0; i < len; ++i) {
		if(sscanf(&kbag_str[2 * i], "%02" SCNx8, &kbag[i]) != 1) {
			return 0;
		}
	}
	return len;
}

static void
hex_encode(const uint8_t *buf, size_t len, char *out) {
	size_t i;

	for(i = 0; i < len; ++i) {
		sprintf(&out[2 * i], "%02" PRIx8, buf[i]);
	}
	out[2 * len] = '\0';
}

bool
decrypt_kbag(usb_handle_t *handle, const device_config_t *cfg, const char *kbag_str) {
	char hex[2 * KBAG_SZ + 1];
	uint8_t kbag[KBAG_SZ];
	exec_result_t r;
	size_t len;

	if((len = parse_kbag_hex(cfg, kbag_str, kbag)) == 0) {
		fprintf(stderr, "ERROR: Invalid KBAG: expected %zu hex characters, found %zu.\n", 2 * kbag_size(cfg), strlen(kbag_str));
		return false;
	}
	if(!exec_open(handle, cfg)) {
		return false;
	}
	r = exec_aes_gid_decrypt(handle, cfg, kbag, len);
	exec_close(handle);
	if(r != EXEC_OK) {
		return false;
	}
	hex_encode(kbag, len, hex);
	puts(hex);
	return true;
}

/* Storage for one string member spliced into a json.h DOM, which can't
 * allocate nodes itself. */
typedef struct {
	json_object_element_t elem;
	json_string_t name, str;
	json_value_t value;
	char hex[2 * AES_256_KEY_SZ + 1];
} json_str_member_t;

typedef struct {
	json_str_member_t iv, key;
} kbag_keys_t;

/* The member called name, or NULL; *tail is left at the list's terminating next pointer. */
static json_object_element_t *
json_find_member(json_object_t *obj, const char *name, json_object_element_t ***tail) {
	json_object_element_t *e, **t = &obj->start;

	for(e = obj->start; e != NULL; t = &e->next, e = e->next) {
		if(e->name->string_size == strlen(name) && memcmp(e->name->string, name, e->name->string_size) == 0) {
			return e;
		}
	}
	if(tail != NULL) {
		*tail = t;
	}
	return NULL;
}

static void
json_set_string(json_object_t *obj, json_str_member_t *m, const char *name) {
	json_object_element_t *e, **tail;

	m->str.string = m->hex;
	m->str.string_size = strlen(m->hex);
	m->value.payload = &m->str;
	m->value.type = json_type_string;
	if((e = json_find_member(obj, name, &tail)) != NULL) {
		e->value = &m->value;
		return;
	}
	m->name.string = name;
	m->name.string_size = strlen(name);
	m->elem.name = &m->name;
	m->elem.value = &m->value;
	m->elem.next = NULL;
	*tail = &m->elem;
	++obj->length;
}

static const char *
json_object_get_string(json_object_t *obj, const char *name) {
	const json_object_element_t *e = json_find_member(obj, name, NULL);
	const json_string_t *s = e != NULL ? json_value_as_string(e->value) : NULL;

	return s != NULL ? s->string : NULL;
}

/* Decrypt every "kbag" in a JSON array of objects on one device session and
 * write the array to stdout with "iv" and "key" added to each object. stdout
 * carries only the JSON (for `> out.json`); all logging goes to stderr. */
bool
decrypt_kbag_list(usb_handle_t *handle, const device_config_t *cfg, const char *src_filename) {
	struct json_parse_result_s res;
	json_value_t *root = NULL;
	json_array_t *arr;
	json_array_element_t *ae;
	json_object_t *obj;
	kbag_keys_t *keys = NULL;
	const char *kbag_str, *label;
	uint8_t kbag[KBAG_SZ], *buf = NULL;
	size_t len, klen, n, idx, done = 0, failed = 0;
	char *out = NULL;
	exec_result_t r;
	bool ret = false;

	if(!read_file(src_filename, &buf, &len, 1, SIZE_MAX)) {
		return false;
	}
	if((root = json_parse_ex(buf, len, json_parse_flags_default, NULL, NULL, &res)) == NULL) {
		fprintf(stderr, "ERROR: Cannot parse \"%s\" as JSON (error %zu at line %zu, column %zu).\n", src_filename, res.error, res.error_line_no, res.error_row_no);
		goto out;
	}
	if((arr = json_value_as_array(root)) == NULL) {
		fprintf(stderr, "ERROR: \"%s\" is not a JSON array of KBAG entries.\n", src_filename);
		goto out;
	}
	n = arr->length;
	if((keys = calloc(n ? n : 1, sizeof(*keys))) == NULL) {
		goto out;
	}
	if(!exec_open(handle, cfg)) {
		goto out;
	}
	for(ae = arr->start, idx = 0; ae != NULL; ae = ae->next, ++idx) {
		if((obj = json_value_as_object(ae->value)) == NULL || (kbag_str = json_object_get_string(obj, "kbag")) == NULL) {
			fprintf(stderr, "Entry %zu: no \"kbag\" string, skipping.\n", idx);
			++failed;
			continue;
		}
		label = json_object_get_string(obj, "relative_path");
		if(label == NULL) {
			label = kbag_str;
		}
		if((klen = parse_kbag_hex(cfg, kbag_str, kbag)) == 0) {
			fprintf(stderr, "%s: invalid KBAG (expected %zu hex characters, found %zu), skipping.\n", label, 2 * kbag_size(cfg), strlen(kbag_str));
			++failed;
			continue;
		}
		if((r = exec_aes_gid_decrypt(handle, cfg, kbag, klen)) != EXEC_OK) {
			fprintf(stderr, "%s: not decrypted.\n", label);
			++failed;
			if(r == EXEC_REJECTED) {
				continue;
			}
			fputs("Stopping: the device is no longer answering commands.\n", stderr);
			break;
		}
		hex_encode(kbag, AES_BLOCK_SZ, keys[idx].iv.hex);
		hex_encode(kbag + AES_BLOCK_SZ, klen - AES_BLOCK_SZ, keys[idx].key.hex);
		json_set_string(obj, &keys[idx].iv, "iv");
		json_set_string(obj, &keys[idx].key, "key");
		fprintf(stderr, "%s\n  iv:  %s\n  key: %s\n", label, keys[idx].iv.hex, keys[idx].key.hex);
		++done;
	}
	if((out = json_write_pretty(root, "    ", "\n", &len)) == NULL) {
		fputs("ERROR: Cannot serialise JSON output.\n", stderr);
		goto out;
	}
	/* out_size counts the NUL terminator. */
	if(fwrite(out, 1, len - 1, stdout) != len - 1 || putchar('\n') == EOF || fflush(stdout) != 0) {
		fputs("ERROR: Cannot write JSON to stdout.\n", stderr);
		goto out;
	}
	fprintf(stderr, "Decrypted %zu/%zu KBAGs.\n", done, n);
	ret = failed == 0;
out:
	exec_close(handle);
	free(out);
	free(keys);
	free(root);
	free(buf);
	return ret;
}
