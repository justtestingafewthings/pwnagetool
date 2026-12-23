/* pwnagetool: unified iOS bootrom exploit runner (libusb).
 * CLI and output modelled on ipwndfu (axi0mX). */
#include "usb.h"
#include "config.h"
#include "checkm8_a8.h"
#include "checkm8_a6_a7.h"
#include "checkm8_8947_watch.h"
#include "decrypt.h"
#include "demote.h"
#include "exec.h"
#include "legacy.h"
#include "pwnage2.h"
#include "boot.h"
#include "postpwn.h"
#include "reset.h"
#include "sigpatch.h"
#include "external.h"
#include "machook.h"
#include "util.h"
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool opt_use_limera1n;

/* Poll indefinitely for a matching DFU device (Ctrl+C to give up), like
 * ipwndfu/dora. Returns with the handle acquired. */
static void
wait_for_device(usb_handle_t *handle) {
	usb_handle_init(handle);
	if(usb_acquire(handle, 0.0)) {
		return;
	}
	fputs("Waiting for device in DFU mode...\n", stderr);
	while(!usb_acquire(handle, 1.0)) { }
}

/* Wait for a DFU device, print it, and return its config (NULL if unknown). */
static const device_config_t *
identify(usb_handle_t *handle) {
	wait_for_device(handle);
	if(usb_selected_ecid == 0 && usb_dfu_count() > 1) {
		usb_release(handle);
		fputs("ERROR: Multiple devices in DFU mode. Select one with -e <ECID>:\n", stderr);
		usb_list_dfu_devices();
		usb_fini();
		exit(1);
	}
	/* Pin to this device so re-acquires during the run can't latch onto another. */
	if(usb_selected_ecid == 0 && handle->ecid != 0) {
		usb_selected_ecid = handle->ecid;
	}
	fprintf(stderr, "Found: %s\n", handle->serial);
	/* Only SecureROM reports SRTG; iBSS/iBEC in DFU mode (soft DFU) omits it.
	 * The S5L8900 SecureROM reports none at all. */
	if(handle->srtg == NULL && handle->cpid != 0x8900) {
		fputs("ERROR: Device is in soft DFU, not SecureROM DFU.\n", stderr);
		usb_release(handle);
		usb_fini();
		exit(1);
	}
	return config_match(handle->serial, handle->cpid);
}

/* Every command except -p operates on an already-pwned device; only -p runs the
 * exploit. Refuse uniformly when the device isn't in pwned DFU mode. */
static bool
require_pwned(const usb_handle_t *handle) {
	if(!handle->pwned) {
		fputs("ERROR: Device is not in pwned DFU mode. Run -p first.\n", stderr);
		return false;
	}
	return true;
}

/* Route a fresh (released) handle to the proven exploit for its chip family. */
static bool
run_exploit(usb_handle_t *handle, const device_config_t *cfg) {
	switch(cfg->technique) {
		case TECH_CHECKM8:
			if(cfg->chip_flags & CHIP_DORA) {
				usb_enable_macos_flow(handle, true);
				return checkm8_a6_a7_pwn(handle, cfg);
			}
			if(cfg->chip_flags & CHIP_IPWNDER32) {
				usb_enable_macos_flow(handle, true);
				return checkm8_8947_watch_pwn(handle, cfg);  /* gaster's armv7k groom is broken for these */
			}
			return checkm8_a8_pwn(handle, cfg);
		case TECH_LIMERA1N:
		case TECH_SHATTER:
		case TECH_STEAKS4UCE:
			return legacy_pwn(handle, cfg, opt_use_limera1n);
		case TECH_PWNAGE2:
			return pwnage2_pwn(handle, cfg);
		default:
			return false;
	}
}

static int
cmd_pwn(void) {
	usb_handle_t handle;
	const device_config_t *cfg;
	machook_t *hook = NULL;
	uint64_t start;
	bool ok;
	int rc;

	cfg = identify(&handle);
	if(cfg == NULL) {
		fputs("ERROR: This device is not supported. Exiting.\n", stderr);
		usb_release(&handle);
		return 1;
	}
	if(opt_use_limera1n && cfg->cpid != 0x8930) {
		fputs("ERROR: --use-limera1n only applies to S5L8930. Exiting.\n", stderr);
		usb_release(&handle);
		return 1;
	}
	if(handle.pwned) {
		puts("Device is already in pwned DFU Mode. Not executing exploit.");
		usb_release(&handle);
		/* Idempotent, so a previously failed signature patch can be retried. */
		if(!sigpatch_apply(&handle, cfg)) {
			fputs("WARNING: signature-check removal failed.\n", stderr);
		}
		postpwn_cleanup(&handle, cfg);
		return 0;
	}
	usb_release(&handle);
	if((cfg->caps & CAP_PWN) == 0) {
		fprintf(stderr, "ERROR: CPID 0x%" PRIX16 " is pwned by external hardware, not over USB.\n", cfg->cpid);
		return 1;
	}
	/* Kept armed across the exploit and the post-pwn reconnects. */
	if(cfg->technique == TECH_CHECKM8 && machook_supported() && getenv("PWNAGE_MACHOOK_SKIP") == NULL) {
		if(geteuid() != 0) {
			fputs("ERROR: Pwning with checkm8 requires root below OS X El Capitan.\n", stderr);
			return 1;
		}
		if((hook = machook_install(64, 60)) == NULL) {
			fputs("ERROR: Could not install the checkm8 enumeration hook.\n", stderr);
			return 1;
		}
	}
	start = mono_nanos();
	ok = run_exploit(&handle, cfg);
	usb_release(&handle);
	if(ok) {
		printf("Device is now in pwned DFU Mode.\n(%0.2f seconds)\n", (double)(mono_nanos() - start) / 1e9);
		/* Signature checks that the pwn payload itself didn't remove (A7, armv7
		 * ROM remap) are patched now. Non-fatal: the device is still pwned. */
		if(!sigpatch_apply(&handle, cfg)) {
			fputs("WARNING: pwn succeeded but signature-check removal failed.\n", stderr);
		}
		postpwn_cleanup(&handle, cfg);
		rc = 0;
	} else {
		fputs("ERROR: Exploit failed. Device did not enter pwned DFU Mode.\n", stderr);
		rc = 1;
	}
	machook_restore(hook);
	return rc;
}

static int
cmd_demote(void) {
	usb_handle_t handle;
	const device_config_t *cfg;

	cfg = identify(&handle);
	usb_release(&handle);
	if(!require_pwned(&handle)) {
		return 1;
	}
	if(cfg == NULL || (cfg->caps & CAP_DEMOTE) == 0) {
		fputs("ERROR: Demotion is not supported on this device.\n", stderr);
		return 1;
	}
	if(!usb_require_old_scheme(&handle, cfg)) {
		return 1;
	}
	return demote_device(&handle, cfg) ? 0 : 1;
}

/* -l: boot an unwrapped raw image. 8900 takes it as a plain DFU upload, the armv7
 * checkm8 devices and the A5 rig through the exec handler, A12/A13 through usbliter8. */
static int
cmd_boot(const char *path) {
	usb_handle_t handle;
	const device_config_t *cfg;

	cfg = identify(&handle);
	usb_release(&handle);
	if(!require_pwned(&handle)) {
		return 1;
	}
	if(cfg == NULL || (cfg->caps & CAP_BOOT) == 0) {
		fputs("ERROR: Boot is not supported on this device.\n", stderr);
		return 1;
	}
	if(cfg->chip_flags & CHIP_USBLITER8) {
		return external_boot(path) ? 0 : 1;
	}
	if(!usb_require_old_scheme(&handle, cfg)) {
		return 1;
	}
	return boot_image(&handle, cfg, path) ? 0 : 1;
}

static const device_config_t *
require_gid_capable(void) {
	usb_handle_t handle;
	const device_config_t *cfg;

	cfg = identify(&handle);
	usb_release(&handle);
	if(cfg == NULL) {
		fputs("ERROR: This device is not supported. Exiting.\n", stderr);
		return NULL;
	}
	if((cfg->caps & CAP_DECRYPT) == 0) {
		fprintf(stderr, "ERROR: GID decryption is not supported on CPID 0x%" PRIX16 ".\n", cfg->cpid);
		return NULL;
	}
	return cfg;
}

static int
cmd_decrypt_kbag(const char *hex) {
	const device_config_t *cfg;
	usb_handle_t handle;

	if((cfg = require_gid_capable()) == NULL) {
		return 1;
	}
	return decrypt_kbag(&handle, cfg, hex) ? 0 : 1;
}

/* Separates a broken exec channel from a broken AES call. */
static int
cmd_exec_test(void) {
	const device_config_t *cfg;
	usb_handle_t handle;
	bool ok;

	if((cfg = require_gid_capable()) == NULL) {
		return 1;
	}
	if(!exec_open(&handle, cfg)) {
		return 1;
	}
	ok = exec_echo(&handle, cfg, true);
	exec_close(&handle);
	return ok ? 0 : 1;
}

static int
cmd_batch_decrypt(const char *path) {
	const device_config_t *cfg;
	usb_handle_t handle;

	if((cfg = require_gid_capable()) == NULL) {
		return 1;
	}
	return decrypt_kbag_list(&handle, cfg, path) ? 0 : 1;
}

static int
cmd_reset(void) {
	usb_handle_t handle;
	const device_config_t *cfg;

	cfg = identify(&handle);
	usb_release(&handle);
	if(!require_pwned(&handle)) {
		return 1;
	}
	return reset_device(&handle, cfg) ? 0 : 1;
}

static void
usage(const char *argv0) {
	printf("USAGE: %s [options]\n", argv0);
	puts("cross-platform universal pwn tool\n");
	puts("Basic options:");
	puts("  -p                    USB exploit for pwned DFU Mode");
	puts("  -l file               boot a raw image via the exec protocol");
	puts("  --decrypt-gid=hexdata decrypt a KBAG with the GID key");
	puts("  --batch-decrypt=json  decrypt a JSON KBAG list");
	puts("  -e, --ecid=ECID       select a device by ECID");
	puts("Advanced options:");
	puts("  --demote              demote device to enable JTAG");
	puts("  --exec-test           echo bytes through the exec handler");
	puts("  --reset               reboot a pwned device");
	puts("  --use-limera1n        use limera1n instead of SHAtter on S5L8930");
}

int
main(int argc, char **argv) {
	static const struct option longopts[] = {
		{ "demote", no_argument, NULL, 'D' },
		{ "decrypt-gid", required_argument, NULL, 'g' },
		{ "batch-decrypt", required_argument, NULL, 'K' },
		{ "exec-test", no_argument, NULL, 'X' },
		{ "reset", no_argument, NULL, 'R' },
		{ "ecid", required_argument, NULL, 'e' },  /* also -e */
		{ "use-limera1n", no_argument, NULL, 'L' },
		{ NULL, 0, NULL, 0 }
	};
	int opt, rc = 0, did = 0, i;

	/* getopt_long accepts unambiguous prefixes ("--u"); only exact option names are allowed. */
	for(i = 1; i < argc && strcmp(argv[i], "--") != 0; ++i) {
		const struct option *o;
		size_t n;

		if(strncmp(argv[i], "--", 2) != 0) {
			if(argv[i][0] == '-' && (argv[i][1] == 'l' || argv[i][1] == 'e') && argv[i][2] == '\0') {
				++i;
			}
			continue;
		}
		n = strcspn(argv[i] + 2, "=");
		for(o = longopts; o->name != NULL && !(strlen(o->name) == n && strncmp(o->name, argv[i] + 2, n) == 0); ++o) {
		}
		if(o->name == NULL) {
			usage(argv[0]);
			return 2;
		}
		if(o->has_arg == required_argument && argv[i][2 + n] != '=') {
			++i;
		}
	}

	/* Keep stdout ordered with stderr when piped (e.g. into tee). */
	setvbuf(stdout, NULL, _IOLBF, 0);
	debug_init();
	usb_timing_init();
	usb_init();
	/* First pass: pick up --ecid / --use-limera1n before acting. */
	opterr = 0;
	while((opt = getopt_long(argc, argv, "pl:e:", longopts, NULL)) != -1) {
		if(opt == 'e') {
			char *end = NULL;
			const char *c;
			/* 0x or any a-f digit means hex; all digits means decimal. */
			int base = 10;

			if(optarg[0] == '0' && (optarg[1] == 'x' || optarg[1] == 'X')) {
				base = 16;
			} else {
				for(c = optarg; *c != '\0'; ++c) {
					if((*c >= 'a' && *c <= 'f') || (*c >= 'A' && *c <= 'F')) {
						base = 16;
						break;
					}
				}
			}
			usb_selected_ecid = strtoull(optarg, &end, base);
			if(usb_selected_ecid == 0 || end == NULL || *end != '\0') {
				fputs("ERROR: Invalid ECID.\n", stderr);
				usb_fini();
				return 2;
			}
		} else if(opt == 'L') {
			opt_use_limera1n = true;
		}
	}
	optind = 1;
	while((opt = getopt_long(argc, argv, "pl:e:", longopts, NULL)) != -1) {
		switch(opt) {
			case 'p': rc = cmd_pwn(); did = 1; break;
			case 'l': rc = cmd_boot(optarg); did = 1; break;
			case 'D': rc = cmd_demote(); did = 1; break;
			case 'g': rc = cmd_decrypt_kbag(optarg); did = 1; break;
			case 'K': rc = cmd_batch_decrypt(optarg); did = 1; break;
			case 'X': rc = cmd_exec_test(); did = 1; break;
			case 'R': rc = cmd_reset(); did = 1; break;
			case 'e': case 'L': break;
			default: usage(argv[0]); usb_fini(); return 2;
		}
		if(rc != 0) {
			break;
		}
	}
	if(!did) {
		usage(argv[0]);
		rc = 2;
	}
	usb_fini();
	return rc;
}
