/* OS X < 10.11 enumeration hook for checkm8.
 *
 * IOUSBFamily there reads the device descriptor at address 0 before SET_ADDRESS, which
 * the stale ZLP a checkm8 bus-reset leaves on EP0 desyncs. Via tfp0
 * (processor_set_tasks) we point each USB controller's IOUSBController::DeviceRequest
 * vtable slot at a kernel stub that answers that read from a canned descriptor, so the
 * device sees SET_ADDRESS first. Everything is found at runtime: kext addresses from
 * the loaded-kext info plus the kas_info slide, the target and slot offset from the
 * on-disk IOUSBFamily, and the slots by scanning each controller kext's __const. */

#include "machook.h"

#if !defined(__APPLE__) || !defined(__x86_64__)

bool machook_supported(void) { return false; }
machook_t *machook_install(int arm, int deadline_secs) { (void)arm; (void)deadline_secs; return 0; }
void machook_restore(machook_t *h) { (void)h; }

#else

#include "util.h"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <libkern/OSByteOrder.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "payloads/usbhook_x86_64.h"

#define FAMILY_ID   "com.apple.iokit.IOUSBFamily"
#define FAMILY_PATH "/System/Library/Extensions/IOUSBFamily.kext/Contents/MacOS/IOUSBFamily"
#define GDZD_SYM    "__ZN15IOUSBController23GetDeviceZeroDescriptorEP21IOUSBDeviceDescriptort"
#define VTAB_SYM    "__ZTV15IOUSBController"

/* Stub page layout (payloads/usbhook_x86_64.asm). */
#define OFF_ORIG     0x00
#define OFF_ARMED    0x08
#define OFF_NFAKE    0x10
#define OFF_IDX      0x18
#define OFF_DEADLINE 0x20
#define OFF_MAGIC    0x28
#define OFF_FAKE     0x30
#define OFF_STUB     0x100
#define STUB_PAGE    0x1000

#define MAX_SLOTS 16

#define SYS_KAS_INFO        439
#define KERNEL_UNSLID_BASE  0xffffff8000200000ULL

/* Darwin 12+ reports kext load addresses unslid. */
static uint64_t g_slide;

/* Restored on exit/signal so a killed run doesn't leave the hook behind. */
static machook_t *volatile g_active;

/* Apple DFU (05ac:1227) device descriptor. */
static const uint8_t g_fake_desc[18] = {
	0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0xac, 0x05,
	0x27, 0x12, 0x00, 0x00, 0x01, 0x02, 0x03, 0x01
};

struct machook {
	task_t kt;
	uint64_t slot[MAX_SLOTS];
	int nslots;
	uint64_t target;
	uint64_t page;
};

/* ---------- on-disk Mach-O (x86_64 slice) ---------- */
typedef struct {
	uint8_t *data;
	uint32_t off;
} macho_t;

static int
macho_open(const char *path, macho_t *m) {
	int fd = open(path, O_RDONLY);
	off_t sz;
	uint32_t magic;

	m->data = NULL;
	if(fd < 0) {
		return -1;
	}
	sz = lseek(fd, 0, SEEK_END);
	if(sz < (off_t)sizeof(struct mach_header_64)) {
		close(fd);
		return -1;
	}
	m->data = malloc(sz);
	if(pread(fd, m->data, sz, 0) != sz) {
		close(fd);
		free(m->data);
		m->data = NULL;
		return -1;
	}
	close(fd);
	m->off = 0;
	magic = *(uint32_t *)m->data;
	if(magic == FAT_CIGAM || magic == FAT_MAGIC) {
		struct fat_header *fh = (struct fat_header *)m->data;
		struct fat_arch *fa = (struct fat_arch *)(m->data + sizeof(*fh));
		uint32_t n = OSSwapBigToHostInt32(fh->nfat_arch), i;

		for(i = 0; i < n; i++) {
			if((int32_t)OSSwapBigToHostInt32(fa[i].cputype) == CPU_TYPE_X86_64) {
				m->off = OSSwapBigToHostInt32(fa[i].offset);
				return 0;
			}
		}
		free(m->data);
		m->data = NULL;
		return -1;
	}
	if(magic != MH_MAGIC_64) {
		free(m->data);
		m->data = NULL;
		return -1;
	}
	return 0;
}

static void
macho_close(macho_t *m) {
	free(m->data);
	m->data = NULL;
}

static int64_t
macho_vm_to_off(const macho_t *m, uint64_t vmaddr) {
	struct mach_header_64 *h = (struct mach_header_64 *)(m->data + m->off);
	struct load_command *lc = (struct load_command *)((uint8_t *)h + sizeof(*h));
	uint32_t i;

	for(i = 0; i < h->ncmds; i++) {
		if(lc->cmd == LC_SEGMENT_64) {
			struct segment_command_64 *sg = (struct segment_command_64 *)lc;
			struct section_64 *sc = (struct section_64 *)(sg + 1);
			uint32_t j;

			for(j = 0; j < sg->nsects; j++) {
				if(vmaddr >= sc[j].addr && vmaddr < sc[j].addr + sc[j].size) {
					return (int64_t)(sc[j].offset + (vmaddr - sc[j].addr));
				}
			}
		}
		lc = (struct load_command *)((uint8_t *)lc + lc->cmdsize);
	}
	return -1;
}

static int
macho_section(const macho_t *m, const char *seg, const char *sect, uint64_t *addr, uint64_t *size) {
	struct mach_header_64 *h = (struct mach_header_64 *)(m->data + m->off);
	struct load_command *lc = (struct load_command *)((uint8_t *)h + sizeof(*h));
	uint32_t i;

	for(i = 0; i < h->ncmds; i++) {
		if(lc->cmd == LC_SEGMENT_64) {
			struct segment_command_64 *sg = (struct segment_command_64 *)lc;
			struct section_64 *sc = (struct section_64 *)(sg + 1);
			uint32_t j;

			for(j = 0; j < sg->nsects; j++) {
				if(!strncmp(sc[j].segname, seg, 16) && !strncmp(sc[j].sectname, sect, 16)) {
					*addr = sc[j].addr;
					*size = sc[j].size;
					return 0;
				}
			}
		}
		lc = (struct load_command *)((uint8_t *)lc + lc->cmdsize);
	}
	return -1;
}

static int
macho_symbol(const macho_t *m, const char *want, uint64_t *val) {
	struct mach_header_64 *h = (struct mach_header_64 *)(m->data + m->off);
	struct load_command *lc = (struct load_command *)((uint8_t *)h + sizeof(*h));
	uint32_t i;

	for(i = 0; i < h->ncmds; i++) {
		if(lc->cmd == LC_SYMTAB) {
			struct symtab_command *st = (struct symtab_command *)lc;
			struct nlist_64 *ns = (struct nlist_64 *)(m->data + m->off + st->symoff);
			const char *strs = (const char *)(m->data + m->off + st->stroff);
			uint32_t k;

			for(k = 0; k < st->nsyms; k++) {
				if(ns[k].n_un.n_strx && !strcmp(strs + ns[k].n_un.n_strx, want)) {
					*val = ns[k].n_value;
					return 0;
				}
			}
		}
		lc = (struct load_command *)((uint8_t *)lc + lc->cmdsize);
	}
	return -1;
}

/* First `call [reg+disp32]` (opcode FF, modrm reg field /2, mod 10, rm != SIB) in a
 * code window; its disp32 is the vtable slot offset GetDeviceZeroDescriptor calls. */
static int
find_vtable_call(const uint8_t *code, size_t n, uint32_t *disp) {
	size_t i;

	for(i = 0; i + 6 <= n; i++) {
		uint8_t modrm = code[i + 1];

		if(code[i] == 0xFF && ((modrm >> 3) & 7) == 2 && (modrm >> 6) == 2 && (modrm & 7) != 4) {
			memcpy(disp, code + i + 2, 4);
			return 0;
		}
	}
	return -1;
}

/* ---------- kernel task + r/w ---------- */
static task_t
kernel_task(void) {
	host_t host = mach_host_self();
	processor_set_name_t name;
	processor_set_t pset;
	task_array_t tasks;
	mach_msg_type_number_t n, i;
	task_t kt = MACH_PORT_NULL;

	if(processor_set_default(host, &name) || host_processor_set_priv(host, name, &pset) ||
	   processor_set_tasks(pset, &tasks, &n)) {
		return MACH_PORT_NULL;
	}
	for(i = 0; i < n; i++) {
		int pid = -1;

		if(kt == MACH_PORT_NULL && !pid_for_task(tasks[i], &pid) && pid == 0) {
			kt = tasks[i];
		} else {
			mach_port_deallocate(mach_task_self(), tasks[i]);
		}
	}
	vm_deallocate(mach_task_self(), (vm_address_t)tasks, n * sizeof(*tasks));
	return kt;
}

static int
kread(task_t kt, uint64_t a, void *buf, size_t len) {
	mach_vm_size_t got = 0;

	return (mach_vm_read_overwrite(kt, a, len, (mach_vm_address_t)buf, &got) || got != len) ? -1 : 0;
}

static int
kwrite(task_t kt, uint64_t a, const void *buf, mach_msg_type_number_t len) {
	return mach_vm_write(kt, a, (vm_offset_t)buf, len) ? -1 : 0;
}

static int
kwrite64(task_t kt, uint64_t a, uint64_t v) {
	uint64_t rb = 0;

	return (kwrite(kt, a, &v, sizeof(v)) || kread(kt, a, &rb, sizeof(rb)) || rb != v) ? -1 : 0;
}

/* ---------- loaded-kext info ---------- */
typedef CFDictionaryRef (*km_fn)(CFArrayRef, CFArrayRef);
typedef CFDictionaryRef (*os_fn)(CFArrayRef);

/* Loaded-kext info (array of dicts, or dict keyed by id) as an array; consumes `d`. */
static CFArrayRef
kexts_to_array(CFTypeRef d) {
	CFArrayRef out = NULL;

	if(!d) {
		return NULL;
	}
	if(CFGetTypeID(d) == CFArrayGetTypeID()) {
		out = CFRetain(d);
	} else if(CFGetTypeID(d) == CFDictionaryGetTypeID()) {
		CFIndex n = CFDictionaryGetCount(d), i;
		const void **vals = malloc(n * sizeof(*vals));
		CFMutableArrayRef arr = CFArrayCreateMutable(NULL, n, &kCFTypeArrayCallBacks);

		CFDictionaryGetKeysAndValues(d, NULL, vals);
		for(i = 0; i < n; i++) {
			CFArrayAppendValue(arr, vals[i]);
		}
		free(vals);
		out = arr;
	}
	CFRelease(d);
	return out;
}

/* Info for IOUSBFamily and every "HCI" kext. The all-kexts query omits OSBundlePath, so
 * those ids are re-queried explicitly, which does include it. */
static CFArrayRef
loaded_kexts(void) {
	void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
	km_fn km = iokit ? (km_fn)dlsym(iokit, "KextManagerCopyLoadedKextInfo") : NULL;
	os_fn os = iokit ? (os_fn)dlsym(iokit, "OSKextCreateLoadedKextInfo") : NULL;
	CFArrayRef light = kexts_to_array(km ? (CFTypeRef)km(NULL, NULL) : os ? (CFTypeRef)os(NULL) : NULL);
	CFArrayRef full;
	CFMutableArrayRef ids;
	CFIndex i, n;

	if(!light) {
		return NULL;
	}
	n = CFArrayGetCount(light);
	ids = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	for(i = 0; i < n; i++) {
		CFStringRef id = CFDictionaryGetValue(CFArrayGetValueAtIndex(light, i), CFSTR("CFBundleIdentifier"));

		if(id && (CFStringFind(id, CFSTR("HCI"), 0).location != kCFNotFound ||
		          CFStringCompare(id, CFSTR(FAMILY_ID), 0) == kCFCompareEqualTo)) {
			CFArrayAppendValue(ids, id);
		}
	}
	full = kexts_to_array(km ? (CFTypeRef)km(ids, NULL) : os ? (CFTypeRef)os(ids) : NULL);
	CFRelease(ids);
	if(full) {
		CFRelease(light);
		return full;
	}
	return light;
}

static uint64_t
load_addr(CFDictionaryRef d) {
	CFNumberRef num = d ? CFDictionaryGetValue(d, CFSTR("OSBundleLoadAddress")) : NULL;
	long long v = 0;

	if(num) {
		CFNumberGetValue(num, kCFNumberLongLongType, &v);
	}
	return v ? (uint64_t)v + g_slide : 0;
}

static int
darwin_major(void) {
	struct utsname u;

	return uname(&u) == 0 ? atoi(u.release) : 0;
}

/* Reading kernel memory at an unslid address froze 10.8, so the slide is checked
 * against the kernel header before anything else is read. */
static int
find_slide(task_t kt) {
	uint64_t slide = 0, size = sizeof(slide);
	uint32_t magic = 0;

	if(darwin_major() >= 12 && syscall(SYS_KAS_INFO, 0, &slide, &size)) {
		perror("machook: kas_info");
		return -1;
	}
	if(kread(kt, KERNEL_UNSLID_BASE + slide, &magic, sizeof(magic)) || magic != MH_MAGIC_64) {
		fprintf(stderr, "machook: no kernel header at slide 0x%" PRIx64 "\n", slide);
		return -1;
	}
	g_slide = slide;
	DBG("machook: kernel slide 0x%" PRIx64 "\n", slide);
	return 0;
}

static int
kext_header_ok(task_t kt, uint64_t base) {
	struct mach_header_64 mh;

	return !kread(kt, base, &mh, sizeof(mh)) && mh.magic == MH_MAGIC_64 && mh.filetype == MH_KEXT_BUNDLE;
}

/* The info lacks CFBundleExecutable; the binary is named after the .kext folder. */
static int
info_exec_path(CFDictionaryRef d, char *buf, size_t cap) {
	CFStringRef path = CFDictionaryGetValue(d, CFSTR("OSBundlePath"));
	char p[1024], e[256], *base, *dot;

	if(!path || !CFStringGetCString(path, p, sizeof(p), kCFStringEncodingUTF8)) {
		return -1;
	}
	base = strrchr(p, '/');
	snprintf(e, sizeof(e), "%s", base ? base + 1 : p);
	if((dot = strstr(e, ".kext")) != NULL) {
		*dot = 0;
	}
	return snprintf(buf, cap, "%s/Contents/MacOS/%s", p, e) < (int)cap ? 0 : -1;
}

/* Slid address of the original IOUSBController::DeviceRequest. */
static int
find_target(CFArrayRef kexts, uint64_t *target_out) {
	macho_t fam = { NULL, 0 };
	uint64_t fam_base = 0, gdzd, ztv, target = 0;
	uint32_t slot_off;
	char path[1024];
	int64_t o;
	int rc = -1;
	CFIndex i, n = kexts ? CFArrayGetCount(kexts) : 0;

	path[0] = 0;
	for(i = 0; i < n; i++) {
		CFDictionaryRef d = CFArrayGetValueAtIndex(kexts, i);
		CFStringRef id = CFDictionaryGetValue(d, CFSTR("CFBundleIdentifier"));

		if(id && CFStringCompare(id, CFSTR(FAMILY_ID), 0) == kCFCompareEqualTo) {
			fam_base = load_addr(d);
			info_exec_path(d, path, sizeof(path));
			break;
		}
	}
	if(!fam_base) {
		fputs("machook: IOUSBFamily is not loaded\n", stderr);
		return -1;
	}
	if((!path[0] || macho_open(path, &fam)) && macho_open(FAMILY_PATH, &fam)) {
		fputs("machook: could not open the on-disk IOUSBFamily kext\n", stderr);
		return -1;
	}
	if(macho_symbol(&fam, GDZD_SYM, &gdzd) || macho_symbol(&fam, VTAB_SYM, &ztv)) {
		fputs("machook: IOUSBController symbols missing from the kext\n", stderr);
		goto out;
	}
	o = macho_vm_to_off(&fam, gdzd);
	if(o < 0 || find_vtable_call(fam.data + fam.off + o, 0x80, &slot_off)) {
		fputs("machook: could not locate the DeviceRequest vtable call\n", stderr);
		goto out;
	}
	/* Objects point at __ZTV + 0x10 (past offset-to-top and typeinfo). */
	o = macho_vm_to_off(&fam, ztv + 0x10 + slot_off);
	if(o < 0) {
		fputs("machook: DeviceRequest vtable slot not in the kext\n", stderr);
		goto out;
	}
	memcpy(&target, fam.data + fam.off + o, 8);
	target += fam_base;
	DBG("machook: fam=0x%" PRIx64 " slot_off=0x%x target=0x%" PRIx64 "\n", fam_base, slot_off, target);
	*target_out = target;
	rc = 0;
out:
	macho_close(&fam);
	return rc;
}

/* The original DeviceRequest, or a stub left behind by a run that died unrestored. */
static bool
slot_is_hookable(task_t kt, uint64_t v, uint64_t target) {
	uint64_t hdr[6];

	if(v == target) {
		return true;
	}
	if((v & (STUB_PAGE - 1)) != OFF_STUB || v < 0xffffff8000000000ULL) {
		return false;
	}
	if(kread(kt, v - OFF_STUB, hdr, sizeof(hdr)) || memcmp(&hdr[OFF_MAGIC / 8], "PWNHOOK1", 8) || hdr[OFF_ORIG / 8] != target) {
		return false;
	}
	DBG("machook: adopting a stale hook (stub 0x%" PRIx64 ")\n", v);
	return true;
}

static int
find_slots(task_t kt, CFArrayRef kexts, uint64_t target, uint64_t *slots, int max) {
	CFIndex i, n = kexts ? CFArrayGetCount(kexts) : 0;
	int found = 0;

	DBG("machook: scanning %ld controller kexts\n", (long)n);
	for(i = 0; i < n && found < max; i++) {
		CFDictionaryRef d = CFArrayGetValueAtIndex(kexts, i);
		CFStringRef id = CFDictionaryGetValue(d, CFSTR("CFBundleIdentifier"));
		uint64_t base = load_addr(d), caddr, csize, j;
		char path[1024];
		macho_t m = { NULL, 0 };
		uint8_t *cbuf;

		if(id && CFStringCompare(id, CFSTR(FAMILY_ID), 0) == kCFCompareEqualTo) {
			continue;
		}
		if(!base || info_exec_path(d, path, sizeof(path)) || macho_open(path, &m)) {
			continue;
		}
		if(!kext_header_ok(kt, base)) {
			DBG("machook: no kext header at 0x%" PRIx64 " for %s\n", base, path);
		} else if(!macho_section(&m, "__DATA", "__const", &caddr, &csize) && csize && csize < 0x200000) {
			cbuf = malloc(csize);
			if(kread(kt, caddr + base, cbuf, csize)) {
				DBG("machook: could not read __const of %s at 0x%" PRIx64 "\n", path, caddr + base);
			} else {
				for(j = 0; j + 8 <= csize && found < max; j += 8) {
					uint64_t v;

					memcpy(&v, cbuf + j, 8);
					if(slot_is_hookable(kt, v, target)) {
						slots[found++] = caddr + base + j;
						DBG("machook: controller slot 0x%" PRIx64 " in %s\n", caddr + base + j, path);
					}
				}
			}
			free(cbuf);
		}
		macho_close(&m);
	}
	return found;
}

static uint64_t
rdtsc(void) {
	uint32_t lo, hi;

	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return (uint64_t)hi << 32 | lo;
}

static uint64_t
tsc_deadline(int secs) {
	uint64_t freq = 0;
	size_t len = sizeof(freq);

	if(secs <= 0 || sysctlbyname("machdep.tsc.frequency", &freq, &len, NULL, 0) || !freq) {
		return (uint64_t)-1;
	}
	return rdtsc() + freq * (uint64_t)secs;
}

bool
machook_supported(void) {
	int darwin = darwin_major();

	return darwin != 0 && darwin < 15;
}

/* Mach calls only, so it is safe from a signal handler. */
static int
restore_slots(machook_t *h) {
	uint64_t zero = 0;
	int i, failed = 0;

	kwrite(h->kt, h->page + OFF_ARMED, &zero, sizeof(zero));
	for(i = 0; i < h->nslots; i++) {
		if(kwrite64(h->kt, h->slot[i], h->target)) {
			failed = 1;
		}
	}
	return failed;
}

void
machook_restore(machook_t *h) {
	uint64_t idx = 0, nfake = 0;
	int i;

	if(!h) {
		return;
	}
	if(h == g_active) {
		g_active = NULL;
	}
	if(restore_slots(h)) {
		for(i = 0; i < h->nslots; i++) {
			fprintf(stderr, "machook: RESTORE FAILED - slot 0x%" PRIx64 " must be set back to 0x%" PRIx64 "\n", h->slot[i], h->target);
		}
	}
	kread(h->kt, h->page + OFF_IDX, &idx, sizeof(idx));
	kread(h->kt, h->page + OFF_NFAKE, &nfake, sizeof(nfake));
	DBG("machook: restored %d slot(s); address-0 requests seen %" PRIu64 ", faked %" PRIu64 "\n", h->nslots, idx, nfake);
	/* The stub page stays allocated: a DeviceRequest may still be running in it. */
	free(h);
}

static void
machook_atexit(void) {
	machook_restore(g_active);
}

static void
machook_signal(int sig) {
	machook_t *h = g_active;

	g_active = NULL;
	if(h) {
		restore_slots(h);
	}
	signal(sig, SIG_DFL);
	raise(sig);
}

machook_t *
machook_install(int arm, int deadline_secs) {
	static bool handlers_set;
	machook_t *h;
	task_t kt;
	CFArrayRef kexts;
	uint64_t target = 0, page = 0, deadline;
	uint64_t slots[MAX_SLOTS];
	uint8_t blob[STUB_PAGE];
	mach_vm_address_t pa = 0;
	kern_return_t kr;
	int nslots, i;

	if(sizeof(usbhook_x86_64_bin) > STUB_PAGE) {
		return NULL;
	}
	if((kt = kernel_task()) == MACH_PORT_NULL) {
		fputs("machook: could not get the kernel task (run as root)\n", stderr);
		return NULL;
	}
	if(find_slide(kt)) {
		return NULL;
	}
	kexts = loaded_kexts();
	if(find_target(kexts, &target)) {
		if(kexts) {
			CFRelease(kexts);
		}
		return NULL;
	}
	nslots = find_slots(kt, kexts, target, slots, MAX_SLOTS);
	if(kexts) {
		CFRelease(kexts);
	}
	if(nslots < 1) {
		fputs("machook: found no USB-controller DeviceRequest slot to hook\n", stderr);
		return NULL;
	}
	for(i = 0; i < nslots; i++) {
		uint64_t cur = 0;

		if(kread(kt, slots[i], &cur, sizeof(cur)) || !slot_is_hookable(kt, cur, target)) {
			fprintf(stderr, "machook: slot 0x%" PRIx64 " holds 0x%" PRIx64 ", expected 0x%" PRIx64 "\n", slots[i], cur, target);
			return NULL;
		}
	}

	/* Armed only after every slot is in, so a failed install never fakes anything. */
	memset(blob, 0, sizeof(blob));
	memcpy(blob, usbhook_x86_64_bin, sizeof(usbhook_x86_64_bin));
	deadline = tsc_deadline(deadline_secs);
	memcpy(blob + OFF_ORIG, &target, 8);
	memcpy(blob + OFF_DEADLINE, &deadline, 8);
	memcpy(blob + OFF_FAKE, g_fake_desc, sizeof(g_fake_desc));

	if((kr = mach_vm_allocate(kt, &pa, STUB_PAGE, VM_FLAGS_ANYWHERE)) != KERN_SUCCESS) {
		fprintf(stderr, "machook: kernel allocate failed (0x%x)\n", kr);
		return NULL;
	}
	page = pa;
	if(kwrite(kt, page, blob, STUB_PAGE) ||
	   mach_vm_protect(kt, page, STUB_PAGE, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) != KERN_SUCCESS ||
	   mach_vm_wire(mach_host_self(), kt, page, STUB_PAGE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) != KERN_SUCCESS) {
		fputs("machook: could not stage the stub page\n", stderr);
		return NULL;
	}

	h = calloc(1, sizeof(*h));
	h->kt = kt;
	h->target = target;
	h->page = page;
	for(i = 0; i < nslots; i++) {
		if(kwrite64(kt, slots[i], page + OFF_STUB)) {
			fputs("machook: installing the vtable hook failed\n", stderr);
			machook_restore(h);
			return NULL;
		}
		h->slot[h->nslots++] = slots[i];
	}
	if(kwrite64(kt, page + OFF_ARMED, (uint64_t)arm)) {
		fputs("machook: arming the hook failed\n", stderr);
		machook_restore(h);
		return NULL;
	}
	DBG("machook: hooked %d slot(s) -> 0x%" PRIx64 ", armed %d\n", h->nslots, page + OFF_STUB, arm);
	if(!handlers_set) {
		handlers_set = true;
		atexit(machook_atexit);
		signal(SIGINT, machook_signal);
		signal(SIGTERM, machook_signal);
		signal(SIGHUP, machook_signal);
		signal(SIGQUIT, machook_signal);
	}
	g_active = h;
	return h;
}

#endif /* __APPLE__ && __x86_64__ */
