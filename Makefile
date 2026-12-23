.DEFAULT_GOAL := all

CC ?= cc
CFLAGS ?= -std=gnu99 -Wall -Wextra -Os
LDLIBS_COMMON := -lusb-1.0

# The generated payloads/*.h ship with the source, so `make` needs only a C compiler and
# libusb. These cross tools (and reimagine, for the 8900 carrier) are used only by
# `make payloads`, which regenerates the headers from payloads/*.S.
AS64 ?= aarch64-none-elf-as
LD64 ?= aarch64-none-elf-ld
OC64 ?= aarch64-none-elf-objcopy
AS32 ?= arm-none-eabi-as
LD32 ?= arm-none-eabi-ld
OC32 ?= arm-none-eabi-objcopy
NASM ?= nasm
REIMAGINE ?= reimagine

PAYLOAD_ARM64 := payload_A9 payload_notA9 payload_handle_checkm8_request checkm8_arm64 usb_0xA1_2_arm64
PAYLOAD_ARMV7 := checkm8_armv7 usb_0xA1_2_armv7 limera1n_shellcode shatter_shellcode steaks4uce_shellcode payload_boot payload_boot_watch
PAYLOAD_HDRS  := $(addprefix payloads/,$(addsuffix .h,$(PAYLOAD_ARM64) $(PAYLOAD_ARMV7)))

# S5L8900 payload runs in place at the DFU download buffer + 0x800.
PWNAGE2_8900_ENTRY   := 0x22000800
WTF8900_TEMPLATE     := payloads/wtf8900_template.dfu
PWNAGE2_8900_CARRIER := payloads/pwnage2_8900_carrier.h
ARM64_BINS    := $(addprefix payloads/,$(addsuffix .bin,$(PAYLOAD_ARM64)))
ARMV7_BINS    := $(addprefix payloads/,$(addsuffix .bin,$(PAYLOAD_ARMV7)))

SRCS := pwnagetool.c usb.c dfu.c config.c checkm8_a8.c exec.c decrypt.c boot.c demote.c postpwn.c reset.c external.c legacy.c checkm8_a6_a7.c checkm8_8947_watch.c sigpatch.c pwnage2.c payload.c util.c machook.c

# Without pkg-config, fall back to the usual prefixes (system, Homebrew Intel/arm64, MacPorts).
LIBUSB_CFLAGS := $(shell pkg-config --cflags libusb-1.0 2>/dev/null)
LIBUSB_LDFLAGS := $(shell pkg-config --libs-only-L libusb-1.0 2>/dev/null)
ifeq ($(LIBUSB_CFLAGS),)
	LIBUSB_PREFIX := $(patsubst %/include/libusb-1.0/libusb.h,%,$(firstword $(wildcard $(addsuffix /include/libusb-1.0/libusb.h,/usr /usr/local /opt/homebrew /opt/local))))
	LIBUSB_CFLAGS := -I$(LIBUSB_PREFIX)/include/libusb-1.0
	LIBUSB_LDFLAGS := -L$(LIBUSB_PREFIX)/lib
endif
CFLAGS += $(LIBUSB_CFLAGS)
LDFLAGS += $(LIBUSB_LDFLAGS)

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
	# libusb everywhere, including macOS (down to Snow Leopard); IOKit + CoreFoundation
	# are for the checkm8 enumeration hook (machook.c).
	LDLIBS := $(LDLIBS_COMMON) -framework IOKit -framework CoreFoundation
else
	LDLIBS := $(LDLIBS_COMMON) -pthread
endif

.PHONY: all clean payloads

all: pwnagetool

pwnagetool: $(SRCS) $(PAYLOAD_HDRS) $(PWNAGE2_8900_CARRIER)
	$(CC) $(CFLAGS) $(SRCS) -o $@ $(LDFLAGS) $(LDLIBS)

payloads: $(PAYLOAD_HDRS) payloads/usbhook_x86_64.h $(PWNAGE2_8900_CARRIER)
	@echo "Payloads regenerated from source."

# The rules below exist only for `make payloads`; otherwise the shipped headers are used
# as-is and nothing is assembled.
ifneq ($(filter payloads,$(MAKECMDGOALS)),)

$(PAYLOAD_HDRS): payloads/%.h: payloads/%.bin
	cd payloads && xxd -iC $*.bin $*.h

# arm64: assemble, link with _main at 0 (resolves the adr _main relocation),
# then extract raw .text.
$(ARM64_BINS): payloads/%.bin: payloads/%.S
	$(AS64) $< -o payloads/$*.o
	$(LD64) -Ttext=0 -e _main payloads/$*.o -o payloads/$*.elf
	$(OC64) -O binary -j .text payloads/$*.elf payloads/$*.bin
	$(RM) payloads/$*.o payloads/$*.elf

# armv7/armv7k: assemble (Thumb-2) and extract raw .text.
$(ARMV7_BINS): payloads/%.bin: payloads/%.S
	$(AS32) -march=armv7-a $< -o payloads/$*.o
	$(OC32) -O binary -j .text payloads/$*.o payloads/$*.bin
	$(RM) payloads/$*.o

# x86_64 OS X kernel enumeration-hook stub (machook.c), flat binary via nasm.
payloads/usbhook_x86_64.h: payloads/usbhook_x86_64.bin
	cd payloads && xxd -i usbhook_x86_64.bin usbhook_x86_64.h
payloads/usbhook_x86_64.bin: payloads/usbhook_x86_64.asm
	$(NASM) -f bin $< -o $@

# Linked at its run address: the installer uses absolute `ldr =label` refs.
payloads/pwnage2_8900.bin: payloads/pwnage2_8900.S
	$(AS32) -march=armv6 $< -o payloads/pwnage2_8900.o
	$(LD32) -Ttext=$(PWNAGE2_8900_ENTRY) -e _start payloads/pwnage2_8900.o -o payloads/pwnage2_8900.elf
	$(OC32) -O binary -j .text payloads/pwnage2_8900.elf payloads/pwnage2_8900.bin
	$(RM) payloads/pwnage2_8900.o payloads/pwnage2_8900.elf

# Carrier: payload as the body of the stock WTF IMG1, overflow redirected to its entry.
$(PWNAGE2_8900_CARRIER): payloads/pwnage2_8900.bin $(WTF8900_TEMPLATE)
	$(REIMAGINE) payloads/pwnage2_8900.bin payloads/pwnage2_8900_raw.dfu -t $(WTF8900_TEMPLATE)
	$(REIMAGINE) payloads/pwnage2_8900_raw.dfu payloads/pwnage2_8900_carrier.dfu --pwnage --redirect $(PWNAGE2_8900_ENTRY)
	cd payloads && xxd -iC -n pwnage2_8900_carrier pwnage2_8900_carrier.dfu pwnage2_8900_carrier.h
	$(RM) payloads/pwnage2_8900_raw.dfu payloads/pwnage2_8900_carrier.dfu

endif

# Leaves the shipped payloads/*.h in place.
clean:
	$(RM) pwnagetool
