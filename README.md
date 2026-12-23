# pwnagetool

```
USAGE: pwnagetool [options]
cross-platform universal pwn tool

Basic options:
  -p                    USB exploit for pwned DFU Mode
  -l file               boot a raw image via the exec protocol
  --decrypt-gid=hexdata decrypt a KBAG with the GID key
  --batch-decrypt=json  decrypt a JSON KBAG list
  -e, --ecid=ECID       select a device by ECID
Advanced options:
  --demote              demote device to enable JTAG
  --exec-test           echo bytes through the exec handler
  --reset               reboot a pwned device
  --use-limera1n        use limera1n instead of SHAtter on S5L8930
```

## Features
* `-p` puts the device into pwned DFU mode and patches signature checks, so DFU boot (e.g. via `irecovery -f`) loads patched images
* Raw boot (`-l`) boots a raw image directly
* GID key KBAG decryption
* Demotion

## Support

| CPID | Exploit | Pwning | Raw Boot | DFU Boot | KBAG decryption | Demotion |
|---|---|:-:|:-:|:-:|:-:|:-:|
| 0x8900 | Pwnage 2.0 | ✅ | ✅ | ✅ | ✅ | N/A[^1] |
| 0x8720 | steaks4uce | ✅ | ❌ | ✅ | ✅ | N/A[^1] |
| 0x8920 | limera1n | ✅ | ❌ | ✅ | ✅ | N/A[^1] |
| 0x8922 | limera1n | ✅ | ❌ | ✅ | ✅ | N/A[^1] |
| 0x8930 | SHAtter, limera1n | ✅ | ❌ | ✅ | ✅ | N/A[^1] |
| 0x8940 | [checkm8-a5](https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/checkm8-a5) | ❌[^2] | ✅ | ❌ | ✅ | ✅ |
| 0x8942 | [checkm8-a5](https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/checkm8-a5) | ❌[^2] | ✅ | ❌ | ✅ | ✅ |
| 0x8945 | [checkm8-a5](https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/checkm8-a5) | ❌[^2] | ✅ | ❌ | ✅ | ✅ |
| 0x8947 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8950 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8955 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8960 | checkm8 | ✅[^3] | ❌ | ✅ | ✅ | ✅ |
| 0x7000 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x7001 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8000 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8003 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8001 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8010 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8011 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8015 | checkm8 | ✅ | ❌ | ✅ | ✅ | ✅ |
| 0x8012 | checkm8 | ✅ | ❌ | ✅ | ✅ | ❌ |
| 0x7002 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8002 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8004 | checkm8 | ✅[^3] | ✅ | ✅ | ✅ | ✅ |
| 0x8020 | [usbliter8](https://github.com/ahmadkamal09999-tech/usbliter8) | ❌[^2] | ✅ | ❌ | ❌ | ❌ |
| 0x8030 | [usbliter8](https://github.com/ahmadkamal09999-tech/usbliter8) | ❌[^2] | ✅ | ❌ | ❌ | ❌ |

[^1]: Demotion is not a capability of pre-A5 hardware.
[^2]: Pwned externally due to xHCI host controller limitations.
[^3]: On Linux, needs the old USB enumeration scheme (see Building).

## Building
`make` on Linux or OS X 10.6 Snow Leopard and later (requires libusb)

Prebuilt payloads are included. To rebuild them, run `make payloads` (requires ARM and ARM64 cross toolchains, [reimagine](https://github.com/justtestingafewthings/reimagine) for the S5L8900 payload, and nasm for the OS X hook stub)

On Linux, `-p`, `-l` and `--demote` on the devices marked [^3] need the old USB enumeration scheme. Running as root enables it; to run as a normal user, enable it permanently with `usbcore.old_scheme_first=1` on the kernel command line or `options usbcore old_scheme_first=1` in `/etc/modprobe.d/`.

On OS X 10.6–10.10, pwning any checkm8 device needs root: the tool temporarily hooks the kernel USB stack so the device enumerates SET_ADDRESS-first, then restores it.

## Environment variables

| Variable | Purpose |
|---|---|
| `PWNAGE_DEBUG=1` | per-stage progress on stderr |
| `PWNAGE_TRACE=1` | log every USB request with result and timing |
| `PWNAGE_ALLOW_NEW_SCHEME=1` | skip the `old_scheme_first` check |
| `PWNAGE_MACHOOK_SKIP=1` | OS X <10.11: don't install the enumeration hook |
| `USB_TIMEOUT` | exploit control-transfer timeout, ms (default 5) |
| `USB_ABORT_TIMEOUT_MIN` | minimum async-abort timeout, ms (default 0) |
| `PWNAGE_CHECKM8_SETUP_ABORT_NS` | A6/A7: setup DNLOAD abort busy-wait, ns (default 100) |
| `PWNAGE_WATCH_STALL_GAP_US` | watches: pause after each stall, µs (default 1000) |
| `PWNAGE_WATCH_STALL_NS` | watches: groom stall busy-wait, ns (default 10) |
| `PWNAGE_WATCH_ABORT_NS` | watches: UaF abort busy-wait, ns (default 100) |
| `PWNAGE_EXEC_RESET` | USB reset before each exec command (default 0) |
| `PWNAGE_EXEC_CLEAR` | counter-clear before each exec command (default 1) |
| `PWNAGE_EXEC_WAIT_MS` | fixed settle before each exec command instead of polling (default: poll) |
| `PWNAGE_EXEC_CAP_MS` | cap on that poll, ms (default 3000) |
| `PWNAGE_EXEC_ABORT` | DFU_ABORT instead of counter-clear (default 0) |
| `PWNAGE_EXEC_POST_RESET` | USB reset after each exec command (default 0) |
| `PWNAGE_DECRYPT_RETRIES` | GID decrypt: retries after a transient re-enumeration (default 5) |
| `PWNAGE_RESET_FUNC` | `--reset`: ROM function to call instead of the configured one |

## Credits
### Exploits
* [checkm8](https://github.com/axi0mX/ipwndfu) – axi0mX
* limera1n – geohot
* SHAtter – posixninja, pod2g
* steaks4uce – pod2g
* Pwnage 2.0 – iPhone Dev Team

### Based on
* [ipwndfu](https://github.com/axi0mX/ipwndfu) – axi0mX
* [gaster](https://github.com/0x7ff/gaster) – 0x7ff
* [primepwn](https://github.com/LukeZGD/primepwn) – LukeZGD
* [iPwnder32](https://github.com/dora2ios/iPwnder32) – dora2ios
* [S5L8442Pwnage2](https://github.com/NyanSatan/S5L8442Pwnage2) – john
* [obscurantistic_checkm8](https://github.com/NyanSatan/obscurantistic_checkm8) – john
* [rmsigchks](https://github.com/LinusHenze/ipwndfu_public) – Linus Henze
* [checkwatch](https://github.com/a1exdandy/checkwatch) – a1exdandy, ChiptuneXT
* [checkm8-a5](https://github.com/a1exdandy/checkm8-a5) – a1exdandy
* [usbliter8](https://github.com/ahmadkamal09999-tech/usbliter8) – Paradigm Shift (@\_\_gsch, @hdesk)
