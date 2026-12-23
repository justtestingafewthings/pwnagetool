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
.text
.align 2

.pool
.set handle_interface_request, 0x7FFFFFF0
.set insecure_memory_base,     0x7FFFFFF1
.set exec_magic,               0x7FFFFFF2
.set done_magic,               0x7FFFFFF3
.set memc_magic,               0x7FFFFFF4
.set memcpy_addr,              0x7FFFFFF5
.set usb_core_do_transfer,     0x7FFFFFF6
.set dfu_total_received,       0x7FFFFFF7
.set dfu_status,               0x7FFFFFF8
.set dfu_state,                0x7FFFFFF9
.set dfu_handle_request,       0x7FFFFFFA
.set dfu_bus_reset_fn,         0x7FFFFFFB

.global _main
_main:
	ldr x7, =handle_interface_request
	br x7
	b _bus_reset                    /* +8: the bus-reset handler -p installs */
	ldrh w2, [x0]
	cmp w2, #0x2A1
	bne _main
	stp x29, x30, [sp, #-0x10]!
	stp x19, x20, [sp, #-0x10]!
	mov x19, x0
	ldr x20, =insecure_memory_base
	mov w1, #0xFFFF
	ldrh w2, [x19, #0x2]
	cmp w1, w2
	bne _request_done
	ldr x0, [x20]
	ldr x1, =exec_magic
	cmp x0, x1
	bne _not_exec
	str xzr, [x20]
	ldp x0, x1, [x20, #0x10]
	ldp x2, x3, [x20, #0x20]
	ldp x4, x5, [x20, #0x30]
	ldp x6, x7, [x20, #0x40]
	ldr x8, [x20, #0x8]
	blr x8
	ldr x8, =done_magic
	stp x8, x0, [x20]
	b _request_done
_not_exec:
	ldr x1, =memc_magic
	cmp x0, x1
	bne _request_done
	str xzr, [x20]
	ldp x0, x1, [x20, #0x10]
	ldr x2, [x20, #0x20]
	ldr x3, =memcpy_addr
	blr x3
	ldr x8, =done_magic
	stp x8, x0, [x20]
_request_done:
	mov w0, #0x80
	mov x1, x20
	ldrh w2, [x19, #0x6]
	mov x3, xzr
	ldr x4, =usb_core_do_transfer
	blr x4
	/* Back to dfuIDLE with the byte counter at 0, so the next command lands at
	 * insecure_memory_base without a manifest or USB reset. */
	mov w1, #0xFFFF
	ldrh w2, [x19, #0x2]
	cmp w1, w2
	bne _handler_out
	ldr x1, =dfu_total_received
	str wzr, [x1]
	ldr x1, =dfu_status
	strb wzr, [x1]
	mov w2, #2
	strb w2, [x1, #4]
	ldr x1, =dfu_state
	strb w2, [x1]
_handler_out:
	mov w0, #0
	ldp x19, x20, [sp], #0x10
	ldp x29, x30, [sp], #0x10
	ret
/* The reset that ends DFU (in manifest-wait-reset) puts the ROM's request handler back first:
 * with the hook still installed when DFU ends, A10 crashes booting the image. */
_bus_reset:
	ldr x0, =dfu_state
	ldrb w1, [x0]
	cmp w1, #8
	bne _bus_reset_rom
	ldr x0, =dfu_handle_request
	ldr x1, =handle_interface_request
	str x1, [x0]
_bus_reset_rom:
	ldr x0, =dfu_bus_reset_fn
	br x0
