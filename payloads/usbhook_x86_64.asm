; OS X <= 10.10 kernel hook for IOUSBController::DeviceRequest(IOUSBDevRequest *,
; IOUSBCompletion *, USBDeviceAddress, UInt8), installed by machook.c in the HCI vtable.
; While armed, answers the hub's address-0 GET_DESCRIPTOR(device, 18) from `fake` so
; the device's first request is SET_ADDRESS; everything else goes to `orig`.
; SysV: rdi=this rsi=request rdx=completion cx=address r8b=endpoint.
; IOUSBDevRequest: +0 bmRequestType bRequest wValue, +4 wIndex, +6 wLength, +8 pData, +16 wLenDone.
BITS 64
DEFAULT REL
ORG 0

orig:		dq 0		; 0x00 original DeviceRequest
armed:		dq 0		; 0x08 fakes left (signed; <= 0 is off)
nfake:		dq 0		; 0x10
idx:		dq 0		; 0x18 calls seen; ring slot = idx & 7
deadline:	dq 0		; 0x20 TSC after which nothing is faked
magic:		db "PWNHOOK1"	; 0x28
fake:		times 18 db 0	; 0x30
		times 0x80-($-$$) db 0
ring:		times 8*16 db 0	; 0x80 {setup[8], address u16, faked u8}

stub:				; 0x100
	mov eax, 1
	lock xadd [idx], rax
	and eax, 7
	shl eax, 4
	lea r9, [ring]
	add r9, rax
	mov rax, [rsi]
	mov [r9], rax
	mov [r9+8], cx
	mov byte [r9+10], 0
	test cx, cx
	jnz .go
	cmp dword [rsi], 0x01000680
	jne .go
	cmp word [rsi+6], 18
	jne .go
	cmp qword [armed], 0
	jle .go
	push rdx
	rdtsc
	shl rdx, 32
	or rax, rdx
	pop rdx
	cmp rax, [deadline]
	ja .go
	lock dec qword [armed]
	mov dword [rsi+16], 18
	mov rdi, [rsi+8]
	lea rax, [fake]
	xchg rax, rsi
	mov ecx, 18
	rep movsb
	mov rsi, rax
	mov byte [r9+10], 1
	lock inc qword [nfake]
	xor eax, eax
	ret
.go:
	jmp [orig]
