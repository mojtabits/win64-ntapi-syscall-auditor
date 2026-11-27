; =============================================================================
; peb_walk.asm — Pure x64 MASM Windows Internals Routines
; Author: Mojtaba Ghadimi (@mojtabits)
; Assemble: ml64.exe /nologo /c /Fo:peb_walk.obj src\peb_walk.asm
;
; Implements leaf-compliant Microsoft x64 ABI routines using volatile registers:
;   1. AsmGetPebAddress          — Reads linear PEB pointer from TEB gs:[60h]
;   2. AsmFindModuleBaseByHash   — Walks PEB->Ldr->InMemoryOrderModuleList
;                                  computing case-insensitive ROR13 on BaseDllName
;   3. AsmClassifySyscallPrologue — Classifies x64 ntdll Nt* stub & extracts SSN
; =============================================================================

.CODE

PUBLIC AsmGetPebAddress
PUBLIC AsmFindModuleBaseByHash
PUBLIC AsmClassifySyscallPrologue

; -----------------------------------------------------------------------------
; void* AsmGetPebAddress(void)
; Returns linear address of current process PEB from x64 TEB (gs:[60h]).
; Encoded explicitly to avoid ml64's default GS segment-assume A2070 quirk.
; -----------------------------------------------------------------------------
AsmGetPebAddress PROC
    db      65h, 48h, 8Bh, 04h, 25h, 60h, 00h, 00h, 00h ; mov rax, qword ptr gs:[60h]
    ret
AsmGetPebAddress ENDP

; -----------------------------------------------------------------------------
; void* AsmFindModuleBaseByHash(uint32_t targetRor13Hash /* ecx */)
; Walks PEB_LDR_DATA.InMemoryOrderModuleList without calling any Win32 API.
; Offsets relative to LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks (+0x10):
;   +0x00 : Flink
;   +0x20 : DllBase          (0x30 in LDR_DATA_TABLE_ENTRY)
;   +0x48 : BaseDllName.Length (USHORT, bytes) (0x58 in LDR_DATA_TABLE_ENTRY)
;   +0x50 : BaseDllName.Buffer (PWSTR)         (0x60 in LDR_DATA_TABLE_ENTRY)
; -----------------------------------------------------------------------------
AsmFindModuleBaseByHash PROC
    mov     r8d, ecx                    ; r8d = target ROR13 hash
    db      65h, 48h, 8Bh, 04h, 25h, 60h, 00h, 00h, 00h ; mov rax, qword ptr gs:[60h]
    test    rax, rax
    jz      not_found

    mov     rax, qword ptr [rax + 18h]  ; rax = PEB->Ldr (PEB_LDR_DATA*)
    test    rax, rax
    jz      not_found

    lea     r9, [rax + 20h]             ; r9  = &Ldr->InMemoryOrderModuleList (list head)
    mov     rdx, qword ptr [r9]         ; rdx = first Flink

walk_loop:
    test    rdx, rdx
    jz      not_found
    cmp     rdx, r9                     ; Wrapped back to list head?
    je      not_found

    movzx   ecx, word ptr [rdx + 48h]   ; BaseDllName.Length in bytes
    shr     ecx, 1                      ; UTF-16LE character count
    jz      next_entry

    mov     r10, qword ptr [rdx + 50h]  ; BaseDllName.Buffer (wchar_t*)
    test    r10, r10
    jz      next_entry

    xor     r11d, r11d                  ; r11d = running ROR13 accumulator

hash_loop:
    movzx   eax, word ptr [r10]         ; Read UTF-16 code unit
    cmp     eax, 41h                    ; 'A'
    jb      no_lower
    cmp     eax, 5Ah                    ; 'Z'
    ja      no_lower
    add     eax, 20h                    ; ASCII uppercase -> lowercase

no_lower:
    ror     r11d, 13
    add     r11d, eax
    add     r10, 2
    dec     ecx
    jnz     hash_loop

    cmp     r11d, r8d                   ; Matches target ROR13 hash?
    je      found_module

next_entry:
    mov     rdx, qword ptr [rdx]        ; rdx = entry->InMemoryOrderLinks.Flink
    jmp     walk_loop

found_module:
    mov     rax, qword ptr [rdx + 20h]  ; Return DllBase
    ret

not_found:
    xor     rax, rax
    ret
AsmFindModuleBaseByHash ENDP

; -----------------------------------------------------------------------------
; uint32_t AsmClassifySyscallPrologue(const void* fnAddr /* rcx */,
;                                     uint32_t* outSsn   /* rdx */)
; Return codes:
;   0 = Non-syscall export (e.g., Rtl* / Ldr* helper)
;   1 = Canonical unhooked x64 stub: 4C 8B D1 B8 <imm32> (mov r10,rcx; mov eax,SSN)
;   2 = Inline hook detected (leading E9 jmp rel32, FF 25 jmp [rip+disp32],
;       or 4C 8B D1 E9 post-prologue trampoline)
; -----------------------------------------------------------------------------
AsmClassifySyscallPrologue PROC
    test    rcx, rcx
    jz      ret_non_syscall

    ; Check leading E9 (jmp rel32) at offset 0
    movzx   eax, byte ptr [rcx]
    cmp     al, 0E9h
    je      ret_hooked

    ; Check leading FF 25 (jmp qword ptr [rip + disp32]) at offset 0..1
    cmp     al, 0FFh
    jne     check_mov_r10
    cmp     byte ptr [rcx + 1], 25h
    je      ret_hooked

check_mov_r10:
    ; Canonical Windows x64 syscall stub starts with: 4C 8B D1 (mov r10, rcx)
    cmp     byte ptr [rcx], 4Ch
    jne     ret_non_syscall
    cmp     byte ptr [rcx + 1], 8Bh
    jne     ret_non_syscall
    cmp     byte ptr [rcx + 2], 0D1h
    jne     ret_non_syscall

    ; Check byte +3: B8 = mov eax, <SSN>; E9 = post-mov inline hook!
    movzx   eax, byte ptr [rcx + 3]
    cmp     al, 0E9h
    je      ret_hooked
    cmp     al, 0B8h
    jne     ret_non_syscall

    ; Upper 16 bits of SSN on Windows are always 0x0000
    cmp     word ptr [rcx + 6], 0
    jne     ret_non_syscall

    test    rdx, rdx
    jz      ret_clean
    mov     eax, dword ptr [rcx + 4]
    mov     dword ptr [rdx], eax

ret_clean:
    mov     eax, 1
    ret

ret_hooked:
    test    rdx, rdx
    jz      done_hooked
    mov     dword ptr [rdx], -1
done_hooked:
    mov     eax, 2
    ret

ret_non_syscall:
    xor     eax, eax
    ret
AsmClassifySyscallPrologue ENDP

END
