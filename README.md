# Win64 NtAPI & x64 MASM Syscall Stub Integrity Auditor

[![MSVC C++20 + MASM x64 Build & Live NtAPI Self-Test](https://github.com/mojtabits/win64-ntapi-syscall-auditor/actions/workflows/msvc-x64-ci.yml/badge.svg)](https://github.com/mojtabits/win64-ntapi-syscall-auditor/actions/workflows/msvc-x64-ci.yml)

A zero-dependency **C++20 + x64 MASM Assembly** Windows internals & defensive cybersecurity diagnostic utility demonstrating low-level **PEB/LDR traversal (`gs:[60h]`)**, native **`NtAPI` section mapping (`SEC_IMAGE_NO_EXECUTE`)**, manual **PE64 Export Directory parsing**, and **user-mode `ntdll.dll` inline-hook detection**.

## Technical Architecture

1. **Pure x64 MASM Assembly (`src/peb_walk.asm`)**
   - `AsmGetPebAddress`: Reads linear `_PEB` address directly from `_TEB` via `gs:[60h]`.
   - `AsmFindModuleBaseByHash`: Walks `PEB->Ldr->InMemoryOrderModuleList` (`LDR_DATA_TABLE_ENTRY`) computing a case-insensitive `ROR13` hash over UTF-16LE `BaseDllName.Buffer` without invoking `GetModuleHandle` or `LoadLibrary`.
   - `AsmClassifySyscallPrologue`: Inspects x64 `Nt*` entrypoints for canonical `4C 8B D1 B8 <SSN>` (`mov r10, rcx; mov eax, imm32`) vs. `E9` (`jmp rel32`), `FF 25` (`jmp [rip+disp32]`), or post-`mov r10, rcx` `4C 8B D1 E9` inline trampolines.

2. **Native `NtAPI` Clean-Section Differential Audit (`src/ntapi_auditor.cpp`)**
   - Dynamically binds `NtOpenFile`, `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQueryInformationProcess`, and `NtClose` directly from the manual PE64 export table of `ntdll.dll`.
   - Cross-verifies the MASM `gs:[60h]` PEB address against `NtQueryInformationProcess(ProcessBasicInformation)`.
   - Maps `\??\C:\Windows\System32\ntdll.dll` into memory with `SEC_IMAGE_NO_EXECUTE` (`0x11000000`, `PAGE_READONLY`) and compares all 400+ `Nt*` syscall prologues byte-for-byte against live `ntdll.dll` `.text` memory.

## Build Instructions (MSVC x64 + `ml64.exe`)

```bat
mkdir build
ml64.exe /nologo /c /Fo"build\peb_walk.obj" src\peb_walk.asm
cl.exe /nologo /std:c++20 /O2 /W4 /WX /EHsc src\ntapi_auditor.cpp build\peb_walk.obj /Fe"build\NtSyscallAudit.exe"
build\NtSyscallAudit.exe --self-test
```
