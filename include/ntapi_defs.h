#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>

// Native NT status helper
using NTSTATUS = LONG;
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef SEC_IMAGE_NO_EXECUTE
#define SEC_IMAGE_NO_EXECUTE 0x11000000
#endif

#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif

#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif

#ifndef OBJ_CASE_INSENSITIVE
#define OBJ_CASE_INSENSITIVE 0x00000040L
#endif

struct NT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct NT_OBJECT_ATTRIBUTES {
    ULONG              Length;
    HANDLE             RootDirectory;
    NT_UNICODE_STRING* ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
};

struct NT_IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    };
    ULONG_PTR Information;
};

struct NT_PROCESS_BASIC_INFORMATION {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

enum NT_SECTION_INHERIT {
    NtViewShare = 1,
    NtViewUnmap = 2
};

inline void InitNtObjectAttributes(
    NT_OBJECT_ATTRIBUTES* p,
    NT_UNICODE_STRING* n,
    ULONG a,
    HANDLE r,
    PVOID s) noexcept
{
    p->Length = sizeof(NT_OBJECT_ATTRIBUTES);
    p->RootDirectory = r;
    p->Attributes = a;
    p->ObjectName = n;
    p->SecurityDescriptor = s;
    p->SecurityQualityOfService = nullptr;
}

// Native NtAPI function pointer signatures resolved from ntdll.dll
using FnNtOpenFile = NTSTATUS(NTAPI*)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    NT_OBJECT_ATTRIBUTES* ObjectAttributes,
    NT_IO_STATUS_BLOCK* IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions);

using FnNtCreateSection = NTSTATUS(NTAPI*)(
    PHANDLE SectionHandle,
    ACCESS_MASK DesiredAccess,
    NT_OBJECT_ATTRIBUTES* ObjectAttributes,
    PLARGE_INTEGER MaximumSize,
    ULONG SectionPageProtection,
    ULONG AllocationAttributes,
    HANDLE FileHandle);

using FnNtMapViewOfSection = NTSTATUS(NTAPI*)(
    HANDLE SectionHandle,
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    SIZE_T CommitSize,
    PLARGE_INTEGER SectionOffset,
    PSIZE_T ViewSize,
    NT_SECTION_INHERIT InheritDisposition,
    ULONG AllocationType,
    ULONG Win32Protect);

using FnNtUnmapViewOfSection = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PVOID BaseAddress);

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

using FnNtClose = NTSTATUS(NTAPI*)(HANDLE Handle);

// External x64 MASM routines implemented in src/peb_walk.asm
extern "C" {
    void*    AsmGetPebAddress();
    void*    AsmFindModuleBaseByHash(uint32_t targetRor13Hash);
    uint32_t AsmClassifySyscallPrologue(const void* fnAddr, uint32_t* outSsn);
}
