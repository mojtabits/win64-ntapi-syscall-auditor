// =============================================================================
// ntapi_auditor.cpp — Windows x64 NtAPI & Syscall Stub Integrity Auditor
// Author: Mojtaba Ghadimi (@mojtabits)
//
// Read-only defensive forensics & anti-tamper diagnostic tool:
//   1. Resolves PEB (`gs:[60h]`) and `ntdll.dll` base in pure x64 MASM assembly
//      and cross-validates against `NtQueryInformationProcess(ProcessBasicInfo)`.
//   2. Maps a clean, non-executable kernel section view (`SEC_IMAGE_NO_EXECUTE`)
//      of `\??\C:\Windows\System32\ntdll.dll` via `NtOpenFile` +
//      `NtCreateSection` + `NtMapViewOfSection`.
//   3. Parses PE64 `IMAGE_EXPORT_DIRECTORY` manually, extracts every `Zw*`/`Nt*`
//      System Service Number (SSN), and compares live in-memory `.text`
//      prologues byte-for-byte against the clean `SEC_IMAGE_NO_EXECUTE` view
//      to detect user-mode inline hooks (`E9`, `FF 25`, or byte patches).
// =============================================================================

#include "../include/ntapi_defs.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr uint32_t Ror32(uint32_t value, unsigned int count) noexcept {
    return (value >> count) | (value << (32u - count));
}

constexpr uint32_t Ror13HashAsciiLower(const char* str) noexcept {
    uint32_t hash = 0;
    while (*str != '\0') {
        unsigned char c = static_cast<unsigned char>(*str++);
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<unsigned char>(c + 0x20);
        }
        hash = Ror32(hash, 13) + static_cast<uint32_t>(c);
    }
    return hash;
}

struct ExportedSyscallEntry {
    std::string name;
    uint32_t    ssn = 0;
    uint32_t    rva = 0;
    bool        inlineHookDetected = false;
    std::string hookReason;
    std::string livePrologueHex;
    std::string cleanPrologueHex;
};

std::string BytesToHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        if (i > 0) oss << ' ';
        oss << std::setw(2) << static_cast<unsigned int>(data[i]);
    }
    return oss.str();
}

bool ParseExportMap(void* moduleBase, std::unordered_map<std::string, uint32_t>& outNameToRva) {
    if (!moduleBase) return false;
    auto* dos = static_cast<const IMAGE_DOS_HEADER*>(moduleBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    const auto* baseBytes = static_cast<const uint8_t*>(moduleBase);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(baseBytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const IMAGE_DATA_DIRECTORY& expDirEntry =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDirEntry.VirtualAddress == 0 || expDirEntry.Size == 0) return false;

    const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        baseBytes + expDirEntry.VirtualAddress);

    const auto* names = reinterpret_cast<const uint32_t*>(baseBytes + expDir->AddressOfNames);
    const auto* ordinals = reinterpret_cast<const uint16_t*>(baseBytes + expDir->AddressOfNameOrdinals);
    const auto* functions = reinterpret_cast<const uint32_t*>(baseBytes + expDir->AddressOfFunctions);

    outNameToRva.reserve(expDir->NumberOfNames);
    for (DWORD i = 0; i < expDir->NumberOfNames; ++i) {
        const char* fnName = reinterpret_cast<const char*>(baseBytes + names[i]);
        uint16_t ordIndex = ordinals[i];
        if (ordIndex >= expDir->NumberOfFunctions) continue;
        uint32_t fnRva = functions[ordIndex];
        // Skip forwarded exports pointing inside the export directory itself
        if (fnRva >= expDirEntry.VirtualAddress &&
            fnRva < expDirEntry.VirtualAddress + expDirEntry.Size) {
            continue;
        }
        outNameToRva.emplace(fnName, fnRva);
    }
    return true;
}

template <typename Fn>
Fn ResolveExportManual(void* moduleBase, const std::unordered_map<std::string, uint32_t>& exports, const char* name) {
    auto it = exports.find(name);
    if (it == exports.end()) return nullptr;
    return reinterpret_cast<Fn>(static_cast<uint8_t*>(moduleBase) + it->second);
}

}  // namespace

int main(int argc, char* argv[]) {
    bool jsonMode = false;
    bool selfTest = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--json") == 0) jsonMode = true;
        if (std::strcmp(argv[i], "--self-test") == 0) selfTest = true;
    }

    // 1. Pure x64 MASM PEB & ntdll.dll resolution via gs:[60h]
    constexpr uint32_t kNtdllHash = Ror13HashAsciiLower("ntdll.dll");
    void* asmPeb = AsmGetPebAddress();
    void* asmNtdllBase = AsmFindModuleBaseByHash(kNtdllHash);
    void* win32NtdllBase = reinterpret_cast<void*>(GetModuleHandleW(L"ntdll.dll"));

    if (!asmNtdllBase) {
        std::cerr << "[FATAL] AsmFindModuleBaseByHash failed to locate ntdll.dll via PEB.\n";
        return 2;
    }

    std::unordered_map<std::string, uint32_t> liveExports;
    if (!ParseExportMap(asmNtdllBase, liveExports)) {
        std::cerr << "[FATAL] Failed to parse PE64 export directory of live ntdll.dll.\n";
        return 3;
    }

    // 2. Dynamically bind native NtAPI routines directly from manual export table
    auto pNtOpenFile = ResolveExportManual<FnNtOpenFile>(asmNtdllBase, liveExports, "NtOpenFile");
    auto pNtCreateSection = ResolveExportManual<FnNtCreateSection>(asmNtdllBase, liveExports, "NtCreateSection");
    auto pNtMapViewOfSection = ResolveExportManual<FnNtMapViewOfSection>(asmNtdllBase, liveExports, "NtMapViewOfSection");
    auto pNtUnmapViewOfSection = ResolveExportManual<FnNtUnmapViewOfSection>(asmNtdllBase, liveExports, "NtUnmapViewOfSection");
    auto pNtQueryInfoProc = ResolveExportManual<FnNtQueryInformationProcess>(asmNtdllBase, liveExports, "NtQueryInformationProcess");
    auto pNtClose = ResolveExportManual<FnNtClose>(asmNtdllBase, liveExports, "NtClose");

    if (!pNtOpenFile || !pNtCreateSection || !pNtMapViewOfSection ||
        !pNtUnmapViewOfSection || !pNtQueryInfoProc || !pNtClose) {
        std::cerr << "[FATAL] Required NtAPI exports missing from ntdll.dll.\n";
        return 4;
    }

    // Cross-validate gs:[60h] PEB pointer against NtQueryInformationProcess(ProcessBasicInformation=0)
    NT_PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    NTSTATUS qStatus = pNtQueryInfoProc(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &retLen);
    bool pebVerified = NT_SUCCESS(qStatus) && (pbi.PebBaseAddress == asmPeb);
    bool moduleBaseVerified = (asmNtdllBase == win32NtdllBase);

    // 3. Map clean read-only SEC_IMAGE_NO_EXECUTE view of \??\C:\Windows\System32\ntdll.dll
    wchar_t ntPathBuf[] = L"\\??\\C:\\Windows\\System32\\ntdll.dll";
    NT_UNICODE_STRING uPath{};
    uPath.Buffer = ntPathBuf;
    uPath.Length = static_cast<USHORT>((wcslen(ntPathBuf)) * sizeof(wchar_t));
    uPath.MaximumLength = static_cast<USHORT>(uPath.Length + sizeof(wchar_t));

    NT_OBJECT_ATTRIBUTES objAttr{};
    InitNtObjectAttributes(&objAttr, &uPath, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    NT_IO_STATUS_BLOCK ioStatus{};
    HANDLE hFile = nullptr;
    NTSTATUS st = pNtOpenFile(
        &hFile,
        FILE_READ_DATA | SYNCHRONIZE,
        &objAttr,
        &ioStatus,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);

    if (!NT_SUCCESS(st) || !hFile) {
        std::cerr << "[FATAL] NtOpenFile(\\??\\C:\\Windows\\System32\\ntdll.dll) failed: 0x"
                  << std::hex << st << "\n";
        return 5;
    }

    HANDLE hSection = nullptr;
    st = pNtCreateSection(
        &hSection,
        SECTION_MAP_READ,
        nullptr,
        nullptr,
        PAGE_READONLY,
        SEC_IMAGE_NO_EXECUTE,
        hFile);

    if (!NT_SUCCESS(st) || !hSection) {
        pNtClose(hFile);
        std::cerr << "[FATAL] NtCreateSection(SEC_IMAGE_NO_EXECUTE) failed: 0x"
                  << std::hex << st << "\n";
        return 6;
    }

    PVOID cleanViewBase = nullptr;
    SIZE_T viewSize = 0;
    st = pNtMapViewOfSection(
        hSection,
        GetCurrentProcess(),
        &cleanViewBase,
        0,
        0,
        nullptr,
        &viewSize,
        NtViewUnmap,
        0,
        PAGE_READONLY);

    if (!NT_SUCCESS(st) || !cleanViewBase) {
        pNtClose(hSection);
        pNtClose(hFile);
        std::cerr << "[FATAL] NtMapViewOfSection failed: 0x" << std::hex << st << "\n";
        return 7;
    }

    // 4. Compare every Nt* syscall stub in live ntdll vs clean SEC_IMAGE_NO_EXECUTE view
    std::unordered_map<std::string, uint32_t> cleanExports;
    ParseExportMap(cleanViewBase, cleanExports);

    const auto* liveBaseBytes = static_cast<const uint8_t*>(asmNtdllBase);
    const auto* cleanBaseBytes = static_cast<const uint8_t*>(cleanViewBase);

    std::vector<ExportedSyscallEntry> syscalls;
    syscalls.reserve(512);
    size_t hookedCount = 0;

    for (const auto& kv : cleanExports) {
        const std::string& fnName = kv.first;
        // Audit primary Nt* user-mode syscall entrypoints (skipping NtGetTickCount non-syscall)
        if (fnName.size() < 3 || fnName[0] != 'N' || fnName[1] != 't') continue;

        const uint8_t* cleanFnPtr = cleanBaseBytes + kv.second;
        uint32_t cleanSsn = 0;
        uint32_t cleanClass = AsmClassifySyscallPrologue(cleanFnPtr, &cleanSsn);
        if (cleanClass != 1) {
            continue; // Not an actual syscall stub on disk (e.g., NtGetTickCount)
        }

        auto liveIt = liveExports.find(fnName);
        if (liveIt == liveExports.end()) continue;
        const uint8_t* liveFnPtr = liveBaseBytes + liveIt->second;

        uint32_t liveSsn = 0;
        uint32_t liveClass = AsmClassifySyscallPrologue(liveFnPtr, &liveSsn);
        bool byteMismatch = (std::memcmp(liveFnPtr, cleanFnPtr, 16) != 0);

        ExportedSyscallEntry entry;
        entry.name = fnName;
        entry.ssn = cleanSsn;
        entry.rva = kv.second;
        entry.livePrologueHex = BytesToHex(liveFnPtr, 12);
        entry.cleanPrologueHex = BytesToHex(cleanFnPtr, 12);

        if (liveClass == 2) {
            entry.inlineHookDetected = true;
            entry.hookReason = "JMP trampoline detected in prologue";
            ++hookedCount;
        } else if (byteMismatch) {
            entry.inlineHookDetected = true;
            entry.hookReason = "16-byte prologue diverges from SEC_IMAGE_NO_EXECUTE disk section";
            ++hookedCount;
        }

        syscalls.push_back(std::move(entry));
    }

    std::sort(syscalls.begin(), syscalls.end(),
              [](const ExportedSyscallEntry& a, const ExportedSyscallEntry& b) {
                  return a.ssn < b.ssn;
              });

    pNtUnmapViewOfSection(GetCurrentProcess(), cleanViewBase);
    pNtClose(hSection);
    pNtClose(hFile);

    // 5. Output structured JSON or forensic summary table
    if (jsonMode) {
        std::cout << "{\n"
                  << "  \"tool\": \"win64-ntapi-syscall-auditor\",\n"
                  << "  \"pebAddressAsm\": \"0x" << std::hex << reinterpret_cast<uintptr_t>(asmPeb) << "\",\n"
                  << "  \"pebVerifiedViaNtQuery\": " << (pebVerified ? "true" : "false") << ",\n"
                  << "  \"ntdllBaseAsm\": \"0x" << reinterpret_cast<uintptr_t>(asmNtdllBase) << "\",\n"
                  << "  \"ntdllBaseVerified\": " << (moduleBaseVerified ? "true" : "false") << ",\n"
                  << std::dec
                  << "  \"totalNtSyscallsAudited\": " << syscalls.size() << ",\n"
                  << "  \"inlineHooksDetected\": " << hookedCount << ",\n"
                  << "  \"sampleSyscallTable\": [\n";

        const char* notableNames[] = {
            "NtOpenProcess", "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
            "NtProtectVirtualMemory", "NtCreateSection", "NtMapViewOfSection",
            "NtCreateThreadEx", "NtQuerySystemInformation", "NtQueryInformationProcess"
        };

        bool first = true;
        for (const char* target : notableNames) {
            for (const auto& s : syscalls) {
                if (s.name == target) {
                    if (!first) std::cout << ",\n";
                    first = false;
                    std::cout << "    { \"name\": \"" << s.name
                              << "\", \"ssn\": " << s.ssn
                              << ", \"rva\": \"0x" << std::hex << s.rva << std::dec
                              << "\", \"hooked\": " << (s.inlineHookDetected ? "true" : "false")
                              << ", \"prologue\": \"" << s.livePrologueHex << "\" }";
                }
            }
        }
        std::cout << "\n  ]\n}\n";
    } else {
        std::cout << "========================================================================\n"
                  << " Win64 NtAPI & x64 MASM Syscall Stub Integrity Auditor (@mojtabits)\n"
                  << "========================================================================\n"
                  << " [+] PEB (gs:[60h] MASM)         : 0x" << std::hex << reinterpret_cast<uintptr_t>(asmPeb)
                  << (pebVerified ? "  [VERIFIED == NtQueryInformationProcess]\n" : "  [MISMATCH]\n")
                  << " [+] ntdll.dll (PEB Ldr ROR13)   : 0x" << reinterpret_cast<uintptr_t>(asmNtdllBase)
                  << (moduleBaseVerified ? "  [VERIFIED == GetModuleHandleW]\n" : "  [MISMATCH]\n")
                  << std::dec
                  << " [+] Nt* Syscall Stubs Audited   : " << syscalls.size() << " (against SEC_IMAGE_NO_EXECUTE)\n"
                  << " [+] User-Mode Inline Hooks      : " << hookedCount << "\n"
                  << "------------------------------------------------------------------------\n"
                  << " SSN    | RVA       | STATUS | SYSCALL NAME              | PROLOGUE BYTES\n"
                  << "------------------------------------------------------------------------\n";

        int printed = 0;
        for (const auto& s : syscalls) {
            if (s.inlineHookDetected || printed < 14) {
                std::printf(" 0x%04X | 0x%07X | %-6s | %-25s | %s\n",
                            s.ssn,
                            s.rva,
                            s.inlineHookDetected ? "HOOKED" : "CLEAN",
                            s.name.c_str(),
                            s.livePrologueHex.c_str());
                ++printed;
            }
        }
        std::cout << "========================================================================\n";
    }

    if (selfTest) {
        if (!pebVerified || !moduleBaseVerified || syscalls.size() < 300) {
            std::cerr << "[SELF-TEST FAILED] Invariant check did not pass.\n";
            return 10;
        }
    }
    return 0;
}
