#pragma once

// Windows test runs: when a test crashes (access violation etc.), print the exception, the faulting
// module + offset and the call stack before the process dies, so a CI "SEGFAULT" can be diagnosed
// from the log alone. Function names appear when a PDB is next to the executable (MSVC: the test
// target links with /DEBUG); otherwise frames are module+offset.

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <cstring>

namespace noescape::test {

inline void PrintCrashFrame(HANDLE process, int index, DWORD64 address) {
    char modulePath[MAX_PATH] = "?";
    DWORD64 offset = address;
    HMODULE module = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(address), &module) && module) {
        GetModuleFileNameA(module, modulePath, MAX_PATH);
        offset = address - reinterpret_cast<DWORD64>(module);
    }
    const char* moduleName = std::strrchr(modulePath, '\\');
    moduleName = moduleName ? moduleName + 1 : modulePath;

    alignas(SYMBOL_INFO) char symbolBuffer[sizeof(SYMBOL_INFO) + 512]{};
    auto* symbol = reinterpret_cast<SYMBOL_INFO*>(symbolBuffer);
    symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
    symbol->MaxNameLen = 511;
    DWORD64 displacement = 0;
    if (SymFromAddr(process, address, &displacement, symbol)) {
        std::printf("  #%02d %s!%s+0x%llx (%s+0x%llx)\n", index, moduleName, symbol->Name,
                    static_cast<unsigned long long>(displacement), moduleName,
                    static_cast<unsigned long long>(offset));
    } else {
        std::printf("  #%02d %s+0x%llx\n", index, moduleName, static_cast<unsigned long long>(offset));
    }
}

inline LONG WINAPI CrashReportFilter(EXCEPTION_POINTERS* info) {
    const EXCEPTION_RECORD* record = info->ExceptionRecord;
    std::printf("\n*** Unhandled exception 0x%08lx at 0x%llx", static_cast<unsigned long>(record->ExceptionCode),
                static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(record->ExceptionAddress)));
    if (record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && record->NumberParameters >= 2) {
        const ULONG_PTR kind = record->ExceptionInformation[0];
        std::printf(" (%s 0x%llx)", kind == 0 ? "read of" : (kind == 1 ? "write to" : "execute at"),
                    static_cast<unsigned long long>(record->ExceptionInformation[1]));
    }
    std::printf("\n");
    std::fflush(stdout);

    HANDLE process = GetCurrentProcess();
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
    SymInitialize(process, nullptr, TRUE);

    CONTEXT context = *info->ContextRecord;
    STACKFRAME64 frame{};
    frame.AddrPC.Offset = context.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = context.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = context.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;
    for (int index = 0; index < 48; ++index) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, GetCurrentThread(), &frame, &context, nullptr,
                         SymFunctionTableAccess64, SymGetModuleBase64, nullptr) ||
            frame.AddrPC.Offset == 0) {
            break;
        }
        PrintCrashFrame(process, index, frame.AddrPC.Offset);
    }
    std::fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

inline void InstallCrashReporter() {
    SetUnhandledExceptionFilter(CrashReportFilter);
}

} // namespace noescape::test

#else

namespace noescape::test {
inline void InstallCrashReporter() {}
} // namespace noescape::test

#endif
