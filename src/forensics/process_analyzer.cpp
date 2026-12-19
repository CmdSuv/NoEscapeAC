#include "noescape/forensics/process_analyzer.hpp"
#include "noescape/core/obfuscation.hpp"
#include "noescape/core/envutil.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>
#include <ctime>

#if defined(_WIN32)
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#else
#include <dirent.h>
#include <unistd.h>
#include <sys/types.h>
#include <cstdlib>
#endif

namespace noescape::forensics {

namespace {

std::string ToLower(const std::string& str) {
    std::string s = str;
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

} // namespace

ProcessAnalyzer& ProcessAnalyzer::Instance() {
    static ProcessAnalyzer* instance = new ProcessAnalyzer();
    return *instance;
}

bool ProcessAnalyzer::CheckCurrentProcessEnvironment() {
#if defined(_WIN32)
    char buffer[256]{};
    if (GetEnvironmentVariableA("COR_ENABLE_PROFILING", buffer, sizeof(buffer)) > 0) return true;
    if (GetEnvironmentVariableA("ATTACH_DEBUGGER", buffer, sizeof(buffer)) > 0) return true;
    return false;
#else
    auto isSafePreload = [](const char* envVal) {
        if (!envVal || std::strlen(envVal) == 0) return true;
        std::string lowerVal = ToLower(envVal);
        std::istringstream iss(lowerVal);
        std::string token;
        while (std::getline(iss, token, ':')) {
            size_t first = token.find_first_not_of(" \t\r\n");
            if (first == std::string::npos) continue;
            size_t last = token.find_last_not_of(" \t\r\n");
            std::string item = token.substr(first, (last - first + 1));
            if (item.empty()) continue;

            std::string base = core::BaseName(item);
            bool itemSafe = false;
            for (const char* ok : {"libextest.so", "libgamemode", "libmangohud", "libvkbasalt",
                                   "libnoescape", "gameoverlayrenderer", "libsteam"}) {
                if (base.rfind(ok, 0) == 0) { itemSafe = true; break; }
            }
            if (!itemSafe) {
                return false;
            }
        }
        return true;
    };

    const char* ldPreload = std::getenv(NOESCAPE_XOR("LD_PRELOAD"));
    if (ldPreload && !isSafePreload(ldPreload)) {
        return true;
    }
    const char* ldAudit = std::getenv(NOESCAPE_XOR("LD_AUDIT"));
    if (ldAudit && std::strlen(ldAudit) > 0) {
        return true;
    }
    return false;
#endif
}

std::vector<ProcessRecord> ProcessAnalyzer::EnumerateProcesses() {
    std::vector<ProcessRecord> records;

#if defined(_WIN32)
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return records;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessRecord rec;
            rec.pid = pe.th32ProcessID;
            rec.ppid = pe.th32ParentProcessID;

            char nameBuf[MAX_PATH]{};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nameBuf, MAX_PATH, nullptr, nullptr);
            rec.name = nameBuf;

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hProc) {
                // Wide APIs: ANSI variants mangle non-ASCII paths (e.g. C:\Users\Yiğit\...) into '?'
                // which made GetFileAttributes fail and flagged every such process as "deleted".
                wchar_t fullPathW[MAX_PATH]{};
                DWORD size = MAX_PATH;
                if (QueryFullProcessImageNameW(hProc, 0, fullPathW, &size)) {
                    char utf8[MAX_PATH * 4]{};
                    WideCharToMultiByte(CP_UTF8, 0, fullPathW, -1, utf8, sizeof(utf8), nullptr, nullptr);
                    rec.path = utf8;
                    DWORD attrs = GetFileAttributesW(fullPathW);
                    DWORD err = (attrs == INVALID_FILE_ATTRIBUTES) ? GetLastError() : 0;
                    if (attrs == INVALID_FILE_ATTRIBUTES && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)) {
                        rec.is_deleted_binary = true;
                    }
                }
                CloseHandle(hProc);
            }

            records.push_back(rec);
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);

#else
    DIR* procDir = opendir(NOESCAPE_XOR("/proc"));
    if (!procDir) return records;

    struct dirent* entry = nullptr;
    while ((entry = readdir(procDir)) != nullptr) {
        if (entry->d_type != DT_DIR) continue;

        char* endPtr = nullptr;
        long pid = std::strtol(entry->d_name, &endPtr, 10);
        if (pid <= 0 || *endPtr != '\0') continue;

        ProcessRecord rec;
        rec.pid = static_cast<uint32_t>(pid);

        // Read exe link
        std::string exeLinkPath = std::string("/proc/") + entry->d_name + "/exe";
        char linkBuf[1024]{};
        ssize_t linkLen = readlink(exeLinkPath.c_str(), linkBuf, sizeof(linkBuf) - 1);
        if (linkLen > 0) {
            linkBuf[linkLen] = '\0';
            rec.path = linkBuf;
            if (rec.path.find("(deleted)") != std::string::npos) {
                rec.is_deleted_binary = true;
            }
        }

        // Read comm
        std::string commPath = std::string("/proc/") + entry->d_name + "/comm";
        std::ifstream commFile(commPath);
        if (commFile.is_open()) {
            std::getline(commFile, rec.name);
        }

        // Read cmdline
        std::string cmdlinePath = std::string("/proc/") + entry->d_name + "/cmdline";
        std::ifstream cmdlineFile(cmdlinePath, std::ios::binary);
        if (cmdlineFile.is_open()) {
            std::string cmdContent((std::istreambuf_iterator<char>(cmdlineFile)),
                                    std::istreambuf_iterator<char>());
            for (size_t a = 0; a < cmdContent.size();) {
                size_t e = cmdContent.find('\0', a);
                if (e == std::string::npos) e = cmdContent.size();
                rec.argv.emplace_back(cmdContent, a, e - a);
                a = e + 1;
            }
            for (char& c : cmdContent) {
                if (c == '\0') c = ' ';
            }
            rec.cmdline = cmdContent;
        }

        // Read environ to check for suspicious LD_PRELOAD injection
        std::string envPath = std::string("/proc/") + entry->d_name + "/environ";
        std::ifstream envFile(envPath, std::ios::binary);
        if (envFile.is_open()) {
            std::string envContent((std::istreambuf_iterator<char>(envFile)),
                                   std::istreambuf_iterator<char>());
            size_t startPos = 0;
            while (startPos < envContent.size()) {
                size_t nullPos = envContent.find('\0', startPos);
                if (nullPos == std::string::npos) nullPos = envContent.size();
                std::string entryStr = envContent.substr(startPos, nullPos - startPos);
                startPos = nullPos + 1;

                if (entryStr.rfind("LD_PRELOAD=", 0) == 0 || entryStr.rfind("LD_AUDIT=", 0) == 0) {
                    std::string val = entryStr.substr(entryStr.find('=') + 1);
                    if (!val.empty()) {
                        std::string lowerVal = ToLower(val);
                        bool isSystemLib = (lowerVal.find("libextest.so") != std::string::npos ||
                                            lowerVal.find("libgamemode") != std::string::npos ||
                                            lowerVal.find("libmangohud") != std::string::npos ||
                                            lowerVal.find("libvkbasalt") != std::string::npos ||
                                            lowerVal.find("gameoverlayrenderer") != std::string::npos ||
                                            lowerVal.find("libeatmydata") != std::string::npos ||
                                            lowerVal.find("libfakeroot") != std::string::npos);
                        bool isSuspiciousLocation = (lowerVal.find("/dev/shm") != std::string::npos ||
                                                     lowerVal.find("/tmp") != std::string::npos ||
                                                     lowerVal.find("/var/tmp") != std::string::npos ||
                                                     lowerVal.find("cheat") != std::string::npos ||
                                                     lowerVal.find("inject") != std::string::npos ||
                                                     lowerVal.find("hook") != std::string::npos ||
                                                     lowerVal.find("aimbot") != std::string::npos ||
                                                     lowerVal.find("memhack") != std::string::npos);
                        if (!isSystemLib && isSuspiciousLocation) {
                            rec.has_injected_env = true;
                            break;
                        }
                    }
                }
            }
        }

        records.push_back(rec);
    }

    closedir(procDir);
#endif

    return records;
}

std::optional<core::DetectionEvent> ProcessAnalyzer::InspectExternalHandle(
    uint32_t owner_pid,
    const std::string& owner_name,
    const std::string& owner_path,
    uint32_t granted_access_mask
) {
    // Standard Windows process access flags:
    // PROCESS_CREATE_THREAD = 0x0002, PROCESS_VM_OPERATION = 0x0008,
    // PROCESS_VM_READ = 0x0010, PROCESS_VM_WRITE = 0x0020
    constexpr uint32_t kInvasiveMask = 0x0002u | 0x0008u | 0x0010u | 0x0020u;
    if ((granted_access_mask & kInvasiveMask) == 0) {
        return std::nullopt;
    }

    std::string lowerName = ToLower(owner_name);
    std::string lowerPath = ToLower(owner_path);

    // Allowlist legitimate game launchers (Prism Launcher, Steam, CurseForge, Modrinth, Epic, etc.)
    if (lowerName == "prismlauncher.exe" || lowerName == "prismlauncher" ||
        lowerName == "steam.exe" || lowerName == "curseforge.exe" ||
        lowerName == "modrinth-app.exe" || lowerName == "epicgameslauncher.exe" ||
        lowerName == "heroic.exe") {
        return std::nullopt;
    }

#if defined(_WIN32)
    // Allowlist parent process that legitimately spawned this game instance via CreateProcess()
    static DWORD s_parentPid = []() -> DWORD {
        DWORD selfPid = GetCurrentProcessId();
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe{};
            pe.dwSize = sizeof(pe);
            if (Process32First(hSnap, &pe)) {
                do {
                    if (pe.th32ProcessID == selfPid) {
                        CloseHandle(hSnap);
                        return pe.th32ParentProcessID;
                    }
                } while (Process32Next(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }
        return 0;
    }();
    if (s_parentPid != 0 && owner_pid == s_parentPid) {
        return std::nullopt;
    }
#endif

    // Allowlist core OS system services (csrss, svchost, lsass, MsMpEng, werfault, explorer, services, start, conhost) when located in Windows system directories
    bool inSystemDir = (lowerPath.find("\\windows\\system32\\") != std::string::npos ||
                        lowerPath.find("\\windows\\syswow64\\") != std::string::npos ||
                        lowerPath.find("\\windows\\") != std::string::npos ||
                        lowerPath.find("\\programdata\\microsoft\\windows defender\\") != std::string::npos);
    if (inSystemDir && (lowerName == "csrss.exe" || lowerName == "svchost.exe" ||
                        lowerName == "lsass.exe" || lowerName == "msmpeng.exe" ||
                        lowerName == "werfault.exe" || lowerName == "explorer.exe" ||
                        lowerName == "services.exe" || lowerName == "start.exe" ||
                        lowerName == "winedevice.exe" || lowerName == "conhost.exe" ||
                        lowerName == "smss.exe")) {
        return std::nullopt;
    }

    bool hasWriteOrThread = (granted_access_mask & (0x0002u | 0x0008u | 0x0020u)) != 0;
    core::DetectionEvent ev;
    ev.type = core::DetectionType::SUSPICIOUS_PROCESS_DETECTED;
    ev.severity = hasWriteOrThread ? core::Severity::CRITICAL : core::Severity::HIGH;
    ev.component = "ProcessAnalyzer::ExternalHandleAudit";
    std::ostringstream ss;
    ss << "External process PID " << owner_pid << " (" << owner_name << " -> " << owner_path
       << ") holds invasive handle to game process (GrantedAccess=0x" << std::hex << granted_access_mask << ")";
    ev.details = ss.str();
    ev.timestamp = core::DetectionEvent::NowMonotonicMs();
    ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
    ev.threat_score = hasWriteOrThread ? 95 : 80;
    return ev;
}

std::vector<ProcessRecord> ProcessAnalyzer::DetectExternalMemoryReaders() {
    std::vector<ProcessRecord> readers;

#if defined(_WIN32)
    using NtQuerySystemInformationFn = LONG(WINAPI*)(ULONG, PVOID, ULONG, PULONG);
    static NtQuerySystemInformationFn fnNtQuery = []() -> NtQuerySystemInformationFn {
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return nullptr;
        return reinterpret_cast<NtQuerySystemInformationFn>(GetProcAddress(hNtdll, "NtQuerySystemInformation"));
    }();
    if (!fnNtQuery) return readers;

    struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct SYSTEM_HANDLE_INFORMATION_EX {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
    };

    constexpr ULONG kSystemExtendedHandleInformation = 64;
    DWORD selfPid = GetCurrentProcessId();
    HANDLE hSelf = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, selfPid);

    constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004L);

    ULONG bufSize = 1024 * 1024;
    std::vector<uint8_t> buffer;
    LONG status = kStatusInfoLengthMismatch;
    while (status == kStatusInfoLengthMismatch && bufSize <= 32 * 1024 * 1024) {
        buffer.resize(bufSize);
        ULONG retLen = 0;
        status = fnNtQuery(kSystemExtendedHandleInformation, buffer.data(), bufSize, &retLen);
        if (status == kStatusInfoLengthMismatch) {
            bufSize = (retLen > bufSize) ? (retLen + 65536) : (bufSize * 2);
        }
    }
    if (status != 0 || buffer.size() < sizeof(SYSTEM_HANDLE_INFORMATION_EX)) {
        if (hSelf) CloseHandle(hSelf);
        return readers;
    }

    auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
    size_t maxEntries = (buffer.size() - offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles)) /
                        sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
    size_t count = std::min<size_t>(static_cast<size_t>(info->NumberOfHandles), maxEntries);

    // Identify our own kernel EPROCESS object pointer from our handle table
    PVOID selfEProcess = nullptr;
    USHORT processTypeIndex = 0;
    if (hSelf) {
        for (size_t i = 0; i < count; ++i) {
            const auto& h = info->Handles[i];
            if (static_cast<DWORD>(h.UniqueProcessId) == selfPid &&
                h.HandleValue == reinterpret_cast<ULONG_PTR>(hSelf)) {
                selfEProcess = h.Object;
                processTypeIndex = h.ObjectTypeIndex;
                break;
            }
        }
        CloseHandle(hSelf);
    }

    constexpr ULONG kInvasiveAccess = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;
    for (size_t i = 0; i < count; ++i) {
        const auto& h = info->Handles[i];
        DWORD ownerPid = static_cast<DWORD>(h.UniqueProcessId);
        if (ownerPid <= 4 || ownerPid == selfPid) continue;
        if ((h.GrantedAccess & kInvasiveAccess) == 0) continue;

        // Filter: only examine handles that actually target a Process object (and our process specifically when EPROCESS is known)
        if (selfEProcess != nullptr) {
            if (h.Object != selfEProcess) continue;
        } else if (processTypeIndex != 0) {
            if (h.ObjectTypeIndex != processTypeIndex) continue;
        } else {
            continue;
        }

        HANDLE hOwner = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ownerPid);
        if (!hOwner) {
            // Elevated or DACL-restricted external cheat process: OpenProcess fails with ERROR_ACCESS_DENIED.
            // When h.Object == selfEProcess, we verify with 100% certainty that this external handle targets our process!
            if (selfEProcess != nullptr && h.Object == selfEProcess) {
                std::string baseName = "ElevatedProcess_" + std::to_string(ownerPid);
                std::string fullPath = "";
                HANDLE hQuery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ownerPid);
                if (hQuery) {
                    char pathBuf[MAX_PATH * 2]{};
                    DWORD pathLen = sizeof(pathBuf);
                    if (QueryFullProcessImageNameA(hQuery, 0, pathBuf, &pathLen)) {
                        fullPath = pathBuf;
                        baseName = core::BaseName(fullPath);
                    }
                    CloseHandle(hQuery);
                }
                if (InspectExternalHandle(ownerPid, baseName, fullPath, h.GrantedAccess).has_value()) {
                    ProcessRecord rec;
                    rec.pid = ownerPid;
                    rec.name = baseName;
                    rec.path = fullPath;
                    rec.granted_access_mask = h.GrantedAccess;
                    readers.push_back(std::move(rec));
                }
            }
            continue;
        }

        HANDLE hDup = nullptr;
        if (DuplicateHandle(hOwner, reinterpret_cast<HANDLE>(h.HandleValue), GetCurrentProcess(),
                            &hDup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && hDup) {
            if (GetProcessId(hDup) == selfPid) {
                char pathBuf[MAX_PATH * 2]{};
                DWORD pathLen = sizeof(pathBuf);
                QueryFullProcessImageNameA(hOwner, 0, pathBuf, &pathLen);
                std::string fullPath = pathBuf;
                std::string baseName = core::BaseName(fullPath);
                if (InspectExternalHandle(ownerPid, baseName, fullPath, h.GrantedAccess).has_value()) {
                    ProcessRecord rec;
                    rec.pid = ownerPid;
                    rec.name = baseName;
                    rec.path = fullPath;
                    rec.granted_access_mask = h.GrantedAccess;
                    readers.push_back(std::move(rec));
                }
            }
            CloseHandle(hDup);
        }
        CloseHandle(hOwner);
    }
#else
    pid_t selfPid = getpid();
    std::string selfPidStr = std::to_string(selfPid);
    std::string targetMem = "/proc/" + selfPidStr + "/mem";
    std::string targetPagemap = "/proc/" + selfPidStr + "/pagemap";
    std::string targetMapFilesPrefix = "/proc/" + selfPidStr + "/map_files/";

    DIR* procDir = opendir(NOESCAPE_XOR("/proc"));
    if (!procDir) return readers;

    struct dirent* entry = nullptr;
    while ((entry = readdir(procDir)) != nullptr) {
        if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) continue;
        char* endPtr = nullptr;
        long pid = std::strtol(entry->d_name, &endPtr, 10);
        if (pid <= 0 || *endPtr != '\0' || static_cast<pid_t>(pid) == selfPid) continue;

        std::string fdDirPath = std::string("/proc/") + entry->d_name + "/fd";
        DIR* fdDir = opendir(fdDirPath.c_str());
        if (!fdDir) continue;

        bool matched = false;
        struct dirent* fdEntry = nullptr;
        while ((fdEntry = readdir(fdDir)) != nullptr) {
            if (fdEntry->d_name[0] == '.') continue;
            std::string fdLink = fdDirPath + "/" + fdEntry->d_name;
            char linkBuf[512]{};
            ssize_t len = readlink(fdLink.c_str(), linkBuf, sizeof(linkBuf) - 1);
            if (len > 0) {
                linkBuf[len] = '\0';
                std::string target(linkBuf);
                if (target == targetMem || target == targetPagemap ||
                    target.rfind(targetMapFilesPrefix, 0) == 0) {
                    matched = true;
                    break;
                }
            }
        }
        closedir(fdDir);

        if (matched) {
            ProcessRecord rec;
            rec.pid = static_cast<uint32_t>(pid);
            rec.granted_access_mask = 0x0010u | 0x0020u;
            std::string commPath = std::string("/proc/") + entry->d_name + "/comm";
            std::ifstream commFile(commPath);
            if (commFile.is_open()) std::getline(commFile, rec.name);

            std::string exeLink = std::string("/proc/") + entry->d_name + "/exe";
            char exeBuf[512]{};
            ssize_t exeLen = readlink(exeLink.c_str(), exeBuf, sizeof(exeBuf) - 1);
            if (exeLen > 0) {
                exeBuf[exeLen] = '\0';
                rec.path = exeBuf;
            }
            readers.push_back(rec);
        }
    }
    closedir(procDir);
#endif

    return readers;
}

std::vector<core::DetectionEvent> ProcessAnalyzer::AuditProcesses(
    const std::vector<std::string>& blacklist,
    const std::vector<std::string>& cmdline_blacklist
) {
    std::vector<core::DetectionEvent> events;

    // Check self environment tampering
    if (CheckCurrentProcessEnvironment()) {
        core::DetectionEvent ev;
        ev.type = core::DetectionType::ENVIRONMENT_TAMPERING;
        ev.severity = core::Severity::MEDIUM;
        ev.component = "ProcessAnalyzer::EnvironmentAudit";
        ev.details = "Security anomaly / instrumentation: dynamic linker or debugger environment variable present (LD_PRELOAD / LD_AUDIT / ATTACH_DEBUGGER)";
        ev.timestamp = core::DetectionEvent::NowMonotonicMs();
        ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
        ev.threat_score = 35;
        events.push_back(ev);
    }

    auto processes = EnumerateProcesses();
    for (const auto& proc : processes) {
        std::string lowerName = ToLower(proc.name);
        std::string lowerPath = ToLower(proc.path);
        std::string lowerCmd = ToLower(proc.cmdline);

        // 1. Blacklisted process name or path
        for (const auto& bl : blacklist) {
            std::string lowerBl = ToLower(bl);
            if (!lowerBl.empty() &&
                (core::NameMatchesEntry(lowerName, lowerBl) ||
                 core::NameMatchesEntry(core::BaseName(lowerPath), lowerBl))) {
                core::DetectionEvent ev;
                ev.type = core::DetectionType::SUSPICIOUS_PROCESS_DETECTED;
                ev.severity = core::Severity::HIGH;
                ev.component = "ProcessAnalyzer::ProcessBlacklist";
                ev.details = "Blacklisted process signature active: PID " + std::to_string(proc.pid) +
                             " (" + proc.name + " -> " + proc.path + ")";
                ev.timestamp = core::DetectionEvent::NowMonotonicMs();
                ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
                ev.threat_score = 80;
                events.push_back(ev);
                break;
            }
        }

        // 2. Suspicious command-line parameters
        for (const auto& cmdBl : cmdline_blacklist) {
            std::string lowerCmdBl = ToLower(cmdBl);
            if (!lowerCmdBl.empty() && lowerCmd.find(lowerCmdBl) != std::string::npos) {
                // Ignore legitimate preload of NoEscape itself or harmless Linux gaming utilities
                if (lowerCmdBl.find("ld_preload") != std::string::npos &&
                    (lowerCmd.find("noescape") != std::string::npos ||
                     lowerCmd.find("libmangohud") != std::string::npos ||
                     lowerCmd.find("libgamemode") != std::string::npos ||
                     lowerCmd.find("libvkbasalt") != std::string::npos)) {
                    continue;
                }

                core::DetectionEvent ev;
                ev.type = core::DetectionType::SUSPICIOUS_PROCESS_DETECTED;
                ev.severity = core::Severity::MEDIUM;
                ev.component = "ProcessAnalyzer::CmdlineInspection";
                ev.details = "Suspicious commandline injection argument found in PID " +
                             std::to_string(proc.pid) + ": matched '" + cmdBl + "'";
                ev.timestamp = core::DetectionEvent::NowMonotonicMs();
                ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
                ev.threat_score = 40;
                events.push_back(ev);
                break;
            }
        }

        // 3. Executed binary deleted from disk (Anti-Forensics trick)
        // A binary deleted by a package upgrade (or runc/Chrome re-exec via memfd) is routine; only
        // executables running from volatile locations are a meaningful anti-forensics signal.
        const bool volatileExe = lowerPath.rfind("/dev/shm", 0) == 0 || lowerPath.rfind("/tmp", 0) == 0 ||
                                 lowerPath.rfind("/var/tmp", 0) == 0 || lowerPath.rfind("/memfd:", 0) == 0 ||
                                 lowerPath.find("\\temp\\") != std::string::npos;
        const bool benignExe = lowerPath.find("runc") != std::string::npos ||
                               lowerPath.find("memfd:libffi") != std::string::npos ||
                               lowerPath.find("memfd:chrome") != std::string::npos ||
                               lowerPath.find("memfd:snapd") != std::string::npos ||
                               lowerPath.find("memfd:sbx") != std::string::npos;
        if (proc.is_deleted_binary && volatileExe && !benignExe) {
            core::DetectionEvent ev;
            ev.type = core::DetectionType::FORENSICS_ARTIFACT_DETECTED;
            ev.severity = core::Severity::HIGH;
            ev.component = "ProcessAnalyzer::AntiForensics";
            ev.details = "Process executing unlinked memory-ghosted/deleted executable: PID " +
                         std::to_string(proc.pid) + " (" + proc.path + ")";
            ev.timestamp = core::DetectionEvent::NowMonotonicMs();
            ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
            ev.threat_score = 50;
            events.push_back(ev);
        }

        // 4. Injected environment variables (ignore standard whitelisted platforms)
        if (proc.has_injected_env) {
            if (lowerName.find("steam") == std::string::npos &&
                lowerName.find("discord") == std::string::npos &&
                lowerPath.find("steam") == std::string::npos &&
                lowerPath.find("discord") == std::string::npos) {
                core::DetectionEvent ev;
                ev.type = core::DetectionType::ENVIRONMENT_TAMPERING;
                ev.severity = core::Severity::HIGH;
                ev.component = "ProcessAnalyzer::EnvironmentInjection";
                ev.details = "Process spawned with dangerous injection environment (LD_PRELOAD): PID " +
                             std::to_string(proc.pid) + " (" + proc.name + ")";
                ev.timestamp = core::DetectionEvent::NowMonotonicMs();
                ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
                ev.threat_score = 70;
                events.push_back(ev);
            }
        }
    }

    // 5. External processes holding open file descriptors to our /proc/<self>/mem or /proc/<self>/pagemap
    auto extReaders = DetectExternalMemoryReaders();
    for (const auto& reader : extReaders) {
        core::DetectionEvent ev;
        ev.type = core::DetectionType::SUSPICIOUS_PROCESS_DETECTED;
        ev.severity = core::Severity::CRITICAL;
        ev.component = "ProcessAnalyzer::ExternalHandleAudit";
        ev.details = "External process holding open handle to protected game memory (/proc/self/mem): PID " +
                     std::to_string(reader.pid) + " (" + reader.name + " -> " + reader.path + ")";
        ev.timestamp = core::DetectionEvent::NowMonotonicMs();
        ev.timestamp_utc_ms = core::DetectionEvent::NowUtcMs();
        ev.threat_score = 95;
        events.push_back(ev);
    }

    return events;
}

} // namespace noescape::forensics
