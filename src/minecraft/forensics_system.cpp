#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>

#include "noescape/minecraft/forensics.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include <softpub.h>
#include <winevt.h>
#include <winioctl.h>
#endif

namespace noescape::minecraft {

namespace fs = std::filesystem;

namespace {

int64_t ToEpoch(fs::file_time_type t) {
    using namespace std::chrono;
    auto sys = time_point_cast<system_clock::duration>(t - fs::file_time_type::clock::now() + system_clock::now());
    return duration_cast<seconds>(sys.time_since_epoch()).count();
}

#if defined(_WIN32)

std::wstring Wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

bool OpenKey(const std::string& key, HKEY& out) {
    size_t sep = key.find('\\');
    std::string root = key.substr(0, sep);
    HKEY h = root == "HKLM" ? HKEY_LOCAL_MACHINE : root == "HKCU" ? HKEY_CURRENT_USER : nullptr;
    if (!h) return false;
    std::wstring sub = sep == std::string::npos ? L"" : Wide(key.substr(sep + 1));
    return RegOpenKeyExW(h, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &out) == ERROR_SUCCESS;
}

bool IsSigned(const std::wstring& path) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;  // never reach the network from a scan
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st = WinVerifyTrust(nullptr, &policy, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &wd);
    return st == 0;
}

std::string XmlData(const std::string& xml, const std::string& name) {
    std::string pat = "<Data Name='" + name + "'>";
    size_t p = xml.find(pat);
    if (p == std::string::npos) return {};
    p += pat.size();
    size_t e = xml.find('<', p);
    return xml.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

#endif

class SystemProvider final : public ForensicsProvider {
public:
    bool IsWindows() const override {
#if defined(_WIN32)
        return true;
#else
        return false;
#endif
    }

    int64_t NowEpoch() const override { return static_cast<int64_t>(std::time(nullptr)); }

    std::optional<ServiceState> Service(const std::string& name) const override {
#if defined(_WIN32)
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return std::nullopt;
        std::optional<ServiceState> r;
        SC_HANDLE svc = OpenServiceW(scm, Wide(name).c_str(), SERVICE_QUERY_STATUS);
        if (!svc) {
            if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) r = ServiceState::Missing;
        } else {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD need = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &need))
                r = ssp.dwCurrentState == SERVICE_RUNNING ? ServiceState::Running : ServiceState::Stopped;
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        return r;
#else
        (void)name;
        return std::nullopt;
#endif
    }

    std::optional<std::vector<EventInfo>> Events(const std::string& channel, uint32_t eventId, uint32_t withinDays) const override {
#if defined(_WIN32)
        std::wstring query = L"*[System[(EventID=" + std::to_wstring(eventId) + L") and TimeCreated[timediff(@SystemTime) <= " +
                             std::to_wstring(static_cast<unsigned long long>(withinDays) * 86400000ull) + L"]]]";
        EVT_HANDLE q = EvtQuery(nullptr, Wide(channel).c_str(), query.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection);
        if (!q) return std::nullopt;
        std::vector<EventInfo> out;
        EVT_HANDLE ev[16];
        DWORD got = 0;
        while (out.size() < 200 && EvtNext(q, 16, ev, 2000, 0, &got)) {
            for (DWORD i = 0; i < got; ++i) {
                DWORD used = 0, props = 0;
                EvtRender(nullptr, ev[i], EvtRenderEventXml, 0, nullptr, &used, &props);
                if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > 0 && used < (1u << 20)) {
                    std::wstring xml(used / sizeof(wchar_t) + 1, L'\0');
                    if (EvtRender(nullptr, ev[i], EvtRenderEventXml, used, xml.data(), &used, &props))
                        out.push_back({XmlData(Narrow(xml.c_str()), "ProcessName")});
                    else out.push_back({});
                } else out.push_back({});
                EvtClose(ev[i]);
            }
        }
        DWORD err = GetLastError();
        EvtClose(q);
        if (err != ERROR_NO_MORE_ITEMS && out.empty() && err != ERROR_SUCCESS) return std::nullopt;
        return out;
#else
        (void)channel; (void)eventId; (void)withinDays;
        return std::nullopt;
#endif
    }

    std::optional<std::vector<RegValue>> RegistryValues(const std::string& key) const override {
#if defined(_WIN32)
        HKEY h;
        if (!OpenKey(key, h)) return std::nullopt;
        std::vector<RegValue> out;
        DWORD maxName = 0, maxData = 0;
        RegQueryInfoKeyW(h, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxName, &maxData, nullptr, nullptr);
        for (DWORD i = 0; out.size() < 5000; ++i) {
            std::wstring name(maxName + 2, L'\0');
            std::vector<uint8_t> data(maxData + 2);
            DWORD nl = static_cast<DWORD>(name.size()), dl = static_cast<DWORD>(data.size()), type = 0;
            LONG r = RegEnumValueW(h, i, name.data(), &nl, nullptr, &type, data.data(), &dl);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS) continue;
            data.resize(dl);
            out.push_back({Narrow(std::wstring(name.c_str(), nl)), std::move(data)});
        }
        RegCloseKey(h);
        return out;
#else
        (void)key;
        return std::nullopt;
#endif
    }

    std::optional<std::vector<std::string>> RegistrySubkeys(const std::string& key) const override {
#if defined(_WIN32)
        HKEY h;
        if (!OpenKey(key, h)) return std::nullopt;
        std::vector<std::string> out;
        for (DWORD i = 0; out.size() < 5000; ++i) {
            wchar_t name[256];
            DWORD nl = 256;
            LONG r = RegEnumKeyExW(h, i, name, &nl, nullptr, nullptr, nullptr, nullptr);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r == ERROR_SUCCESS) out.push_back(Narrow(std::wstring(name, nl)));
        }
        RegCloseKey(h);
        return out;
#else
        (void)key;
        return std::nullopt;
#endif
    }

    std::optional<std::vector<FileEntry>> ListDir(const std::string& path) const override {
        std::error_code ec;
        fs::directory_iterator it(fs::path(path), fs::directory_options::skip_permission_denied, ec);
        if (ec) return std::nullopt;
        std::vector<FileEntry> out;
        for (const auto& e : it) {
            if (out.size() >= 20000) break;
            FileEntry f;
            f.name = e.path().filename().string();
            f.isDir = e.is_directory(ec);
            if (!f.isDir) {
                f.size = e.file_size(ec);
                auto t = e.last_write_time(ec);
                if (!ec) f.mtime = ToEpoch(t);
            }
            out.push_back(std::move(f));
        }
        return out;
    }

    std::optional<std::string> ReadFile(const std::string& path, size_t maxBytes) const override {
        std::ifstream f(fs::path(path), std::ios::binary);
        if (!f) return std::nullopt;
        std::string s(maxBytes, '\0');
        f.read(s.data(), static_cast<std::streamsize>(maxBytes));
        s.resize(static_cast<size_t>(f.gcount()));
        return s;
    }

    std::optional<std::vector<std::string>> LoadedDrivers() const override {
#if defined(_WIN32)
        LPVOID bases[2048];
        DWORD need = 0;
        if (!EnumDeviceDrivers(bases, sizeof(bases), &need)) return std::nullopt;
        std::vector<std::string> out;
        for (DWORD i = 0; i < need / sizeof(LPVOID) && i < 2048; ++i) {
            wchar_t name[MAX_PATH];
            if (GetDeviceDriverBaseNameW(bases[i], name, MAX_PATH)) out.push_back(Narrow(name));
        }
        return out;
#else
        return std::nullopt;
#endif
    }

    std::optional<int64_t> UsnJournalCreated(const std::string& drive) const override {
#if defined(_WIN32)
        std::wstring dev = L"\\\\.\\" + Wide(drive);
        HANDLE h = CreateFileW(dev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::nullopt;
        #if defined(__MINGW32__)
        USN_JOURNAL_DATA jd{};
#else
        USN_JOURNAL_DATA_V0 jd{};
#endif
        DWORD got = 0;
        BOOL ok = DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &got, nullptr);
        CloseHandle(h);
        if (!ok) return std::nullopt;
        // UsnJournalID is the journal's creation time as a FILETIME
        return static_cast<int64_t>(jd.UsnJournalID / 10000000ull) - 11644473600ll;
#else
        (void)drive;
        return std::nullopt;
#endif
    }

    std::optional<std::vector<ModuleInfo>> ProcessModules(uint32_t pid) const override {
#if defined(_WIN32)
        HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!p) return std::nullopt;
        HMODULE mods[1024];
        DWORD need = 0;
        std::optional<std::vector<ModuleInfo>> out;
        if (EnumProcessModulesEx(p, mods, sizeof(mods), &need, LIST_MODULES_ALL)) {
            out.emplace();
            for (DWORD i = 0; i < need / sizeof(HMODULE) && i < 1024; ++i) {
                wchar_t path[MAX_PATH];
                if (!GetModuleFileNameExW(p, mods[i], path, MAX_PATH)) continue;
                std::wstring wp(path);
                size_t sl = wp.find_last_of(L"\\/");
                out->push_back({Narrow(sl == std::wstring::npos ? wp : wp.substr(sl + 1)), IsSigned(wp)});
            }
        }
        CloseHandle(p);
        return out;
#else
        (void)pid;
        return std::nullopt;
#endif
    }
};

}  // namespace

std::unique_ptr<ForensicsProvider> CreateSystemForensicsProvider() { return std::make_unique<SystemProvider>(); }

}  // namespace noescape::minecraft
