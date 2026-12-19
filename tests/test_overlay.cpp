#include "tests/test_framework.hpp"
#include "noescape/overlay/overlay_detector.hpp"
#include <cstring>

#include <string>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

using namespace noescape;
using namespace noescape::overlay;

TEST(Overlay, ViewportGeometry) {
    ViewportRect r1{0, 0, 1920, 1080};
    ViewportRect r2{5, 5, 1915, 1075};
    ViewportRect r3{200, 200, 800, 600};

    ASSERT_TRUE(r1.Overlaps(r2, 10));
    ASSERT_FALSE(r1.Overlaps(r3, 10));
}

TEST(Overlay, WindowDetectionLayeredTopmost) {
    auto& detector = OverlayDetector::Instance();
    detector.ClearMockWindows();
    detector.SetGameViewport(0, 0, 1920, 1080);

    // 1. Normal game child or background window (clean)
    OverlayWindowInfo cleanWin;
    cleanWin.title = "Game Chat Window";
    cleanWin.class_name = "GameUI";
    cleanWin.pid = 12345;
    cleanWin.handle = 0x1000;
    cleanWin.rect = {100, 100, 400, 300};
    cleanWin.is_layered = false;
    cleanWin.is_transparent = false;
    cleanWin.is_topmost = false;
    detector.AddMockWindow(cleanWin);

    auto alertsClean = detector.DetectSuspiciousWindows();
    ASSERT_EQ(alertsClean.size(), 0);

    // 2. Suspicious ESP overlay: Topmost + Layered + Transparent matching game viewport
    OverlayWindowInfo cheatOverlay;
    cheatOverlay.title = "Overlay Window";
    cheatOverlay.class_name = "TransparentOverlay";
    cheatOverlay.pid = 99999;
    cheatOverlay.handle = 0x2000;
    cheatOverlay.rect = {0, 0, 1920, 1080};
    cheatOverlay.is_layered = true;
    cheatOverlay.is_transparent = true;
    cheatOverlay.is_topmost = true;
    detector.AddMockWindow(cheatOverlay);

    auto alertsOverlay = detector.DetectSuspiciousWindows();
    ASSERT_EQ(alertsOverlay.size(), 1);
    ASSERT_EQ(alertsOverlay[0].type, core::DetectionType::OVERLAY_HIJACK_DETECTED);
    ASSERT_EQ(alertsOverlay[0].severity, core::Severity::HIGH);

    // 3. Suspicious Window with ImGui / ESP title
    OverlayWindowInfo imguiOverlay;
    imguiOverlay.title = "Dear ImGui ESP Overlay v1.2";
    imguiOverlay.class_name = "ImGuiWindow";
    imguiOverlay.pid = 88888;
    imguiOverlay.handle = 0x3000;
    imguiOverlay.rect = {200, 200, 500, 400};
    imguiOverlay.is_layered = false;
    imguiOverlay.is_transparent = false;
    imguiOverlay.is_topmost = true;
    detector.AddMockWindow(imguiOverlay);

    auto alertsAll = detector.DetectSuspiciousWindows();
    ASSERT_EQ(alertsAll.size(), 2);

    detector.ClearMockWindows();
}

static void LegitimateSwapchainStub() {
    volatile int x = 42;
    (void)x;
}

TEST(Overlay, SwapchainPointerInspectionValidRoutine) {
    auto& detector = OverlayDetector::Instance();

    // Valid routine residing in text section of loaded binary
    void* validFn = reinterpret_cast<void*>(&LegitimateSwapchainStub);
    auto ev = detector.InspectRenderingPointer("LegitimateSwapchainStub", validFn);
    ASSERT_FALSE(ev.has_value());
}

TEST(Overlay, SwapchainPointerInspectionUnbackedAddress) {
    auto& detector = OverlayDetector::Instance();

    // Allocate memory on heap / anonymous memory (not backed by executable file module)
    uint8_t dummyCode[16] = {0x90, 0x90, 0xC3};
    void* fakeSwapchainFn = reinterpret_cast<void*>(dummyCode);

    auto ev = detector.InspectRenderingPointer("FakeIDXGISwapChain_Present", fakeSwapchainFn);
    ASSERT_TRUE(ev.has_value());
    ASSERT_EQ(ev->type, core::DetectionType::RENDERING_HOOK_DETECTED);
    ASSERT_EQ(ev->severity, core::Severity::CRITICAL);
}

TEST(Overlay, SwapchainInlineHookDetection) {
#if !defined(_WIN32)
    auto& detector = OverlayDetector::Instance();
    // Create an executable page with an inline hook stub (e.g. 0xE9 JMP rel32)
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) pageSize = 4096;

    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ASSERT_TRUE(page != MAP_FAILED);

    uint8_t* code = static_cast<uint8_t*>(page);
    code[0] = 0xE9; // JMP rel32
    int32_t rel = 0x1234;
    std::memcpy(code + 1, &rel, sizeof(rel));

    auto ev = detector.InspectRenderingPointer("Hooked_Present", page);
    ASSERT_TRUE(ev.has_value());
    ASSERT_EQ(ev->type, core::DetectionType::RENDERING_HOOK_DETECTED);

    munmap(page, pageSize);
#endif
}

TEST(Overlay, DynamicSwapchainVTableInspection) {
    auto& detector = OverlayDetector::Instance();
    detector.ClearRegisteredVTables();

    void* dummyVtable[4];
    dummyVtable[0] = reinterpret_cast<void*>(&LegitimateSwapchainStub);
    dummyVtable[1] = reinterpret_cast<void*>(&LegitimateSwapchainStub);
    // Vtable entry 2: hooked/unbacked address
    uint8_t fakeTrampoline[8] = {0x90, 0xC3};
    dummyVtable[2] = reinterpret_cast<void*>(fakeTrampoline);
    dummyVtable[3] = nullptr;

    detector.RegisterSwapchainVTable(dummyVtable, 4);

    auto events = detector.AuditSwapchainHooks();
    ASSERT_GT(events.size(), 0);
    ASSERT_EQ(events[0].type, core::DetectionType::RENDERING_HOOK_DETECTED);

    detector.ClearRegisteredVTables();
}

namespace {

// One page the test can make unreadable (as an unloaded module's vtable would be).
struct ProtectablePage {
    void* base{nullptr};
    size_t size{0};

    ProtectablePage() {
#if defined(_WIN32)
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        size = si.dwPageSize;
        base = VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
        long pageSize = sysconf(_SC_PAGESIZE);
        size = pageSize > 0 ? static_cast<size_t>(pageSize) : 4096;
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        base = (p == MAP_FAILED) ? nullptr : p;
#endif
    }
    ~ProtectablePage() {
        if (!base) return;
#if defined(_WIN32)
        VirtualFree(base, 0, MEM_RELEASE);
#else
        munmap(base, size);
#endif
    }
    bool SetReadable(bool readable) {
#if defined(_WIN32)
        DWORD old = 0;
        return VirtualProtect(base, size, readable ? PAGE_READWRITE : PAGE_NOACCESS, &old) != 0;
#else
        return mprotect(base, size, readable ? (PROT_READ | PROT_WRITE) : PROT_NONE) == 0;
#endif
    }
};

bool HasVTableEvent(const std::vector<core::DetectionEvent>& events) {
    for (const auto& ev : events) {
        if (ev.details.find("VTable[") != std::string::npos) return true;
    }
    return false;
}

} // namespace

TEST(Overlay, UnreadableRegisteredVTableIsDroppedNotDereferenced) {
    // Regression: the swapchain vtable registered at Initialize() pointed into dxgi.dll,
    // which was unloaded right after, and the next audit faulted reading it.
    auto& detector = OverlayDetector::Instance();
    detector.ClearRegisteredVTables();

    ProtectablePage page;
    ASSERT_TRUE(page.base != nullptr);

    uint8_t fakeTrampoline[8] = {0x90, 0xC3};
    void** vtable = static_cast<void**>(page.base);
    vtable[0] = reinterpret_cast<void*>(&LegitimateSwapchainStub);
    vtable[1] = reinterpret_cast<void*>(fakeTrampoline); // would be reported if inspected
    detector.RegisterSwapchainVTable(vtable, 2);
    ASSERT_EQ(detector.RegisteredVTableCount(), 1u);

    ASSERT_TRUE(page.SetReadable(false));
    auto events = detector.AuditSwapchainHooks(); // must not fault
    ASSERT_FALSE(HasVTableEvent(events));
    ASSERT_EQ(detector.RegisteredVTableCount(), 0u);

    // Memory that comes back at that address is not the old vtable: it stays dropped.
    ASSERT_TRUE(page.SetReadable(true));
    ASSERT_FALSE(HasVTableEvent(detector.AuditSwapchainHooks()));

    detector.ClearRegisteredVTables();
}

TEST(Overlay, RegisteringSameVTableTwiceKeepsOneEntry) {
    auto& detector = OverlayDetector::Instance();
    detector.ClearRegisteredVTables();

    void* vtable[2] = {reinterpret_cast<void*>(&LegitimateSwapchainStub),
                       reinterpret_cast<void*>(&LegitimateSwapchainStub)};
    detector.RegisterSwapchainVTable(vtable, 2);
    detector.RegisterSwapchainVTable(vtable, 2);
    ASSERT_EQ(detector.RegisteredVTableCount(), 1u);

    detector.ClearRegisteredVTables();
}

TEST(Overlay, SwapchainFingerprintStaysMappedAcrossAudits) {
    // On Windows with a working D3D11 (hardware or WARP) this registers the real
    // IDXGISwapChain vtable and releases the temporary device and DLL references. The
    // vtable must stay mapped and registered across audits; elsewhere it registers nothing.
    auto& detector = OverlayDetector::Instance();
    detector.ClearRegisteredVTables();

    // The return value depends on the host having a window station and D3D (false under
    // a headless Wine, for example); the invariants below hold either way.
    detector.InitializeSwapchainFingerprint();
    const size_t registered = detector.RegisteredVTableCount();
    detector.InitializeSwapchainFingerprint(); // engine re-initialisation
    ASSERT_EQ(detector.RegisteredVTableCount(), registered);

    detector.AuditSwapchainHooks();
    detector.AuditSwapchainHooks();
    ASSERT_EQ(detector.RegisteredVTableCount(), registered);

    detector.ClearRegisteredVTables();
}

TEST(Overlay, ViewportContainmentAndMultiMonitor) {
    auto& detector = OverlayDetector::Instance();
    detector.ClearMockWindows();
    detector.SetGameViewport(0, 0, 1920, 1080);

    // 1. Multi-monitor fullscreen overlay completely enclosing game viewport
    OverlayWindowInfo enclosingOverlay;
    enclosingOverlay.title = "Multi-Monitor Transparent Canvas";
    enclosingOverlay.class_name = "MultiMonOverlay";
    enclosingOverlay.pid = 91919;
    enclosingOverlay.handle = 0x5000;
    enclosingOverlay.rect = {-1920, 0, 3840, 1080}; // Spans left monitor across main monitor
    enclosingOverlay.is_layered = true;
    enclosingOverlay.is_transparent = true;
    enclosingOverlay.is_topmost = true;
    detector.AddMockWindow(enclosingOverlay);

    // 2. Non-overlapping window placed entirely on the secondary screen
    OverlayWindowInfo otherMonitorWin;
    otherMonitorWin.title = "Secondary Screen Utility Window";
    otherMonitorWin.class_name = "CleanApp";
    otherMonitorWin.pid = 92929;
    otherMonitorWin.handle = 0x6000;
    otherMonitorWin.rect = {-1920, 0, 1920, 1080};
    otherMonitorWin.is_layered = true;
    otherMonitorWin.is_transparent = true;
    otherMonitorWin.is_topmost = true;
    detector.AddMockWindow(otherMonitorWin);

    auto alerts = detector.DetectSuspiciousWindows();
    // Only the enclosing overlay covering the game viewport should trigger
    ASSERT_EQ(alerts.size(), 1);
    ASSERT_EQ(alerts[0].type, core::DetectionType::OVERLAY_HIJACK_DETECTED);

    detector.ClearMockWindows();
}

TEST(Overlay, SwapchainPointerInspectionInvalidAddressSafe) {
    auto& detector = OverlayDetector::Instance();

    // Passing an address below 0x10000: safely handled without crash
    void* lowAddr = reinterpret_cast<void*>(0x1000);
    auto evLow = detector.InspectRenderingPointer("LowAddrRoutine", lowAddr);
    ASSERT_FALSE(evLow.has_value());

    // Passing unbacked / unmapped address: safely detects unbacked trampoline without SIGSEGV
    void* unbacked = reinterpret_cast<void*>(0x7FFFF0001000ULL);
    auto evUnbacked = detector.InspectRenderingPointer("UnbackedRoutine", unbacked);
    ASSERT_TRUE(evUnbacked.has_value());
    ASSERT_EQ(evUnbacked->type, core::DetectionType::RENDERING_HOOK_DETECTED);
}

TEST(Overlay, SwapchainPointerInspectionDataSectionNonExecutable) {
    auto& detector = OverlayDetector::Instance();

    // Static buffer residing in non-executable data section
    static const char s_dummyData[] = "NonExecutableDataSectionBuffer";
    void* dataPtr = const_cast<void*>(static_cast<const void*>(s_dummyData));

    auto ev = detector.InspectRenderingPointer("DataSectionVTableEntry", dataPtr);
    ASSERT_TRUE(ev.has_value());
    ASSERT_EQ(ev->type, core::DetectionType::RENDERING_HOOK_DETECTED);
}
