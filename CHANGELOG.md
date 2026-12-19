# NoEscapeAC — Changelog & Release History

All notable technical changes to the NoEscape Anti-Cheat system are documented in this file.

## [Unreleased]

### Added — Minecraft (Folia 1.21.11) client-side integration
- **Craftlime v3 signature engine in C++ (`src/minecraft/signature_matcher.cpp`)** with the 1476-record catalog (`data/minecraft/`); replays all 1602 reference golden vectors identically.
- **Jar inspector** (own inflate/zip/class constant-pool parser, nested jars scored in isolation, zip-bomb limits, agent manifests, mixin/mod metadata) and **session monitor** (launch arguments with `--accessToken` discarded, `-javaagent` targets, mods folder, other processes; cached by path/size/mtime; coverage gaps reported instead of "clean").
- **JVMTI agent** (`libnoescape_jvmti`, `-agentpath`): scores every class the JVM loads, flags post-startup redefinition, writes JSONL; smoke-tested in a real JVM (`tools/jvmti_smoke.sh`, run in CI on Linux).
- **Report protocol** (`MINECRAFT_PROTOCOL.md`): signed `POST /minecraft/report` with player identity, sequence numbers, confidence and corroboration (`ban_recommended` only when two independent sources agree), reference server support, SDK calls `NoEscape_EnableMinecraft` / `NoEscape_ReportExternalDetection`. The server plugin makes the ban decision; no server-side checks.
- **Windows forensic checks** (`forensics.cpp`, `forensics_system.cpp`): services, event-log clearing, Defender exclusions, Prefetch/PCA/BAM execution traces matched against the catalog, loaded vulnerable drivers, USB VID history, USN journal reset, unsigned `javaw` modules, launcher profile JVM arguments, mods that disappeared since the last session. Evaluated through a `ForensicsProvider` (tested with a scripted machine on Linux; the real provider runs on the Windows CI runner). Unreadable sources are coverage gaps, never "clean"; Amcache/ShimCache/Recycle Bin/`fabric_processed_orphans` are reported as not implemented.
- New `DetectionType` values `MINECRAFT_*`; `ProcessRecord::argv` (exact arguments on Linux).

### Fixed
- **Standalone auto-init enforced on a single signal (`auto_init.cpp`, `auto_init_config.hpp`):** without `NOESCAPE_PANEL_URL`, `LD_PRELOAD` / `DllMain` auto-init used the Testing profile, which disables multi-signal corroboration while enforcing bans and process exit, so one client-side heuristic (e.g. a single `FATAL_BAN` signature match) could close the game. Both platforms now share `StandaloneAutoInitConfig()`, which keeps local enforcement but requires corroboration.
- **Machine-specific paths removed (`engine.cpp`, `prism_minecraft_wrapper.sh`):** the ban screen launcher no longer probes `/home/COSMOS/...`. `AntiCheatEngine::BanUiCandidatePaths()` looks next to the NoEscape module (where the build copies `noescape_ban_ui`) and in its `../tools/` sibling. Under Wine, the resolved script is converted to its Unix path (`wine_get_unix_file_name`) instead of a hard-coded one. The Prism Launcher wrapper derives its paths from its own location (overridable with `NOESCAPE_LIB` / `NOESCAPE_BAN_UI_PATH`) and warns when the library is missing.
- **Windows ban screen path quoting (`engine.cpp`):** the argument sanitizer replaced `\` with `'`, corrupting every absolute Windows path passed to `python.exe`. Script paths now keep their separators (normalised to `/`).
- **`NOESCAPE_BUILD_TESTS` (`CMakeLists.txt`):** the flag passed by CI and the test scripts now exists (default `ON`) and gates the test target.
- **Single version source (`version.hpp`):** CMake's project version (was `7.0.0`), `clientBuildVersion` / panel client build version (were `7.0.13`) and `detection_version` (was `7.0.14`) now all derive from `include/noescape/core/version.hpp` (`7.0.14`).
- **Documentation:** test counts corrected to the real figures (207 on Linux, 187 in the Windows build).
- **Windows crash on the first audit cycle (`overlay_detector.cpp`):** `InitializeSwapchainFingerprint()` registered the `IDXGISwapChain` vtable of a temporary D3D11 device, then released its only `d3d11.dll` / `dxgi.dll` references. In a process that had not created a device yet, dxgi.dll unloaded and the next `AuditSwapchainHooks()` dereferenced the dangling vtable (access violation in `Client::Tick()`). The owning modules are now pinned before the references are released, a registered vtable whose memory is no longer readable is dropped instead of read (once reused, that memory would also have been audited as function pointers), and re-initialising no longer registers the same vtable twice.
- **Windows heap scanned for data signatures (`memory_scanner.cpp`):** Linux skips the non-executable `[heap]` when matching cheat signatures, because heap memory holds arbitrary runtime data and freed blocks keep their bytes. Windows heap regions are unnamed, so that skip never applied there: a heap string such as chat text containing `VMMDLL` produced a `DMA_TOOL` match. A match in private, non-executable memory is now checked against the process's heap segments (one `HeapWalk` per scan, and only when such a match occurs) and dropped when it lies in one. `VirtualAlloc`'d memory and executable heap are still scanned.
- **glibc thread arenas scanned for data signatures (`memory_scanner.cpp`):** `[heap]` is only glibc's main arena. Every other thread allocates from its own arena, an unnamed anonymous mapping, and the main thread's tcache hands back small chunks freed into those arenas (it does not check a chunk's arena), so chat-sized strings and their residue were scanned there. This also made `Signatures.CleanProcessHasNoSignatureFalsePositives` fail intermittently on residue of an earlier test's `malloc(128)`. A data match in private, non-executable anonymous memory is now dropped when the `HEAP_MAX_SIZE`-aligned address below it holds a glibc `heap_info` header pointing to a `malloc_state` and the match lies in that heap's read-write part. The header is read with `process_vm_readv` only when such a match occurs, and no arena is locked. Chunks above `M_MMAP_THRESHOLD` are still scanned (rationale next to the `[heap]` skip and in `FALSE_POSITIVE_STRATEGY.md` §4.3).
- **msvcrt data imports reported as IAT hooks (`unhooker.cpp`):** a data import (msvcrt's `_fmode`, `_commode`, `__initenv`, imported by every MinGW binary) binds its IAT slot to a variable in the exporting module's data section. The table audit reported every slot with a non-executable target as a CRITICAL hook (+95 each), so a clean MinGW build was banned on its first audit. Such a slot is now accepted only when it holds exactly the address the loader resolves for that export, inside an image. The existing forwarder check also never matched, because it passed `"msvcrt.dll!_fmode"` rather than the export name to `GetProcAddress`; both checks now share one helper.
- **MSVC build (`CMakeLists.txt`):** `NOMINMAX` is defined globally, so `<windows.h>` no longer breaks `std::min` / `std::max` (C2589), which had kept the Windows MSVC CI job red.

### Added
- Tests: `Engine.BanUiCandidatesFollowModuleLocation`, `Engine.StandaloneEnforcementRequiresCorroboration`, `SDK.StandaloneAutoInitConfigRequiresCorroboration`, `SDK.VersionStringsShareSingleSource`, `Overlay.UnreadableRegisteredVTableIsDroppedNotDereferenced`, `Overlay.RegisteringSameVTableTwiceKeepsOneEntry`, `Overlay.SwapchainFingerprintStaysMappedAcrossAudits`, `Signatures.HeapDataIsNotSignatureEvidence`, `Memory.DataImportBindingIsNotATableHook`, `Signatures.ThreadArenaHeapDataIsNotSignatureEvidence`, `Signatures.LargeMallocChunkIsStillScanned`, `Signatures.HeapAlignedAnonymousMappingIsStillScanned` (the last three Linux/glibc only).
- Tests made to hold on a real Windows runner (all of them had only run under Wine before): a temp directory instead of `/tmp`; the scanner-cache tests release their snapshot even when they fail (a leaked reference made later audits scan a stale snapshot); `Regression.KernelIntegrityAndExternalHandleAuditCleanOnHealthyHost` checks kernel findings against the host's boot options (`SystemStartOptions`) in both directions, since GitHub's Windows runners boot with test signing / debug mode.
- Windows test runner: an unhandled exception prints its code, the faulting address and a symbolized stack (`tests/crash_reporter.hpp`).

## [Release 1.6.0] — 2026-11-08 (Cross-Platform Live Verification & Evasion Hardening Release)

### Added & Remediated
- **Live Windows PE & MinGW-w64 Cross-Platform Parity:**
  - Integrated official MinGW-w64 GCC 16.2.0 cross-compilation toolchain (`cmake/toolchain-mingw64.cmake`) and Wine/Proton runner into CI and automated scripts.
  - Resolved 6 critical Windows OS runtime and loader edge-case bugs:
    - *Self-Thread Suspend Deadlock:* Replaced `SuspendThread` with `RtlCaptureContext` for scanner self-threads.
    - *128TB VirtualQuery Overflow:* Terminated region loops cleanly at user-space boundaries.
    - *System-Wide Handle Duplication Deadlock:* Filtered non-process handles during OS handle table audits.
    - *Windows DLL Forwarder Allowlisting:* Whitelisted legitimate Windows 10/11 OS API forwarders (`advapi32` -> `cryptbase`/`cryptsp`/`bcrypt`, `kernelbase` -> `ntdll`, `user32` -> `win32u`, `ole32` -> `combase`, `gdi32` -> `gdi32full`, `ws2_32` -> `mswsock`).
    - *CNG Library Linking:* Linked `ncrypt` library for Windows CNG key storage providers.
    - Added `<psapi.h>` for `EnumProcessModules`.
- **Server ESP Occlusion Culling with Vector FOV Frustum & Z-Axis Raycasts (`server_integration.cpp`):**
  - Implemented dynamic 3D view frustum culling: calculates angular deviation $\theta$ between observer's pitch/yaw look vector and target direction. Withholds full transform replication for targets outside $\frac{\text{FOV}}{2} + \text{margin}$, completely neutralizing 360° radar and 2-PC DMA cheats.
  - Added melee and close-contact physical body overlap protection (`dist <= r`), ensuring knife-distance combatants are never falsely culled by FOV.
  - Upgraded raycast probe sampling from 2D horizontal plane to 3D with vertical offsets (`+0.85r` head, `-0.85r` body), eliminating false occlusion of head-glitching and crouch-peeking players behind half-walls.
- **Multi-Signal Corroboration Engine v2 (`evidence_correlator.cpp`):**
  - Resolved the coarse-category immunity paradox under `strict_corroboration_mode`.
  - Orthogonal detection sub-types within the same family (e.g. `KINEMATICS_AIMBOT_SNAP` + `KINEMATICS_TRIGGERBOT`, or `UNBACKED_EXECUTABLE_MEMORY` + `MEMORY_SIGNATURE_MATCH`) are now formally recognized as independent corroborating proofs even when referencing the same root cause.
- **Kinematics Sustained Yaw-Sweep Hardening (`aim_analyzer.cpp`):**
  - Removed unconditional axis-aligned sweep bypass for sustained rotations ($> 15^\circ$), auditing robotic linearity and artificial velocity smoothing even during pure horizontal head-level panning.
- **Timing Integrity Speedhack Debounced Window (`timing.cpp`):**
  - Tightened speedhack ratio threshold window from $[0.60, 1.60]$ down to $[0.80, 1.25]$ with consecutive double-sample debouncing to detect moderate speedhacks ($> 20\%$) while suppressing OS scheduling jitter.
- **Engine Watchdog Fail-Closed Resilience (`engine.cpp`):**
  - Prolonged background audit loop stalls ($> 6000\text{ms}$) without system sleep trigger an immediate `FATAL_BAN` enforcement, preventing attackers from disabling audit routines by suspending background worker threads.
- **Test Automation & GitHub Actions CI Matrix:**
  - Added `scripts/test_all.sh`, `scripts/test_linux.sh`, and `scripts/test_windows.sh`.
  - Added `.github/workflows/ci.yml` supporting Ubuntu (GCC, Clang) and Windows (MSVC 2022).
  - Test suite: 195 tests on Linux and 178 in the Windows build (Linux-only tests are compiled out).

## [Release 1.5.1 / Next-Gen Ring-3 SOTA Modernization] — 2026-11-08

### Added & Reengineered (All 10 SOTA Modules)
- **Module 1: Dual Thread Provenance & Stack Unwinding (`memory_scanner.cpp`):**
  - Eliminated ternary checkAddr bug; both `start_address` and live `instruction_pointer` are now rigorously audited.
  - Windows: Added `SuspendThread` synchronization and genuine `RtlVirtualUnwind` / `StackWalk64` frame walking across `.pdata` function tables to detect return addresses into unbacked memory.
  - Linux: Added real-time thread context capture using `pthread_kill(tid, SIGURG)` signal handler to inspect instantaneous `ucontext_t` (`REG_RIP`), with thread ID verification and handler chaining.
- **Module 2: Whole-Process Table Integrity & Module Stomping Defense (`unhooker.cpp`):**
  - Expanded `AuditImportExportTables` beyond the main executable to inspect all loaded modules (`EnumProcessModules` / `dl_iterate_phdr`).
  - Added `ExpectedModuleMatch` provenance checking with stem normalization and glibc 2.34+ consolidated library awareness (`libpthread`, `libdl`, `librt`, `libm` -> `libc.so.6`).
- **Module 3: Hardware Firmware SMBIOS & Unprivileged Platform Identity (`crypto_util.cpp`):**
  - Windows: Extracted unprivileged SMBIOS BIOS UUID (Type 1), Motherboard Serial (Type 2), and Chassis Serial (Type 3) via `GetSystemFirmwareTable('RSMB')` + Win32 CNG `MS_PLATFORM_CRYPTO_PROVIDER` TPM 2.0 key attestation.
  - Linux: Combined unprivileged CPUID topology, `statvfs` filesystem superblock ID, and hardware DMI identifiers with cryptographic salted HMAC.
- **Module 4: Signal-Safe Zero-Crash Memory Scanning (`memory_scanner.cpp`):**
  - Completely replaced `sigaction` and `siglongjmp` on Linux with kernel `process_vm_readv(getpid(), ...)`. Safely handles unmapped/protected pages with `EFAULT` without touching global signal handlers or breaking host game crash reporters.
- **Module 5: RFC 9180 HPKE Write-Only Blackbox & Asymmetric Telemetry (`blackbox.cpp`, `integrity.cpp`, `panel_client.cpp`):**
  - Removed symmetric secret key from client blackbox. Implemented hybrid public key encryption using ephemeral X25519 keypairs and ChaCha20-Poly1305 AEAD. Dumps are write-only on clients and decryptable exclusively by backend server private key.
  - Converted remote code attestation (`IntegrityChecker::Attest`) to asymmetric Ed25519 signing.
  - Added ephemeral Ed25519 session signatures (`X-NoEscape-Ephemeral-Sign`) on panel telemetry heartbeats.
- **Module 6: Automatic Hidden Dummy DXGI Swapchain VTable Fingerprinting (`overlay_detector.cpp`, `engine.cpp`):**
  - Implemented automatic hidden 1x1 DXGI dummy swapchain creation on Windows to fingerprint genuine `IDXGISwapChain::Present` (Slot 8) and `Present1` (Slot 22) virtual table pointers in production without requiring manual user registration.
- **Module 7: Elevated & DACL-Restricted Process Handle Forensics (`process_analyzer.cpp`):**
  - Fixed handle snapshot ordering bug: probe handle `hSelf` is now instantiated before `NtQuerySystemInformation(SystemExtendedHandleInformation)` is called.
  - Detects foreign processes holding invasive handles (`PROCESS_VM_READ | PROCESS_VM_WRITE`) even when `OpenProcess` fails with `ERROR_ACCESS_DENIED`, by matching kernel `h.Object == selfEProcess`.
- **Module 8: Single-Pass Cache-Streaming SIMD Pattern Scanner (`pattern_scanner.cpp`):**
  - Modernized scanner to single-pass Bit-Parallel / streaming comparison, eliminating $O(K \times N)$ cache thrashing and memory bus saturation.
- **Module 9: Surface Area Heuristic (SAH) BVH & 8-Way Parallel Raycasting (`server_integration.cpp`):**
  - Replaced $O(N)$ linear AABB search with an optimized Bounding Volume Hierarchy (BVH) built using Surface Area Heuristics ($O(\log N)$).
  - Implemented 8-way AVX2 SIMD parallel ray-AABB slab intersection.
  - Thread-safe concurrent queries under `std::shared_lock<std::shared_mutex>` with double-checked locking for dynamic tree updates.
- **Module 10: Biomechanical Flash & Hogan Minimum-Jerk Kinematics (`aim_analyzer.cpp`):**
  - Implemented Flash & Hogan minimum-jerk trajectory smoothness model ($j_{\text{norm}}$ normalized jerk metric) grounded in human motor-control science.
  - Added phase-space angular cusp detection ($\theta$ vs $\dot{\theta}$) and Ex-Gaussian reaction latency modeling to catch algorithmic smoothing and triggerbots.

## [Release 1.5.0] — 2026-11-08 (Critical Security Remediation & Architecture Hardening)

### Fixed & Remediated
- **P0-1: Timestamp Normalization across Detection Subsystems (`types.hpp`, all producers):**
  - Standardized detection event timestamps across all 15 detection producers using `DetectionEvent::NowMonotonicMs()` for monotonic time-window calculations (`timestamp`) and `DetectionEvent::NowUtcMs()` for human logging and backend telemetry records (`timestamp_utc_ms`).
  - Fixed severe bug where event producers passed `std::time(nullptr)` (seconds ~1.73e9) into a 60,000-millisecond sliding window (`time_window_ms_ = 60000`), effectively inflating the active window to 60,000 seconds (16.6 hours).
  - Added deterministic tests proving the 60-second temporal correlation window is strictly 60,000 milliseconds across all detection subsystems.
- **P0-2: Centralized Enforcement Policy & Multi-Signal Corroboration Bypass Fix (`evidence_correlator.cpp`, `engine.cpp`):**
  - Centralized enforcement decisions within `EvidenceCorrelator::Evaluate` across all enforcement modes (`REPORT_ONLY`, `SHADOW`, `MATCH_RESTRICTION`, `SERVER_SESSION_REJECT`, `ENFORCE`).
  - Closed bypass in `AntiCheatEngine::ProcessDetection` where a single client-side heuristic with `CRITICAL` or `FATAL_BAN` severity bypassed multi-signal corroboration in `strict_corroboration_mode`.
  - Single uncorroborated client-side heuristics are now clamped to telemetry reporting only and cannot trigger automated bans, shadow bans, match restrictions, or session rejections unless corroborated by independent detection categories or server verification.
- **P0-3: Strict RFC 8032 Ed25519 Canonical Scalar & Point Encoding Validation (`ed25519.cpp`):**
  - Implemented complete canonical scalar verification checking all 256 bits for $S < L$ ($L = 2^{252} + 27742317777372353535851937790883648493$), replacing incomplete upper-3-bit check.
  - Implemented canonical field element verification enforcing $y < 2^{255}-19$ on decoded point coordinates for $R$ and $A$.
  - Hardened curve point decompression (`unpackneg`) to reject non-canonical field elements and negative zero ($x = 0$ with sign bit = 1).
  - Integrated OpenSSL `EVP_DigestVerify` as the primary audited cryptographic provider when available, with mathematically equivalent zero-dependency pure software fallback.
  - Added comprehensive negative test suite verifying rejection of non-canonical scalars ($S \ge L$), corrupted signatures, and invalid point encodings.
- **P1-1: Safe Match and Session Lifecycle SDK APIs (`noescape_sdk.h`, `noescape_sdk.cpp`, `engine.cpp`):**
  - Exposed C-linkage APIs `NoEscape_BeginSession`, `NoEscape_EndSession`, `NoEscape_BeginMatch`, `NoEscape_EndMatch` and C++ SDK methods in `noescape::sdk::Client`.
  - Wired lifecycle APIs directly to `AntiCheatEngine` and `EvidenceCorrelator::SetSessionId` / `SetMatchId`, guaranteeing that evidence from prior matches or sessions cannot affect decisions in a new match.
- **P1-2: Bounded Engine History & Scored Keys State Retention (`engine.hpp`, `engine.cpp`):**
  - Bounded `history_` ring buffer using `std::deque` with a default cap of 512 events and `scored_keys_` using FIFO order eviction tracking.
  - Added `SetMaxHistoryCapacity`, `GetMaxHistoryCapacity`, and explicit `PruneHistory` lifecycle APIs, mathematically bounding memory usage during long-running sessions.
- **P1-3: Production SDK Configuration Validation (`noescape_sdk.h`, `noescape_sdk.cpp`):**
  - Removed insecure hardcoded default secrets (`NoEscape_Secret_Key_v2.0`) and loopback URLs from `NoEscape_GetProfileConfig`.
  - Added explicit configuration validation via `NoEscape_ValidateConfig`, preventing production deployments from silently initializing with empty backend URLs, missing secrets, or missing server verification keys.
- **P1-4: Server Authoritative Visibility Adapter Contract (`server_integration.hpp`, `server_integration.cpp`):**
  - Documented that `ServerEspFilter` is a server-side helper library requiring explicit integration into the host game server's network replication tick.
  - Introduced `IAuthoritativeVisibilityAdapter` abstract interface allowing game servers to integrate native authoritative physics and raycast queries (PhysX, Havok, Chaos, Unreal LineTrace).
  - Added explicit `occlusion_unconfigured` flag in `ReplicationDecision` when no occluder boxes or adapter are configured, eliminating silent false-positive visibility assumptions.
- **P1-5: Cryptographic Randomness Audit & CSPRNG Error Propagation (`crypto_util.cpp`, `panel_client.cpp`):**
  - Hardened `CryptoUtil::GenerateRandomBytes` to use direct OS cryptographic random APIs (`getrandom(2)` syscall on Linux with `/dev/urandom` fallback, `BCryptGenRandom` on Windows).
  - Completely eliminated insecure fallback to timestamps / `std::random_device` on entropy failure.
  - Propagated RNG failure booleans and exceptions throughout `GenerateRandomHex`, `GenerateAsymmetricKeyPair`, `BlackboxDumper`, and `PanelClient::RandomNonce`.

---

## [Release 1.4.0 / Architecture v2.0] — 2026-11-07 (Ultimate Ring-3 Anti-Cheat Architecture Reengineering)

### Added
- **RFC 8032 Pure Ed25519 Implementation (`ed25519.hpp`, `ed25519.cpp`):**
  - Portable, zero-dependency twisted Edwards field arithmetic over GF($2^{255}-19$) and SHA-512.
  - Replaced critical vulnerability where non-OpenSSL builds used HMAC-SHA256 with the public key as secret.
  - Added official RFC 8032 test vectors 1, 2, 3 and negative forgery tests proving that possession of the public key cannot forge signatures.
- **RFC 8439 ChaCha20-Poly1305 AEAD Flight Recorder (`blackbox.cpp`):**
  - Modernized blackbox diagnostic dump format to Version 2 authenticated encryption using ChaCha20-Poly1305 AEAD with 12-byte CSPRNG nonces and 16-byte Poly1305 tags.
  - Preserved backward compatibility for Version 1 dumps.
- **Temporal Evidence Correlator Reengineering (`evidence_correlator.cpp`):**
  - Implemented 60-second sliding time window (`time_window_ms_ = 60000`) with active category pruning.
  - Added bounded storage capacity (`max_stored_events_ = 512`) with two-phase eviction (expired first, then oldest low-confidence).
  - Integrated root-cause grouping (`DeriveRootCauseId`) to prevent multiple events from the same physical memory span from falsely inflating corroboration.
  - Implemented session and match isolation keys.
- **Overlay Detector Process Trust State & Provenance (`overlay_detector.cpp`):**
  - Introduced `ProcessTrustState` enum (`TRUSTED`, `UNTRUSTED`, `UNVERIFIED`, `SUSPICIOUS`).
  - Closed fail-open bypass on `pid == 0` and `ERROR_ACCESS_DENIED`. Denied allowlist title exemptions to any unverified or elevated PID.
  - Removed mock window test backdoor completely from `verifyOverlayProcessAuthentic`.
  - Added `exe_path` to `OverlayWindowInfo` for explicit binary image provenance verification.
  - Eliminated false positive keyword matches on legitimate whitelisted overlays and removed `"overlay"` from generic suspicious keywords.
- **Benign OEM Driver & Environment Anomaly Classification (`artifact_analyzer.cpp`, `process_analyzer.cpp`):**
  - Partitioned driver blacklist into active cheat tools/rootkits (`CRITICAL`, score 85) vs common OEM motherboard utilities (`MEDIUM`, score 30, `ene.sys`, `speedfan`, `asio64`, `msio64`).
  - Downgraded process environment instrumentation detections (`ATTACH_DEBUGGER`, `LD_PRELOAD`) from hardcoded `FATAL_BAN` to `MEDIUM` security anomalies (score 35).
  - Downgraded single-probe text mismatch, unbacked RWX, and LeechCore handle detections to `CRITICAL` requiring multi-signal corroboration before permanent bans.
- **EvidenceCorrelator Timeline Bounds & Deduplication (`evidence_correlator.cpp`):**
  - Deduplicated category timeline entries by `root_cause_id` and strictly capped entries per category to 32.
  - Capped related event IDs collection to 16, preventing $O(N^2)$ lock stalls under high event saturation (>5,000 events/sec).
- **Panel Client Fail-Closed Signature Verification (`panel_client.cpp`):**
  - Refused HMAC verification when neither asymmetric server public key nor secret key is provisioned, eliminating empty-key HMAC signature bypasses.
- **Server ESP Close-Proximity Occlusion Hardening (`server_integration.cpp`):**
  - Fixed 6-meter close-proximity wallhack bypass by strictly enforcing 3D AABB raycast occlusion culling before proximity replication.
  - Occluded targets within close proximity (<6m) are strictly blocked from full transform replication; only acoustic cues are transmitted if audible sound is produced.
- **Full Kinematics Telemetry Connection (`engine.cpp`, `noescape_sdk.cpp`, `aim_analyzer.cpp`):**
  - Exposed and connected raw HID mouse interval quantization analysis (macro detection).
  - Connected triggerbot reaction latency analysis (inhuman sub-45ms responses).
  - Connected recoil compensation per-shot counter-movement analysis.
  - Provided C API and C++ SDK wrappers: `NoEscape_PushRawInput`, `NoEscape_RecordTargetAcquire`, `NoEscape_PushWeaponFire`, `NoEscape_PushRecoilEvent`.
- **Module Provenance Audit Disassociation (`memory_scanner.cpp`):**
  - Disassociated ELF Build-ID from cryptographic digital signatures (`has_build_id` vs `is_signed`).
- **5 Formal Configuration Profiles (`types.hpp`, `noescape_sdk.h`):**
  - `Development`, `Testing`, `ShadowProduction`, `Production`, and `OfflineDiagnostics`.
  - Added `struct_size` and versioning guards ensuring backward compatibility for legacy struct layouts.
- **Complete Test Suite Expansion:**
  - Expanded test suite to **157 total unit & integration tests**, verified 100% green with zero warnings under `-DNOESCAPE_WERROR=ON`.
  - Scenario B Preload Verification verified **6/6 passed (100%)**.

---

## [Release 1.3.0] — 2026-11-07 (Unified Ring-3 Security Architecture)

### Added
- **Evidence Correlator Layer (`EvidenceCorrelator`):**
  - Multi-signal forensic correlation engine evaluating events across independent detection families.
  - Weak heuristic dampening: single weak signals are prevented from triggering automated bans.
- **Server-Authoritative Gameplay Integration (`ServerEspFilter`):**
  - Authoritative server-side 3D AABB raycast occlusion culling (Slab method).
  - Acoustic cue routing: transmits sound cues when players make audible noise within hearing radius while keeping visual coordinates withheld.
  - Authoritative movement speed validation detecting speedhacks and teleportation.
- **Hardware & IOMMU Inspection (`DmaDetector`):**
  - OS / hardware IOMMU interrogation: evaluates Intel VT-d, AMD-Vi, and Windows Kernel DMA Protection policies.
- **Intel CET `endbr64` & Relocation-Masked Unhooking (`Unhooker`):**
  - Detects modern detour hooks placed after Intel CET `endbr64` (`F3 0F 1E FA`) opcodes.
  - Dynamic PE/ELF base relocation masking preventing false positives on legitimate relocated library code.
- **Runtime Obfuscation Primitive (`ObfuscatedValue<T>`):**
  - Thread-safe rolling XOR key value container protecting runtime game variables and anti-cheat counters against memory scanning tools.

---

## [Release 1.2.0] — 2026-11-06 (Hardening & Communications Layer)

### Added
- **Encrypted TLS Communications (`PanelClient`):**
  - TLS 1.2+ socket transport using OpenSSL / WinHTTP with X.509 Subject Public Key Info (SPKI) SHA-256 certificate pinning.
- **Relocation-Aware Clean Image Unhooker:**
  - Compares in-memory function prologues directly against clean on-disk ELF/PE images.
- **Honeypot Canary Values (`CanaryMonitor`):**
  - Instantiates randomized memory canaries to trap external memory scanner read/write sweeps.
- **SIMD Pattern Scanner Runtime Dispatch:**
  - Vectorized AVX2 (256-bit) pattern matching with automated CPU feature detection and graceful SSE4.2 fallback.

---

## [Release 1.1.0] — 2026-11-05 (Defensive Hardening & Watchdog Supervision)

### Added
- **Mutual Engine Watchdog Supervision:**
  - Independent watchdog thread executing reciprocal heartbeats with the main audit loop.
- **Hardware Breakpoint Inspection:**
  - Interrogates x86_64 debug registers DR0-DR3 using `perf_event_open` on Linux and `GetThreadContext` on Windows.
- **VMA Memory Walk Budgeting:**
  - Incremental page scanning limits preventing frame-time hitching in high-FPS games.
- **Standalone Ban Presentation UI:**
  - Independent crimson ban dialog (`tools/noescape_ban_ui.py`) spawned via clean fork/exec, decoupled from game GUI state.
