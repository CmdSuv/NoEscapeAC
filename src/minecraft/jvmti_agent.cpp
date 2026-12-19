// NoEscape JVMTI agent: runs inside the Minecraft client JVM (-agentpath:libnoescape_jvmti.so=options).
//
// It sees every class the game loads, from any source (jar, byte array, deleted file), parses the constant pool
// and scores it with the signature catalog on a background thread. Findings go to a JSONL log and, when the
// engine is active, into NoEscape_ReportExternalDetection. Nothing here talks to a server.
//
// Options (comma separated): catalog=<signatures.json>  log=<file.jsonl>  profile=<policy profile>  engine=1
#include <jvmti.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "noescape/minecraft/class_watch.hpp"
#include "noescape_sdk.h"

#if defined(_WIN32)
#define NE_AGENT_API extern "C" __declspec(dllexport)
#else
#define NE_AGENT_API extern "C" __attribute__((visibility("default")))
#endif

namespace {

using namespace noescape::minecraft;

struct AgentState {
    SignatureMatcher matcher;
    std::unique_ptr<ClassWatcher> watcher;
    std::string logPath;
    bool engine{false};
    std::atomic<bool> gameStarted{false};
    std::atomic<bool> stop{false};
    std::thread worker;
    std::mutex logMu;
    bool ready{false};
};

AgentState g;

std::string Opt(const std::string& opts, const std::string& key) {
    size_t pos = 0;
    while (pos <= opts.size()) {
        size_t e = opts.find(',', pos);
        if (e == std::string::npos) e = opts.size();
        std::string kv = opts.substr(pos, e - pos);
        if (kv.rfind(key + "=", 0) == 0) return kv.substr(key.size() + 1);
        pos = e + 1;
    }
    return {};
}

void Publish(const std::vector<Observation>& obs) {
    for (const auto& o : obs) {
        if (!g.logPath.empty()) {
            std::lock_guard<std::mutex> l(g.logMu);
            if (FILE* f = std::fopen(g.logPath.c_str(), "ab")) {
                std::string line = ObservationToJson(o) + "\n";
                std::fwrite(line.data(), 1, line.size(), f);
                std::fclose(f);
            }
        }
        if (g.engine) {
            std::string details = o.summary + " | " + o.subject;
            for (size_t i = 0; i < o.evidence.size() && i < 6; ++i) details += " | " + o.evidence[i];
            NoEscape_ReportExternalDetection(noescape::core::DetectionEvent::TypeToString(o.type),
                                             static_cast<uint32_t>(o.severity), "JvmtiAgent", details.c_str(),
                                             o.sha256.c_str());
        }
    }
}

void JNICALL OnClassFileLoad(jvmtiEnv* jvmti, JNIEnv*, jclass redefined, jobject loader, const char* name, jobject,
                             jint len, const unsigned char* data, jint*, unsigned char**) {
    if (!g.ready || !data || len <= 0) return;
    ClassLoadInfo info;
    if (name) info.name = name;
    info.redefined = redefined != nullptr;
    info.gameStarted = g.gameStarted.load(std::memory_order_relaxed);
    if (loader) {
        jint h = 0;
        if (jvmti->GetObjectHashCode(loader, &h) == JVMTI_ERROR_NONE) info.loaderId = static_cast<uint64_t>(static_cast<uint32_t>(h)) + 1;
    }
    g.watcher->OnClassFile(info, data, static_cast<size_t>(len));
}

void JNICALL OnVMInit(jvmtiEnv*, JNIEnv*, jthread) { g.gameStarted.store(true); }

void JNICALL OnVMDeath(jvmtiEnv*, JNIEnv*) {
    if (!g.ready) return;
    g.stop.store(true);
    if (g.worker.joinable()) g.worker.join();
    if (g.watcher) Publish(g.watcher->Evaluate(true));
}

}  // namespace

NE_AGENT_API jint Agent_OnLoad(JavaVM* vm, char* options, void*) {
    std::string opts = options ? options : "";
    std::string catalog = Opt(opts, "catalog");
    if (catalog.empty()) catalog = "noescape_signatures.json";
    std::string err;
    if (!g.matcher.LoadFile(catalog, &err)) {
        std::fprintf(stderr, "[noescape-jvmti] cannot load catalog '%s': %s\n", catalog.c_str(), err.c_str());
        return JNI_ERR;  // fail closed: an agent that cannot judge must not pretend to
    }
    g.logPath = Opt(opts, "log");
    g.engine = Opt(opts, "engine") == "1";
    ClassWatcher::Options wo;
    wo.policyProfile = Opt(opts, "profile");
    g.watcher = std::make_unique<ClassWatcher>(g.matcher, wo);

    jvmtiEnv* jvmti = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&jvmti), JVMTI_VERSION_1_2) != JNI_OK || !jvmti) return JNI_ERR;
    jvmtiCapabilities caps;
    std::memset(&caps, 0, sizeof caps);
    caps.can_generate_all_class_hook_events = 1;
    if (jvmti->AddCapabilities(&caps) != JVMTI_ERROR_NONE) return JNI_ERR;
    jvmtiEventCallbacks cb;
    std::memset(&cb, 0, sizeof cb);
    cb.ClassFileLoadHook = &OnClassFileLoad;
    cb.VMInit = &OnVMInit;
    cb.VMDeath = &OnVMDeath;
    if (jvmti->SetEventCallbacks(&cb, sizeof cb) != JVMTI_ERROR_NONE) return JNI_ERR;
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, nullptr);
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr);

    if (g.engine) {
        NoEscape_SetHostUsesJit(true);
        if (NoEscape_Init(nullptr) == 0) NoEscape_Start();
        else g.engine = false;
    }
    g.ready = true;
    g.worker = std::thread([] {
        while (!g.stop.load()) {
            for (int i = 0; i < 20 && !g.stop.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (g.stop.load()) break;
            Publish(g.watcher->Evaluate(false));
        }
    });
    return JNI_OK;
}

NE_AGENT_API jint Agent_OnAttach(JavaVM* vm, char* options, void* reserved) {
    return Agent_OnLoad(vm, options, reserved);
}

NE_AGENT_API void Agent_OnUnload(JavaVM*) {}
