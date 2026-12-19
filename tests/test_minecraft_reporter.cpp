#include "tests/test_framework.hpp"
#include "noescape/minecraft/json.hpp"
#include "noescape/minecraft/reporter.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>

using namespace noescape;
using namespace noescape::minecraft;
namespace fs = std::filesystem;

namespace {

const SignatureMatcher& Catalog() {
    static SignatureMatcher m = [] {
        SignatureMatcher x;
        std::string err;
        if (!x.LoadFile(std::string(NOESCAPE_SOURCE_DIR) + "/data/minecraft/craftlime_signatures.v3.0.0.json", &err)) throw std::runtime_error(err);
        return x;
    }();
    return m;
}

Observation Obs(const std::string& key, const std::string& verdict, core::DetectionType t = core::DetectionType::MINECRAFT_CHEAT_CLIENT) {
    Observation o;
    o.type = t;
    o.severity = core::Severity::HIGH;
    o.key = key;
    o.verdict = verdict;
    o.subject = "x \"quoted\" \\ back";
    o.summary = "s";
    o.evidence = {"a", "b\nc"};
    return o;
}

}  // namespace

TEST(MinecraftReport, ObservationJsonRoundTripsAndRejectsForeignTypes) {
    Observation o = Obs("jar|a|b|EVIDENCE", "EVIDENCE");
    o.score = 321; o.pid = 42; o.sha256 = "ab";
    Observation back;
    ASSERT_TRUE(ObservationFromJson(ObservationToJson(o), back));
    ASSERT_EQ(back.key, o.key);
    ASSERT_EQ(back.subject, o.subject);
    ASSERT_EQ(back.score, static_cast<int64_t>(321));
    ASSERT_EQ(back.evidence.size(), static_cast<size_t>(2));
    ASSERT_EQ(back.evidence[1], std::string("b\nc"));
    ASSERT_TRUE(back.type == core::DetectionType::MINECRAFT_CHEAT_CLIENT);
    // an agent log is untrusted input: only MINECRAFT_* findings are accepted, garbage is ignored
    ASSERT_FALSE(ObservationFromJson("{\"type\":\"HEARTBEAT_TAMPERING\"}", back));
    ASSERT_FALSE(ObservationFromJson("not json", back));
    ASSERT_FALSE(ObservationFromJson("[1,2]", back));
}

TEST(MinecraftReport, BodyIsValidJsonAndNeverCarriesTheAccessToken) {
    network::PanelClient pc("http://127.0.0.1:1", "k");
    network::MinecraftIdentity id;
    id.uuid = "069a79f4-44e9-4726-a5be-fca90e38aaf5"; id.username = "Steve\"x"; id.version = "1.21.11";
    pc.SetMinecraftIdentity(id);
    network::MinecraftReportPayload p;
    p.session_id = "s1"; p.sequence = 3; p.confidence = "high"; p.ban_recommended = true; p.corroborated = true; p.coverage_gaps = 2;
    p.observations_json = {ObservationToJson(Obs("k", "EVIDENCE"))};
    std::string body = pc.BuildMinecraftReportBody(p);
    Json j; std::string err;
    ASSERT_TRUE(Json::Parse(body, j, &err));
    ASSERT_EQ(j["mc"]["uuid"].asString(), id.uuid);
    ASSERT_EQ(j["mc"]["username"].asString(), std::string("Steve\"x"));
    ASSERT_EQ(j["sequence"].asNumber(), 3.0);
    ASSERT_TRUE(j["ban_recommended"].asBool());
    ASSERT_EQ(j["observations"].items().size(), static_cast<size_t>(1));
    ASSERT_TRUE(body.find("accessToken") == std::string::npos);
}

TEST(MinecraftReport, TailsAgentLogAndHandlesPartialLinesAndTruncation) {
    fs::path log = fs::temp_directory_path() / "noescape_agent_tail.jsonl";
    fs::remove(log);
    network::PanelClient pc("http://127.0.0.1:1", "k");  // unreachable: reports stay pending
    MinecraftMonitor mon(Catalog());
    ReporterOptions ro; ro.agentLogPath = log.string();
    MinecraftReporter rep(mon, pc, ro);
    std::string line = ObservationToJson(Obs("mem|1|EVIDENCE|x", "EVIDENCE")) + "\n";
    { std::ofstream f(log, std::ios::binary); f << line.substr(0, 30); }
    rep.Cycle({});
    ASSERT_EQ(rep.pending(), static_cast<size_t>(0));       // half a line is not a line
    { std::ofstream f(log, std::ios::binary | std::ios::app); f << line.substr(30) << "garbage\n"; }
    rep.Cycle({});
    ASSERT_EQ(rep.pending(), static_cast<size_t>(1));
    { std::ofstream f(log, std::ios::binary | std::ios::trunc); f << line; }  // log replaced
    rep.Cycle({});
    ASSERT_EQ(rep.pending(), static_cast<size_t>(2));
    fs::remove(log);
}

TEST(MinecraftReport, ConfidenceNeedsTwoIndependentSourcesForBan) {
    fs::path log = fs::temp_directory_path() / "noescape_agent_conf.jsonl";
    fs::remove(log);
    network::PanelClient pc("http://127.0.0.1:1", "k");
    MinecraftMonitor mon(Catalog());
    ReporterOptions ro; ro.agentLogPath = log.string();
    MinecraftReporter rep(mon, pc, ro);
    int banCalls = 0;
    rep.SetOnBanRecommended([&](const Observation&) { ++banCalls; });
    auto write = [&](const Observation& o) { std::ofstream f(log, std::ios::app | std::ios::binary); f << ObservationToJson(o) << "\n"; };

    write(Obs("mem|1|REVIEW|x", "REVIEW", core::DetectionType::MINECRAFT_SUSPICIOUS_ARTIFACT));
    rep.Cycle({});
    ASSERT_EQ(rep.assessment().confidence, std::string("low"));
    write(Obs("mem|1|EVIDENCE|y", "EVIDENCE"));
    rep.Cycle({});
    ASSERT_EQ(rep.assessment().confidence, std::string("medium"));  // one source only
    ASSERT_FALSE(rep.assessment().banRecommended);
    write(Obs("mem|2|EVIDENCE|z", "EVIDENCE"));                       // same source kind again
    rep.Cycle({});
    ASSERT_FALSE(rep.assessment().banRecommended);
    write(Obs("jar|/m/a.jar|h|EVIDENCE", "EVIDENCE"));                // disk agrees with memory
    rep.Cycle({});
    ASSERT_TRUE(rep.assessment().corroborated);
    ASSERT_TRUE(rep.assessment().banRecommended);
    ASSERT_EQ(rep.assessment().confidence, std::string("high"));
    rep.Cycle({});
    ASSERT_EQ(banCalls, 1);  // notified once
    fs::remove(log);
}

TEST(MinecraftReport, SendsSignedReportsToReferenceServer) {
    if (std::system("python3 --version >/dev/null 2>&1") != 0) return;
    const char* secret = "McIntegrationSecret";
    fs::path out = fs::temp_directory_path() / "noescape_ref_report.log";
    fs::path log = fs::temp_directory_path() / "noescape_agent_e2e.jsonl";
    fs::remove(out); fs::remove(log);
    std::string cmd = std::string("NOESCAPE_REF_LOG=") + out.string() + " python3 " + NOESCAPE_SOURCE_DIR +
                      "/tools/reference_server.py 18437 " + secret + " >/dev/null 2>&1 &";
    ASSERT_EQ(std::system(cmd.c_str()), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(800));

    network::PanelClient pc("http://127.0.0.1:18437/api/ac", secret);
    MinecraftMonitor mon(Catalog());
    ReporterOptions ro; ro.agentLogPath = log.string();
    MinecraftReporter rep(mon, pc, ro);
    { std::ofstream f(log); f << ObservationToJson(Obs("mem|1|EVIDENCE|y", "EVIDENCE")) << "\n"; }
    ASSERT_EQ(rep.Cycle({}), static_cast<size_t>(1));
    ASSERT_EQ(rep.pending(), static_cast<size_t>(0));
    { std::ofstream f(log, std::ios::app); f << ObservationToJson(Obs("jar|a|h|EVIDENCE", "EVIDENCE")) << "\n"; }
    ASSERT_EQ(rep.Cycle({}), static_cast<size_t>(1));  // only the new line; the first was already delivered

    network::PanelClient wrong("http://127.0.0.1:18437/api/ac", "WrongSecret");
    network::MinecraftReportPayload p;
    p.session_id = "x"; p.sequence = 1;
    ASSERT_FALSE(wrong.SendMinecraftReport(p).ok);  // bad HMAC is refused

    (void)!std::system("pkill -f 'reference_server.py 18437' >/dev/null 2>&1");
    std::ifstream in(out);
    std::string l1, l2;
    std::getline(in, l1); std::getline(in, l2);
    Json j1, j2;
    ASSERT_TRUE(Json::Parse(l1, j1)); ASSERT_TRUE(Json::Parse(l2, j2));
    ASSERT_EQ(j1["sequence"].asNumber(), 1.0);
    ASSERT_EQ(j2["sequence"].asNumber(), 2.0);
    ASSERT_EQ(j1["session_id"].asString(), j2["session_id"].asString());
    ASSERT_EQ(j1["confidence"].asString(), std::string("medium"));
    ASSERT_EQ(j2["confidence"].asString(), std::string("high"));
    fs::remove(out); fs::remove(log);
}
