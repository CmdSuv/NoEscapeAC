#pragma once

#include "noescape_sdk.h"

namespace noescape::sdk::detail {

// Configuration used when libnoescape starts itself inside a host (LD_PRELOAD, DllMain, -agentpath)
// and no NOESCAPE_PANEL_URL is set. With no backend to verify anything, enforcement happens
// locally (ban screen + process exit), so multi-signal corroboration stays mandatory: a single
// client-side heuristic must never be able to end the session on its own.
inline NoEscapeConfig StandaloneAutoInitConfig() {
    NoEscapeConfig cfg = NoEscape_GetProfileConfig(NOESCAPE_PROFILE_TESTING);
    cfg.enforce_ban = true;
    cfg.terminate_on_ban = true;
    cfg.show_ban_ui = true;
    cfg.require_multi_signal_corroboration = true;
    return cfg;
}

} // namespace noescape::sdk::detail
