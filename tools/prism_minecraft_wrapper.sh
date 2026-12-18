#!/usr/bin/env bash
# ==============================================================================
# NoEscape Anti-Cheat Wrapper for Prism Launcher Minecraft
# Architects: Omar Yiğitcan Mengü (@CmdSuv) & OnlyCosmos (@OnlyCosmos)
#
# Prism Launcher: Settings -> Custom commands -> Wrapper command = /path/to/this/script
# Paths default to this checkout (<repo>/build, <repo>/tools) and can be overridden with
# NOESCAPE_LIB and NOESCAPE_BAN_UI_PATH.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Dynamic Library Preload for Minecraft Java Process
AC_LIB="${NOESCAPE_LIB:-${ROOT_DIR}/build/libnoescape.so}"
BAN_UI="${NOESCAPE_BAN_UI_PATH:-${SCRIPT_DIR}/noescape_ban_ui.py}"

if [[ -f "${AC_LIB}" ]]; then
    export LD_PRELOAD="${AC_LIB}${LD_PRELOAD:+:$LD_PRELOAD}"
else
    echo "[NoEscapeAC] WARNING: ${AC_LIB} not found - launching WITHOUT anti-cheat protection." >&2
    echo "[NoEscapeAC]          Build it first (cmake -B build && cmake --build build) or set NOESCAPE_LIB." >&2
fi

export NOESCAPE_BAN_UI_PATH="${BAN_UI}"

# Display environment for the ban screen when the launcher starts us without a full session env
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
    for sock in wayland-1 wayland-0; do
        if [[ -S "${XDG_RUNTIME_DIR}/${sock}" ]]; then
            export WAYLAND_DISPLAY="${sock}"
            break
        fi
    done
fi
export DISPLAY="${DISPLAY:-:0}"

echo "[NoEscapeAC] ======================================================"
echo "[NoEscapeAC] Launching Minecraft with NoEscape Anti-Cheat Protection"
echo "[NoEscapeAC] Pure Ring-3 C++20 Integrity Monitoring Active"
echo "[NoEscapeAC] ======================================================"

exec "$@"
