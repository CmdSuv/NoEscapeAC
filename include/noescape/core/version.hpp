#pragma once

// Single source of truth for the engine version. CMakeLists.txt reads the three numbers below
// for project(VERSION); every version string in the code is derived from them.
#define NOESCAPE_VERSION_MAJOR 7
#define NOESCAPE_VERSION_MINOR 0
#define NOESCAPE_VERSION_PATCH 14

#define NOESCAPE_VERSION_STR_IMPL(x) #x
#define NOESCAPE_VERSION_STR(x) NOESCAPE_VERSION_STR_IMPL(x)

#define NOESCAPE_VERSION_STRING                    \
    NOESCAPE_VERSION_STR(NOESCAPE_VERSION_MAJOR) "." \
    NOESCAPE_VERSION_STR(NOESCAPE_VERSION_MINOR) "." \
    NOESCAPE_VERSION_STR(NOESCAPE_VERSION_PATCH)
