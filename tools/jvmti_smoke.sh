#!/usr/bin/env bash
# Loads the JVMTI agent into a real JVM and checks that a cheat-looking class is reported and a clean app is not.
# usage: tools/jvmti_smoke.sh <build-dir>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$(cd "${1:-$ROOT/build}" && pwd)"
AGENT="$(ls "$BUILD"/libnoescape_jvmti.so "$BUILD"/noescape_jvmti.dll 2>/dev/null | head -1 || true)"
[ -n "$AGENT" ] || { echo "agent not built"; exit 2; }
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
javac -d "$WORK/classes" $(find "$ROOT/tests/jvmti/src" -name '*.java')
CAT="$ROOT/data/minecraft/craftlime_signatures.v3.0.0.json"

run() { java -agentpath:"$AGENT=catalog=$CAT,log=$WORK/$1.jsonl" -cp "$WORK/classes" "$2" >/dev/null 2>&1 || true; }
run bad com.anubis.Main
run good clean.App

grep -q '"type":"MINECRAFT_CHEAT_CLIENT"' "$WORK/bad.jsonl" || { echo "FAIL: cheat class not reported"; cat "$WORK/bad.jsonl" 2>/dev/null; exit 1; }
if [ -s "$WORK/good.jsonl" ]; then echo "FAIL: clean app reported"; cat "$WORK/good.jsonl"; exit 1; fi
echo "jvmti smoke: OK"
