#!/usr/bin/env bash
# Unit tests and server attack tests. No root needed, takes a few seconds.
#   tests/run.sh [path to ReVPN-engine]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ENGINE="${1:-../build/ReVPN-engine}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
( g++ -std=c++17 -O1 -g -fsanitize=address,undefined test_secure.cpp -lsodium -lpthread -o "$T/t" && "$T/t" ) > "$T/unit" 2>&1 & U=$!
rc=0
python3 test_server.py "$ENGINE" || rc=1
wait $U || rc=1
cat "$T/unit"
exit $rc
