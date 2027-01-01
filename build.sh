#!/usr/bin/env bash
# Builds the ReVPN engine binary into build/ReVPN-engine (server, client,
# and decentralized/token-based modes are all one binary — see --mode).
#
# Needs: cmake, g++ and libsodium-dev (encryption is not optional).
#
#   ./build.sh              standard build
#   ./build.sh --xdp        + AF_XDP zero-copy (needs libbpf-dev, clang)
#   ./build.sh --static     one self-contained binary, to copy to other machines
#   ./build.sh --native     + -march=native
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

CMAKE_FLAGS=(-DMESHVPN_XDP=OFF -DMESHVPN_STATIC=OFF -DMESHVPN_NATIVE=OFF)
XDP_BUILD=false
for a in "$@"; do
    case "$a" in
        --xdp)    CMAKE_FLAGS+=(-DMESHVPN_XDP=ON); XDP_BUILD=true ;;
        --static) CMAKE_FLAGS+=(-DMESHVPN_STATIC=ON) ;;
        --sodium) ;; # accepted for old scripts: always on now
        --native) CMAKE_FLAGS+=(-DMESHVPN_NATIVE=ON) ;;
        *) echo "build.sh: unknown flag $a" >&2; exit 1 ;;
    esac
done

mkdir -p build
cd build
cmake ../engine "${CMAKE_FLAGS[@]}"
make -j"$(nproc)"

# Marker consulted by ./ReVPN.sh (CLI + TUI) to know whether this build actually
# supports --xdp-iface — the engine's --help text mentions the flag either
# way, so the marker (not the binary) is the source of truth.
if [[ "$XDP_BUILD" == true ]]; then
    touch .xdp_enabled
else
    rm -f .xdp_enabled
fi

echo
echo "Built: $(pwd)/ReVPN-engine"
echo "AF_XDP: $([[ "$XDP_BUILD" == true ]] && echo "enabled" || echo "disabled (build with --xdp to enable)")"
echo "Run:   ../ReVPN.sh --help"
